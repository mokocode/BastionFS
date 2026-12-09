//! Offline Ed25519 release signing and verification for BastionFS client updates.
//!
//! Security model:
//! - The Ed25519 private signing key lives ONLY on an offline release workstation / HSM,
//!   NEVER on `bastion-server`.
//! - Clients verify both SHA-256 and the Ed25519 signature over the canonical binding payload
//!   (`bastionfs-release-v1\n<version>\n<target>\n<sha256_hex>`) before replacing any binary.
//! - Even a fully compromised `bastion-server` cannot forge a malicious client update.

use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum ReleaseSignError {
    #[error("failed to generate Ed25519 keypair: {0}")]
    KeyGen(String),
    #[error("invalid Ed25519 key material: {0}")]
    InvalidKey(String),
    #[error("SHA-256 digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("Ed25519 release signature verification failed")]
    InvalidSignature,
}

/// Generated Ed25519 release signing keypair encoded as hex strings.
#[derive(Debug, Clone)]
pub struct ReleaseKeypair {
    /// PKCS#8 private key bytes (hex-encoded). Keep offline!
    pub private_pkcs8_hex: String,
    /// Raw 32-byte Ed25519 public key (hex-encoded). Safe to embed/distribute to clients.
    pub public_key_hex: String,
}

fn canonical_release_payload(version: &str, target: &str, sha256_hex: &str) -> Vec<u8> {
    format!("bastionfs-release-v1\n{version}\n{target}\n{sha256_hex}").into_bytes()
}

/// Computes lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Generates a fresh Ed25519 release signing keypair.
pub fn generate_release_keypair() -> Result<ReleaseKeypair, ReleaseSignError> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|e| ReleaseSignError::KeyGen(e.to_string()))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|e| ReleaseSignError::InvalidKey(e.to_string()))?;
    Ok(ReleaseKeypair {
        private_pkcs8_hex: hex::encode(pkcs8.as_ref()),
        public_key_hex: hex::encode(kp.public_key().as_ref()),
    })
}

/// Signs a release binary offline. Returns `(sha256_hex, signature_hex)`.
pub fn sign_release_artifact(
    private_pkcs8_hex: &str,
    version: &str,
    target: &str,
    binary_bytes: &[u8],
) -> Result<(String, String), ReleaseSignError> {
    let pkcs8 = hex::decode(private_pkcs8_hex.trim())
        .map_err(|e| ReleaseSignError::InvalidKey(e.to_string()))?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|e| ReleaseSignError::InvalidKey(e.to_string()))?;
    let digest = sha256_hex(binary_bytes);
    let payload = canonical_release_payload(version, target, &digest);
    let sig = kp.sign(&payload);
    Ok((digest, hex::encode(sig.as_ref())))
}

/// Verifies a downloaded release binary against the pinned offline Ed25519 public key.
pub fn verify_release_artifact(
    public_key_hex: &str,
    version: &str,
    target: &str,
    binary_bytes: &[u8],
    expected_sha256_hex: &str,
    signature_hex: &str,
) -> Result<(), ReleaseSignError> {
    let actual = sha256_hex(binary_bytes);
    if !actual.eq_ignore_ascii_case(expected_sha256_hex.trim()) {
        return Err(ReleaseSignError::DigestMismatch {
            expected: expected_sha256_hex.to_string(),
            actual,
        });
    }
    let pub_bytes = hex::decode(public_key_hex.trim())
        .map_err(|e| ReleaseSignError::InvalidKey(e.to_string()))?;
    let sig_bytes =
        hex::decode(signature_hex.trim()).map_err(|_| ReleaseSignError::InvalidSignature)?;
    let payload = canonical_release_payload(version, target, &actual);
    let verifier = UnparsedPublicKey::new(&ED25519, &pub_bytes);
    verifier
        .verify(&payload, &sig_bytes)
        .map_err(|_| ReleaseSignError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_release_sign_and_tamper_rejection() {
        let kp = generate_release_keypair().unwrap();
        let binary = b"ELF-fake-bastion-client-binary-v1.4.0";

        let (digest, sig) =
            sign_release_artifact(&kp.private_pkcs8_hex, "1.4.0", "darwin-aarch64", binary)
                .unwrap();

        // Valid verification succeeds
        verify_release_artifact(
            &kp.public_key_hex,
            "1.4.0",
            "darwin-aarch64",
            binary,
            &digest,
            &sig,
        )
        .unwrap();

        // Tampered binary is rejected (even if attacker forged nothing else)
        let mut tampered = binary.to_vec();
        tampered[0] ^= 0xFF;
        assert!(
            verify_release_artifact(
                &kp.public_key_hex,
                "1.4.0",
                "darwin-aarch64",
                &tampered,
                &digest,
                &sig,
            )
            .is_err()
        );

        // Wrong version / target binding is rejected
        assert!(
            verify_release_artifact(
                &kp.public_key_hex,
                "1.4.1",
                "darwin-aarch64",
                binary,
                &digest,
                &sig,
            )
            .is_err()
        );
        assert!(
            verify_release_artifact(
                &kp.public_key_hex,
                "1.4.0",
                "windows-x86_64",
                binary,
                &digest,
                &sig,
            )
            .is_err()
        );

        // Wrong public key is rejected
        let other = generate_release_keypair().unwrap();
        assert!(
            verify_release_artifact(
                &other.public_key_hex,
                "1.4.0",
                "darwin-aarch64",
                binary,
                &digest,
                &sig,
            )
            .is_err()
        );
    }
}
