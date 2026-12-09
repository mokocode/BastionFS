pub mod key_provider;
pub mod keystore;
pub mod pki;
pub mod release_sign;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption or authentication tag verification failed")]
    DecryptFailed,
    #[error("invalid key length: expected 32 bytes")]
    InvalidKeyLength,
}

/// Share-level Key Encryption Key (KEK), zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyEncryptionKey {
    key_version: u32,
    bytes: [u8; 32],
}

impl KeyEncryptionKey {
    pub fn from_bytes(key_version: u32, bytes: [u8; 32]) -> Self {
        Self { key_version, bytes }
    }

    pub fn generate(key_version: u32) -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self { key_version, bytes }
    }

    pub fn version(&self) -> u32 {
        self.key_version
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// Encrypted chunk envelope stored in the content-addressed ChunkStore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedChunk {
    pub key_version: u32,
    pub wrapped_dek_nonce: [u8; 12],
    pub wrapped_dek: Vec<u8>,
    pub data_nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl EncryptedChunk {
    /// Content-addressed SHA-256 hash of the encrypted blob.
    pub fn content_hash(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.key_version.to_be_bytes());
        hasher.update(self.wrapped_dek_nonce);
        hasher.update(&self.wrapped_dek);
        hasher.update(self.data_nonce);
        hasher.update(&self.ciphertext);
        hex::encode(hasher.finalize())
    }
}

/// Server-side Envelope Encryption using AES-256-GCM.
/// Each chunk gets a fresh random 256-bit DEK wrapped by the share KEK.
pub struct EnvelopeCipher;

impl EnvelopeCipher {
    fn build_aad(share_id: &str, key_version: u32) -> Vec<u8> {
        format!("bastionfs:v1:{share_id}:kv={key_version}").into_bytes()
    }

    pub fn encrypt_chunk(
        kek: &KeyEncryptionKey,
        share_id: &str,
        plaintext: &[u8],
    ) -> Result<EncryptedChunk, CryptoError> {
        let mut rng = rand::thread_rng();

        // 1. Generate a fresh 256-bit DEK for this chunk.
        let mut dek = [0u8; 32];
        rng.fill_bytes(&mut dek);

        let aad = Self::build_aad(share_id, kek.version());

        // 2. Encrypt plaintext with DEK + AAD.
        let mut data_nonce_bytes = [0u8; 12];
        rng.fill_bytes(&mut data_nonce_bytes);
        let data_cipher =
            Aes256Gcm::new_from_slice(&dek).map_err(|_| CryptoError::EncryptFailed)?;
        let ciphertext = data_cipher
            .encrypt(
                Nonce::from_slice(&data_nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;

        // 3. Wrap DEK with share KEK + AAD.
        let mut wrapped_dek_nonce_bytes = [0u8; 12];
        rng.fill_bytes(&mut wrapped_dek_nonce_bytes);
        let kek_cipher =
            Aes256Gcm::new_from_slice(&kek.bytes).map_err(|_| CryptoError::EncryptFailed)?;
        let wrapped_dek = kek_cipher
            .encrypt(
                Nonce::from_slice(&wrapped_dek_nonce_bytes),
                Payload {
                    msg: &dek,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;

        // Immediately zeroize the plaintext DEK in memory.
        dek.zeroize();

        Ok(EncryptedChunk {
            key_version: kek.version(),
            wrapped_dek_nonce: wrapped_dek_nonce_bytes,
            wrapped_dek,
            data_nonce: data_nonce_bytes,
            ciphertext,
        })
    }

    pub fn decrypt_chunk(
        kek: &KeyEncryptionKey,
        share_id: &str,
        chunk: &EncryptedChunk,
    ) -> Result<Vec<u8>, CryptoError> {
        let aad = Self::build_aad(share_id, chunk.key_version);

        // 1. Unwrap DEK with KEK + AAD.
        let kek_cipher =
            Aes256Gcm::new_from_slice(&kek.bytes).map_err(|_| CryptoError::DecryptFailed)?;
        let mut dek = kek_cipher
            .decrypt(
                Nonce::from_slice(&chunk.wrapped_dek_nonce),
                Payload {
                    msg: &chunk.wrapped_dek,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptFailed)?;

        // 2. Decrypt chunk payload with DEK + AAD.
        let data_cipher =
            Aes256Gcm::new_from_slice(&dek).map_err(|_| CryptoError::DecryptFailed)?;
        let plaintext = data_cipher
            .decrypt(
                Nonce::from_slice(&chunk.data_nonce),
                Payload {
                    msg: &chunk.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptFailed);

        dek.zeroize();
        plaintext
    }
}

/// Computes the next link in a tamper-evident SHA-256 audit hash chain.
pub fn compute_audit_hash(prev_hash: &str, payload_json: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(payload_json.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_encrypt_decrypt_roundtrip() {
        let kek = KeyEncryptionKey::generate(1);
        let secret = b"top secret defense blueprint";

        let encrypted = EnvelopeCipher::encrypt_chunk(&kek, "defense-nord", secret).unwrap();
        let decrypted = EnvelopeCipher::decrypt_chunk(&kek, "defense-nord", &encrypted).unwrap();
        assert_eq!(decrypted, secret);
    }

    #[test]
    fn rejects_wrong_share_aad() {
        let kek = KeyEncryptionKey::generate(1);
        let encrypted = EnvelopeCipher::encrypt_chunk(&kek, "defense-nord", b"classified").unwrap();

        // Moving an encrypted blob to another share must fail AAD verification.
        let err = EnvelopeCipher::decrypt_chunk(&kek, "engineering-docs", &encrypted);
        assert!(err.is_err());
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let kek = KeyEncryptionKey::generate(1);
        let mut encrypted =
            EnvelopeCipher::encrypt_chunk(&kek, "defense-nord", b"classified").unwrap();
        encrypted.ciphertext[0] ^= 0xff;

        let err = EnvelopeCipher::decrypt_chunk(&kek, "defense-nord", &encrypted);
        assert!(err.is_err());
    }
}
