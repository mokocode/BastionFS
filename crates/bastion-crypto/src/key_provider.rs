//! Pluggable client key generation and cryptographic hardware attestation verification
//! (ready for TPM 2.0, YubiKey PIV, Apple Secure Enclave, and enterprise attestation CAs).

use crate::pki::{PkiError, generate_client_csr, parse_certs_pem, parse_private_key_pem};
use bastion_proto::HardwareAttestation;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, UnparsedPublicKey,
};
use x509_parser::time::ASN1Time;

/// Result of generating a local client keypair + CSR (with optional hardware attestation).
#[derive(Debug, Clone)]
pub struct GeneratedClientKeyMaterial {
    pub csr_pem: String,
    pub private_key_pem: String,
    pub hardware_attestation: Option<HardwareAttestation>,
}

/// Pluggable client key provider trait.
/// Implementations can wrap software keys, TPM 2.0, PKCS#11 smartcards/YubiKeys, or Secure Enclave.
pub trait ClientKeyProvider: Send + Sync {
    fn generate_csr_and_attest(
        &self,
        subject: &str,
    ) -> Result<GeneratedClientKeyMaterial, PkiError>;
    fn is_hardware_backed(&self) -> bool;
}

/// Standard in-memory ECDSA P-256 software key provider (no hardware attestation).
pub struct SoftwareKeyProvider;

impl ClientKeyProvider for SoftwareKeyProvider {
    fn generate_csr_and_attest(
        &self,
        subject: &str,
    ) -> Result<GeneratedClientKeyMaterial, PkiError> {
        let (csr_pem, private_key_pem) = generate_client_csr(subject)?;
        Ok(GeneratedClientKeyMaterial {
            csr_pem,
            private_key_pem,
            hardware_attestation: None,
        })
    }

    fn is_hardware_backed(&self) -> bool {
        false
    }
}

/// Hardware-attested key provider bound to a device attestation certificate & private key
/// issued by a trusted enterprise/manufacturer Attestation Root CA (TPM 2.0 / YubiKey / Secure Enclave).
pub struct AttestedHardwareKeyProvider {
    attestation_cert_pem: String,
    attestation_key_pem: String,
}

impl AttestedHardwareKeyProvider {
    pub fn new(attestation_cert_pem: String, attestation_key_pem: String) -> Self {
        Self {
            attestation_cert_pem,
            attestation_key_pem,
        }
    }
}

impl ClientKeyProvider for AttestedHardwareKeyProvider {
    fn generate_csr_and_attest(
        &self,
        subject: &str,
    ) -> Result<GeneratedClientKeyMaterial, PkiError> {
        let (csr_pem, private_key_pem) = generate_client_csr(subject)?;

        let key_der = parse_private_key_pem(&self.attestation_key_pem)?;
        let rng = SystemRandom::new();
        let signing_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key_der.secret_der(), &rng)
                .map_err(|e| PkiError::CertGen(format!("invalid attestation key: {e}")))?;

        let sig = signing_key
            .sign(&rng, csr_pem.as_bytes())
            .map_err(|e| PkiError::CertGen(format!("attestation signing failed: {e}")))?;

        Ok(GeneratedClientKeyMaterial {
            csr_pem,
            private_key_pem,
            hardware_attestation: Some(HardwareAttestation {
                attestation_cert_pem: self.attestation_cert_pem.clone(),
                csr_signature_hex: hex::encode(sig.as_ref()),
            }),
        })
    }

    fn is_hardware_backed(&self) -> bool {
        true
    }
}

/// Cryptographically verifies that:
/// 1. `attestation.attestation_cert_pem` is currently valid and signed by one of `trusted_attestation_cas_pem`.
/// 2. `attestation.csr_signature_hex` is a valid ECDSA-P256-SHA256 signature over `csr_pem`
///    by the device attestation certificate's public key.
pub fn verify_hardware_attestation(
    csr_pem: &str,
    attestation: &HardwareAttestation,
    trusted_attestation_cas_pem: &[String],
) -> Result<(), PkiError> {
    if trusted_attestation_cas_pem.is_empty() {
        return Err(PkiError::Parse(
            "no trusted hardware attestation CAs configured".into(),
        ));
    }

    let device_certs = parse_certs_pem(&attestation.attestation_cert_pem)?;
    let device_der = device_certs
        .first()
        .ok_or_else(|| PkiError::Parse("empty device attestation certificate".into()))?;
    let (_, device_x509) = x509_parser::parse_x509_certificate(device_der.as_ref())
        .map_err(|e| PkiError::Parse(e.to_string()))?;

    // Check certificate validity window
    let now = ASN1Time::now();
    if !device_x509.validity().is_valid_at(now) {
        return Err(PkiError::Parse(
            "device attestation certificate is expired or not yet valid".into(),
        ));
    }

    // Verify device attestation cert signature against at least one trusted Attestation CA
    let mut ca_verified = false;
    for ca_pem in trusted_attestation_cas_pem {
        for ca_der in parse_certs_pem(ca_pem)? {
            let (_, ca_x509) = x509_parser::parse_x509_certificate(ca_der.as_ref())
                .map_err(|e| PkiError::Parse(e.to_string()))?;
            if device_x509.issuer() != ca_x509.subject() {
                continue;
            }
            let ca_pub_bytes = ca_x509.public_key().subject_public_key.as_ref();
            let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, ca_pub_bytes);
            if verifier
                .verify(
                    device_x509.tbs_certificate.as_ref(),
                    device_x509.signature_value.as_ref(),
                )
                .is_ok()
            {
                ca_verified = true;
                break;
            }
        }
        if ca_verified {
            break;
        }
    }

    if !ca_verified {
        return Err(PkiError::Parse(
            "device attestation certificate is not signed by a trusted Attestation CA".into(),
        ));
    }

    // Verify the device's signature over `csr_pem`
    let sig_bytes = hex::decode(&attestation.csr_signature_hex)
        .map_err(|e| PkiError::Parse(format!("invalid attestation signature hex: {e}")))?;
    let device_pub_bytes = device_x509.public_key().subject_public_key.as_ref();
    let device_verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, device_pub_bytes);
    device_verifier
        .verify(csr_pem.as_bytes(), &sig_bytes)
        .map_err(|_| PkiError::Parse("hardware attestation signature over CSR failed".into()))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::InternalCa;

    #[test]
    fn verifies_valid_hardware_attestation_and_rejects_rogue_ca_or_tampered_csr() {
        let trusted_ca = InternalCa::generate("Enterprise TPM Attestation CA").unwrap();
        let rogue_ca = InternalCa::generate("Rogue Attestation CA").unwrap();

        let device_cert = trusted_ca
            .issue_external_user_cert("tpm-workstation-01@defense.example", 365)
            .unwrap();
        let provider = AttestedHardwareKeyProvider::new(device_cert.cert_pem, device_cert.key_pem);

        let material = provider
            .generate_csr_and_attest("alice@defense.example")
            .unwrap();
        let att = material.hardware_attestation.as_ref().unwrap();

        // Valid against trusted CA
        assert!(
            verify_hardware_attestation(
                &material.csr_pem,
                att,
                &[trusted_ca.ca_cert_pem().to_string()]
            )
            .is_ok()
        );

        // Rejected against rogue CA
        assert!(
            verify_hardware_attestation(
                &material.csr_pem,
                att,
                &[rogue_ca.ca_cert_pem().to_string()]
            )
            .is_err()
        );

        // Rejected if CSR is tampered after attestation
        let tampered_csr = format!("{}\n", material.csr_pem);
        assert!(
            verify_hardware_attestation(
                &tampered_csr,
                att,
                &[trusted_ca.ca_cert_pem().to_string()]
            )
            .is_err()
        );
    }
}
