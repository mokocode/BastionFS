use crate::{CryptoError, KeyEncryptionKey};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

const KEYSTORE_AAD: &[u8] = b"bastionfs:v1:sealed-keystore";

#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid master key format: {0}")]
    InvalidMasterKey(String),
}

/// 256-bit Master Key used to seal the persistent share-KEK keystore on disk.
/// Can be supplied from an environment variable, keyfile, or future HSM/KMS integration.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    bytes: [u8; 32],
}

impl MasterKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, KeystoreError> {
        let decoded = hex::decode(hex_str.trim())
            .map_err(|e| KeystoreError::InvalidMasterKey(e.to_string()))?;
        let bytes: [u8; 32] = decoded.try_into().map_err(|_| {
            KeystoreError::InvalidMasterKey("expected 32 bytes (64 hex chars)".into())
        })?;
        Ok(Self { bytes })
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.bytes)
    }

    /// Loads a hex-encoded master key from `path`, or generates and persists one with `0600` perms.
    pub fn load_or_generate_file(path: &Path) -> Result<Self, KeystoreError> {
        if path.exists() {
            let raw = std::fs::read_to_string(path)?;
            return Self::from_hex(&raw);
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mk = Self::generate();
        std::fs::write(path, mk.to_hex())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(mk)
    }
}

#[derive(Serialize, Deserialize)]
struct SealedBlob {
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct StoredKekEntry {
    key_version: u32,
    key_hex: String,
}

#[derive(Default, Serialize, Deserialize)]
struct KeystorePayload {
    shares: HashMap<String, Vec<StoredKekEntry>>,
}

/// Persistent AES-256-GCM sealed keystore holding versioned share KEKs for zero-downtime key rotation.
pub struct SealedKeyStore {
    path: PathBuf,
    master_key: MasterKey,
    shares: HashMap<String, Vec<KeyEncryptionKey>>,
}

impl SealedKeyStore {
    pub fn open(path: impl Into<PathBuf>, master_key: MasterKey) -> Result<Self, KeystoreError> {
        let path = path.into();
        let mut shares: HashMap<String, Vec<KeyEncryptionKey>> = HashMap::new();

        if path.exists() {
            let raw = std::fs::read(&path)?;
            let blob: SealedBlob = serde_json::from_slice(&raw)?;
            let cipher = Aes256Gcm::new_from_slice(&master_key.bytes)
                .map_err(|_| CryptoError::DecryptFailed)?;
            let mut plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&blob.nonce),
                    Payload {
                        msg: &blob.ciphertext,
                        aad: KEYSTORE_AAD,
                    },
                )
                .map_err(|_| CryptoError::DecryptFailed)?;

            let payload: KeystorePayload = serde_json::from_slice(&plaintext)?;
            plaintext.zeroize();

            for (share, entries) in payload.shares {
                let mut keks = Vec::with_capacity(entries.len());
                for e in entries {
                    let mut raw_bytes =
                        hex::decode(&e.key_hex).map_err(|_| CryptoError::InvalidKeyLength)?;
                    let arr: [u8; 32] = raw_bytes
                        .as_slice()
                        .try_into()
                        .map_err(|_| CryptoError::InvalidKeyLength)?;
                    raw_bytes.zeroize();
                    keks.push(KeyEncryptionKey::from_bytes(e.key_version, arr));
                }
                shares.insert(share, keks);
            }
        }

        Ok(Self {
            path,
            master_key,
            shares,
        })
    }

    fn persist(&self) -> Result<(), KeystoreError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let mut payload = KeystorePayload::default();
        for (share, keks) in &self.shares {
            let entries = keks
                .iter()
                .map(|k| StoredKekEntry {
                    key_version: k.version(),
                    key_hex: hex::encode(k.as_bytes()),
                })
                .collect();
            payload.shares.insert(share.clone(), entries);
        }

        let mut json = serde_json::to_vec(&payload)?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let cipher = Aes256Gcm::new_from_slice(&self.master_key.bytes)
            .map_err(|_| CryptoError::EncryptFailed)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &json,
                    aad: KEYSTORE_AAD,
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;
        json.zeroize();

        let blob = SealedBlob {
            nonce: nonce_bytes,
            ciphertext,
        };
        let encoded = serde_json::to_vec_pretty(&blob)?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, &encoded)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Ensures a share has at least version 1 KEK, persisting to disk if newly created.
    pub fn ensure_share_kek(&mut self, share: &str) -> Result<u32, KeystoreError> {
        if let Some(keks) = self.shares.get(share)
            && let Some(last) = keks.last()
        {
            return Ok(last.version());
        }
        let kek = KeyEncryptionKey::generate(1);
        self.shares.insert(share.to_string(), vec![kek]);
        self.persist()?;
        Ok(1)
    }

    /// Rotates a share's KEK to `latest_version + 1` while keeping all previous versions for decryption.
    pub fn rotate_share_kek(&mut self, share: &str) -> Result<u32, KeystoreError> {
        let entry = self.shares.entry(share.to_string()).or_default();
        let next_ver = entry.last().map(|k| k.version() + 1).unwrap_or(1);
        entry.push(KeyEncryptionKey::generate(next_ver));
        self.persist()?;
        Ok(next_ver)
    }

    pub fn latest_kek(&self, share: &str) -> Option<&KeyEncryptionKey> {
        self.shares.get(share)?.last()
    }

    pub fn get_kek(&self, share: &str, key_version: u32) -> Option<&KeyEncryptionKey> {
        self.shares
            .get(share)?
            .iter()
            .find(|k| k.version() == key_version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EnvelopeCipher;

    #[test]
    fn sealed_keystore_persists_and_rotates_keks() {
        let dir = std::env::temp_dir().join(format!("bastion-ks-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ks_path = dir.join("keystore.sealed");
        let mk_path = dir.join("master.key");

        let mk1 = MasterKey::load_or_generate_file(&mk_path).unwrap();
        let mut ks = SealedKeyStore::open(&ks_path, mk1).unwrap();
        assert_eq!(ks.ensure_share_kek("defense-nord").unwrap(), 1);

        let c1 = EnvelopeCipher::encrypt_chunk(
            ks.latest_kek("defense-nord").unwrap(),
            "defense-nord",
            b"payload-v1",
        )
        .unwrap();
        assert_eq!(c1.key_version, 1);

        // Rotate KEK to v2
        assert_eq!(ks.rotate_share_kek("defense-nord").unwrap(), 2);
        let c2 = EnvelopeCipher::encrypt_chunk(
            ks.latest_kek("defense-nord").unwrap(),
            "defense-nord",
            b"payload-v2",
        )
        .unwrap();
        assert_eq!(c2.key_version, 2);

        // Simulate restart: reload master key + sealed keystore from disk
        drop(ks);
        let mk2 = MasterKey::load_or_generate_file(&mk_path).unwrap();
        let reloaded = SealedKeyStore::open(&ks_path, mk2).unwrap();

        let p1 = EnvelopeCipher::decrypt_chunk(
            reloaded.get_kek("defense-nord", c1.key_version).unwrap(),
            "defense-nord",
            &c1,
        )
        .unwrap();
        let p2 = EnvelopeCipher::decrypt_chunk(
            reloaded.get_kek("defense-nord", c2.key_version).unwrap(),
            "defense-nord",
            &c2,
        )
        .unwrap();
        assert_eq!(p1, b"payload-v1");
        assert_eq!(p2, b"payload-v2");

        // Wrong master key must fail decryption
        let wrong_mk = MasterKey::generate();
        assert!(SealedKeyStore::open(&ks_path, wrong_mk).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
