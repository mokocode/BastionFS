//! Lightweight S3 / MinIO / Ceph RGW compatible `ChunkStore` using AWS Signature Version 4.
//! Works both with cloud S3 and air-gapped on-prem MinIO without pulling in heavy cloud SDKs.

use crate::{ChunkStore, StorageError};
use async_trait::async_trait;
use bastion_crypto::EncryptedChunk;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3Config {
    /// Base endpoint URL (e.g. `http://127.0.0.1:9000` for MinIO or `https://s3.eu-north-1.amazonaws.com`)
    pub endpoint: String,
    pub bucket: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_prefix")]
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
}

fn default_region() -> String {
    "us-east-1".to_string()
}

fn default_prefix() -> String {
    "chunks".to_string()
}

/// Pure-Rust RFC 2104 HMAC-SHA256 for AWS SigV4 signing.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k[..32].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub struct S3ChunkStore {
    cfg: S3Config,
    http: reqwest::Client,
}

impl S3ChunkStore {
    pub fn new(cfg: S3Config) -> Self {
        Self {
            cfg,
            http: reqwest::Client::new(),
        }
    }

    fn object_path(&self, chunk_hash: &str) -> String {
        let prefix = self.cfg.prefix.trim_matches('/');
        if prefix.is_empty() {
            format!("/{}/{chunk_hash}", self.cfg.bucket)
        } else {
            format!("/{}/{prefix}/{chunk_hash}", self.cfg.bucket)
        }
    }

    fn host_header(&self) -> String {
        self.cfg
            .endpoint
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("localhost")
            .to_string()
    }

    fn sign_headers(
        &self,
        method: &str,
        canonical_uri: &str,
        payload: &[u8],
    ) -> (String, String, String) {
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let payload_hash = hex::encode(Sha256::digest(payload));
        let host = self.host_header();

        let canonical_headers =
            format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let cred_scope = format!("{date_stamp}/{}/s3/aws4_request", self.cfg.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{cred_scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", self.cfg.secret_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, self.cfg.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{cred_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.cfg.access_key
        );

        (amz_date, payload_hash, authorization)
    }
}

#[async_trait]
impl ChunkStore for S3ChunkStore {
    async fn put_chunk(&self, chunk: &EncryptedChunk) -> Result<String, StorageError> {
        let hash = chunk.content_hash();
        let body = serde_json::to_vec(chunk)?;
        let path = self.object_path(&hash);
        let url = format!("{}{path}", self.cfg.endpoint.trim_end_matches('/'));
        let (amz_date, payload_hash, auth) = self.sign_headers("PUT", &path, &body);

        let resp = self
            .http
            .put(&url)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .header("Authorization", auth)
            .body(body)
            .send()
            .await
            .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?;

        if !resp.status().is_success() {
            return Err(StorageError::Io(std::io::Error::other(format!(
                "S3 PUT failed with HTTP {}",
                resp.status()
            ))));
        }
        Ok(hash)
    }

    async fn get_chunk(&self, chunk_hash: &str) -> Result<EncryptedChunk, StorageError> {
        let path = self.object_path(chunk_hash);
        let url = format!("{}{path}", self.cfg.endpoint.trim_end_matches('/'));
        let (amz_date, payload_hash, auth) = self.sign_headers("GET", &path, b"");

        let resp = self
            .http
            .get(&url)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .header("Authorization", auth)
            .send()
            .await
            .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StorageError::NotFound(chunk_hash.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StorageError::Io(std::io::Error::other(format!(
                "S3 GET failed with HTTP {}",
                resp.status()
            ))));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn exists(&self, chunk_hash: &str) -> Result<bool, StorageError> {
        let path = self.object_path(chunk_hash);
        let url = format!("{}{path}", self.cfg.endpoint.trim_end_matches('/'));
        let (amz_date, payload_hash, auth) = self.sign_headers("HEAD", &path, b"");

        let resp = self
            .http
            .head(&url)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .header("Authorization", auth)
            .send()
            .await
            .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?;
        Ok(resp.status().is_success())
    }

    async fn delete_chunk(&self, chunk_hash: &str) -> Result<bool, StorageError> {
        let path = self.object_path(chunk_hash);
        let url = format!("{}{path}", self.cfg.endpoint.trim_end_matches('/'));
        let (amz_date, payload_hash, auth) = self.sign_headers("DELETE", &path, b"");

        let resp = self
            .http
            .delete(&url)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .header("Authorization", auth)
            .send()
            .await
            .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?;
        Ok(resp.status().is_success())
    }

    async fn list_all_hashes(&self) -> Result<Vec<String>, StorageError> {
        // Object listing for S3 GC can be wired via ListObjectsV2 XML pagination when needed.
        Ok(Vec::new())
    }
}
