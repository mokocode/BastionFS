use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

/// ALPN protocol identifier negotiated during QUIC/TLS 1.3 handshake.
pub const ALPN_BASTIONFS_V1: &[u8] = b"bastionfs/1";

/// Maximum wire frame size (16 MiB) to protect against OOM DoS.
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// Security classification levels (maps cleanly to NATO / government clearance levels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum Classification {
    Unclassified = 0,
    Restricted = 1,
    Confidential = 2,
    Secret = 3,
    TopSecret = 4,
}

impl Classification {
    pub fn as_i64(self) -> i64 {
        self as u8 as i64
    }

    pub fn from_i64(v: i64) -> Self {
        match v {
            0 => Self::Unclassified,
            1 => Self::Restricted,
            2 => Self::Confidential,
            3 => Self::Secret,
            _ => Self::TopSecret,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    File,
    Directory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAttr {
    pub inode: u64,
    pub share: String,
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub version: u64,
    pub classification: Classification,
    pub compartment: String,
    pub created_at: DateTime<Utc>,
    pub modified_at: DateTime<Utc>,
}

/// Ordered reference to an encrypted content-addressed chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRef {
    pub chunk_hash: String,
    pub offset: u64,
    pub plaintext_len: u32,
}

/// Metadata for an immutable historical file version (ransomware / tamper protection).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileVersion {
    pub version: u64,
    pub size: u64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FsRequest {
    WhoAmI,
    ListShares,
    Stat {
        share: String,
        path: String,
    },
    ReadDir {
        share: String,
        path: String,
    },
    Read {
        share: String,
        path: String,
        offset: u64,
        len: u32,
    },
    Write {
        share: String,
        path: String,
        offset: u64,
        data: Vec<u8>,
    },
    Mkdir {
        share: String,
        path: String,
    },
    Rename {
        share: String,
        from: String,
        to: String,
    },
    Delete {
        share: String,
        path: String,
    },
    ListVersions {
        share: String,
        path: String,
    },
    ReadVersion {
        share: String,
        path: String,
        version: u64,
        offset: u64,
        len: u32,
    },
    RestoreVersion {
        share: String,
        path: String,
        version: u64,
    },
    SetLabel {
        share: String,
        path: String,
        classification: Classification,
        compartment: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FsResponse {
    Identity {
        subject: String,
        session_id: Uuid,
        groups: Vec<String>,
        clearance: i64,
        compartments: Vec<String>,
        device_hardware_backed: bool,
    },
    Shares(Vec<String>),
    Attr(FileAttr),
    DirEntries(Vec<FileAttr>),
    Versions(Vec<FileVersion>),
    Data(Vec<u8>),
    Written {
        bytes: u64,
        new_version: u64,
    },
    Ok,
    Error(ProtoError),
}

/// Cryptographic proof binding a client PKCS#10 CSR to a hardware-backed device key
/// (TPM 2.0, YubiKey PIV, Apple Secure Enclave, or enterprise device attestation CA).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareAttestation {
    /// Device attestation certificate (PEM) signed by a trusted enterprise/manufacturer Attestation CA.
    pub attestation_cert_pem: String,
    /// Hex-encoded ECDSA-P256-SHA256 signature by the attestation key over `csr_pem`.
    pub csr_signature_hex: String,
}

/// Request sent to `POST /v1/auth/exchange` to trade an OIDC ID token
/// for a short-lived mTLS client certificate.
///
/// Recommended Zero Trust mode: client generates its keypair locally and submits `csr_pem`
/// (PKCS#10 CSR) so the private key never leaves the client device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthExchangeRequest {
    pub idp_name: String,
    pub id_token: String,
    pub device_id: String,
    pub device_hardware_backed: bool,
    /// Optional PKCS#10 Certificate Signing Request (PEM). When provided, the server
    /// signs the CSR and returns `client_key_pem: None`.
    #[serde(default)]
    pub csr_pem: Option<String>,
    /// Optional cryptographic hardware attestation proving the CSR came from a trusted hardware device.
    #[serde(default)]
    pub hardware_attestation: Option<HardwareAttestation>,
}

/// Response from `POST /v1/auth/exchange`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthExchangeResponse {
    pub session_id: Uuid,
    pub subject: String,
    pub expires_at: DateTime<Utc>,
    pub client_cert_pem: String,
    /// Present only when the client did not submit a `csr_pem` (legacy/fallback mode).
    #[serde(default)]
    pub client_key_pem: Option<String>,
    pub ca_cert_pem: String,
}

/// Payload sent by `ExternalSignerCa` to an organization's external PKI signing bridge
/// (e.g. HashiCorp Vault PKI, step-ca, EJBCA, or internal HSM signer).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalSignRequest {
    pub csr_pem: String,
    pub subject: String,
    pub session_id: Uuid,
    pub san_uri: String,
    pub ttl_secs: i64,
}

/// Response returned by an external PKI signing service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalSignResponse {
    pub cert_pem: String,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

/// Request sent to `POST /v1/admin/revoke` or back-channel logout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeRequest {
    pub session_id: Option<Uuid>,
    pub subject: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeResponse {
    pub revoked_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateKekRequest {
    pub share: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateKekResponse {
    pub share: String,
    pub new_key_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReloadPolicyRequest {
    /// Optional inline Cedar policy source; if omitted, reloads from configured `policy_file`.
    pub cedar_src: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerifyResponse {
    pub verified_entries: usize,
    pub intact: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcReport {
    pub scanned_chunks: usize,
    pub retained_chunks: usize,
    pub deleted_chunks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
pub enum ProtoError {
    #[error("access denied: {0}")]
    AccessDenied(String),
    #[error("session revoked or expired: {0}")]
    SessionInvalid(Uuid),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("share quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("frame error: {0}")]
    Frame(String),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Writes a length-prefixed (u32 BE) JSON frame to an async stream.
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), ProtoError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg).map_err(|e| ProtoError::Frame(e.to_string()))?;
    if payload.len() > MAX_FRAME_SIZE {
        return Err(ProtoError::Frame(format!(
            "frame exceeds max size ({} > {MAX_FRAME_SIZE})",
            payload.len()
        )));
    }
    let len = payload.len() as u32;
    writer
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| ProtoError::Frame(e.to_string()))?;
    writer
        .write_all(&payload)
        .await
        .map_err(|e| ProtoError::Frame(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| ProtoError::Frame(e.to_string()))?;
    Ok(())
}

/// Reads a length-prefixed (u32 BE) JSON frame from an async stream.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<T, ProtoError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| ProtoError::Frame(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(ProtoError::Frame(format!(
            "incoming frame exceeds max size ({len} > {MAX_FRAME_SIZE})"
        )));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| ProtoError::Frame(e.to_string()))?;
    serde_json::from_slice(&buf).map_err(|e| ProtoError::Frame(e.to_string()))
}
