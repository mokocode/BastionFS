pub mod https;
pub mod metrics;
pub mod ratelimit;
pub mod scim;

use anyhow::{Result, anyhow};
use axum::{
    Json, Router,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::Html,
    routing::{get, post},
};
use bastion_auth::{ActiveSession, OidcVerifier, SessionStore};
use bastion_crypto::{
    EnvelopeCipher,
    key_provider::verify_hardware_attestation,
    keystore::SealedKeyStore,
    pki::{
        CertificateAuthority, PeerCertIdentity, extract_peer_identity_from_der, parse_certs_pem,
        parse_private_key_pem,
    },
};
use bastion_policy::{EvalContext, PolicyEngine, PrincipalAttrs, ResourceAttrs};
use bastion_proto::{
    ALPN_BASTIONFS_V1, AuditVerifyResponse, AuthExchangeRequest, AuthExchangeResponse, ChunkRef,
    Classification, FsRequest, FsResponse, GcReport, ProtoError, ReleaseManifest,
    ReloadPolicyRequest, RevokeRequest, RevokeResponse, RotateKekRequest, RotateKekResponse,
    read_fs_request, semver_lt, write_fs_response,
};
use bastion_storage::{
    AuditEvent, AuditLog, ChunkStore, IdentityDirectory, MetadataStore, StorageError,
};
use chrono::Utc;
use metrics::ServerMetrics;
use quinn::Endpoint;
use ratelimit::RateLimiter;
use rustls::{RootCertStore, pki_types::CertificateDer, server::WebPkiClientVerifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use tracing::{info, warn};
use uuid::Uuid;

/// Maximum plaintext size per encrypted content-addressed chunk (1 MiB).
pub const CHUNK_SIZE: usize = 1024 * 1024;

/// Server-side client version governance & update delivery configuration.
///
/// Operators choose between:
/// - `mode = "mdm"` (default): server enforces `min_client_version` and warns via `recommended_client_version`,
///   while IT distributes client binaries via Intune / Jamf / apt / Winget. `/v1/updates/*` stays disabled (404).
/// - `mode = "builtin"`: server additionally serves offline Ed25519-signed client binaries from `release_dir`
///   over `/v1/updates/manifest` and `/v1/updates/download/{filename}`. Clients verify the offline Ed25519
///   signature before installing, so even a compromised server cannot forge updates.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClientUpdatesConfig {
    #[serde(default = "default_update_mode")]
    pub mode: String,
    #[serde(default)]
    pub recommended_client_version: Option<String>,
    #[serde(default)]
    pub min_client_version: Option<String>,
    #[serde(default)]
    pub release_dir: Option<PathBuf>,
}

fn default_update_mode() -> String {
    "mdm".to_string()
}

impl Default for ClientUpdatesConfig {
    fn default() -> Self {
        Self {
            mode: default_update_mode(),
            recommended_client_version: None,
            min_client_version: None,
            release_dir: None,
        }
    }
}

pub struct ServerState {
    pub ca: Arc<dyn CertificateAuthority>,
    /// Additional trusted client CAs (PEM) for BYO-PKI / Corporate / Smartcard mTLS.
    pub extra_trusted_client_cas_pem: Vec<String>,
    /// Whether BYO-PKI / external CA client certs (e.g. corporate smartcards) satisfy `device_hardware_backed`.
    pub external_mtls_hardware_backed: bool,
    /// When true, `device_hardware_backed` is only granted after cryptographic attestation verification.
    pub require_verified_attestation: bool,
    /// Trusted Hardware Attestation Root CAs (PEM) for TPM 2.0 / YubiKey / Secure Enclave verification.
    pub trusted_attestation_cas_pem: Vec<String>,
    pub oidc: OidcVerifier,
    pub sessions: Arc<dyn SessionStore>,
    pub policy: RwLock<PolicyEngine>,
    pub policy_src: RwLock<String>,
    pub policy_file: Option<PathBuf>,
    pub chunks: Arc<dyn ChunkStore>,
    pub metadata: Arc<dyn MetadataStore>,
    pub directory: Arc<dyn IdentityDirectory>,
    pub audit: AuditLog,
    pub keystore: RwLock<SealedKeyStore>,
    pub admin_token: Option<String>,
    pub scim_token: Option<String>,
    pub cert_ttl_secs: i64,
    pub metrics: ServerMetrics,
    pub auth_rate_limiter: RateLimiter,
    pub client_updates: ClientUpdatesConfig,
    pub session_client_versions: RwLock<HashMap<Uuid, String>>,
}

impl ServerState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ca: Arc<dyn CertificateAuthority>,
        oidc: OidcVerifier,
        sessions: Arc<dyn SessionStore>,
        policy: PolicyEngine,
        policy_file: Option<PathBuf>,
        chunks: Arc<dyn ChunkStore>,
        metadata: Arc<dyn MetadataStore>,
        directory: Arc<dyn IdentityDirectory>,
        audit: AuditLog,
        keystore: SealedKeyStore,
        admin_token: Option<String>,
        scim_token: Option<String>,
        cert_ttl_secs: i64,
    ) -> Self {
        Self {
            ca,
            extra_trusted_client_cas_pem: Vec::new(),
            external_mtls_hardware_backed: true,
            require_verified_attestation: false,
            trusted_attestation_cas_pem: Vec::new(),
            oidc,
            sessions,
            policy: RwLock::new(policy),
            policy_src: RwLock::new(
                policy_file
                    .as_ref()
                    .and_then(|p| std::fs::read_to_string(p).ok())
                    .unwrap_or_default(),
            ),
            policy_file,
            chunks,
            metadata,
            directory,
            audit,
            keystore: RwLock::new(keystore),
            admin_token,
            scim_token,
            cert_ttl_secs,
            metrics: ServerMetrics::default(),
            auth_rate_limiter: RateLimiter::new(120, 60),
            client_updates: ClientUpdatesConfig::default(),
            session_client_versions: RwLock::new(HashMap::new()),
        }
    }

    pub fn with_client_updates(mut self, cfg: ClientUpdatesConfig) -> Self {
        self.client_updates = cfg;
        self
    }

    pub fn with_trusted_client_cas(mut self, cas_pem: Vec<String>, hardware_backed: bool) -> Self {
        self.extra_trusted_client_cas_pem = cas_pem;
        self.external_mtls_hardware_backed = hardware_backed;
        self
    }

    pub fn with_hardware_attestation(
        mut self,
        require_verified: bool,
        trusted_attestation_cas_pem: Vec<String>,
    ) -> Self {
        self.require_verified_attestation = require_verified;
        self.trusted_attestation_cas_pem = trusted_attestation_cas_pem;
        self
    }

    pub fn with_auth_rate_limit(mut self, max_requests: usize, window_secs: u64) -> Self {
        self.auth_rate_limiter = RateLimiter::new(max_requests, window_secs);
        self
    }

    /// Registers a share in metadata and ensures a persisted 256-bit share KEK exists.
    pub fn register_share(
        &self,
        name: &str,
        default_classification: Classification,
        default_compartment: &str,
    ) -> Result<u32> {
        self.metadata
            .create_share(name, default_classification, default_compartment)?;
        let mut ks = self.keystore.write().expect("keystore lock poisoned");
        Ok(ks.ensure_share_kek(name)?)
    }

    /// Rotates a share's KEK to `version + 1` in the sealed keystore without downtime.
    pub fn rotate_share_kek(&self, share: &str) -> Result<u32> {
        // Ensure share exists in metadata first
        let _ = self.metadata.get_share(share)?;
        let mut ks = self.keystore.write().expect("keystore lock poisoned");
        Ok(ks.rotate_share_kek(share)?)
    }

    /// Atomically hot-reloads the Cedar policy set without dropping active QUIC connections.
    pub fn reload_policy(&self, cedar_src: &str) -> Result<()> {
        let new_engine = PolicyEngine::from_cedar_src(cedar_src)?;
        let mut guard = self.policy.write().expect("policy lock poisoned");
        *guard = new_engine;
        *self.policy_src.write().expect("policy_src lock poisoned") = cedar_src.to_string();
        Ok(())
    }

    /// Runs safe garbage collection of unreferenced encrypted chunks while preserving
    /// every chunk referenced by active files OR immutable historical versions.
    pub async fn run_gc(&self) -> Result<GcReport> {
        let referenced = self.metadata.all_referenced_chunk_hashes()?;
        let all_hashes = self.chunks.list_all_hashes().await?;
        let scanned_chunks = all_hashes.len();
        let mut deleted_chunks = 0usize;
        let mut retained_chunks = 0usize;

        for hash in all_hashes {
            if referenced.contains(&hash) {
                retained_chunks += 1;
            } else if self.chunks.delete_chunk(&hash).await? {
                deleted_chunks += 1;
            }
        }
        Ok(GcReport {
            scanned_chunks,
            retained_chunks,
            deleted_chunks,
        })
    }

    /// Builds a QUIC server configuration enforcing mandatory mTLS against `self.ca`.
    pub fn build_quic_server_config(
        &self,
        dns_names: &[String],
        ip_addrs: &[IpAddr],
    ) -> Result<quinn::ServerConfig> {
        let server_pair = self.ca.issue_server_cert(dns_names, ip_addrs, 365)?;
        let cert_chain = parse_certs_pem(&server_pair.cert_pem)?;
        let private_key = parse_private_key_pem(&server_pair.key_pem)?;

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(self.ca.ca_cert_der()))?;
        for extra_pem in &self.extra_trusted_client_cas_pem {
            for cert in parse_certs_pem(extra_pem)? {
                roots.add(cert)?;
            }
        }

        #[allow(deprecated)]
        // ring used for fast portable builds; aws-lc-rs (PQ) is a drop-in feature swap
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(|e| anyhow!("failed to build mTLS client verifier: {e}"))?;

        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(cert_chain, private_key)?;

        tls_cfg.alpn_protocols = vec![ALPN_BASTIONFS_V1.to_vec()];

        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)?;
        Ok(quinn::ServerConfig::with_crypto(Arc::new(quic_crypto)))
    }

    /// Builds a native HTTPS `rustls::ServerConfig` for the Auth/Admin/SCIM HTTP API,
    /// signed by `self.ca` (ideal for standalone & air-gapped deployments).
    pub fn build_https_server_config(
        &self,
        dns_names: &[String],
        ip_addrs: &[IpAddr],
    ) -> Result<Arc<rustls::ServerConfig>> {
        let server_pair = self.ca.issue_server_cert(dns_names, ip_addrs, 365)?;
        let cert_chain = parse_certs_pem(&server_pair.cert_pem)?;
        let private_key = parse_private_key_pem(&server_pair.key_pem)?;

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)?;
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(tls_cfg))
    }

    fn verify_bearer_token(
        expected: Option<&str>,
        headers: &HeaderMap,
        label: &str,
    ) -> Result<(), (StatusCode, String)> {
        let Some(expected) = expected else {
            return Err((
                StatusCode::UNAUTHORIZED,
                format!("{label} API disabled (no token configured)"),
            ));
        };
        let auth = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .ok_or_else(|| {
                (
                    StatusCode::UNAUTHORIZED,
                    format!("missing Bearer {label} token"),
                )
            })?;

        // Constant-time comparison of SHA-256 digests
        let a = Sha256::digest(expected.as_bytes());
        let b = Sha256::digest(auth.as_bytes());
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err((StatusCode::UNAUTHORIZED, format!("invalid {label} token")))
        }
    }

    fn verify_admin_bearer(&self, headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
        Self::verify_bearer_token(self.admin_token.as_deref(), headers, "admin")
    }

    pub(crate) fn verify_scim_bearer(
        &self,
        headers: &HeaderMap,
    ) -> Result<(), (StatusCode, String)> {
        Self::verify_bearer_token(self.scim_token.as_deref(), headers, "scim")
    }

    /// Overlays live SCIM-provisioned `active`, `groups`, `clearance`, and `compartments`
    /// onto an active session so IdP changes take effect immediately without waiting for re-login.
    pub fn resolve_effective_session(
        &self,
        session: &ActiveSession,
    ) -> Result<ActiveSession, ProtoError> {
        let dir_user = self
            .directory
            .resolve_effective_identity(&session.subject)
            .map_err(|e| ProtoError::Internal(e.to_string()))?;

        match dir_user {
            Some(u) => {
                if !u.active {
                    return Err(ProtoError::SessionInvalid(session.session_id));
                }
                let mut effective = session.clone();
                effective.groups = u.groups;
                effective.clearance = u.clearance;
                effective.compartments = u.compartments;
                Ok(effective)
            }
            None => Ok(session.clone()),
        }
    }

    fn principal_from_session(session: &ActiveSession) -> PrincipalAttrs {
        PrincipalAttrs {
            subject: session.subject.clone(),
            groups: session.groups.clone(),
            clearance: session.clearance,
            compartments: session.compartments.clone(),
        }
    }

    fn ctx_from_session(session: &ActiveSession) -> EvalContext {
        EvalContext {
            device_hardware_backed: session.device_hardware_backed,
            session_id: session.session_id.to_string(),
        }
    }

    fn check_policy_and_audit(
        &self,
        session: &ActiveSession,
        action: &str,
        resource: &ResourceAttrs,
    ) -> Result<(), ProtoError> {
        let principal = Self::principal_from_session(session);
        let ctx = Self::ctx_from_session(session);

        let allowed = {
            let engine = self.policy.read().expect("policy lock poisoned");
            engine
                .is_allowed(&principal, action, resource, &ctx)
                .map_err(|e| ProtoError::Internal(e.to_string()))?
        };

        // Every access decision is recorded in the tamper-evident hash-chained audit log.
        if let Err(e) = self.audit.append(&AuditEvent {
            timestamp: Utc::now(),
            subject: session.subject.clone(),
            session_id: session.session_id.to_string(),
            device_id: session.device_id.clone(),
            share: resource.share.clone(),
            path: resource.path.clone(),
            action: action.to_string(),
            allowed,
        }) {
            return Err(ProtoError::Internal(format!("audit log failure: {e}")));
        }

        if allowed {
            self.metrics.policy_allow.fetch_add(1, Ordering::Relaxed);
            Ok(())
        } else {
            self.metrics.policy_deny.fetch_add(1, Ordering::Relaxed);
            Err(ProtoError::AccessDenied(format!(
                "policy denied '{action}' on {}:{}",
                resource.share, resource.path
            )))
        }
    }

    fn map_storage_err(err: StorageError) -> ProtoError {
        match err {
            StorageError::NotFound(m) => ProtoError::NotFound(m),
            StorageError::AlreadyExists(m) => ProtoError::AlreadyExists(m),
            StorageError::InvalidPath(m) => ProtoError::InvalidPath(m),
            other => ProtoError::Internal(other.to_string()),
        }
    }

    fn resource_for_existing_or_share(
        &self,
        share: &str,
        path: &str,
    ) -> Result<ResourceAttrs, ProtoError> {
        if let Ok(attr) = self.metadata.stat(share, path) {
            return Ok(ResourceAttrs {
                share: attr.share,
                path: attr.path,
                classification: attr.classification.as_i64(),
                compartment: attr.compartment,
            });
        }
        let share_info = self
            .metadata
            .get_share(share)
            .map_err(Self::map_storage_err)?;
        let norm = bastion_storage::normalize_path(path).map_err(Self::map_storage_err)?;
        Ok(ResourceAttrs {
            share: share_info.name,
            path: norm,
            classification: share_info.default_classification.as_i64(),
            compartment: share_info.default_compartment,
        })
    }

    async fn decrypt_single_chunk(
        &self,
        share: &str,
        chunk_hash: &str,
    ) -> Result<Vec<u8>, ProtoError> {
        let encrypted = self
            .chunks
            .get_chunk(chunk_hash)
            .await
            .map_err(Self::map_storage_err)?;
        let ks = self.keystore.read().expect("keystore lock poisoned");
        let kek = ks.get_kek(share, encrypted.key_version).ok_or_else(|| {
            ProtoError::Internal(format!(
                "missing KEK v{} for share '{share}'",
                encrypted.key_version
            ))
        })?;
        EnvelopeCipher::decrypt_chunk(kek, share, &encrypted)
            .map_err(|e| ProtoError::Internal(e.to_string()))
    }

    async fn encrypt_and_store_chunk(
        &self,
        share: &str,
        plaintext: &[u8],
    ) -> Result<String, ProtoError> {
        let encrypted = {
            let ks = self.keystore.read().expect("keystore lock poisoned");
            let kek = ks
                .latest_kek(share)
                .ok_or_else(|| ProtoError::Internal(format!("missing KEK for share '{share}'")))?;
            EnvelopeCipher::encrypt_chunk(kek, share, plaintext)
                .map_err(|e| ProtoError::Internal(e.to_string()))?
        };
        self.chunks
            .put_chunk(&encrypted)
            .await
            .map_err(Self::map_storage_err)
    }

    /// Chunk-range read: only fetches and AES-256-GCM decrypts the 1 MiB chunk(s)
    /// overlapping `[offset .. offset + len]`. Full authentication tag verification is preserved.
    async fn read_range_plaintext(
        &self,
        share: &str,
        chunks: &[ChunkRef],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ProtoError> {
        let total_len: u64 = chunks
            .iter()
            .map(|c| c.offset + c.plaintext_len as u64)
            .max()
            .unwrap_or(0);
        let start = offset.min(total_len);
        let end = if len == 0 {
            total_len
        } else {
            start.saturating_add(len as u64).min(total_len)
        };
        if start >= end {
            return Ok(Vec::new());
        }

        let mut out = Vec::with_capacity((end - start) as usize);
        for cref in chunks {
            let chunk_start = cref.offset;
            let chunk_end = chunk_start + cref.plaintext_len as u64;
            if chunk_end <= start || chunk_start >= end {
                continue;
            }
            let plain = self.decrypt_single_chunk(share, &cref.chunk_hash).await?;
            let rel_start = start.saturating_sub(chunk_start) as usize;
            let rel_end = (end.min(chunk_end) - chunk_start) as usize;
            out.extend_from_slice(&plain[rel_start..rel_end.min(plain.len())]);
        }
        Ok(out)
    }

    /// Processes a single authenticated `FsRequest`.
    pub async fn handle_fs_request(&self, session: &ActiveSession, req: FsRequest) -> FsResponse {
        self.metrics.fs_requests.fetch_add(1, Ordering::Relaxed);
        match req {
            FsRequest::WhoAmI => FsResponse::Identity {
                subject: session.subject.clone(),
                session_id: session.session_id,
                groups: session.groups.clone(),
                clearance: session.clearance,
                compartments: session.compartments.clone(),
                device_hardware_backed: session.device_hardware_backed,
            },
            FsRequest::ListShares => {
                let shares = match self.metadata.list_shares() {
                    Ok(s) => s,
                    Err(e) => return FsResponse::Error(Self::map_storage_err(e)),
                };
                let principal = Self::principal_from_session(session);
                let ctx = Self::ctx_from_session(session);
                let engine = self.policy.read().expect("policy lock poisoned");
                let visible = shares
                    .into_iter()
                    .filter(|sh| {
                        let res = ResourceAttrs {
                            share: sh.name.clone(),
                            path: "/".into(),
                            classification: sh.default_classification.as_i64(),
                            compartment: sh.default_compartment.clone(),
                        };
                        engine
                            .is_allowed(&principal, "list", &res, &ctx)
                            .unwrap_or(false)
                    })
                    .map(|sh| sh.name)
                    .collect();
                FsResponse::Shares(visible)
            }
            FsRequest::Stat { share, path } => {
                let resource = match self.resource_for_existing_or_share(&share, &path) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "list", &resource) {
                    return FsResponse::Error(e);
                }
                match self.metadata.stat(&share, &path) {
                    Ok(attr) => FsResponse::Attr(attr),
                    Err(e) => FsResponse::Error(Self::map_storage_err(e)),
                }
            }
            FsRequest::ReadDir { share, path } => {
                let resource = match self.resource_for_existing_or_share(&share, &path) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "list", &resource) {
                    return FsResponse::Error(e);
                }
                match self.metadata.readdir(&share, &path) {
                    Ok(entries) => FsResponse::DirEntries(entries),
                    Err(e) => FsResponse::Error(Self::map_storage_err(e)),
                }
            }
            FsRequest::Mkdir { share, path } => {
                let resource = match self.resource_for_existing_or_share(&share, &path) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "write", &resource) {
                    return FsResponse::Error(e);
                }
                match self.metadata.mkdir(&share, &path) {
                    Ok(attr) => FsResponse::Attr(attr),
                    Err(e) => FsResponse::Error(Self::map_storage_err(e)),
                }
            }
            FsRequest::Read {
                share,
                path,
                offset,
                len,
            } => {
                let resource = match self.resource_for_existing_or_share(&share, &path) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "read", &resource) {
                    return FsResponse::Error(e);
                }
                let (_attr, chunks) = match self.metadata.get_file_chunks(&share, &path) {
                    Ok(v) => v,
                    Err(e) => return FsResponse::Error(Self::map_storage_err(e)),
                };
                let slice = match self
                    .read_range_plaintext(&share, &chunks, offset, len)
                    .await
                {
                    Ok(p) => p,
                    Err(e) => return FsResponse::Error(e),
                };
                self.metrics
                    .bytes_read
                    .fetch_add(slice.len() as u64, Ordering::Relaxed);
                FsResponse::Data(slice)
            }
            FsRequest::Write {
                share,
                path,
                offset,
                data,
                truncate,
            } => {
                let resource = match self.resource_for_existing_or_share(&share, &path) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "write", &resource) {
                    return FsResponse::Error(e);
                }

                // Load existing chunks whenever patching in-place (`!truncate`), including partial writes at `offset == 0`.
                let (existing_chunks, existing_len) = if !truncate {
                    match self.metadata.get_file_chunks(&share, &path) {
                        Ok((attr, chunks)) => (chunks, attr.size),
                        Err(StorageError::NotFound(_)) => (Vec::new(), 0),
                        Err(e) => return FsResponse::Error(Self::map_storage_err(e)),
                    }
                } else {
                    (Vec::new(), 0)
                };

                let write_start = offset;
                let write_end = write_start + data.len() as u64;
                let new_total_size = if truncate {
                    write_end
                } else {
                    existing_len.max(write_end)
                };

                // Enforce per-share storage quota when configured (`quota_bytes > 0`).
                if let Ok(share_info) = self.metadata.get_share(&share)
                    && share_info.quota_bytes > 0
                {
                    let current_usage = self.metadata.share_usage_bytes(&share).unwrap_or(0);
                    let existing_file_size = self
                        .metadata
                        .stat(&share, &path)
                        .map(|a| a.size)
                        .unwrap_or(0);
                    let projected = current_usage
                        .saturating_sub(existing_file_size)
                        .saturating_add(new_total_size);
                    if projected > share_info.quota_bytes {
                        return FsResponse::Error(ProtoError::QuotaExceeded(format!(
                            "share '{share}' quota {} bytes exceeded (projected {} bytes)",
                            share_info.quota_bytes, projected
                        )));
                    }
                }

                // Chunk-level Copy-on-Write:
                // - Unmodified 1 MiB chunks are reused directly by their immutable `ChunkRef`.
                // - Only overlapping 1 MiB chunks are decrypted/patched and re-encrypted with a fresh DEK + nonce.
                let chunk_sz = CHUNK_SIZE as u64;
                let num_chunks = new_total_size.div_ceil(chunk_sz);
                let mut chunk_refs = Vec::with_capacity(num_chunks as usize);

                for idx in 0..num_chunks {
                    let c_start = idx * chunk_sz;
                    let c_end = ((idx + 1) * chunk_sz).min(new_total_size);
                    let c_len = (c_end - c_start) as usize;
                    let existing_ref = existing_chunks.iter().find(|c| c.offset == c_start);

                    let overlaps_write = write_start < c_end && write_end > c_start;
                    if !overlaps_write
                        && let Some(cref) = existing_ref
                        && cref.plaintext_len as usize == c_len
                    {
                        chunk_refs.push(cref.clone());
                        continue;
                    }

                    // Build the new chunk plaintext (start from existing chunk or zeros)
                    let mut chunk_buf = if let Some(cref) = existing_ref {
                        let mut old =
                            match self.decrypt_single_chunk(&share, &cref.chunk_hash).await {
                                Ok(p) => p,
                                Err(e) => return FsResponse::Error(e),
                            };
                        old.resize(c_len, 0);
                        old
                    } else {
                        vec![0u8; c_len]
                    };

                    if overlaps_write {
                        let copy_start = write_start.max(c_start);
                        let copy_end = write_end.min(c_end);
                        let dst_start = (copy_start - c_start) as usize;
                        let src_start = (copy_start - write_start) as usize;
                        let copy_len = (copy_end - copy_start) as usize;
                        chunk_buf[dst_start..dst_start + copy_len]
                            .copy_from_slice(&data[src_start..src_start + copy_len]);
                    }

                    let hash = match self.encrypt_and_store_chunk(&share, &chunk_buf).await {
                        Ok(h) => h,
                        Err(e) => return FsResponse::Error(e),
                    };
                    chunk_refs.push(ChunkRef {
                        chunk_hash: hash,
                        offset: c_start,
                        plaintext_len: c_len as u32,
                    });
                }

                match self
                    .metadata
                    .put_file_chunks(&share, &path, new_total_size, &chunk_refs)
                {
                    Ok(attr) => {
                        self.metrics
                            .bytes_written
                            .fetch_add(data.len() as u64, Ordering::Relaxed);
                        FsResponse::Written {
                            bytes: data.len() as u64,
                            new_version: attr.version,
                        }
                    }
                    Err(e) => FsResponse::Error(Self::map_storage_err(e)),
                }
            }
            FsRequest::Rename { share, from, to } => {
                let resource = match self.resource_for_existing_or_share(&share, &from) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "write", &resource) {
                    return FsResponse::Error(e);
                }
                match self.metadata.rename(&share, &from, &to) {
                    Ok(()) => FsResponse::Ok,
                    Err(e) => FsResponse::Error(Self::map_storage_err(e)),
                }
            }
            FsRequest::Delete { share, path } => {
                let resource = match self.resource_for_existing_or_share(&share, &path) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "delete", &resource) {
                    return FsResponse::Error(e);
                }
                match self.metadata.delete(&share, &path) {
                    Ok(()) => FsResponse::Ok,
                    Err(e) => FsResponse::Error(Self::map_storage_err(e)),
                }
            }
            FsRequest::ListVersions { share, path } => {
                let resource = match self.resource_for_existing_or_share(&share, &path) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "read", &resource) {
                    return FsResponse::Error(e);
                }
                match self.metadata.list_versions(&share, &path) {
                    Ok(versions) => FsResponse::Versions(versions),
                    Err(e) => FsResponse::Error(Self::map_storage_err(e)),
                }
            }
            FsRequest::ReadVersion {
                share,
                path,
                version,
                offset,
                len,
            } => {
                let resource = match self.resource_for_existing_or_share(&share, &path) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "read", &resource) {
                    return FsResponse::Error(e);
                }
                let (_attr, chunks) = match self.metadata.get_version_chunks(&share, &path, version)
                {
                    Ok(v) => v,
                    Err(e) => return FsResponse::Error(Self::map_storage_err(e)),
                };
                let slice = match self
                    .read_range_plaintext(&share, &chunks, offset, len)
                    .await
                {
                    Ok(p) => p,
                    Err(e) => return FsResponse::Error(e),
                };
                self.metrics
                    .bytes_read
                    .fetch_add(slice.len() as u64, Ordering::Relaxed);
                FsResponse::Data(slice)
            }
            FsRequest::RestoreVersion {
                share,
                path,
                version,
            } => {
                let resource = match self.resource_for_existing_or_share(&share, &path) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "write", &resource) {
                    return FsResponse::Error(e);
                }
                match self.metadata.restore_version(&share, &path, version) {
                    Ok(attr) => FsResponse::Attr(attr),
                    Err(e) => FsResponse::Error(Self::map_storage_err(e)),
                }
            }
            FsRequest::SetLabel {
                share,
                path,
                classification,
                compartment,
            } => {
                let resource = match self.resource_for_existing_or_share(&share, &path) {
                    Ok(r) => r,
                    Err(e) => return FsResponse::Error(e),
                };
                if let Err(e) = self.check_policy_and_audit(session, "write", &resource) {
                    return FsResponse::Error(e);
                }
                match self
                    .metadata
                    .set_label(&share, &path, classification, &compartment)
                {
                    Ok(attr) => FsResponse::Attr(attr),
                    Err(e) => FsResponse::Error(Self::map_storage_err(e)),
                }
            }
            FsRequest::ServerVersion => FsResponse::VersionInfo {
                server_version: env!("CARGO_PKG_VERSION").to_string(),
                min_client_version: self.client_updates.min_client_version.clone(),
                recommended_client_version: self.client_updates.recommended_client_version.clone(),
                update_mode: self.client_updates.mode.clone(),
            },
        }
    }
}

/// Starts the QUIC/mTLS accept loop on a bound `quinn::Endpoint`.
pub async fn serve_quic(state: Arc<ServerState>, endpoint: Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        let state = state.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    warn!(error = %e, "QUIC handshake failed (mTLS rejected or transport error)");
                    return;
                }
            };

            let peer_identity = match extract_peer_identity(&conn) {
                Ok(id) => id,
                Err(e) => {
                    warn!(error = %e, "Rejected QUIC peer without valid client certificate identity");
                    conn.close(1u32.into(), b"invalid client certificate");
                    return;
                }
            };

            state
                .metrics
                .quic_connections
                .fetch_add(1, Ordering::Relaxed);
            info!(?peer_identity, remote = %conn.remote_address(), "Accepted mTLS QUIC connection");

            loop {
                let (mut send, mut recv) = match conn.accept_bi().await {
                    Ok(streams) => streams,
                    Err(_) => break,
                };
                let state = state.clone();
                let peer_identity = peer_identity.clone();
                tokio::spawn(async move {
                    let req: FsRequest = match read_fs_request(&mut recv).await {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = write_fs_response(&mut send, &FsResponse::Error(e)).await;
                            let _ = send.finish();
                            return;
                        }
                    };

                    // Re-validate session AND live SCIM directory state on EVERY request.
                    let resp = match &peer_identity {
                        PeerCertIdentity::SessionBound(session_id) => {
                            match state.sessions.validate(*session_id) {
                                Some(active_session) => {
                                    match state.resolve_effective_session(&active_session) {
                                        Ok(effective) => {
                                            state.handle_fs_request(&effective, req).await
                                        }
                                        Err(e) => FsResponse::Error(e),
                                    }
                                }
                                None => FsResponse::Error(ProtoError::SessionInvalid(*session_id)),
                            }
                        }
                        PeerCertIdentity::ExternalSubject { subject } => {
                            // BYO-PKI / Corporate Smartcard mTLS: resolve live identity from SCIM DirectoryStore.
                            match state.directory.resolve_effective_identity(subject) {
                                Ok(Some(dir_user)) if dir_user.active => {
                                    let now = Utc::now();
                                    let ephemeral = ActiveSession {
                                        session_id: Uuid::nil(),
                                        subject: dir_user.user_name,
                                        idp_name: "external-mtls".into(),
                                        groups: dir_user.groups,
                                        clearance: dir_user.clearance,
                                        compartments: dir_user.compartments,
                                        device_id: "external-pki-cert".into(),
                                        device_hardware_backed: state.external_mtls_hardware_backed,
                                        issued_at: now,
                                        expires_at: now + chrono::Duration::seconds(60),
                                        revoked: false,
                                    };
                                    state.handle_fs_request(&ephemeral, req).await
                                }
                                Ok(Some(_inactive)) => {
                                    FsResponse::Error(ProtoError::SessionInvalid(Uuid::nil()))
                                }
                                Ok(None) => FsResponse::Error(ProtoError::AccessDenied(format!(
                                    "external mTLS subject '{subject}' is not provisioned in SCIM directory"
                                ))),
                                Err(e) => FsResponse::Error(ProtoError::Internal(e.to_string())),
                            }
                        }
                    };

                    let _ = write_fs_response(&mut send, &resp).await;
                    let _ = send.finish();
                });
            }
        });
    }
}

fn extract_peer_identity(conn: &quinn::Connection) -> Result<PeerCertIdentity> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| anyhow!("missing peer identity"))?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow!("unexpected peer identity type"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| anyhow!("empty peer certificate chain"))?;
    Ok(extract_peer_identity_from_der(leaf.as_ref())?)
}

const ADMIN_UI_HTML: &str = include_str!("../web/admin.html");

/// Builds the Axum HTTP Auth, Admin, Web-UI & SCIM 2.0 API router.
pub fn build_auth_router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/admin", get(admin_ui_handler))
        .route("/metrics", get(prometheus_metrics_handler))
        .route("/v1/health", get(health_handler))
        .route("/v1/version", get(version_handler))
        .route("/v1/updates/manifest", get(updates_manifest_handler))
        .route(
            "/v1/updates/download/{filename}",
            get(updates_download_handler),
        )
        .route("/v1/auth/exchange", post(auth_exchange_handler))
        .route("/v1/auth/backchannel-logout", post(revoke_handler))
        .route("/v1/admin/overview", get(admin_overview_handler))
        .route("/v1/admin/revoke", post(revoke_handler))
        .route("/v1/admin/rotate-kek", post(rotate_kek_handler))
        .route("/v1/admin/reload-policy", post(reload_policy_handler))
        .route("/v1/admin/sessions", get(list_sessions_handler))
        .route("/v1/admin/audit/verify", get(verify_audit_handler))
        .route("/v1/admin/audit/recent", get(recent_audit_handler))
        .route("/v1/admin/audit/export", get(export_audit_handler))
        .route("/v1/admin/gc", post(gc_handler))
        .with_state(state.clone())
        .merge(scim::scim_router(state))
}

async fn admin_ui_handler() -> (HeaderMap, Html<&'static str>) {
    let mut headers = HeaderMap::new();
    headers.insert(
        "Content-Security-Policy",
        "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
            .parse()
            .unwrap(),
    );
    headers.insert("X-Frame-Options", "DENY".parse().unwrap());
    headers.insert("X-Content-Type-Options", "nosniff".parse().unwrap());
    (headers, Html(ADMIN_UI_HTML))
}

async fn health_handler() -> &'static str {
    "ok"
}

#[derive(Serialize)]
struct VersionStatusResponse {
    server_version: String,
    min_client_version: Option<String>,
    recommended_client_version: Option<String>,
    update_mode: String,
}

async fn version_handler(State(state): State<Arc<ServerState>>) -> Json<VersionStatusResponse> {
    Json(VersionStatusResponse {
        server_version: env!("CARGO_PKG_VERSION").to_string(),
        min_client_version: state.client_updates.min_client_version.clone(),
        recommended_client_version: state.client_updates.recommended_client_version.clone(),
        update_mode: state.client_updates.mode.clone(),
    })
}

async fn updates_manifest_handler(
    State(state): State<Arc<ServerState>>,
) -> Result<Json<ReleaseManifest>, (StatusCode, String)> {
    if !state.client_updates.mode.eq_ignore_ascii_case("builtin") {
        return Err((
            StatusCode::NOT_FOUND,
            "built-in client updates are disabled on this server (update mode is 'mdm')".into(),
        ));
    }
    let dir = state.client_updates.release_dir.as_ref().ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "release_dir is not configured".into(),
        )
    })?;
    let raw = std::fs::read_to_string(dir.join("manifest.json"))
        .map_err(|e| (StatusCode::NOT_FOUND, format!("manifest not found: {e}")))?;
    let manifest: ReleaseManifest = serde_json::from_str(&raw).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("invalid manifest.json: {e}"),
        )
    })?;
    Ok(Json(manifest))
}

async fn updates_download_handler(
    State(state): State<Arc<ServerState>>,
    AxumPath(filename): AxumPath<String>,
) -> Result<Vec<u8>, (StatusCode, String)> {
    if !state.client_updates.mode.eq_ignore_ascii_case("builtin") {
        return Err((
            StatusCode::NOT_FOUND,
            "built-in client updates are disabled on this server (update mode is 'mdm')".into(),
        ));
    }
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
    {
        return Err((StatusCode::BAD_REQUEST, "invalid artifact filename".into()));
    }
    let dir = state.client_updates.release_dir.as_ref().ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "release_dir is not configured".into(),
        )
    })?;
    std::fs::read(dir.join(&filename))
        .map_err(|e| (StatusCode::NOT_FOUND, format!("artifact not found: {e}")))
}

async fn auth_exchange_handler(
    State(state): State<Arc<ServerState>>,
    Json(req): Json<AuthExchangeRequest>,
) -> Result<Json<AuthExchangeResponse>, (StatusCode, String)> {
    if !state.auth_rate_limiter.allow(&req.device_id) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded on /v1/auth/exchange".into(),
        ));
    }

    // Enforce optional minimum client version policy (critical security update governance).
    if let Some(ref min_ver) = state.client_updates.min_client_version {
        let reported = req.client_version.as_deref().unwrap_or("0.0.0");
        if semver_lt(reported, min_ver) {
            return Err((
                StatusCode::UPGRADE_REQUIRED,
                format!(
                    "client version '{reported}' is below minimum required '{min_ver}' (update_mode={})",
                    state.client_updates.mode
                ),
            ));
        }
    }
    let identity = match state
        .oidc
        .verify_id_token(&req.idp_name, &req.id_token)
        .await
    {
        Ok(id) => id,
        Err(e) => {
            state
                .metrics
                .auth_exchange_err
                .fetch_add(1, Ordering::Relaxed);
            return Err((StatusCode::UNAUTHORIZED, e.to_string()));
        }
    };

    // If user is provisioned via SCIM, enforce `active` and overlay live groups/clearance/compartments.
    let (groups, clearance, compartments) = match state
        .directory
        .resolve_effective_identity(&identity.subject)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        Some(dir_user) => {
            if !dir_user.active {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "user '{}' is deactivated in SCIM directory",
                        identity.subject
                    ),
                ));
            }
            (dir_user.groups, dir_user.clearance, dir_user.compartments)
        }
        None => (identity.groups, identity.clearance, identity.compartments),
    };

    // Enforce cryptographic hardware attestation when `require_verified_attestation` is enabled.
    // Prevents clients from spoofing `device_hardware_backed: true` using software keys.
    let verified_hardware_backed = if state.require_verified_attestation {
        match (req.csr_pem.as_deref(), req.hardware_attestation.as_ref()) {
            (Some(csr_pem), Some(att)) => {
                match verify_hardware_attestation(csr_pem, att, &state.trusted_attestation_cas_pem)
                {
                    Ok(()) => true,
                    Err(e) => {
                        warn!(subject = %identity.subject, error = %e, "Hardware attestation failed; downgrading session to software-backed");
                        false
                    }
                }
            }
            _ => false,
        }
    } else {
        req.device_hardware_backed
    };

    let session = state.sessions.create_session(
        identity.subject.clone(),
        identity.idp_name,
        groups,
        clearance,
        compartments,
        req.device_id,
        verified_hardware_backed,
        state.cert_ttl_secs,
    );

    let (client_cert_pem, client_key_pem) = if let Some(ref csr_pem) = req.csr_pem {
        let cert_pem = state
            .ca
            .sign_client_csr(
                csr_pem,
                session.session_id,
                &session.subject,
                state.cert_ttl_secs,
            )
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        (cert_pem, None)
    } else {
        let cert_pair = state
            .ca
            .issue_client_cert(session.session_id, &session.subject, state.cert_ttl_secs)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        (cert_pair.cert_pem, Some(cert_pair.key_pem))
    };

    if let Some(ref ver) = req.client_version {
        state
            .session_client_versions
            .write()
            .expect("client version lock")
            .insert(session.session_id, ver.clone());
    }

    state
        .metrics
        .auth_exchange_ok
        .fetch_add(1, Ordering::Relaxed);

    Ok(Json(AuthExchangeResponse {
        session_id: session.session_id,
        subject: session.subject,
        expires_at: session.expires_at,
        client_cert_pem,
        client_key_pem,
        ca_cert_pem: state.ca.ca_cert_pem().to_string(),
        server_version: env!("CARGO_PKG_VERSION").to_string(),
        recommended_client_version: state.client_updates.recommended_client_version.clone(),
        min_client_version: state.client_updates.min_client_version.clone(),
        update_mode: state.client_updates.mode.clone(),
    }))
}

async fn revoke_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<RevokeRequest>,
) -> Result<Json<RevokeResponse>, (StatusCode, String)> {
    state.verify_admin_bearer(&headers)?;
    let mut revoked_count = 0usize;
    if let Some(sid) = req.session_id
        && state.sessions.revoke_session(sid)
    {
        revoked_count += 1;
    }
    if let Some(ref subject) = req.subject {
        revoked_count += state.sessions.revoke_user(subject);
    }
    Ok(Json(RevokeResponse { revoked_count }))
}

async fn rotate_kek_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<RotateKekRequest>,
) -> Result<Json<RotateKekResponse>, (StatusCode, String)> {
    state.verify_admin_bearer(&headers)?;
    let new_key_version = state
        .rotate_share_kek(&req.share)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    info!(share = %req.share, new_key_version, "Rotated share KEK");
    Ok(Json(RotateKekResponse {
        share: req.share,
        new_key_version,
    }))
}

async fn reload_policy_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<ReloadPolicyRequest>,
) -> Result<&'static str, (StatusCode, String)> {
    state.verify_admin_bearer(&headers)?;
    let src = match req.cedar_src {
        Some(s) => s,
        None => {
            let path = state.policy_file.as_ref().ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "no policy_file configured on server".into(),
                )
            })?;
            std::fs::read_to_string(path)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        }
    };
    state
        .reload_policy(&src)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    info!("Hot-reloaded Cedar policy engine");
    Ok("reloaded")
}

async fn list_sessions_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ActiveSession>>, (StatusCode, String)> {
    state.verify_admin_bearer(&headers)?;
    Ok(Json(state.sessions.list_active_sessions()))
}

async fn verify_audit_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<Json<AuditVerifyResponse>, (StatusCode, String)> {
    state.verify_admin_bearer(&headers)?;
    match state.audit.verify_chain() {
        Ok(verified_entries) => Ok(Json(AuditVerifyResponse {
            verified_entries,
            intact: true,
        })),
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

async fn gc_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<Json<GcReport>, (StatusCode, String)> {
    state.verify_admin_bearer(&headers)?;
    let report = state
        .run_gc()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    info!(?report, "Completed encrypted chunk garbage collection");
    Ok(Json(report))
}

async fn recent_audit_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<AuditEvent>>, (StatusCode, String)> {
    state.verify_admin_bearer(&headers)?;
    let events = state
        .audit
        .recent(100)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(events))
}

#[derive(Debug, Deserialize)]
struct AuditExportQuery {
    #[serde(default)]
    since_id: i64,
    #[serde(default = "default_export_limit")]
    limit: usize,
}

fn default_export_limit() -> usize {
    1000
}

async fn export_audit_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(q): Query<AuditExportQuery>,
) -> Result<(HeaderMap, String), (StatusCode, String)> {
    state.verify_admin_bearer(&headers)?;
    let limit = q.limit.clamp(1, 10_000);
    let ndjson = state
        .audit
        .export_jsonl_since(q.since_id, limit)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        "Content-Type",
        "application/x-ndjson; charset=utf-8".parse().unwrap(),
    );
    Ok((resp_headers, ndjson))
}

async fn prometheus_metrics_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<(HeaderMap, String), (StatusCode, String)> {
    state.verify_admin_bearer(&headers)?;
    let active_sessions = state.sessions.list_active_sessions().len();
    let shares_total = state.metadata.list_shares().map(|v| v.len()).unwrap_or(0);
    let scim_users_total = state
        .directory
        .list_users(None)
        .map(|v| v.len())
        .unwrap_or(0);
    let scim_groups_total = state
        .directory
        .list_groups(None)
        .map(|v| v.len())
        .unwrap_or(0);
    let body = state.metrics.render_prometheus(
        active_sessions,
        shares_total,
        scim_users_total,
        scim_groups_total,
    );
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        "Content-Type",
        "text/plain; version=0.0.4; charset=utf-8".parse().unwrap(),
    );
    Ok((resp_headers, body))
}

async fn admin_overview_handler(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    state.verify_admin_bearer(&headers)?;

    let shares_raw = state
        .metadata
        .list_shares()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let ks = state.keystore.read().expect("keystore lock poisoned");
    let shares: Vec<serde_json::Value> = shares_raw
        .into_iter()
        .map(|s| {
            let kek_version = ks.latest_kek(&s.name).map(|k| k.version()).unwrap_or(0);
            serde_json::json!({
                "name": s.name,
                "classification": format!("{:?}", s.default_classification),
                "compartment": s.default_compartment,
                "kek_version": kek_version
            })
        })
        .collect();
    drop(ks);

    let directory_users = state
        .directory
        .list_users(None)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let directory_groups = state
        .directory
        .list_groups(None)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let active_sessions = state.sessions.list_active_sessions();
    let policy_src = state
        .policy_src
        .read()
        .expect("policy_src lock poisoned")
        .clone();

    let (audit_entries, audit_intact) = match state.audit.verify_chain() {
        Ok(n) => (n, true),
        Err(_) => (0, false),
    };

    Ok(Json(serde_json::json!({
        "shares": shares,
        "directory_users": directory_users,
        "directory_groups": directory_groups,
        "active_sessions": active_sessions,
        "policy_src": policy_src,
        "audit_entries": audit_entries,
        "audit_intact": audit_intact
    })))
}

/// Helper to bind a QUIC endpoint with mandatory mTLS on `addr`.
pub fn bind_quic_endpoint(
    state: &ServerState,
    addr: SocketAddr,
    dns_names: &[String],
) -> Result<Endpoint> {
    let mut ips = vec![addr.ip()];
    if addr.ip().is_unspecified() {
        ips.push(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    }
    let server_cfg = state.build_quic_server_config(dns_names, &ips)?;
    Ok(Endpoint::server(server_cfg, addr)?)
}
