#[cfg(all(target_os = "linux", feature = "fuse"))]
pub mod fuse_linux;
pub mod oidc_login;
pub mod webdav;

use async_trait::async_trait;
use bastion_auth::ActiveSession;
use bastion_crypto::{
    key_provider::ClientKeyProvider,
    pki::{generate_client_csr, parse_certs_pem, parse_private_key_pem},
    release_sign::verify_release_artifact,
};
use bastion_proto::{
    ALPN_BASTIONFS_V1, AuditVerifyResponse, AuthExchangeRequest, AuthExchangeResponse,
    Classification, FileAttr, FileVersion, FsRequest, FsResponse, GcReport, ProtoError,
    ReleaseManifest, ReloadPolicyRequest, RevokeRequest, RevokeResponse, RotateKekRequest,
    RotateKekResponse, read_fs_response, write_fs_request,
};
use chrono::{DateTime, Utc};
use quinn::{Connection, Endpoint};
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("transport error: {0}")]
    Transport(String),
    #[error("tls/pki error: {0}")]
    Tls(String),
    #[error("auth http error: {0}")]
    AuthHttp(String),
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server_addr: String,
    pub idp_name: String,
    pub require_hardware_key: bool,
}

/// Persisted client session containing the short-lived mTLS certificate + key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    pub server_quic: String,
    pub server_name: String,
    pub auth_http_url: String,
    pub session_id: Uuid,
    pub subject: String,
    pub expires_at: DateTime<Utc>,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub ca_cert_pem: String,
}

impl StoredSession {
    pub fn save_to(&self, path: &Path) -> Result<(), ClientError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec_pretty(self)?;
        std::fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    pub fn load_from(path: &Path) -> Result<Self, ClientError> {
        let data = std::fs::read(path)?;
        Ok(serde_json::from_slice(&data)?)
    }
}

/// Builds a `reqwest::Client` optionally trusting a custom Root CA PEM (for native HTTPS with `InternalCa`).
pub fn build_http_client(ca_cert_pem: Option<&str>) -> Result<reqwest::Client, ClientError> {
    let mut builder = reqwest::Client::builder();
    if let Some(pem) = ca_cert_pem {
        let cert = reqwest::Certificate::from_pem(pem.as_bytes())
            .map_err(|e| ClientError::Tls(e.to_string()))?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

/// Exchanges an OIDC ID token for a short-lived mTLS client certificate via the server Auth API.
pub async fn exchange_oidc_token(
    auth_http_url: &str,
    req: &AuthExchangeRequest,
) -> Result<AuthExchangeResponse, ClientError> {
    exchange_oidc_token_with_ca(auth_http_url, None, req).await
}

/// Exchanges an OIDC ID token using a custom CA certificate for HTTPS verification.
pub async fn exchange_oidc_token_with_ca(
    auth_http_url: &str,
    ca_cert_pem: Option<&str>,
    req: &AuthExchangeRequest,
) -> Result<AuthExchangeResponse, ClientError> {
    let url = format!("{}/v1/auth/exchange", auth_http_url.trim_end_matches('/'));
    let http = build_http_client(ca_cert_pem)?;
    let resp = http
        .post(&url)
        .json(req)
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }

    resp.json::<AuthExchangeResponse>()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

/// Recommended Zero Trust exchange: generates the client ECDSA P-256 keypair and PKCS#10 CSR locally
/// so the private key NEVER leaves the client device. Returns `(AuthExchangeResponse, local_private_key_pem)`.
pub async fn exchange_oidc_token_with_csr(
    auth_http_url: &str,
    ca_cert_pem: Option<&str>,
    idp_name: String,
    id_token: String,
    device_id: String,
    device_hardware_backed: bool,
) -> Result<(AuthExchangeResponse, String), ClientError> {
    let (csr_pem, client_key_pem) =
        generate_client_csr("bastionfs-client").map_err(|e| ClientError::Tls(e.to_string()))?;
    let resp = exchange_oidc_token_with_ca(
        auth_http_url,
        ca_cert_pem,
        &AuthExchangeRequest {
            idp_name,
            id_token,
            device_id,
            device_hardware_backed,
            csr_pem: Some(csr_pem),
            hardware_attestation: None,
            client_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        },
    )
    .await?;
    Ok((resp, client_key_pem))
}

/// Pluggable key-provider exchange: generates the CSR and optional cryptographic hardware attestation
/// via `provider` (e.g. `AttestedHardwareKeyProvider` or `SoftwareKeyProvider`).
pub async fn exchange_oidc_token_with_provider(
    auth_http_url: &str,
    ca_cert_pem: Option<&str>,
    provider: &dyn ClientKeyProvider,
    idp_name: String,
    id_token: String,
    device_id: String,
) -> Result<(AuthExchangeResponse, String), ClientError> {
    let material = provider
        .generate_csr_and_attest("bastionfs-client")
        .map_err(|e| ClientError::Tls(e.to_string()))?;
    let resp = exchange_oidc_token_with_ca(
        auth_http_url,
        ca_cert_pem,
        &AuthExchangeRequest {
            idp_name,
            id_token,
            device_id,
            device_hardware_backed: provider.is_hardware_backed(),
            csr_pem: Some(material.csr_pem),
            hardware_attestation: material.hardware_attestation,
            client_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        },
    )
    .await?;
    Ok((resp, material.private_key_pem))
}

/// Version & update governance status reported by `GET /v1/version`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerVersionStatus {
    pub server_version: String,
    pub min_client_version: Option<String>,
    pub recommended_client_version: Option<String>,
    pub update_mode: String,
}

/// Returns the canonical release target identifier for the current OS + CPU architecture.
pub fn current_platform_target() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    format!("{os}-{}", std::env::consts::ARCH)
}

/// Fetches `GET /v1/version` from `bastion-server` (supports HTTPS pinned to `ca_cert_pem`).
pub async fn fetch_server_version(
    auth_http_url: &str,
    ca_cert_pem: Option<&str>,
) -> Result<ServerVersionStatus, ClientError> {
    let url = format!("{}/v1/version", auth_http_url.trim_end_matches('/'));
    let http = build_http_client(ca_cert_pem)?;
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }
    resp.json::<ServerVersionStatus>()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

/// Fetches `GET /v1/updates/manifest` when the server has `client_updates.mode = "builtin"`.
pub async fn fetch_release_manifest(
    auth_http_url: &str,
    ca_cert_pem: Option<&str>,
) -> Result<ReleaseManifest, ClientError> {
    let url = format!(
        "{}/v1/updates/manifest",
        auth_http_url.trim_end_matches('/')
    );
    let http = build_http_client(ca_cert_pem)?;
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }
    resp.json::<ReleaseManifest>()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

/// Downloads a release binary from `bastion-server` and verifies BOTH its SHA-256 digest
/// AND its offline Ed25519 signature against `release_pubkey_hex` BEFORE returning bytes.
pub async fn download_verified_release(
    auth_http_url: &str,
    ca_cert_pem: Option<&str>,
    target: &str,
    release_pubkey_hex: &str,
) -> Result<(String, Vec<u8>), ClientError> {
    let manifest = fetch_release_manifest(auth_http_url, ca_cert_pem).await?;
    let artifact = manifest.artifacts.get(target).ok_or_else(|| {
        ClientError::AuthHttp(format!(
            "release manifest v{} has no artifact for target '{target}'",
            manifest.version
        ))
    })?;
    let url = format!(
        "{}/v1/updates/download/{}",
        auth_http_url.trim_end_matches('/'),
        artifact.filename
    );
    let http = build_http_client(ca_cert_pem)?;
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?
        .to_vec();

    verify_release_artifact(
        release_pubkey_hex,
        &manifest.version,
        target,
        &bytes,
        &artifact.sha256_hex,
        &artifact.signature_hex,
    )
    .map_err(|e| ClientError::Tls(format!("release signature verification failed: {e}")))?;

    Ok((manifest.version, bytes))
}

/// Calls the server's Admin Revocation API to immediately revoke a session or user.
pub async fn revoke_via_admin(
    auth_http_url: &str,
    admin_token: &str,
    req: &RevokeRequest,
) -> Result<RevokeResponse, ClientError> {
    let url = format!("{}/v1/admin/revoke", auth_http_url.trim_end_matches('/'));
    let http = reqwest::Client::new();
    let resp = http
        .post(&url)
        .bearer_auth(admin_token)
        .json(req)
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }

    resp.json::<RevokeResponse>()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

/// Calls `POST /v1/admin/rotate-kek` to rotate a share's KEK to `version + 1` online.
pub async fn rotate_kek_via_admin(
    auth_http_url: &str,
    admin_token: &str,
    share: &str,
) -> Result<RotateKekResponse, ClientError> {
    let url = format!(
        "{}/v1/admin/rotate-kek",
        auth_http_url.trim_end_matches('/')
    );
    let http = reqwest::Client::new();
    let resp = http
        .post(&url)
        .bearer_auth(admin_token)
        .json(&RotateKekRequest {
            share: share.to_string(),
        })
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }

    resp.json::<RotateKekResponse>()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

/// Calls `POST /v1/admin/reload-policy` to hot-reload Cedar policies without downtime.
pub async fn reload_policy_via_admin(
    auth_http_url: &str,
    admin_token: &str,
    cedar_src: Option<String>,
) -> Result<(), ClientError> {
    let url = format!(
        "{}/v1/admin/reload-policy",
        auth_http_url.trim_end_matches('/')
    );
    let http = reqwest::Client::new();
    let resp = http
        .post(&url)
        .bearer_auth(admin_token)
        .json(&ReloadPolicyRequest { cedar_src })
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }
    Ok(())
}

/// Calls `GET /v1/admin/sessions` to list currently active sessions.
pub async fn list_sessions_via_admin(
    auth_http_url: &str,
    admin_token: &str,
) -> Result<Vec<ActiveSession>, ClientError> {
    let url = format!("{}/v1/admin/sessions", auth_http_url.trim_end_matches('/'));
    let http = reqwest::Client::new();
    let resp = http
        .get(&url)
        .bearer_auth(admin_token)
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }

    resp.json::<Vec<ActiveSession>>()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

/// Calls `GET /v1/admin/audit/verify` to verify the server's tamper-evident audit chain remotely.
pub async fn verify_audit_via_admin(
    auth_http_url: &str,
    admin_token: &str,
) -> Result<AuditVerifyResponse, ClientError> {
    let url = format!(
        "{}/v1/admin/audit/verify",
        auth_http_url.trim_end_matches('/')
    );
    let http = reqwest::Client::new();
    let resp = http
        .get(&url)
        .bearer_auth(admin_token)
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }

    resp.json::<AuditVerifyResponse>()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

/// Calls `POST /v1/admin/gc` to purge orphaned encrypted chunks while preserving live & historical versions.
pub async fn run_gc_via_admin(
    auth_http_url: &str,
    admin_token: &str,
) -> Result<GcReport, ClientError> {
    let url = format!("{}/v1/admin/gc", auth_http_url.trim_end_matches('/'));
    let http = reqwest::Client::new();
    let resp = http
        .post(&url)
        .bearer_auth(admin_token)
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }

    resp.json::<GcReport>()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

/// Calls `GET /v1/admin/audit/export?since_id=<N>&limit=<M>` to export NDJSON audit logs for SIEM ingestion.
pub async fn export_audit_via_admin(
    auth_http_url: &str,
    admin_token: &str,
    since_id: i64,
    limit: usize,
) -> Result<String, ClientError> {
    let url = format!(
        "{}/v1/admin/audit/export?since_id={since_id}&limit={limit}",
        auth_http_url.trim_end_matches('/')
    );
    let http = reqwest::Client::new();
    let resp = http
        .get(&url)
        .bearer_auth(admin_token)
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(ClientError::AuthHttp(format!("HTTP {status}: {body}")));
    }

    resp.text()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

/// Authenticated QUIC/mTLS client for BastionFS with automatic keep-alive and reconnect.
#[derive(Clone)]
pub struct BastionClient {
    endpoint: Endpoint,
    server_addr: SocketAddr,
    server_name: String,
    conn: Arc<tokio::sync::RwLock<Connection>>,
}

impl BastionClient {
    /// Connects to a BastionFS QUIC server using strict mTLS pinned to `ca_cert_pem`.
    pub async fn connect(
        server_addr: SocketAddr,
        server_name: &str,
        ca_cert_pem: &str,
        client_cert_pem: &str,
        client_key_pem: &str,
    ) -> Result<Self, ClientError> {
        let ca_certs = parse_certs_pem(ca_cert_pem).map_err(|e| ClientError::Tls(e.to_string()))?;
        let mut roots = RootCertStore::empty();
        for c in ca_certs {
            roots.add(c).map_err(|e| ClientError::Tls(e.to_string()))?;
        }

        let client_certs =
            parse_certs_pem(client_cert_pem).map_err(|e| ClientError::Tls(e.to_string()))?;
        let client_key =
            parse_private_key_pem(client_key_pem).map_err(|e| ClientError::Tls(e.to_string()))?;

        #[allow(deprecated)]
        // ring used for fast portable builds; aws-lc-rs (PQ) is a drop-in feature swap
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ClientError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| ClientError::Tls(e.to_string()))?;

        tls_cfg.alpn_protocols = vec![ALPN_BASTIONFS_V1.to_vec()];

        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| ClientError::Tls(e.to_string()))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
        if let Ok(idle) = quinn::IdleTimeout::try_from(std::time::Duration::from_secs(120)) {
            transport.max_idle_timeout(Some(idle));
        }
        client_cfg.transport_config(Arc::new(transport));

        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let mut endpoint =
            Endpoint::client(bind_addr).map_err(|e| ClientError::Transport(e.to_string()))?;
        endpoint.set_default_client_config(client_cfg);

        let conn = endpoint
            .connect(server_addr, server_name)
            .map_err(|e| ClientError::Transport(e.to_string()))?
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;

        Ok(Self {
            endpoint,
            server_addr,
            server_name: server_name.to_string(),
            conn: Arc::new(tokio::sync::RwLock::new(conn)),
        })
    }

    pub async fn connect_from_session(session: &StoredSession) -> Result<Self, ClientError> {
        if session.expires_at <= Utc::now() {
            return Err(ClientError::Tls(format!(
                "session expired at {} — run `bastion login` to obtain a fresh mTLS certificate",
                session.expires_at
            )));
        }
        let addr: SocketAddr = session
            .server_quic
            .parse()
            .map_err(|e: std::net::AddrParseError| ClientError::Transport(e.to_string()))?;
        Self::connect(
            addr,
            &session.server_name,
            &session.ca_cert_pem,
            &session.client_cert_pem,
            &session.client_key_pem,
        )
        .await
    }

    async fn open_bi_with_reconnect(
        &self,
    ) -> Result<(quinn::SendStream, quinn::RecvStream), ClientError> {
        let current = self.conn.read().await.clone();
        if let Ok(streams) = current.open_bi().await {
            return Ok(streams);
        }

        // Connection was closed/timed out (e.g. OS sleep/wake or network switch); transparently reconnect.
        let mut guard = self.conn.write().await;
        if let Ok(streams) = guard.open_bi().await {
            return Ok(streams);
        }
        let fresh = self
            .endpoint
            .connect(self.server_addr, &self.server_name)
            .map_err(|e| ClientError::Transport(e.to_string()))?
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        *guard = fresh.clone();
        drop(guard);

        fresh
            .open_bi()
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))
    }

    pub async fn request(&self, req: FsRequest) -> Result<FsResponse, ClientError> {
        let (mut send, mut recv) = self.open_bi_with_reconnect().await?;

        write_fs_request(&mut send, &req).await?;
        send.finish()
            .map_err(|e| ClientError::Transport(e.to_string()))?;

        let resp: FsResponse = read_fs_response(&mut recv).await?;
        Ok(resp)
    }

    /// Streams an arbitrarily large file upload in 4 MiB binary-framed QUIC chunks.
    /// Every chunk is independently authorized and revocation-checked on the server.
    pub async fn write_all(
        &self,
        share: &str,
        path: &str,
        data: &[u8],
    ) -> Result<(u64, u64), ClientError> {
        const STREAM_CHUNK: usize = 4 * 1024 * 1024;
        if data.is_empty() {
            return self.write(share, path, 0, Vec::new()).await;
        }
        let mut offset = 0u64;
        let mut last_ver = 1u64;
        for slice in data.chunks(STREAM_CHUNK) {
            let (_, ver) = self
                .write_with_truncate(share, path, offset, slice.to_vec(), offset == 0)
                .await?;
            offset += slice.len() as u64;
            last_ver = ver;
        }
        Ok((offset, last_ver))
    }

    /// Streams an arbitrarily large file download in 4 MiB binary-framed QUIC chunks.
    /// Every chunk is independently authorized and revocation-checked on the server.
    pub async fn read_all(&self, share: &str, path: &str) -> Result<Vec<u8>, ClientError> {
        const STREAM_CHUNK: u32 = 4 * 1024 * 1024;
        let attr = self.stat(share, path).await?;
        let mut out = Vec::with_capacity(attr.size as usize);
        let mut offset = 0u64;
        while offset < attr.size {
            let chunk = self.read(share, path, offset, STREAM_CHUNK).await?;
            if chunk.is_empty() {
                break;
            }
            offset += chunk.len() as u64;
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    pub async fn who_am_i(&self) -> Result<FsResponse, ClientError> {
        let resp = self.request(FsRequest::WhoAmI).await?;
        match resp {
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            other => Ok(other),
        }
    }

    /// Queries the server's version and update governance policy over the authenticated QUIC/mTLS session.
    pub async fn server_version(&self) -> Result<ServerVersionStatus, ClientError> {
        match self.request(FsRequest::ServerVersion).await? {
            FsResponse::VersionInfo {
                server_version,
                min_client_version,
                recommended_client_version,
                update_mode,
            } => Ok(ServerVersionStatus {
                server_version,
                min_client_version,
                recommended_client_version,
                update_mode,
            }),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn list_shares(&self) -> Result<Vec<String>, ClientError> {
        match self.request(FsRequest::ListShares).await? {
            FsResponse::Shares(s) => Ok(s),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn stat(&self, share: &str, path: &str) -> Result<FileAttr, ClientError> {
        match self
            .request(FsRequest::Stat {
                share: share.into(),
                path: path.into(),
            })
            .await?
        {
            FsResponse::Attr(a) => Ok(a),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn readdir(&self, share: &str, path: &str) -> Result<Vec<FileAttr>, ClientError> {
        match self
            .request(FsRequest::ReadDir {
                share: share.into(),
                path: path.into(),
            })
            .await?
        {
            FsResponse::DirEntries(e) => Ok(e),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn read(
        &self,
        share: &str,
        path: &str,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ClientError> {
        match self
            .request(FsRequest::Read {
                share: share.into(),
                path: path.into(),
                offset,
                len,
            })
            .await?
        {
            FsResponse::Data(d) => Ok(d),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    /// Writes bytes to `path` (`truncate = true` replaces existing contents at `offset == 0`).
    pub async fn write(
        &self,
        share: &str,
        path: &str,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<(u64, u64), ClientError> {
        self.write_with_truncate(share, path, offset, data, offset == 0)
            .await
    }

    /// Patches bytes in-place via chunk-level Copy-on-Write without truncating existing bytes (POSIX `pwrite`),
    /// even when `offset == 0`.
    pub async fn write_at(
        &self,
        share: &str,
        path: &str,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<(u64, u64), ClientError> {
        self.write_with_truncate(share, path, offset, data, false)
            .await
    }

    pub async fn write_with_truncate(
        &self,
        share: &str,
        path: &str,
        offset: u64,
        data: Vec<u8>,
        truncate: bool,
    ) -> Result<(u64, u64), ClientError> {
        match self
            .request(FsRequest::Write {
                share: share.into(),
                path: path.into(),
                offset,
                data,
                truncate,
            })
            .await?
        {
            FsResponse::Written { bytes, new_version } => Ok((bytes, new_version)),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn mkdir(&self, share: &str, path: &str) -> Result<FileAttr, ClientError> {
        match self
            .request(FsRequest::Mkdir {
                share: share.into(),
                path: path.into(),
            })
            .await?
        {
            FsResponse::Attr(a) => Ok(a),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn rename(&self, share: &str, from: &str, to: &str) -> Result<(), ClientError> {
        match self
            .request(FsRequest::Rename {
                share: share.into(),
                from: from.into(),
                to: to.into(),
            })
            .await?
        {
            FsResponse::Ok => Ok(()),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn delete(&self, share: &str, path: &str) -> Result<(), ClientError> {
        match self
            .request(FsRequest::Delete {
                share: share.into(),
                path: path.into(),
            })
            .await?
        {
            FsResponse::Ok => Ok(()),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn list_versions(
        &self,
        share: &str,
        path: &str,
    ) -> Result<Vec<FileVersion>, ClientError> {
        match self
            .request(FsRequest::ListVersions {
                share: share.into(),
                path: path.into(),
            })
            .await?
        {
            FsResponse::Versions(v) => Ok(v),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn read_version(
        &self,
        share: &str,
        path: &str,
        version: u64,
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, ClientError> {
        match self
            .request(FsRequest::ReadVersion {
                share: share.into(),
                path: path.into(),
                version,
                offset,
                len,
            })
            .await?
        {
            FsResponse::Data(d) => Ok(d),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn restore_version(
        &self,
        share: &str,
        path: &str,
        version: u64,
    ) -> Result<FileAttr, ClientError> {
        match self
            .request(FsRequest::RestoreVersion {
                share: share.into(),
                path: path.into(),
                version,
            })
            .await?
        {
            FsResponse::Attr(a) => Ok(a),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub async fn set_label(
        &self,
        share: &str,
        path: &str,
        classification: Classification,
        compartment: &str,
    ) -> Result<FileAttr, ClientError> {
        match self
            .request(FsRequest::SetLabel {
                share: share.into(),
                path: path.into(),
                classification,
                compartment: compartment.into(),
            })
            .await?
        {
            FsResponse::Attr(a) => Ok(a),
            FsResponse::Error(e) => Err(ClientError::Proto(e)),
            _ => Err(ClientError::Transport("unexpected response".into())),
        }
    }

    pub fn close(&self) {
        if let Ok(c) = self.conn.try_read() {
            c.close(0u32.into(), b"client closed");
        }
        self.endpoint.close(0u32.into(), b"client closed");
    }
}

/// OS-agnostic mount adapter trait.
/// Implemented per platform:
/// - Linux: FUSE3 (`fuser`, enabled via `--features fuse`)
/// - macOS: FSKit / FileProvider (planned v0.3)
/// - Windows: WinFsp / CFAPI (planned v0.3)
#[async_trait]
pub trait MountBackend: Send + Sync {
    async fn mount(&self, share: &str, mountpoint: &Path) -> Result<(), ProtoError>;
    async fn unmount(&self, mountpoint: &Path) -> Result<(), ProtoError>;
    async fn stat(&self, share: &str, path: &str) -> Result<FileAttr, ProtoError>;
}

/// Remote QUIC-backed implementation of `MountBackend`.
pub struct QuicMountBackend {
    client: BastionClient,
}

impl QuicMountBackend {
    pub fn new(client: BastionClient) -> Self {
        Self { client }
    }
}

#[async_trait]
impl MountBackend for QuicMountBackend {
    async fn mount(&self, share: &str, mountpoint: &Path) -> Result<(), ProtoError> {
        // Verify share access before mounting
        let _ = self
            .client
            .stat(share, "/")
            .await
            .map_err(|e| ProtoError::Internal(e.to_string()))?;

        #[cfg(all(target_os = "linux", feature = "fuse"))]
        {
            fuse_linux::mount_share(self.client.clone(), share.to_string(), mountpoint)
                .map_err(|e| ProtoError::Internal(e.to_string()))?;
            Ok(())
        }

        #[cfg(not(all(target_os = "linux", feature = "fuse")))]
        {
            let _ = mountpoint;
            Err(ProtoError::Internal(
                "OS kernel mount requires Linux built with `--features fuse` (macOS FSKit / Windows WinFsp arrive in v0.3); use `bastion ls/read/write` meanwhile".into(),
            ))
        }
    }

    async fn unmount(&self, _mountpoint: &Path) -> Result<(), ProtoError> {
        self.client.close();
        Ok(())
    }

    async fn stat(&self, share: &str, path: &str) -> Result<FileAttr, ProtoError> {
        self.client.stat(share, path).await.map_err(|e| match e {
            ClientError::Proto(p) => p,
            other => ProtoError::Internal(other.to_string()),
        })
    }
}
