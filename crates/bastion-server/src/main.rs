use anyhow::Result;
use bastion_auth::{IdpConfig, OidcVerifier, SessionManager, SessionStore};
use bastion_crypto::{
    keystore::{MasterKey, SealedKeyStore},
    pki::{CertificateAuthority, ExternalSignerCa, InternalCa},
};
use bastion_policy::PolicyEngine;
use bastion_proto::Classification;
use bastion_server::{
    ClientUpdatesConfig, ServerState, build_auth_router, https::serve_https, serve_quic,
};
use bastion_storage::{
    AuditLog, CachedChunkStore, ChunkStore, DirectoryStore, IdentityDirectory, LocalDiskChunkStore,
    MetadataStore, PostgresIdentityDirectory, PostgresMetadataStore, PostgresSessionStore,
    S3ChunkStore, S3Config, SqliteMetadataStore,
};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::info;

#[derive(Debug, Deserialize)]
pub struct ServerConfigFile {
    pub server: ServerSection,
    pub session: SessionSection,
    #[serde(default)]
    pub pki: PkiSection,
    /// Optional client version governance & update delivery mode (`mdm` vs `builtin`).
    #[serde(default)]
    pub client_updates: ClientUpdatesConfig,
    /// Optional S3/MinIO object store backend for encrypted chunks (replaces local disk chunk dir).
    pub s3: Option<S3Config>,
    #[serde(default)]
    pub idp: Vec<IdpConfig>,
    #[serde(default)]
    pub share: Vec<ShareSection>,
}

#[derive(Debug, Deserialize)]
pub struct ServerSection {
    pub listen_quic: String,
    pub listen_auth_http: String,
    #[serde(default)]
    pub auth_tls_enabled: bool,
    /// DNS SANs embedded in the server's QUIC and HTTPS TLS certificates (defaults to `["localhost"]`).
    #[serde(default = "default_tls_dns_names")]
    pub tls_dns_names: Vec<String>,
    /// Optional extra IP SANs embedded in the server's TLS certificates (useful when listening on `0.0.0.0`).
    #[serde(default)]
    pub tls_ip_addrs: Vec<String>,
    pub data_dir: PathBuf,
    pub metadata_db: PathBuf,
    pub directory_db: Option<PathBuf>,
    /// Optional PostgreSQL connection URL for multi-node HA mode (also via `BASTION_POSTGRES_URL`).
    /// When set, replaces local SQLite for metadata, SCIM directory, and shared session revocation.
    pub postgres_url: Option<String>,
    pub audit_db: PathBuf,
    pub policy_file: PathBuf,
    /// Directory for persisted Internal CA (`ca.crt`, `ca.key`) and sealed keystore.
    pub pki_dir: Option<PathBuf>,
    /// Optional Bearer token protecting `/v1/admin/*` endpoints (can also be set via `BASTION_ADMIN_TOKEN`).
    pub admin_token: Option<String>,
    /// Optional Bearer token protecting `/scim/v2/*` endpoints (can also be set via `BASTION_SCIM_TOKEN`).
    pub scim_token: Option<String>,
    #[serde(default)]
    pub air_gapped: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct PkiSection {
    /// Optional external CSR-signing webhook URL (e.g. HashiCorp Vault PKI / step-ca / EJBCA bridge).
    pub external_signer_url: Option<String>,
    /// Optional Bearer token for the external signer (can also be set via `BASTION_EXTERNAL_SIGNER_TOKEN`).
    pub external_signer_token: Option<String>,
    /// Optional list of PEM CA certificate paths trusted for BYO-PKI / Corporate / Smartcard mTLS.
    #[serde(default)]
    pub trusted_client_ca_paths: Vec<PathBuf>,
    /// Whether BYO-PKI / corporate smartcard certs satisfy Cedar `device_hardware_backed == true`.
    #[serde(default = "default_true")]
    pub external_mtls_hardware_backed: bool,
    /// When true, `device_hardware_backed` is only granted after cryptographic hardware attestation.
    #[serde(default)]
    pub require_verified_attestation: bool,
    /// Optional list of trusted Hardware Attestation Root CA PEM paths (TPM 2.0 / YubiKey / Secure Enclave).
    #[serde(default)]
    pub trusted_attestation_ca_paths: Vec<PathBuf>,
}

fn default_true() -> bool {
    true
}

fn default_tls_dns_names() -> Vec<String> {
    vec!["localhost".to_string()]
}

#[derive(Debug, Deserialize)]
pub struct SessionSection {
    pub cert_ttl_secs: i64,
}

#[derive(Debug, Deserialize)]
pub struct ShareSection {
    pub name: String,
    #[serde(default)]
    pub classification: i64,
    #[serde(default)]
    pub compartment: String,
    /// Optional per-share storage quota in bytes (0 = unlimited).
    #[serde(default)]
    pub quota_bytes: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "config/server.example.toml".to_string());

    info!(%config_path, version = env!("CARGO_PKG_VERSION"), "Starting BastionFS Server");

    let raw = std::fs::read_to_string(&config_path)?;
    let cfg: ServerConfigFile = toml::from_str(&raw)?;

    let pki_dir = cfg
        .server
        .pki_dir
        .clone()
        .unwrap_or_else(|| cfg.server.data_dir.join("pki"));

    let master_key = match std::env::var("BASTION_MASTER_KEY") {
        Ok(hex) => MasterKey::from_hex(&hex)?,
        Err(_) => MasterKey::load_or_generate_file(&pki_dir.join("master.key"))?,
    };
    let keystore = SealedKeyStore::open(pki_dir.join("keystore.sealed"), master_key)?;
    let local_ca = InternalCa::load_or_generate(&pki_dir, "BastionFS Internal Root CA")?;

    let ca: Arc<dyn CertificateAuthority> = match cfg.pki.external_signer_url.clone() {
        Some(url) => {
            let tok = std::env::var("BASTION_EXTERNAL_SIGNER_TOKEN")
                .ok()
                .or(cfg.pki.external_signer_token.clone());
            info!(signer_url = %url, "Using ExternalSignerCa bridge for client CSR signing");
            Arc::new(ExternalSignerCa::new(local_ca, url, tok))
        }
        None => Arc::new(local_ca),
    };

    let mut extra_cas_pem = Vec::new();
    for path in &cfg.pki.trusted_client_ca_paths {
        extra_cas_pem.push(std::fs::read_to_string(path)?);
    }

    let mut attestation_cas_pem = Vec::new();
    for path in &cfg.pki.trusted_attestation_ca_paths {
        attestation_cas_pem.push(std::fs::read_to_string(path)?);
    }

    let policy_src = std::fs::read_to_string(&cfg.server.policy_file)?;
    let policy_engine = PolicyEngine::from_cedar_src(&policy_src)?;
    let oidc = OidcVerifier::new(cfg.idp.clone(), cfg.server.air_gapped)?;
    let chunks: Arc<dyn ChunkStore> = match cfg.s3.clone() {
        Some(s3_cfg) => {
            info!(endpoint = %s3_cfg.endpoint, bucket = %s3_cfg.bucket, "Using S3ChunkStore backend");
            Arc::new(CachedChunkStore::new(S3ChunkStore::new(s3_cfg), 256))
        }
        None => {
            let disk_chunks = LocalDiskChunkStore::new(&cfg.server.data_dir)?;
            Arc::new(CachedChunkStore::new(disk_chunks, 256))
        }
    };

    let postgres_url = std::env::var("BASTION_POSTGRES_URL")
        .ok()
        .or(cfg.server.postgres_url.clone());

    let (metadata, directory, sessions): (
        Arc<dyn MetadataStore>,
        Arc<dyn IdentityDirectory>,
        Arc<dyn SessionStore>,
    ) = if let Some(ref pg_url) = postgres_url {
        info!("Enabling Multi-Node HA mode with PostgreSQL (metadata + SCIM directory + sessions)");
        (
            Arc::new(PostgresMetadataStore::connect(pg_url)?),
            Arc::new(PostgresIdentityDirectory::connect(pg_url)?),
            Arc::new(PostgresSessionStore::connect(pg_url)?),
        )
    } else {
        let directory_path = cfg
            .server
            .directory_db
            .clone()
            .unwrap_or_else(|| cfg.server.data_dir.join("directory.sqlite"));
        (
            Arc::new(SqliteMetadataStore::open(&cfg.server.metadata_db)?),
            Arc::new(DirectoryStore::open(&directory_path)?),
            Arc::new(SessionManager::new()),
        )
    };
    let audit = AuditLog::open(&cfg.server.audit_db)?;
    let verified = audit.verify_chain()?;

    info!(
        verified_audit_entries = verified,
        "Audit log chain verified"
    );

    let admin_token = std::env::var("BASTION_ADMIN_TOKEN")
        .ok()
        .or(cfg.server.admin_token.clone());
    let scim_token = std::env::var("BASTION_SCIM_TOKEN")
        .ok()
        .or(cfg.server.scim_token.clone());

    let state = Arc::new(
        ServerState::new(
            ca,
            oidc,
            sessions,
            policy_engine,
            Some(cfg.server.policy_file.clone()),
            chunks,
            metadata,
            directory,
            audit,
            keystore,
            admin_token,
            scim_token,
            cfg.session.cert_ttl_secs,
        )
        .with_trusted_client_cas(extra_cas_pem, cfg.pki.external_mtls_hardware_backed)
        .with_hardware_attestation(cfg.pki.require_verified_attestation, attestation_cas_pem)
        .with_client_updates(cfg.client_updates),
    );

    if cfg.share.is_empty() {
        state.register_share("engineering-docs", Classification::Unclassified, "")?;
        state.register_share("defense-nord", Classification::Secret, "nord-radar")?;
    } else {
        for sh in &cfg.share {
            state.register_share(
                &sh.name,
                Classification::from_i64(sh.classification),
                &sh.compartment,
            )?;
            if sh.quota_bytes > 0 {
                state.metadata.set_share_quota(&sh.name, sh.quota_bytes)?;
            }
        }
    }

    let quic_addr: SocketAddr = cfg.server.listen_quic.parse()?;
    let http_addr: SocketAddr = cfg.server.listen_auth_http.parse()?;

    let dns_names = if cfg.server.tls_dns_names.is_empty() {
        default_tls_dns_names()
    } else {
        cfg.server.tls_dns_names.clone()
    };

    let mut extra_ips: Vec<IpAddr> = Vec::new();
    for raw_ip in &cfg.server.tls_ip_addrs {
        extra_ips.push(raw_ip.parse()?);
    }

    let mut quic_ips = vec![quic_addr.ip()];
    if quic_addr.ip().is_unspecified() {
        quic_ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    quic_ips.extend_from_slice(&extra_ips);
    let quic_server_cfg = state.build_quic_server_config(&dns_names, &quic_ips)?;
    let endpoint = quinn::Endpoint::server(quic_server_cfg, quic_addr)?;
    let endpoint_for_shutdown = endpoint.clone();
    let router = build_auth_router(state.clone());
    let listener = tokio::net::TcpListener::bind(http_addr).await?;

    info!(
        %quic_addr,
        %http_addr,
        ?dns_names,
        auth_tls = cfg.server.auth_tls_enabled,
        air_gapped = cfg.server.air_gapped,
        "BastionFS Server listening"
    );

    if cfg.server.auth_tls_enabled {
        let mut https_ips = vec![http_addr.ip()];
        if http_addr.ip().is_unspecified() {
            https_ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        https_ips.extend_from_slice(&extra_ips);
        let tls_cfg = state.build_https_server_config(&dns_names, &https_ips)?;
        tokio::select! {
            _ = serve_quic(state.clone(), endpoint) => {},
            res = serve_https(listener, tls_cfg, router) => { res?; },
            _ = shutdown_signal() => {
                info!("Shutdown signal received; draining QUIC connections...");
                endpoint_for_shutdown.close(0u32.into(), b"server shutting down");
            }
        }
    } else {
        tokio::select! {
            _ = serve_quic(state.clone(), endpoint) => {},
            res = axum::serve(listener, router) => { res?; },
            _ = shutdown_signal() => {
                info!("Shutdown signal received; draining QUIC connections...");
                endpoint_for_shutdown.close(0u32.into(), b"server shutting down");
            }
        }
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
