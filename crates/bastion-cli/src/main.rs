use anyhow::{Result, bail};
use bastion_client_core::{
    BastionClient, StoredSession, current_platform_target, download_verified_release,
    exchange_oidc_token_with_csr, export_audit_via_admin, fetch_server_version,
    list_sessions_via_admin,
    oidc_login::{PkceLoopbackFlow, discover_oidc_endpoints},
    reload_policy_via_admin, revoke_via_admin, rotate_kek_via_admin, run_gc_via_admin,
    verify_audit_via_admin,
};
#[cfg(all(target_os = "linux", feature = "fuse"))]
use bastion_client_core::{MountBackend, QuicMountBackend};
use bastion_crypto::release_sign::{generate_release_keypair, sign_release_artifact};
use bastion_proto::{
    Classification, EntryKind, FsResponse, ReleaseArtifact, ReleaseManifest, RevokeRequest,
    semver_lt,
};
use bastion_storage::AuditLog;
use clap::{Parser, Subcommand};
use std::io::Write;
use std::path::PathBuf;
use uuid::Uuid;

fn notify_if_client_outdated(server_version: &str, recommended: Option<&str>, update_mode: &str) {
    let current = env!("CARGO_PKG_VERSION");
    let target = match recommended {
        Some(rec) if semver_lt(server_version, rec) => rec,
        _ => server_version,
    };
    if target.is_empty() || !semver_lt(current, target) {
        return;
    }

    let hint = if update_mode.eq_ignore_ascii_case("builtin") {
        "Run `bastion update` to upgrade."
    } else {
        "Update via your organization's MDM or package manager."
    };
    let msg = format!("Server is running v{target} (your client is v{current}). {hint}");
    println!("Notice: {msg}");

    #[cfg(target_os = "macos")]
    {
        let safe_msg = msg.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "display notification \"{safe_msg}\" with title \"BastionFS Update Available\""
        );
        let _ = std::process::Command::new("osascript")
            .args(["-e", &script])
            .spawn();
    }
}

fn default_session_path() -> PathBuf {
    let base = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    base.join(".config").join("bastionfs").join("session.json")
}

#[derive(Parser)]
#[command(
    name = "bastion",
    version,
    about = "BastionFS Zero Trust Fileshare CLI"
)]
struct Cli {
    /// Path to stored session credentials (defaults to ~/.config/bastionfs/session.json)
    #[arg(long, global = true)]
    session_file: Option<PathBuf>,

    /// BYO-PKI / External CA mode: path to client mTLS certificate PEM (bypasses `bastion login`)
    #[arg(long, global = true)]
    cert: Option<PathBuf>,

    /// BYO-PKI / External CA mode: path to client mTLS private key PEM
    #[arg(long, global = true)]
    key: Option<PathBuf>,

    /// Path to server Root CA PEM (for HTTPS Auth API or BYO-PKI QUIC pinning)
    #[arg(long, global = true)]
    ca: Option<PathBuf>,

    /// BYO-PKI mode: server QUIC address (e.g. 127.0.0.1:4433)
    #[arg(long, global = true)]
    quic_addr: Option<String>,

    /// BYO-PKI mode: server TLS SNI hostname
    #[arg(long, global = true, default_value = "localhost")]
    sni: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Authenticate via OIDC (Authentik / Entra ID) and obtain a short-lived mTLS certificate
    Login {
        /// Server Auth HTTP URL (e.g. http://127.0.0.1:8443)
        #[arg(long)]
        auth_url: String,
        /// Server QUIC address (e.g. 127.0.0.1:4433)
        #[arg(long)]
        quic: String,
        /// Server TLS SNI hostname
        #[arg(long, default_value = "localhost")]
        server_name: String,
        /// Configured IdP name on the server (e.g. authentik-internal or entra-corp)
        #[arg(long, default_value = "authentik-internal")]
        idp: String,
        /// OIDC ID token (JWT). If omitted, runs interactive PKCE loopback flow.
        #[arg(long)]
        token: Option<String>,
        /// OIDC issuer URL for automatic discovery (e.g. https://auth.internal.example/application/o/bastionfs/)
        #[arg(long)]
        issuer: Option<String>,
        /// Explicit OIDC authorize endpoint (overrides discovery)
        #[arg(long)]
        authorize_endpoint: Option<String>,
        /// Explicit OIDC token endpoint (overrides discovery)
        #[arg(long)]
        token_endpoint: Option<String>,
        /// OIDC client_id for interactive PKCE login
        #[arg(long, default_value = "bastionfs-cli")]
        client_id: String,
        /// Device identifier bound to the session
        #[arg(long, default_value = "workstation-local")]
        device_id: String,
        /// Assert TPM 2.0 / YubiKey / Secure Enclave hardware-backed client key
        #[arg(long)]
        hardware_key: bool,
    },
    /// Show the currently authenticated identity and session over QUIC/mTLS
    Whoami,
    /// List shares visible to the current identity
    Shares,
    /// List files and directories inside a share
    Ls {
        share: String,
        #[arg(default_value = "/")]
        path: String,
    },
    /// Create a directory inside a share
    Mkdir { share: String, path: String },
    /// Upload a local file to a remote share (encrypted server-side with per-chunk DEK)
    Write {
        share: String,
        remote_path: String,
        local_file: PathBuf,
    },
    /// Read a remote file and write its contents to stdout
    Read { share: String, remote_path: String },
    /// Delete a file or directory from a share
    Rm { share: String, remote_path: String },
    /// List immutable historical versions of a file (ransomware recovery)
    Versions { share: String, remote_path: String },
    /// Restore a file to a previous immutable version
    Restore {
        share: String,
        remote_path: String,
        version: u64,
    },
    /// Set MAC security classification (0..4) and compartment label on a remote file or directory
    Label {
        share: String,
        remote_path: String,
        #[arg(long)]
        classification: i64,
        #[arg(long, default_value = "")]
        compartment: String,
    },
    /// Recursively upload a local directory tree to a remote share over QUIC/mTLS
    Push {
        local_dir: PathBuf,
        share: String,
        #[arg(default_value = "/")]
        remote_dir: String,
    },
    /// Recursively download a remote directory tree to a local directory over QUIC/mTLS
    Pull {
        share: String,
        remote_dir: String,
        local_dir: PathBuf,
    },
    /// Mount a remote share locally (native Finder via localhost WebDAV on macOS, Explorer on Windows, FUSE3 on Linux)
    Mount {
        /// Remote share name (e.g. defense-nord)
        share: String,
        /// Local mountpoint directory (macOS/Linux, defaults to ~/mnt/<share>) or drive letter hint on Windows
        mountpoint: Option<PathBuf>,
        /// Localhost WebDAV port (0 = auto-select ephemeral port on 127.0.0.1)
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Force localhost WebDAV bridge mode (useful on Linux without FUSE3)
        #[arg(long)]
        webdav: bool,
        /// Do not automatically open Finder after mounting on macOS
        #[arg(long)]
        no_open: bool,
    },
    /// Check server version policy or install an Ed25519-signed client update (in `builtin` mode)
    Update {
        /// Server Auth HTTPS URL (defaults to `auth_http_url` from your saved session)
        #[arg(long)]
        auth_url: Option<String>,
        /// Only check version status without downloading/installing
        #[arg(long)]
        check: bool,
        /// Offline Ed25519 release public key (hex) used to verify downloaded binaries
        #[arg(long, env = "BASTION_RELEASE_PUBKEY")]
        pubkey: Option<String>,
        /// Override target platform (e.g. darwin-aarch64, linux-x86_64, windows-x86_64)
        #[arg(long)]
        target: Option<String>,
        /// Write verified binary to this path instead of replacing the running `bastion` executable
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Administrative commands
    Admin {
        #[command(subcommand)]
        action: AdminCommands,
    },
}

#[derive(Subcommand)]
enum AdminCommands {
    /// Verify cryptographic integrity of the tamper-evident audit log (local SQLite DB or remote API)
    VerifyAudit {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        auth_url: Option<String>,
        #[arg(long, env = "BASTION_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
    /// Immediately revoke an active session or all sessions for a user
    Revoke {
        #[arg(long)]
        auth_url: String,
        #[arg(long, env = "BASTION_ADMIN_TOKEN")]
        admin_token: String,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        session_id: Option<Uuid>,
    },
    /// Rotate a share's Key Encryption Key (KEK) online without downtime
    RotateKek {
        #[arg(long)]
        auth_url: String,
        #[arg(long, env = "BASTION_ADMIN_TOKEN")]
        admin_token: String,
        #[arg(long)]
        share: String,
    },
    /// Hot-reload Cedar policies on the running server without dropping QUIC connections
    ReloadPolicy {
        #[arg(long)]
        auth_url: String,
        #[arg(long, env = "BASTION_ADMIN_TOKEN")]
        admin_token: String,
        /// Optional local Cedar file to push; if omitted, server reloads its configured policy_file
        #[arg(long)]
        policy_file: Option<PathBuf>,
    },
    /// List active authenticated sessions on the server
    Sessions {
        #[arg(long)]
        auth_url: String,
        #[arg(long, env = "BASTION_ADMIN_TOKEN")]
        admin_token: String,
    },
    /// Garbage-collect unreferenced encrypted chunks while keeping live and historical versions
    Gc {
        #[arg(long)]
        auth_url: String,
        #[arg(long, env = "BASTION_ADMIN_TOKEN")]
        admin_token: String,
    },
    /// Export tamper-evident audit log entries as NDJSON/JSONL for SIEM ingestion
    ExportAudit {
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        auth_url: Option<String>,
        #[arg(long, env = "BASTION_ADMIN_TOKEN")]
        admin_token: Option<String>,
        #[arg(long, default_value_t = 0)]
        since_id: i64,
        #[arg(long, default_value_t = 1000)]
        limit: usize,
    },
    /// Generate an offline Ed25519 release signing keypair (keep private key off the file server!)
    KeygenRelease {
        /// Output path for the hex-encoded PKCS#8 private signing key (chmod 0600 on Unix)
        #[arg(long, default_value = "bastion-release.key")]
        out_key: PathBuf,
    },
    /// Sign a compiled `bastion` client binary offline and update `manifest.json` for `builtin` mode
    SignRelease {
        /// Path to the offline Ed25519 private signing key created by `keygen-release`
        #[arg(long)]
        key_file: PathBuf,
        /// Release semver (e.g. 1.4.0)
        #[arg(long)]
        version: String,
        /// Target identifier (e.g. darwin-aarch64, linux-x86_64, windows-x86_64)
        #[arg(long)]
        target: String,
        /// Path to the compiled `bastion` binary to sign
        #[arg(long)]
        binary: PathBuf,
        /// Output release directory (contains `manifest.json` + copied binaries for server `release_dir`)
        #[arg(long)]
        out_dir: PathBuf,
        /// Optional minimum client version to embed in manifest.json
        #[arg(long)]
        min_client_version: Option<String>,
    },
}

async fn connect_client(cli: &Cli, session_path: &std::path::Path) -> Result<BastionClient> {
    if let (Some(cert_p), Some(key_p), Some(ca_p), Some(quic)) =
        (&cli.cert, &cli.key, &cli.ca, &cli.quic_addr)
    {
        let cert_pem = std::fs::read_to_string(cert_p)?;
        let key_pem = std::fs::read_to_string(key_p)?;
        let ca_pem = std::fs::read_to_string(ca_p)?;
        let addr: std::net::SocketAddr = quic.parse()?;
        return Ok(BastionClient::connect(addr, &cli.sni, &ca_pem, &cert_pem, &key_pem).await?);
    }
    let session = StoredSession::load_from(session_path)?;
    Ok(BastionClient::connect_from_session(&session).await?)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().init();
    let cli = Cli::parse();
    let session_path = cli
        .session_file
        .clone()
        .unwrap_or_else(default_session_path);

    match &cli.command {
        Commands::Login {
            auth_url,
            quic,
            server_name,
            idp,
            token,
            issuer,
            authorize_endpoint,
            token_endpoint,
            client_id,
            device_id,
            hardware_key,
        } => {
            let id_token = match token.clone() {
                Some(t) => t,
                None => {
                    let (auth_ep, tok_ep) = match (
                        authorize_endpoint.clone(),
                        token_endpoint.clone(),
                    ) {
                        (Some(a), Some(t)) => (a, t),
                        _ => {
                            let iss = issuer.clone().ok_or_else(|| {
                                anyhow::anyhow!(
                                    "provide --token <JWT>, --issuer <URL>, or both --authorize-endpoint and --token-endpoint"
                                )
                            })?;
                            let discovered = discover_oidc_endpoints(&iss).await?;
                            (discovered.authorization_endpoint, discovered.token_endpoint)
                        }
                    };
                    let flow = PkceLoopbackFlow::start(&auth_ep, &tok_ep, client_id).await?;
                    println!(
                        "Open this URL in your browser to authenticate with '{idp}':\n\n  {}\n",
                        flow.authorize_url()
                    );
                    println!("Waiting for OIDC callback on {} ...", flow.redirect_uri());
                    flow.wait_and_exchange().await?
                }
            };

            let ca_pem = match &cli.ca {
                Some(p) => Some(std::fs::read_to_string(p)?),
                None => None,
            };

            // Zero Trust CSR flow: private key is generated locally and never sent to the server.
            let (resp, local_key_pem) = exchange_oidc_token_with_csr(
                auth_url,
                ca_pem.as_deref(),
                idp.clone(),
                id_token,
                device_id.clone(),
                *hardware_key,
            )
            .await?;

            let stored = StoredSession {
                server_quic: quic.clone(),
                server_name: server_name.clone(),
                auth_http_url: auth_url.clone(),
                session_id: resp.session_id,
                subject: resp.subject.clone(),
                expires_at: resp.expires_at,
                client_cert_pem: resp.client_cert_pem,
                client_key_pem: local_key_pem,
                ca_cert_pem: resp.ca_cert_pem,
            };
            stored.save_to(&session_path)?;
            println!(
                "Logged in as {} via CSR (session={}, expires={}). Credentials saved to {}",
                resp.subject,
                resp.session_id,
                resp.expires_at,
                session_path.display()
            );
            notify_if_client_outdated(
                &resp.server_version,
                resp.recommended_client_version.as_deref(),
                &resp.update_mode,
            );
        }
        Commands::Whoami => {
            let client = connect_client(&cli, &session_path).await?;
            match client.who_am_i().await? {
                FsResponse::Identity {
                    subject,
                    session_id,
                    groups,
                    clearance,
                    compartments,
                    device_hardware_backed,
                } => {
                    println!("Subject:         {subject}");
                    println!("Session ID:      {session_id}");
                    println!("Groups:          {groups:?}");
                    println!("Clearance:       {clearance}");
                    println!("Compartments:    {compartments:?}");
                    println!("Hardware Key:    {device_hardware_backed}");
                }
                _ => bail!("unexpected response"),
            }
            client.close();
        }
        Commands::Shares => {
            let client = connect_client(&cli, &session_path).await?;
            for sh in client.list_shares().await? {
                println!("{sh}");
            }
            client.close();
        }
        Commands::Ls { share, path } => {
            let client = connect_client(&cli, &session_path).await?;
            for e in client.readdir(share, path).await? {
                let kind = match e.kind {
                    EntryKind::Directory => "DIR ",
                    EntryKind::File => "FILE",
                };
                println!("{kind}  {:>10}  v{:<3}  {}", e.size, e.version, e.path);
            }
            client.close();
        }
        Commands::Mkdir { share, path } => {
            let client = connect_client(&cli, &session_path).await?;
            let attr = client.mkdir(share, path).await?;
            println!(
                "Created directory {}:{} (inode={})",
                share, attr.path, attr.inode
            );
            client.close();
        }
        Commands::Write {
            share,
            remote_path,
            local_file,
        } => {
            let data = std::fs::read(local_file)?;
            let client = connect_client(&cli, &session_path).await?;
            let (bytes, version) = client.write_all(share, remote_path, &data).await?;
            println!("Wrote {bytes} bytes to {share}:{remote_path} (version={version})");
            client.close();
        }
        Commands::Read { share, remote_path } => {
            let client = connect_client(&cli, &session_path).await?;
            let data = client.read_all(share, remote_path).await?;
            std::io::stdout().write_all(&data)?;
            client.close();
        }
        Commands::Rm { share, remote_path } => {
            let client = connect_client(&cli, &session_path).await?;
            client.delete(share, remote_path).await?;
            println!("Deleted {share}:{remote_path}");
            client.close();
        }
        Commands::Versions { share, remote_path } => {
            let client = connect_client(&cli, &session_path).await?;
            for v in client.list_versions(share, remote_path).await? {
                println!("v{:<4}  {:>10} bytes  {}", v.version, v.size, v.created_at);
            }
            client.close();
        }
        Commands::Restore {
            share,
            remote_path,
            version,
        } => {
            let client = connect_client(&cli, &session_path).await?;
            let attr = client.restore_version(share, remote_path, *version).await?;
            println!(
                "Restored {share}:{remote_path} from v{version} -> new version v{}",
                attr.version
            );
            client.close();
        }
        Commands::Label {
            share,
            remote_path,
            classification,
            compartment,
        } => {
            let client = connect_client(&cli, &session_path).await?;
            let attr = client
                .set_label(
                    share,
                    remote_path,
                    Classification::from_i64(*classification),
                    compartment,
                )
                .await?;
            println!(
                "Updated label on {share}:{} -> classification={:?}, compartment='{}'",
                attr.path, attr.classification, attr.compartment
            );
            client.close();
        }
        Commands::Push {
            local_dir,
            share,
            remote_dir,
        } => {
            let client = connect_client(&cli, &session_path).await?;
            let count = push_dir_recursive(&client, local_dir, share, remote_dir).await?;
            println!("Pushed {count} file(s) to {share}:{remote_dir}");
            client.close();
        }
        Commands::Pull {
            share,
            remote_dir,
            local_dir,
        } => {
            let client = connect_client(&cli, &session_path).await?;
            let count = pull_dir_recursive(&client, share, remote_dir, local_dir).await?;
            println!("Pulled {count} file(s) into {}", local_dir.display());
            client.close();
        }
        Commands::Mount {
            share,
            mountpoint,
            port,
            webdav,
            no_open,
        } => {
            let client = connect_client(&cli, &session_path).await?;
            let default_mp = || {
                let home = std::env::var("HOME")
                    .or_else(|_| std::env::var("USERPROFILE"))
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("."));
                home.join("mnt").join(share)
            };

            #[cfg(all(target_os = "linux", feature = "fuse"))]
            if !*webdav {
                let mp = mountpoint.clone().unwrap_or_else(default_mp);
                let backend = QuicMountBackend::new(client);
                backend.mount(share, &mp).await?;
                return Ok(());
            }

            // Suppress unused warnings on non-Linux or non-FUSE builds
            let _ = (webdav, no_open, &default_mp);

            // Verify share access & Cedar policy before creating local mountpoint
            client.stat(share, "/").await?;

            // Best-effort version check over existing QUIC/mTLS session (triggers macOS notification if outdated)
            if let Ok(ver) = client.server_version().await {
                notify_if_client_outdated(
                    &ver.server_version,
                    ver.recommended_client_version.as_deref(),
                    &ver.update_mode,
                );
            }

            let (addr, dav_token, server_handle) =
                bastion_client_core::webdav::start_localhost_webdav(
                    client.clone(),
                    share.clone(),
                    *port,
                )
                .await?;
            let dav_url = format!("http://{addr}/");

            #[cfg(target_os = "macos")]
            {
                let mp = mountpoint.clone().unwrap_or_else(default_mp);
                std::fs::create_dir_all(&mp)?;
                let auth_dav_url = format!("http://bastion:{dav_token}@{addr}/");
                let status = std::process::Command::new("mount_webdav")
                    .arg("-v")
                    .arg(share)
                    .arg(&auth_dav_url)
                    .arg(&mp)
                    .status()?;
                if !status.success() {
                    server_handle.abort();
                    client.close();
                    bail!("mount_webdav failed with status {status}");
                }
                println!(
                    "Mounted share '{share}' at {} via localhost WebDAV ({dav_url}, per-mount Basic Auth enabled)",
                    mp.display()
                );
                println!(
                    "Transport: QUIC + TLS 1.3 mTLS (zero data leaves localhost unencrypted)."
                );
                println!("Press Ctrl+C to unmount cleanly.");

                if !*no_open {
                    let _ = std::process::Command::new("open").arg(&mp).status();
                }

                let _ = tokio::signal::ctrl_c().await;
                println!("\nUnmounting {} ...", mp.display());
                let umount = std::process::Command::new("umount").arg(&mp).status();
                if !matches!(umount, Ok(s) if s.success()) {
                    let _ = std::process::Command::new("diskutil")
                        .args(["unmount"])
                        .arg(&mp)
                        .status();
                }
            }

            #[cfg(target_os = "windows")]
            {
                let target_drive = mountpoint.as_ref().and_then(|p| p.to_str()).unwrap_or("*");
                println!(
                    "BastionFS localhost WebDAV bridge for share '{share}' listening at {dav_url}"
                );
                println!("Mount in Windows Explorer or Command Prompt (per-mount Basic Auth):");
                println!("  net use {target_drive} {dav_url} /user:bastion {dav_token}");
                println!("Press Ctrl+C to stop.");
                let _ = tokio::signal::ctrl_c().await;
            }

            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            {
                let _ = mountpoint;
                println!(
                    "BastionFS localhost WebDAV bridge for share '{share}' listening at {dav_url}"
                );
                println!(
                    "Connect with GNOME Files / Dolphin at dav://bastion:{dav_token}@{addr}/ or mount with davfs2."
                );
                println!("Press Ctrl+C to stop.");
                let _ = tokio::signal::ctrl_c().await;
            }

            server_handle.abort();
            client.close();
        }
        Commands::Update {
            auth_url,
            check,
            pubkey,
            target,
            output,
        } => {
            let loaded_session = StoredSession::load_from(&session_path).ok();
            let resolved_url = auth_url
                .clone()
                .or_else(|| loaded_session.as_ref().map(|s| s.auth_http_url.clone()))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "provide --auth-url <URL> or log in first so session.json exists"
                    )
                })?;
            let ca_pem = match &cli.ca {
                Some(p) => Some(std::fs::read_to_string(p)?),
                None => loaded_session.as_ref().map(|s| s.ca_cert_pem.clone()),
            };

            let status = fetch_server_version(&resolved_url, ca_pem.as_deref()).await?;
            let current = env!("CARGO_PKG_VERSION");
            println!("Client version:      v{current}");
            println!("Server version:      v{}", status.server_version);
            println!("Update mode:         {}", status.update_mode);
            if let Some(ref min_v) = status.min_client_version {
                println!("Minimum required:    v{min_v}");
            }
            if let Some(ref rec_v) = status.recommended_client_version {
                println!("Recommended version: v{rec_v}");
            }

            if *check {
                return Ok(());
            }

            if !status.update_mode.eq_ignore_ascii_case("builtin") {
                println!(
                    "This server uses '{}' update mode. Install updates via your organization's MDM or package manager.",
                    status.update_mode
                );
                return Ok(());
            }

            let pk = pubkey.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "built-in update requires --pubkey <HEX> (or BASTION_RELEASE_PUBKEY) to verify the offline Ed25519 release signature"
                )
            })?;
            let tgt = target.clone().unwrap_or_else(current_platform_target);
            println!("Downloading & verifying signed release for target '{tgt}' ...");
            let (new_ver, bytes) =
                download_verified_release(&resolved_url, ca_pem.as_deref(), &tgt, pk).await?;
            println!(
                "Signature OK (Ed25519 + SHA-256 verified): BastionFS v{new_ver} ({} bytes)",
                bytes.len()
            );

            let dest = match output {
                Some(p) => p.clone(),
                None => std::env::current_exe()?,
            };
            let tmp = dest.with_extension("update.tmp");
            std::fs::write(&tmp, &bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
            }
            std::fs::rename(&tmp, &dest)?;
            println!("Installed BastionFS v{new_ver} to {}", dest.display());
        }
        Commands::Admin { action } => match action {
            AdminCommands::VerifyAudit {
                db,
                auth_url,
                admin_token,
            } => {
                if let Some(db_path) = db {
                    let audit = AuditLog::open(db_path)?;
                    let count = audit.verify_chain()?;
                    println!("OK: Audit chain verified ({count} entries, 0 tampering detected).");
                } else if let (Some(url), Some(tok)) = (auth_url, admin_token) {
                    let resp = verify_audit_via_admin(url, tok).await?;
                    println!(
                        "OK: Remote audit chain verified ({} entries, intact={}).",
                        resp.verified_entries, resp.intact
                    );
                } else {
                    bail!("provide either --db <PATH> or --auth-url <URL> + --admin-token <TOKEN>");
                }
            }
            AdminCommands::Revoke {
                auth_url,
                admin_token,
                subject,
                session_id,
            } => {
                let resp = revoke_via_admin(
                    auth_url,
                    admin_token,
                    &RevokeRequest {
                        session_id: *session_id,
                        subject: subject.clone(),
                    },
                )
                .await?;
                println!("Revoked {} active session(s).", resp.revoked_count);
            }
            AdminCommands::RotateKek {
                auth_url,
                admin_token,
                share,
            } => {
                let resp = rotate_kek_via_admin(auth_url, admin_token, share).await?;
                println!(
                    "Rotated share '{}' KEK to version {}.",
                    resp.share, resp.new_key_version
                );
            }
            AdminCommands::ReloadPolicy {
                auth_url,
                admin_token,
                policy_file,
            } => {
                let src = match policy_file {
                    Some(p) => Some(std::fs::read_to_string(p)?),
                    None => None,
                };
                reload_policy_via_admin(auth_url, admin_token, src).await?;
                println!("Cedar policies hot-reloaded on server.");
            }
            AdminCommands::Sessions {
                auth_url,
                admin_token,
            } => {
                let sessions = list_sessions_via_admin(auth_url, admin_token).await?;
                println!("Active sessions: {}", sessions.len());
                for s in sessions {
                    println!(
                        "  {}  {}  idp={}  hw_key={}  expires={}",
                        s.session_id, s.subject, s.idp_name, s.device_hardware_backed, s.expires_at
                    );
                }
            }
            AdminCommands::Gc {
                auth_url,
                admin_token,
            } => {
                let report = run_gc_via_admin(auth_url, admin_token).await?;
                println!(
                    "GC complete: scanned={}, retained={}, deleted={}",
                    report.scanned_chunks, report.retained_chunks, report.deleted_chunks
                );
            }
            AdminCommands::ExportAudit {
                db,
                auth_url,
                admin_token,
                since_id,
                limit,
            } => {
                let ndjson = if let Some(db_path) = db {
                    let audit = AuditLog::open(db_path)?;
                    audit.export_jsonl_since(*since_id, *limit)?
                } else if let (Some(url), Some(tok)) = (auth_url, admin_token) {
                    export_audit_via_admin(url, tok, *since_id, *limit).await?
                } else {
                    bail!("provide either --db <PATH> or --auth-url <URL> + --admin-token <TOKEN>");
                };
                print!("{ndjson}");
            }
            AdminCommands::KeygenRelease { out_key } => {
                let kp = generate_release_keypair()?;
                if let Some(parent) = out_key.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(out_key, &kp.private_pkcs8_hex)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(out_key, std::fs::Permissions::from_mode(0o600))?;
                }
                println!("Generated offline Ed25519 release signing keypair.");
                println!(
                    "Private key saved to: {} (KEEP OFFLINE!)",
                    out_key.display()
                );
                println!("Public key (hex):     {}", kp.public_key_hex);
                println!(
                    "Set BASTION_RELEASE_PUBKEY={} on clients.",
                    kp.public_key_hex
                );
            }
            AdminCommands::SignRelease {
                key_file,
                version,
                target,
                binary,
                out_dir,
                min_client_version,
            } => {
                let priv_hex = std::fs::read_to_string(key_file)?;
                let bytes = std::fs::read(binary)?;
                let (sha256_hex, signature_hex) =
                    sign_release_artifact(&priv_hex, version, target, &bytes)?;

                std::fs::create_dir_all(out_dir)?;
                let ext = if target.starts_with("windows") {
                    ".exe"
                } else {
                    ""
                };
                let filename = format!("bastion-{version}-{target}{ext}");
                std::fs::write(out_dir.join(&filename), &bytes)?;

                let manifest_path = out_dir.join("manifest.json");
                let mut manifest: ReleaseManifest = if manifest_path.exists() {
                    let raw = std::fs::read_to_string(&manifest_path)?;
                    let mut m: ReleaseManifest = serde_json::from_str(&raw)?;
                    if m.version != *version {
                        m.version = version.clone();
                        m.artifacts.clear();
                    }
                    m
                } else {
                    ReleaseManifest {
                        version: version.clone(),
                        min_client_version: min_client_version.clone(),
                        artifacts: std::collections::BTreeMap::new(),
                    }
                };
                if min_client_version.is_some() {
                    manifest.min_client_version = min_client_version.clone();
                }
                manifest.artifacts.insert(
                    target.clone(),
                    ReleaseArtifact {
                        filename: filename.clone(),
                        sha256_hex: sha256_hex.clone(),
                        size: bytes.len() as u64,
                        signature_hex,
                    },
                );
                std::fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
                println!(
                    "Signed {filename} (sha256={sha256_hex}) and updated {}",
                    manifest_path.display()
                );
            }
        },
    }

    Ok(())
}

async fn push_dir_recursive(
    client: &BastionClient,
    local_root: &std::path::Path,
    share: &str,
    remote_root: &str,
) -> Result<usize> {
    let base_remote = remote_root.trim_end_matches('/');
    if !base_remote.is_empty() && base_remote != "/" {
        let _ = client.mkdir(share, base_remote).await;
    }
    let mut stack = vec![(local_root.to_path_buf(), base_remote.to_string())];
    let mut uploaded = 0usize;

    while let Some((cur_local, cur_remote)) = stack.pop() {
        for entry in std::fs::read_dir(&cur_local)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let remote_child = format!("{cur_remote}/{name}");
            if path.is_dir() {
                let _ = client.mkdir(share, &remote_child).await;
                stack.push((path, remote_child));
            } else if path.is_file() {
                let data = std::fs::read(&path)?;
                client.write_all(share, &remote_child, &data).await?;
                uploaded += 1;
            }
        }
    }
    Ok(uploaded)
}

async fn pull_dir_recursive(
    client: &BastionClient,
    share: &str,
    remote_root: &str,
    local_root: &std::path::Path,
) -> Result<usize> {
    std::fs::create_dir_all(local_root)?;
    let mut stack = vec![(remote_root.to_string(), local_root.to_path_buf())];
    let mut downloaded = 0usize;

    while let Some((cur_remote, cur_local)) = stack.pop() {
        for entry in client.readdir(share, &cur_remote).await? {
            let name = entry.path.rsplit('/').next().unwrap_or(&entry.path);
            let local_child = cur_local.join(name);
            match entry.kind {
                EntryKind::Directory => {
                    std::fs::create_dir_all(&local_child)?;
                    stack.push((entry.path, local_child));
                }
                EntryKind::File => {
                    let data = client.read_all(share, &entry.path).await?;
                    std::fs::write(&local_child, &data)?;
                    downloaded += 1;
                }
            }
        }
    }
    Ok(downloaded)
}
