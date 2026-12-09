<p align="center">
  <img src="assets/bastionfs-github-header.png" alt="BastionFS — Zero Trust Network Filesystem in Rust" width="100%" />
</p>

# BastionFS

**BastionFS** is a modern, Zero Trust network filesystem written in **Rust**, designed to replace SMB + Kerberos in high-security enterprise and defense environments — both in connected corporate networks (**Microsoft Entra ID / Authentik**) and fully isolated **air-gapped** zones.

## Key Capabilities

- **QUIC + Mandatory TLS 1.3 mTLS:** All file traffic runs over QUIC (`quinn` + `rustls`, ALPN `bastionfs/1`) with strict mutual TLS.
- **Zero Trust PKI (3 Modes):**
  1. **Internal CA + Client CSR (default):** Clients generate ECDSA P-256 keypairs locally and submit a PKCS#10 CSR — private keys never leave the client device.
  2. **External CA Bridge (`ExternalSignerCa`):** Delegates CSR signing to HashiCorp Vault PKI, `step-ca`, EJBCA, or an internal HSM signer.
  3. **BYO-PKI / Smartcard mTLS:** Trusts corporate/smartcard CAs directly (`trusted_client_ca_paths`), resolving live user permissions from SCIM 2.0 without `/v1/auth/exchange`.
- **OIDC + SCIM 2.0 Live Provisioning:**
  - Supports **Microsoft Entra ID** and **Authentik** (online OIDC discovery + PKCE loopback, or air-gapped static JWKS).
  - Full RFC 7643/7644 **SCIM 2.0** (`/scim/v2/Users`, `/scim/v2/Groups`) backed by SQLite WAL `DirectoryStore`: group removals, clearance updates, and offboarding (`active: false`) take effect **immediately** on already-open QUIC connections.
- **Cedar RBAC + ABAC/MAC Policy Engine:** Default-deny policies enforcing groups, security clearance levels, need-to-know compartments, and hardware-backed keys (`device_hardware_backed`) with zero-downtime live hot-reload.
- **Envelope Encryption & Ransomware Protection:**
  - Unique AES-256-GCM DEK per 1 MiB chunk, wrapped with a versioned share KEK (`SealedKeyStore`) and bound to share AAD.
  - Zero-downtime online KEK rotation (`POST /v1/admin/rotate-kek`).
  - Immutable file version history (`bastion versions`, `bastion restore`) + safe chunk garbage collection (`POST /v1/admin/gc`).
  - Pluggable `ChunkStore`: local sharded disk (`LocalDiskChunkStore`) or AWS SigV4 S3/MinIO/Ceph (`S3ChunkStore`) with ciphertext caching.
- **Observability, Auditing & Administration:**
  - Tamper-evident SHA-256 hash-chained SQLite WAL `AuditLog`, verifiable locally or remotely, with cursor-based **SIEM NDJSON/JSONL export** (`GET /v1/admin/audit/export`).
  - **Prometheus `/metrics`** exposition endpoint (Bearer-protected).
  - Embedded, zero-dependency, air-gap-ready **Admin Web-UI** (`GET /admin`) over native HTTPS.
- **Zero Trust Fleet Updates (MDM or Built-In Ed25519-Signed):**
  - Operators choose `client_updates.mode = "mdm"` (Intune/Jamf/apt with `recommended_client_version` & hard `min_client_version` enforcement) or `mode = "builtin"` (server hosts offline Ed25519-signed binaries via `bastion admin keygen-release` / `sign-release` and clients update via `bastion update --pubkey <HEX>` — even a compromised server cannot forge updates).

## Quickstart

### 1. Run the Test Suite
```bash
cargo test --workspace
```

### 2. Run the Live End-to-End CLI + Server Demo
Runs an air-gapped `bastion-server` over native HTTPS + QUIC/mTLS, provisions a user via SCIM 2.0, authenticates via local CSR, tests ransomware rollback, Cedar `forbid` rules, online KEK rotation, audit verification, and instant SCIM offboarding:
```bash
./scripts/demo.sh
```

### 3. Launch the Embedded Admin Web-UI Locally
```bash
./scripts/start_live_ui_demo.sh
# Open http://127.0.0.1:18444/admin and unlock with token: demo-admin-token-999
```

### 4. Full Docker Stack (BastionFS + MinIO + On-Prem Authentik)
```bash
BASTION_ADMIN_TOKEN=$(openssl rand -hex 24) \
BASTION_SCIM_TOKEN=$(openssl rand -hex 24) \
BASTION_MASTER_KEY=$(openssl rand -hex 32) \
AUTHENTIK_SECRET_KEY=$(openssl rand -hex 32) \
docker compose -f deploy/docker-compose.yml up -d
```

### 5. Native OS Mounting (macOS Finder, Windows Explorer, Linux FUSE3)
- **macOS Finder** (no macFUSE or kernel extensions required — runs a localhost-only `127.0.0.1` WebDAV bridge over QUIC/mTLS):
  ```bash
  bastion mount defense-nord ~/mnt/defense-nord
  ```
- **Windows Explorer** (localhost WebDAV bridge):
  ```powershell
  bastion mount defense-nord Z:
  # Then in another terminal: net use Z: http://127.0.0.1:<PORT>/
  ```
- **Linux FUSE3** (with `libfuse3-dev` installed):
  ```bash
  cargo build --release -p bastion-cli --features fuse
  bastion mount defense-nord /mnt/defense-nord
  ```

## Documentation & Configuration

- **Installation Guide (Linux, macOS, Windows & Docker):** [`docs/INSTALL.md`](docs/INSTALL.md)
- Architecture & security specification: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Example server configuration: [`config/server.example.toml`](config/server.example.toml)
- Example Cedar RBAC + ABAC/MAC policies: [`config/policies.cedar`](config/policies.cedar)
- Hardened Linux systemd unit: [`deploy/bastionfs.service`](deploy/bastionfs.service)
