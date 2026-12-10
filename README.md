<p align="center">
  <img src="assets/bastionfs-github-header.png" alt="BastionFS — Zero Trust Network Filesystem in Rust" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/mokocode/BastionFS/actions/workflows/ci.yml"><img src="https://github.com/mokocode/BastionFS/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/mokocode/BastionFS/releases"><img src="https://img.shields.io/github/v/release/mokocode/BastionFS?color=e5a44c&label=Release" alt="Latest Release" /></a>
  <a href="LICENSE-APACHE"><img src="https://img.shields.io/badge/License-Apache--2.0%20%2F%20MIT-blue" alt="License" /></a>
</p>

<p align="center">
  <strong>A Zero Trust network filesystem written in Rust — built to replace SMB + Kerberos in high-security enterprise, defense, and air-gapped environments.</strong>
</p>

> [!IMPORTANT]
> **Project Maturity & Scope:** BastionFS is an **early technical preview** and has **not yet undergone an independent third-party security audit** — do not deploy it on production classified workloads yet. Server-side cryptographic hardware attestation verification is implemented (`require_verified_attestation`), while native PKCS#11 / TPM 2.0 / YubiKey PIV / Apple Secure Enclave client key drivers are on the [roadmap](docs/ARCHITECTURE.md#34-hardware-key-enforcement-device_hardware_backed--cryptographic-attestation).

<p align="center">
  <a href="#why-bastionfs">Why BastionFS</a> •
  <a href="#architecture-at-a-glance">Architecture</a> •
  <a href="#see-it-in-action">Live Demo</a> •
  <a href="#try-it-in-60-seconds">Try in 60 Seconds</a> •
  <a href="#benchmarks">Benchmarks</a> •
  <a href="docs/INSTALL.md">Install Guide</a>
</p>

<p align="center">
  <img src="assets/bastionfs-admin-ui.png" alt="BastionFS Embedded Zero Trust Admin Web-UI" width="94%" />
  <br />
  <sub><em>Embedded, zero-dependency Admin Web-UI (<code>GET /admin</code>) — live mTLS sessions, share KEK rotation, SCIM directory, Cedar policy editor, and hash-chained audit verification.</em></sub>
</p>

---

## Why BastionFS?

Legacy file sharing (**SMB + Kerberos**) was designed for flat corporate LANs with long-lived tickets, heavy Active Directory infrastructure, and coarse NTFS ACLs. **BastionFS** replaces it with a single, memory-safe Rust binary that enforces identity, policy, encryption, and tamper-evident auditing on **every single file operation**.

| Capability | Legacy SMB + Kerberos | BastionFS |
| :--- | :--- | :--- |
| **Transport** | TCP + SMB3 encryption (optional / complex) | **Mandatory QUIC + TLS 1.3 mTLS** (ALPN `bastionfs/1`) |
| **Revocation** | Delayed (ticket lifetime / session cache) | **Instant** via live SCIM 2.0 on already-open streams |
| **Access Control** | ACLs / NTFS permissions | **Cedar RBAC + ABAC/MAC** (clearance, compartments, hardware keys) |
| **Air-Gap Support** | Heavy AD / KDC infrastructure | **Single binary** + static JWKS + offline Ed25519 updates |
| **Ransomware Defense** | Relies on external snapshots | **Built-in immutable versions** + per-chunk AES-256-GCM envelope encryption |
| **Client Mounting** | Kernel SMB drivers | **macOS Finder & Windows Explorer** (zero kernel extensions) + Linux FUSE3 |

---

## Architecture at a Glance

```mermaid
flowchart LR
    OS["Finder / Explorer / Linux FUSE3"] -->|"Loopback WebDAV (244-bit token) or FUSE"| CLI["bastion Client (CSR + mTLS)"]
    IdP["Entra ID / Authentik / Air-Gap JWKS"] -->|"OIDC PKCE + Live SCIM 2.0"| Server
    CLI -->|"QUIC + TLS 1.3 mTLS (4433/udp)"| Server["bastion-server"]
    Server -->|"Every request"| Authz["Live SCIM + Cedar RBAC/ABAC/MAC"]
    Authz -->|"Allowed / Denied"| Audit["SHA-256 Hash-Chained AuditLog -> SIEM"]
    Authz -->|"Allowed"| Crypto["Per-1 MiB Chunk AES-256-GCM (SealedKeyStore)"]
    Crypto --> Store["Local Disk / S3 / MinIO + SQLite / PostgreSQL HA"]
```

---

## See It in Action

Watch `./scripts/demo.sh` run end-to-end: **Zero Trust CSR login → encrypted QUIC/mTLS read → ransomware overwrite & instant `bastion restore` rollback → Cedar `forbid` denial → online KEK rotation & audit verification → instant SCIM offboarding on an open stream**:

<p align="center">
  <img src="assets/bastionfs-demo.gif" alt="BastionFS Live Terminal Demo — Ransomware Rollback, Cedar ABAC & Instant SCIM Offboarding" width="94%" />
</p>

---

## Try It in 60 Seconds

Requires **Rust 1.85+** (edition 2024). No external database, no Docker, and no cloud account required to test locally.

### 1. Run the Full End-to-End Zero Trust Demo
Spins up an air-gapped `bastion-server` over native HTTPS + QUIC/mTLS, provisions a user via SCIM 2.0, authenticates via local CSR, demonstrates ransomware version rollback, Cedar `forbid` rules, online KEK rotation, cryptographic audit verification, and instant SCIM offboarding:

```bash
git clone https://github.com/mokocode/BastionFS.git
cd BastionFS
./scripts/demo.sh
```

### 2. Explore the Embedded Admin Web-UI
Zero-dependency, air-gap-ready management console served directly by `bastion-server`:

```bash
./scripts/start_live_ui_demo.sh
# Open http://127.0.0.1:18444/admin and unlock with token: demo-admin-token-999
```

### 3. Run the Security & Integration Test Suite
```bash
cargo test --workspace
```

---

## Mount Natively (macOS, Windows, Linux)

Every file operation — whether from Finder, Explorer, FUSE, or the CLI — travels over your authenticated **QUIC + TLS 1.3 mTLS** tunnel with per-request Cedar and SCIM enforcement.

- **macOS Finder** *(no macFUSE or kernel extensions required — runs a `127.0.0.1`-only WebDAV bridge over QUIC/mTLS)*:
  ```bash
  bastion mount defense-nord
  # Mounts at ~/mnt/defense-nord and opens Finder automatically. Press Ctrl+C to unmount.
  ```
- **Windows File Explorer** *(localhost WebDAV bridge — mounts cleanly via per-mount capability URL)*:
  ```powershell
  bastion mount defense-nord Z:
  # Prints the exact capability URL command for the second terminal:
  # net use Z: http://127.0.0.1:<PORT>/<CAPABILITY_TOKEN>/
  ```
- **Linux FUSE3** *(with `libfuse3-dev` installed)*:
  ```bash
  cargo build --release -p bastion-cli --features fuse
  bastion mount defense-nord /mnt/defense-nord
  ```

---

## Core Security Capabilities

- **Zero Trust PKI (3 Modes):**
  1. **Internal CA + Client CSR (default):** Clients generate ECDSA P-256 keypairs locally and submit a PKCS#10 CSR — private keys never leave the client device.
  2. **External CA Bridge (`ExternalSignerCa`):** Delegates CSR signing to HashiCorp Vault PKI, `step-ca`, EJBCA, or an internal HSM signer.
  3. **BYO-PKI / Smartcard mTLS:** Trusts corporate/smartcard CAs directly (`trusted_client_ca_paths`), resolving live permissions from SCIM 2.0.
- **OIDC + SCIM 2.0 Live Provisioning:** Supports **Microsoft Entra ID**, **Authentik**, or standalone air-gapped Ed25519/JWKS. RFC 7643/7644 SCIM 2.0 (`/scim/v2/Users`, `/scim/v2/Groups`) applies group changes, clearance updates, and offboarding (`active: false`) **immediately** on open QUIC connections.
- **Cedar RBAC + ABAC/MAC Engine:** Default-deny policies enforcing groups, security clearance levels, need-to-know compartments, and cryptographic hardware key attestation (`device_hardware_backed`) with zero-downtime hot-reload.
- **Envelope Encryption & Storage:** Unique AES-256-GCM DEK per 1 MiB chunk wrapped with versioned share KEKs (`SealedKeyStore`), online zero-downtime KEK rotation, immutable file versioning (`bastion versions` / `bastion restore`), safe GC, and pluggable **Local Disk / S3 / MinIO / Ceph** + **SQLite / PostgreSQL HA** backends.
- **Tamper-Evident Auditing & Observability:** SHA-256 hash-chained SQLite WAL `AuditLog` (verifiable locally or remotely), cursor-based **SIEM NDJSON export**, and Bearer-protected **Prometheus `/metrics`**.
- **Zero Trust Fleet Updates:** Operators choose `client_updates.mode = "mdm"` (Intune / Jamf / apt with `recommended_client_version` and hard `min_client_version` enforcement) or `mode = "builtin"` (offline Ed25519-signed binaries via `bastion admin sign-release` + `bastion update --pubkey <HEX>`).

---

## Benchmarks

Measured with `./scripts/bench.sh` in `--release` on macOS (Apple Silicon, localhost `127.0.0.1` over QUIC + TLS 1.3 mTLS, with live Cedar policy evaluation + synchronous SHA-256 hash-chained `AuditLog` on every operation):

| Workload | Result | Notes |
| :--- | :--- | :--- |
| **16 MiB Sequential Write** (`bastion write`) | **34.9 MiB/s** (`0.459s`) | Includes fresh CLI QUIC/mTLS handshake + 16 × 1 MiB AES-256-GCM chunks |
| **16 MiB Sequential Read** (`bastion read`) | **64.1 MiB/s** (`0.250s`) | Includes fresh CLI QUIC/mTLS handshake + AEAD tag verification on every chunk |
| **200 Encrypted File Writes** (`bastion push`) | **1,476.9 files/s** (`0.68 ms/file`) | Single QUIC/mTLS connection; synchronous SQLite WAL + AuditLog per file |
| **List 200 Entries** (`bastion ls`) | **10.74 ms** | Single QUIC stream + Cedar authorization + audit event |

Reproduce locally:
```bash
./scripts/bench.sh
```

> **Concurrency & Encryption Tradeoffs:** Concurrent edits use last-writer-wins while preserving every revision in `file_versions` (distributed SMB oplocks / byte-range locks are not implemented). Chunks use server-side envelope encryption (`AES-256-GCM` DEKs wrapped by share KEKs) to enable live SCIM offboarding, Cedar path/label policies, and native Finder/Explorer mounting. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#35-concurrency-file-locking--conflict-model) for the full threat model and HA scaling design.

---

## Deploy with Docker

Spin up the full stack (**BastionFS + MinIO S3 + On-Prem Authentik**):

```bash
BASTION_ADMIN_TOKEN=$(openssl rand -hex 24) \
BASTION_SCIM_TOKEN=$(openssl rand -hex 24) \
BASTION_MASTER_KEY=$(openssl rand -hex 32) \
AUTHENTIK_SECRET_KEY=$(openssl rand -hex 32) \
docker compose -f deploy/docker-compose.yml up -d
```

---

## Documentation & Configuration

- **Installation Guide (Linux, macOS, Windows & Docker):** [`docs/INSTALL.md`](docs/INSTALL.md)
- **Architecture & Threat Model:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Example Server Config:** [`config/server.example.toml`](config/server.example.toml)
- **Example Cedar Policies:** [`config/policies.cedar`](config/policies.cedar)
- **Hardened Linux `systemd` Unit:** [`deploy/bastionfs.service`](deploy/bastionfs.service)

## Contributing & Feedback

Security reviews, threat-model feedback, bug reports, and PRs are welcome! Open an issue to discuss architecture ideas or report security findings.

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
