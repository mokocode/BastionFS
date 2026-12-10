# BastionFS — Architecture and Security Specification (v0.5.0)

**Goal:** Replace SMB + Kerberos with a modern, Zero Trust network filesystem written in **Rust**, designed for high-security enterprises and defense environments — supporting both connected corporate networks (**Microsoft Entra ID / Authentik**) and fully isolated/air-gapped zones (**on-prem Authentik or static Ed25519 JWKS + internal PKI**).

---

## 1. Design Choices

- **Language:** Rust (memory safety, no GC pauses, `rustls`, `quinn`, `cedar-policy`).
- **Network Model:** Hybrid — works both online (Entra ID / Authentik with OIDC Discovery + PKCE loopback) and air-gapped (static local JWKS + persistent internal PKI).
- **Platform:** Linux server; OS-agnostic Rust client core with native OS mounts:
  - **Linux:** FUSE3 (`--features fuse`) or localhost WebDAV (`--webdav`).
  - **macOS:** Native Finder mount via localhost-only (`127.0.0.1`) RFC 4918 WebDAV bridge (`bastion mount`), zero macFUSE or kernel extensions required.
  - **Windows:** Native File Explorer drive mount via localhost-only (`127.0.0.1`) WebDAV bridge (`bastion mount` + `net use`).
- **Transport & PKI:** QUIC (TLS 1.3 + mandatory mTLS) with ALPN `bastionfs/1` + native HTTPS on the Auth/Admin/SCIM/Updates API. Pluggable `CertificateAuthority` supporting:
  1. Built-in `InternalCa` signing client-generated PKCS#10 CSRs so private keys never leave the client device.
  2. `ExternalSignerCa` bridge to external PKI services (HashiCorp Vault PKI / `step-ca` / EJBCA / HSM).
  3. BYO-PKI / corporate smartcard mTLS verified against trusted customer CAs + live SCIM `DirectoryStore`.
- **Storage, Versioning & Key Management:** Encrypted content-addressed chunk store (`LocalDiskChunkStore` or AWS SigV4 `S3ChunkStore` for S3/MinIO/Ceph + `CachedChunkStore` for ciphertext) + Server-side Envelope Encryption (unique AES-256-GCM DEK per 1 MiB chunk wrapped with a versioned share KEK) + persistent `SealedKeyStore` with zero-downtime online KEK rotation. Immutable file versioning (`file_versions`) for instant ransomware recovery + safe `POST /v1/admin/gc` that preserves all referenced versions.
- **Metadata & HA State:** Pluggable `MetadataStore`, `IdentityDirectory`, and `SessionStore` traits with both **SQLite WAL** (single-node / air-gapped) and **PostgreSQL 16** (`PostgresMetadataStore`, `PostgresIdentityDirectory`, `PostgresSessionStore` via `BASTION_POSTGRES_URL`) for multi-node HA clusters with cross-node instant session revocation.
- **Access Control & Provisioning:** Cedar (RBAC + ABAC/MAC, default-deny) with live hot-reload (`/v1/admin/reload-policy`) + **SCIM 2.0** (`/scim/v2/Users`, `/scim/v2/Groups`, protected by a dedicated `scim_token`) backed by `DirectoryStore` so group, clearance, and offboarding changes take effect **immediately** on open QUIC connections without re-login.
- **Fleet Version Governance & Updates:** Operators choose `client_updates.mode = "mdm"` (Intune / Jamf / apt / Homebrew with `recommended_client_version` and hard `min_client_version` `426 Upgrade Required` enforcement) or `mode = "builtin"` (server hosts offline Ed25519-signed binaries via `bastion admin keygen-release` / `sign-release`, and clients verify the offline Ed25519 signature before installing).
- **Auditing & Observability:** Tamper-evident SHA-256 hash-chained `AuditLog` verifiable locally or remotely, cursor-based SIEM NDJSON/JSONL export (`GET /v1/admin/audit/export`), and Bearer-protected Prometheus `/metrics`.
- **Administration:** Declarative TOML config + Bearer-protected Admin API + CLI + embedded air-gapped Admin Web-UI (`GET /admin`).

---

## 2. Crate Structure

- `bastion-proto`: Wire protocol messages, compact binary framing, file metadata types, semver governance helpers, and Auth/Admin/PKI/Update DTOs.
- `bastion-crypto`: AES-256-GCM envelope encryption, persistent `SealedKeyStore` with KEK rotation, internal/external `CertificateAuthority`, hardware attestation verification (`key_provider.rs`), and offline Ed25519 release signing/verification (`release_sign.rs`).
- `bastion-policy`: Cedar policy engine for RBAC + ABAC/MAC.
- `bastion-storage`: `ChunkStore` (`LocalDiskChunkStore`, `S3ChunkStore`, `CachedChunkStore`), `SqliteMetadataStore`, `PostgresMetadataStore`, `DirectoryStore`, `PostgresIdentityDirectory`, `PostgresSessionStore`, and hash-chained `AuditLog`.
- `bastion-auth`: OIDC configuration, JWT/JWKS verification (online + air-gapped), PKCE helpers, and instant session revocation.
- `bastion-server`: Server binary (QUIC/mTLS + Native HTTPS Auth/Admin/SCIM/Updates API + embedded Admin Web-UI).
- `bastion-client-core`: OS-agnostic client core (OIDC PKCE loopback login, CSR exchange, QUIC/mTLS client with keep-alive + auto-reconnect, localhost WebDAV bridge, Linux FUSE3 adapter, verified update downloader).
- `bastion-cli`: User and administrator CLI (`bastion login`, `whoami`, `shares`, `ls`, `mkdir`, `write`, `read`, `versions`, `restore`, `rm`, `label`, `push`, `pull`, `mount`, `update`, `admin`).

---

## 3. Security Architecture & Operational Deep Dive

### 3.1 Localhost WebDAV Bridge Attack Surface & Loopback Isolation

On **macOS** and **Windows**, `bastion mount` (`crates/bastion-client-core/src/webdav.rs`) exposes a local RFC 4918 WebDAV adapter so **Finder** (`mount_webdav`) and **File Explorer** (`net use`) can mount shares without kernel extensions or third-party kexts (`macFUSE` / `WinFsp`). All traffic leaving the host remains **100% QUIC + TLS 1.3 mTLS**.

Because loopback TCP (`127.0.0.1`) is shared across local processes on an OS, BastionFS hardens the local surface with the following controls:

- **Strict Loopback Binding:** The bridge binds exclusively to `127.0.0.1:<ephemeral_port>` and is never reachable from LAN/VPN interfaces.
- **Per-Mount CSPRNG Capability Token (+ Optional Basic Auth):** At mount startup, `start_localhost_webdav` generates a fresh random per-mount token from two CSPRNG UUIDv4 values (64 hex chars, >244 bits of entropy). macOS `mount_webdav` and Windows Explorer connect via the secret capability URL `http://127.0.0.1:<port>/<token>/` (avoiding OS restrictions against HTTP Basic Auth on unencrypted `http://`), while CLI/HTTP tools may also authenticate via `Authorization: Basic` (`bastion:<token>`). Both paths are verified in constant time via SHA-256 digest comparison (`constant_time_eq`); any unauthenticated local probe on `127.0.0.1` immediately receives `401 Unauthorized`.
- **Ephemeral OS Dotfile Isolation:** Finder artifacts (`.DS_Store`, `._*` AppleDouble resource forks, `.Spotlight-V100`, `.Trashes`) are intercepted in an ephemeral in-memory map and **never uploaded** to classified remote shares.
- **Zero Cached Plaintext on Disk:** Decrypted file bytes are streamed per request between QUIC/mTLS and the OS VFS; no plaintext mirror directory is maintained on disk.
- **Shared Multi-User Endpoint Guidance:** On untrusted multi-user machines where local administrators or same-UID peer processes might inspect process arguments (`ps`), `mount_webdav` argument visibility makes loopback HTTP mounting less isolated than kernel VFS mounts. On shared Linux hosts, prefer **Linux FUSE3** (`--features fuse` with OS mount namespace/user permissions) or direct **`bastion push` / `pull` / `read` / `write`** CLI commands.

---

### 3.2 Metadata Scaling, High Availability (HA) & Backup / Failover

BastionFS separates **control/metadata state** from **immutable encrypted chunk objects** so single-node deployments remain zero-dependency while enterprise clusters scale horizontally:

| Deployment Profile | Metadata, SCIM & Sessions | Encrypted Chunks | Concurrency & Failover |
| :--- | :--- | :--- | :--- |
| **Single-Node / Edge / Air-Gap** | **SQLite in WAL mode** (`metadata.sqlite`, `directory.sqlite`, `audit.sqlite`) | `LocalDiskChunkStore` + `CachedChunkStore` | ACID durability (`WAL` + `synchronous=NORMAL`); single-writer lock serialized inside one `bastion-server` process. Ideal for single-site / tactical deployments. |
| **Multi-Node Enterprise HA** | **PostgreSQL 16+** (`PostgresMetadataStore`, `PostgresIdentityDirectory`, `PostgresSessionStore` via `BASTION_POSTGRES_URL`) | **AWS S3 / MinIO / Ceph** (`S3ChunkStore` + `CachedChunkStore`) | Multiple active stateless `bastion-server` replicas behind a load balancer (`deploy/docker-compose.ha.yml`); concurrent MVCC metadata writes + instant cross-node session revocation. |

#### Backup & Disaster Recovery Runbook
1. **Sealed Keystore & Master Key (Critical Custody Separation):**
   - `SealedKeyStore` (`keystore.sealed`) wraps every share KEK with the AES-256-GCM master key (`master.key` or `BASTION_MASTER_KEY`).
   - **Never store `master.key` / `BASTION_MASTER_KEY` in the same backup bucket as encrypted chunks or `keystore.sealed`.** Store `master.key` in an external KMS, HashiCorp Vault, HSM, or offline split custody.
   - Back up `keystore.sealed` + PKI (`ca.crt`, `ca.key`) on every `rotate-kek` event.
2. **Metadata & Sessions:**
   - Single-node SQLite: use online SQLite backup (`sqlite3 ... ".backup ..."`) or filesystem snapshots — never raw-copy an open `.sqlite` without its `-wal`/`-shm` companion files.
   - HA PostgreSQL: enable continuous WAL archiving (`pgBackRest` / streaming standby replicas); `PostgresSessionStore` ensures revocation lists survive replica failover.
3. **Immutable Audit Chain:**
   - Stream `GET /v1/admin/audit/export?since_id=<cursor>` continuously into your external WORM SIEM / log collector and verify chain integrity periodically via `bastion admin verify-audit`.

---

### 3.3 QUIC Transport & Enterprise / Defense Firewalls

BastionFS uses **QUIC (`quinn` + `rustls` TLS 1.3)** exclusively on the data plane to avoid TCP-over-TCP congestion artifacts, eliminate TCP head-of-line blocking across concurrent file chunks, and bind identity directly to mTLS handshake state.

#### Required Firewall Rules
| Plane | Port / Protocol | Direction | Purpose |
| :--- | :--- | :--- | :--- |
| **Data Plane** | `4433/udp` (configurable `listen_quic`) | Client → Server | QUIC + TLS 1.3 mTLS file operations (`ALPN: bastionfs/1`) |
| **Control Plane** | `8443/tcp` (configurable `listen_auth_http`) | Client / IdP / Admin → Server | Native HTTPS Auth CSR exchange, SCIM 2.0, Admin API/UI, `/v1/version`, `/v1/updates/*` |
| **Outbound Egress (Air-Gapped)** | **None (`0` ports)** | Server → Internet | Server requires **zero outbound internet access** when using `air_gapped = true` + `static_jwks_path` (plus `client_updates.mode = "mdm"` or `"builtin"`). |

#### Stateful Firewalls, NAT Timeouts & Strict-UDP Environments
- **NAT / Firewall Idle State:** Many enterprise firewalls expire idle UDP mappings after 30–60 seconds. `BastionClient` sends QUIC keep-alives every **10 seconds** (`max_idle_timeout = 120s`) and automatically performs a fresh mTLS handshake (`open_bi_with_reconnect`) if the OS slept, changed Wi-Fi/VPN, or crossed a dropped NAT mapping.
- **Networks That Block Raw UDP:** BastionFS intentionally does **not** fall back to unauthenticated/TLS-wrapped TCP for the file stream (to avoid protocol downgrade complexity and TCP head-of-line blocking). In networks where perimeter firewalls block `4433/udp` globally:
  1. Permit `4433/udp` explicitly between client subnets and `bastion-server` IP(s), **or**
  2. Encapsulate BastionFS inside an enterprise WireGuard / Tailscale / IPsec overlay tunnel (e.g. `files.example.ts.net` over Tailscale).

---

### 3.4 Hardware Key Enforcement (`device_hardware_backed`) & Cryptographic Attestation

Cedar policies for classified shares commonly require:

```cedar
context.device_hardware_backed == true
```

BastionFS enforces this differently depending on `pki.require_verified_attestation` in `server.toml` so security auditors know **exactly** what guarantees an active session provides:

| Mode (`server.toml` setting) | How `device_hardware_backed` Is Established | Cryptographic Guarantee | Recommended Environment |
| :--- | :--- | :--- | :--- |
| **`pki.require_verified_attestation = true`** *(High-Assurance)* | Server **ignores** any self-reported boolean in `AuthExchangeRequest`. Client must submit a `HardwareAttestation` struct (`attestation_cert_pem` + `csr_signature_hex`) verified by `verify_hardware_attestation` (`crates/bastion-crypto/src/key_provider.rs`). | **Strong cryptographic proof:** Verifies (1) `attestation_cert_pem` is within its validity window (`not_before`..`not_after`) and chains to a root in `trusted_attestation_ca_paths` (TPM 2.0 EK/AIK CA, YubiKey PIV Attestation CA, or Apple Secure Enclave / MDM Attestation CA), and (2) `csr_signature_hex` is a valid **ECDSA-P256-SHA256** signature over the exact client `csr_pem`. Missing or invalid proof downgrades the session to `device_hardware_backed = false`, causing Cedar to deny classified shares. | **Production Classified / Defense / Regulated Shares** |
| **BYO-PKI / Corporate Smartcard mTLS** (`trusted_client_ca_paths` + `external_mtls_hardware_backed = true`) | Client authenticates directly at the TLS 1.3 mTLS layer using a smartcard / YubiKey / MDM-provisioned client certificate issued by an enterprise Hardware CA (no `/v1/auth/exchange`). | **CA-enforced assurance:** Hardware backing relies on the enterprise CA's CP/CPS (non-exportable smartcard/PIV token issuance policies), mapped from live SCIM attributes. | **Enterprise Smartcard / AD CS / PIV Environments** |
| **`pki.require_verified_attestation = false`** *(Default)* | Server trusts the client's declared `device_hardware_backed` flag alongside CSR key generation (`--hardware-key`). | **Self-asserted only:** A modified client software key could claim `true`. Useful for quick local evaluation or environments without an attestation PKI yet. | **Local Evaluation / Staging Only** |

> **Client Key Provider Maturity Note:** Server-side cryptographic verification (`verify_hardware_attestation` in `crates/bastion-crypto/src/key_provider.rs`) is fully implemented and enforced when `require_verified_attestation = true`. On the client side, `AttestedHardwareKeyProvider` is currently a PEM/software reference implementation; native PKCS#11 / YubiKey PIV / TPM 2.0 / Apple Secure Enclave client key-generation drivers are on the roadmap.

---

### 3.5 Concurrency, File Locking & Conflict Model

BastionFS deliberately optimizes for **immutable auditability and ransomware resilience** over stateful server-side byte-range lock tables:

- **Last-Writer-Wins + Automatic Immutable History:** Concurrent full-file uploads (`PUT` / `bastion write`) update the active version atomically in SQLite/PostgreSQL metadata (`put_file_chunks`) using last-writer-wins semantics on the live pointer, while **every prior version is preserved in `file_versions`**. Concurrent writers cannot silently destroy each other's work — any overwritten revision can be inspected or restored instantly with `bastion versions` and `bastion restore`.
- **In-Place Chunk Copy-on-Write (`write_at`):** Random-offset writes (`FsRequest::Write { truncate: false }`, used by Linux FUSE3 `pwrite`) preserve trailing bytes even at `offset == 0`, re-encrypting only the touched 1 MiB chunk(s) with fresh DEKs and nonces.
- **SMB Oplocks / Byte-Range Locks:** Distributed SMB-style opportunistic locks (`oplocks`) and POSIX `fcntl` advisory/mandatory byte-range locks are **not implemented**. Workflows requiring strict single-writer file locks on monolithic binary formats (e.g. multi-user shared `.xlsx` or CAD locking) should coordinate externally or use `bastion versions` for conflict recovery.

---

### 3.6 Server-Side Envelope Encryption vs. Client-Side E2EE

BastionFS implements **per-chunk server-side envelope encryption** (each 1 MiB chunk gets a unique CSPRNG AES-256-GCM DEK wrapped by a share KEK in `SealedKeyStore` with share-bound AAD) rather than client-side zero-knowledge E2EE:

- **Why server-side envelope encryption?**
  - Supports **real-time SCIM 2.0 offboarding and group revocation** on open connections without re-keying or distributing share keys to 100s of client endpoints.
  - Enables **Cedar ABAC/MAC enforcement per path and clearance** alongside native **macOS Finder (`mount_webdav`)**, **Windows Explorer**, and **Linux FUSE3** without requiring client-side keychains per share.
  - Protects chunks at rest on local disks, SANs, and S3/MinIO buckets — compromised object storage or raw disk snapshots yield only ciphertext.
- **Threat Model & Memory Custody:** Because `bastion-server` unwraps chunk DEKs during authorized QUIC/mTLS requests, **an attacker with root/memory-dump access to a running `bastion-server` process can read active unencrypted chunk buffers or wrapped keys in RAM**. Mitigate this by treating `bastion-server` as a Tier-0 hardened host (`deploy/bastionfs.service` sandbox, dedicated service user, strict SSH/admin access) and storing `BASTION_MASTER_KEY` / `master.key` in an external KMS/HSM — never alongside chunk backups.
