# BastionFS — Architecture and Security Specification (v1.1.0)

**Goal:** Replace SMB + Kerberos with a modern, Zero Trust network filesystem written in **Rust**, designed for high-security enterprises and defense environments — supporting both connected corporate networks (**Microsoft Entra ID / Authentik**) and fully isolated/air-gapped zones (**on-prem Authentik + internal PKI**).

## 1. Design Choices

- **Language:** Rust (memory safety, no GC pauses, `rustls`, `quinn`, `cedar-policy`).
- **Network Model:** Hybrid — works both online (Entra ID / Authentik with OIDC Discovery + PKCE loopback) and air-gapped (static local JWKS + persistent internal PKI).
- **Platform:** Linux server; OS-agnostic Rust client core with OS-specific mount adapters (Linux FUSE3 via `--features fuse` implemented; macOS FSKit / Windows WinFsp planned).
- **Transport & PKI:** QUIC (TLS 1.3 + mandatory mTLS) with ALPN `bastionfs/1` + native HTTPS on the Auth/Admin/SCIM API. Pluggable `CertificateAuthority` supporting:
  1. Built-in `InternalCa` signing client-generated PKCS#10 CSRs so private keys never leave the client device.
  2. `ExternalSignerCa` bridge to external PKI services (HashiCorp Vault PKI / `step-ca` / EJBCA / HSM).
  3. BYO-PKI / corporate smartcard mTLS verified against trusted customer CAs + live SCIM `DirectoryStore`.
- **Storage, Versioning & Key Management:** Encrypted content-addressed chunk store (`LocalDiskChunkStore` or AWS SigV4 `S3ChunkStore` for S3/MinIO/Ceph + `CachedChunkStore` for ciphertext) + Server-side Envelope Encryption (unique AES-256-GCM DEK per chunk wrapped with a versioned share KEK) + persistent `SealedKeyStore` with zero-downtime online KEK rotation. Immutable file versioning (`file_versions`) for instant ransomware recovery + safe `POST /v1/admin/gc` that preserves all referenced versions.
- **Metadata & HA State:** Pluggable `MetadataStore`, `IdentityDirectory`, and `SessionStore` traits with both **SQLite WAL** (single-node / air-gapped) and **PostgreSQL 16** (`PostgresMetadataStore`, `PostgresIdentityDirectory`, `PostgresSessionStore` via `BASTION_POSTGRES_URL`) for multi-node HA clusters with cross-node instant session revocation.
- **Access Control & Provisioning:** Cedar (RBAC + ABAC/MAC, default-deny) with live hot-reload (`/v1/admin/reload-policy`) + **SCIM 2.0** (`/scim/v2/Users`, `/scim/v2/Groups`, protected by a dedicated `scim_token`) backed by SQLite `DirectoryStore` so group, clearance, and offboarding changes from Entra ID / Authentik take effect immediately on open QUIC connections without re-login.
- **Auditing & Observability:** Tamper-evident SHA-256 hash-chained `AuditLog` verifiable locally or remotely, cursor-based SIEM NDJSON/JSONL export (`GET /v1/admin/audit/export`), and Bearer-protected Prometheus `/metrics`.
- **Administration:** Declarative TOML config + Bearer-protected Admin API + CLI + embedded air-gapped Admin Web-UI (`GET /admin`).

## 2. Crate Structure

- `bastion-proto`: Wire protocol messages, length-prefixed framing, file metadata types, and Auth/Admin/PKI DTOs.
- `bastion-crypto`: AES-256-GCM envelope encryption, persistent `SealedKeyStore` with KEK rotation, internal/external `CertificateAuthority`, and CSR signing.
- `bastion-policy`: Cedar policy engine for RBAC + ABAC/MAC.
- `bastion-storage`: `ChunkStore` (`LocalDiskChunkStore`, `S3ChunkStore`, `CachedChunkStore`), `SqliteMetadataStore`, `DirectoryStore`, and hash-chained `AuditLog`.
- `bastion-auth`: OIDC configuration, JWT/JWKS verification (online + air-gapped), PKCE helpers, and instant session revocation.
- `bastion-server`: Server binary (QUIC/mTLS + Native HTTPS Auth/Admin/SCIM API + embedded Admin Web-UI).
- `bastion-client-core`: OS-agnostic client core (OIDC PKCE loopback login, CSR exchange, QUIC/mTLS client, Linux FUSE3 adapter).
- `bastion-cli`: User and administrator CLI (`bastion login`, `whoami`, `shares`, `ls`, `mkdir`, `write`, `read`, `versions`, `restore`, `rm`, `mount`, `admin`).
