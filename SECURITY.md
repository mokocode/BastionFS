# Security Policy

## Reporting a Vulnerability

BastionFS is designed for high-security enterprise and defense environments. If you discover a security vulnerability, please **do not** open a public GitHub issue.

Instead, report it privately to the repository maintainers via GitHub Security Advisories (Private Vulnerability Reporting) with:
- A clear description of the issue and affected crate(s)
- Reproduction steps or a minimal proof of concept
- Any suggested mitigation or patch

## Security Architecture Summary

- **Transport:** QUIC with mandatory TLS 1.3 mTLS (`ALPN: bastionfs/1`) and native HTTPS on the Auth/Admin/SCIM API.
- **Key Privacy:** Client CSR mode generates ECDSA P-256 keypairs locally so private keys never leave the client device.
- **Data at Rest:** Server-side AES-256-GCM envelope encryption with a fresh 256-bit DEK per chunk, share-bound AAD, and a sealed keystore supporting online KEK rotation.
- **Authorization:** Default-deny Cedar RBAC + ABAC/MAC policies evaluated on every request, overlaid with live SCIM 2.0 directory state.
- **Auditing:** Tamper-evident SHA-256 hash-chained audit log verifiable locally and remotely.
- **Token Separation:** Administrative (`/v1/admin/*`, `/metrics`) and provisioning (`/scim/v2/*`) APIs enforce separate Bearer tokens compared in constant time and fail closed when unconfigured.
