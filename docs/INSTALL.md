# Installing BastionFS

This guide covers installing the **BastionFS Server** (Linux / Docker) and the **BastionFS Client (`bastion`)** on **Linux**, **macOS**, and **Windows**.

---

## 1. Linux Server (`bastion-server`)

### Option A: Native Binary + Hardened `systemd` Service

#### Prerequisites (Debian / Ubuntu)
```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config git curl ca-certificates
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

#### Build & Install
```bash
git clone https://github.com/mokocode/BastionFS.git
cd BastionFS
cargo build --release --bin bastion-server --bin bastion

sudo install -m 0755 target/release/bastion-server /usr/local/bin/bastion-server
sudo install -m 0755 target/release/bastion /usr/local/bin/bastion
```

#### Configure & Start Service
```bash
sudo useradd --system --home-dir /var/lib/bastionfs --create-home bastion
sudo mkdir -p /etc/bastionfs /var/lib/bastionfs/chunks /var/lib/bastionfs/pki
sudo cp config/server.example.toml /etc/bastionfs/server.toml
sudo cp config/policies.cedar /etc/bastionfs/policies.cedar
sudo chown -R bastion:bastion /var/lib/bastionfs /etc/bastionfs

# Generate secrets (Admin, SCIM, Master Key)
sudo tee /etc/bastionfs/bastionfs.env >/dev/null <<EOF
BASTION_ADMIN_TOKEN=$(openssl rand -hex 24)
BASTION_SCIM_TOKEN=$(openssl rand -hex 24)
BASTION_MASTER_KEY=$(openssl rand -hex 32)
EOF
sudo chmod 0600 /etc/bastionfs/bastionfs.env
sudo chown bastion:bastion /etc/bastionfs/bastionfs.env

# Edit /etc/bastionfs/server.toml (set tls_dns_names, IdP issuer/audience, etc.)
sudo cp deploy/bastionfs.service /etc/systemd/system/bastionfs.service
sudo systemctl daemon-reload
sudo systemctl enable --now bastionfs
sudo systemctl status bastionfs
```

#### Firewall Ports
- **`4433/udp`** — QUIC + mandatory TLS 1.3 mTLS (file traffic)
- **`8443/tcp`** — Native HTTPS (OIDC token exchange, SCIM 2.0, Admin API, `/metrics`, and Admin Web-UI at `/admin`)

On first startup, the server generates its persistent internal Root CA at `/var/lib/bastionfs/pki/ca.crt`. Distribute `ca.crt` to clients connecting via the internal CA.

---

### Option B: Docker Compose (Single-Node + MinIO + On-Prem Authentik)
```bash
git clone https://github.com/mokocode/BastionFS.git
cd BastionFS

BASTION_ADMIN_TOKEN=$(openssl rand -hex 24) \
BASTION_SCIM_TOKEN=$(openssl rand -hex 24) \
BASTION_MASTER_KEY=$(openssl rand -hex 32) \
AUTHENTIK_SECRET_KEY=$(openssl rand -hex 32) \
docker compose -f deploy/docker-compose.yml up -d
```

### Option C: Multi-Node HA (2× BastionFS + PostgreSQL 16 + MinIO)
```bash
BASTION_ADMIN_TOKEN=$(openssl rand -hex 24) \
BASTION_SCIM_TOKEN=$(openssl rand -hex 24) \
BASTION_MASTER_KEY=$(openssl rand -hex 32) \
BASTION_PG_PASS=$(openssl rand -hex 16) \
docker compose -f deploy/docker-compose.ha.yml up -d
```

---

## 2. Linux Client (`bastion` CLI + FUSE3 Mount)

### Prerequisites (Debian / Ubuntu)
```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config git curl libfuse3-dev fuse3
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

### Install CLI (with FUSE3 Mount Support)
```bash
git clone https://github.com/mokocode/BastionFS.git
cd BastionFS
cargo install --path crates/bastion-cli --features bastion-client-core/fuse
```
*(Omit `--features bastion-client-core/fuse` if you only need the CLI without FUSE3.)*

### Login & Mount
```bash
# OIDC + local CSR login (private key never leaves your machine)
bastion --ca /path/to/ca.crt login \
  --auth-url https://fs.internal.example:8443 \
  --quic 10.0.0.10:4433 \
  --server-name fs.internal.example \
  --idp authentik-internal \
  --issuer https://auth.internal.example/application/o/bastionfs/

# Mount a share locally via FUSE3
mkdir -p ~/mnt/defense-nord
bastion mount defense-nord ~/mnt/defense-nord
```

---

## 3. macOS Client (`bastion` CLI)

### Prerequisites
1. Install Xcode Command Line Tools:
   ```bash
   xcode-select --install
   ```
2. Install Rust via [rustup.rs](https://rustup.rs/):
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   source "$HOME/.cargo/env"
   ```

### Install `bastion`
```bash
git clone https://github.com/mokocode/BastionFS.git
cd BastionFS
cargo install --path crates/bastion-cli
```

### Login & Usage
```bash
# OIDC + local CSR login
bastion --ca ~/ca.crt login \
  --auth-url https://fs.internal.example:8443 \
  --quic 10.0.0.10:4433 \
  --server-name fs.internal.example \
  --idp authentik-internal \
  --issuer https://auth.internal.example/application/o/bastionfs/

# Browse, transfer, version-restore, and sync directories over QUIC/mTLS
bastion whoami
bastion shares
bastion ls defense-nord /
bastion push ./local-dir defense-nord /remote-dir
bastion pull defense-nord /remote-dir ./downloaded
bastion versions defense-nord /remote-dir/spec.pdf
bastion restore defense-nord /remote-dir/spec.pdf 1
# Mount natively in macOS Finder (no macFUSE / kernel extensions required!)
bastion mount defense-nord ~/mnt/defense-nord
```
> **How macOS Finder mount works:** `bastion mount` starts a localhost-only (`127.0.0.1`) RFC 4918 WebDAV bridge backed by your authenticated QUIC + TLS 1.3 mTLS session, mounts it via macOS's built-in `mount_webdav`, and opens Finder automatically. Press `Ctrl+C` to unmount cleanly. All macOS junk files (`.DS_Store`, `._*`) are kept ephemeral in memory and never uploaded to classified shares.

---

## 4. Windows Client (`bastion.exe`)

### Prerequisites
1. Install **Rust** from [rustup.rs](https://rustup.rs/) (follow the prompt to install **Visual Studio C++ Build Tools**, required for bundled SQLite and `ring`).
2. Install **Git**:
   ```powershell
   winget install Git.Git
   ```

### Install `bastion.exe` (PowerShell)
```powershell
git clone https://github.com/mokocode/BastionFS.git
cd BastionFS
cargo install --path crates/bastion-cli
```
This installs `bastion.exe` into `%USERPROFILE%\.cargo\bin\bastion.exe`.

### Login & Usage (PowerShell)
```powershell
$SessionFile = "$env:USERPROFILE\.bastionfs\session.json"

# OIDC + local CSR login (Entra ID or Authentik)
bastion --session-file $SessionFile --ca C:\path\to\ca.crt login `
  --auth-url https://fs.internal.example:8443 `
  --quic 10.0.0.10:4433 `
  --server-name fs.internal.example `
  --idp entra-corp `
  --issuer https://login.microsoftonline.com/<TENANT_ID>/v2.0

# Browse, sync, and mount files over QUIC/mTLS
bastion whoami
bastion shares
bastion ls defense-nord /
bastion push .\local-folder defense-nord /remote-folder
bastion pull defense-nord /remote-folder .\downloaded

# Mount in Windows Explorer via localhost WebDAV bridge
bastion mount defense-nord Z:
```

---

## 5. Connecting with BYO-PKI / Corporate Smartcard Certificates (All OSes)

If your organization issues client certificates externally (AD CS, Intune/SCEP, Vault Agent, Smartcard) and trusts that CA in `server.toml` (`trusted_client_ca_paths`), you can bypass `bastion login` completely:

```bash
bastion \
  --cert /path/to/user.crt \
  --key /path/to/user.key \
  --ca /path/to/server-ca.crt \
  --quic-addr 10.0.0.10:4433 \
  --sni fs.internal.example \
  ls defense-nord /
```
