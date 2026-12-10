#!/usr/bin/env bash
set -euo pipefail

# Reproducible BastionFS throughput + metadata latency benchmark
# Runs an isolated local QUIC/mTLS server (127.0.0.1) in release mode.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== 1. Building bastion-server and bastion CLI (--release) ==="
cargo build --release --quiet --bin bastion-server --bin bastion

SERVER_BIN="$ROOT_DIR/target/release/bastion-server"
CLI_BIN="$ROOT_DIR/target/release/bastion"

BENCH_DIR="$(mktemp -d /tmp/bastionfs-bench.XXXXXX)"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$BENCH_DIR"
}
trap cleanup EXIT

mkdir -p "$BENCH_DIR/chunks" "$BENCH_DIR/pki"

python3 - "$BENCH_DIR" <<'PY'
import base64, json, os, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

d = sys.argv[1]
priv = Ed25519PrivateKey.generate()
pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

jwks = {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "bench-1", "use": "sig", "alg": "EdDSA", "x": b64u(pub)}]}
open(f"{d}/jwks.json", "w").write(json.dumps(jwks))

now = int(time.time())
hdr = b64u(json.dumps({"alg": "EdDSA", "kid": "bench-1", "typ": "JWT"}).encode())
clm = b64u(json.dumps({
    "iss": "https://bench.local/",
    "aud": "bastionfs",
    "sub": "bench-user",
    "preferred_username": "bench@bastion.local",
    "groups": ["engineering", "project-nord"],
    "clearance": 3,
    "compartments": ["nord-radar"],
    "exp": now + 600,
    "nbf": now - 10,
}).encode())
sig = b64u(priv.sign(f"{hdr}.{clm}".encode()))
open(f"{d}/user.jwt", "w").write(f"{hdr}.{clm}.{sig}")
open(f"{d}/payload.bin", "wb").write(os.urandom(16 * 1024 * 1024))
open(f"{d}/tiny.bin", "wb").write(b"bench-metadata-entry")
PY

USER_JWT="$(cat "$BENCH_DIR/user.jwt")"
export BASTION_ADMIN_TOKEN="bench-admin-token"
export BASTION_SCIM_TOKEN="bench-scim-token"
export BASTION_MASTER_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"

cat > "$BENCH_DIR/server.toml" <<EOF
[server]
listen_quic = "127.0.0.1:24433"
listen_auth_http = "127.0.0.1:28443"
auth_tls_enabled = true
data_dir = "$BENCH_DIR/chunks"
metadata_db = "$BENCH_DIR/metadata.sqlite"
directory_db = "$BENCH_DIR/directory.sqlite"
audit_db = "$BENCH_DIR/audit.sqlite"
policy_file = "$ROOT_DIR/config/policies.cedar"
pki_dir = "$BENCH_DIR/pki"
air_gapped = true

[session]
cert_ttl_secs = 3600

[[idp]]
name = "authentik-internal"
kind = "authentik"
issuer = "https://bench.local/"
audience = "bastionfs"
groups_claim = "groups"
static_jwks_path = "$BENCH_DIR/jwks.json"
EOF

RUST_LOG=error "$SERVER_BIN" "$BENCH_DIR/server.toml" > "$BENCH_DIR/server.log" 2>&1 &
SERVER_PID=$!

CA_CERT="$BENCH_DIR/pki/ca.crt"
for _ in $(seq 1 50); do
  if [[ -f "$CA_CERT" ]] && curl -sf --cacert "$CA_CERT" https://localhost:28443/v1/health >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

SESSION_FILE="$BENCH_DIR/session.json"
"$CLI_BIN" --session-file "$SESSION_FILE" --ca "$CA_CERT" login \
  --auth-url https://localhost:28443 \
  --quic 127.0.0.1:24433 \
  --idp authentik-internal \
  --token "$USER_JWT" \
  --device-id "bench-host" \
  --hardware-key >/dev/null

echo ""
echo "=== 2. Data Plane Throughput (16 MiB, AES-256-GCM + QUIC/mTLS + Cedar + AuditLog) ==="
python3 - "$CLI_BIN" "$SESSION_FILE" "$BENCH_DIR" <<'PY'
import subprocess, sys, time

cli, sess, d = sys.argv[1], sys.argv[2], sys.argv[3]
size_mb = 16.0

t0 = time.perf_counter()
subprocess.run([cli, "--session-file", sess, "write", "engineering-docs", "/bench16m.bin", f"{d}/payload.bin"], check=True, stdout=subprocess.DEVNULL)
t_write = time.perf_counter() - t0

t0 = time.perf_counter()
res = subprocess.run([cli, "--session-file", sess, "read", "engineering-docs", "/bench16m.bin"], check=True, stdout=subprocess.PIPE)
t_read = time.perf_counter() - t0
assert len(res.stdout) == 16 * 1024 * 1024

print(f"Write 16 MiB (CLI process + QUIC/mTLS + AES-256-GCM): {t_write:.3f}s ({size_mb / t_write:.1f} MiB/s)")
print(f"Read  16 MiB (CLI process + QUIC/mTLS + AES-256-GCM): {t_read:.3f}s ({size_mb / t_read:.1f} MiB/s)")

print("\n=== 3. Metadata Throughput (200 sequential small-file writes + Cedar + AuditLog, then ls 200) ===")
subprocess.run([cli, "--session-file", sess, "mkdir", "engineering-docs", "/meta"], check=True, stdout=subprocess.DEVNULL)
# Measure sustained single-process QUIC throughput via `bastion push` of 200 files
import os
os.makedirs(f"{d}/many", exist_ok=True)
tiny = open(f"{d}/tiny.bin", "rb").read()
for i in range(200):
    open(f"{d}/many/f_{i:03d}.txt", "wb").write(tiny)

t0 = time.perf_counter()
subprocess.run([cli, "--session-file", sess, "push", f"{d}/many", "engineering-docs", "/meta"], check=True, stdout=subprocess.DEVNULL)
t_push = time.perf_counter() - t0

t0 = time.perf_counter()
subprocess.run([cli, "--session-file", sess, "ls", "engineering-docs", "/meta"], check=True, stdout=subprocess.DEVNULL)
t_ls = time.perf_counter() - t0

print(f"Push 200 encrypted files (single QUIC conn, Cedar + SHA-256 AuditLog per file): {t_push:.3f}s ({200 / t_push:.1f} files/s, {t_push * 1000 / 200:.2f} ms/file)")
print(f"List 200 entries (single QUIC ls + Cedar + AuditLog): {t_ls * 1000:.2f} ms")
PY
