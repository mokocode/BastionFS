#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== 1. Building bastion-server and bastion CLI ==="
cargo build --quiet --bin bastion-server --bin bastion

SERVER_BIN="$ROOT_DIR/target/debug/bastion-server"
CLI_BIN="$ROOT_DIR/target/debug/bastion"

DEMO_DIR="$(mktemp -d /tmp/bastionfs-demo.XXXXXX)"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$DEMO_DIR"
}
trap cleanup EXIT

mkdir -p "$DEMO_DIR/chunks" "$DEMO_DIR/pki"

echo "=== 2. Generating air-gapped Ed25519 JWKS + OIDC ID token for alice@defense.example ==="
python3 - "$DEMO_DIR" <<'PY'
import base64, json, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

demo_dir = sys.argv[1]
priv = Ed25519PrivateKey.generate()
pub_raw = priv.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

jwks = {
    "keys": [{
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": "demo-ed25519-1",
        "use": "sig",
        "alg": "EdDSA",
        "x": b64u(pub_raw),
    }]
}
with open(f"{demo_dir}/authentik-jwks.json", "w") as f:
    json.dump(jwks, f)

now = int(time.time())
header = b64u(json.dumps({"alg": "EdDSA", "kid": "demo-ed25519-1", "typ": "JWT"}).encode())
# Minimal OIDC token (empty groups, no clearance) -> proves SCIM supplies live permissions!
claims = b64u(json.dumps({
    "iss": "https://auth.airgap.local/application/o/bastionfs/",
    "aud": "bastionfs",
    "sub": "alice-uuid-001",
    "preferred_username": "alice@defense.example",
    "groups": [],
    "exp": now + 600,
    "nbf": now - 10,
}).encode())
sig = b64u(priv.sign(f"{header}.{claims}".encode()))
with open(f"{demo_dir}/alice.jwt", "w") as f:
    f.write(f"{header}.{claims}.{sig}")
PY

ALICE_JWT="$(cat "$DEMO_DIR/alice.jwt")"
export BASTION_ADMIN_TOKEN="demo-admin-token-999"
export BASTION_SCIM_TOKEN="demo-scim-token-888"
export BASTION_MASTER_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"

cat > "$DEMO_DIR/server.toml" <<EOF
[server]
listen_quic = "127.0.0.1:14433"
listen_auth_http = "127.0.0.1:18443"
auth_tls_enabled = true
data_dir = "$DEMO_DIR/chunks"
metadata_db = "$DEMO_DIR/metadata.sqlite"
directory_db = "$DEMO_DIR/directory.sqlite"
audit_db = "$DEMO_DIR/audit.sqlite"
policy_file = "$ROOT_DIR/config/policies.cedar"
pki_dir = "$DEMO_DIR/pki"
air_gapped = true

[session]
cert_ttl_secs = 3600

[[idp]]
name = "authentik-internal"
kind = "authentik"
issuer = "https://auth.airgap.local/application/o/bastionfs/"
audience = "bastionfs"
groups_claim = "groups"
static_jwks_path = "$DEMO_DIR/authentik-jwks.json"
EOF

echo "=== 3. Starting bastion-server (QUIC/mTLS :14433 + Native HTTPS :18443, air-gapped) ==="
RUST_LOG=warn "$SERVER_BIN" "$DEMO_DIR/server.toml" > "$DEMO_DIR/server.log" 2>&1 &
SERVER_PID=$!

CA_CERT="$DEMO_DIR/pki/ca.crt"
for _ in $(seq 1 40); do
  if [[ -f "$CA_CERT" ]] && curl -sf --cacert "$CA_CERT" https://localhost:18443/v1/health >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
echo "Server ready! Native HTTPS /v1/health: $(curl -sf --cacert "$CA_CERT" https://localhost:18443/v1/health)"

echo ""
echo "=== 4. SCIM 2.0: Provisioning alice@defense.example + group 'project-nord' over HTTPS ==="
ALICE_ID="$(curl -sf --cacert "$CA_CERT" \
  -X POST https://localhost:18443/scim/v2/Users \
  -H "Authorization: Bearer $BASTION_SCIM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "userName": "alice@defense.example",
    "displayName": "Alice Engineer",
    "active": true,
    "urn:ietf:params:scim:schemas:extension:bastionfs:2.0:User": {
      "clearance": 3,
      "compartments": ["nord-radar"]
    }
  }' | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

curl -sf --cacert "$CA_CERT" \
  -X POST https://localhost:18443/scim/v2/Groups \
  -H "Authorization: Bearer $BASTION_SCIM_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"displayName\": \"project-nord\", \"members\": [{\"value\": \"$ALICE_ID\"}]}" >/dev/null
echo "SCIM provisioned: alice@defense.example (id=$ALICE_ID, clearance=3, group=project-nord, compartment=nord-radar)"

SESSION_FILE="$DEMO_DIR/session.json"

echo ""
echo "=== 5. Zero Trust CSR Login (private key generated locally and never leaves client) ==="
"$CLI_BIN" --session-file "$SESSION_FILE" --ca "$CA_CERT" login \
  --auth-url https://localhost:18443 \
  --quic 127.0.0.1:14433 \
  --idp authentik-internal \
  --token "$ALICE_JWT" \
  --device-id "tpm-workstation-01" \
  --hardware-key

echo ""
echo "=== 6. QUIC / TLS 1.3 mTLS: WhoAmI, Zero Trust shares, and encrypted file CRUD ==="
"$CLI_BIN" --session-file "$SESSION_FILE" whoami
echo "Visible shares for Alice:"
"$CLI_BIN" --session-file "$SESSION_FILE" shares

"$CLI_BIN" --session-file "$SESSION_FILE" mkdir defense-nord /specs
printf "CLASSIFIED RADAR SPECIFICATION v1 (CLEAN)\n" > "$DEMO_DIR/v1.txt"
"$CLI_BIN" --session-file "$SESSION_FILE" write defense-nord /specs/radar.txt "$DEMO_DIR/v1.txt"
echo "Content read over QUIC/mTLS:"
"$CLI_BIN" --session-file "$SESSION_FILE" read defense-nord /specs/radar.txt

echo ""
echo "=== 7. Ransomware simulation + instant rollback from immutable version history ==="
printf "RANSOMWARE-ENCRYPTED-GARBAGE!!!\n" > "$DEMO_DIR/ransom.txt"
"$CLI_BIN" --session-file "$SESSION_FILE" write defense-nord /specs/radar.txt "$DEMO_DIR/ransom.txt"
echo "After ransomware overwrite:"
"$CLI_BIN" --session-file "$SESSION_FILE" read defense-nord /specs/radar.txt
echo "Available immutable versions:"
"$CLI_BIN" --session-file "$SESSION_FILE" versions defense-nord /specs/radar.txt
"$CLI_BIN" --session-file "$SESSION_FILE" restore defense-nord /specs/radar.txt 1
echo "After rollback to v1:"
"$CLI_BIN" --session-file "$SESSION_FILE" read defense-nord /specs/radar.txt

echo ""
echo "=== 8. Cedar Forbid rule: Deleting a classified file without security-admins is denied ==="
if "$CLI_BIN" --session-file "$SESSION_FILE" rm defense-nord /specs/radar.txt 2>&1; then
  echo "ERROR: delete should have been denied!"
  exit 1
else
  echo "(Expected: Cedar denied deletion on classified share!)"
fi

echo ""
echo "=== 9. Online KEK rotation + Tamper-Evident Audit Chain verification ==="
curl -sf --cacert "$CA_CERT" \
  -X POST https://localhost:18443/v1/admin/rotate-kek \
  -H "Authorization: Bearer $BASTION_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"share": "defense-nord"}'
echo ""
"$CLI_BIN" admin verify-audit --db "$DEMO_DIR/audit.sqlite"

echo ""
echo "=== 10. SCIM Offboarding (active=false) -> immediate access cutoff ==="
curl -sf --cacert "$CA_CERT" \
  -X PATCH "https://localhost:18443/scim/v2/Users/$ALICE_ID" \
  -H "Authorization: Bearer $BASTION_SCIM_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"Operations": [{"op": "Replace", "value": {"active": false}}]}' >/dev/null
echo "SCIM set active=false for alice@defense.example. Testing next QUIC call:"
if "$CLI_BIN" --session-file "$SESSION_FILE" ls defense-nord /specs 2>&1; then
  echo "ERROR: deactivated user should have been rejected!"
  exit 1
else
  echo "(Expected: Deactivated user was immediately rejected with SessionInvalid!)"
fi

echo ""
echo "=== DEMO COMPLETED SUCCESSFULLY ==="
