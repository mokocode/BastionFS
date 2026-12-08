#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

cargo build --quiet --bin bastion-server --bin bastion

DEMO_DIR="/tmp/bastionfs-live-ui"
rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR/chunks" "$DEMO_DIR/pki"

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

jwks = {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "live-1", "use": "sig", "alg": "EdDSA", "x": b64u(pub_raw)}]}
with open(f"{demo_dir}/jwks.json", "w") as f:
    json.dump(jwks, f)

now = int(time.time())
header = b64u(json.dumps({"alg": "EdDSA", "kid": "live-1", "typ": "JWT"}).encode())
claims = b64u(json.dumps({
    "iss": "https://auth.airgap.local/application/o/bastionfs/",
    "aud": "bastionfs",
    "sub": "alice-uuid-001",
    "preferred_username": "alice@defense.no",
    "groups": [],
    "exp": now + 14400,
    "nbf": now - 10,
}).encode())
sig = b64u(priv.sign(f"{header}.{claims}".encode()))
with open(f"{demo_dir}/alice.jwt", "w") as f:
    f.write(f"{header}.{claims}.{sig}")
PY

export BASTION_ADMIN_TOKEN="demo-admin-token-999"
export BASTION_SCIM_TOKEN="demo-scim-token-888"
export BASTION_MASTER_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"

cat > "$DEMO_DIR/server.toml" <<EOF
[server]
listen_quic = "127.0.0.1:14434"
listen_auth_http = "127.0.0.1:18444"
auth_tls_enabled = false
data_dir = "$DEMO_DIR/chunks"
metadata_db = "$DEMO_DIR/metadata.sqlite"
directory_db = "$DEMO_DIR/directory.sqlite"
audit_db = "$DEMO_DIR/audit.sqlite"
policy_file = "$ROOT_DIR/config/policies.cedar"
pki_dir = "$DEMO_DIR/pki"
air_gapped = true

[session]
cert_ttl_secs = 14400

[[idp]]
name = "authentik-internal"
kind = "authentik"
issuer = "https://auth.airgap.local/application/o/bastionfs/"
audience = "bastionfs"
groups_claim = "groups"
static_jwks_path = "$DEMO_DIR/jwks.json"
EOF

"$ROOT_DIR/target/debug/bastion-server" "$DEMO_DIR/server.toml" &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT

# Seed live SCIM users, groups, active mTLS session, files, and audit events
(
  sleep 0.6
  ALICE_ID="$(curl -sf -X POST http://127.0.0.1:18444/scim/v2/Users \
    -H "Authorization: Bearer $BASTION_SCIM_TOKEN" -H "Content-Type: application/json" \
    -d '{"userName":"alice@defense.no","displayName":"Alice Engineer","active":true,"urn:ietf:params:scim:schemas:extension:bastionfs:2.0:User":{"clearance":3,"compartments":["nord-radar"]}}' \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

  BOB_ID="$(curl -sf -X POST http://127.0.0.1:18444/scim/v2/Users \
    -H "Authorization: Bearer $BASTION_SCIM_TOKEN" -H "Content-Type: application/json" \
    -d '{"userName":"bob@company.no","displayName":"Bob Dev","active":true,"urn:ietf:params:scim:schemas:extension:bastionfs:2.0:User":{"clearance":1,"compartments":[]}}' \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

  curl -sf -X POST http://127.0.0.1:18444/scim/v2/Groups \
    -H "Authorization: Bearer $BASTION_SCIM_TOKEN" -H "Content-Type: application/json" \
    -d "{\"displayName\":\"project-nord\",\"members\":[{\"value\":\"$ALICE_ID\"}]}" >/dev/null

  curl -sf -X POST http://127.0.0.1:18444/scim/v2/Groups \
    -H "Authorization: Bearer $BASTION_SCIM_TOKEN" -H "Content-Type: application/json" \
    -d "{\"displayName\":\"engineering\",\"members\":[{\"value\":\"$BOB_ID\"}]}" >/dev/null

  ALICE_JWT="$(cat "$DEMO_DIR/alice.jwt")"
  "$ROOT_DIR/target/debug/bastion" --session-file "$DEMO_DIR/session.json" login \
    --auth-url http://127.0.0.1:18444 --quic 127.0.0.1:14434 \
    --idp authentik-internal --token "$ALICE_JWT" --device-id "tpm-workstation-01" --hardware-key >/dev/null

  "$ROOT_DIR/target/debug/bastion" --session-file "$DEMO_DIR/session.json" mkdir defense-nord /specs >/dev/null
  printf "CLASSIFIED RADAR SPECIFICATION\n" > "$DEMO_DIR/radar.txt"
  "$ROOT_DIR/target/debug/bastion" --session-file "$DEMO_DIR/session.json" write defense-nord /specs/radar.txt "$DEMO_DIR/radar.txt" >/dev/null
  "$ROOT_DIR/target/debug/bastion" --session-file "$DEMO_DIR/session.json" read defense-nord /specs/radar.txt >/dev/null
  # Trigger one Cedar DENY entry so the Audit Log shows both ALLOW and DENY
  "$ROOT_DIR/target/debug/bastion" --session-file "$DEMO_DIR/session.json" rm defense-nord /specs/radar.txt >/dev/null 2>&1 || true
  echo "SEED_COMPLETE: http://127.0.0.1:18444/admin (token: demo-admin-token-999)"
) &

wait "$SERVER_PID"
