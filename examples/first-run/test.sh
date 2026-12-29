#!/usr/bin/env bash
# First-run journey for licensing v0.3.0 (loopback, insecure HTTP explicit).
# Builds the server (or uses $LICENSING_BIN), starts it on 127.0.0.1:$PORT
# with all state in a temp dir, then: setup with one-time token -> login ->
# product/plan/client/license -> trusted public key -> activate+verify via
# the licensing-go device-proof example (if ../licensing-go sibling exists)
# -> trial cap refusal -> forged webhook refusal -> audit-verify.
# Requires: curl, python3, go (unless LICENSING_BIN set).
set -euo pipefail
cd "$(dirname "$0")/../.."
PORT="${PORT:-16601}"
BASE="http://127.0.0.1:$PORT"
WORK="$(mktemp -d)"
trap 'kill ${SERVER_PID:-} 2>/dev/null || true; rm -rf "$WORK"' EXIT
BIN="${LICENSING_BIN:-$WORK/licensing-server}"
if [ -z "${LICENSING_BIN:-}" ]; then
  echo "== build server =="
  go build -o "$BIN" ./cmd
fi
# Preserve Go caches before isolating HOME (toolchain/module cache).
export GOMODCACHE="${GOMODCACHE:-$(go env GOMODCACHE 2>/dev/null || true)}"
export GOCACHE="${GOCACHE:-$(go env GOCACHE 2>/dev/null || true)}"
export HOME="$WORK/home"
export LICENSE_SERVER_STORAGE_SQLITE_PATH="$WORK/licensing.db"
export LICENSE_SERVER_AUDIT_DB_PATH="$WORK/audit.db"
export LICENSE_SERVER_KEY_FILE="$WORK/server_signing_key.pem"
export LICENSE_SERVER_PUBLIC_KEY_PATH="$WORK/server_public_key.pem"
mkdir -p "$HOME"
# No LICENSE_SETUP_TOKEN: server must generate + print one once.
unset LICENSE_SETUP_TOKEN || true
echo "== start server on $BASE (loopback, --allow-insecure-http) =="
"$BIN" server --http-addr "127.0.0.1:$PORT" --allow-insecure-http >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
for i in $(seq 1 50); do curl -sf "$BASE/health" >/dev/null && break; sleep 0.2; done
curl -sf "$BASE/health"; echo " <- health"
SETUP_TOKEN="$(grep -oE '║  [A-Za-z0-9_-]{40,}  ║' "$WORK/server.log" | head -1 | tr -d '║ ' || true)"
if [ -z "$SETUP_TOKEN" ]; then echo "FAIL: setup token not printed"; cat "$WORK/server.log"; exit 1; fi
echo "setup token printed once: yes (${#SETUP_TOKEN} chars)"
JAR="$WORK/cookies.txt"
py() { python3 -c "$1"; }
echo "== setup first admin (superadmin, password >=12) =="
curl -sf -c "$JAR" -H "Origin: $BASE" -H "X-Setup-Token: $SETUP_TOKEN" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"admin-password-123","confirm_password":"admin-password-123"}' \
  "$BASE/api/auth/setup" | tee "$WORK/setup.json"; echo
py "import json;d=json.load(open('$WORK/setup.json'));assert d['role']=='superadmin',d;print('role=superadmin ok')"
echo "== repeat setup must be refused =="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "Origin: $BASE" -H "X-Setup-Token: $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{"username":"evil","password":"evil-password-123"}' "$BASE/api/auth/setup")
[ "$CODE" = "409" ] || [ "$CODE" = "403" ] || { echo "FAIL repeat setup code=$CODE"; exit 1; }
echo "repeat setup refused: $CODE"
echo "== login + session role =="
curl -sf -c "$JAR" -H "Origin: $BASE" -H 'Content-Type: application/json' -d '{"username":"admin","password":"admin-password-123"}' "$BASE/api/auth/login" >/dev/null
curl -sf -b "$JAR" "$BASE/api/auth/session" | tee "$WORK/session.json"; echo
py "import json;d=json.load(open('$WORK/session.json'));assert d['role']=='superadmin',d;print('session role ok')"
AUTH=(-b "$JAR" -H "Origin: $BASE" -H 'Content-Type: application/json')
echo "== MFA enroll (required for superadmin by default; LICENSE_MFA_REQUIRED_ROLES) =="
# Real TOTP enrollment: secret returned once, confirm with a computed code.
# Operators who explicitly set LICENSE_MFA_REQUIRED_ROLES=none skip the gate;
# the default journey proves the required path instead of disabling it.
curl -sf "${AUTH[@]}" -d '{}' "$BASE/api/auth/mfa/enroll" > "$WORK/mfa-enroll.json"
TOTP_CODE=$(py "
import json,base64,hmac,hashlib,struct,time
secret=json.load(open('$WORK/mfa-enroll.json'))['secret']
key=base64.b32decode(secret.upper()+'='*((8-len(secret)%8)%8))
counter=int(time.time())//30
digest=hmac.new(key,struct.pack('>Q',counter),hashlib.sha1).digest()
o=digest[-1]&0x0f
print('%06d'%((struct.unpack('>I',digest[o:o+4])[0]&0x7fffffff)%1000000))")
curl -sf "${AUTH[@]}" -d "{\"code\":\"$TOTP_CODE\"}" "$BASE/api/auth/mfa/confirm" > "$WORK/mfa-confirm.json"
py "import json;d=json.load(open('$WORK/mfa-confirm.json'));assert d.get('enabled') and len(d.get('recovery_codes',[]))>=1,d;print('MFA enrolled, recovery codes issued:',len(d['recovery_codes']))"
curl -sf -b "$JAR" "$BASE/api/auth/mfa/status" | tee "$WORK/mfa-status.json"; echo
py "import json;d=json.load(open('$WORK/mfa-status.json'));assert d['enabled'] and d['required'],d;print('MFA status ok')"
echo "== create product/plan/client/license =="
curl -sf "${AUTH[@]}" -d '{"name":"Demo App","slug":"demo-app"}' "$BASE/api/products" > "$WORK/product.json"
curl -sf "${AUTH[@]}" -d '{"name":"Pro","slug":"pro","price":1000,"currency":"USD","billing_cycle":"monthly","trial_days":14,"is_active":true}' "$BASE/api/products/demo-app/plans" > "$WORK/plan.json"
curl -sf "${AUTH[@]}" -d '{"email":"customer@example.com","name":"Customer"}' "$BASE/api/clients" > "$WORK/client.json"
CLIENT_ID=$(py "import json;print(json.load(open('$WORK/client.json'))['id'])")
PLAN_ID=$(py "import json;print(json.load(open('$WORK/plan.json'))['id'])")
curl -sf "${AUTH[@]}" -d "{\"client_id\":\"$CLIENT_ID\",\"duration_days\":365,\"max_devices\":2,\"plan_slug\":\"pro\",\"product_id\":\"demo-app\",\"plan_id\":\"$PLAN_ID\"}" "$BASE/api/licenses" > "$WORK/license.json"
LICENSE_KEY=$(py "import json;print(json.load(open('$WORK/license.json'))['license_key'])")
echo "client=$CLIENT_ID plan=$PLAN_ID license_key=${LICENSE_KEY:0:4}…"
echo "== trusted public key (provision out-of-band; file on server) =="
test -s "$LICENSE_SERVER_PUBLIC_KEY_PATH" && head -1 "$LICENSE_SERVER_PUBLIC_KEY_PATH"
if [ -d ../licensing-go/examples/device-proof ]; then
  echo "== activate + verify via licensing-go device-proof example =="
  (cd ../licensing-go && go run ./examples/device-proof --server "$BASE" --allow-insecure-http \
    --trusted-signing-key "$LICENSE_SERVER_PUBLIC_KEY_PATH" --config-dir "$WORK/client-state" \
    --device-key-provider software --product-id demo-app \
    --action activate --email customer@example.com --client-id "$CLIENT_ID" --license-key "$LICENSE_KEY")
  (cd ../licensing-go && go run ./examples/device-proof --server "$BASE" --allow-insecure-http \
    --trusted-signing-key "$LICENSE_SERVER_PUBLIC_KEY_PATH" --config-dir "$WORK/client-state" \
    --device-key-provider software --product-id demo-app --action verify)
else
  echo "SKIP activate/verify: ../licensing-go sibling not present"
fi
echo "== trial cap: 9999 days must be refused =="
CODE=$(curl -s -o "$WORK/trial.json" -w '%{http_code}' -H 'Content-Type: application/json' -d '{"email":"trial@example.com","product_id":"demo-app","trial_duration_days":9999}' "$BASE/api/trial")
[ "$CODE" = "400" ] || { echo "FAIL trial cap code=$CODE"; cat "$WORK/trial.json"; exit 1; }
echo "trial cap refused: $CODE"
echo "== forged webhook must be refused (unknown gateway / bad signature) =="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -H 'Stripe-Signature: forged' -d '{"id":"evt_forged","type":"invoice.paid"}' "$BASE/api/billing/webhooks/no-such-gateway")
[ "$CODE" != "200" ] || { echo "FAIL forged webhook accepted"; exit 1; }
echo "forged webhook refused: $CODE"
echo "== stop server, audit-verify =="
kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=
"$BIN" audit-verify --audit-db "$WORK/audit.db"
echo "FIRST-RUN JOURNEY: PASS"
