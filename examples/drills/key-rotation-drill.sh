#!/usr/bin/env bash
# Online RSA signing-key rotation drill for licensing (v0.3.0).
#
# Builds the server (or uses $LICENSING_BIN), starts it on loopback with
# all state in a temp dir, then exercises the real operator surface:
#   setup superadmin + MFA -> GET online-signing-key status ->
#   POST rotate (stage, overlap) -> POST activate -> POST revoke old ->
#   revocation manifest contains the old key id ->
#   POST revoke-all admin sessions (session dies) ->
#   stop server -> CLI signing-key rotate --activate -> restart ->
#   status shows the CLI-rotated key.
# Prints PASS/FAIL per step and exits non-zero on any FAIL.
#
# Requires: curl, python3, go (unless LICENSING_BIN set).
# Env: PORT (default 16603), LICENSING_BIN, KEEP_WORK=1 to keep temp dir.
set -uo pipefail
cd "$(dirname "$0")/../.."
PORT="${PORT:-16603}"
BASE="http://127.0.0.1:$PORT"
WORK="$(mktemp -d)"
FAILURES=0
SERVER_PID=""
cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
  if [ "${KEEP_WORK:-}" = "1" ]; then echo "temp dir kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

step() { # step <name> <command...>
  local name="$1"; shift
  if "$@" >"$WORK/step.log" 2>&1; then
    echo "PASS: $name"
  else
    echo "FAIL: $name"
    sed 's/^/    /' "$WORK/step.log" | tail -20
    FAILURES=$((FAILURES + 1))
  fi
}

BIN="${LICENSING_BIN:-$WORK/licensing-server}"
if [ -z "${LICENSING_BIN:-}" ]; then
  step "build server (go build ./cmd)" go build -o "$BIN" ./cmd
  [ -x "$BIN" ] || { echo "DRILL RESULT: FAIL (no binary)"; exit 1; }
fi

export GOMODCACHE="${GOMODCACHE:-$(go env GOMODCACHE 2>/dev/null || true)}"
export GOCACHE="${GOCACHE:-$(go env GOCACHE 2>/dev/null || true)}"
export HOME="$WORK/home"
export LICENSE_SERVER_STORAGE_SQLITE_PATH="$WORK/licensing.db"
export LICENSE_SERVER_AUDIT_DB_PATH="$WORK/audit.db"
export LICENSE_SERVER_KEY_FILE="$WORK/server_signing_key.pem"
export LICENSE_SERVER_PUBLIC_KEY_PATH="$WORK/server_public_key.pem"
# Legacy operator key, used only for the post-restart status check
# (the drill session is revoked on purpose before that).
export LICENSE_SERVER_API_KEYS="drill-legacy-operator-key-0123456789"
mkdir -p "$HOME"
unset LICENSE_SETUP_TOKEN || true

start_server() {
  "$BIN" server --http-addr "127.0.0.1:$PORT" --allow-insecure-http >"$WORK/server.log" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 50); do curl -sf "$BASE/health" >/dev/null 2>&1 && return 0; sleep 0.2; done
  echo "server did not become healthy; log:"; cat "$WORK/server.log"; return 1
}
stop_server() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
  [ -n "$SERVER_PID" ] && wait "$SERVER_PID" 2>/dev/null
  SERVER_PID=""
  return 0
}
JAR="$WORK/cookies.txt"
api() { # api <method> <path> [json-body]
  local method="$1" path="$2" body="${3:-}"
  if [ -n "$body" ]; then
    curl -sf -b "$JAR" -H "Origin: $BASE" -H 'Content-Type: application/json' \
      -X "$method" -d "$body" "$BASE$path"
  else
    curl -sf -b "$JAR" -H "Origin: $BASE" -X "$method" "$BASE$path"
  fi
}
json_field() { # json_field <file> <python-expr-on-d>
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print($2)" "$1"
}

step "start server (temp state, loopback)" start_server

setup_admin() {
  local token
  token=$(grep -A1 'one-time setup token' "$WORK/server.log" | tail -1 | grep -oE '[A-Za-z0-9_-]{16,}' | head -1)
  [ -n "$token" ] || { echo "setup token not printed"; cat "$WORK/server.log"; return 1; }
  curl -sf -c "$JAR" -H "Origin: $BASE" -H "X-Setup-Token: $token" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin-password-123","confirm_password":"admin-password-123"}' \
    "$BASE/api/auth/setup" >/dev/null || return 1
  # Superadmin is MFA-required and key rotation needs fresh step-up:
  # enroll TOTP now (session becomes MFA-verified).
  curl -sf -b "$JAR" -H "Origin: $BASE" -H 'Content-Type: application/json' \
    -d '{}' "$BASE/api/auth/mfa/enroll" >"$WORK/mfa.json" || return 1
  local code
  code="$(python3 - "$WORK/mfa.json" <<'PY'
import base64, hashlib, hmac, json, struct, sys, time
secret = json.load(open(sys.argv[1])).get("secret", "")
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
counter = struct.pack(">Q", int(time.time()) // 30)
digest = hmac.new(key, counter, hashlib.sha1).digest()
offset = digest[-1] & 0x0F
value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
print(f"{value % 1000000:06d}")
PY
)" || return 1
  curl -sf -b "$JAR" -H "Origin: $BASE" -H 'Content-Type: application/json' \
    -d "{\"code\":\"$code\"}" "$BASE/api/auth/mfa/confirm" >/dev/null || return 1
  # Offline signing key so the revocation manifest can be issued.
  api POST /api/admin/signing-keys '{"name":"drill-offline","activate":true}' >/dev/null || return 1
}
step "setup superadmin + MFA + offline key" setup_admin

rotate_stage() {
  api GET /api/admin/online-signing-key >"$WORK/status-before.json" || return 1
  OLD_ID="$(json_field "$WORK/status-before.json" "d['key_id']")"
  [ -n "$OLD_ID" ] || return 1
  echo "$OLD_ID" >"$WORK/old-id.txt"
  api POST /api/admin/online-signing-key/rotate '{"activate":false}' >"$WORK/rotate.json" || return 1
  python3 - "$WORK/rotate.json" "$OLD_ID" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); old = sys.argv[2]
assert d["old_key_id"] == old, d
assert d["new_key_id"] != old and not d["activated"], d
assert d["transition_verified"] and d["new_key_signs_verified"], d
t = d["transition"]
assert t["old_key_id"] == old and t["new_key_id"] == d["new_key_id"] and t["signature"], t
print("transition statement ok:", d["new_key_id"])
PY
}
step "rotate (stage) + signed transition" rotate_stage
NEW_ID="$(json_field "$WORK/rotate.json" "d['new_key_id']" 2>/dev/null || true)"
OLD_ID="$(cat "$WORK/old-id.txt" 2>/dev/null || true)"

activate_key() {
  api POST /api/admin/online-signing-key/activate "{\"new_key_id\":\"$NEW_ID\"}" >"$WORK/activate.json" || return 1
  api GET /api/admin/online-signing-key >"$WORK/status-after.json" || return 1
  [ "$(json_field "$WORK/status-after.json" "d['key_id']")" = "$NEW_ID" ] || { cat "$WORK/status-after.json"; return 1; }
}
step "activate staged key (overlap complete)" activate_key

revoke_old() {
  api POST /api/admin/online-signing-key/revoke "{\"key_id\":\"$OLD_ID\"}" >"$WORK/revoke.json" || return 1
  curl -sf "$BASE/api/licenses/offline-revocations" >"$WORK/manifest.json" || return 1
  grep -q "$OLD_ID" "$WORK/manifest.json" || { echo "old key id not in manifest"; cat "$WORK/manifest.json"; return 1; }
  # Active key cannot revoke itself.
  if api POST /api/admin/online-signing-key/revoke "{\"key_id\":\"$NEW_ID\"}" >/dev/null 2>&1; then
    echo "self-revoke unexpectedly succeeded"; return 1
  fi
}
step "revoke old key + manifest includes it + self-revoke refused" revoke_old

revoke_sessions() {
  api POST /api/admin/sessions/revoke-all '{}' >"$WORK/revoke-all.json" || return 1
  cat "$WORK/revoke-all.json"
  # The drill session itself must now be dead.
  if api GET /api/admin/online-signing-key >/dev/null 2>&1; then
    echo "session still valid after revoke-all"; return 1
  fi
}
step "revoke-all admin sessions kills drill session" revoke_sessions

step "stop server before CLI rotation" stop_server

cli_rotate() {
  "$BIN" signing-key status >"$WORK/cli-status.json" || return 1
  [ "$(json_field "$WORK/cli-status.json" "d['key_id']")" = "$NEW_ID" ] || { cat "$WORK/cli-status.json"; return 1; }
  "$BIN" signing-key rotate --activate --out "$WORK/cli-transition.json" >"$WORK/cli-rotate.json" || return 1
  CLI_ID="$(json_field "$WORK/cli-rotate.json" "d['new_key_id']")"
  [ -n "$CLI_ID" ] && [ "$CLI_ID" != "$NEW_ID" ] || return 1
  echo "$CLI_ID" >"$WORK/cli-id.txt"
  [ -f "$WORK/cli-transition.json" ] || return 1
}
step "CLI signing-key status + rotate --activate" cli_rotate
CLI_ID="$(cat "$WORK/cli-id.txt" 2>/dev/null || true)"

step "restart server on CLI-rotated key" start_server

check_restarted() {
  curl -sf -H "X-API-Key: $LICENSE_SERVER_API_KEYS" "$BASE/api/admin/online-signing-key" >"$WORK/status-restart.json" || return 1
  [ "$(json_field "$WORK/status-restart.json" "d['key_id']")" = "$CLI_ID" ] || { cat "$WORK/status-restart.json"; return 1; }
  grep -q "$OLD_ID" "$WORK/status-restart.json" || { echo "revoked old id lost after restart"; return 1; }
}
step "restarted server signs with CLI key, revocation persisted" check_restarted

step "stop server" stop_server

if [ "$FAILURES" -eq 0 ]; then
  echo "DRILL RESULT: PASS"
else
  echo "DRILL RESULT: FAIL ($FAILURES step(s))"
  exit 1
fi
