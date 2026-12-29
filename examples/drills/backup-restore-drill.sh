#!/usr/bin/env bash
# Backup/restore drill for licensing.
#
# Builds the server (or uses $LICENSING_BIN), starts it on loopback with all
# state in a temp dir, creates minimal data (setup + product), stops it,
# then exercises the real CLI: backup -> restore --verify-only -> restore
# to a NEW path -> audit-verify -> restart on the restored DB -> health +
# login check. Prints PASS/FAIL per step and exits non-zero on any FAIL.
#
# Requires: curl, python3, go (unless LICENSING_BIN set).
# Env: PORT (default 16602), LICENSING_BIN, KEEP_WORK=1 to keep temp dir.
set -uo pipefail
cd "$(dirname "$0")/../.."
PORT="${PORT:-16602}"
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

# Preserve Go caches before isolating HOME (toolchain/module cache).
export GOMODCACHE="${GOMODCACHE:-$(go env GOMODCACHE 2>/dev/null || true)}"
export GOCACHE="${GOCACHE:-$(go env GOCACHE 2>/dev/null || true)}"
export HOME="$WORK/home"
export LICENSE_SERVER_STORAGE_SQLITE_PATH="$WORK/licensing.db"
export LICENSE_SERVER_AUDIT_DB_PATH="$WORK/audit.db"
export LICENSE_SERVER_KEY_FILE="$WORK/server_signing_key.pem"
export LICENSE_SERVER_PUBLIC_KEY_PATH="$WORK/server_public_key.pem"
mkdir -p "$HOME"
unset LICENSE_SETUP_TOKEN || true

start_server() { # start_server <db> <audit-db> <key-file> <log>
  LICENSE_SERVER_STORAGE_SQLITE_PATH="$1" LICENSE_SERVER_AUDIT_DB_PATH="$2" \
  LICENSE_SERVER_KEY_FILE="$3" LICENSE_SERVER_PUBLIC_KEY_PATH="$WORK/server_public_key.pem" \
    "$BIN" server --http-addr "127.0.0.1:$PORT" --allow-insecure-http >"$4" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 50); do curl -sf "$BASE/health" >/dev/null 2>&1 && return 0; sleep 0.2; done
  echo "server did not become healthy; log:"; cat "$4"; return 1
}
stop_server() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
  [ -n "$SERVER_PID" ] && wait "$SERVER_PID" 2>/dev/null
  SERVER_PID=""
  return 0
}

step "start server (temp state, loopback)" \
  start_server "$WORK/licensing.db" "$WORK/audit.db" "$WORK/server_signing_key.pem" "$WORK/server1.log"

create_data() {
  local token jar="$WORK/cookies.txt"
  token=$(grep -A1 'one-time setup token' "$WORK/server1.log" | tail -1 | grep -oE '[A-Za-z0-9_-]{16,}' | head -1)
  [ -n "$token" ] || { echo "setup token not printed"; cat "$WORK/server1.log"; return 1; }
  local out code
  out="$(curl -s -w '\n%{http_code}' -c "$jar" -H "Origin: $BASE" -H "X-Setup-Token: $token" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin-password-123","confirm_password":"admin-password-123"}' \
    "$BASE/api/auth/setup")"; code="${out##*$'\n'}"
  [ "$code" = "201" ] || { echo "setup failed ($code): $out"; return 1; }
  out="$(curl -s -w '\n%{http_code}' -c "$jar" -H "Origin: $BASE" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin-password-123"}' \
    "$BASE/api/auth/login")"; code="${out##*$'\n'}"
  [ "$code" = "200" ] || { echo "login failed ($code): $out"; return 1; }
  # Superadmin may require MFA enrollment before other routes (v0.3.0).
  # Enroll + confirm with a locally computed TOTP code when the endpoint
  # exists; on older binaries without MFA this is skipped.
  if curl -sf -b "$jar" -H "Origin: $BASE" -H 'Content-Type: application/json' \
       -d '{}' "$BASE/api/auth/mfa/enroll" >"$WORK/mfa.json" 2>/dev/null; then
    local code
    code="$(python3 - "$WORK/mfa.json" <<'PY'
import base64, hashlib, hmac, json, struct, sys, time
secret = json.load(open(sys.argv[1]))["secret"]
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
counter = struct.pack(">Q", int(time.time()) // 30)
digest = hmac.new(key, counter, hashlib.sha1).digest()
offset = digest[-1] & 0x0F
value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
print(f"{value % 1000000:06d}")
PY
)" || return 1
    out="$(curl -s -w '\n%{http_code}' -b "$jar" -H "Origin: $BASE" -H 'Content-Type: application/json' \
      -d "{\"code\":\"$code\"}" "$BASE/api/auth/mfa/confirm")"; local ccode="${out##*$'\n'}"
    [ "$ccode" = "200" ] || { echo "mfa confirm failed ($ccode): $out"; return 1; }
    echo "MFA enrolled for drill admin"
  fi
  out="$(curl -s -w '\n%{http_code}' -b "$jar" -H "Origin: $BASE" -H 'Content-Type: application/json' \
    -d '{"name":"Drill App","slug":"drill-app"}' "$BASE/api/products")"; code="${out##*$'\n'}"
  case "$code" in 200|201) ;; *) echo "product create failed ($code): $out"; return 1;; esac
}
step "create minimal data (setup admin + product)" create_data
step "stop server before backup" stop_server

BACKUP_OUT="$WORK/backups"
step "backup CLI" "$BIN" backup --db "$WORK/licensing.db" --audit-db "$WORK/audit.db" \
  --key-file "$WORK/server_signing_key.pem" --out "$BACKUP_OUT"
BACKUP_DIR="$(ls -d "$BACKUP_OUT"/licensing-backup-* 2>/dev/null | head -1)"
if [ -n "$BACKUP_DIR" ] && [ -f "$BACKUP_DIR/manifest.json" ]; then
  echo "PASS: backup directory + manifest exist ($BACKUP_DIR)"
else
  echo "FAIL: backup directory/manifest missing under $BACKUP_OUT"; FAILURES=$((FAILURES + 1))
fi

step "restore --verify-only (checksums + integrity, no files changed)" \
  "$BIN" restore --from "$BACKUP_DIR" --db "$WORK/restored/licensing.db" \
  --audit-db "$WORK/restored/audit.db" --key-file "$WORK/restored/server_signing_key.pem" --verify-only

step "restore to new path" \
  "$BIN" restore --from "$BACKUP_DIR" --db "$WORK/restored/licensing.db" \
  --audit-db "$WORK/restored/audit.db" --key-file "$WORK/restored/server_signing_key.pem"

step "audit-verify on restored audit DB" \
  "$BIN" audit-verify --audit-db "$WORK/restored/audit.db"

step "restart server on restored DB" \
  start_server "$WORK/restored/licensing.db" "$WORK/restored/audit.db" \
  "$WORK/restored/server_signing_key.pem" "$WORK/server2.log"

check_restored() {
  curl -sf "$BASE/health" >/dev/null || return 1
  # Admin created before backup must still authenticate on the restored
  # DB (full session, or an MFA challenge if MFA was enrolled).
  curl -sf -H "Origin: $BASE" -H 'Content-Type: application/json' \
    -d '{"username":"admin","password":"admin-password-123"}' \
    "$BASE/api/auth/login" >"$WORK/restored-login.json" || return 1
  grep -qE '"role"|"mfa_required"' "$WORK/restored-login.json" || {
    echo "unexpected login response:"; cat "$WORK/restored-login.json"; return 1; }
}
step "health + pre-backup admin login on restored DB" check_restored
step "stop restored server" stop_server

if [ "$FAILURES" -eq 0 ]; then
  echo "DRILL RESULT: PASS (backup -> verify -> restore -> audit-verify -> restart)"
else
  echo "DRILL RESULT: FAIL ($FAILURES step(s) failed)"
  exit 1
fi
