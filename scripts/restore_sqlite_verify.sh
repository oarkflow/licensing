#!/usr/bin/env bash
# DEPRECATED (0.2.0): use the built-in CLI instead:
#   licensing-server backup --db <path> --out <dir>
#   licensing-server restore --from <backup-dir> [--verify-only] [--force]
#   licensing-server audit-verify --audit-db <path>
# Kept only for scripts/production_rehearsal.sh and test_sqlite_restore.sh.
set -euo pipefail

# Usage:
#   scripts/restore_sqlite_verify.sh /path/to/backup.bak /path/to/licensing.db [health_url]

if [[ $# -lt 2 ]]; then
  echo "usage: $0 <backup_file> <target_db_path> [health_url]"
  exit 1
fi

BACKUP_FILE="$1"
TARGET_DB="$2"
HEALTH_URL="${3:-}"
SHA_FILE="${BACKUP_FILE}.sha256"
VERIFY_ONLY="${RESTORE_VERIFY_ONLY:-0}"

if [[ ! -f "$BACKUP_FILE" ]]; then
  echo "error: backup file not found: $BACKUP_FILE"
  exit 1
fi
if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "error: sqlite3 CLI is required for restore verification"
  exit 1
fi

if [[ -f "$SHA_FILE" ]]; then
  if command -v shasum >/dev/null 2>&1; then
    (cd "$(dirname "$BACKUP_FILE")" && shasum -a 256 -c "$(basename "$SHA_FILE")")
  elif command -v sha256sum >/dev/null 2>&1; then
    (cd "$(dirname "$BACKUP_FILE")" && sha256sum -c "$(basename "$SHA_FILE")")
  else
    echo "warning: checksum file exists but no sha256 utility is available"
  fi
else
  echo "error: checksum file not found: $SHA_FILE"
  exit 1
fi

integrity="$(sqlite3 "file:$BACKUP_FILE?mode=ro&immutable=1" "PRAGMA integrity_check;")"
if [[ "$integrity" != "ok" ]]; then
  echo "error: backup integrity check failed: $integrity"
  exit 1
fi

if ! sqlite3 "file:$BACKUP_FILE?mode=ro&immutable=1" "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('schema_migrations','migrations') LIMIT 1;" | grep -Eq 'schema_migrations|migrations'; then
  echo "warning: no migrator history table found in backup; verify this database was migrated intentionally"
fi

if [[ "$VERIFY_ONLY" == "1" ]]; then
  if [[ ! -f "$TARGET_DB" ]]; then
    echo "error: restore target not found for verification: $TARGET_DB"
    exit 1
  fi
else
  if [[ -n "$HEALTH_URL" ]]; then
    echo "error: restore and health verification are separate phases; restore first, restart the service, then rerun with RESTORE_VERIFY_ONLY=1"
    exit 1
  fi
  if [[ "$BACKUP_FILE" == "$TARGET_DB" ]]; then
    echo "error: backup and restore target must differ"
    exit 1
  fi
  if [[ ( -e "$TARGET_DB" || -e "${TARGET_DB}-wal" || -e "${TARGET_DB}-shm" || -e "${TARGET_DB}-journal" ) && "${RESTORE_CONFIRM_STOPPED:-0}" != "1" ]]; then
    echo "error: target exists; stop the service and set RESTORE_CONFIRM_STOPPED=1"
    exit 1
  fi
  mkdir -p "$(dirname "$TARGET_DB")"
  stage="$(mktemp "$(dirname "$TARGET_DB")/.restore-stage.XXXXXX")"
  trap 'rm -f "$stage"' EXIT
  cp "$BACKUP_FILE" "$stage"
  chmod 600 "$stage"
  staged_integrity="$(sqlite3 "file:$stage?mode=ro&immutable=1" "PRAGMA integrity_check;")"
  if [[ "$staged_integrity" != "ok" ]]; then
    echo "error: staged database integrity check failed: $staged_integrity"
    exit 1
  fi
  if [[ -e "$TARGET_DB" || -e "${TARGET_DB}-wal" || -e "${TARGET_DB}-shm" || -e "${TARGET_DB}-journal" ]]; then
    rollback_dir="$(mktemp -d "$(dirname "$TARGET_DB")/.restore-rollback.XXXXXX")"
    for suffix in "" -wal -shm -journal; do
      if [[ -e "${TARGET_DB}${suffix}" ]]; then
        mv "${TARGET_DB}${suffix}" "$rollback_dir/$(basename "$TARGET_DB")${suffix}"
      fi
    done
    echo "previous database and journal files preserved: $rollback_dir"
  fi
  mv "$stage" "$TARGET_DB"
  trap - EXIT
fi

restored_integrity="$(sqlite3 "file:$TARGET_DB?mode=ro&immutable=1" "PRAGMA integrity_check;")"
if [[ "$restored_integrity" != "ok" ]]; then
  echo "error: restored database integrity check failed: $restored_integrity"
  exit 1
fi

echo "restore completed: $TARGET_DB"
echo "integrity check: ok"

if [[ -n "$HEALTH_URL" ]]; then
  if command -v curl >/dev/null 2>&1; then
    curl -fsS "$HEALTH_URL" >/dev/null
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- "$HEALTH_URL" >/dev/null
  else
    echo "warning: no curl/wget found; skipping health check"
    exit 0
  fi
  echo "health check: ok ($HEALTH_URL)"
else
  echo "restart the service, then rerun with RESTORE_VERIFY_ONLY=1 and a health URL to verify /health"
fi
