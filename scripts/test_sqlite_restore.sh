#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
drill="$(mktemp -d)"
trap 'rm -rf "$drill"' EXIT

db="$drill/source.db"
target="$drill/restored.db"
sqlite3 "$db" 'PRAGMA journal_mode=WAL; CREATE TABLE records(id INTEGER PRIMARY KEY, value TEXT); INSERT INTO records(value) VALUES ("before-backup");' >/dev/null
output="$("$root/scripts/backup_sqlite.sh" "$db" "$drill/backups")"
backup="$(printf '%s\n' "$output" | awk -F': ' '/backup created:/ {print $2}')"
[[ -f "$backup" && -f "$backup.sha256" ]]
[[ ! -e "$backup-wal" && ! -e "$backup-shm" ]]

"$root/scripts/restore_sqlite_verify.sh" "$backup" "$target" >/dev/null
[[ "$(sqlite3 "$target" 'SELECT value FROM records;')" == "before-backup" ]]

sqlite3 "$target" 'INSERT INTO records(value) VALUES ("after-backup");'
if "$root/scripts/restore_sqlite_verify.sh" "$backup" "$target" >/dev/null 2>&1; then
  echo 'restore unexpectedly overwrote an existing target without stop confirmation' >&2
  exit 1
fi
RESTORE_CONFIRM_STOPPED=1 "$root/scripts/restore_sqlite_verify.sh" "$backup" "$target" >/dev/null
[[ "$(sqlite3 "$target" 'SELECT count(*) FROM records;')" == "1" ]]
rollback="$(find "$drill" -maxdepth 1 -type d -name '.restore-rollback.*' -print -quit)"
[[ -n "$rollback" && "$(sqlite3 "$rollback/restored.db" 'SELECT count(*) FROM records;')" == "2" ]]

printf X >> "$backup"
if "$root/scripts/restore_sqlite_verify.sh" "$backup" "$drill/corrupt-target.db" >/dev/null 2>&1; then
  echo 'restore accepted a corrupt backup' >&2
  exit 1
fi
[[ ! -e "$drill/corrupt-target.db" ]]
echo 'SQLite backup and restore drill passed'
