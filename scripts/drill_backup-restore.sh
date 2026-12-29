#!/usr/bin/env bash
# Wrapper: run the backup/restore drill (see examples/drills/).
set -euo pipefail
cd "$(dirname "$0")/.."
exec bash examples/drills/backup-restore-drill.sh "$@"
