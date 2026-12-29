# Operational drills

- `backup-restore-drill.sh` — executable drill: temp-state server, minimal
  data, `backup` → `restore --verify-only` → restore to a new path →
  `audit-verify` → restart on restored DB → health + login. Prints
  PASS/FAIL per step. Run it before you need it:
  `bash examples/drills/backup-restore-drill.sh`
  (also wrapped by `scripts/drill_backup-restore.sh`).
- `key-rotation-drill.sh` — executable drill: online RSA key
  rotate (stage/overlap) → activate → revoke old → manifest check →
  revoke-all admin sessions → CLI rotate → restart on the new key.
  `bash examples/drills/key-rotation-drill.sh`
- `key-rotation-drill.md` — offline (Ed25519, admin API) vs online (RSA
  file) signing-key rotation procedures, admin API + CLI (v0.3.0).
- `incident-response.md` — checklists: key compromise, DB leak, revoked
  license not propagating, scheduler stuck, backup restore, session
  revocation.
