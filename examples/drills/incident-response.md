# Incident-response checklist

Operator checklist for the licensing server. Work top-down per incident;
record times/actions as you go. When in doubt, stop the service first —
a stopped licensing server fails closed for new activations, while a
compromised one can mint trust.

General first steps for every incident:

- [ ] Note detection time, symptoms, and who is incident lead.
- [ ] Preserve evidence before changing state: copy server logs, the DB,
      audit DB, and config/env (redact secrets in tickets). Do **not**
      run restore over the only copy of a suspect DB.
- [ ] Run `licensing-server audit-verify --audit-db <path>` and save output.
- [ ] Decide: keep serving, degrade (block admin/API-key traffic at the
      proxy), or stop the service. State the decision and why.

## Signing-key compromise (online RSA key file, or offline Ed25519 key)

- [ ] Assume every license/envelope signed with that key is forgeable.
- [ ] Offline key: create + activate a new key
      (`POST /api/admin/signing-keys {"activate":true}`), set
      `LICENSE_SERVER_REVOKED_OFFLINE_KEY_IDS=<compromised-id>`, restart.
      Old keys cannot be deleted via API — that is intentional.
- [ ] Online key: there is **no operator CLI/API** to issue transition or
      revocation statements (library-only: `IssueKeyTransition` /
      `IssueKeyRevocation` in `pkg/licensing/core_keys.go`). Follow
      `key-rotation-drill.md`: new key file, restart, set
      `LICENSE_SERVER_REVOKED_SIGNING_KEY_IDS=<old-id>`, ship clients the
      new pinned public key (or a transition statement via custom code).
- [ ] Reissue licenses signed with the compromised key; revoke the old
      license records (`POST /api/licenses/<id>/revoke`).
- [ ] Rotate anything stored next to the key: admin passwords, API keys,
      webhook secrets, SMTP credentials.
- [ ] Verify: fresh activation/verify succeeds under the new
      `signing_key_id`; an envelope signed with the old key is rejected.

## Database leak (licensing.db / audit.db / backup directory)

- [ ] Treat as full compromise of license records, client data, offline
      signing keys (in `signing_keys` table), and hashed credentials.
- [ ] Stop the service; snapshot the leaked files for forensics.
- [ ] Rotate: offline signing keys (above), admin + client passwords
      (force reset), API keys, webhook secrets. If the backup also held
      `signing-key.pem`, treat as online-key compromise too.
- [ ] Check `audit-verify` and admin audit logs
      (`GET /api/admin/audit`) for unauthorised changes before the leak.
- [ ] Notify affected customers per your legal/contractual duties; do not
      claim "no data was accessed" without evidence.
- [ ] Fix the exposure path (permissions, backup storage, proxy rules)
      before restarting; backups contain keys — store them encrypted,
      off-host, with the same care as the key file.

## Revoked license not propagating

- [ ] Confirm the revocation actually recorded: license status via admin
      API, and an audit event (`license_revoke`) exists.
- [ ] Online clients: revocation takes effect on next verify/activation
      against this server. A client that never phones home, or is inside
      an offline/grace window, will keep working until that window ends —
      state that bound to the customer instead of promising instant cutoff.
- [ ] Offline tokens: check the revocation manifest
      (`GET /api/licenses/offline-revocations`) includes the license and
      that clients fetch it; an air-gapped client cannot learn of it.
- [ ] Device-level: revoke the specific device
      (`POST /api/licenses/<id>/devices/<fingerprint>/revoke`) if only one
      device is abusive.
- [ ] If the server still verifies a revoked license online, capture the
      exact request/response, stop trusting that build, and escalate as a
      correctness bug — do not paper over it by deleting rows by hand.

## Scheduler stuck (renewals / payment retries / reminders / webhooks)

- [ ] Check logs for `scheduler: billing-cycle every ...` and per-job
      `scheduler: <name> finished in ... (health=...)` lines
      (`cmd/scheduler.go`, interval `LICENSE_SERVER_SCHEDULER_INTERVAL`,
      default 5m). No lines = scheduler not running or process wedged.
- [ ] `GET /health` (503 = storage not answering) and check disk space /
      SQLite lock contention (`SQLITE_BUSY` in logs) before restarting.
- [ ] Restart the service once; watch one full cycle complete. Jobs are
      expected to be re-runnable — if a cycle double-charges or
      double-sends, stop and treat as a billing-integrity incident.
- [ ] Check stuck webhook/email queues in logs (`requeued N stuck
      email(s)`); verify the payment gateway/SMTP provider is reachable
      before blaming the scheduler.
- [ ] After recovery, reconcile: renewals due during the outage,
      payment retries, grace expiries — confirm each ran exactly once.

## Backup restore (disaster recovery)

- [ ] Run the drill procedure for real: `examples/drills/backup-restore-drill.sh`
      is the rehearsed path (backup → `restore --verify-only` → restore →
      `audit-verify` → restart → health + login).
- [ ] Verify before swapping: `restore --from <dir> --verify-only` checks
      every checksum + DB integrity and changes nothing. Never skip it.
- [ ] Restore only with the service stopped; `--force` preserves replaced
      files as `<target>.pre-restore-<timestamp>` — keep them until the
      restored system is proven.
- [ ] Restore DB, audit DB, **and** signing key together; a DB restored
      without its key (or vice versa) breaks verification of stored
      licenses. Confirm `manifest.json` lists all three.
- [ ] After restart: `/health`, admin login, one activation/verify, and
      `audit-verify` must all pass before reopening traffic.
- [ ] State the data-loss bound honestly: everything after the backup
      timestamp is gone unless recovered from payment-gateway records.

## Session revocation (admin / client)

- [ ] Client sessions: logout revokes that session; password change and
      account ban revoke **all** client sessions + API keys
      (`revokeClientSessionsAndKeys`). Use ban/password-reset for a
      compromised client account, not logout alone.
- [ ] Admin: change the admin password and rotate API keys
      (`/api/admin/api-keys`); if compromise is suspected, also review
      `GET /api/admin/audit` for actions taken with the session.
- [ ] There is no "revoke all admin sessions" endpoint — if you need
      immediate global admin cutoff, stop the service / block admin
      routes at the proxy, rotate credentials, then restart. Say so
      plainly rather than assuming a password change kills live sessions
      (verify behaviour on your build before relying on it).
- [ ] Verify with a fresh login that old cookies/tokens are rejected.
