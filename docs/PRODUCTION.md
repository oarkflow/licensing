# Production deployment guide (v0.3.0)

Readiness statement, honestly: v0.3.0 is suitable for a **single-node
self-hosted deployment** (pilot, internal, small/medium business) operated
as below. It is **not** certified for government/regulated use: no
SOC 2/GDPR/HIPAA/PCI certification, no WebAuthn/SAML, no multi-node HA,
no HSM/KMS/PKCS#11, and no external penetration test has been performed.
Enterprise use requires your own risk acceptance plus the controls here.

## Topology

```
clients ──HTTPS──> reverse proxy (TLS) ──HTTP loopback──> licensing-server :6601
                                                              │  SQLite (WAL) /data
                                                              └  audit DB, signing key /data/.licensing
```

- One node. Client/admin sessions, device challenges, and login lockout
  are persisted in SQLite (shared state, schema v3), so multiple
  processes on the **same host / same DB file** see revocations
  (admin-session cache TTL 5s), single-use challenges, and shared
  lockout. Rate-limit buckets and audit coalescing remain per-process.
  This is **not multi-host HA**: SQLite on shared/network storage is
  not supported. Default remains single-instance lock;
  `LICENSE_SERVER_ALLOW_MULTI_PROCESS=true` enables same-host
  multi-process at your own risk.
- Bind loopback (`127.0.0.1:6601`, the default) behind a TLS-terminating
  proxy, or set `LICENSE_SERVER_TLS_CERT`/`LICENSE_SERVER_TLS_KEY`
  (optional `LICENSE_SERVER_CLIENT_CA` for mTLS). Non-loopback plain HTTP
  is refused unless `LICENSE_SERVER_ALLOW_UNSAFE_HTTP=true` — never set
  that on a public interface.
- Behind a proxy set `LICENSE_SERVER_TLS_TERMINATED_BY_PROXY=true` and
  `LICENSE_TRUSTED_PROXIES=<proxy IPs/CIDRs>`; forwarded headers from
  anyone else are ignored. Set `LICENSE_PUBLIC_BASE_URL` and
  `LICENSE_SERVER_ALLOWED_ORIGINS` to your real origin(s).
- Docker: `docker compose up -d --build` (loopback publish, named volumes
  `licensing_data`/`licensing_backups`, read-only FS, non-root, cap-drop
  ALL). Prod variant: `docker-compose.prod.yml`. Regenerate pnpm
  lockfiles after any dependency change (`pnpm install --lockfile-only`;
  TS SDK needs `--ignore-workspace`) or the frozen install fails closed.

## Secrets and keys (provision before first boot)

| Env | Purpose |
|---|---|
| `LICENSE_SETUP_TOKEN` | First-admin setup token. If unset, one is generated and printed once on first boot; capture it from the console, never from logs you ship. |
| `LICENSE_SERVER_MASTER_KEY` (base64 32B) or `LICENSE_SERVER_MASTER_PASSPHRASE` (≥16 chars) | Envelope-encrypts stored secrets (MFA secrets, transport keys, offline signing keys). Without it the server warns loudly and stores some material plaintext — set it. Enabling it later requires re-wrapping/re-activation; set it from day one. |
| `LICENSE_AUDIT_SIGNING_KEY` (base64 Ed25519 seed/key) | Signs audit checkpoints; persist checkpoints externally or tail-truncation detection has no anchor. |
| `LICENSE_SERVER_KEY_FILE` / `LICENSE_SERVER_KEY_PASSPHRASE` | Online RSA signing key (0600, persistent volume). Ephemeral keys are refused outside explicit dev opt-in. |
| `LICENSE_OIDC_CLIENT_SECRET` | Only if SSO enabled (below). |
| `LICENSE_SERVER_API_KEYS` | Legacy break-glass only; prefer stored scoped expiring keys. Rotate after any use. |

Store these in your secret manager, inject as env, never commit them.
Backups contain the DB (including signing-key material unless separated):
encrypt backups and restrict access like the DB itself.

## Admin authentication (v0.3.0)

- TOTP MFA: optional by default. Set `LICENSE_MFA_REQUIRED_ROLES` to a
  comma-separated list such as `superadmin,billing` to require enrollment
  for selected roles; set it to `none` to disable the requirement.
  Until enrolled those roles can only reach auth/profile routes.
  Enrollment: Profile → Two-factor authentication, or
  `POST /api/auth/mfa/enroll` → `POST /api/auth/mfa/confirm`.
  Recovery codes are shown once; store offline.
- Step-up: sensitive mutations require MFA verified within the step-up
  window; the UI prompts automatically (`X-Step-Up-Required: mfa`).
- OIDC SSO (optional, off unless fully configured):
  `LICENSE_OIDC_ISSUER`, `LICENSE_OIDC_CLIENT_ID`,
  `LICENSE_OIDC_CLIENT_SECRET`, `LICENSE_OIDC_REDIRECT_URL`
  (`https://<host>/api/auth/oidc/callback`), optional
  `LICENSE_OIDC_SCOPES`, `LICENSE_OIDC_GROUPS_CLAIM`,
  `LICENSE_OIDC_GROUP_ROLES` (group→role allowlist),
  `LICENSE_OIDC_JIT_ENABLED` + `LICENSE_OIDC_JIT_DOMAINS` +
  `LICENSE_OIDC_JIT_DEFAULT_ROLE` (non-privileged only). Partial config
  fails closed. WebAuthn/SAML are **not** implemented.
- API contract: [AUTH_API_CONTRACT.md](AUTH_API_CONTRACT.md).

## Backups and restore drill

```bash
licensing-server backup  --db /data/licensing.db --audit-db /data/audit.db \
  --key-file /data/.licensing/signing.pem --out /backups
licensing-server restore --from /backups/licensing-backup-<ts> \
  --db /data/licensing.db --verify-only   # drill this regularly
licensing-server audit-verify --audit-db /data/audit.db
```

Schedule backups (systemd timer in `deploy/systemd/`), copy off-host
encrypted, and run a restore drill into a scratch dir on a schedule —
an untested backup is not a backup. Restore refuses overwrite without
`--force` and preserves pre-restore files.

## Key rotation and revocation

- Online signing key: operator surface exists — admin API
  `GET/POST /api/admin/online-signing-key[/rotate|/activate|/revoke]`
  (superadmin + step-up MFA) and CLI `licensing-server signing-key
  status|rotate|activate|revoke` (file provider only; TPM rotation is a
  hardware procedure). Rotate stages a new persistent key + signed
  transition; activate after shipping current+next public keys in
  clients; revoke publishes a signed revocation into the manifest.
  Drill: `examples/drills/key-rotation-drill.sh` (12/12 pass
  2026-12-29). `POST /api/admin/sessions/revoke-all` revokes admin
  sessions. Manual invoice payment:
  `POST /api/billing/invoices/{id}/manual-mark-paid`
  (`billing:approval` + step-up; approver is the actor, never the body).
- Offline keys: `LICENSE_SERVER_OFFLINE_ACTIVE_KEY_ID`,
  `LICENSE_SERVER_REVOKED_OFFLINE_KEY_IDS`; revocation manifests are
  signed, freshness-bounded, anti-rollback.
- Compromised signing key = reissue licenses + ship new trust keys;
  deployed clients cannot be remotely re-anchored. Compromised admin =
  disable user, revoke sessions/API keys, rotate secrets, audit-verify.

## Monitoring and alerts

- `GET /health` — readiness (DB ping/disk), 503 when unready; alert on it.
- `GET /metrics` — loopback or `audit:read` only; scrape locally
  (`deploy/prometheus/licensing-server.yml`).
- Alert on: health 503, backup marker stale
  (`LICENSE_SERVER_BACKUP_MARKER_FILE`), audit-verify failure, scheduler
  job failures, email queue backlog, disk space on `/data`, repeated
  login/MFA lockouts.
- Capacity (shared-VM spot check 2026-12-29, 1.5 CPU, loopback,
  `examples/loadtest`, 5s, concurrency 20 — relative only, **not** a
  capacity guarantee): health 11,517 rps p50 0.57ms p95 2.4ms;
  mixed (health/challenge/invalid-activate/login-rate-limited)
  2,984 rps p50 0.40ms p95 57.6ms, no 5xx. No soak test has been run.
  Size by measuring activation/verify on your hardware; SQLite
  single-writer is the ceiling.

## Upgrade from v0.2.0

1. Backup + verify-only restore drill. 2. Read `CHANGELOG.md` v0.3.0.
3. Set master/audit keys if not already set (see re-wrap note above).
4. Deploy new binary/image; schema migrations are additive runtime DDL
   and refuse DBs newer than the binary. 5. Admins in MFA-required roles
   must enroll on next login before using the admin API — warn them.
6. Verify: `/health`, login+MFA, activate/verify a test license,
   `audit-verify`, one backup.

## Incident response (minimum)

Freeze writes (stop server / proxy 503) → snapshot DB+audit+logs →
identify scope via audit chain (`audit-verify`, compliance summary) →
rotate affected keys/secrets → revoke licenses/API keys/sessions →
reissue → post-incident: what was exposed, who was notified, what changed.
