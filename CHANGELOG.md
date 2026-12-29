# Changelog

## 0.3.0 — production hardening

- Admin auth: TOTP MFA (required by default for superadmin/billing via
  `LICENSE_MFA_REQUIRED_ROLES`), recovery codes, step-up verification for
  sensitive mutations, optional OIDC SSO (`LICENSE_OIDC_*`, fail-closed
  partial config). WebAuthn/SAML not implemented. Admin UI: MFA
  enrollment/challenge, SSO button, step-up prompt — all feature-detected
  so older servers still work. Contract: `docs/AUTH_API_CONTRACT.md`.
- Release engineering: pnpm lockfiles regenerated (root + TS SDK;
  frozen install verified), packageManager pinned pnpm@10.34.10,
  Dockerfile/compose/Makefile/build.sh at 0.3.0 (cap-drop ALL, pids limit,
  persistent key/audit paths in the data volume, reproducible Go flags
  `-trimpath -buildvcs=false`), CI adds cross-compile matrix, docker +
  compose smoke, PHP syntax/tests, SBOM job.
- Supply chain: `deploy/release/sbom.sh` (offline CycloneDX from
  go.mod + pnpm locks), `deploy/release/release-manifest.sh`
  (SHA-256 checksums + manifest), `make sbom|release-manifest|cross-compile`.
- Docs: `docs/PRODUCTION.md` deployment/runbook guide with honest
  readiness statement; first-run journey now enrolls real TOTP MFA.
- Breaking for operators: MFA-required roles must enroll before using the
  admin API (explicit `LICENSE_MFA_REQUIRED_ROLES=none` opts out);
  Makefile `build-web` uses pnpm frozen install (npm lockfile is gone).
- Shared state: client/admin sessions, device challenges, and login
  lockout persisted in SQLite (schema v3); same-host multi-process
  revocation/challenge/lockout are consistent (admin cache TTL 5s).
  Audit rate-limit events coalesced; non-security audit write failure
  no longer 500s login (security events remain fail-closed).
- Operator surface: manual mark-paid (`billing:approval` + step-up,
  approver from actor; legacy pay endpoint hardened to the same flow),
  gateway config allowlist (`api_base_url`/`api_version`/`mock_capture`,
  mock refused live/prod, live Stripe host pinned), online signing-key
  rotation/revocation API + CLI with signed transition/revocation in
  manifest, revoke-all-admin-sessions.
- Toolchain: Go 1.27.5 (govulncheck clean; 1.27.2 had 6 reachable
  stdlib vulnerabilities). Cross-compile matrix linux/darwin/windows
  verified. PHP SDK v2 envelope decrypt implemented (ext-sodium;
  execution still unverified where PHP is absent).


## 0.2.0 — trust hardening (breaking)

### Breaking
- SDKs require provisioned trusted signing keys and fail closed without
  them; unverified licenses are never persisted (Go/TS/PHP).
- Exported Go helpers require caller-supplied trusted keys; self-signed
  licenses are rejected. Placebo tamper/integrity/key-rotation helpers removed.
- licensing-go: no implicit `./licensing.json` CWD credential loading
  (explicit `CredentialsFilePath` / opt-in stdin only); `AllowInsecureHTTP`
  no longer disables TLS verification; SPKI pinning replaces leaf-hash
  pinning; coupon refresh re-activates with device proof and
  verify-before-overwrite.
- Sample client status endpoint: loopback-only, bearer-token, redacted.
- Admin UI: sandboxed email preview (stored-XSS fix), role-gated admin
  routes/nav, query-cache/storage cleared on logout, no 100 ms serial
  request queue, single pnpm lockfile, no external fonts, CSP added.
- Docs: fabricated compliance claims removed; FEATURES roadmap labelled
  not-implemented; QUICK_START rewritten with exact commands.

- License payloads are v2 device-sealed envelopes
  (x25519-hkdf-sha256-aes256gcm / RSA-OAEP wrap), RSA-PSS signed over the
  exact envelope bytes; legacy fingerprint-derived decryption is rejected
  by Go/TypeScript/PHP SDKs. PHP verifies envelope signatures but cannot
  yet decrypt envelopes — it fails closed (use Go/TypeScript online).
- Offline bundles/revocation manifests are v2: signatures cover a domain
  prefix + exact raw payload bytes, hashed token/license identifiers only,
  manifest serial anti-rollback; `?since=` manifest filtering is rejected.
  Offline-validate requires admin auth or a device proof and returns a
  minimal response. Coupon redemption requires a consumed-challenge
  device proof (purpose `coupon`); AppVault key release requires purpose
  `appvault`. `max_devices: 0` is normalized to 1, never unlimited.
- Dockerfile builds the admin UI with pnpm via corepack
  (`pnpm install --frozen-lockfile`); backup/restore/audit-verify are
  built-in CLI subcommands (legacy sqlite3 scripts deprecated).

### Migration / rotation
- **Reissue licenses** issued under old/untrusted keys and ship the current
  server signing public key with every client (current+next during overlap).
- **Revoke the previously committed example license key** and purge it from
  git history; rotate any key that was ever in a repo, ticket, or log.
- Clients must be updated to pass trusted keys or activation will fail
  closed by design. Old stored licenses signed by untrusted keys are rejected.
