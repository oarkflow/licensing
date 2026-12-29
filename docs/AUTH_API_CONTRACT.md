# Admin auth API contract (v0.3.0, as implemented)

Feature detection: `GET /api/auth/oidc/status` →
`{enabled, issuer, mfa_totp: true, webauthn: false, saml: false}`.
404 on older servers = hide MFA/SSO UI (admin UI does this).

## MFA (TOTP)
- `POST /api/auth/login` → user, or `{mfa_required: true, challenge_token, expires_in: 300}`
  (no session is created until MFA passes).
- `POST /api/auth/mfa/verify` `{challenge_token, code}` → session cookie + user.
  Code may be TOTP or a recovery code.
- `GET /api/auth/mfa/status` (auth) →
  `{enabled, pending, required, recovery_codes_unused, master_key_backed}`.
- `POST /api/auth/mfa/enroll` (auth) `{password?, code?}` → `{secret, otpauth_uri}`
  (secret shown once; password+current code required to re-enroll).
- `POST /api/auth/mfa/confirm` (auth) `{code}` → `{enabled: true, recovery_codes[]}`
  (shown once; session becomes MFA-verified).
- `POST /api/auth/mfa/disable` (auth) `{password, code}`; revokes other sessions.
- `POST /api/auth/mfa/recovery-codes` (auth) `{password, code}` → `{recovery_codes[]}`.
- `POST /api/auth/mfa/step-up` (auth) `{code}` → `{step_up_verified: true, valid_for_seconds: 900}`.
  Sensitive mutations without fresh MFA return 403
  `step-up MFA verification required` with header `X-Step-Up-Required: mfa`;
  the admin UI prompts and retries once.
- Required roles: `LICENSE_MFA_REQUIRED_ROLES` (optional by default;
  configure a comma-separated role list to require enrollment, or `none`
  to disable). Unenrolled required-role sessions reach only
  `/api/auth/*` and `/api/profile`.
- Session/setup/login user objects carry `role`, `mfa_enrollment_required`,
  and session carries `auth_methods[]`, `mfa_verified`, `mfa{...}` status.

## OIDC SSO (optional)
- `GET /api/auth/oidc/login` → 302 to IdP (404 when unconfigured).
- `GET /api/auth/oidc/callback` → session, or MFA challenge as above.
- `POST /api/auth/oidc/link` (auth), `GET /api/auth/oidc/identities` (auth),
  `POST /api/auth/oidc/logout`.
- Config: `LICENSE_OIDC_*` (see PRODUCTION.md). Partial config fails closed.
- WebAuthn and SAML are not implemented; status reports them `false`.
