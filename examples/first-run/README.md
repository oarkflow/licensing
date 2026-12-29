# First-run journey (v0.3.0)

`test.sh` runs the whole first-run path against a real built binary on
loopback and fails on the first broken step:

1. Build `./cmd`, start `server --http-addr 127.0.0.1:16601
   --allow-insecure-http` (insecure HTTP is explicit and loopback-only;
   production requires TLS or a trusted TLS-terminating proxy). All state
   (SQLite DB, audit DB, signing key, public key) lives in a temp dir.
2. No `LICENSE_SETUP_TOKEN` is set: the server generates a one-time setup
   token on first boot and prints it once. The script reads it from the
   server log — in real use, copy it from the console into `/setup`.
3. `POST /api/auth/setup` with `X-Setup-Token` creates the first admin
   (role `superadmin`, password ≥ 12 chars). Repeat setup is refused.
4. Login, `GET /api/auth/session` returns the persisted role.
4b. **MFA enrollment (required for superadmin/billing by default):**
   `POST /api/auth/mfa/enroll` returns the TOTP secret once; the script
   computes a code and `POST /api/auth/mfa/confirm` issues recovery codes.
   Until enrolled, the admin API is gated. Operators may explicitly set
   `LICENSE_MFA_REQUIRED_ROLES=none` to disable the requirement (not
   recommended); the default journey proves the required path. SSO/OIDC is
   optional and off unless `LICENSE_OIDC_*` is configured — see
   `docs/PRODUCTION.md`.
5. Create product → plan → client → license via the admin API (session
   cookie + same-origin `Origin` header).
6. Trusted signing **public** key: `$LICENSE_SERVER_PUBLIC_KEY_PATH` on
   the server. Provision it with your client app out-of-band; clients
   never fetch trust anchors from the server.
7. Activate + verify with the sibling `licensing-go` device-proof example
   (skipped with a message if the sibling tree is absent).
8. Trial cap: `trial_duration_days: 9999` is refused (400).
9. Forged billing webhook is refused (non-200).
10. Stop the server, `audit-verify --audit-db …` verifies the hash chain.

Run:

```sh
examples/first-run/test.sh            # builds server with `go`
LICENSING_BIN=/path/to/licensing-server examples/first-run/test.sh
PORT=16602 examples/first-run/test.sh
```

Requires `curl`, `python3`, and Go (unless `LICENSING_BIN` is set).
