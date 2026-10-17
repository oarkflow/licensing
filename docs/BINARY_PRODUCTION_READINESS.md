# Production binary licensing baseline

## Build and trust

- Embed the server RSA public signing key in every Go, TypeScript, or PHP application that validates stored licenses. Provision old and new keys together during rotation. Do not copy a key from a downloaded license into the trusted key set.
- Provision offline Ed25519 signing keys and key IDs independently. The offline SDKs reject unknown keys and unsigned, stale, or altered revocation manifests.
- Use HTTPS with normal certificate verification. `AllowInsecureHTTP` permits HTTP for local development; it does not disable HTTPS certificate checks.
- Build the licensing server with `-tags distribution` when its own distribution guard is required. `docker-compose.prod.yml` builds that variant. Configure its server URL and independently provisioned RSA trust key; the guard uses the same hardened Go client as customer applications.
- Run entitlement checks in the protected application at entry points and for valuable operations. A customer who controls a binary can patch a local check; server-side entitlement checks are required for operations that must resist client tampering.

## Offline policy

- Go stored-license checks use a 24-hour offline grace period after a due server check by default (`MaxOfflineGrace`). The explicit `none` check mode remains offline until signed expiry.
- Go, TypeScript, and PHP offline bundles require a signed revocation manifest no older than 24 hours by default. Set a shorter or longer bound according to product availability needs.
- Offline SDKs require token expiry and device fingerprint claims. The server caps newly issued offline token validity at the parent license expiry.
- Local clocks, binary patching, and client-controlled storage remain outside the trust boundary. Offline use cannot guarantee immediate revocation or enforce a global `max_uses` counter. Keep sensitive operations online where possible.

## Operations before launch

- Run `APP_ENV=production licensing-server check-config`; use a managed signing key, scoped admin API keys, TLS or a private reverse proxy, and the single-node SQLite production profile.
- Run database migrations, backup/restore drills, and audit-chain verification. Monitor disk capacity and failed license checks. The SQLite profile is single-writer and does not provide active-active high availability.
- Verify `go test ./...`, `go test -tags distribution ./cmd/...`, `go vet ./...`, TypeScript build/fixture/offline tests, and PHP fixture/offline tests in CI. Test your actual shipped binary on supported operating systems and during network outages.
- Build with Go 1.27.2 or newer within the supported 1.27 line. The repository also requires `golang.org/x/text` 0.39.0 or newer; these versions remove the reachable findings reported by `govulncheck` during this review.
- Complete an independent security review and a staging rollout with representative customers before relying on licensing for revenue protection.
- The frontend dependency audit still reports advisories in the Tailwind 3 build toolchain and Vite 5 development server. `npm audit fix` applied compatible fixes, and React Router was updated to the patched 7.x line. Resolving the remaining toolchain advisories requires a tested Tailwind/Vite migration; keep build and development servers private until then.
