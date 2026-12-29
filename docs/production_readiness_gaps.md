# Production readiness status

This document replaces the earlier snapshot that predated SQLite, scoped API keys, the admin UI, audit logging, offline tokens, and the current client SDKs. Use [BINARY_PRODUCTION_READINESS.md](BINARY_PRODUCTION_READINESS.md) for the deployment baseline.

## Implemented and verified in this review

- Go stored licenses require independently provisioned RSA signing keys. The signed payload controls expiry, product binding is checked, and due online checks have a bounded offline grace period.
- Go, TypeScript, and PHP offline verification require trusted Ed25519 keys, signed and fresh revocation manifests, device matching, and token expiry. Cached manifests are verified before use.
- Go 1.27.5 and `golang.org/x/text` 0.39.0 remove the reachable findings from `govulncheck`. The Linux/amd64 distribution build no longer uses a logger that links to a removed Go runtime symbol.
- Production Compose builds the distribution variant, uses a persistent public-key path and file signing provider, and keeps HTTP loopback-bound for TLS termination by a reverse proxy. The distribution guard now uses the hardened local client with an operator-provisioned trust key.
- CI runs Go tests/vet/scanning, both SDK suites, the web build/typecheck, and a distribution image build.

## Open production risks

1. **Customer-controlled binaries:** local checks can be patched, local clocks can be changed, and offline use cannot guarantee immediate revocation or a global use count. Gate valuable operations on a server under your control.
2. **Signing-key operations:** provision, back up, rotate, and recover RSA and Ed25519 signing keys. Exercise trust-key overlap during rotation. Keep the customer-distributed trust roots outside mutable license storage.
3. **Availability:** the documented SQLite deployment is single-node and single-writer. Run restore drills and define acceptable RPO/RTO; use a coordinated datastore and shared state before active-active deployment.
4. **Frontend dependencies:** the current Tailwind 3 / Vite 5 build toolchain retains npm audit findings that need a tested major-version migration. Do not expose the Vite development server publicly.
5. **Security and reliability evidence:** run a third-party security review, a production-like load test, an upgrade/rollback rehearsal, and platform-specific binary tests before a broad paid rollout.
6. **Distribution rollout:** provision the trust key and credentials, test first activation and renewal against the actual licensing service, and keep the distribution license and device key on persistent storage.

The implementation is a stronger single-node baseline, not a guarantee that any customer-distributed binary is unbreakable or that the service has passed an independent production audit.
