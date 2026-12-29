# Licensing platform (0.2.0)

Device-bound software licensing server + admin UI + Go/TypeScript/PHP SDKs.
Licenses are RSA-signed (online) / Ed25519-signed (offline bundles) and
clients verify only against trusted public keys provisioned with the app.

**No compliance certification is claimed** (not SOC 2/GDPR/HIPAA/PCI).
Read [SECURITY.md](SECURITY.md) for the threat model and limits, and
[docs/production_readiness_gaps.md](docs/production_readiness_gaps.md) for
open risks before production or government use.

## Quick start

See [docs/QUICK_START.md](docs/QUICK_START.md): build the admin UI with pnpm,
`go run ./cmd server --allow-insecure-http` for local dev, create the first
admin (superadmin) via the first-run `/setup` page or `POST /api/auth/setup`,
create product/plan/client/license, provision the server signing
public key to clients out-of-band, activate with an SDK.

## Layout

- `cmd/` server entrypoint · `pkg/` server + core client · `client/` sample app
- `src/` React admin UI (pnpm, single lockfile) · `sdks/` TypeScript & PHP SDKs
- Go SDK: sibling `licensing-go` module (v0.2.0)

## License

MIT (see [LICENSE](LICENSE)).
