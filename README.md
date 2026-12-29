# Licensing platform (0.3.0)

Device-bound software licensing server + admin UI + Go/TypeScript/PHP SDKs.
Licenses are RSA-signed (online) / Ed25519-signed (offline bundles) and
clients verify only against trusted public keys provisioned with the app.

**Readiness:** suitable for single-node self-hosted deployment operated
per [docs/PRODUCTION.md](docs/PRODUCTION.md) (TLS proxy, master/audit keys,
MFA, backups). **Not** certified for government/regulated use; no
SOC 2/GDPR/HIPAA/PCI certification, no WebAuthn/SAML, no multi-node HA.
Read [SECURITY.md](SECURITY.md) and
[docs/production_readiness_gaps.md](docs/production_readiness_gaps.md).

## Quick start

See [docs/QUICK_START.md](docs/QUICK_START.md): build the admin UI with pnpm,
`go run ./cmd server --allow-insecure-http` for local dev, create the first
admin (superadmin) with the one-time setup token printed on first boot
(or `LICENSE_SETUP_TOKEN`) via `POST /api/auth/setup`, create product/plan/client/license, provision the server signing
public key to clients out-of-band, activate with an SDK.

## Layout

- `cmd/` server entrypoint · `pkg/` server + core client · `client/` sample app
- `src/` React admin UI (pnpm, single lockfile) · `sdks/` TypeScript & PHP SDKs
- Go SDK: sibling `licensing-go` module (v0.3.0)

## License

MIT (see [LICENSE](LICENSE)).
