# Quick start (0.3.0) — clean checkout to activated client

Prerequisites: Go 1.27.5 toolchain, Node 18+ with pnpm (admin UI build).
No compliance certification (SOC 2/GDPR/HIPAA/PCI) is claimed; see
[../SECURITY.md](../SECURITY.md) for limits before any production use.

## 1. Build the admin UI (one lockfile: pnpm)

```sh
cd licensing
corepack enable       # provides pnpm@9.0.0 per package.json packageManager
pnpm install --frozen-lockfile
pnpm run build        # tsc typecheck + vite build -> dist/
```

> Lockfile status (0.3.0): root and TS-SDK `pnpm-lock.yaml` were regenerated
> with pnpm 10.34.10 and frozen install verified in a scratch copy
> (TS SDK: `pnpm install --frozen-lockfile --ignore-workspace`).
> Production deployment: see `docs/PRODUCTION.md` for optional MFA policy
> configuration.

## 2. Start the server (local development, plain HTTP on localhost only)

```sh
go run ./cmd server --allow-insecure-http
# binds 127.0.0.1:6601 by default (LICENSE_SERVER_HTTP_ADDR overrides);
# data under ~/.licensing by default. `go run ./cmd --help` lists the
# subcommands (server, check-config, backup, restore, audit-verify, ...);
# flags belong after the subcommand.
```

Production: set `APP_ENV=production`, terminate TLS (server cert/key or a
trusted reverse proxy per the startup guards), and provision a persistent
signing key — an ephemeral/dev signing key invalidates every client's pinned
trust key on restart. Plain HTTP beyond localhost is refused in production.

## 3. First-run setup

First-admin setup is fail-closed behind a one-time setup token. On first
boot with no administrator, the server either uses your
`LICENSE_SETUP_TOKEN` env var or generates a random token and prints it
exactly once to the console. Create the first administrator (assigned the
**superadmin** role; password at least 12 characters) with that token:

```sh
curl -s -X POST http://127.0.0.1:6601/api/auth/setup \
  -H 'Content-Type: application/json' \
  -H "X-Setup-Token: <TOKEN_FROM_CONSOLE_OR_ENV>" \
  -d '{"username":"admin","password":"<at-least-12-chars>","confirm_password":"<same>"}'
```

The token is cleared after setup and setup then returns 409. (The admin
UI `/setup` page must send the same token; if your build's page has no
token field, use the API call above.) Then, in the admin UI (or API):
create a **product**, a **plan**, a **client**, and a **license** for that
client/product. Note the license key, client ID, and customer email.
`max_devices: 0` is normalized to 1 by the server — never unlimited.

## 4. Provision the trust key to clients (out-of-band)

Clients verify licenses only against a server RSA signing **public** key
provisioned with the application — never a key fetched from the server or
read from a license file. Export the server's signing public key PEM from
your key custody (the file/provider you configured for the server) and ship
it inside your application or deliver it through your normal signed-release
channel. During rotation, ship current + next keys together, then drop the
old key in a later release.

## 5. Activate with licensing-go

```sh
cd ../licensing-go
go run ./examples/device-proof \
  --server http://localhost:6601 --allow-insecure-http \
  --trusted-signing-key /path/to/server_signing_public_key.pem \
  --action activate \
  --email user@example.com --client-id <CLIENT_ID> --license-key <LICENSE_KEY> \
  --product-id <PRODUCT_ID>
go run ./examples/device-proof \
  --server http://localhost:6601 --allow-insecure-http \
  --trusted-signing-key /path/to/server_signing_public_key.pem \
  --action verify --product-id <PRODUCT_ID>
```

`--allow-insecure-http` is for localhost development only; it never disables
TLS verification for `https://` URLs. In your own app:

```go
cfg := licensing.Config{
    ServerURL:  "https://licensing.example.com",
    ProductID:  "my-product",
    TrustedSigningPublicKeysPEM: []string{serverSigningPublicKeyPEM}, // required
    MaxOfflineGrace: 7 * 24 * time.Hour,
}
client, err := licensing.NewClient(cfg) // fails closed without trusted keys
```

TypeScript takes the same required option (`trustedSigningPublicKeysPem`),
decrypts the v2 device envelope, and verifies before persisting. PHP
takes `trusted_signing_public_keys_pem` and verifies envelope signatures,
but envelope decryption is not yet implemented there — it fails closed
with an unsupported-envelope error, so use Go/TypeScript for online
activation. Legacy v1 licenses are rejected by all 0.2.0 SDKs.

## 6. Offline bundle

1. Issue an offline token/bundle for the license+device from the admin
   API/UI. The bundle is Ed25519-signed; provision the offline signing
   **public** keys (key ID → key) with the client out-of-band.
2. Sync the revocation manifest while online (`syncManifest` /
   `Offline::syncManifest`); it must be signed, fresh (default ≤24 h), and
   never older than the last accepted manifest (anti-rollback).
3. Verify offline with the SDK's offline client. Expiry, device binding,
   revocation, `issued_at`, and local `max_uses` counting are enforced;
   revocation only takes effect once a fresh manifest reaches the device —
   offline revocation delay is inherent (see SECURITY.md).
