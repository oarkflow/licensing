# Licensing Server Features

This feature catalog highlights the capabilities provided by the licensing stack so you can understand exactly what is available when running the service.

## Security & Trust

- **Hardware-backed signatures:** Supports software, file-based HSM, and TPM signing providers, exporting a public key for customer verification.
- **Device-sealed payloads (v2):** License payloads are sealed to the enrolled device key (X25519 ECDH + HKDF-SHA256 + AES-256-GCM; RSA-OAEP wrap for RSA device keys) and RSA-PSS signed. Legacy fingerprint-derived encryption was removed in 0.2.0; PHP SDK envelope decryption is not yet implemented (fails closed).
- **Integrity sealing:** Each client keeps a checksum file as tamper-evidence (not proof against an attacker who can read the SDK source and local files).
- **Per-device binding:** Licenses are bound to a device proof key; copying the license file alone to another machine fails fingerprint checks, but copying the device key file too defeats this — protect both (0600).
- **Strict file permissions:** Both server keys and client licenses are written with locked-down permissions and validation checks at startup.

## License Lifecycle Management

- **Plan-aware entitlements:** Every license stores a plan slug so downstream services can unlock tiers without extra lookups.
- **Per-device activation limits:** Issue licenses with configurable `max_devices` (0 normalized to 1, never unlimited) and track live activations in real time.
- **Delegate support:** Captures both the purchasing identity and the subject client that actually activates, including `granted_by` metadata.
- **Revocation and reinstatement:** Admin endpoints revoke, reinstate, ban, or unban clients with full audit trails.
- **Rate-limited admin API:** Safeguards management endpoints from brute-force attempts.

## Scheduling & Compliance

- **Configurable check modes:** Choose none, every execution, monthly, yearly, or custom intervals per license.
- **Background verification:** Long-running clients automatically re-validate licenses in the background when using custom intervals.
- **Default policy backfill:** Environment-configured check policies apply to new licenses and retroactively upgrade older records.

## Storage & Deployment

- **Pluggable storage backends:** Swap between in-memory, SQLite, or JSON snapshots via environment configuration.
- **Explicit catalog setup:** Product, plan, feature, and scope data is managed through the Admin UI/API or explicitly run SQL seed files.
- **Health endpoints:** Lightweight probes report readiness for load balancers and orchestration systems.

## Client Experience

- **Flexible activation strategies:** `auto`, `env`, `prompt`, and `verify` modes cover interactive laptops through headless appliances.
- **Command wrapping:** The Go runner runs the application handler only after successful activation/verification.
- **Custom CA and TLS settings:** Clients trust additional certificate bundles or opt into insecure HTTP for local development.
- **JSON activation presets:** Pre-fill required fields via activation files to streamline onboarding scripts.

## Observability & Auditing

- **Activation records:** Every activation captures timestamps, fingerprints, IP addresses, and user agents.
- **Structured logging:** Server logs highlight storage backend, signing provider, bootstrap credentials, and policy changes during startup.
- **Client HTTP surface:** The sample runtime exposes only a redacted, loopback-only, token-authenticated status summary (never the license key).

## Roadmap — NOT implemented

CRM-style customer login to licensed products, combined login + offline
validation modes, OIDC/WebAuthn/MFA, and multi-node/Postgres deployments are
design ideas only. They are not in the shipped code and must not be marketed
as features.
