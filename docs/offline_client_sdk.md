# Offline Client SDK guide

This document summarizes how client applications can verify signed offline bundles locally, keep a revocation manifest in sync and fall back to server-side validation.

## 1. Verification primitives

- Server issues a signed bundle when an offline token is requested. The bundle format:

```json
{
  "payload": { ... },
  "signature": "BASE64(ED25519_SIGNATURE)"
}
```

The payload includes token, license_key, client_id, device_fingerprint, valid_until, max_uses, issued_at and signing_key_id.

Clients should:

1. Provision the trusted Ed25519 public key and key ID with the application through an authenticated release or another independent channel. A key returned alongside a bundle is not a trust anchor.
2. Verify the signature over the payload using that trusted key.
3. Reject missing, invalid, or expired `valid_until` values and missing or mismatched device fingerprints. Bound the time a cached revocation manifest may be used.

If local verification fails or you need to log usage, fallback to server validation by POSTing the bundle or token to `/api/licenses/offline-validate`.

## 2. Revocation manifest

The server exposes `/api/licenses/offline-revocations` which returns a JSON manifest listing revoked offline tokens and revoked license keys, optionally filtered by since=ISO timestamp.

Manifest example:

```json
{
  "manifest": { "version":"1", "generated_at":"...",
    "revoked_offline_tokens": [{"token":"...","license_key":"...","revoked_at":"..."}],
    "revoked_licenses": [{"license_key":"...","revoked_at":"..."}] },
  "signature": "BASE64",
  "signing_key_id": "key-id"
}
```

Clients should fetch the manifest periodically (startup and periodic sync) and require a valid signature against the provisioned public key. Reject stale manifests according to your offline policy. If the manifest lists your token or license as revoked, mark it revoked locally.

### Fetching a specific public key by id

When bundles include a `signing_key_id` (the ID of the private key used), clients must match it to a trusted key provisioned independently. The server exposes a per-key endpoint for diagnostics and distribution through an already authenticated channel:

GET /api/keys/offline-signing-public/{id}

Response: { key_id: string, public_key: string (base64) }

Provision old and new trusted keys during rotation. Do not automatically trust a newly fetched key ID.

The Go offline client always requests a full signed manifest so its on-disk cache can be verified after restart. The server still supports `since` for clients that maintain a separately verifiable delta log.

## 3. Synchronization strategy (client side)

Recommended approach for client applications:

1. On startup:
   - Load the provisioned trusted signing keys.
   - Download the revocation manifest (with since=last_sync_time).
   - Verify the manifest signature using the public key and merge revocations into local revocation state.

2. On license issuance:
   - Receive the signed bundle; verify locally using a provisioned trusted public key.
   - If still failing, fall back to server validation.

3. Periodically (hourly/daily):
   - Re-fetch revocation manifest (use since) and update revocation cache.

4. When connecting online (optional):
   - POST the signed bundle or token to `/api/licenses/offline-validate` for server-side validation and usage logging.

## 4. Examples

- Go example: `examples/offline-client/go/` (main.go) — uses standard library and ed25519.
- Node example: `examples/offline-client/node/` (client.js) — uses tweetnacl to verify signatures.

Use these examples as starting points for production SDKs. For production, integrate with system-level secure key storage and verify library support for ed25519.

## Browser clients

Browser code and local browser storage are controlled by the user. Keep enforcement of paid or high-value operations on a server you control. If a browser verifies a bundle for user experience, embed trusted public keys in the released application, require signed and fresh revocation data, and check expiry and device claims before displaying entitlement state.
