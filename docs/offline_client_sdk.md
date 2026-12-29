# Offline Client SDK guide (0.2.0, bundle/manifest v2)

## 1. Signed offline bundle

```json
{ "payload": { "version": 2, "token_hash": "…", "license_id": "…",
               "license_key_hash": "…", "client_id": "…",
               "device_fingerprint": "fp:v2:ed25519:…", "product_id": "…",
               "plan_slug": "…", "entitlements": { },
               "issued_at": "…", "not_before": "…", "valid_until": "…",
               "max_uses": 3, "signing_key_id": "…" },
  "signature": "BASE64_ED25519" }
```

- Payloads carry only SHA-256 hashes of the offline token/license key,
  never plaintext secrets.
- The signature covers `"licensing/offline-bundle/v2\n"` + the **exact raw
  payload bytes transmitted**. Verifiers must extract and verify those
  bytes verbatim; re-marshalling parsed JSON will not verify.
- Provision trusted Ed25519 public keys (key ID → key) with the
  application out-of-band. A key fetched from the server is only ever
  checked for equality with a provisioned key, never added as trust.
- Enforce device fingerprint, product, `not_before`/`valid_until`,
  finite `max_uses` (persisted local counter; tamper-evidence only), and
  revocation against a fresh manifest (below).

Go-produced fixtures: `docs/fixtures/v2/` (test-only keys).

## 2. Revocation manifest

`GET /api/licenses/offline-revocations` returns
`{ "manifest": {…exact signed bytes…}, "signature": "…", "signing_key_id": "…" }`
where the manifest is
`{version:"2", serial, issued_at, expires_at, revoked_token_hashes[],
revoked_license_key_hashes[], revoked_signing_key_ids[]}` and the
signature covers `"licensing/revocation-manifest/v2\n"` + exact manifest
bytes. There is **no `since` filtering** — `?since=` is rejected (400);
always fetch the full signed snapshot. Clients enforce freshness
(default ≤24 h), expiry, and anti-rollback by monotonic `serial`
(same serial with different bytes is rejected).

## 3. Server-side validation (online fallback)

`POST /api/licenses/offline-validate` is **not** anonymous: it requires
either admin authentication or a consumed-challenge device proof
(purpose `verify`, signed by the bundle license's pinned device key,
with `license_key`/`client_id`/`email`/`device_fingerprint` and
`device_proof` in the body). The response is minimal —
`{success, valid, license_id, valid_until, remaining_uses}` — and each
successful call consumes one offline use. Prefer local verification;
use this only when you need server-side usage accounting.

## 4. Coupon redemption and AppVault (device proof)

- Coupon redemption (`POST /api/licenses/{id}/coupons`, non-admin path)
  requires license credentials plus a fresh consumed-challenge device
  proof with purpose `coupon` (`POST /api/device/challenge`
  `{"purpose":"coupon"}`, sign the canonical payload, send as
  `device_proof`). licensing-go `ApplyCoupon` does this with the
  software device key; TPM/OS-keyring keys fail closed there for now.
- AppVault bundle-key release (`POST /api/appvault/bundle-key`) likewise
  requires a fresh device proof with purpose `appvault`. No SDK in this
  repo calls that endpoint yet (licensing-go only unwraps the response
  via `OpenAppVaultBundleKey`); callers must fetch a challenge and sign
  themselves until an SDK helper lands.

## Browser clients

Browser code and local browser storage are controlled by the user. Keep
enforcement of paid or high-value operations on a server you control.
