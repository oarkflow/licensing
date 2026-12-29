# Key-rotation drill

There are **two different signing keys**. Rotating one does not rotate the
other. Do not conflate them.

## 1. Offline signing keys (Ed25519, stored in the DB) — API exists

Used for offline tokens/bundles. Managed through the admin API
(`pkg/licensing/server.go`: `handleAdminSigningKeys`,
`handleAdminSigningKeyActions`); admin auth + rate limiting apply.

```sh
# List keys (public info only)
curl -b cookies.txt "$BASE/api/admin/signing-keys"

# Create a new key and activate it immediately
curl -b cookies.txt -H "Origin: $BASE" -H 'Content-Type: application/json' \
  -d '{"name":"2026-rotation","activate":true}' \
  "$BASE/api/admin/signing-keys"

# Or create inactive, then activate later
curl -b cookies.txt -H "Origin: $BASE" -H 'Content-Type: application/json' \
  -d '{"name":"next"}' "$BASE/api/admin/signing-keys"
curl -b cookies.txt -H "Origin: $BASE" -X POST \
  "$BASE/api/admin/signing-keys/<id>?action=activate"
```

Facts and limits, verified in code:

- `DELETE /api/admin/signing-keys/<id>` is **refused** ("retain old keys for
  existing offline bundles"). Old keys stay resolvable:
  `GET /api/keys/offline-signing-public` (active) and
  `GET /api/keys/offline-signing-public/<id>` (by ID).
- Revoking an offline key ID for manifest signing is via env
  `LICENSE_SERVER_REVOKED_OFFLINE_KEY_IDS` (see
  `pkg/licensing/core_manifest.go`); there is no revoke API endpoint.
- Drill check: after activation, issue a new offline token and confirm its
  `signing_key_id` changed; confirm a bundle signed by the old key still
  validates (old public key still served by ID). If either fails, stop —
  do not delete anything.

## 2. Online signing key (RSA, file-based) — admin API + CLI (v0.3.0)

Used to sign online license envelopes. Loaded from
`LICENSE_SERVER_KEY_FILE` (default `~/.licensing/server_signing_key.pem`);
clients pin its public key (`LICENSE_SERVER_PUBLIC_KEY_PATH` is where the
server writes it for out-of-band provisioning).

Executable drill: `bash examples/drills/key-rotation-drill.sh` (loopback,
temp state; covers API rotate/activate/revoke, manifest, revoke-all
sessions, CLI rotate, restart).

### Admin API (superadmin scope `admin:*` + step-up MFA for sessions)

```sh
# Status: active key id, staged keys, revoked ids (signing:read)
curl -b cookies.txt "$BASE/api/admin/online-signing-key"

# Stage a new persistent key + signed transition statement (overlap).
# The active key does not change yet; distribute the returned
# "transition" to clients and let them accept it.
curl -b cookies.txt -H "Origin: $BASE" -H 'Content-Type: application/json' \
  -d '{"activate":false,"lifetime_days":30}' \
  "$BASE/api/admin/online-signing-key/rotate"

# Activate the staged key (transition must still verify; old key file
# is backed up as <key>.prev-<old-id>.pem, provider reloads in-process)
curl -b cookies.txt -H "Origin: $BASE" -H 'Content-Type: application/json' \
  -d '{"new_key_id":"<id from rotate>"}' \
  "$BASE/api/admin/online-signing-key/activate"

# Revoke the old key id: signed revocation statement, persisted beside
# the key file (<key>.revoked.json), merged into the signed revocation
# manifest. The active key cannot revoke itself.
curl -b cookies.txt -H "Origin: $BASE" -H 'Content-Type: application/json' \
  -d '{"key_id":"<old id>"}' \
  "$BASE/api/admin/online-signing-key/revoke"

# Incident response: revoke every admin session (one user or all)
curl -b cookies.txt -H "Origin: $BASE" -H 'Content-Type: application/json' \
  -d '{}' "$BASE/api/admin/sessions/revoke-all"
```

### CLI (same operations, host-side; stop the server before activating)

```sh
licensing-server signing-key status
licensing-server signing-key rotate [--activate] [--lifetime-days 30] [--out transition.json]
licensing-server signing-key activate --new-key-id <id>
licensing-server signing-key revoke --key-id <id> [--out revocation.json]
```

Facts and limits:

- Rotation only supports the persistent **file** provider. Ephemeral
  (software/memory) keys are refused — they must not become trust
  anchors — and TPM keys rotate via the hardware procedure.
- Staged keys live beside the active file as
  `<key>.next-<new-id-prefix>.pem` (0600, passphrase envelope preserved)
  with `<key>.transition-<prefix>.json`. Activation without a
  still-valid transition statement is refused.
- A running server does not see CLI activation until restart; the admin
  API reloads in-process. CLI audit: appended to the existing audit DB
  (pre-mutation, fail-closed); if no audit DB exists yet it warns and
  proceeds — key-file access is the gate.
- If the outgoing key is compromised, its transition statement cannot
  be trusted: rotate, revoke the old id, and ship clients the new
  pinned public key out-of-band. `LICENSE_SERVER_REVOKED_SIGNING_KEY_IDS`
  remains as an env override that also refuses envelope signing.
- Back up first (`examples/drills/backup-restore-drill.sh`); keep the
  `.prev-*` backup until every license signed with the old key has
  expired or been reissued.
