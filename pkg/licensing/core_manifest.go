package licensing

// Revocation manifest issuance (0.2.0).
//
// BuildRevocationManifest is the single canonical manifest producer.
// The HTTP handler must transmit exactly the bytes returned here
// (as the "manifest" JSON value) together with the returned signature
// and signing key ID; clients verify the signature over the exact
// transmitted bytes. Manifests list only SHA-256 hashes of revoked
// offline tokens and license keys — never plaintext secrets — and
// carry a monotonic serial, issued-at and expiry for anti-rollback.
//
// Serial source: a persisted storage counter
// (DurableStateStorage.NextManifestSerial), strictly increasing across
// restarts and across instances sharing one database, seeded above the
// pre-0.2.0 time-based values. If storage cannot allocate a persisted
// serial the manifest is refused (fail closed) rather than risking a
// serial rollback. Restoring an old database backup can still roll
// the counter back; clients also enforce manifest expiry/max-age.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

// RevocationManifestValidity bounds how long a manifest may be used.
const RevocationManifestValidity = 7 * 24 * time.Hour

// RevokedSigningKeyIDsEnv lists offline signing key IDs (comma
// separated) that manifests must declare revoked.
const RevokedSigningKeyIDsEnv = "LICENSE_SERVER_REVOKED_OFFLINE_KEY_IDS"

func revokedOfflineSigningKeyIDs() []string {
	var ids []string
	for _, id := range strings.Split(os.Getenv(RevokedSigningKeyIDsEnv), ",") {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func isOfflineSigningKeyRevoked(keyID string) bool {
	for _, id := range revokedOfflineSigningKeyIDs() {
		if id == keyID {
			return true
		}
	}
	return false
}

// nextManifestSerial allocates the next persisted manifest serial.
func (lm *LicenseManager) nextManifestSerial(ctx context.Context) (uint64, error) {
	durable, ok := lm.storage.(DurableStateStorage)
	if !ok {
		return 0, fmt.Errorf("storage does not support persisted manifest serials; refusing to issue a manifest with a rollback-prone serial")
	}
	return durable.NextManifestSerial(ctx)
}

// SignedRevocationManifest is the wire shape for the manifest endpoint:
// {"manifest": <exact signed bytes>, "signature": ..., "signing_key_id": ...}.
type SignedRevocationManifest struct {
	ManifestRaw  []byte
	Signature    string // base64 Ed25519 over crypto.ManifestSigningBytes(ManifestRaw)
	SigningKeyID string
	Serial       uint64
}

// BuildRevocationManifest collects revoked offline tokens and licenses,
// hashes their identifiers, and signs the canonical manifest bytes with
// the active offline signing key. It fails closed when no signing key
// is available: an unsigned manifest must never be served.
func (lm *LicenseManager) BuildRevocationManifest(ctx context.Context) (*SignedRevocationManifest, error) {
	tokens, err := lm.storage.ListOfflineValidationTokens(ctx)
	if err != nil {
		return nil, fmt.Errorf("list offline tokens for manifest: %w", err)
	}
	revokedTokenHashes := make([]string, 0)
	for _, token := range tokens {
		if token == nil || !token.IsRevoked {
			continue
		}
		// Stored token values are already "sha256:<hash>"; legacy
		// plaintext values are hashed here so they never leak.
		if strings.HasPrefix(token.Token, storedHashPrefix) {
			revokedTokenHashes = append(revokedTokenHashes, strings.TrimPrefix(token.Token, storedHashPrefix))
		} else {
			revokedTokenHashes = append(revokedTokenHashes, licensingcrypto.HashOfflineToken(token.Token))
		}
	}
	licenses, err := lm.storage.ListLicenses(ctx)
	if err != nil {
		return nil, fmt.Errorf("list licenses for manifest: %w", err)
	}
	revokedLicenseKeyHashes := make([]string, 0)
	for _, license := range licenses {
		if license == nil || !license.IsRevoked {
			continue
		}
		revokedLicenseKeyHashes = append(revokedLicenseKeyHashes,
			licensingcrypto.HashLicenseKey(license.LicenseKey))
	}
	// Manifest revokes both offline (Ed25519) and online (RSA) key
	// IDs: env lists plus revocations persisted by the operator
	// surface (RevokeOnlineSigningKey). A corrupt revocation file
	// refuses the manifest rather than dropping revoked keys.
	revokedKeyIDs := revokedOfflineSigningKeyIDs()
	onlineRevoked, err := RevokedOnlineSigningKeyIDs()
	if err != nil {
		return nil, fmt.Errorf("load revoked online signing keys for manifest: %w", err)
	}
	revokedKeyIDs = append(revokedKeyIDs, onlineRevoked...)
	serial, err := lm.nextManifestSerial(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	manifest := &licensingcrypto.RevocationManifest{
		Serial:                  serial,
		IssuedAt:                now.Format(time.RFC3339),
		ExpiresAt:               now.Add(RevocationManifestValidity).Format(time.RFC3339),
		RevokedTokenHashes:      revokedTokenHashes,
		RevokedLicenseKeyHashes: revokedLicenseKeyHashes,
		RevokedSigningKeyIDs:    revokedKeyIDs,
	}
	raw, err := licensingcrypto.MarshalRevocationManifest(manifest)
	if err != nil {
		return nil, err
	}
	signature, keyID, err := lm.signOfflinePayload(ctx, licensingcrypto.ManifestSigningBytes(raw))
	if err != nil {
		return nil, fmt.Errorf("sign revocation manifest: %w", err)
	}
	return &SignedRevocationManifest{
		ManifestRaw:  raw,
		Signature:    base64.StdEncoding.EncodeToString(signature),
		SigningKeyID: keyID,
		Serial:       manifest.Serial,
	}, nil
}

// signOfflinePayload signs with the active offline key, preferring the
// configured provider and falling back to the storage-held key
// (envelope-unwrapped and validated; seed-only keys are expanded,
// invalid keys are errors — never panics).
func (lm *LicenseManager) signOfflinePayload(ctx context.Context, payload []byte) (signature []byte, keyID string, err error) {
	if lm.offlineSigner != nil {
		if id, idErr := lm.offlineSigner.ActiveKeyID(); idErr == nil && isOfflineSigningKeyRevoked(id) {
			return nil, "", fmt.Errorf("offline signing key %q is revoked", id)
		}
		id, err := lm.offlineSigner.ActiveKeyID()
		if err != nil {
			return nil, "", fmt.Errorf("active offline signing key: %w", err)
		}
		sig, err := lm.offlineSigner.Sign(id, payload)
		if err != nil {
			return nil, "", err
		}
		if len(sig) != ed25519.SignatureSize {
			return nil, "", fmt.Errorf("offline signer returned invalid signature")
		}
		return sig, id, nil
	}
	activeKey, err := lm.storage.GetActiveSigningKey(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("no active offline signing key: %w", err)
	}
	if activeKey != nil && isOfflineSigningKeyRevoked(activeKey.ID) {
		return nil, "", fmt.Errorf("offline signing key %q is revoked", activeKey.ID)
	}
	if activeKey == nil || len(activeKey.PrivateKey) == 0 {
		return nil, "", fmt.Errorf("active offline signing key %q has no private key material", activeKeyIDOrEmpty(activeKey))
	}
	privateKey, err := unwrapOfflineSigningPrivateKey(activeKey.ID, activeKey.PrivateKey)
	if err != nil {
		return nil, "", err
	}
	return ed25519.Sign(ed25519.PrivateKey(privateKey), payload), activeKey.ID, nil
}

func activeKeyIDOrEmpty(key *SigningKey) string {
	if key == nil {
		return ""
	}
	return key.ID
}

// offlineSigningPublicKey resolves a public key by ID for bundle
// verification, preferring the configured provider.
func (lm *LicenseManager) offlineSigningPublicKey(ctx context.Context, keyID string) ([]byte, error) {
	if lm.offlineSigner != nil {
		return lm.offlineSigner.PublicKey(keyID)
	}
	key, err := lm.storage.GetSigningKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	if key == nil || len(key.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("signing key %q has no valid public key", keyID)
	}
	return key.PublicKey, nil
}

// activeOfflineSigningKeyID returns the ID bundles will be signed with.
func (lm *LicenseManager) activeOfflineSigningKeyID(ctx context.Context) (string, error) {
	if lm.offlineSigner != nil {
		return lm.offlineSigner.ActiveKeyID()
	}
	activeKey, err := lm.storage.GetActiveSigningKey(ctx)
	if err != nil {
		return "", err
	}
	if activeKey == nil || activeKey.ID == "" {
		return "", fmt.Errorf("no active offline signing key")
	}
	return activeKey.ID, nil
}
