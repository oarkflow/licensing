package client

import (
	"crypto"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
	licensingcore "github.com/oarkflow/licensing/pkg/licensing"
)

// OpenAppVaultBundleKey verifies and unwraps an AppVault bundle key
// released by the server: the signer must be a pinned trusted key, the
// envelope must be sealed to this device, and the wrapped document's
// purpose, expiry and bundle identity must match expectations.
//
// Honest limit: the returned key itself does not expire; expiry bounds
// only the wrapped delivery. Handle it as a secret.
func (lc *Client) OpenAppVaultBundleKey(resp *licensingcore.AppVaultKeyReleaseResponse, expectedBundleHash, expectedVersion, expectedFeature string) ([]byte, error) {
	if resp == nil {
		return nil, fmt.Errorf("appvault response missing")
	}
	envelopeRaw, err := hex.DecodeString(strings.TrimSpace(resp.WrappedBundleKey))
	if err != nil {
		return nil, fmt.Errorf("invalid wrapped bundle key: %w", err)
	}
	signature, err := hex.DecodeString(strings.TrimSpace(resp.Signature))
	if err != nil {
		return nil, fmt.Errorf("invalid appvault signature: %w", err)
	}
	_, publicKeyDER, err := licensingcrypto.ParseRSAPublicKeyPEM(resp.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid appvault public key: %w", err)
	}
	if err := lc.requireTrustedSigningKey(publicKeyDER); err != nil {
		return nil, err
	}
	publicKey, err := parseRSAPublicDER(publicKeyDER)
	if err != nil {
		return nil, err
	}
	envelope, err := licensingcrypto.ParseDeviceEnvelope(envelopeRaw)
	if err != nil {
		return nil, err
	}
	if envelope.SigningKeyID != resp.SigningKeyID || envelope.SigningKeyID != licensingcrypto.SigningKeyIDFromDER(publicKeyDER) {
		return nil, fmt.Errorf("appvault signing key mismatch")
	}
	provider, err := newDeviceKeyProvider(lc.config)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare device key: %w", err)
	}
	defer closeDeviceKeyProvider(provider)
	fingerprint := deviceFingerprintFromProvider(provider)
	if envelope.Fingerprint != fingerprint {
		return nil, fmt.Errorf("appvault bundle key sealed to a different device")
	}
	digest := licensingcrypto.LicenseEnvelopeDigest(envelopeRaw, fingerprint)
	if err := rsa.VerifyPSS(publicKey, crypto.SHA256, digest, signature, nil); err != nil {
		return nil, fmt.Errorf("appvault signature verification failed: %w", err)
	}
	plaintext, err := openDeviceEnvelope(provider, envelope)
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap bundle key: %w", err)
	}
	var document struct {
		Purpose       string    `json:"purpose"`
		BundleKey     string    `json:"bundle_key_base64"`
		KeyID         string    `json:"key_id"`
		Feature       string    `json:"feature"`
		BundleID      string    `json:"bundle_id"`
		PublisherID   string    `json:"publisher_id"`
		BundleVersion string    `json:"bundle_version"`
		BundleHash    string    `json:"bundle_hash"`
		IssuedAt      time.Time `json:"issued_at"`
		ExpiresAt     time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(plaintext, &document); err != nil {
		return nil, fmt.Errorf("invalid wrapped bundle key document: %w", err)
	}
	if document.Purpose != "appvault-bundle-key" {
		return nil, fmt.Errorf("wrapped key purpose mismatch")
	}
	now := time.Now().UTC()
	if document.ExpiresAt.IsZero() || now.After(document.ExpiresAt) {
		return nil, fmt.Errorf("wrapped bundle key has expired; request a new release")
	}
	if expectedBundleHash != "" && !strings.EqualFold(document.BundleHash, strings.TrimSpace(expectedBundleHash)) {
		return nil, fmt.Errorf("bundle hash mismatch")
	}
	if expectedVersion != "" && document.BundleVersion != strings.TrimSpace(expectedVersion) {
		return nil, fmt.Errorf("bundle version mismatch")
	}
	if expectedFeature != "" && document.Feature != strings.TrimSpace(expectedFeature) {
		return nil, fmt.Errorf("bundle feature mismatch")
	}
	if document.BundleHash != resp.BundleHash || document.BundleVersion != resp.BundleVersion || document.Feature != resp.Feature {
		return nil, fmt.Errorf("wrapped bundle key metadata mismatch")
	}
	key, err := base64.StdEncoding.DecodeString(document.BundleKey)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("invalid bundle key material")
	}
	return key, nil
}
