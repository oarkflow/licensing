package licensing

// AppVault bundle-key release (0.2.0).
//
// Before 0.2.0 a license key alone (all other checks optional) released
// a deterministic, never-expiring plaintext bundle key derived by HMAC
// from a possibly weak env secret. Now release requires: the license
// owner/authorized identity, the product, an activated trusted device,
// and a fresh device proof (purpose "appvault") verified against the
// device's pinned key. The bundle key is bound to the exact bundle
// identity (ID, publisher, version, SHA-256 hash) and returned only
// wrapped in a device-sealed, server-signed envelope that expires in
// minutes. Releases are rate-limited per license+device+feature
// (process-local; the server edge must also rate-limit).
//
// Honest limit: once the client unwraps the bundle key, that key does
// not expire and cannot be revoked for an already-distributed bundle.
// Revoking a license stops future releases; true revocation requires
// re-encrypting the bundle under a new key version and redistributing.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

const (
	appVaultFeatureEnv     = "LICENSE_SERVER_APPVAULT_FEATURE"
	appVaultKeySecretEnv   = "LICENSE_SERVER_APPVAULT_KEY_SECRET"
	appVaultKeyVersionEnv  = "LICENSE_SERVER_APPVAULT_KEY_VERSION"
	appVaultProofPurpose   = "appvault"
	appVaultWrappedKeyTTL  = 5 * time.Minute
	appVaultRateLimit      = 10 // releases per window per license+device+feature
	appVaultRateWindow     = time.Hour
	minAppVaultSecretBytes = 32
)

type AppVaultBundleIdentity struct {
	AppID          string   `json:"app_id,omitempty"`
	BundleID       string   `json:"bundle_id,omitempty"`
	PublisherID    string   `json:"publisher_id,omitempty"`
	Version        string   `json:"version,omitempty"`
	Hash           string   `json:"hash,omitempty"` // hex SHA-256 of the bundle
	RuntimeTargets []string `json:"runtime_targets,omitempty"`
}

type AppVaultKeyReleaseRequest struct {
	LicenseID         string                 `json:"license_id,omitempty"`
	LicenseKey        string                 `json:"license_key"`
	ClientID          string                 `json:"client_id"`
	Email             string                 `json:"email"`
	ProductID         string                 `json:"product_id"`
	DeviceFingerprint string                 `json:"device_fingerprint"`
	Feature           string                 `json:"feature,omitempty"`
	Bundle            AppVaultBundleIdentity `json:"bundle"`
	DeviceProof       *DeviceProof           `json:"device_proof"`
}

// AppVaultKeyReleaseResponse carries the bundle key only in wrapped
// form: WrappedBundleKey is the hex device envelope (same format as
// license envelopes) sealing a JSON document with the bundle key and
// its binding metadata; Signature is the server RSA-PSS signature over
// the envelope digest. Clients must verify the signer against a pinned
// trusted key, then check purpose/expiry/bundle identity after opening
// (see pkg/client OpenAppVaultBundleKey).
type AppVaultKeyReleaseResponse struct {
	WrappedBundleKey string    `json:"wrapped_bundle_key"`
	Signature        string    `json:"signature"`
	PublicKey        string    `json:"public_key"`
	SigningKeyID     string    `json:"signing_key_id"`
	KeyID            string    `json:"key_id"`
	Feature          string    `json:"feature"`
	BundleID         string    `json:"bundle_id"`
	BundleVersion    string    `json:"bundle_version"`
	BundleHash       string    `json:"bundle_hash"`
	ExpiresAt        time.Time `json:"expires_at"`
}

// appVaultWrappedKeyDocument is the sealed plaintext.
type appVaultWrappedKeyDocument struct {
	Purpose       string    `json:"purpose"` // always "appvault-bundle-key"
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

func appVaultSecret() ([]byte, error) {
	secret := os.Getenv(appVaultKeySecretEnv)
	if len(secret) < minAppVaultSecretBytes {
		return nil, fmt.Errorf("%s must be at least %d bytes of random secret", appVaultKeySecretEnv, minAppVaultSecretBytes)
	}
	distinct := make(map[byte]bool)
	for i := 0; i < len(secret); i++ {
		distinct[secret[i]] = true
	}
	if len(distinct) < 16 {
		return nil, fmt.Errorf("%s appears low-entropy; use a random secret from a secret manager", appVaultKeySecretEnv)
	}
	return []byte(secret), nil
}

func appVaultKeyVersion() (int, error) {
	raw := strings.TrimSpace(os.Getenv(appVaultKeyVersionEnv))
	if raw == "" {
		return 1, nil
	}
	version, err := strconv.Atoi(raw)
	if err != nil || version <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", appVaultKeyVersionEnv)
	}
	return version, nil
}

func (lm *LicenseManager) checkAppVaultRateLimit(licenseID, fingerprint, feature string, now time.Time) error {
	key := licenseID + "|" + fingerprint + "|" + feature
	lm.appVaultMu.Lock()
	defer lm.appVaultMu.Unlock()
	if lm.appVaultAttempts == nil {
		lm.appVaultAttempts = make(map[string][]time.Time)
	}
	cutoff := now.Add(-appVaultRateWindow)
	attempts := lm.appVaultAttempts[key][:0]
	for _, at := range lm.appVaultAttempts[key] {
		if at.After(cutoff) {
			attempts = append(attempts, at)
		}
	}
	if len(attempts) >= appVaultRateLimit {
		lm.appVaultAttempts[key] = attempts
		return fmt.Errorf("appvault key release rate limit exceeded; try again later")
	}
	lm.appVaultAttempts[key] = append(attempts, now)
	return nil
}

func (lm *LicenseManager) ReleaseAppVaultBundleKey(ctx context.Context, req AppVaultKeyReleaseRequest) (*AppVaultKeyReleaseResponse, error) {
	secret, err := appVaultSecret()
	if err != nil {
		return nil, err
	}
	keyVersion, err := appVaultKeyVersion()
	if err != nil {
		return nil, err
	}
	req.LicenseKey = normalizeLicenseKey(req.LicenseKey)
	if req.LicenseKey == "" {
		return nil, fmt.Errorf("license_key is required")
	}
	if strings.TrimSpace(req.ClientID) == "" || normalizeEmail(req.Email) == "" {
		return nil, fmt.Errorf("client_id and email are required")
	}
	if strings.TrimSpace(req.ProductID) == "" {
		return nil, fmt.Errorf("product_id is required")
	}
	req.DeviceFingerprint = strings.TrimSpace(req.DeviceFingerprint)
	if req.DeviceFingerprint == "" {
		return nil, fmt.Errorf("device_fingerprint is required")
	}
	if req.DeviceProof == nil {
		return nil, fmt.Errorf("device proof is required")
	}
	// The server-configured feature is authoritative when set; a caller
	// may not shop among entitled features.
	featureSlug := strings.TrimSpace(req.Feature)
	if configured := strings.TrimSpace(os.Getenv(appVaultFeatureEnv)); configured != "" {
		if featureSlug != "" && featureSlug != configured {
			return nil, fmt.Errorf("feature does not match server configuration")
		}
		featureSlug = configured
	}
	if featureSlug == "" {
		return nil, fmt.Errorf("feature is required; set request feature or %s", appVaultFeatureEnv)
	}
	bundleID := strings.TrimSpace(req.Bundle.BundleID)
	if bundleID == "" {
		bundleID = strings.TrimSpace(req.Bundle.AppID)
	}
	if bundleID == "" || strings.TrimSpace(req.Bundle.PublisherID) == "" || strings.TrimSpace(req.Bundle.Version) == "" {
		return nil, fmt.Errorf("bundle bundle_id, publisher_id and version are required")
	}
	bundleHash := strings.ToLower(strings.TrimSpace(req.Bundle.Hash))
	if len(bundleHash) != 64 {
		return nil, fmt.Errorf("bundle hash must be a hex SHA-256 digest")
	}
	if _, err := hex.DecodeString(bundleHash); err != nil {
		return nil, fmt.Errorf("bundle hash must be a hex SHA-256 digest")
	}

	unlock := lm.lockLicenseKey(req.LicenseKey)
	defer unlock()
	license, err := lm.storage.GetLicenseByKey(ctx, req.LicenseKey)
	if err != nil {
		return nil, fmt.Errorf("invalid license key")
	}
	if strings.TrimSpace(req.LicenseID) != "" && strings.TrimSpace(req.LicenseID) != license.ID {
		return nil, fmt.Errorf("license_id does not match license key")
	}
	if err := lm.verifyLicenseKeyChecksum(license); err != nil {
		return nil, fmt.Errorf("invalid license key")
	}
	now := time.Now().UTC()
	if license.IsRevoked {
		return nil, fmt.Errorf("license has been revoked")
	}
	if !license.ExpiresAt.IsZero() && now.After(license.ExpiresAt) {
		return nil, fmt.Errorf("license has expired")
	}
	if err := lm.validateLicenseProduct(ctx, license, req.ProductID); err != nil {
		return nil, err
	}
	if _, _, err := lm.resolveLicenseIdentity(license, &ActivationRequest{Email: req.Email, ClientID: req.ClientID}, false); err != nil {
		return nil, err
	}
	device := license.Devices[req.DeviceFingerprint]
	if device == nil {
		return nil, fmt.Errorf("device is not activated for this license")
	}
	if !deviceCanVerify(device) {
		return nil, fmt.Errorf("device is %s", deviceStatusExact(device))
	}
	proofReq := &ActivationRequest{
		LicenseKey:        req.LicenseKey,
		ClientID:          req.ClientID,
		Email:             req.Email,
		ProductID:         req.ProductID,
		DeviceFingerprint: req.DeviceFingerprint,
		DeviceProof:       req.DeviceProof,
	}
	if _, err := verifyRequestDeviceProof(proofReq, appVaultProofPurpose, device); err != nil {
		return nil, err
	}
	if err := lm.ensureLicenseEntitlements(ctx, license); err != nil {
		return nil, fmt.Errorf("compute entitlements: %w", err)
	}
	if license.Entitlements == nil {
		return nil, fmt.Errorf("license has no entitlements")
	}
	feature, ok := license.Entitlements.Features[featureSlug]
	if !ok || !feature.Enabled {
		return nil, fmt.Errorf("license is missing enabled %q entitlement", featureSlug)
	}
	if err := lm.checkAppVaultRateLimit(license.ID, req.DeviceFingerprint, featureSlug, now); err != nil {
		return nil, err
	}
	bundleKey := deriveAppVaultBundleKey(secret, keyVersion, license, req, bundleID, bundleHash, featureSlug)
	keyID := fmt.Sprintf("appvault-v%d-%s", keyVersion, bundleHash[:12])
	expiresAt := now.Add(appVaultWrappedKeyTTL)
	document := appVaultWrappedKeyDocument{
		Purpose:       "appvault-bundle-key",
		BundleKey:     base64.StdEncoding.EncodeToString(bundleKey),
		KeyID:         keyID,
		Feature:       featureSlug,
		BundleID:      bundleID,
		PublisherID:   strings.TrimSpace(req.Bundle.PublisherID),
		BundleVersion: strings.TrimSpace(req.Bundle.Version),
		BundleHash:    bundleHash,
		IssuedAt:      now,
		ExpiresAt:     expiresAt,
	}
	plaintext, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	if lm.signer == nil {
		return nil, fmt.Errorf("signing provider not configured")
	}
	signingKeyID, err := lm.SigningKeyID()
	if err != nil || signingKeyID == "" {
		return nil, fmt.Errorf("signing key id unavailable")
	}
	if IsSigningKeyRevoked(signingKeyID) {
		return nil, fmt.Errorf("signing key is revoked; rotate the signing key")
	}
	_, envelopeRaw, err := licensingcrypto.SealToDevice(device.PublicKeyAlgorithm, device.DevicePublicKey, signingKeyID, device.Fingerprint, lm.nextEnvelopeSerial(), plaintext)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap bundle key to device: %w", err)
	}
	digest := licensingcrypto.LicenseEnvelopeDigest(envelopeRaw, device.Fingerprint)
	signature, err := lm.signer.Sign(digest[:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign wrapped bundle key: %w", err)
	}
	publicKeyPEM, err := lm.SigningPublicKeyPEM()
	if err != nil {
		return nil, err
	}
	return &AppVaultKeyReleaseResponse{
		WrappedBundleKey: hex.EncodeToString(envelopeRaw),
		Signature:        hex.EncodeToString(signature),
		PublicKey:        publicKeyPEM,
		SigningKeyID:     signingKeyID,
		KeyID:            keyID,
		Feature:          featureSlug,
		BundleID:         bundleID,
		BundleVersion:    document.BundleVersion,
		BundleHash:       bundleHash,
		ExpiresAt:        expiresAt,
	}, nil
}

// deriveAppVaultBundleKey derives the per-bundle key with HMAC-SHA256
// over length-unambiguous, domain-separated fields. The raw license key
// is not an input; rotating the env key version re-keys all bundles.
func deriveAppVaultBundleKey(secret []byte, keyVersion int, license *License, req AppVaultKeyReleaseRequest, bundleID, bundleHash, featureSlug string) []byte {
	targets := append([]string(nil), req.Bundle.RuntimeTargets...)
	sort.Strings(targets)
	mac := hmac.New(sha256.New, secret)
	parts := []string{
		"appvault-bundle-key-v2",
		strconv.Itoa(keyVersion),
		license.ID,
		license.ProductID,
		featureSlug,
		bundleID,
		strings.TrimSpace(req.Bundle.PublisherID),
		strings.TrimSpace(req.Bundle.Version),
		bundleHash,
		strings.Join(targets, ","),
	}
	for _, part := range parts {
		mac.Write([]byte(part))
		mac.Write([]byte{0})
	}
	return mac.Sum(nil)
}
