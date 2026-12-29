// Package offline verifies signed offline bundles against a signed
// revocation manifest, entirely locally.
//
// 0.2.0 format: bundle and manifest signatures cover the exact
// transmitted payload bytes (domain-separated), identifiers are
// SHA-256 hashes (no plaintext tokens/license keys), the manifest
// carries a monotonic serial + issued/expiry for anti-rollback, and
// bundles carry entitlements, product, not-before/valid-until and
// max_uses, all enforced here.
//
// Honest limits: use-count and anti-rollback state live in CacheDir;
// a local attacker who deletes or rolls back the whole cache resets
// them. Strong enforcement needs a device-key-signed state anchor or
// TPM monotonic counter. Without CacheDir, finite max_uses bundles
// are refused (the counter could not persist).
package offline

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

// Config controls offline client behavior and caching.
type Config struct {
	ServerURL  string
	CacheDir   string
	HTTPClient *http.Client
	// TrustedSigningKeys must be provisioned with the application, not
	// fetched from the same server response as the bundle being verified.
	TrustedSigningKeys map[string]ed25519.PublicKey
	// RevokedSigningKeyIDs are never trusted, even if provisioned.
	RevokedSigningKeyIDs []string
	// ProductID, when set, must match the bundle's product.
	ProductID string
	// MaxManifestAge bounds revocation-manifest staleness. Zero means
	// 24h; the manifest requirement cannot be disabled.
	MaxManifestAge time.Duration
}

// RevocationManifest is the canonical v2 manifest (hashed identifiers).
type RevocationManifest = licensingcrypto.RevocationManifest

type offlineState struct {
	HighestManifestSerial uint64         `json:"highest_manifest_serial"`
	ManifestHash          string         `json:"manifest_hash,omitempty"`
	MaxSeenUnix           int64          `json:"max_seen_unix"`
	UseCounts             map[string]int `json:"use_counts,omitempty"`
}

// OfflineClient verifies signed offline bundles locally.
type OfflineClient struct {
	cfg         *Config
	mu          sync.Mutex
	signingKeys map[string]ed25519.PublicKey
	revokedKeys map[string]bool
	manifest    *RevocationManifest
	manifestRaw []byte
	state       offlineState
}

const clockSkewTolerance = 5 * time.Minute

func New(cfg Config) (*OfflineClient, error) {
	if cfg.ServerURL == "" {
		return nil, errors.New("server URL required")
	}
	if len(cfg.TrustedSigningKeys) == 0 {
		return nil, errors.New("trusted offline signing keys are required")
	}
	if cfg.MaxManifestAge < 0 {
		return nil, errors.New("max manifest age cannot be negative")
	}
	if cfg.MaxManifestAge == 0 {
		cfg.MaxManifestAge = 24 * time.Hour
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	oc := &OfflineClient{
		cfg:         &cfg,
		signingKeys: map[string]ed25519.PublicKey{},
		revokedKeys: map[string]bool{},
	}
	for _, id := range cfg.RevokedSigningKeyIDs {
		if id = strings.TrimSpace(id); id != "" {
			oc.revokedKeys[id] = true
		}
	}
	for id, key := range cfg.TrustedSigningKeys {
		if strings.TrimSpace(id) == "" || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("invalid trusted offline signing key")
		}
		if oc.revokedKeys[id] {
			continue
		}
		oc.signingKeys[id] = append(ed25519.PublicKey(nil), key...)
	}
	if len(oc.signingKeys) == 0 {
		return nil, errors.New("all trusted offline signing keys are revoked")
	}
	if cfg.CacheDir != "" {
		if err := os.MkdirAll(cfg.CacheDir, 0700); err != nil {
			return nil, fmt.Errorf("failed to create cache dir: %w", err)
		}
		if err := oc.loadState(); err != nil {
			return nil, err
		}
		// A cached manifest that fails verification is ignored here;
		// bundle verification then fails closed (manifest required).
		_ = oc.loadCachedManifest()
	}
	return oc, nil
}

func (oc *OfflineClient) statePath() string {
	return filepath.Join(oc.cfg.CacheDir, "offline_state.json")
}

func (oc *OfflineClient) loadState() error {
	data, err := os.ReadFile(oc.statePath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var state offlineState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("corrupt offline state: %w", err)
	}
	oc.state = state
	return nil
}

func (oc *OfflineClient) saveState() error {
	if oc.cfg.CacheDir == "" {
		return nil
	}
	data, err := json.Marshal(oc.state)
	if err != nil {
		return err
	}
	tmp := oc.statePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, oc.statePath())
}

// effectiveNow returns max(wall clock, watermark) and detects clock
// rollback beyond skew.
func (oc *OfflineClient) effectiveNow() (time.Time, error) {
	now := time.Now().UTC()
	maxSeen := time.Unix(oc.state.MaxSeenUnix, 0).UTC()
	if oc.state.MaxSeenUnix > 0 && now.Add(clockSkewTolerance).Before(maxSeen) {
		return time.Time{}, fmt.Errorf("system clock rollback detected")
	}
	if maxSeen.After(now) {
		return maxSeen, nil
	}
	return now, nil
}

func (oc *OfflineClient) touchWatermark(now time.Time) {
	if now.Unix() > oc.state.MaxSeenUnix {
		oc.state.MaxSeenUnix = now.Unix()
	}
}

func (oc *OfflineClient) verifyManifestBytes(raw []byte, signatureB64, keyID string) (*RevocationManifest, error) {
	if len(raw) == 0 || signatureB64 == "" || keyID == "" {
		return nil, errors.New("revocation manifest must be signed")
	}
	if oc.revokedKeys[keyID] {
		return nil, errors.New("revocation manifest signing key is revoked")
	}
	key, ok := oc.signingKeys[keyID]
	if !ok {
		return nil, errors.New("revocation manifest signing key is not trusted")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil {
		return nil, fmt.Errorf("invalid manifest signature encoding: %w", err)
	}
	if !ed25519.Verify(key, licensingcrypto.ManifestSigningBytes(raw), sig) {
		return nil, errors.New("revocation manifest signature verification failed")
	}
	manifest, err := licensingcrypto.ParseRevocationManifest(raw)
	if err != nil {
		return nil, err
	}
	if manifest.IsSigningKeyRevoked(keyID) {
		return nil, errors.New("revocation manifest signer is revoked by the manifest")
	}
	return manifest, nil
}

// acceptManifest applies anti-rollback and freshness, then caches.
func (oc *OfflineClient) acceptManifest(raw []byte, signatureB64, keyID string, persist bool) (*RevocationManifest, error) {
	manifest, err := oc.verifyManifestBytes(raw, signatureB64, keyID)
	if err != nil {
		return nil, err
	}
	now, err := oc.effectiveNow()
	if err != nil {
		return nil, err
	}
	if err := manifest.ValidateFreshness(now, oc.cfg.MaxManifestAge); err != nil {
		return nil, fmt.Errorf("revocation manifest is stale: %w", err)
	}
	manifestHash := licensingcrypto.HashOfflineToken(string(raw))
	if manifest.Serial < oc.state.HighestManifestSerial {
		return nil, errors.New("revocation manifest rollback rejected")
	}
	if manifest.Serial == oc.state.HighestManifestSerial && oc.state.ManifestHash != "" && oc.state.ManifestHash != manifestHash {
		return nil, errors.New("revocation manifest serial conflict rejected")
	}
	oc.manifest = manifest
	oc.manifestRaw = append([]byte(nil), raw...)
	oc.state.HighestManifestSerial = manifest.Serial
	oc.state.ManifestHash = manifestHash
	oc.touchWatermark(now)
	if persist {
		if err := oc.cacheManifest(raw, signatureB64, keyID); err != nil {
			return nil, err
		}
		if err := oc.saveState(); err != nil {
			return nil, err
		}
	}
	return manifest, nil
}

func (oc *OfflineClient) loadCachedManifest() error {
	if oc.cfg.CacheDir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(oc.cfg.CacheDir, "revocation_manifest.json"))
	if err != nil {
		return err
	}
	var wrapper struct {
		Manifest     json.RawMessage `json:"manifest"`
		Signature    string          `json:"signature"`
		SigningKeyID string          `json:"signing_key_id"`
	}
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return err
	}
	_, err = oc.acceptManifest(wrapper.Manifest, wrapper.Signature, wrapper.SigningKeyID, false)
	return err
}

func (oc *OfflineClient) cacheManifest(raw []byte, signature, signingKeyID string) error {
	if oc.cfg.CacheDir == "" {
		return nil
	}
	wrapper := struct {
		Manifest     json.RawMessage `json:"manifest"`
		Signature    string          `json:"signature"`
		SigningKeyID string          `json:"signing_key_id"`
	}{Manifest: json.RawMessage(raw), Signature: signature, SigningKeyID: signingKeyID}
	data, err := json.Marshal(wrapper)
	if err != nil {
		return err
	}
	f := filepath.Join(oc.cfg.CacheDir, "revocation_manifest.json")
	tmp := f + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, f)
}

func (oc *OfflineClient) acceptSigningKey(id string, key []byte) error {
	trusted, ok := oc.signingKeys[id]
	if !ok || oc.revokedKeys[id] || !ed25519.PublicKey(key).Equal(trusted) {
		return errors.New("server returned an untrusted offline signing key")
	}
	return nil
}

// FetchActiveSigningKey confirms the server's active key is one already
// trusted; it never adds new trust from the server.
func (oc *OfflineClient) FetchActiveSigningKey(ctx context.Context) (string, error) {
	return oc.fetchSigningKey(ctx, strings.TrimRight(oc.cfg.ServerURL, "/")+"/api/keys/offline-signing-public")
}

func (oc *OfflineClient) FetchSigningKeyByID(ctx context.Context, id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", errors.New("key id required")
	}
	return oc.fetchSigningKey(ctx, strings.TrimRight(oc.cfg.ServerURL, "/")+"/api/keys/offline-signing-public/"+id)
}

func (oc *OfflineClient) fetchSigningKey(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	r, err := oc.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "", fmt.Errorf("unexpected status %d fetching signing key", r.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var resp struct {
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", err
	}
	if resp.KeyID == "" || resp.PublicKey == "" {
		return "", errors.New("invalid signing key response")
	}
	pk, err := base64.StdEncoding.DecodeString(resp.PublicKey)
	if err != nil {
		return "", fmt.Errorf("failed to decode public key: %w", err)
	}
	if err := oc.acceptSigningKey(resp.KeyID, pk); err != nil {
		return "", err
	}
	return resp.KeyID, nil
}

// VerifySignedBundle verifies a v2 signed offline bundle locally:
// signature over exact bytes, trusted non-revoked signing key, device
// binding, product, not-before/valid-until against watermark time,
// fresh anti-rollback manifest, hashed revocation checks, and finite
// max_uses consumed from persisted state. On success it returns the
// payload fields including entitlements and uses_remaining.
func (oc *OfflineClient) VerifySignedBundle(ctx context.Context, bundleJSON string, deviceFingerprint string) (map[string]interface{}, error) {
	oc.mu.Lock()
	defer oc.mu.Unlock()
	deviceFingerprint = strings.TrimSpace(deviceFingerprint)
	if deviceFingerprint == "" {
		return nil, errors.New("device fingerprint is required")
	}
	raw, signature, payload, err := licensingcrypto.ParseSignedOfflineBundle(bundleJSON)
	if err != nil {
		return nil, fmt.Errorf("invalid offline bundle: %w", err)
	}
	if payload.SigningKeyID == "" || oc.revokedKeys[payload.SigningKeyID] {
		return nil, errors.New("offline bundle signing key is revoked or missing")
	}
	key, ok := oc.signingKeys[payload.SigningKeyID]
	if !ok {
		return nil, errors.New("offline bundle signing key is not trusted")
	}
	if !ed25519.Verify(key, licensingcrypto.BundleSigningBytes(raw), signature) {
		return nil, errors.New("invalid offline bundle signature")
	}
	if payload.TokenHash == "" || payload.LicenseKeyHash == "" || payload.LicenseID == "" || payload.ClientID == "" {
		return nil, errors.New("offline bundle missing required fields")
	}
	if payload.DeviceFingerprint != deviceFingerprint {
		return nil, errors.New("device fingerprint mismatch")
	}
	if oc.cfg.ProductID != "" && payload.ProductID != oc.cfg.ProductID {
		return nil, errors.New("offline bundle product mismatch")
	}
	if payload.ProductID != "" && len(payload.Entitlements) == 0 {
		return nil, errors.New("offline bundle missing entitlements")
	}
	if payload.MaxUses <= 0 {
		return nil, errors.New("offline bundle has invalid max_uses")
	}
	now, err := oc.effectiveNow()
	if err != nil {
		return nil, err
	}
	issuedAt, err := time.Parse(time.RFC3339, payload.IssuedAt)
	if err != nil {
		return nil, errors.New("offline bundle has invalid issued_at")
	}
	notBefore, err := time.Parse(time.RFC3339, payload.NotBefore)
	if err != nil {
		return nil, errors.New("offline bundle has invalid not_before")
	}
	validUntil, err := time.Parse(time.RFC3339, payload.ValidUntil)
	if err != nil {
		return nil, errors.New("offline bundle has invalid valid_until")
	}
	if issuedAt.After(notBefore) || notBefore.After(validUntil) {
		return nil, errors.New("offline bundle validity window is invalid")
	}
	if now.Add(clockSkewTolerance).Before(notBefore) {
		return nil, errors.New("offline bundle is not valid yet")
	}
	if now.After(validUntil) {
		return nil, errors.New("offline bundle has expired")
	}
	if oc.manifest == nil {
		return nil, errors.New("revocation manifest required; sync the manifest first")
	}
	if err := oc.manifest.ValidateFreshness(now, oc.cfg.MaxManifestAge); err != nil {
		return nil, fmt.Errorf("revocation manifest is stale: %w", err)
	}
	if oc.manifest.Serial < oc.state.HighestManifestSerial {
		return nil, errors.New("revocation manifest rollback rejected")
	}
	if oc.manifest.IsTokenRevoked(payload.TokenHash) {
		return nil, errors.New("offline token revoked in manifest")
	}
	if oc.manifest.IsLicenseKeyRevoked(payload.LicenseKeyHash) {
		return nil, errors.New("license revoked in manifest")
	}
	if oc.manifest.IsSigningKeyRevoked(payload.SigningKeyID) {
		return nil, errors.New("offline bundle signing key revoked in manifest")
	}
	if oc.cfg.CacheDir == "" {
		return nil, errors.New("cache directory required to enforce offline bundle max_uses")
	}
	if oc.state.UseCounts == nil {
		oc.state.UseCounts = map[string]int{}
	}
	used := oc.state.UseCounts[payload.TokenHash]
	if used >= payload.MaxUses {
		return nil, errors.New("offline bundle max_uses exceeded")
	}
	oc.state.UseCounts[payload.TokenHash] = used + 1
	oc.touchWatermark(now)
	if err := oc.saveState(); err != nil {
		oc.state.UseCounts[payload.TokenHash] = used
		return nil, fmt.Errorf("failed to persist offline bundle use: %w", err)
	}
	var entitlements interface{}
	if len(payload.Entitlements) > 0 {
		if err := json.Unmarshal(payload.Entitlements, &entitlements); err != nil {
			return nil, fmt.Errorf("invalid offline bundle entitlements: %w", err)
		}
	}
	return map[string]interface{}{
		"token_hash":         payload.TokenHash,
		"license_id":         payload.LicenseID,
		"license_key_hash":   payload.LicenseKeyHash,
		"client_id":          payload.ClientID,
		"device_fingerprint": payload.DeviceFingerprint,
		"product_id":         payload.ProductID,
		"plan_slug":          payload.PlanSlug,
		"entitlements":       entitlements,
		"issued_at":          payload.IssuedAt,
		"not_before":         payload.NotBefore,
		"valid_until":        payload.ValidUntil,
		"max_uses":           payload.MaxUses,
		"uses_remaining":     payload.MaxUses - used - 1,
		"signing_key_id":     payload.SigningKeyID,
	}, nil
}

// SyncManifest fetches the full signed revocation manifest and caches
// its exact bytes. The since parameter is retained for API
// compatibility and ignored: deltas cannot be merged under a signature.
func (oc *OfflineClient) SyncManifest(ctx context.Context, since string) (*RevocationManifest, error) {
	_ = since
	oc.mu.Lock()
	defer oc.mu.Unlock()
	url := strings.TrimRight(oc.cfg.ServerURL, "/") + "/api/licenses/offline-revocations"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	r, err := oc.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("unexpected status %d fetching manifest", r.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var resp struct {
		Manifest     json.RawMessage `json:"manifest"`
		Signature    string          `json:"signature"`
		SigningKeyID string          `json:"signing_key_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&resp); err != nil {
		return nil, fmt.Errorf("invalid manifest response: %w", err)
	}
	return oc.acceptManifest(resp.Manifest, resp.Signature, resp.SigningKeyID, true)
}
