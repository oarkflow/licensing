package crypto

// Canonical offline bundle and revocation-manifest formats (0.2.0).
//
// Both formats sign the exact payload bytes that are transmitted,
// prefixed with a domain-separation string. The previous implementation
// signed a re-marshalled map on the server and verified a re-marshalled
// struct on the client; the byte strings differed, so genuine manifests
// never verified. There is now exactly one form: the signer marshals the
// payload once, signs ManifestSigningBytes/BundlesigningBytes over those
// bytes, and transmits the same bytes; the verifier checks the signature
// over the raw bytes it received before parsing them.
//
// Revocation manifests and bundle payloads carry only SHA-256 hashes of
// offline tokens and license keys, never the plaintext secrets.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	OfflineBundleVersion       = 2
	RevocationManifestVersion  = "2"
	manifestSigningDomain      = "licensing/revocation-manifest/v2\n"
	bundleSigningDomain        = "licensing/offline-bundle/v2\n"
	offlineTokenHashDomain     = "licensing/offline-token/v2\x00"
	licenseKeyHashDomain       = "licensing/license-key/v2\x00"
	ManifestClockSkewTolerance = 5 * time.Minute
)

// HashOfflineToken returns the manifest/bundle identifier for a raw
// offline token. The raw token itself is a bearer secret and is never
// stored or listed in plaintext by 0.2.0 code paths.
func HashOfflineToken(token string) string {
	sum := sha256.Sum256([]byte(offlineTokenHashDomain + strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

// NormalizeLicenseKeyForHash canonicalizes a license key for hashing:
// upper-case, dashes and spaces removed.
func NormalizeLicenseKeyForHash(key string) string {
	cleaned := strings.ToUpper(strings.TrimSpace(key))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	return cleaned
}

// HashLicenseKey returns the manifest identifier for a license key.
func HashLicenseKey(key string) string {
	sum := sha256.Sum256([]byte(licenseKeyHashDomain + NormalizeLicenseKeyForHash(key)))
	return hex.EncodeToString(sum[:])
}

// OfflineBundlePayload is the signed content of an offline bundle. It
// carries the entitlements granted, so an offline application can know
// what was licensed without contacting the server.
type OfflineBundlePayload struct {
	Version           int             `json:"version"`
	TokenHash         string          `json:"token_hash"`
	LicenseID         string          `json:"license_id"`
	LicenseKeyHash    string          `json:"license_key_hash"`
	ClientID          string          `json:"client_id"`
	DeviceFingerprint string          `json:"device_fingerprint"`
	ProductID         string          `json:"product_id,omitempty"`
	PlanSlug          string          `json:"plan_slug,omitempty"`
	Entitlements      json.RawMessage `json:"entitlements,omitempty"`
	IssuedAt          string          `json:"issued_at"`  // RFC3339 UTC
	NotBefore         string          `json:"not_before"` // RFC3339 UTC
	ValidUntil        string          `json:"valid_until"`
	MaxUses           int             `json:"max_uses"`
	SigningKeyID      string          `json:"signing_key_id"`
}

// SignedOfflineBundle is the transmitted bundle shape. Payload is kept as
// raw JSON so verification uses the exact signed bytes.
type SignedOfflineBundle struct {
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature"` // base64 Ed25519
}

// BundleSigningBytes returns the exact bytes covered by the bundle
// signature for the given raw payload JSON.
func BundleSigningBytes(payloadRaw []byte) []byte {
	return append([]byte(bundleSigningDomain), payloadRaw...)
}

// MarshalAndSignOfflineBundle marshals the payload once and signs the
// exact bytes. sign performs the Ed25519 signing operation.
func MarshalAndSignOfflineBundle(payload *OfflineBundlePayload, sign func([]byte) ([]byte, error)) (string, error) {
	if payload == nil {
		return "", errors.New("offline bundle payload is required")
	}
	if sign == nil {
		return "", errors.New("offline bundle signer is required")
	}
	payload.Version = OfflineBundleVersion
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sig, err := sign(BundleSigningBytes(raw))
	if err != nil {
		return "", fmt.Errorf("sign offline bundle: %w", err)
	}
	if len(sig) == 0 {
		return "", errors.New("offline bundle signer returned empty signature")
	}
	bundle, err := json.Marshal(SignedOfflineBundle{
		Payload:   raw,
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
	if err != nil {
		return "", err
	}
	return string(bundle), nil
}

// ParseSignedOfflineBundle splits a bundle into its raw payload bytes,
// decoded signature, and parsed payload. Signature verification over
// BundleSigningBytes(raw) is the caller's responsibility and must happen
// before the parsed payload is trusted.
func ParseSignedOfflineBundle(bundleJSON string) (raw []byte, signature []byte, payload *OfflineBundlePayload, err error) {
	var bundle SignedOfflineBundle
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(bundleJSON)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil {
		return nil, nil, nil, fmt.Errorf("invalid offline bundle JSON: %w", err)
	}
	if len(bundle.Payload) == 0 || strings.TrimSpace(bundle.Signature) == "" {
		return nil, nil, nil, errors.New("offline bundle missing payload or signature")
	}
	signature, err = base64.StdEncoding.DecodeString(strings.TrimSpace(bundle.Signature))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid offline bundle signature encoding: %w", err)
	}
	var parsed OfflineBundlePayload
	pdec := json.NewDecoder(strings.NewReader(string(bundle.Payload)))
	pdec.DisallowUnknownFields()
	if err := pdec.Decode(&parsed); err != nil {
		return nil, nil, nil, fmt.Errorf("invalid offline bundle payload: %w", err)
	}
	if parsed.Version != OfflineBundleVersion {
		return nil, nil, nil, fmt.Errorf("unsupported offline bundle version %d", parsed.Version)
	}
	return []byte(bundle.Payload), signature, &parsed, nil
}

// RevocationManifest is the canonical signed revocation snapshot.
// Serial is monotonic per issuer; clients reject a manifest whose serial
// is lower than the highest they have accepted (anti-rollback).
type RevocationManifest struct {
	Version                 string   `json:"version"`
	Serial                  uint64   `json:"serial"`
	IssuedAt                string   `json:"issued_at"`  // RFC3339 UTC
	ExpiresAt               string   `json:"expires_at"` // RFC3339 UTC
	RevokedTokenHashes      []string `json:"revoked_token_hashes"`
	RevokedLicenseKeyHashes []string `json:"revoked_license_key_hashes"`
	RevokedSigningKeyIDs    []string `json:"revoked_signing_key_ids,omitempty"`
}

// ManifestSigningBytes returns the exact bytes covered by the manifest
// signature for the given raw manifest JSON.
func ManifestSigningBytes(manifestRaw []byte) []byte {
	return append([]byte(manifestSigningDomain), manifestRaw...)
}

// MarshalRevocationManifest produces the canonical manifest bytes.
// Hash lists are sorted and de-duplicated; nil lists become empty arrays
// so the shape is stable.
func MarshalRevocationManifest(manifest *RevocationManifest) ([]byte, error) {
	if manifest == nil {
		return nil, errors.New("revocation manifest is required")
	}
	manifest.Version = RevocationManifestVersion
	manifest.RevokedTokenHashes = sortedUnique(manifest.RevokedTokenHashes)
	manifest.RevokedLicenseKeyHashes = sortedUnique(manifest.RevokedLicenseKeyHashes)
	manifest.RevokedSigningKeyIDs = sortedUnique(manifest.RevokedSigningKeyIDs)
	return json.Marshal(manifest)
}

// ParseRevocationManifest parses manifest bytes after signature
// verification and validates the structural invariants.
func ParseRevocationManifest(raw []byte) (*RevocationManifest, error) {
	var manifest RevocationManifest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("invalid revocation manifest: %w", err)
	}
	if manifest.Version != RevocationManifestVersion {
		return nil, fmt.Errorf("unsupported revocation manifest version %q", manifest.Version)
	}
	if manifest.Serial == 0 {
		return nil, errors.New("revocation manifest serial is required")
	}
	if _, err := time.Parse(time.RFC3339, manifest.IssuedAt); err != nil {
		return nil, fmt.Errorf("revocation manifest issued_at invalid: %w", err)
	}
	if _, err := time.Parse(time.RFC3339, manifest.ExpiresAt); err != nil {
		return nil, fmt.Errorf("revocation manifest expires_at invalid: %w", err)
	}
	return &manifest, nil
}

// ValidateFreshness checks issued/expiry bounds against now (which the
// caller should derive from a rollback-resistant watermark) and the
// maximum acceptable manifest age.
func (m *RevocationManifest) ValidateFreshness(now time.Time, maxAge time.Duration) error {
	issuedAt, err := time.Parse(time.RFC3339, m.IssuedAt)
	if err != nil {
		return err
	}
	expiresAt, err := time.Parse(time.RFC3339, m.ExpiresAt)
	if err != nil {
		return err
	}
	if issuedAt.After(now.Add(ManifestClockSkewTolerance)) {
		return errors.New("revocation manifest issued in the future")
	}
	if !now.Before(expiresAt) {
		return errors.New("revocation manifest expired")
	}
	if maxAge > 0 && now.Sub(issuedAt) > maxAge {
		return errors.New("revocation manifest is stale")
	}
	return nil
}

// IsTokenRevoked reports whether the token hash is listed.
func (m *RevocationManifest) IsTokenRevoked(tokenHash string) bool {
	return containsString(m.RevokedTokenHashes, tokenHash)
}

// IsLicenseKeyRevoked reports whether the license-key hash is listed.
func (m *RevocationManifest) IsLicenseKeyRevoked(licenseKeyHash string) bool {
	return containsString(m.RevokedLicenseKeyHashes, licenseKeyHash)
}

// IsSigningKeyRevoked reports whether the signing key id is listed.
func (m *RevocationManifest) IsSigningKeyRevoked(keyID string) bool {
	return containsString(m.RevokedSigningKeyIDs, keyID)
}

func sortedUnique(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func containsString(values []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}
