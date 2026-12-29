package integrity

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Verifier tracks expected SHA-256 checksums for files and verifies
// them. Checksums are unkeyed hashes: they detect modification only
// when the expected values themselves come from a trusted source
// (e.g. a signed manifest). Registering a file's current checksum and
// later comparing proves only that it has not changed since
// registration, not that it was ever authentic.
type Verifier struct {
	mu        sync.RWMutex
	checksums map[string]string // file path -> expected checksum (hex)
}

// NewVerifier creates a new integrity verifier.
func NewVerifier() *Verifier {
	return &Verifier{checksums: make(map[string]string)}
}

// ChecksumFile calculates the SHA-256 checksum (hex) of a file.
func ChecksumFile(filePath string) (string, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("failed to calculate checksum: %w", err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// ChecksumData calculates the SHA-256 checksum (hex) of data.
func ChecksumData(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// RegisterFile records the file's current checksum as expected.
func (v *Verifier) RegisterFile(filePath string) error {
	checksum, err := ChecksumFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to register file: %w", err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.checksums[filePath] = checksum
	return nil
}

// RegisterExpectedChecksum records an expected checksum obtained from a
// trusted source (preferred over RegisterFile for authenticity checks).
func (v *Verifier) RegisterExpectedChecksum(filePath, expectedSHA256Hex string) error {
	expected := strings.ToLower(strings.TrimSpace(expectedSHA256Hex))
	if len(expected) != sha256.Size*2 {
		return fmt.Errorf("expected checksum must be %d hex characters", sha256.Size*2)
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return fmt.Errorf("expected checksum is not hex: %w", err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.checksums[filePath] = expected
	return nil
}

// VerifyFile verifies that a file still matches its expected checksum.
func (v *Verifier) VerifyFile(filePath string) (bool, error) {
	v.mu.RLock()
	expectedChecksum, exists := v.checksums[filePath]
	v.mu.RUnlock()
	if !exists {
		return false, fmt.Errorf("file not registered: %s", filePath)
	}
	actualChecksum, err := ChecksumFile(filePath)
	if err != nil {
		return false, fmt.Errorf("failed to calculate checksum: %w", err)
	}
	return subtle.ConstantTimeCompare([]byte(actualChecksum), []byte(expectedChecksum)) == 1, nil
}

// VerifyAllFiles verifies all registered files.
func (v *Verifier) VerifyAllFiles() (map[string]bool, []error) {
	v.mu.RLock()
	paths := make([]string, 0, len(v.checksums))
	for path := range v.checksums {
		paths = append(paths, path)
	}
	v.mu.RUnlock()
	results := make(map[string]bool, len(paths))
	var errs []error
	for _, filePath := range paths {
		verified, err := v.VerifyFile(filePath)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to verify %s: %w", filePath, err))
			results[filePath] = false
			continue
		}
		results[filePath] = verified
	}
	return results, errs
}

// ExportManifest exports the expected-checksum manifest as JSON. The
// manifest itself is unsigned; sign it before trusting it elsewhere.
func (v *Verifier) ExportManifest() ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return json.MarshalIndent(v.checksums, "", "  ")
}

// ImportManifest imports an expected-checksum manifest. Only import
// manifests whose authenticity has been established (e.g. signature
// verified by the caller); importing an attacker-supplied manifest
// makes verification meaningless.
func (v *Verifier) ImportManifest(data []byte) error {
	var checksums map[string]string
	if err := json.Unmarshal(data, &checksums); err != nil {
		return err
	}
	for path, sum := range checksums {
		if len(strings.TrimSpace(sum)) != sha256.Size*2 {
			return fmt.Errorf("manifest checksum for %s has invalid length", path)
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.checksums = checksums
	return nil
}

// LicenseIntegrityInputs are the explicit facts a license integrity
// evaluation is based on. Every field must be supplied by the caller
// from real verification; nothing is assumed.
type LicenseIntegrityInputs struct {
	LicenseID           string
	SignatureValid      bool
	ChecksumValid       bool
	ExpiresAt           time.Time
	Now                 time.Time // zero means time.Now()
	ExpectedFingerprint string
	ActualFingerprint   string
	Revoked             bool
}

// LicenseIntegrityCheck is the result of evaluating
// LicenseIntegrityInputs. Fields reflect only what was actually checked.
type LicenseIntegrityCheck struct {
	LicenseID        string    `json:"license_id"`
	Timestamp        time.Time `json:"timestamp"`
	SignatureValid   bool      `json:"signature_valid"`
	NotExpired       bool      `json:"not_expired"`
	NotRevoked       bool      `json:"not_revoked"`
	FingerprintMatch bool      `json:"fingerprint_match"`
	ChecksumValid    bool      `json:"checksum_valid"`
	Overall          bool      `json:"overall"`
	Errors           []string  `json:"errors,omitempty"`
}

// VerifyLicenseIntegrity evaluates explicit inputs. It performs no
// hidden checks and never defaults a field to true: missing expiry,
// missing fingerprints, or a false input all fail the overall result.
// (Before 0.2.0 this function hardcoded NotTampered/NotExpired/
// FingerprintMatch to true; that placebo behavior is removed.)
func VerifyLicenseIntegrity(inputs LicenseIntegrityInputs) *LicenseIntegrityCheck {
	now := inputs.Now
	if now.IsZero() {
		now = time.Now()
	}
	check := &LicenseIntegrityCheck{
		LicenseID:      inputs.LicenseID,
		Timestamp:      now.UTC(),
		SignatureValid: inputs.SignatureValid,
		ChecksumValid:  inputs.ChecksumValid,
		Errors:         []string{},
	}
	if !inputs.SignatureValid {
		check.Errors = append(check.Errors, "signature verification failed")
	}
	if !inputs.ChecksumValid {
		check.Errors = append(check.Errors, "checksum mismatch")
	}
	if inputs.ExpiresAt.IsZero() {
		check.Errors = append(check.Errors, "expiry not supplied")
	} else {
		check.NotExpired = now.Before(inputs.ExpiresAt)
		if !check.NotExpired {
			check.Errors = append(check.Errors, "license expired")
		}
	}
	check.NotRevoked = !inputs.Revoked
	if inputs.Revoked {
		check.Errors = append(check.Errors, "license revoked")
	}
	if inputs.ExpectedFingerprint == "" || inputs.ActualFingerprint == "" {
		check.Errors = append(check.Errors, "fingerprint not supplied")
	} else {
		check.FingerprintMatch = subtle.ConstantTimeCompare(
			[]byte(inputs.ExpectedFingerprint), []byte(inputs.ActualFingerprint)) == 1
		if !check.FingerprintMatch {
			check.Errors = append(check.Errors, "fingerprint mismatch")
		}
	}
	check.Overall = check.SignatureValid && check.ChecksumValid && check.NotExpired &&
		check.NotRevoked && check.FingerprintMatch
	return check
}

// MultiLayerVerification aggregates named verification layers supplied
// by the caller. It adds no checks of its own.
type MultiLayerVerification struct {
	Layers []VerificationLayer `json:"layers"`
	Passed int                 `json:"passed"`
	Failed int                 `json:"failed"`
	Score  float64             `json:"score"` // 0-100, share of layers passed
}

// VerificationLayer represents a single verification layer result.
type VerificationLayer struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Passed      bool      `json:"passed"`
	Timestamp   time.Time `json:"timestamp"`
	Error       string    `json:"error,omitempty"`
}

// NewMultiLayerVerification creates an empty aggregation.
func NewMultiLayerVerification() *MultiLayerVerification {
	return &MultiLayerVerification{Layers: []VerificationLayer{}}
}

// AddLayer records a layer result.
func (m *MultiLayerVerification) AddLayer(name, description string, passed bool, err error) {
	layer := VerificationLayer{
		Name:        name,
		Description: description,
		Passed:      passed,
		Timestamp:   time.Now().UTC(),
	}
	if err != nil {
		layer.Error = err.Error()
		layer.Passed = false
	}
	m.Layers = append(m.Layers, layer)
	if layer.Passed {
		m.Passed++
	} else {
		m.Failed++
	}
	if len(m.Layers) > 0 {
		m.Score = float64(m.Passed) / float64(len(m.Layers)) * 100
	}
}

// IsValid reports whether at least one layer ran and none failed.
func (m *MultiLayerVerification) IsValid() bool {
	return m.Failed == 0 && m.Passed > 0
}

// GetReport returns a human-readable summary.
func (m *MultiLayerVerification) GetReport() string {
	var b strings.Builder
	b.WriteString("Multi-Layer Verification Report\n")
	b.WriteString("================================\n")
	fmt.Fprintf(&b, "Total Layers: %d\n", len(m.Layers))
	fmt.Fprintf(&b, "Passed: %d\n", m.Passed)
	fmt.Fprintf(&b, "Failed: %d\n", m.Failed)
	fmt.Fprintf(&b, "Score: %.2f%%\n\n", m.Score)
	for i, layer := range m.Layers {
		status := "PASSED"
		if !layer.Passed {
			status = "FAILED"
		}
		fmt.Fprintf(&b, "%d. %s - %s\n", i+1, layer.Name, status)
		fmt.Fprintf(&b, "   %s\n", layer.Description)
		if layer.Error != "" {
			fmt.Fprintf(&b, "   Error: %s\n", layer.Error)
		}
		fmt.Fprintf(&b, "   Timestamp: %s\n\n", layer.Timestamp.Format(time.RFC3339))
	}
	return b.String()
}
