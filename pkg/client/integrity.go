package client

// Stored-license integrity + anti-rollback state (0.2.0).
//
// The pre-0.2.0 checksum was encrypted with a key derived from the
// public fingerprint, so anyone could forge it, and there was no
// clock-rollback or stored-file rollback detection. The state record
// now contains the license-file hash, license ID, highest envelope
// serial seen, and the maximum wall-clock time seen, authenticated
// with the device key (HMAC keyed by HKDF of the Ed25519 seed, or an
// RSA-PSS signature for TPM devices). Verification fails closed on
// tamper, serial rollback, or clock rollback beyond a small skew.
//
// Honest limit: restoring an old license file together with its old
// state file rolls both back; without an external anchor (TPM
// monotonic counter, OS keyring entry) that cannot be detected. The
// server check schedule + offline grace bound the impact.

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"
)

var (
	errChecksumMissing  = errors.New("license state missing")
	errChecksumMismatch = errors.New("license state mismatch")
	errClockRollback    = errors.New("system clock rollback detected")
	errLicenseRollback  = errors.New("stored license rollback detected")
)

const clockSkewTolerance = 5 * time.Minute

type licenseStateRecord struct {
	Version       int    `json:"version"`
	LicenseHash   string `json:"license_hash"`
	LicenseID     string `json:"license_id"`
	HighestSerial uint64 `json:"highest_serial"`
	MaxSeenUnix   int64  `json:"max_seen_unix"`
	AuthAlg       string `json:"auth_alg"` // hmac-sha256 | rsa-pss-sha256
	Auth          string `json:"auth"`     // base64 MAC or signature
}

func (r *licenseStateRecord) canonicalBytes() []byte {
	return []byte(fmt.Sprintf("licensing/client-state/v2\n%d\n%s\n%s\n%d\n%d\n%s",
		r.Version, r.LicenseHash, r.LicenseID, r.HighestSerial, r.MaxSeenUnix, r.AuthAlg))
}

func deviceStateMACKey(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid device private key")
	}
	reader := hkdf.New(sha256.New, priv.Seed(), nil, []byte("licensing/client-state/v2"))
	key := make([]byte, 32)
	if _, err := reader.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

func (lc *Client) authenticateState(provider deviceKeyProvider, record *licenseStateRecord) error {
	if ed, ok := provider.(ed25519DeviceKeyProvider); ok {
		record.AuthAlg = "hmac-sha256"
		key, err := deviceStateMACKey(ed.Ed25519PrivateKey())
		if err != nil {
			return err
		}
		mac := hmac.New(sha256.New, key)
		mac.Write(record.canonicalBytes())
		record.Auth = base64.StdEncoding.EncodeToString(mac.Sum(nil))
		return nil
	}
	record.AuthAlg = "rsa-pss-sha256"
	sig, err := provider.Sign(context.Background(), record.canonicalBytes())
	if err != nil {
		return fmt.Errorf("failed to sign license state: %w", err)
	}
	record.Auth = base64.StdEncoding.EncodeToString(sig)
	return nil
}

func (lc *Client) verifyStateAuth(provider deviceKeyProvider, record *licenseStateRecord) error {
	auth, err := base64.StdEncoding.DecodeString(record.Auth)
	if err != nil {
		return fmt.Errorf("%w: invalid state authentication encoding", errChecksumMismatch)
	}
	switch record.AuthAlg {
	case "hmac-sha256":
		ed, ok := provider.(ed25519DeviceKeyProvider)
		if !ok {
			return fmt.Errorf("%w: state authenticated with a different device key type", errChecksumMismatch)
		}
		key, err := deviceStateMACKey(ed.Ed25519PrivateKey())
		if err != nil {
			return err
		}
		mac := hmac.New(sha256.New, key)
		mac.Write(record.canonicalBytes())
		if subtle.ConstantTimeCompare(mac.Sum(nil), auth) != 1 {
			return fmt.Errorf("%w: license state authentication failed", errChecksumMismatch)
		}
		return nil
	case "rsa-pss-sha256":
		parsed, err := x509.ParsePKIXPublicKey(provider.PublicKeyBytes())
		if err != nil {
			return err
		}
		pub, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%w: state authenticated with a different device key type", errChecksumMismatch)
		}
		// TPM provider signs SHA256(payload) with RSA-PSS-SHA256.
		digest := sha256.Sum256(record.canonicalBytes())
		if err := rsa.VerifyPSS(pub, crypto.SHA256, digest[:], auth, nil); err != nil {
			return fmt.Errorf("%w: license state authentication failed", errChecksumMismatch)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown state authentication algorithm", errChecksumMismatch)
	}
}

func (lc *Client) loadLicenseState(provider deviceKeyProvider) (*licenseStateRecord, error) {
	info, err := os.Stat(lc.checksumPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errChecksumMissing
		}
		return nil, err
	}
	if err := lc.ensureChecksumFileSecure(info); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(lc.checksumPath)
	if err != nil {
		return nil, err
	}
	var record licenseStateRecord
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&record); err != nil {
		return nil, fmt.Errorf("%w: failed to parse license state", errChecksumMismatch)
	}
	if record.Version != 2 {
		return nil, fmt.Errorf("%w: unsupported license state version", errChecksumMismatch)
	}
	if err := lc.verifyStateAuth(provider, &record); err != nil {
		return nil, err
	}
	return &record, nil
}

// persistLicenseState writes authenticated state for the exact license
// file bytes, never lowering the serial or max-seen watermark.
func (lc *Client) persistLicenseState(provider deviceKeyProvider, stored *StoredLicense, data *LicenseData, licenseJSON []byte) error {
	if stored == nil || data == nil || len(licenseJSON) == 0 {
		return fmt.Errorf("license payload missing")
	}
	now := time.Now().UTC()
	record := &licenseStateRecord{
		Version:       2,
		LicenseHash:   hex.EncodeToString(sha256Sum(licenseJSON)),
		LicenseID:     data.ID,
		HighestSerial: stored.Serial,
		MaxSeenUnix:   now.Unix(),
	}
	if existing, err := lc.loadLicenseState(provider); err == nil {
		if existing.HighestSerial > record.HighestSerial {
			record.HighestSerial = existing.HighestSerial
		}
		if existing.MaxSeenUnix > record.MaxSeenUnix {
			record.MaxSeenUnix = existing.MaxSeenUnix
		}
	}
	if data.PayloadIssuedAt.Unix() > record.MaxSeenUnix {
		record.MaxSeenUnix = data.PayloadIssuedAt.Unix()
	}
	if err := lc.authenticateState(provider, record); err != nil {
		return err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	tmpPath := lc.checksumPath + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return fmt.Errorf("failed to write license state: %w", err)
	}
	if err := os.Rename(tmpPath, lc.checksumPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to finalize license state: %w", err)
	}
	return nil
}

// verifyLicenseState checks the stored license against authenticated
// state and returns the effective current time (max of wall clock and
// watermark). Clock rollback beyond skew and serial rollback fail.
func (lc *Client) verifyLicenseState(provider deviceKeyProvider, stored *StoredLicense, licenseJSON []byte) (time.Time, *licenseStateRecord, error) {
	record, err := lc.loadLicenseState(provider)
	if err != nil {
		return time.Time{}, nil, err
	}
	licenseHash := hex.EncodeToString(sha256Sum(licenseJSON))
	if subtle.ConstantTimeCompare([]byte(record.LicenseHash), []byte(licenseHash)) != 1 {
		return time.Time{}, nil, fmt.Errorf("%w: license file does not match authenticated state", errChecksumMismatch)
	}
	if stored.Serial < record.HighestSerial {
		return time.Time{}, nil, fmt.Errorf("%w: envelope serial %d below highest seen %d", errLicenseRollback, stored.Serial, record.HighestSerial)
	}
	now := time.Now().UTC()
	maxSeen := time.Unix(record.MaxSeenUnix, 0).UTC()
	if now.Add(clockSkewTolerance).Before(maxSeen) {
		return time.Time{}, nil, fmt.Errorf("%w: clock is %s behind last seen time", errClockRollback, maxSeen.Sub(now).Round(time.Second))
	}
	effective := now
	if maxSeen.After(effective) {
		effective = maxSeen
	}
	return effective, record, nil
}

func sha256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func (lc *Client) ensureChecksumFileSecure(info os.FileInfo) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("license state file %s has insecure permissions (%#o) - run 'chmod 600'", lc.checksumPath, info.Mode().Perm())
	}
	return nil
}
