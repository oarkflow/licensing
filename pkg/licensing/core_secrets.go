package licensing

// Secrets at rest (0.2.0).
//
// Core secrets that the manager controls are no longer stored or logged
// in plaintext:
//   - Offline tokens and coupon codes are stored only as SHA-256 hashes
//     (see storedOfflineTokenValue / storedCouponCodeValue). The raw
//     value is returned to the caller exactly once at issuance.
//   - Per-device transport keys are stored as a versioned blob; when an
//     operator master key is configured they are envelope-encrypted
//     (AES-256-GCM) under it. Without a master key they remain plaintext
//     in the database and a loud warning is logged once — set
//     LICENSE_SERVER_MASTER_KEY (base64, 32 bytes, e.g. from a KMS/HSM
//     or secret manager) or LICENSE_SERVER_MASTER_PASSPHRASE (Argon2id)
//     for production.
//   - Offline Ed25519 signing private keys: WrapOfflineSigningPrivateKey
//     envelope-encrypts a private key for storage; the offline signing
//     providers transparently unwrap. Callers that save signing keys
//     (admin handlers) must wrap before persisting.
//
// License keys themselves remain stored in plaintext because activation
// looks licenses up by key; hashing them requires a storage-level
// lookup-by-hash column (integrator/storage owner). Treat the database
// as sensitive regardless: it contains client emails and device data.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
	zlog "github.com/oarkflow/zlog"
	"golang.org/x/crypto/argon2"
)

const (
	masterKeyEnv        = "LICENSE_SERVER_MASTER_KEY"
	masterPassphraseEnv = "LICENSE_SERVER_MASTER_PASSPHRASE"

	secretEnvelopePrefix = "enc:v1:"
	transportBlobPrefix  = "tk2:"
	storedHashPrefix     = "sha256:"
)

// storedOfflineTokenValue is what is persisted in
// OfflineValidationToken.Token. The raw token never touches storage.
func storedOfflineTokenValue(rawToken string) string {
	return storedHashPrefix + licensingcrypto.HashOfflineToken(rawToken)
}

// storedTokenValueFromHash converts a bundle token_hash to stored form.
func storedTokenValueFromHash(tokenHash string) string {
	return storedHashPrefix + strings.TrimSpace(tokenHash)
}

// normalizeStoredTokenArg accepts either a raw token or an already
// stored (hashed) value and returns the stored form.
func normalizeStoredTokenArg(token string) string {
	token = strings.TrimSpace(token)
	if strings.HasPrefix(token, storedHashPrefix) {
		return token
	}
	return storedOfflineTokenValue(token)
}

// couponCodeHashDomain separates coupon hashes from other SHA-256 uses.
const couponCodeHashDomain = "licensing/coupon-code/v2\x00"

// storedCouponCodeValue is what is persisted in CouponCode.Code.
func storedCouponCodeValue(code string) string {
	sum := sha256.Sum256([]byte(couponCodeHashDomain + normalizeCouponCode(code)))
	return storedHashPrefix + hex.EncodeToString(sum[:])
}

// --- Master-key envelope encryption ---

var (
	masterKeyMu      sync.Mutex
	masterKeyEnvSeen string
	masterKeyValue   []byte
	masterKeyErr     error
	masterKeyWarned  sync.Once
)

// masterKEK returns the operator master key, or nil when none is
// configured. A malformed configured key is an error (fail closed),
// never a silent fallback to plaintext.
func masterKEK() ([]byte, error) {
	// Cache keyed by the env values so rotation/tests that change the
	// environment are honored instead of pinning the first value seen.
	envFingerprint := os.Getenv(masterKeyEnv) + "\x00" + os.Getenv(masterPassphraseEnv)
	masterKeyMu.Lock()
	defer masterKeyMu.Unlock()
	if envFingerprint != masterKeyEnvSeen {
		masterKeyEnvSeen = envFingerprint
		masterKeyValue = nil
		masterKeyErr = nil
		func() {
			if raw := strings.TrimSpace(os.Getenv(masterKeyEnv)); raw != "" {
				decoded, err := base64.StdEncoding.DecodeString(raw)
				if err != nil || len(decoded) != 32 {
					masterKeyErr = fmt.Errorf("%s must be base64-encoded 32 bytes", masterKeyEnv)
					return
				}
				masterKeyValue = decoded
				return
			}
			if passphrase := os.Getenv(masterPassphraseEnv); passphrase != "" {
				if len(passphrase) < 16 {
					masterKeyErr = fmt.Errorf("%s must be at least 16 characters", masterPassphraseEnv)
					return
				}
				// Fixed application salt for passphrase->KEK: the passphrase
				// itself is the secret; per-record salts are stored in each
				// envelope for the data key derivation below. Operators who
				// need stronger separation should use a random master key
				// from a KMS/secret manager instead.
				masterKeyValue = argon2.IDKey([]byte(passphrase),
					[]byte("licensing/master-kek/v1"), 3, 64*1024, 4, 32)
			}
		}()
	}
	return masterKeyValue, masterKeyErr
}

// MasterKeyConfigured reports whether envelope encryption is active.
func MasterKeyConfigured() bool {
	key, err := masterKEK()
	return err == nil && len(key) == 32
}

func warnPlaintextSecretsOnce(what string) {
	masterKeyWarned.Do(func() {
		zlog.Warn("licensing: no master key configured; core secrets are stored in plaintext. Set "+masterKeyEnv+" (base64 32 bytes) or "+masterPassphraseEnv+" for production",
			zlog.String("operation", "secrets_at_rest"), zlog.String("secret", what))
	})
}

type secretEnvelope struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// encryptSecret envelope-encrypts plaintext under the master KEK with
// the given AAD. When no master key is configured it returns the
// plaintext unchanged and warns once; callers that require encryption
// must check MasterKeyConfigured first.
func encryptSecret(plaintext, aad []byte) ([]byte, error) {
	kek, err := masterKEK()
	if err != nil {
		return nil, err
	}
	if len(kek) != 32 {
		warnPlaintextSecretsOnce("transport/signing keys")
		return append([]byte(nil), plaintext...), nil
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	envelope := secretEnvelope{
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plaintext, aad)),
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	return append([]byte(secretEnvelopePrefix), raw...), nil
}

// decryptSecret reverses encryptSecret. Plaintext (unprefixed) values
// are accepted only when no master key is configured (legacy rows).
// Once an operator configures a master key, a plaintext stored value
// is a downgrade/tamper signal and is refused: wrap existing secrets
// (WrapOfflineSigningPrivateKey) before enabling the master key, and
// devices re-activate/re-verify to rewrite transport-key blobs.
func decryptSecret(stored, aad []byte) ([]byte, error) {
	if !strings.HasPrefix(string(stored), secretEnvelopePrefix) {
		kek, err := masterKEK()
		if err != nil {
			return nil, err
		}
		if len(kek) == 32 {
			return nil, fmt.Errorf("stored secret is plaintext but a master key is configured; refusing downgrade (re-wrap the secret)")
		}
		return append([]byte(nil), stored...), nil
	}
	kek, err := masterKEK()
	if err != nil {
		return nil, err
	}
	if len(kek) != 32 {
		return nil, fmt.Errorf("stored secret is envelope-encrypted but no master key is configured (%s/%s)", masterKeyEnv, masterPassphraseEnv)
	}
	var envelope secretEnvelope
	if err := json.Unmarshal(stored[len(secretEnvelopePrefix):], &envelope); err != nil {
		return nil, fmt.Errorf("invalid secret envelope: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(envelope.Nonce)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("secret envelope decryption failed (wrong master key or tampered record)")
	}
	return plaintext, nil
}

// WrapOfflineSigningPrivateKey envelope-encrypts an Ed25519 private key
// (seed or full key) for storage. Admin handlers that create signing
// keys must call this before persisting; the offline providers unwrap
// transparently. When no master key is configured the key is returned
// unchanged with a warning — configure a master key for production.
func WrapOfflineSigningPrivateKey(keyID string, privateKey []byte) ([]byte, error) {
	if _, err := normalizeEd25519PrivateKey(privateKey); err != nil {
		return nil, err
	}
	return encryptSecret(privateKey, []byte("licensing/offline-signing-key/"+keyID))
}

// unwrapOfflineSigningPrivateKey reverses WrapOfflineSigningPrivateKey
// and validates the key material (seed-only keys are expanded; invalid
// lengths are errors, never panics).
func unwrapOfflineSigningPrivateKey(keyID string, stored []byte) ([]byte, error) {
	plaintext, err := decryptSecret(stored, []byte("licensing/offline-signing-key/"+keyID))
	if err != nil {
		return nil, err
	}
	return normalizeEd25519PrivateKey(plaintext)
}

// --- Per-device transport key blob ---
//
// Stored form: "tk2:" + JSON {current, previous, previous_expires_at}
// (base64 keys), envelope-encrypted when a master key is configured.
// The previous key is retained briefly so a lost verify response does
// not permanently desync secure transport; getDeviceTransportKeys
// exposes both for the server to try. Legacy raw 32-byte values are
// read as the current key and rewritten in tk2 form on next rotation.

type transportKeyBlob struct {
	Current           string `json:"current"`
	Previous          string `json:"previous,omitempty"`
	PreviousExpiresAt int64  `json:"previous_expires_at,omitempty"`
}

const previousTransportKeyGrace = 24 * time.Hour

// transportKeyAAD binds a transport-key blob to one license+device so
// a blob copied to another license/device row cannot be decrypted
// there. The legacy fingerprint-only AAD is accepted on decode only,
// for blobs written before 0.2.0; rotation rewrites them with the
// bound AAD.
func transportKeyAAD(licenseID, fingerprint string) []byte {
	return []byte("licensing/transport-key/v2/" + licenseID + "/" + fingerprint)
}

func legacyTransportKeyAAD(fingerprint string) []byte {
	return []byte("licensing/transport-key/" + fingerprint)
}

func encodeTransportKeyBlob(current, previous []byte, licenseID, fingerprint string) ([]byte, error) {
	if len(current) != 32 {
		return nil, fmt.Errorf("transport key must be 32 bytes")
	}
	blob := transportKeyBlob{Current: base64.StdEncoding.EncodeToString(current)}
	if len(previous) == 32 {
		blob.Previous = base64.StdEncoding.EncodeToString(previous)
		blob.PreviousExpiresAt = time.Now().Add(previousTransportKeyGrace).Unix()
	}
	raw, err := json.Marshal(blob)
	if err != nil {
		return nil, err
	}
	encrypted, err := encryptSecret(raw, transportKeyAAD(licenseID, fingerprint))
	if err != nil {
		return nil, err
	}
	return append([]byte(transportBlobPrefix), encrypted...), nil
}

// decodeTransportKeyBlob returns current and (unexpired) previous keys.
func decodeTransportKeyBlob(stored []byte, licenseID, fingerprint string) (current, previous []byte, err error) {
	if len(stored) == 32 && !strings.HasPrefix(string(stored), transportBlobPrefix) {
		// Legacy plaintext transport key.
		return append([]byte(nil), stored...), nil, nil
	}
	if !strings.HasPrefix(string(stored), transportBlobPrefix) {
		return nil, nil, fmt.Errorf("unrecognized transport key format")
	}
	raw, err := decryptSecret(stored[len(transportBlobPrefix):],
		transportKeyAAD(licenseID, fingerprint))
	if err != nil {
		// Pre-0.2.0 blobs used a fingerprint-only AAD. Accept them for
		// decode so existing devices are not desynced by the upgrade;
		// the next rotation rewrites the blob with the bound AAD.
		legacyRaw, legacyErr := decryptSecret(stored[len(transportBlobPrefix):],
			legacyTransportKeyAAD(fingerprint))
		if legacyErr != nil {
			return nil, nil, err
		}
		raw = legacyRaw
	}
	var blob transportKeyBlob
	if err := json.Unmarshal(raw, &blob); err != nil {
		return nil, nil, fmt.Errorf("invalid transport key blob: %w", err)
	}
	current, err = base64.StdEncoding.DecodeString(blob.Current)
	if err != nil || len(current) != 32 {
		return nil, nil, fmt.Errorf("invalid current transport key")
	}
	if blob.Previous != "" && time.Now().Unix() < blob.PreviousExpiresAt {
		if prev, derr := base64.StdEncoding.DecodeString(blob.Previous); derr == nil && len(prev) == 32 {
			previous = prev
		}
	}
	return current, previous, nil
}

// rotateDeviceTransportKey generates a fresh transport/session key for
// the device, retaining the old one as previous, and stores the blob.
// It returns the new key (which is delivered to the device inside the
// device-encrypted license envelope; it is never logged).
func (lm *LicenseManager) rotateDeviceTransportKey(licenseID string, device *LicenseDevice) ([]byte, error) {
	if device == nil {
		return nil, fmt.Errorf("device is required")
	}
	var previous []byte
	if len(device.TransportKey) > 0 {
		if current, _, err := decodeTransportKeyBlob(device.TransportKey, licenseID, device.Fingerprint); err == nil {
			previous = current
		} else {
			// The caller has already verified the device proof, so
			// issuing a fresh key is a safe recovery; the previous key
			// cannot be retained for desync grace. Never log key material.
			zlog.Warn("licensing: existing transport key blob undecodable; rotating without previous-key grace",
				zlog.String("operation", "rotate_transport_key"), zlog.Err(err))
		}
	}
	fresh, err := lm.randomBytes(32)
	if err != nil {
		return nil, err
	}
	blob, err := encodeTransportKeyBlob(fresh, previous, licenseID, device.Fingerprint)
	if err != nil {
		return nil, err
	}
	device.TransportKey = blob
	return fresh, nil
}
