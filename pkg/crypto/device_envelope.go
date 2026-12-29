package crypto

// DeviceEnvelope is the v2 license-payload envelope (licensing 0.2.0).
//
// The payload is encrypted to the enrolled device key, never to a key
// derived from public data. The previous format derived the AES key from
// SHA256(fingerprint || hex(nonce)) — both public — so anyone who saw an
// activation response or copied the stored license file could decrypt the
// license and recover the session/transport key. That format is rejected
// by default; see the client package's AllowLegacyLicenseFormat escape
// hatch, which exists only for migration and must not be enabled in
// production.
//
// Key agreement by device key type:
//   - Ed25519 device keys: the Ed25519 key is converted to X25519
//     (the standard libsodium-style conversion: SHA-512 of the seed,
//     clamped, for the private scalar; u=(1+y)/(1-y) for the public
//     point) and an ephemeral X25519 keypair performs ECDH. The AEAD key
//     is HKDF-SHA256 over the shared secret, bound to both public keys
//     and the device fingerprint.
//   - RSA device keys (e.g. TPM): a random content key is wrapped with
//     RSA-OAEP-SHA256 to the device public key.
//
// The envelope header (version, algorithm, signing key id, fingerprint,
// issued-at, serial, ephemeral/wrapped key) is authenticated as AEAD
// additional data, and the server additionally RSA-PSS-signs
// LicenseEnvelopeDigest over the exact envelope JSON bytes transmitted.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

const (
	DeviceEnvelopeVersion = 2

	DeviceEnvelopeAlgX25519 = "x25519-hkdf-sha256-aes256gcm"
	DeviceEnvelopeAlgRSA    = "rsa-oaep-sha256-aes256gcm"

	// Device key algorithms, matching pkg/licensing device-proof names.
	DeviceKeyAlgEd25519 = "ed25519"
	DeviceKeyAlgRSA     = "rsa-pss-sha256"

	deviceEnvelopeDomain    = "licensing/device-envelope/v2"
	licenseEnvelopeSignDom  = "licensing/license-envelope/v2\n"
	minRSADeviceKeyBits     = 2048
	deviceEnvelopeNonceSize = 12
)

// DeviceEnvelope is the JSON shape carried (hex-encoded) in the
// activation response's encrypted_license field and stored by clients.
type DeviceEnvelope struct {
	Version            int    `json:"v"`
	Algorithm          string `json:"alg"`
	SigningKeyID       string `json:"signing_key_id"`
	Fingerprint        string `json:"fingerprint"`
	IssuedAt           int64  `json:"issued_at"` // unix seconds
	Serial             uint64 `json:"serial"`    // monotonic per issuer; anti-rollback
	EphemeralPublicKey string `json:"ephemeral_public_key,omitempty"`
	WrappedKey         string `json:"wrapped_key,omitempty"`
	Nonce              string `json:"nonce"`
	Ciphertext         string `json:"ciphertext"`
}

// headerBytes is the canonical, length-prefixed encoding of every header
// field. It is used as AEAD additional data so no header field can be
// altered without failing decryption.
func (e *DeviceEnvelope) headerBytes() []byte {
	var buf []byte
	writeField := func(b []byte) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
		buf = append(buf, lenBuf[:]...)
		buf = append(buf, b...)
	}
	writeField([]byte(deviceEnvelopeDomain))
	writeField([]byte(fmt.Sprintf("%d", e.Version)))
	writeField([]byte(e.Algorithm))
	writeField([]byte(e.SigningKeyID))
	writeField([]byte(e.Fingerprint))
	var num [8]byte
	binary.BigEndian.PutUint64(num[:], uint64(e.IssuedAt))
	writeField(num[:])
	binary.BigEndian.PutUint64(num[:], e.Serial)
	writeField(num[:])
	writeField([]byte(e.EphemeralPublicKey))
	writeField([]byte(e.WrappedKey))
	return buf
}

// LicenseEnvelopeDigest is the digest the server signs (RSA-PSS-SHA256)
// and the client verifies before attempting decryption. It binds the
// exact envelope bytes to the device fingerprint.
func LicenseEnvelopeDigest(envelopeJSON []byte, fingerprint string) []byte {
	h := sha256.New()
	h.Write([]byte(licenseEnvelopeSignDom))
	h.Write(envelopeJSON)
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(fingerprint)))
	return h.Sum(nil)
}

// SealToDevice encrypts plaintext to an enrolled device public key.
// deviceAlg is DeviceKeyAlgEd25519 (publicKey = raw 32-byte Ed25519 key)
// or DeviceKeyAlgRSA (publicKey = PKIX DER RSA key, >= 2048 bits).
func SealToDevice(deviceAlg string, devicePublicKey []byte, signingKeyID, fingerprint string, serial uint64, plaintext []byte) (*DeviceEnvelope, []byte, error) {
	env := &DeviceEnvelope{
		Version:      DeviceEnvelopeVersion,
		SigningKeyID: strings.TrimSpace(signingKeyID),
		Fingerprint:  strings.TrimSpace(fingerprint),
		IssuedAt:     time.Now().UTC().Unix(),
		Serial:       serial,
	}
	if env.SigningKeyID == "" {
		return nil, nil, errors.New("signing key id is required")
	}
	if env.Fingerprint == "" {
		return nil, nil, errors.New("device fingerprint is required")
	}
	nonce := make([]byte, deviceEnvelopeNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	env.Nonce = base64.StdEncoding.EncodeToString(nonce)

	var contentKey []byte
	switch strings.ToLower(strings.TrimSpace(deviceAlg)) {
	case DeviceKeyAlgEd25519:
		env.Algorithm = DeviceEnvelopeAlgX25519
		deviceX25519Pub, err := Ed25519PublicKeyToX25519(devicePublicKey)
		if err != nil {
			return nil, nil, err
		}
		curve := ecdh.X25519()
		ephemeral, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		peer, err := curve.NewPublicKey(deviceX25519Pub)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid device x25519 public key: %w", err)
		}
		shared, err := ephemeral.ECDH(peer)
		if err != nil {
			return nil, nil, fmt.Errorf("device key agreement failed: %w", err)
		}
		env.EphemeralPublicKey = base64.StdEncoding.EncodeToString(ephemeral.PublicKey().Bytes())
		contentKey, err = deriveEnvelopeKey(shared, ephemeral.PublicKey().Bytes(), deviceX25519Pub, env.Fingerprint)
		if err != nil {
			return nil, nil, err
		}
	case DeviceKeyAlgRSA:
		env.Algorithm = DeviceEnvelopeAlgRSA
		parsed, err := x509.ParsePKIXPublicKey(devicePublicKey)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid device rsa public key: %w", err)
		}
		rsaPub, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return nil, nil, errors.New("device public key is not RSA")
		}
		if rsaPub.N.BitLen() < minRSADeviceKeyBits {
			return nil, nil, fmt.Errorf("device rsa key too small: %d bits (minimum %d)", rsaPub.N.BitLen(), minRSADeviceKeyBits)
		}
		contentKey = make([]byte, 32)
		if _, err := rand.Read(contentKey); err != nil {
			return nil, nil, err
		}
		wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, rsaPub, contentKey, []byte(RSAOAEPUnwrapLabel))
		if err != nil {
			return nil, nil, fmt.Errorf("wrap content key to device: %w", err)
		}
		env.WrappedKey = base64.StdEncoding.EncodeToString(wrapped)
	default:
		return nil, nil, fmt.Errorf("unsupported device key algorithm %q", deviceAlg)
	}

	gcm, err := newAESGCM(contentKey)
	if err != nil {
		return nil, nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, env.headerBytes())
	env.Ciphertext = base64.StdEncoding.EncodeToString(ciphertext)
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, nil, err
	}
	return env, raw, nil
}

// ParseDeviceEnvelope decodes and structurally validates an envelope.
// It does not verify the server signature; callers must verify
// LicenseEnvelopeDigest against a trusted signing key first.
func ParseDeviceEnvelope(raw []byte) (*DeviceEnvelope, error) {
	var env DeviceEnvelope
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("invalid device envelope: %w", err)
	}
	if env.Version != DeviceEnvelopeVersion {
		return nil, fmt.Errorf("unsupported device envelope version %d", env.Version)
	}
	if env.Algorithm != DeviceEnvelopeAlgX25519 && env.Algorithm != DeviceEnvelopeAlgRSA {
		return nil, fmt.Errorf("unsupported device envelope algorithm %q", env.Algorithm)
	}
	if env.SigningKeyID == "" || env.Fingerprint == "" || env.Nonce == "" || env.Ciphertext == "" {
		return nil, errors.New("device envelope missing required fields")
	}
	return &env, nil
}

// OpenWithEd25519DeviceKey decrypts an X25519 envelope using the device
// Ed25519 private key. Only the holder of the device private key can do
// this; the fingerprint and nonce are not sufficient.
func (e *DeviceEnvelope) OpenWithEd25519DeviceKey(priv ed25519.PrivateKey) ([]byte, error) {
	if e.Algorithm != DeviceEnvelopeAlgX25519 {
		return nil, fmt.Errorf("envelope algorithm %q requires an RSA device key", e.Algorithm)
	}
	x25519Priv, err := Ed25519PrivateKeyToX25519(priv)
	if err != nil {
		return nil, err
	}
	ephemeralRaw, err := base64.StdEncoding.DecodeString(e.EphemeralPublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid ephemeral public key: %w", err)
	}
	curve := ecdh.X25519()
	peer, err := curve.NewPublicKey(ephemeralRaw)
	if err != nil {
		return nil, fmt.Errorf("invalid ephemeral public key: %w", err)
	}
	shared, err := x25519Priv.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("device key agreement failed: %w", err)
	}
	deviceX25519Pub, err := Ed25519PublicKeyToX25519(priv.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	contentKey, err := deriveEnvelopeKey(shared, ephemeralRaw, deviceX25519Pub, e.Fingerprint)
	if err != nil {
		return nil, err
	}
	return e.openWithContentKey(contentKey)
}

// OpenWithRSADeviceKey decrypts an RSA envelope. unwrap performs the
// RSA-OAEP-SHA256 private-key operation with label
// RSAOAEPUnwrapLabel (software key or TPM RSADecrypt).
func (e *DeviceEnvelope) OpenWithRSADeviceKey(unwrap func(wrapped []byte) ([]byte, error)) ([]byte, error) {
	if e.Algorithm != DeviceEnvelopeAlgRSA {
		return nil, fmt.Errorf("envelope algorithm %q requires an Ed25519 device key", e.Algorithm)
	}
	if unwrap == nil {
		return nil, errors.New("rsa unwrap function is required")
	}
	wrapped, err := base64.StdEncoding.DecodeString(e.WrappedKey)
	if err != nil {
		return nil, fmt.Errorf("invalid wrapped key: %w", err)
	}
	contentKey, err := unwrap(wrapped)
	if err != nil {
		return nil, fmt.Errorf("unwrap content key: %w", err)
	}
	if len(contentKey) != 32 {
		return nil, errors.New("unwrapped content key has invalid length")
	}
	return e.openWithContentKey(contentKey)
}

// RSAOAEPUnwrapLabel is the OAEP label bound into RSA envelopes. It
// ends with a NUL byte because TPM2_RSA_Decrypt appends a NUL to the
// label it is given; software unwrap must use this exact label, while
// TPM unwrap passes the label without the trailing NUL.
const RSAOAEPUnwrapLabel = deviceEnvelopeDomain + "\x00"

func (e *DeviceEnvelope) openWithContentKey(contentKey []byte) ([]byte, error) {
	nonce, err := base64.StdEncoding.DecodeString(e.Nonce)
	if err != nil {
		return nil, fmt.Errorf("invalid envelope nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(e.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid envelope ciphertext: %w", err)
	}
	gcm, err := newAESGCM(contentKey)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, e.headerBytes())
	if err != nil {
		return nil, errors.New("device envelope decryption failed (wrong device key or tampered envelope)")
	}
	return plaintext, nil
}

func deriveEnvelopeKey(shared, ephemeralPub, devicePub []byte, fingerprint string) ([]byte, error) {
	salt := sha256.Sum256(append(append([]byte{}, ephemeralPub...), devicePub...))
	info := deviceEnvelopeDomain + "/" + strings.TrimSpace(fingerprint)
	key, err := hkdf.Key(sha256.New, shared, salt[:], info, 32)
	if err != nil {
		return nil, fmt.Errorf("derive envelope key: %w", err)
	}
	return key, nil
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Ed25519PrivateKeyToX25519 converts an Ed25519 private key to the
// corresponding X25519 private key (SHA-512 of the seed, clamped).
func Ed25519PrivateKeyToX25519(priv ed25519.PrivateKey) (*ecdh.PrivateKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key size")
	}
	h := sha512.Sum512(priv.Seed())
	scalar := make([]byte, 32)
	copy(scalar, h[:32])
	scalar[0] &= 248
	scalar[31] &= 127
	scalar[31] |= 64
	return ecdh.X25519().NewPrivateKey(scalar)
}

// Ed25519PublicKeyToX25519 converts a compressed Ed25519 public key to
// the corresponding X25519 (Montgomery u-coordinate) public key:
// u = (1+y)/(1-y) mod 2^255-19, where y is the Edwards y-coordinate.
func Ed25519PublicKeyToX25519(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key size")
	}
	// Decode y little-endian, clearing the x sign bit.
	yBytes := make([]byte, 32)
	copy(yBytes, pub)
	yBytes[31] &^= 0x80
	// Reverse to big-endian for math/big.
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		yBytes[i], yBytes[j] = yBytes[j], yBytes[i]
	}
	y := new(big.Int).SetBytes(yBytes)
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	if y.Cmp(p) >= 0 {
		return nil, errors.New("ed25519 public key y-coordinate out of range")
	}
	one := big.NewInt(1)
	denominator := new(big.Int).Mod(new(big.Int).Sub(one, y), p)
	if denominator.Sign() == 0 {
		return nil, errors.New("ed25519 public key maps to infinity")
	}
	inv := new(big.Int).ModInverse(denominator, p)
	if inv == nil {
		return nil, errors.New("ed25519 public key conversion failed")
	}
	u := new(big.Int).Mod(new(big.Int).Mul(new(big.Int).Add(one, y), inv), p)
	uBytes := u.Bytes() // big-endian, <= 32 bytes
	out := make([]byte, 32)
	for i := 0; i < len(uBytes); i++ {
		out[i] = uBytes[len(uBytes)-1-i]
	}
	return out, nil
}
