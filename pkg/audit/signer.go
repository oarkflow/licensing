package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// Ed25519Signer signs audit event hashes and chain checkpoints.
// Signature format: "ed25519:<key-id>:<base64 signature>".
type Ed25519Signer struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	keyID      string
}

// NewEd25519Signer accepts a base64-encoded 32-byte seed or 64-byte
// private key (e.g. from LICENSE_AUDIT_SIGNING_KEY).
func NewEd25519Signer(encoded string) (*Ed25519Signer, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil {
			return nil, fmt.Errorf("audit signing key is not valid base64")
		}
	}
	var privateKey ed25519.PrivateKey
	switch len(raw) {
	case ed25519.SeedSize:
		privateKey = ed25519.NewKeyFromSeed(raw)
	case ed25519.PrivateKeySize:
		privateKey = ed25519.PrivateKey(raw)
	default:
		return nil, fmt.Errorf("audit signing key must be a %d-byte seed or %d-byte private key", ed25519.SeedSize, ed25519.PrivateKeySize)
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(publicKey)
	return &Ed25519Signer{privateKey: privateKey, publicKey: publicKey, keyID: hex.EncodeToString(sum[:8])}, nil
}

func (s *Ed25519Signer) Sign(data []byte) (string, error) {
	sig := ed25519.Sign(s.privateKey, data)
	return "ed25519:" + s.keyID + ":" + base64.StdEncoding.EncodeToString(sig), nil
}

func (s *Ed25519Signer) KeyID() string { return s.keyID }

// PublicKey returns the base64 public key for external verifiers.
func (s *Ed25519Signer) PublicKey() string {
	return base64.StdEncoding.EncodeToString(s.publicKey)
}

// Verify checks a signature produced by Sign.
func (s *Ed25519Signer) Verify(data []byte, signature string) bool {
	return VerifyEd25519(s.publicKey, data, signature)
}

// VerifyEd25519 verifies an "ed25519:<key-id>:<base64>" signature.
func VerifyEd25519(publicKey ed25519.PublicKey, data []byte, signature string) bool {
	parts := strings.Split(signature, ":")
	if len(parts) != 3 || parts[0] != "ed25519" {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(publicKey, data, sig)
}
