package crypto

// Signing-key lifecycle statements (0.2.0): key IDs, signed key
// transition (rotation overlap) and signed key revocation.
//
// A transition statement is signed by the outgoing (currently trusted)
// RSA signing key and introduces the incoming public key. Clients that
// pin the old key can verify the statement and add the new key to their
// trusted set without an out-of-band update, giving an overlap window in
// which licenses signed by either key verify. A revocation statement,
// signed by any still-trusted key, distrusts listed key IDs.
//
// Honest limit: if the only trusted key is itself compromised, no
// statement it signs can be trusted; recovery then requires shipping a
// new pinned key with the application. Statements have expiry bounds so
// a captured statement cannot be replayed indefinitely.

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	keyTransitionDomain = "licensing/key-transition/v1"
	keyRevocationDomain = "licensing/key-revocation/v1"
	// MaxKeyStatementLifetime bounds transition/revocation validity.
	MaxKeyStatementLifetime = 90 * 24 * time.Hour
)

// SigningKeyIDFromDER derives the stable key ID for an RSA public key
// from its PKIX DER encoding: lowercase hex SHA-256.
func SigningKeyIDFromDER(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// SigningKeyID derives the key ID for an RSA public key.
func SigningKeyID(pub *rsa.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("public key is required")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return SigningKeyIDFromDER(der), nil
}

func canonicalFields(domain string, fields ...string) []byte {
	var buf []byte
	write := func(b []byte) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
		buf = append(buf, lenBuf[:]...)
		buf = append(buf, b...)
	}
	write([]byte(domain))
	for _, f := range fields {
		write([]byte(f))
	}
	return buf
}

// KeyTransitionStatement introduces NewPublicKeyPEM, signed by the old key.
type KeyTransitionStatement struct {
	Version         int    `json:"version"`
	OldKeyID        string `json:"old_key_id"`
	NewKeyID        string `json:"new_key_id"`
	NewPublicKeyPEM string `json:"new_public_key_pem"`
	IssuedAt        int64  `json:"issued_at"`  // unix seconds
	ExpiresAt       int64  `json:"expires_at"` // unix seconds
	Signature       string `json:"signature"`  // base64 RSA-PSS-SHA256 by old key
}

func (s *KeyTransitionStatement) signingDigest() []byte {
	sum := sha256.Sum256(canonicalFields(keyTransitionDomain,
		fmt.Sprintf("%d", s.Version), s.OldKeyID, s.NewKeyID, s.NewPublicKeyPEM,
		fmt.Sprintf("%d", s.IssuedAt), fmt.Sprintf("%d", s.ExpiresAt)))
	return sum[:]
}

// SignKeyTransition creates and signs a transition statement. signDigest
// performs RSA-PSS-SHA256 signing of a 32-byte digest with the old key.
func SignKeyTransition(oldKeyID string, newPublicKeyPEM string, lifetime time.Duration, signDigest func(digest []byte) ([]byte, error)) (*KeyTransitionStatement, error) {
	if signDigest == nil {
		return nil, errors.New("signer is required")
	}
	if lifetime <= 0 || lifetime > MaxKeyStatementLifetime {
		return nil, fmt.Errorf("transition lifetime must be within (0, %s]", MaxKeyStatementLifetime)
	}
	newPub, newDER, err := ParseRSAPublicKeyPEM(newPublicKeyPEM)
	if err != nil {
		return nil, err
	}
	_ = newPub
	now := time.Now().UTC()
	stmt := &KeyTransitionStatement{
		Version:         1,
		OldKeyID:        strings.TrimSpace(oldKeyID),
		NewKeyID:        SigningKeyIDFromDER(newDER),
		NewPublicKeyPEM: strings.TrimSpace(newPublicKeyPEM),
		IssuedAt:        now.Unix(),
		ExpiresAt:       now.Add(lifetime).Unix(),
	}
	if stmt.OldKeyID == "" {
		return nil, errors.New("old key id is required")
	}
	if stmt.OldKeyID == stmt.NewKeyID {
		return nil, errors.New("new key must differ from old key")
	}
	sig, err := signDigest(stmt.signingDigest())
	if err != nil {
		return nil, fmt.Errorf("sign key transition: %w", err)
	}
	stmt.Signature = base64.StdEncoding.EncodeToString(sig)
	return stmt, nil
}

// Verify checks the statement against the old (trusted) public key and
// the current time, returning the new key's DER encoding on success.
func (s *KeyTransitionStatement) Verify(oldPub *rsa.PublicKey, now time.Time) (newDER []byte, err error) {
	if s == nil || oldPub == nil {
		return nil, errors.New("transition statement and old public key are required")
	}
	if s.Version != 1 {
		return nil, fmt.Errorf("unsupported key transition version %d", s.Version)
	}
	oldID, err := SigningKeyID(oldPub)
	if err != nil {
		return nil, err
	}
	if s.OldKeyID != oldID {
		return nil, errors.New("key transition old_key_id does not match trusted key")
	}
	if err := validateStatementWindow(s.IssuedAt, s.ExpiresAt, now); err != nil {
		return nil, err
	}
	_, der, err := ParseRSAPublicKeyPEM(s.NewPublicKeyPEM)
	if err != nil {
		return nil, err
	}
	if SigningKeyIDFromDER(der) != s.NewKeyID {
		return nil, errors.New("key transition new_key_id does not match new public key")
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return nil, fmt.Errorf("invalid key transition signature encoding: %w", err)
	}
	if err := rsa.VerifyPSS(oldPub, crypto.SHA256, s.signingDigest(), sig, nil); err != nil {
		return nil, errors.New("key transition signature verification failed")
	}
	return der, nil
}

// KeyRevocationStatement distrusts the listed signing key IDs, signed by
// a still-trusted key.
type KeyRevocationStatement struct {
	Version       int      `json:"version"`
	SignerKeyID   string   `json:"signer_key_id"`
	RevokedKeyIDs []string `json:"revoked_key_ids"`
	IssuedAt      int64    `json:"issued_at"`
	ExpiresAt     int64    `json:"expires_at"`
	Signature     string   `json:"signature"`
}

func (s *KeyRevocationStatement) signingDigest() []byte {
	fields := []string{fmt.Sprintf("%d", s.Version), s.SignerKeyID,
		fmt.Sprintf("%d", s.IssuedAt), fmt.Sprintf("%d", s.ExpiresAt)}
	fields = append(fields, s.RevokedKeyIDs...)
	sum := sha256.Sum256(canonicalFields(keyRevocationDomain, fields...))
	return sum[:]
}

// SignKeyRevocation creates and signs a revocation statement.
func SignKeyRevocation(signerKeyID string, revokedKeyIDs []string, lifetime time.Duration, signDigest func(digest []byte) ([]byte, error)) (*KeyRevocationStatement, error) {
	if signDigest == nil {
		return nil, errors.New("signer is required")
	}
	if lifetime <= 0 || lifetime > MaxKeyStatementLifetime {
		return nil, fmt.Errorf("revocation lifetime must be within (0, %s]", MaxKeyStatementLifetime)
	}
	revoked := sortedUnique(revokedKeyIDs)
	if len(revoked) == 0 {
		return nil, errors.New("at least one revoked key id is required")
	}
	now := time.Now().UTC()
	stmt := &KeyRevocationStatement{
		Version:       1,
		SignerKeyID:   strings.TrimSpace(signerKeyID),
		RevokedKeyIDs: revoked,
		IssuedAt:      now.Unix(),
		ExpiresAt:     now.Add(lifetime).Unix(),
	}
	if stmt.SignerKeyID == "" {
		return nil, errors.New("signer key id is required")
	}
	for _, id := range revoked {
		if id == stmt.SignerKeyID {
			return nil, errors.New("a key cannot revoke itself in the same statement; sign with a different trusted key")
		}
	}
	sig, err := signDigest(stmt.signingDigest())
	if err != nil {
		return nil, fmt.Errorf("sign key revocation: %w", err)
	}
	stmt.Signature = base64.StdEncoding.EncodeToString(sig)
	return stmt, nil
}

// Verify checks the revocation statement against the signing trusted key.
func (s *KeyRevocationStatement) Verify(signerPub *rsa.PublicKey, now time.Time) error {
	if s == nil || signerPub == nil {
		return errors.New("revocation statement and signer public key are required")
	}
	if s.Version != 1 {
		return fmt.Errorf("unsupported key revocation version %d", s.Version)
	}
	signerID, err := SigningKeyID(signerPub)
	if err != nil {
		return err
	}
	if s.SignerKeyID != signerID {
		return errors.New("key revocation signer_key_id does not match trusted key")
	}
	if err := validateStatementWindow(s.IssuedAt, s.ExpiresAt, now); err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return fmt.Errorf("invalid key revocation signature encoding: %w", err)
	}
	if err := rsa.VerifyPSS(signerPub, crypto.SHA256, s.signingDigest(), sig, nil); err != nil {
		return errors.New("key revocation signature verification failed")
	}
	return nil
}

func validateStatementWindow(issuedAt, expiresAt int64, now time.Time) error {
	if issuedAt <= 0 || expiresAt <= issuedAt {
		return errors.New("key statement validity window invalid")
	}
	if time.Duration(expiresAt-issuedAt)*time.Second > MaxKeyStatementLifetime {
		return errors.New("key statement lifetime exceeds maximum")
	}
	if now.Unix() < issuedAt-int64(ManifestClockSkewTolerance.Seconds()) {
		return errors.New("key statement issued in the future")
	}
	if now.Unix() >= expiresAt {
		return errors.New("key statement expired")
	}
	return nil
}

// ParseRSAPublicKeyPEM parses a single PEM PUBLIC KEY block holding an
// RSA key of at least 2048 bits, returning the key and its DER bytes.
func ParseRSAPublicKeyPEM(pemText string) (*rsa.PublicKey, []byte, error) {
	block, rest := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
		return nil, nil, errors.New("public key must be one PEM PUBLIC KEY block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid public key: %w", err)
	}
	rsaPub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, nil, errors.New("public key is not RSA")
	}
	if rsaPub.N.BitLen() < minRSADeviceKeyBits {
		return nil, nil, fmt.Errorf("rsa public key too small: %d bits (minimum %d)", rsaPub.N.BitLen(), minRSADeviceKeyBits)
	}
	return rsaPub, block.Bytes, nil
}

// SignDigestPSS is a convenience RSA-PSS-SHA256 digest signer.
func SignDigestPSS(priv *rsa.PrivateKey, digest []byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("private key is required")
	}
	if len(digest) != sha256.Size {
		return nil, errors.New("digest must be 32 bytes (SHA-256)")
	}
	return rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, nil)
}
