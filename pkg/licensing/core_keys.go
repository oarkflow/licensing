package licensing

// Online signing-key lifecycle (0.2.0): key IDs in every license
// envelope, signed key-transition statements for rotation overlap, and
// signed key-revocation statements. See pkg/crypto/key_transition.go
// for the statement formats and their limits.

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

// RevokedOnlineSigningKeyIDsEnv lists online signing key IDs (comma
// separated) this server considers revoked. Envelopes are never signed
// with a revoked key; clients enforce revocation via their own config
// and signed revocation statements.
const RevokedOnlineSigningKeyIDsEnv = "LICENSE_SERVER_REVOKED_SIGNING_KEY_IDS"

// SigningKeyID returns the stable ID of the current online signing key
// (hex SHA-256 of its PKIX DER encoding), as carried in envelopes.
func (lm *LicenseManager) SigningKeyID() (string, error) {
	if lm.signer == nil {
		return "", fmt.Errorf("signing provider is not configured")
	}
	pub := lm.signer.PublicKey()
	if pub == nil {
		return "", fmt.Errorf("signing provider returned nil public key")
	}
	return licensingcrypto.SigningKeyID(pub)
}

// SigningPublicKeyPEM returns the current signing public key in PEM form.
func (lm *LicenseManager) SigningPublicKeyPEM() (string, error) {
	if lm.signer == nil {
		return "", fmt.Errorf("signing provider is not configured")
	}
	pub := lm.signer.PublicKey()
	if pub == nil {
		return "", fmt.Errorf("signing provider returned nil public key")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// IsSigningKeyRevoked reports whether keyID is in the operator's
// revoked list for this server (env list or the persisted revocation
// file written by RevokeOnlineSigningKey). A corrupt revocation file
// fails closed: every key is treated as revoked until it is fixed,
// rather than silently un-revoking keys.
func IsSigningKeyRevoked(keyID string) bool {
	if keyID == "" {
		return false
	}
	for _, id := range strings.Split(os.Getenv(RevokedOnlineSigningKeyIDsEnv), ",") {
		if strings.EqualFold(strings.TrimSpace(id), keyID) {
			return true
		}
	}
	records, err := loadRevokedOnlineKeys()
	if err != nil {
		return true
	}
	for _, record := range records {
		if strings.EqualFold(record.KeyID, keyID) {
			return true
		}
	}
	return false
}

// IssueKeyTransition signs a transition statement from the current
// signing key to newPublicKeyPEM. Rotation procedure: generate the new
// key, publish the transition statement while the old key is still
// active, wait for clients to accept it (overlap), then switch the
// server to the new key. Clients verify with AcceptKeyTransition.
func (lm *LicenseManager) IssueKeyTransition(newPublicKeyPEM string, lifetime time.Duration) (*licensingcrypto.KeyTransitionStatement, error) {
	currentID, err := lm.SigningKeyID()
	if err != nil {
		return nil, err
	}
	return licensingcrypto.SignKeyTransition(currentID, newPublicKeyPEM, lifetime, lm.signer.Sign)
}

// IssueKeyRevocation signs a revocation statement for the listed key
// IDs with the current signing key. The current key cannot revoke
// itself; to revoke a compromised key, first rotate to a new key via a
// transition issued before compromise, or ship a new pinned key.
func (lm *LicenseManager) IssueKeyRevocation(revokedKeyIDs []string, lifetime time.Duration) (*licensingcrypto.KeyRevocationStatement, error) {
	currentID, err := lm.SigningKeyID()
	if err != nil {
		return nil, err
	}
	return licensingcrypto.SignKeyRevocation(currentID, revokedKeyIDs, lifetime, lm.signer.Sign)
}
