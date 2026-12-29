package client

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

// parseTrustedSigningKeys validates pinned server signing keys. Keys
// must be RSA >= 2048 bits; the application supplies them out-of-band
// (never trust a key that arrived with the license itself).
func parseTrustedSigningKeys(pems []string) ([][]byte, error) {
	keys := make([][]byte, 0, len(pems))
	for _, value := range pems {
		_, der, err := licensingcrypto.ParseRSAPublicKeyPEM(value)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted signing key: %w", err)
		}
		keys = append(keys, der)
	}
	return keys, nil
}

func (lc *Client) isSigningKeyRevoked(keyID string) bool {
	return keyID != "" && lc.revokedSigningKeys[keyID]
}

// requireTrustedSigningKey fails closed unless der is a pinned key and
// its key ID is not revoked.
func (lc *Client) requireTrustedSigningKey(der []byte) error {
	if len(lc.trustedSigningKeys) == 0 {
		return fmt.Errorf("trusted server signing public key is required")
	}
	keyID := licensingcrypto.SigningKeyIDFromDER(der)
	if lc.isSigningKeyRevoked(keyID) {
		return fmt.Errorf("license signing key %s is revoked", keyID)
	}
	for _, trusted := range lc.trustedSigningKeys {
		if bytes.Equal(trusted, der) {
			return nil
		}
	}
	return fmt.Errorf("license signing key is not trusted")
}

// TrustedSigningKeyIDs returns the IDs of currently trusted keys.
func (lc *Client) TrustedSigningKeyIDs() []string {
	ids := make([]string, 0, len(lc.trustedSigningKeys))
	for _, der := range lc.trustedSigningKeys {
		ids = append(ids, licensingcrypto.SigningKeyIDFromDER(der))
	}
	return ids
}

// AcceptKeyTransition verifies a signing-key transition statement
// against a currently trusted key and adds the new key to the trusted
// set (rotation overlap: old and new both verify until the old is
// revoked). The addition is in-memory only; the application must
// persist the new public key PEM (or the statement) across restarts.
func (lc *Client) AcceptKeyTransition(stmt *licensingcrypto.KeyTransitionStatement) (string, error) {
	if stmt == nil {
		return "", fmt.Errorf("key transition statement is required")
	}
	if lc.isSigningKeyRevoked(stmt.OldKeyID) {
		return "", fmt.Errorf("transition signed by revoked key")
	}
	for _, der := range lc.trustedSigningKeys {
		if licensingcrypto.SigningKeyIDFromDER(der) != stmt.OldKeyID {
			continue
		}
		oldPub, err := parseRSAPublicDER(der)
		if err != nil {
			return "", err
		}
		newDER, err := stmt.Verify(oldPub, time.Now())
		if err != nil {
			return "", err
		}
		newID := licensingcrypto.SigningKeyIDFromDER(newDER)
		if lc.isSigningKeyRevoked(newID) {
			return "", fmt.Errorf("transition target key is revoked")
		}
		for _, existing := range lc.trustedSigningKeys {
			if bytes.Equal(existing, newDER) {
				return newID, nil
			}
		}
		lc.trustedSigningKeys = append(lc.trustedSigningKeys, newDER)
		return newID, nil
	}
	return "", fmt.Errorf("transition signer is not a trusted key")
}

// AcceptKeyRevocation verifies a key-revocation statement signed by a
// still-trusted key, then removes and blocklists the revoked keys.
// In-memory only; persist RevokedSigningKeyIDs across restarts.
func (lc *Client) AcceptKeyRevocation(stmt *licensingcrypto.KeyRevocationStatement) error {
	if stmt == nil {
		return fmt.Errorf("key revocation statement is required")
	}
	if lc.revokedSigningKeys == nil {
		lc.revokedSigningKeys = make(map[string]bool)
	}
	for _, der := range lc.trustedSigningKeys {
		if licensingcrypto.SigningKeyIDFromDER(der) != stmt.SignerKeyID {
			continue
		}
		signerPub, err := parseRSAPublicDER(der)
		if err != nil {
			return err
		}
		if err := stmt.Verify(signerPub, time.Now()); err != nil {
			return err
		}
		for _, id := range stmt.RevokedKeyIDs {
			if id = strings.TrimSpace(id); id != "" {
				lc.revokedSigningKeys[id] = true
			}
		}
		kept := lc.trustedSigningKeys[:0]
		for _, existing := range lc.trustedSigningKeys {
			if !lc.isSigningKeyRevoked(licensingcrypto.SigningKeyIDFromDER(existing)) {
				kept = append(kept, existing)
			}
		}
		lc.trustedSigningKeys = kept
		return nil
	}
	return fmt.Errorf("revocation signer is not a trusted key")
}

func parseRSAPublicDER(der []byte) (*rsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not RSA")
	}
	if pub.N.BitLen() < 2048 {
		return nil, fmt.Errorf("rsa public key too small: %d bits", pub.N.BitLen())
	}
	return pub, nil
}
