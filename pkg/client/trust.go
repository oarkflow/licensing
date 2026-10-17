package client

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
)

func parseTrustedSigningKeys(pems []string) ([][]byte, error) {
	keys := make([][]byte, 0, len(pems))
	for _, value := range pems {
		block, rest := pem.Decode([]byte(value))
		if block == nil || block.Type != "PUBLIC KEY" || strings.TrimSpace(string(rest)) != "" {
			return nil, fmt.Errorf("trusted signing key must be one PEM PUBLIC KEY")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted signing key: %w", err)
		}
		if _, ok := key.(*rsa.PublicKey); !ok {
			return nil, fmt.Errorf("trusted signing key must be RSA")
		}
		keys = append(keys, append([]byte(nil), block.Bytes...))
	}
	return keys, nil
}

func (lc *Client) requireTrustedSigningKey(der []byte) error {
	if len(lc.trustedSigningKeys) == 0 {
		return fmt.Errorf("trusted server signing public key is required")
	}
	for _, trusted := range lc.trustedSigningKeys {
		if bytes.Equal(trusted, der) {
			return nil
		}
	}
	return fmt.Errorf("license signing key is not trusted")
}
