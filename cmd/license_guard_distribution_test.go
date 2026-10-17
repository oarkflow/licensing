//go:build distribution

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDistributionGuardRequiresTrustedKeyAndActivation(t *testing.T) {
	cfg := distributionLicenseConfig{ProductID: "product", FeatureSlug: "server"}
	t.Setenv("LICENSE_SERVER_DISTRIBUTION_SERVER_URL", "")
	t.Setenv("LICENSE_SERVER_DISTRIBUTION_TRUSTED_SIGNING_KEY_PATH", "")
	if _, err := verifyDistributionLicense(cfg); err == nil || !strings.Contains(err.Error(), "SERVER_URL") {
		t.Fatalf("expected required trust configuration error, got %v", err)
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "authority.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LICENSE_SERVER_DISTRIBUTION_SERVER_URL", "https://authority.example")
	t.Setenv("LICENSE_SERVER_DISTRIBUTION_TRUSTED_SIGNING_KEY_PATH", keyPath)
	t.Setenv("LICENSE_SERVER_DISTRIBUTION_CONFIG_DIR", dir)
	t.Setenv("LICENSE_SERVER_DISTRIBUTION_CREDENTIALS_FILE", "")
	if _, err := verifyDistributionLicense(cfg); err == nil || !strings.Contains(err.Error(), "not activated") {
		t.Fatalf("expected first activation requirement, got %v", err)
	}
}
