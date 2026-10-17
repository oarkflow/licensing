package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"testing"
	"time"
)

func trustedKeyPEM(t *testing.T, key *rsa.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestStoredLicenseRejectsSubstitutedSigningKey(t *testing.T) {
	factory := newLicenseResponseFactory(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := New(Config{ConfigDir: t.TempDir(), TrustedSigningPublicKeysPEM: []string{trustedKeyPEM(t, &other.PublicKey)}})
	if err != nil {
		t.Fatal(err)
	}
	stored, response, _ := factory.buildArtifacts(t, &LicenseData{ExpiresAt: time.Now().Add(time.Hour)}, "test-fingerprint")
	if _, err := cli.buildStoredLicenseFromResponse(response, "test-fingerprint"); err == nil {
		t.Fatal("accepted a response signed by an untrusted key")
	}
	if err := cli.validateStoredLicenseSignature(stored); err == nil {
		t.Fatal("accepted a stored license signed by an untrusted key")
	}
}

func TestVerifyRejectsRewrittenStoredExpiry(t *testing.T) {
	factory := newLicenseResponseFactory(t)
	cli, err := New(Config{ConfigDir: t.TempDir(), LicenseFile: "license.dat", TrustedSigningPublicKeysPEM: []string{trustedKeyPEM(t, factory.pub)}})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := cli.generateDeviceFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	stored, _, _ := factory.buildArtifacts(t, &LicenseData{ExpiresAt: time.Now().Add(-time.Hour), CheckMode: "none"}, fingerprint)
	stored.ExpiresAt = time.Now().Add(365 * 24 * time.Hour)
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli.licensePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cli.persistLicenseChecksum(fingerprint, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Verify(); err == nil {
		t.Fatal("accepted a rewritten unsigned expiry and matching local checksum")
	}
}

func TestOfflineGraceBoundsUnavailableServer(t *testing.T) {
	cli, err := New(Config{ConfigDir: t.TempDir(), MaxOfflineGrace: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stored := &StoredLicense{DeviceFingerprint: "test-fingerprint"}
	license := &LicenseData{CheckMode: checkModeEachRun, LastCheckAt: time.Now().Add(-2 * time.Hour)}
	if _, err := cli.enforceRemoteSchedule(ctx, stored, license); err == nil {
		t.Fatal("accepted cached license after offline grace elapsed")
	}
	license.LastCheckAt = time.Now()
	if _, err := cli.enforceRemoteSchedule(ctx, stored, license); err != nil {
		t.Fatalf("recent cached license should remain usable during outage: %v", err)
	}
}
