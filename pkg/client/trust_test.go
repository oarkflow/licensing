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
	stored, response, _ := factory.buildArtifacts(t, cli, &LicenseData{ID: "lic-1", ClientID: "c-1", LicenseKey: "KEY", ExpiresAt: time.Now().Add(time.Hour)})
	if _, err := cli.buildStoredLicenseFromResponse(response, stored.DeviceFingerprint); err == nil {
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
	licenseData := &LicenseData{ID: "lic-1", ClientID: "c-1", LicenseKey: "KEY", ExpiresAt: time.Now().Add(-time.Hour), CheckMode: "none"}
	stored, _, _ := factory.buildArtifacts(t, cli, licenseData)
	stored.ExpiresAt = time.Now().Add(365 * 24 * time.Hour)
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli.licensePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	provider, err := newDeviceKeyProvider(cli.config)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDeviceKeyProvider(provider)
	if err := cli.persistLicenseState(provider, stored, licenseData, raw); err != nil {
		t.Fatal(err)
	}
	_ = fingerprint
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
	if _, err := cli.enforceRemoteSchedule(ctx, stored, license, time.Now()); err == nil {
		t.Fatal("accepted cached license after offline grace elapsed")
	}
	license.LastCheckAt = time.Now()
	if _, err := cli.enforceRemoteSchedule(ctx, stored, license, time.Now()); err != nil {
		t.Fatalf("recent cached license should remain usable during outage: %v", err)
	}
}
