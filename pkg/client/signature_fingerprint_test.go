package client

import (
	"testing"
	"time"
)

// The v2 envelope signature binds the exact envelope bytes and the
// device fingerprint; tampering with either fails verification, and a
// legacy v1 response is rejected by default.
func TestSignatureCoversFingerprint(t *testing.T) {
	factory := newLicenseResponseFactory(t)
	cli, err := New(Config{
		ConfigDir:                   t.TempDir(),
		DeviceKeyProvider:           "software",
		TrustedSigningPublicKeysPEM: []string{trustedKeyPEM(t, factory.pub)},
	})
	if err != nil {
		t.Fatal(err)
	}
	data := &LicenseData{ID: "lic-1", ClientID: "c-1", LicenseKey: "KEY", ExpiresAt: time.Now().Add(time.Hour)}
	stored, resp, _ := factory.buildArtifacts(t, cli, data)
	built, err := cli.buildStoredLicenseFromResponse(resp, stored.DeviceFingerprint)
	if err != nil {
		t.Fatalf("buildStoredLicenseFromResponse: %v", err)
	}
	if err := cli.validateStoredLicenseSignature(built); err != nil {
		t.Fatalf("validateStoredLicenseSignature: %v", err)
	}
	// Wrong fingerprint at build time.
	if _, err := cli.buildStoredLicenseFromResponse(resp, "tampered-fingerprint"); err == nil {
		t.Fatal("accepted envelope for a different fingerprint")
	}
	// Tampered stored fingerprint.
	built.DeviceFingerprint = "tampered"
	if err := cli.validateStoredLicenseSignature(built); err == nil {
		t.Fatal("accepted tampered stored fingerprint")
	}
	// Tampered envelope bytes.
	built2, err := cli.buildStoredLicenseFromResponse(resp, stored.DeviceFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	built2.Envelope = append([]byte(nil), built2.Envelope...)
	built2.Envelope[len(built2.Envelope)-3] ^= 0x01
	if err := cli.validateStoredLicenseSignature(built2); err == nil {
		t.Fatal("accepted tampered envelope")
	}
	// Decrypt works only with the enrolled device key.
	if _, err := cli.decryptLicense(stored); err != nil {
		t.Fatalf("decryptLicense: %v", err)
	}
}

func TestLegacyFormatRejectedByDefault(t *testing.T) {
	factory := newLicenseResponseFactory(t)
	cli, err := New(Config{
		ConfigDir:                   t.TempDir(),
		DeviceKeyProvider:           "software",
		TrustedSigningPublicKeysPEM: []string{trustedKeyPEM(t, factory.pub)},
	})
	if err != nil {
		t.Fatal(err)
	}
	legacy := &StoredLicense{
		Version:           1,
		EncryptedData:     []byte("deadbeef"),
		Nonce:             []byte("nonce1234567"),
		Signature:         []byte("sig"),
		DeviceFingerprint: "fp",
	}
	if _, err := cli.decryptLicense(legacy); err == nil {
		t.Fatal("legacy license decrypted without AllowLegacyLicenseFormat")
	}
}
