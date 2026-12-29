package client

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

func writeStateRecord(t *testing.T, client *Client, record *licenseStateRecord) {
	t.Helper()
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client.checksumPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newTestClient(t *testing.T) *Client {
	t.Helper()
	cfg := Config{
		ConfigDir:         t.TempDir(),
		LicenseFile:       "license.dat",
		DeviceKeyProvider: "software",
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	return client
}

func testStoredAndData() (*StoredLicense, *LicenseData, []byte) {
	stored := &StoredLicense{Version: 2, Serial: 42, DeviceFingerprint: "fp", ExpiresAt: time.Now().Add(time.Hour)}
	data := &LicenseData{ID: "lic-1", ExpiresAt: stored.ExpiresAt}
	return stored, data, []byte(`{"license":"data"}`)
}

func TestPersistAndVerifyLicenseState(t *testing.T) {
	client := newTestClient(t)
	provider, err := newDeviceKeyProvider(client.config)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDeviceKeyProvider(provider)
	stored, data, payload := testStoredAndData()
	if err := client.persistLicenseState(provider, stored, data, payload); err != nil {
		t.Fatalf("persistLicenseState: %v", err)
	}
	if _, _, err := client.verifyLicenseState(provider, stored, payload); err != nil {
		t.Fatalf("verifyLicenseState: %v", err)
	}
}

func TestVerifyStateDetectsTampering(t *testing.T) {
	client := newTestClient(t)
	provider, err := newDeviceKeyProvider(client.config)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDeviceKeyProvider(provider)
	stored, data, payload := testStoredAndData()
	if err := client.persistLicenseState(provider, stored, data, payload); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.verifyLicenseState(provider, stored, []byte("tampered")); err == nil {
		t.Fatal("verifyLicenseState succeeded for tampered payload")
	}
	// Serial rollback: older envelope serial than highest seen.
	older := *stored
	older.Serial = stored.Serial - 1
	if _, _, err := client.verifyLicenseState(provider, &older, payload); !errors.Is(err, errLicenseRollback) {
		t.Fatalf("expected rollback error, got %v", err)
	}
}

func TestVerifyStateClockRollback(t *testing.T) {
	client := newTestClient(t)
	provider, err := newDeviceKeyProvider(client.config)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDeviceKeyProvider(provider)
	stored, data, payload := testStoredAndData()
	if err := client.persistLicenseState(provider, stored, data, payload); err != nil {
		t.Fatal(err)
	}
	// Move watermark into the future, as if the clock was set back.
	record, err := client.loadLicenseState(provider)
	if err != nil {
		t.Fatal(err)
	}
	record.MaxSeenUnix = time.Now().Add(2 * time.Hour).Unix()
	if err := client.authenticateState(provider, record); err != nil {
		t.Fatal(err)
	}
	writeStateRecord(t, client, record)
	if _, _, err := client.verifyLicenseState(provider, stored, payload); !errors.Is(err, errClockRollback) {
		t.Fatalf("expected clock rollback error, got %v", err)
	}
}

func TestVerifyStateMissingFile(t *testing.T) {
	client := newTestClient(t)
	provider, err := newDeviceKeyProvider(client.config)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDeviceKeyProvider(provider)
	stored, _, payload := testStoredAndData()
	_, _, err = client.verifyLicenseState(provider, stored, payload)
	if !errors.Is(err, errChecksumMissing) {
		t.Fatalf("expected errChecksumMissing, got %v", err)
	}
	if _, statErr := os.Stat(client.checksumPath); !os.IsNotExist(statErr) {
		t.Fatalf("state file should not be created automatically: %v", statErr)
	}
}
