package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oarkflow/licensing/pkg/licensing"
)

// Happy-path CLI drill in-process: status -> rotate (stage) ->
// activate -> revoke old -> status. Error paths call log.Fatalf by
// design (operator CLI), so they are exercised by the shell drill,
// not here.
func TestSigningKeyCLI(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "server_signing_key.pem")
	t.Setenv("LICENSE_SERVER_KEY_FILE", keyPath)
	t.Setenv("LICENSE_SERVER_KEY_PROVIDER", "file")
	t.Setenv("LICENSE_SERVER_KEY_PASSPHRASE", "")
	t.Setenv("LICENSE_SERVER_REVOKED_KEYS_FILE", filepath.Join(dir, "revoked.json"))
	t.Setenv("LICENSE_SERVER_PUBLIC_KEY_PATH", filepath.Join(dir, "server_public_key.pem"))
	t.Setenv("LICENSE_SERVER_AUDIT_DB_PATH", filepath.Join(dir, "missing-audit.db"))

	provider, err := licensing.NewPersistentFileKeyProvider(keyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	before, err := licensing.OnlineSigningKeyStatusFor(provider)
	if err != nil {
		t.Fatal(err)
	}
	_ = provider.Close()

	runSigningKeyCommand([]string{"status"})
	transitionOut := filepath.Join(dir, "transition.json")
	runSigningKeyCommand([]string{"rotate", "--out", transitionOut})
	if _, err := os.Stat(transitionOut); err != nil {
		t.Fatalf("transition statement not written: %v", err)
	}

	provider, err = licensing.NewFileKeyProvider(keyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	staged, err := licensing.OnlineSigningKeyStatusFor(provider)
	if err != nil {
		t.Fatal(err)
	}
	_ = provider.Close()
	if staged.KeyID != before.KeyID || len(staged.StagedKeyIDs) != 1 {
		t.Fatalf("after stage: %+v (before %s)", staged, before.KeyID)
	}
	newKeyID := staged.StagedKeyIDs[0]

	runSigningKeyCommand([]string{"activate", "--new-key-id", newKeyID})
	runSigningKeyCommand([]string{"revoke", "--key-id", before.KeyID})
	runSigningKeyCommand([]string{"status"})

	provider, err = licensing.NewFileKeyProvider(keyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = provider.Close() }()
	after, err := licensing.OnlineSigningKeyStatusFor(provider)
	if err != nil {
		t.Fatal(err)
	}
	if after.KeyID != newKeyID {
		t.Fatalf("active key %s want %s", after.KeyID, newKeyID)
	}
	found := false
	for _, id := range after.RevokedKeyIDs {
		if id == before.KeyID {
			found = true
		}
	}
	if !found {
		t.Fatalf("revoked ids %v missing old key %s", after.RevokedKeyIDs, before.KeyID)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "server_public_key.pem")); err != nil ||
		!strings.Contains(string(raw), "PUBLIC KEY") {
		t.Fatalf("provisioned public key: %v", err)
	}
}
