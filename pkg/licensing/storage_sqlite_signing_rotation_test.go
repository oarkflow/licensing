package licensing

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"
)

func TestSQLiteSigningRotationKeepsActiveKeyOnInvalidTarget(t *testing.T) {
	storage, err := NewSQLiteStorage(filepath.Join(t.TempDir(), "licensing.db"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, id := range []string{"old", "new"} {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := storage.SaveSigningKey(ctx, &SigningKey{ID: id, PublicKey: pub, PrivateKey: priv, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := storage.SetActiveSigningKey(ctx, "old"); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"missing", ""} {
		if err := storage.SetActiveSigningKey(ctx, invalid); err == nil {
			t.Fatalf("accepted invalid rotation target %q", invalid)
		}
		active, err := storage.GetActiveSigningKey(ctx)
		if err != nil || active.ID != "old" {
			t.Fatalf("active key lost after invalid rotation: key=%+v error=%v", active, err)
		}
	}
	if err := storage.SetActiveSigningKey(ctx, "new"); err != nil {
		t.Fatal(err)
	}
	active, err := storage.GetActiveSigningKey(ctx)
	if err != nil || active.ID != "new" {
		t.Fatalf("new key was not activated: key=%+v error=%v", active, err)
	}
}
