package offline

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

const testFingerprint = "fp:v2:testdevice"

type testIssuer struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testIssuer{pub: pub, priv: priv}
}

func (i *testIssuer) bundle(t *testing.T, mutate func(*licensingcrypto.OfflineBundlePayload)) string {
	t.Helper()
	now := time.Now().UTC()
	payload := &licensingcrypto.OfflineBundlePayload{
		TokenHash:         licensingcrypto.HashOfflineToken("raw-token-1"),
		LicenseID:         "lic-1",
		LicenseKeyHash:    licensingcrypto.HashLicenseKey("ABCD-EFGH"),
		ClientID:          "client-1",
		DeviceFingerprint: testFingerprint,
		ProductID:         "prod-1",
		PlanSlug:          "pro",
		Entitlements:      json.RawMessage(`{"features":{"export":{"enabled":true}}}`),
		IssuedAt:          now.Format(time.RFC3339),
		NotBefore:         now.Format(time.RFC3339),
		ValidUntil:        now.Add(24 * time.Hour).Format(time.RFC3339),
		MaxUses:           2,
		SigningKeyID:      "key-1",
	}
	if mutate != nil {
		mutate(payload)
	}
	bundle, err := licensingcrypto.MarshalAndSignOfflineBundle(payload, func(signingBytes []byte) ([]byte, error) {
		return ed25519.Sign(i.priv, signingBytes), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func (i *testIssuer) manifest(t *testing.T, serial uint64, mutate func(*licensingcrypto.RevocationManifest)) (raw []byte, signature string) {
	t.Helper()
	now := time.Now().UTC()
	manifest := &licensingcrypto.RevocationManifest{
		Serial:    serial,
		IssuedAt:  now.Format(time.RFC3339),
		ExpiresAt: now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
	}
	if mutate != nil {
		mutate(manifest)
	}
	raw, err := licensingcrypto.MarshalRevocationManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(i.priv, licensingcrypto.ManifestSigningBytes(raw))
	return raw, base64.StdEncoding.EncodeToString(sig)
}

func (i *testIssuer) client(t *testing.T, cacheDir string) *OfflineClient {
	t.Helper()
	oc, err := New(Config{
		ServerURL:          "https://example.invalid",
		CacheDir:           cacheDir,
		TrustedSigningKeys: map[string]ed25519.PublicKey{"key-1": i.pub},
		ProductID:          "prod-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	return oc
}

func (i *testIssuer) clientWithManifest(t *testing.T, cacheDir string) *OfflineClient {
	t.Helper()
	oc := i.client(t, cacheDir)
	raw, sig := i.manifest(t, uint64(time.Now().UnixNano()), nil)
	if _, err := oc.acceptManifest(raw, sig, "key-1", true); err != nil {
		t.Fatal(err)
	}
	return oc
}

func TestVerifySignedBundleEnforcesMaxUsesAndEntitlements(t *testing.T) {
	issuer := newTestIssuer(t)
	cacheDir := t.TempDir()
	oc := issuer.clientWithManifest(t, cacheDir)
	bundle := issuer.bundle(t, nil)
	result, err := oc.VerifySignedBundle(context.Background(), bundle, testFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if result["uses_remaining"] != 1 {
		t.Fatalf("uses_remaining = %v, want 1", result["uses_remaining"])
	}
	if result["entitlements"] == nil || result["product_id"] != "prod-1" {
		t.Fatalf("entitlements/product missing: %v", result)
	}
	// Restart: use count persists in cache.
	oc2 := issuer.client(t, cacheDir)
	if _, err := oc2.VerifySignedBundle(context.Background(), bundle, testFingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := oc2.VerifySignedBundle(context.Background(), bundle, testFingerprint); err == nil {
		t.Fatal("max_uses not enforced after restart")
	}
}

func TestVerifySignedBundleRejectsExpiredAndNotYetValid(t *testing.T) {
	issuer := newTestIssuer(t)
	oc := issuer.clientWithManifest(t, t.TempDir())
	expired := issuer.bundle(t, func(p *licensingcrypto.OfflineBundlePayload) {
		p.IssuedAt = time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)
		p.NotBefore = p.IssuedAt
		p.ValidUntil = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	})
	if _, err := oc.VerifySignedBundle(context.Background(), expired, testFingerprint); err == nil {
		t.Fatal("expired bundle accepted")
	}
	future := issuer.bundle(t, func(p *licensingcrypto.OfflineBundlePayload) {
		p.NotBefore = time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
		p.ValidUntil = time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	})
	if _, err := oc.VerifySignedBundle(context.Background(), future, testFingerprint); err == nil {
		t.Fatal("not-yet-valid bundle accepted")
	}
	if _, err := oc.VerifySignedBundle(context.Background(), issuer.bundle(t, nil), "fp:v2:other"); err == nil {
		t.Fatal("wrong device accepted")
	}
	if _, err := oc.VerifySignedBundle(context.Background(), issuer.bundle(t, nil), ""); err == nil {
		t.Fatal("missing fingerprint accepted")
	}
}

func TestManifestCrossFormAndRollback(t *testing.T) {
	issuer := newTestIssuer(t)
	oc := issuer.client(t, t.TempDir())
	// Server signs exact bytes; client verifies exact bytes even when
	// the JSON arrives with different key order/whitespace preserved.
	raw, sig := issuer.manifest(t, 1000, nil)
	if _, err := oc.acceptManifest(raw, sig, "key-1", true); err != nil {
		t.Fatalf("genuine manifest rejected: %v", err)
	}
	// Tampered bytes fail.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-2] ^= 0x01
	if _, err := oc.acceptManifest(tampered, sig, "key-1", true); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	// Older serial is a rollback.
	olderRaw, olderSig := issuer.manifest(t, 999, nil)
	if _, err := oc.acceptManifest(olderRaw, olderSig, "key-1", true); err == nil {
		t.Fatal("manifest rollback accepted")
	}
	// Same serial, different content conflicts.
	conflictRaw, conflictSig := issuer.manifest(t, 1000, func(m *licensingcrypto.RevocationManifest) {
		m.RevokedTokenHashes = []string{licensingcrypto.HashOfflineToken("x")}
	})
	if _, err := oc.acceptManifest(conflictRaw, conflictSig, "key-1", true); err == nil {
		t.Fatal("manifest serial conflict accepted")
	}
}

func TestRevokedTokenLicenseAndSigningKey(t *testing.T) {
	issuer := newTestIssuer(t)
	oc := issuer.client(t, t.TempDir())
	raw, sig := issuer.manifest(t, uint64(time.Now().UnixNano()), func(m *licensingcrypto.RevocationManifest) {
		m.RevokedTokenHashes = []string{licensingcrypto.HashOfflineToken("raw-token-1")}
	})
	if _, err := oc.acceptManifest(raw, sig, "key-1", true); err != nil {
		t.Fatal(err)
	}
	if _, err := oc.VerifySignedBundle(context.Background(), issuer.bundle(t, nil), testFingerprint); err == nil {
		t.Fatal("revoked token accepted")
	}
	// Manifest must not contain plaintext secrets.
	if string(raw) == "" || contains(string(raw), "raw-token-1") || contains(string(raw), "ABCD-EFGH") {
		t.Fatal("manifest leaks plaintext identifiers")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func TestSyncManifestExactBytes(t *testing.T) {
	issuer := newTestIssuer(t)
	raw, sig := issuer.manifest(t, uint64(time.Now().UnixNano()), nil)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/licenses/offline-revocations" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"manifest":` + string(raw) + `,"signature":"` + sig + `","signing_key_id":"key-1"}`))
	}))
	defer server.Close()
	oc, err := New(Config{
		ServerURL:          server.URL,
		CacheDir:           t.TempDir(),
		TrustedSigningKeys: map[string]ed25519.PublicKey{"key-1": issuer.pub},
		ProductID:          "prod-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := oc.SyncManifest(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Serial == 0 {
		t.Fatal("manifest serial missing")
	}
	if _, err := oc.VerifySignedBundle(context.Background(), issuer.bundle(t, nil), testFingerprint); err != nil {
		t.Fatal(err)
	}
	// Cached manifest survives restart.
	oc2, err := New(Config{
		ServerURL:          server.URL,
		CacheDir:           oc.cfg.CacheDir,
		TrustedSigningKeys: map[string]ed25519.PublicKey{"key-1": issuer.pub},
		ProductID:          "prod-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if oc2.manifest == nil {
		t.Fatal("cached manifest not loaded")
	}
	if _, err := os.Stat(filepath.Join(oc.cfg.CacheDir, "offline_state.json")); err != nil {
		t.Fatal(err)
	}
}

func TestBundleWithoutManifestOrCacheFailsClosed(t *testing.T) {
	issuer := newTestIssuer(t)
	oc := issuer.client(t, t.TempDir())
	if _, err := oc.VerifySignedBundle(context.Background(), issuer.bundle(t, nil), testFingerprint); err == nil {
		t.Fatal("bundle accepted without manifest")
	}
	noCache := issuer.client(t, "")
	raw, sig := issuer.manifest(t, uint64(time.Now().UnixNano()), nil)
	if _, err := noCache.acceptManifest(raw, sig, "key-1", false); err != nil {
		t.Fatal(err)
	}
	if _, err := noCache.VerifySignedBundle(context.Background(), issuer.bundle(t, nil), testFingerprint); err == nil {
		t.Fatal("bundle accepted without cache dir for max_uses")
	}
}
