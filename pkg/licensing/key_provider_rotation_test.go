package licensing

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestFileSigningKeyRotationRequiresRestart(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing.pem")
	pubPath := filepath.Join(dir, "public.pem")
	writeKey := func() *rsa.PrivateKey {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		tmp := keyPath + ".tmp"
		if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, keyPath); err != nil {
			t.Fatal(err)
		}
		return key
	}
	oldKey := writeKey()
	t.Setenv("LICENSE_SERVER_KEY_PROVIDER", "file")
	t.Setenv("LICENSE_SERVER_KEY_FILE", keyPath)
	t.Setenv("LICENSE_SERVER_PUBLIC_KEY_PATH", pubPath)

	oldManager, err := NewLicenseManager(NewInMemoryStorage())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = oldManager.signer.Close() })
	assertPublishedRSAKey(t, pubPath, &oldKey.PublicKey)

	newKey := writeKey()
	digest := sha256.Sum256([]byte("rotation drill"))
	signature, err := oldManager.signer.Sign(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPSS(&oldKey.PublicKey, crypto.SHA256, digest[:], signature, nil); err != nil {
		t.Fatalf("in-flight provider stopped using the published old key: %v", err)
	}
	assertPublishedRSAKey(t, pubPath, &oldKey.PublicKey)

	newManager, err := NewLicenseManager(NewInMemoryStorage())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = newManager.signer.Close() })
	signature, err = newManager.signer.Sign(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPSS(&newKey.PublicKey, crypto.SHA256, digest[:], signature, nil); err != nil {
		t.Fatalf("restarted provider did not use the new key: %v", err)
	}
	assertPublishedRSAKey(t, pubPath, &newKey.PublicKey)
}

func assertPublishedRSAKey(t *testing.T, path string, expected *rsa.PublicKey) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("published key is not PEM")
	}
	actual, err := x509.MarshalPKIXPublicKey(expected)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(block.Bytes, actual) {
		t.Fatal("published RSA key does not match active signing key")
	}
}
