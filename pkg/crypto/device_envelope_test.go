package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Regression for audit P0-2: the license payload must not be decryptable
// from the public fingerprint + nonce.
func TestDeviceEnvelopeNotDecryptableFromFingerprint(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := "fp:v2:ed25519:" + strings.Repeat("a", 64)
	plaintext := append(bytes.Repeat([]byte{7}, 32), []byte(`{"plan_slug":"pro"}`)...)
	env, raw, err := SealToDevice(DeviceKeyAlgEd25519, pub, "key-1", fingerprint, 42, plaintext)
	if err != nil {
		t.Fatal(err)
	}

	// Old attack: key = SHA256(fingerprint || hex(nonce)).
	nonce, _ := base64.StdEncoding.DecodeString(env.Nonce)
	legacyKey := sha256.Sum256([]byte(fingerprint + hex.EncodeToString(nonce)))
	block, _ := aes.NewCipher(legacyKey[:])
	gcm, _ := cipher.NewGCM(block)
	ciphertext, _ := base64.StdEncoding.DecodeString(env.Ciphertext)
	if _, err := gcm.Open(nil, nonce, ciphertext, nil); err == nil {
		t.Fatal("envelope decrypted with fingerprint-derived key")
	}
	if _, err := gcm.Open(nil, nonce, ciphertext, env.headerBytes()); err == nil {
		t.Fatal("envelope decrypted with fingerprint-derived key and AAD")
	}

	// The enrolled device key opens it.
	parsed, err := ParseDeviceEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := parsed.OpenWithEd25519DeviceKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatal("opened plaintext mismatch")
	}

	// A different device key cannot.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := parsed.OpenWithEd25519DeviceKey(otherPriv); err == nil {
		t.Fatal("envelope opened with wrong device key")
	}

	// Tampering with any header field fails (AAD binding).
	tampered := *parsed
	tampered.Serial++
	if _, err := tampered.OpenWithEd25519DeviceKey(priv); err == nil {
		t.Fatal("envelope opened after serial tampering")
	}
	tampered = *parsed
	tampered.Fingerprint = "fp:v2:ed25519:" + strings.Repeat("b", 64)
	if _, err := tampered.OpenWithEd25519DeviceKey(priv); err == nil {
		t.Fatal("envelope opened after fingerprint tampering")
	}
}

func TestEd25519ToX25519ConversionConsistent(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	convertedPub, err := Ed25519PublicKeyToX25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	convertedPriv, err := Ed25519PrivateKeyToX25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(convertedPriv.PublicKey().Bytes(), convertedPub) {
		t.Fatal("converted private key public half does not match converted public key")
	}
}

func TestDeviceEnvelopeRSA(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	env, _, err := SealToDevice(DeviceKeyAlgRSA, pubDER, "key-1", "fp:v2:rsa-pss-sha256:"+strings.Repeat("c", 64), 1, []byte("secret-payload"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := env.OpenWithRSADeviceKey(func(wrapped []byte) ([]byte, error) {
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, wrapped, []byte(RSAOAEPUnwrapLabel))
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(opened) != "secret-payload" {
		t.Fatalf("opened %q", opened)
	}
	// Small RSA device keys are rejected.
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallDER, _ := x509.MarshalPKIXPublicKey(&small.PublicKey)
	if _, _, err := SealToDevice(DeviceKeyAlgRSA, smallDER, "key-1", "fp", 1, []byte("x")); err == nil {
		t.Fatal("sealed to 1024-bit RSA device key")
	}
}

// Regression for audit P0-5: a manifest marshalled from a map (server
// style, alphabetical keys) must verify when the signature covers the
// exact transmitted bytes, and must fail if any byte changes.
func TestRevocationManifestCrossFormExactBytes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	// Server-style map marshal: keys sorted alphabetically by encoding/json.
	manifestMap := map[string]interface{}{
		"version":                    RevocationManifestVersion,
		"serial":                     uint64(12345),
		"issued_at":                  now.Format(time.RFC3339),
		"expires_at":                 now.Add(24 * time.Hour).Format(time.RFC3339),
		"revoked_token_hashes":       []string{HashOfflineToken("tok-1")},
		"revoked_license_key_hashes": []string{HashLicenseKey("ABCD-EFGH")},
	}
	raw, err := json.Marshal(manifestMap)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, ManifestSigningBytes(raw))
	if !ed25519.Verify(pub, ManifestSigningBytes(raw), sig) {
		t.Fatal("exact-bytes manifest signature did not verify")
	}
	parsed, err := ParseRevocationManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.IsTokenRevoked(HashOfflineToken("tok-1")) {
		t.Fatal("token hash revocation not found")
	}
	if !parsed.IsLicenseKeyRevoked(HashLicenseKey("abcd efgh")) {
		t.Fatal("license key hash revocation not found (normalization)")
	}
	if err := parsed.ValidateFreshness(now, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	// Tampered bytes fail.
	tampered := bytes.Replace(raw, []byte("12345"), []byte("12346"), 1)
	if ed25519.Verify(pub, ManifestSigningBytes(tampered), sig) {
		t.Fatal("tampered manifest verified")
	}
	// The struct-marshalled form is a different byte string; signing one
	// form and verifying the other must fail (the original bug), which is
	// why only exact transmitted bytes are ever signed/verified.
	structRaw, err := MarshalRevocationManifest(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(structRaw, raw) {
		t.Skip("forms happen to be identical")
	}
	if ed25519.Verify(pub, ManifestSigningBytes(structRaw), sig) {
		t.Fatal("cross-form manifest verification unexpectedly passed")
	}
}

func TestOfflineBundleExactBytesAndHashes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	payload := &OfflineBundlePayload{
		TokenHash:         HashOfflineToken("raw-token"),
		LicenseID:         "lic-1",
		LicenseKeyHash:    HashLicenseKey("ABCD-EFGH-IJKL"),
		ClientID:          "client-1",
		DeviceFingerprint: "dev-1",
		ProductID:         "prod-1",
		PlanSlug:          "pro",
		Entitlements:      json.RawMessage(`{"features":{"export":{"enabled":true}}}`),
		IssuedAt:          now.Format(time.RFC3339),
		NotBefore:         now.Format(time.RFC3339),
		ValidUntil:        now.Add(time.Hour).Format(time.RFC3339),
		MaxUses:           3,
		SigningKeyID:      "k1",
	}
	bundle, err := MarshalAndSignOfflineBundle(payload, func(b []byte) ([]byte, error) {
		return ed25519.Sign(priv, b), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(bundle, "raw-token") || strings.Contains(bundle, "ABCD") {
		t.Fatal("bundle leaks plaintext token/license key")
	}
	raw, sig, parsed, err := ParseSignedOfflineBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, BundleSigningBytes(raw), sig) {
		t.Fatal("bundle signature did not verify over exact bytes")
	}
	if parsed.MaxUses != 3 || len(parsed.Entitlements) == 0 {
		t.Fatalf("payload lost fields: %+v", parsed)
	}
}

func TestKeyTransitionAndRevocation(t *testing.T) {
	oldPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	newPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	oldID, _ := SigningKeyID(&oldPriv.PublicKey)
	newDER, _ := x509.MarshalPKIXPublicKey(&newPriv.PublicKey)
	newPEM := "-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(newDER) + "\n-----END PUBLIC KEY-----\n"
	stmt, err := SignKeyTransition(oldID, newPEM, 30*24*time.Hour, func(digest []byte) ([]byte, error) {
		return SignDigestPSS(oldPriv, digest)
	})
	if err != nil {
		t.Fatal(err)
	}
	der, err := stmt.Verify(&oldPriv.PublicKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(der, newDER) {
		t.Fatal("transition returned wrong DER")
	}
	// Forged: signed by the new key claiming to be old.
	forged, err := SignKeyTransition(oldID, newPEM, time.Hour, func(digest []byte) ([]byte, error) {
		return SignDigestPSS(newPriv, digest)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forged.Verify(&oldPriv.PublicKey, time.Now()); err == nil {
		t.Fatal("forged transition verified")
	}
	// Expired statement rejected.
	if _, err := stmt.Verify(&oldPriv.PublicKey, time.Now().Add(31*24*time.Hour)); err == nil {
		t.Fatal("expired transition verified")
	}

	newID, _ := SigningKeyID(&newPriv.PublicKey)
	rev, err := SignKeyRevocation(newID, []string{oldID}, time.Hour, func(digest []byte) ([]byte, error) {
		return SignDigestPSS(newPriv, digest)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rev.Verify(&newPriv.PublicKey, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := rev.Verify(&oldPriv.PublicKey, time.Now()); err == nil {
		t.Fatal("revocation verified under wrong key")
	}
}
