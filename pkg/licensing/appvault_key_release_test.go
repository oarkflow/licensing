package licensing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

const testAppVaultFeature = "runtime.key-release"
const testAppVaultSecret = "test-appvault-secret-0123456789abcdef-XYZ!"

func enrollAppVaultDevice(t *testing.T, lm *LicenseManager, license *License) (ed25519.PrivateKey, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := testEd25519Fingerprint(priv)
	if license.Devices == nil {
		license.Devices = map[string]*LicenseDevice{}
	}
	license.Devices[fingerprint] = &LicenseDevice{
		Fingerprint:        fingerprint,
		Status:             DeviceStatusTrusted,
		ActivatedAt:        time.Now(),
		LastSeenAt:         time.Now(),
		TransportKey:       []byte("0123456789abcdef0123456789abcdef"),
		DevicePublicKey:    priv.Public().(ed25519.PublicKey),
		PublicKeyAlgorithm: DeviceProofAlgorithmEd25519,
	}
	if err := lm.storage.UpdateLicense(context.Background(), license); err != nil {
		t.Fatal(err)
	}
	return priv, fingerprint
}

func appVaultRequest(t *testing.T, license *License, priv ed25519.PrivateKey, fingerprint string) AppVaultKeyReleaseRequest {
	t.Helper()
	hash := sha256.Sum256([]byte("bundle-bytes"))
	req := AppVaultKeyReleaseRequest{
		LicenseKey:        license.LicenseKey,
		ClientID:          license.ClientID,
		Email:             license.Email,
		ProductID:         license.ProductID,
		DeviceFingerprint: fingerprint,
		Feature:           testAppVaultFeature,
		Bundle: AppVaultBundleIdentity{
			BundleID:    "bundle-1",
			PublisherID: "publisher-1",
			Version:     "1.0.0",
			Hash:        hex.EncodeToString(hash[:]),
		},
	}
	proofReq := &ActivationRequest{
		LicenseKey:        req.LicenseKey,
		ClientID:          req.ClientID,
		Email:             req.Email,
		ProductID:         req.ProductID,
		DeviceFingerprint: fingerprint,
	}
	req.DeviceProof = testDeviceProof(t, appVaultProofPurpose, &DeviceChallenge{ID: "challenge-1", Nonce: "nonce-1"}, proofReq, priv)
	return req
}

func unwrapAppVaultKey(t *testing.T, resp *AppVaultKeyReleaseResponse, priv ed25519.PrivateKey) appVaultWrappedKeyDocument {
	t.Helper()
	raw, err := hex.DecodeString(resp.WrappedBundleKey)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := licensingcrypto.ParseDeviceEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := envelope.OpenWithEd25519DeviceKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	var doc appVaultWrappedKeyDocument
	if err := json.Unmarshal(plaintext, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestReleaseAppVaultBundleKeyWrappedAndBound(t *testing.T) {
	t.Setenv(appVaultKeySecretEnv, testAppVaultSecret)
	lm, license := testAppVaultLicense(t, true)
	priv, fingerprint := enrollAppVaultDevice(t, lm, license)
	req := appVaultRequest(t, license, priv, fingerprint)
	first, err := lm.ReleaseAppVaultBundleKey(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if first.ExpiresAt.Before(time.Now()) || first.ExpiresAt.After(time.Now().Add(10*time.Minute)) {
		t.Fatalf("wrapped key expiry not short-lived: %v", first.ExpiresAt)
	}
	doc := unwrapAppVaultKey(t, first, priv)
	if doc.Purpose != "appvault-bundle-key" || doc.BundleHash != req.Bundle.Hash || doc.BundleVersion != "1.0.0" {
		t.Fatalf("wrapped document mismatch: %+v", doc)
	}
	// Same bundle identity derives the same bundle key (wrapped bytes differ).
	second, err := lm.ReleaseAppVaultBundleKey(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if unwrapAppVaultKey(t, second, priv).BundleKey != doc.BundleKey {
		t.Fatal("expected stable bundle key for same bundle identity")
	}
	// Different bundle version/hash derives a different key.
	req.Bundle.Version = "1.0.1"
	otherHash := sha256.Sum256([]byte("bundle-bytes-v2"))
	req.Bundle.Hash = hex.EncodeToString(otherHash[:])
	third, err := lm.ReleaseAppVaultBundleKey(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if unwrapAppVaultKey(t, third, priv).BundleKey == doc.BundleKey {
		t.Fatal("expected different key for different bundle version/hash")
	}
}

func TestReleaseAppVaultRejectsLicenseKeyOnlyAndWeakSecret(t *testing.T) {
	t.Setenv(appVaultKeySecretEnv, testAppVaultSecret)
	lm, license := testAppVaultLicense(t, true)
	priv, fingerprint := enrollAppVaultDevice(t, lm, license)
	req := appVaultRequest(t, license, priv, fingerprint)
	noProof := req
	noProof.DeviceProof = nil
	if _, err := lm.ReleaseAppVaultBundleKey(context.Background(), noProof); err == nil {
		t.Fatal("license-key-only release accepted")
	}
	noDevice := req
	noDevice.DeviceFingerprint = ""
	if _, err := lm.ReleaseAppVaultBundleKey(context.Background(), noDevice); err == nil {
		t.Fatal("release without device accepted")
	}
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	wrongProof := appVaultRequest(t, license, otherPriv, fingerprint)
	if _, err := lm.ReleaseAppVaultBundleKey(context.Background(), wrongProof); err == nil {
		t.Fatal("release with wrong device proof accepted")
	}
	t.Setenv(appVaultKeySecretEnv, "test-secret")
	if _, err := lm.ReleaseAppVaultBundleKey(context.Background(), req); err == nil {
		t.Fatal("weak appvault secret accepted")
	}
}

func TestReleaseAppVaultBundleKeyRejectsInvalidInputs(t *testing.T) {
	t.Setenv(appVaultKeySecretEnv, testAppVaultSecret)
	tests := map[string]func(*License, *AppVaultKeyReleaseRequest){
		"revoked": func(license *License, _ *AppVaultKeyReleaseRequest) {
			license.IsRevoked = true
		},
		"expired": func(license *License, _ *AppVaultKeyReleaseRequest) {
			license.ExpiresAt = time.Now().Add(-time.Hour)
		},
		"wrong product": func(_ *License, req *AppVaultKeyReleaseRequest) {
			req.ProductID = "other-product"
		},
		"wrong client": func(_ *License, req *AppVaultKeyReleaseRequest) {
			req.ClientID = "other-client"
		},
		"missing bundle hash": func(_ *License, req *AppVaultKeyReleaseRequest) {
			req.Bundle.Hash = ""
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			lm, license := testAppVaultLicense(t, true)
			priv, fingerprint := enrollAppVaultDevice(t, lm, license)
			req := appVaultRequest(t, license, priv, fingerprint)
			mutate(license, &req)
			if err := lm.storage.UpdateLicense(context.Background(), license); err != nil {
				t.Fatal(err)
			}
			if _, err := lm.ReleaseAppVaultBundleKey(context.Background(), req); err == nil {
				t.Fatal("expected key release to fail")
			}
		})
	}
}

func TestReleaseAppVaultBundleKeyRejectsMissingFeature(t *testing.T) {
	t.Setenv(appVaultKeySecretEnv, testAppVaultSecret)
	lm, license := testAppVaultLicense(t, false)
	priv, fingerprint := enrollAppVaultDevice(t, lm, license)
	if _, err := lm.ReleaseAppVaultBundleKey(context.Background(), appVaultRequest(t, license, priv, fingerprint)); err == nil {
		t.Fatal("expected missing feature to fail")
	}
}

func TestHandleAppVaultBundleKeyRejectsLicenseKeyOnly(t *testing.T) {
	t.Setenv(appVaultKeySecretEnv, testAppVaultSecret)
	lm, license := testAppVaultLicense(t, true)
	server, err := NewServer(lm, ":0", nil, NewRateLimiter(100, time.Minute), "", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(AppVaultKeyReleaseRequest{
		LicenseKey: license.LicenseKey,
		ClientID:   license.ClientID,
		Email:      license.Email,
		ProductID:  license.ProductID,
		Feature:    testAppVaultFeature,
		Bundle:     AppVaultBundleIdentity{BundleID: "bundle-1"},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/appvault/bundle-key", bytes.NewReader(body))
	w := httptest.NewRecorder()
	server.handleAppVaultBundleKey(w, req)
	if w.Code == http.StatusOK {
		t.Fatalf("license-key-only HTTP release accepted: %s", w.Body.String())
	}
}

func testAppVaultLicense(t *testing.T, includeFeature bool) (*LicenseManager, *License) {
	t.Helper()
	storage := newSQLiteStorageForTest(t)
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatal(err)
	}
	if includeFeature {
		product, plan := saveAppVaultTestCatalog(t, storage, "runtime", true)
		return generateAppVaultTestLicense(t, lm, product, plan)
	}
	product, plan := saveAppVaultTestCatalog(t, storage, "runtime-no-feature", false)
	return generateAppVaultTestLicense(t, lm, product, plan)
}

func generateAppVaultTestLicense(t *testing.T, lm *LicenseManager, product *Product, plan *Plan) (*LicenseManager, *License) {
	t.Helper()
	ctx := context.Background()
	client, err := lm.CreateClient(ctx, "user-"+testSlug(t)+("@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	license, err := lm.GenerateLicenseWithOptions(ctx, client.ID, 365*24*time.Hour, 2, plan.Slug, LicenseCheckModeYearly, 0, &GenerateLicenseOptions{ProductID: product.ID, PlanID: plan.ID})
	if err != nil {
		t.Fatal(err)
	}
	return lm, license
}

func saveAppVaultTestCatalog(t *testing.T, storage Storage, suffix string, includeFeature bool) (*Product, *Plan) {
	t.Helper()
	now := time.Now()
	slug := testSlug(t) + "-" + suffix
	product := &Product{ID: "product-" + slug, Name: "Runtime Product", Slug: "product-" + slug, CreatedAt: now, UpdatedAt: now}
	if err := storage.SaveProduct(context.Background(), product); err != nil {
		t.Fatal(err)
	}
	plan := &Plan{ID: "plan-" + slug, ProductID: product.ID, Name: "Runtime Plan", Slug: "plan-" + slug, DurationDays: 365, IsActive: true, CreatedAt: now, UpdatedAt: now}
	if err := storage.SavePlan(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	if includeFeature {
		feature := &Feature{ID: "feature-" + slug, ProductID: product.ID, Name: "Runtime Feature", Slug: testAppVaultFeature, Type: FeatureTypeBoolean, CreatedAt: now, UpdatedAt: now}
		if err := storage.SaveFeature(context.Background(), feature); err != nil {
			t.Fatal(err)
		}
		if err := storage.SavePlanFeature(context.Background(), &PlanFeature{ID: "pf-" + slug, PlanID: plan.ID, FeatureID: feature.ID, Enabled: true, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	return product, plan
}

func newSQLiteStorageForTest(t *testing.T) *SQLiteStorage {
	t.Helper()
	storage, err := NewSQLiteStorage(filepath.Join(t.TempDir(), "licensing.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStorage failed: %v", err)
	}
	return storage
}

func testSlug(t *testing.T) string {
	t.Helper()
	slug := strings.ToLower(t.Name())
	replacer := strings.NewReplacer("/", "-", "_", "-", " ", "-", ".", "-")
	return replacer.Replace(slug)
}
