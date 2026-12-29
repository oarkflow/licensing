package licensing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

func seedTrialCatalog(t *testing.T, storage Storage, trialDays int) (*Product, *Plan) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	product := &Product{ID: "prod-trial", Name: "Trial Product", Slug: "trial-product", CreatedAt: now, UpdatedAt: now}
	if err := storage.SaveProduct(ctx, product); err != nil {
		t.Fatal(err)
	}
	plan := &Plan{
		ID: "plan-trial", ProductID: product.ID, Name: "Trial", Slug: "trial",
		IsTrial: true, IsActive: true, TrialDays: trialDays, MaxDevices: 0,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := storage.SavePlan(ctx, plan); err != nil {
		t.Fatal(err)
	}
	feature := &Feature{ID: "feat-basic", ProductID: product.ID, Name: "Basic", Slug: "basic", Type: FeatureTypeBoolean, CreatedAt: now, UpdatedAt: now}
	if err := storage.SaveFeature(ctx, feature); err != nil {
		t.Fatal(err)
	}
	if err := storage.SavePlanFeature(ctx, &PlanFeature{ID: "pf-basic", PlanID: plan.ID, FeatureID: feature.ID, Enabled: true, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	proFeature := &Feature{ID: "feat-pro", ProductID: product.ID, Name: "Pro", Slug: "pro-only", Type: FeatureTypeBoolean, CreatedAt: now, UpdatedAt: now}
	if err := storage.SaveFeature(ctx, proFeature); err != nil {
		t.Fatal(err)
	}
	return product, plan
}

func trialRequest(t *testing.T, email, productID string, priv ed25519.PrivateKey, days int) *TrialLicenseRequest {
	t.Helper()
	fingerprint := testEd25519Fingerprint(priv)
	req := &TrialLicenseRequest{
		Email:             email,
		DeviceFingerprint: fingerprint,
		ProductID:         productID,
		TrialDurationDays: days,
	}
	proofReq := &ActivationRequest{Email: email, DeviceFingerprint: fingerprint, ProductID: productID}
	req.DeviceProof = testDeviceProof(t, DeviceProofPurposeTrial, &DeviceChallenge{ID: "ch-trial", Nonce: "nonce-trial"}, proofReq, priv)
	return req
}

func TestTrialDurationCappedAndNoPlaintextLeak(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatal(err)
	}
	product, _ := seedTrialCatalog(t, storage, 365) // plan itself over cap
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := lm.GenerateTrialLicense(context.Background(), trialRequest(t, "trial@example.com", product.ID, priv, 36500))
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Success || resp.Activation == nil {
		t.Fatalf("trial failed: %+v", resp)
	}
	if resp.ExpiresAt.After(time.Now().Add(MaxTrialDuration + time.Minute)) {
		t.Fatalf("trial expiry %v exceeds hard cap", resp.ExpiresAt)
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	licenses, err := storage.ListLicenses(context.Background())
	if err != nil || len(licenses) != 1 {
		t.Fatalf("licenses: %v %d", err, len(licenses))
	}
	license := licenses[0]
	if strings.Contains(string(raw), license.LicenseKey) || strings.Contains(string(raw), license.ClientID) {
		t.Fatal("trial response leaks plaintext license key or client id")
	}
	if license.MaxDevices != 1 {
		t.Fatalf("trial max devices = %d, want 1", license.MaxDevices)
	}
	if license.Entitlements == nil || !license.Entitlements.Features["basic"].Enabled {
		t.Fatal("trial plan feature missing")
	}
	if grant, ok := license.Entitlements.Features["pro-only"]; ok && grant.Enabled {
		t.Fatal("trial granted non-trial-plan feature")
	}
	// Repeat trial: same email, fresh device key.
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	resp2, err := lm.GenerateTrialLicense(context.Background(), trialRequest(t, "trial@example.com", product.ID, priv2, 7))
	if err != nil {
		t.Fatal(err)
	}
	if resp2.Success || !resp2.AlreadyUsed {
		t.Fatalf("repeat trial by email accepted: %+v", resp2)
	}
	// Repeat trial: same device, fresh email.
	resp3, err := lm.GenerateTrialLicense(context.Background(), trialRequest(t, "other@example.com", product.ID, priv, 7))
	if err != nil {
		t.Fatal(err)
	}
	if resp3.Success || !resp3.AlreadyUsed {
		t.Fatalf("repeat trial by device accepted: %+v", resp3)
	}
}

func TestTrialRequiresConfiguredTrialPlan(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	product := &Product{ID: "prod-no-trial", Name: "No Trial", Slug: "no-trial", CreatedAt: now, UpdatedAt: now}
	if err := storage.SaveProduct(context.Background(), product); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := lm.GenerateTrialLicense(context.Background(), trialRequest(t, "a@example.com", product.ID, priv, 7)); err == nil {
		t.Fatal("trial issued without a trial plan")
	}
}

func TestConcurrentActivationsRespectSeatLimit(t *testing.T) {
	lm, client, license := seedProofLicenseManager(t, 1)
	const attempts = 8
	var wg sync.WaitGroup
	results := make(chan bool, attempts)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				results <- false
				return
			}
			fingerprint := testEd25519Fingerprint(priv)
			req := &ActivationRequest{
				Email:             client.Email,
				ClientID:          client.ID,
				LicenseKey:        license.LicenseKey,
				DeviceFingerprint: fingerprint,
			}
			req.DeviceProof = testDeviceProof(t, DeviceProofPurposeActivate,
				&DeviceChallenge{ID: fmt.Sprintf("ch-%d", i), Nonce: fmt.Sprintf("nonce-%d", i)}, req, priv)
			resp, err := lm.ActivateLicense(context.Background(), req)
			results <- err == nil && resp != nil && resp.Success
		}(i)
	}
	wg.Wait()
	close(results)
	successes := 0
	for ok := range results {
		if ok {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("seat limit violated: %d successes for 1 seat", successes)
	}
}

func TestReplacementTokenDoubleSpend(t *testing.T) {
	lm, client, license := seedProofLicenseManager(t, 1)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	fingerprint := testEd25519Fingerprint(priv)
	req := &ActivationRequest{Email: client.Email, ClientID: client.ID, LicenseKey: license.LicenseKey, DeviceFingerprint: fingerprint}
	req.DeviceProof = testDeviceProof(t, DeviceProofPurposeActivate, &DeviceChallenge{ID: "ch-a", Nonce: "n-a"}, req, priv)
	if resp, err := lm.ActivateLicense(context.Background(), req); err != nil || !resp.Success {
		t.Fatalf("initial activation: %v %+v", err, resp)
	}
	_, tokenValue, err := lm.IssueDeviceReplacementToken(context.Background(), license.ID, fingerprint, "admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, newPriv, _ := ed25519.GenerateKey(rand.Reader)
			newFP := testEd25519Fingerprint(newPriv)
			newReq := &ActivationRequest{
				Email: client.Email, ClientID: client.ID, LicenseKey: license.LicenseKey,
				DeviceFingerprint: newFP, ReplacementToken: tokenValue,
			}
			newReq.DeviceProof = testDeviceProof(t, DeviceProofPurposeActivate,
				&DeviceChallenge{ID: fmt.Sprintf("ch-r-%d", i), Nonce: fmt.Sprintf("n-r-%d", i)}, newReq, newPriv)
			resp, err := lm.ActivateLicense(context.Background(), newReq)
			results <- err == nil && resp != nil && resp.Success
		}(i)
	}
	wg.Wait()
	close(results)
	successes := 0
	for ok := range results {
		if ok {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("replacement token spent %d times", successes)
	}
}

func TestOfflineTokenConcurrentMaxUsesAndHashedStorage(t *testing.T) {
	storage := NewInMemoryStorage()
	lm := &LicenseManager{storage: storage}
	ctx := context.Background()
	if err := storage.SaveClient(ctx, &Client{ID: "c1", Email: "u@example.com", Status: ClientStatusActive}); err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveLicense(ctx, &License{
		ID: "lic-1", ClientID: "c1", LicenseKey: "LIC-ABC-123", IssuedAt: time.Now(),
		ExpiresAt: time.Now().Add(24 * time.Hour), MaxDevices: 1,
		Devices: map[string]*LicenseDevice{"dev-1": {Fingerprint: "dev-1", Status: DeviceStatusTrusted}},
	}); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := storage.SaveSigningKey(ctx, &SigningKey{ID: "key1", PublicKey: pub, PrivateKey: priv, IsActive: true, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := storage.SetActiveSigningKey(ctx, "key1"); err != nil {
		t.Fatal(err)
	}
	token, bundle, err := lm.GenerateOfflineValidationToken(ctx, "LIC-ABC-123", "dev-1", 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token.Token, "sha256:") {
		t.Fatalf("token stored in plaintext form: %q", token.Token)
	}
	if strings.Contains(bundle, "LIC-ABC-123") {
		t.Fatal("bundle leaks plaintext license key")
	}
	var wg sync.WaitGroup
	results := make(chan bool, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := lm.ValidateOfflineToken(ctx, bundle, "dev-1")
			results <- err == nil
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for ok := range results {
		if ok {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("offline max_uses=1 consumed %d times", successes)
	}
}

func TestBuildRevocationManifestExactBytesHashed(t *testing.T) {
	storage := NewInMemoryStorage()
	lm := &LicenseManager{storage: storage}
	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := storage.SaveSigningKey(ctx, &SigningKey{ID: "key1", PublicKey: pub, PrivateKey: priv, IsActive: true, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := storage.SetActiveSigningKey(ctx, "key1"); err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveLicense(ctx, &License{
		ID: "lic-revoked", ClientID: "c1", LicenseKey: "LIC-SECRET-KEY", IsRevoked: true,
		IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), MaxDevices: 1,
	}); err != nil {
		t.Fatal(err)
	}
	signed, err := lm.BuildRevocationManifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(signed.ManifestRaw), "LIC-SECRET-KEY") {
		t.Fatal("manifest leaks plaintext license key")
	}
	sig, err := base64.StdEncoding.DecodeString(signed.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, licensingcrypto.ManifestSigningBytes(signed.ManifestRaw), sig) {
		t.Fatal("manifest signature does not verify over exact bytes")
	}
	manifest, err := licensingcrypto.ParseRevocationManifest(signed.ManifestRaw)
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.IsLicenseKeyRevoked(licensingcrypto.HashLicenseKey("LIC-SECRET-KEY")) {
		t.Fatal("revoked license hash missing from manifest")
	}
	if manifest.Serial == 0 || manifest.IssuedAt == "" || manifest.ExpiresAt == "" {
		t.Fatal("manifest missing serial/issued/expiry")
	}
}

func TestDefaultCheckPolicyIsDailyCustom(t *testing.T) {
	lm := &LicenseManager{}
	mode, interval := lm.DefaultCheckPolicy()
	if mode != LicenseCheckModeCustom || interval != 24*time.Hour {
		t.Fatalf("default check policy = %s/%s, want custom/24h", mode, interval)
	}
	if normalizeCheckMode("") != LicenseCheckModeCustom || normalizeCheckMode("bogus") != LicenseCheckModeCustom {
		t.Fatal("unset/unknown check mode must default to custom, not yearly")
	}
}

func TestPersistentSigningKeyAndEphemeralRefusal(t *testing.T) {
	keyFile := t.TempDir() + "/server_key.pem"
	t.Setenv("LICENSE_SERVER_KEY_FILE", keyFile)
	t.Setenv("LICENSE_SERVER_KEY_PROVIDER", "file")
	first, err := BuildSigningProviderFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	firstID := first.ID()
	_ = first.Close()
	second, err := BuildSigningProviderFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if second.ID() != firstID {
		t.Fatal("signing key regenerated across restart")
	}
	t.Setenv("LICENSE_SERVER_KEY_PROVIDER", "software")
	t.Setenv("LICENSE_SERVER_ALLOW_EPHEMERAL_KEY", "")
	t.Setenv("APP_ENV", "production")
	if _, err := BuildSigningProviderFromEnv(); err == nil {
		t.Fatal("ephemeral signing key allowed in production")
	}
}

func TestEnvOfflineSeedKeyDoesNotPanic(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	provider, err := newEnvOfflineProvider(map[string][]byte{"seedkey": seed}, "seedkey")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := provider.Sign("seedkey", []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := provider.PublicKey("seedkey")
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte("payload"), sig) {
		t.Fatal("seed-key signature does not verify")
	}
	if _, err := newEnvOfflineProvider(map[string][]byte{"bad": []byte("short")}, "bad"); err == nil {
		t.Fatal("invalid env offline key accepted")
	}
}

func TestCouponHashedAtRestAndEntropyFloor(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := lm.CreateCouponCode(ctx, &CouponCode{Code: "SAVE10", Name: "weak"}); err == nil {
		t.Fatal("short coupon code accepted")
	}
	created, err := lm.CreateCouponCode(ctx, &CouponCode{Name: "generated", IsActive: true})
	if err != nil {
		t.Fatal(err)
	}
	if created.Code == "" || strings.HasPrefix(created.Code, "sha256:") {
		t.Fatalf("generated coupon code not returned once: %q", created.Code)
	}
	stored, err := storage.GetCouponCode(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(strings.ToLower(stored.Code), "sha256:") || strings.Contains(stored.Code, created.Code) {
		t.Fatalf("coupon code stored in plaintext: %q", stored.Code)
	}
}
