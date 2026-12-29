package licensing

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/licensing/pkg/auth"
	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

// seedManualInvoice creates client/product/plan/license/gateway/
// subscription/invoice in storage and returns the invoice.
func seedManualInvoice(t *testing.T, storage Storage, invoiceID, gatewayProvider, invoiceStatus string, licenseRevoked bool) *BillingInvoice {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	suffix := invoiceID
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(storage.SaveClient(ctx, &Client{ID: "client-" + suffix, Email: "c-" + suffix + "@example.com", Status: ClientStatusActive, CreatedAt: now, UpdatedAt: now}))
	must(storage.SaveProduct(ctx, &Product{ID: "product-" + suffix, Name: "App", Slug: "app-" + suffix, CreatedAt: now, UpdatedAt: now}))
	must(storage.SavePlan(ctx, &Plan{ID: "plan-" + suffix, ProductID: "product-" + suffix, Name: "Pro", Slug: "pro-" + suffix, Price: 2000, Currency: "USD", BillingCycle: "monthly", IsActive: true, CreatedAt: now, UpdatedAt: now}))
	license := &License{
		ID: "license-" + suffix, ClientID: "client-" + suffix, Email: "c-" + suffix + "@example.com",
		ProductID: "product-" + suffix, PlanID: "plan-" + suffix, LicenseKey: "LIC-" + suffix,
		IssuedAt: now.AddDate(0, -1, 0), ExpiresAt: now, MaxDevices: 2,
		Devices: map[string]*LicenseDevice{}, IsRevoked: licenseRevoked,
	}
	must(storage.SaveLicense(ctx, license))
	gateway := &PaymentGatewayConfig{
		ID: "gw-" + suffix, Name: "GW", Provider: gatewayProvider, Environment: "test",
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	must(storage.SavePaymentGateway(ctx, gateway))
	must(storage.SaveSubscription(ctx, &Subscription{
		ID: "sub-" + suffix, ClientID: "client-" + suffix, ProductID: "product-" + suffix,
		PlanID: "plan-" + suffix, LicenseID: license.ID, Status: SubscriptionStatusActive,
		StartDate: now.AddDate(0, -1, 0), EndDate: now, BillingCycle: "monthly",
		NextBillingDate: now, AutoRenew: true, CollectionMethod: CollectionMethodManual,
		GatewayID: gateway.ID, Quantity: 1, GracePeriodDays: 7,
		ApprovalStatus: ApprovalStatusApproved, CreatedAt: now, UpdatedAt: now,
	}))
	invoice := &BillingInvoice{
		ID: invoiceID, SubscriptionID: "sub-" + suffix, ClientID: "client-" + suffix,
		ProductID: "product-" + suffix, PlanID: "plan-" + suffix, Status: invoiceStatus,
		Currency: "USD", SubtotalAmount: 2000, TotalAmount: 2000,
		PeriodStart: now, PeriodEnd: now.AddDate(0, 1, 0), DueAt: now,
		GatewayID: gateway.ID, Metadata: map[string]string{},
		CreatedAt: now, UpdatedAt: now,
	}
	must(storage.SaveBillingInvoice(ctx, invoice))
	return invoice
}

func operatorSessionRequest(t *testing.T, s *Server, user *AdminUser, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	s.SetSessionValidator(fakeSessionValidator{info: SessionAuthInfo{
		UserID: user.ID, Username: user.Username, MFAVerified: true,
		MFAVerifiedAt: time.Now(), StepUpAt: time.Now(),
		AuthMethods: []string{"password", "totp"},
	}})
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "session_id", Value: "sess-1"})
	req.Header.Set("Origin", "http://"+req.Host)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	routeOperatorRequest(s, rec, req)
	return rec
}

// routeOperatorRequest dispatches to the handlers under test the way
// the mux would (invoice actions share one handler).
func routeOperatorRequest(s *Server, rec *httptest.ResponseRecorder, req *http.Request) {
	switch {
	case strings.HasPrefix(req.URL.Path, "/api/billing/invoices/"):
		s.handleBillingInvoiceActions(rec, req)
	case req.URL.Path == "/api/billing/gateways":
		s.handleBillingGateways(rec, req)
	case strings.HasPrefix(req.URL.Path, "/api/billing/gateways/"):
		s.handleBillingGatewayActions(rec, req)
	case req.URL.Path == "/api/admin/online-signing-key":
		s.handleOnlineSigningKey(rec, req)
	case strings.HasPrefix(req.URL.Path, "/api/admin/online-signing-key/"):
		s.handleOnlineSigningKeyActions(rec, req)
	case req.URL.Path == "/api/admin/sessions/revoke-all":
		s.handleRevokeAllAdminSessions(rec, req)
	default:
		rec.WriteHeader(http.StatusNotFound)
	}
}

func makeAdmin(t *testing.T, lm *LicenseManager, username, role string) *AdminUser {
	t.Helper()
	user, err := lm.CreateAdminUserWithRole(context.Background(), username, "admin-password-123", role)
	if err != nil {
		t.Fatal(err)
	}
	return user
}

func TestManualMarkPaidApproverFromActor(t *testing.T) {
	t.Setenv("LICENSE_MFA_REQUIRED_ROLES", "none")
	s, lm := newSecurityTestServer(t)
	seedManualInvoice(t, lm.Storage(), "inv-manual-1", BillingGatewayManual, InvoiceStatusPendingPayment, false)
	billing := makeAdmin(t, lm, "billing-op", AdminRoleBilling)

	// Approver in the body is rejected (unknown field), never honored.
	rec := operatorSessionRequest(t, s, billing, http.MethodPost,
		"/api/billing/invoices/inv-manual-1/manual-mark-paid",
		`{"manual_approved_by":"mallory","note":"bank transfer"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("body approver must be rejected: %d %s", rec.Code, rec.Body.String())
	}

	rec = operatorSessionRequest(t, s, billing, http.MethodPost,
		"/api/billing/invoices/inv-manual-1/manual-mark-paid",
		`{"note":"bank transfer","reference":"TXN-42"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("mark paid: %d %s", rec.Code, rec.Body.String())
	}
	var invoice BillingInvoice
	if err := json.Unmarshal(rec.Body.Bytes(), &invoice); err != nil {
		t.Fatal(err)
	}
	if invoice.Status != InvoiceStatusPaid ||
		invoice.Metadata["manual_status"] != "paid" ||
		invoice.Metadata["manual_approved_by"] != billing.ID ||
		invoice.Metadata["manual_reference"] != "TXN-42" {
		t.Fatalf("settled invoice: %+v metadata=%v", invoice.Status, invoice.Metadata)
	}

	// Idempotent: second call succeeds, first approver stands.
	other := makeAdmin(t, lm, "billing-op-2", AdminRoleBilling)
	rec = operatorSessionRequest(t, s, other, http.MethodPost,
		"/api/billing/invoices/inv-manual-1/manual-mark-paid", `{}`)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Already-Paid") != "true" {
		t.Fatalf("idempotent re-mark: %d %s", rec.Code, rec.Body.String())
	}
	stored, err := lm.Storage().GetBillingInvoice(context.Background(), "inv-manual-1")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Metadata["manual_approved_by"] != billing.ID {
		t.Fatalf("approver overwritten: %v", stored.Metadata)
	}
}

func TestManualMarkPaidRBAC(t *testing.T) {
	t.Setenv("LICENSE_MFA_REQUIRED_ROLES", "none")
	s, lm := newSecurityTestServer(t)
	seedManualInvoice(t, lm.Storage(), "inv-rbac-1", BillingGatewayManual, InvoiceStatusOpen, false)

	for _, role := range []string{AdminRoleReadOnly, AdminRoleSupport, AdminRoleAdmin} {
		user := makeAdmin(t, lm, "rbac-"+role, role)
		rec := operatorSessionRequest(t, s, user, http.MethodPost,
			"/api/billing/invoices/inv-rbac-1/manual-mark-paid", `{}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("role %s must not mark paid: %d %s", role, rec.Code, rec.Body.String())
		}
	}
	// API key with billing:write only: still refused (approval scope).
	writeKey := scopedAdminKey(t, lm, "billing:write")
	req := httptest.NewRequest(http.MethodPost, "/api/billing/invoices/inv-rbac-1/manual-mark-paid", strings.NewReader(`{}`))
	req.Header.Set("X-API-Key", writeKey)
	rec := httptest.NewRecorder()
	s.handleBillingInvoiceActions(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("billing:write key must not mark paid: %d %s", rec.Code, rec.Body.String())
	}
	// billing:approval key succeeds; approver is the key owner.
	approvalKey := scopedAdminKey(t, lm, "billing:approval")
	req = httptest.NewRequest(http.MethodPost, "/api/billing/invoices/inv-rbac-1/manual-mark-paid", strings.NewReader(`{}`))
	req.Header.Set("X-API-Key", approvalKey)
	rec = httptest.NewRecorder()
	s.handleBillingInvoiceActions(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("billing:approval key: %d %s", rec.Code, rec.Body.String())
	}
	stored, _ := lm.Storage().GetBillingInvoice(context.Background(), "inv-rbac-1")
	if stored.Metadata["manual_approved_by"] == "" {
		t.Fatalf("approver not recorded: %v", stored.Metadata)
	}
}

func TestManualMarkPaidStepUp(t *testing.T) {
	s, lm := newSecurityTestServer(t)
	seedManualInvoice(t, lm.Storage(), "inv-stepup-1", BillingGatewayManual, InvoiceStatusOpen, false)
	ctx := context.Background()
	billing := makeAdmin(t, lm, "billing-mfa", AdminRoleBilling)
	secret, _, err := lm.Auth().BeginEnroll(ctx, billing, false, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := auth.DecodeTOTPSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	code, err := auth.TOTPCode(raw, time.Now(), auth.TOTPAlgorithmSHA1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lm.Auth().ConfirmEnroll(ctx, billing, code, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// Stale MFA: step-up required, invoice untouched.
	s.SetSessionValidator(fakeSessionValidator{info: SessionAuthInfo{
		UserID: billing.ID, Username: billing.Username, MFAVerified: true,
		MFAVerifiedAt: time.Now().Add(-time.Hour), StepUpAt: time.Now().Add(-time.Hour),
		AuthMethods: []string{"password", "totp"},
	}})
	req := httptest.NewRequest(http.MethodPost, "/api/billing/invoices/inv-stepup-1/manual-mark-paid", strings.NewReader(`{}`))
	req.AddCookie(&http.Cookie{Name: "session_id", Value: "sess-1"})
	req.Header.Set("Origin", "http://"+req.Host)
	rec := httptest.NewRecorder()
	s.handleBillingInvoiceActions(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("X-Step-Up-Required") != "mfa" {
		t.Fatalf("stale MFA must step up: %d %s", rec.Code, rec.Body.String())
	}
	stored, _ := lm.Storage().GetBillingInvoice(ctx, "inv-stepup-1")
	if stored.Status == InvoiceStatusPaid {
		t.Fatal("invoice settled without step-up")
	}

	// Fresh MFA passes.
	rec = operatorSessionRequest(t, s, billing, http.MethodPost,
		"/api/billing/invoices/inv-stepup-1/manual-mark-paid", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("fresh MFA mark paid: %d %s", rec.Code, rec.Body.String())
	}
}

func TestManualMarkPaidStateMachine(t *testing.T) {
	t.Setenv("LICENSE_MFA_REQUIRED_ROLES", "none")
	s, lm := newSecurityTestServer(t)
	billing := makeAdmin(t, lm, "billing-state", AdminRoleBilling)
	cases := []struct {
		id       string
		provider string
		status   string
		revoked  bool
		want     int
	}{
		{"inv-void", BillingGatewayManual, InvoiceStatusVoid, false, http.StatusConflict},
		{"inv-draft", BillingGatewayManual, InvoiceStatusDraft, false, http.StatusConflict},
		{"inv-stripe", BillingGatewayStripe, InvoiceStatusOpen, false, http.StatusConflict},
		{"inv-paid-other", BillingGatewayStripe, InvoiceStatusPaid, false, http.StatusConflict},
		{"inv-revoked-license", BillingGatewayManual, InvoiceStatusOpen, true, http.StatusOK},
	}
	for _, tc := range cases {
		seedManualInvoice(t, lm.Storage(), tc.id, tc.provider, tc.status, tc.revoked)
		rec := operatorSessionRequest(t, s, billing, http.MethodPost,
			"/api/billing/invoices/"+tc.id+"/manual-mark-paid", `{}`)
		if rec.Code != tc.want {
			t.Fatalf("%s: got %d want %d (%s)", tc.id, rec.Code, tc.want, rec.Body.String())
		}
	}
	// Payment never un-revokes the license.
	license, err := lm.Storage().GetLicense(context.Background(), "license-inv-revoked-license")
	if err != nil {
		t.Fatal(err)
	}
	if !license.IsRevoked {
		t.Fatal("manual payment un-revoked a revoked license")
	}
}

func TestGatewayConfigAllowlistAndMockRefusal(t *testing.T) {
	t.Setenv("LICENSE_MFA_REQUIRED_ROLES", "none")
	s, lm := newSecurityTestServer(t)
	super := makeAdmin(t, lm, "gw-super", AdminRoleSuperadmin)

	create := func(body string) *httptest.ResponseRecorder {
		return operatorSessionRequest(t, s, super, http.MethodPost, "/api/billing/gateways", body)
	}
	// Allowlisted keys accepted in test env; secrets never echoed.
	rec := create(`{"name":"Stripe test","provider":"stripe","environment":"test","enabled":true,
		"config":{"api_key":"sk_test_secret","webhook_secret":"whsec_secret",
		"api_base_url":"https://api.stripe.com","api_version":"2024-06-20","mock_capture":"succeeded"}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create gateway: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "sk_test_secret") || strings.Contains(body, "whsec_secret") {
		t.Fatalf("secret echoed in gateway response: %s", body)
	}
	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	config, _ := created["config"].(map[string]any)
	if config["api_base_url"] != "https://api.stripe.com" || config["api_version"] != "2024-06-20" ||
		config["mock_capture"] != "succeeded" || created["has_webhook_secret"] != true {
		t.Fatalf("redacted gateway config: %v", created)
	}
	gatewayID, _ := created["id"].(string)

	refused := []string{
		// mock_capture in live env.
		`{"name":"x","provider":"stripe","environment":"live","config":{"mock_capture":"succeeded","webhook_secret":"w"}}`,
		// api_base_url plain http non-loopback.
		`{"name":"x","provider":"stripe","environment":"test","config":{"api_base_url":"http://api.example.com"}}`,
		// live gateway pointed at a non-Stripe host (secret exfiltration).
		`{"name":"x","provider":"stripe","environment":"live","config":{"api_base_url":"https://evil.example.com","webhook_secret":"w"}}`,
		// malformed api_version.
		`{"name":"x","provider":"stripe","environment":"test","config":{"api_version":"latest"}}`,
		// unknown config key still refused.
		`{"name":"x","provider":"stripe","environment":"test","config":{"evil_key":"1"}}`,
	}
	for _, payload := range refused {
		if rec := create(payload); rec.Code != http.StatusBadRequest {
			t.Fatalf("payload must be refused: %s -> %d %s", payload, rec.Code, rec.Body.String())
		}
	}

	// Switching the mock test gateway to live via update is refused
	// even though the update body carries no config.
	rec = operatorSessionRequest(t, s, super, http.MethodPut, "/api/billing/gateways/"+gatewayID,
		`{"name":"Stripe test","provider":"stripe","environment":"live"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("test->live switch with mock_capture must be refused: %d %s", rec.Code, rec.Body.String())
	}

	// mock_capture refused in production even for a test gateway.
	t.Setenv("APP_ENV", "production")
	rec = create(`{"name":"x","provider":"stripe","environment":"test","config":{"mock_capture":"succeeded"}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mock_capture in production must be refused: %d %s", rec.Code, rec.Body.String())
	}
}

// operatorKeyServer builds a server whose online signer is a fresh
// persistent file key in a temp dir (never the shared test key).
func operatorKeyServer(t *testing.T) (*Server, *LicenseManager, string) {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "server_signing_key.pem")
	t.Setenv("LICENSE_SERVER_KEY_FILE", keyPath)
	t.Setenv("LICENSE_SERVER_REVOKED_KEYS_FILE", filepath.Join(dir, "revoked.json"))
	t.Setenv("LICENSE_SERVER_PUBLIC_KEY_PATH", filepath.Join(dir, "server_public_key.pem"))
	provider, err := NewPersistentFileKeyProvider(keyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	storage := NewInMemoryStorage()
	lm := &LicenseManager{storage: storage, signer: provider, signerID: provider.ID()}
	s := &Server{lm: lm, rateLimiter: NewRateLimiter(10000, time.Minute)}
	return s, lm, keyPath
}

func TestOnlineKeyRotationTransitionAndOverlap(t *testing.T) {
	t.Setenv("LICENSE_MFA_REQUIRED_ROLES", "none")
	s, lm, keyPath := operatorKeyServer(t)
	super := makeAdmin(t, lm, "key-super", AdminRoleSuperadmin)
	ctx := context.Background()

	statusBefore, err := OnlineSigningKeyStatusFor(lm.signer)
	if err != nil {
		t.Fatal(err)
	}
	oldPub, _, err := licensingcrypto.ParseRSAPublicKeyPEM(statusBefore.PublicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	// signing:write API key is not superadmin: refused.
	signingKey := scopedAdminKey(t, lm, "signing:write")
	req := httptest.NewRequest(http.MethodPost, "/api/admin/online-signing-key/rotate", strings.NewReader(`{}`))
	req.Header.Set("X-API-Key", signingKey)
	rec := httptest.NewRecorder()
	s.handleOnlineSigningKeyActions(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("signing:write key must not rotate: %d %s", rec.Code, rec.Body.String())
	}

	// Stage (overlap): active key unchanged, transition verifies
	// against the outgoing key.
	rec = operatorSessionRequest(t, s, super, http.MethodPost, "/api/admin/online-signing-key/rotate", `{"activate":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate stage: %d %s", rec.Code, rec.Body.String())
	}
	var result OnlineKeyRotationResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Activated || result.OldKeyID != statusBefore.KeyID || result.NewKeyID == result.OldKeyID ||
		!result.TransitionVerified || !result.NewKeySignsVerified {
		t.Fatalf("rotation result: %+v", result)
	}
	if _, err := result.Transition.Verify(oldPub, time.Now().UTC()); err != nil {
		t.Fatalf("transition must verify against outgoing key: %v", err)
	}
	if info, err := os.Stat(result.StagedKeyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("staged key file: %v mode=%v", err, info.Mode().Perm())
	}
	stillOld, _ := OnlineSigningKeyStatusFor(lm.signer)
	if stillOld.KeyID != statusBefore.KeyID || len(stillOld.StagedKeyIDs) != 1 {
		t.Fatalf("staging must not switch active key: %+v", stillOld)
	}

	// Activate: provider reloads in-process, backup of old key kept.
	rec = operatorSessionRequest(t, s, super, http.MethodPost, "/api/admin/online-signing-key/activate",
		`{"new_key_id":"`+result.NewKeyID+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("activate: %d %s", rec.Code, rec.Body.String())
	}
	var activated OnlineKeyRotationResult
	if err := json.Unmarshal(rec.Body.Bytes(), &activated); err != nil {
		t.Fatal(err)
	}
	if !activated.Activated || activated.BackupKeyPath == "" {
		t.Fatalf("activation result: %+v", activated)
	}
	if _, err := os.Stat(activated.BackupKeyPath); err != nil {
		t.Fatalf("backup key missing: %v", err)
	}
	statusAfter, _ := OnlineSigningKeyStatusFor(lm.signer)
	if statusAfter.KeyID != result.NewKeyID {
		t.Fatalf("active key after activation: %s want %s", statusAfter.KeyID, result.NewKeyID)
	}
	// A fresh provider on the same file loads the new key (persistent).
	reloaded, err := NewFileKeyProvider(keyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	reloadedID, _ := licensingcrypto.SigningKeyID(reloaded.PublicKey())
	if reloadedID != result.NewKeyID {
		t.Fatalf("persisted key id %s want %s", reloadedID, result.NewKeyID)
	}
	_ = ctx
}

func TestOnlineKeyRevokeManifestAndSelfRevokeRefusal(t *testing.T) {
	t.Setenv("LICENSE_MFA_REQUIRED_ROLES", "none")
	s, lm, _ := operatorKeyServer(t)
	super := makeAdmin(t, lm, "revoke-super", AdminRoleSuperadmin)
	ctx := context.Background()

	// Offline key so the manifest can be signed.
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	offlineKey := &SigningKey{ID: "offline-1", Name: "offline", PublicKey: pub, PrivateKey: priv, IsActive: true, CreatedAt: time.Now().UTC()}
	if err := lm.Storage().SaveSigningKey(ctx, offlineKey); err != nil {
		t.Fatal(err)
	}
	if err := lm.Storage().SetActiveSigningKey(ctx, offlineKey.ID); err != nil {
		t.Fatal(err)
	}

	// Rotate+activate so there is an old key to revoke.
	rec := operatorSessionRequest(t, s, super, http.MethodPost, "/api/admin/online-signing-key/rotate", `{"activate":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate activate: %d %s", rec.Code, rec.Body.String())
	}
	var result OnlineKeyRotationResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}

	// Active key cannot revoke itself.
	rec = operatorSessionRequest(t, s, super, http.MethodPost, "/api/admin/online-signing-key/revoke",
		`{"key_id":"`+result.NewKeyID+`"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("self-revoke must be refused: %d %s", rec.Code, rec.Body.String())
	}

	// Revoke the old key: signed statement verifies with the new key,
	// revocation persists and lands in the signed manifest.
	rec = operatorSessionRequest(t, s, super, http.MethodPost, "/api/admin/online-signing-key/revoke",
		`{"key_id":"`+result.OldKeyID+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke old key: %d %s", rec.Code, rec.Body.String())
	}
	var revokeResp struct {
		Revocation *licensingcrypto.KeyRevocationStatement `json:"revocation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &revokeResp); err != nil {
		t.Fatal(err)
	}
	newPub, _, err := licensingcrypto.ParseRSAPublicKeyPEM(result.NewPublicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := revokeResp.Revocation.Verify(newPub, time.Now().UTC()); err != nil {
		t.Fatalf("revocation statement must verify: %v", err)
	}
	if !IsSigningKeyRevoked(result.OldKeyID) {
		t.Fatal("revoked key id not persisted")
	}
	manifest, err := lm.BuildRevocationManifest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(manifest.ManifestRaw), result.OldKeyID) {
		t.Fatalf("manifest must include revoked online key id: %s", manifest.ManifestRaw)
	}
}

func TestOnlineKeyRotationRefusedForSoftwareProvider(t *testing.T) {
	provider, err := NewSoftwareKeyProvider(2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RotateOnlineSigningKey(provider, 0, true); err == nil {
		t.Fatal("ephemeral provider rotation must be refused")
	}
}

type recordingSessionValidator struct {
	info    SessionAuthInfo
	revoked []string
}

func (v *recordingSessionValidator) ValidateSession(string) (string, string, bool) {
	return v.info.UserID, v.info.Username, true
}
func (v *recordingSessionValidator) ValidateSessionAuth(string) (SessionAuthInfo, bool) {
	return v.info, true
}
func (v *recordingSessionValidator) RevokeUserSessions(userID, exceptID string) {
	v.revoked = append(v.revoked, userID)
}

func TestRevokeAllAdminSessions(t *testing.T) {
	t.Setenv("LICENSE_MFA_REQUIRED_ROLES", "none")
	s, lm := newSecurityTestServer(t)
	ctx := context.Background()
	super := makeAdmin(t, lm, "sess-super", AdminRoleSuperadmin)
	target := makeAdmin(t, lm, "sess-target", AdminRoleAdmin)
	other := makeAdmin(t, lm, "sess-other", AdminRoleAdmin)

	shared, ok := lm.Storage().(SharedStateStorage)
	if !ok {
		t.Fatal("storage must implement SharedStateStorage")
	}
	now := time.Now().UTC()
	seed := func(userID, token string) {
		err := shared.SaveSharedSession(ctx, &SharedSession{
			TokenHash: HashSharedToken(token), Kind: SharedSessionKindAdmin, SubjectID: userID,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	seed(target.ID, "target-token-1")
	seed(target.ID, "target-token-2")
	seed(other.ID, "other-token-1")

	validator := &recordingSessionValidator{info: SessionAuthInfo{
		UserID: super.ID, Username: super.Username, MFAVerified: true,
		MFAVerifiedAt: now, StepUpAt: now, AuthMethods: []string{"password", "totp"},
	}}
	s.SetSessionValidator(validator)
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/admin/sessions/revoke-all", strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "session_id", Value: "sess-1"})
		req.Header.Set("Origin", "http://"+req.Host)
		rec := httptest.NewRecorder()
		s.handleRevokeAllAdminSessions(rec, req)
		return rec
	}

	// admin:write API key is not superadmin.
	writeKey := scopedAdminKey(t, lm, "admin:write")
	req := httptest.NewRequest(http.MethodPost, "/api/admin/sessions/revoke-all", strings.NewReader(`{}`))
	req.Header.Set("X-API-Key", writeKey)
	rec := httptest.NewRecorder()
	s.handleRevokeAllAdminSessions(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin:write key must not revoke sessions: %d %s", rec.Code, rec.Body.String())
	}

	rec = post(`{"user_id":"` + target.ID + `"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke target sessions: %d %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["shared_sessions_revoked"] != float64(2) || resp["web_sessions_revoked"] != true {
		t.Fatalf("revoke response: %v", resp)
	}
	if _, err := shared.GetSharedSessionByTokenHash(ctx, HashSharedToken("target-token-1"), now); err == nil {
		t.Fatal("target session must be revoked")
	}
	if _, err := shared.GetSharedSessionByTokenHash(ctx, HashSharedToken("other-token-1"), now); err != nil {
		t.Fatalf("other session must survive targeted revoke: %v", err)
	}
	if len(validator.revoked) != 1 || validator.revoked[0] != target.ID {
		t.Fatalf("web revoker calls: %v", validator.revoked)
	}

	// No user_id: every admin.
	rec = post(`{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke all: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := shared.GetSharedSessionByTokenHash(ctx, HashSharedToken("other-token-1"), now); err == nil {
		t.Fatal("other session must be revoked by revoke-all")
	}
}
