package licensing

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newSecurityTestServer(t *testing.T) (*Server, *LicenseManager) {
	t.Helper()
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatalf("NewLicenseManager: %v", err)
	}
	s, err := NewServer(lm, ":0", nil, NewRateLimiter(10000, time.Minute), "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return s, lm
}

func postJSON(t *testing.T, handler http.HandlerFunc, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func scopedAdminKey(t *testing.T, lm *LicenseManager, scopes ...string) string {
	t.Helper()
	admin, err := lm.CreateAdminUser(context.Background(),
		fmt.Sprintf("admin-%d", time.Now().UnixNano()), "admin-password-123")
	if err != nil {
		t.Fatalf("CreateAdminUser: %v", err)
	}
	token, _, err := lm.GenerateAPIKeyWithOptions(context.Background(), admin.ID, APIKeyOptions{
		Scopes: scopes, ExpiresAt: time.Now().Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("GenerateAPIKeyWithOptions: %v", err)
	}
	return token
}

// P0-1: trial duration beyond the server cap is rejected at HTTP layer.
func TestTrialCapHTTP(t *testing.T) {
	s, _ := newSecurityTestServer(t)
	rec := postJSON(t, s.handleTrial, "/api/trial", map[string]any{
		"email": "trial@example.com", "device_fingerprint": "fp-1",
		"trial_duration_days": 36500,
	}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("over-cap trial must be 400, got %d body=%s", rec.Code, rec.Body.String())
	}
}

// P0-2: forged webhook rejected; valid signed webhook pays; amount
// mismatch rejected; duplicate is no-op; disabled gateway rejected.
func TestWebhookForgedAndValid(t *testing.T) {
	s, lm := newSecurityTestServer(t)
	ctx := context.Background()
	now := time.Now()
	gateway := &PaymentGatewayConfig{
		ID: "gw-1", Name: "Manual", Provider: BillingGatewayManual,
		Environment: "test", Enabled: true,
		Config:    map[string]string{"webhook_secret": "whsec_test"},
		CreatedAt: now, UpdatedAt: now,
	}
	if err := lm.Storage().SavePaymentGateway(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	sub := &Subscription{
		ID: "sub-1", ClientID: "client-1", Status: SubscriptionStatusPending,
		GatewayID: "gw-1", CreatedAt: now, UpdatedAt: now,
	}
	if err := lm.Storage().SaveSubscription(ctx, sub); err != nil {
		t.Fatal(err)
	}
	invoice := &BillingInvoice{
		ID: "inv-1", SubscriptionID: "sub-1", ClientID: "client-1",
		GatewayID: "gw-1", Status: InvoiceStatusOpen,
		TotalAmount: 5000, Currency: "USD",
		PeriodStart: now, PeriodEnd: now.AddDate(0, 1, 0),
		CreatedAt: now, UpdatedAt: now,
	}
	if err := lm.Storage().SaveBillingInvoice(ctx, invoice); err != nil {
		t.Fatal(err)
	}

	payload := []byte(`{"id":"evt_1","type":"invoice.paid","data":{"object":{"id":"inv-1","amount_paid":5000,"currency":"usd","metadata":{"invoice_id":"inv-1"}}}}`)
	sign := func(secret string, body []byte) string {
		ts := fmt.Sprintf("%d", time.Now().Unix())
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "." + string(body)))
		return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
	}
	send := func(body []byte, signature string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/billing/webhooks/gw-1", bytes.NewReader(body))
		req.Header.Set("X-Webhook-Signature", signature)
		rec := httptest.NewRecorder()
		s.handleBillingWebhooks(rec, req)
		return rec
	}

	if rec := send(payload, sign("wrong-secret", payload)); rec.Code == http.StatusAccepted {
		t.Fatalf("forged webhook must be rejected, got %d", rec.Code)
	}
	if rec := send(payload, ""); rec.Code == http.StatusAccepted {
		t.Fatal("unsigned webhook must be rejected")
	}
	// Amount mismatch: correctly signed but wrong amount.
	badAmount := []byte(`{"id":"evt_2","type":"invoice.paid","data":{"object":{"id":"inv-1","amount_paid":1,"currency":"usd","metadata":{"invoice_id":"inv-1"}}}}`)
	if rec := send(badAmount, sign("whsec_test", badAmount)); rec.Code == http.StatusAccepted {
		t.Fatal("amount-mismatched webhook must be rejected")
	}
	stored, _ := lm.Storage().GetBillingInvoice(ctx, "inv-1")
	if stored.Status == InvoiceStatusPaid {
		t.Fatal("invoice must not be paid by forged/mismatched webhooks")
	}
	// Valid webhook pays.
	if rec := send(payload, sign("whsec_test", payload)); rec.Code != http.StatusAccepted {
		t.Fatalf("valid webhook must be accepted, got %d body=%s", rec.Code, rec.Body.String())
	}
	stored, _ = lm.Storage().GetBillingInvoice(ctx, "inv-1")
	if stored.Status != InvoiceStatusPaid {
		t.Fatalf("invoice must be paid after valid webhook, got %s", stored.Status)
	}
	// Duplicate redelivery is a no-op success and must not echo payload.
	rec := send(payload, sign("whsec_test", payload))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "duplicate") {
		t.Fatalf("duplicate must be no-op 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "amount_paid") {
		t.Fatal("webhook response must not echo payload")
	}
	// Disabled gateway rejects even valid signatures.
	gateway.Enabled = false
	if err := lm.Storage().UpdatePaymentGateway(ctx, gateway); err != nil {
		t.Fatal(err)
	}
	other := []byte(`{"id":"evt_3","type":"invoice.paid","data":{"object":{"id":"inv-1","amount_paid":5000,"currency":"usd","metadata":{"invoice_id":"inv-1"}}}}`)
	if rec := send(other, sign("whsec_test", other)); rec.Code != http.StatusForbidden {
		t.Fatalf("disabled gateway must reject webhook, got %d", rec.Code)
	}
}

// P0-7: paid subscribe creates pending subscription + invoice, no active
// license key before payment.
func TestSubscribeBeforePaymentPending(t *testing.T) {
	s, lm := newSecurityTestServer(t)
	ctx := context.Background()
	now := time.Now()
	product := &Product{ID: "prod-1", Name: "P", Slug: "p", CreatedAt: now, UpdatedAt: now}
	if err := lm.Storage().SaveProduct(ctx, product); err != nil {
		t.Fatal(err)
	}
	plan := &Plan{
		ID: "plan-1", ProductID: "prod-1", Name: "Pro", Slug: "pro",
		Price: 5000, Currency: "USD", BillingCycle: "monthly", IsActive: true,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := lm.Storage().SavePlan(ctx, plan); err != nil {
		t.Fatal(err)
	}
	key := scopedAdminKey(t, lm, "subscriptions:write")
	rec := postJSON(t, s.handleSubscribe, "/api/subscribe", map[string]any{
		"email": "buyer@example.com", "product_id": "prod-1", "plan_id": "plan-1",
	}, map[string]string{"X-API-Key": key})
	if rec.Code != http.StatusCreated {
		t.Fatalf("subscribe must succeed pending, got %d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["payment_required"] != true {
		t.Fatalf("payment_required must be true: %v", resp)
	}
	subscription := resp["subscription"].(map[string]any)
	if subscription["status"] != SubscriptionStatusPending {
		t.Fatalf("subscription must be pending before payment, got %v", subscription["status"])
	}
	license := resp["license"].(map[string]any)
	if _, leaked := license["license_key"]; leaked {
		t.Fatal("license key must not be disclosed before payment")
	}
	if resp["invoice"] == nil {
		t.Fatal("pending subscribe must create an invoice")
	}
	storedLicense, err := lm.Storage().GetLicense(ctx, license["id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if storedLicense.ExpiresAt.After(time.Now().Add(time.Minute)) {
		t.Fatal("pending license must be expired until paid")
	}
}

// P0-6: attacker pre-registration cannot be used; mailbox token sets a
// new password and the attacker's password stops working.
func TestPreHijackVerificationFlow(t *testing.T) {
	t.Setenv("LICENSE_DEV_EXPOSE_VERIFICATION_TOKEN", "1")
	s, _ := newSecurityTestServer(t)
	email := fmt.Sprintf("victim-%d@example.com", time.Now().UnixNano())

	rec := postJSON(t, s.handleClientRegister, "/api/client/auth/register", map[string]any{
		"email": email, "password": "attacker-password-1", "name": "Attacker",
	}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("register must be uniform 202, got %d body=%s", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("unverified registration must not issue a session")
	}
	// Attacker cannot log in before verification.
	rec = postJSON(t, s.handleClientLogin, "/api/client/auth/login", map[string]any{
		"email": email, "password": "attacker-password-1",
	}, nil)
	if rec.Code == http.StatusOK {
		t.Fatal("unverified account must not log in")
	}
	// Victim re-registers (uniform 202) and receives the token.
	rec = postJSON(t, s.handleClientRegister, "/api/client/auth/register", map[string]any{
		"email": email, "password": "victim-password-123", "name": "Victim",
	}, nil)
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	token, _ := resp["dev_verification_token"].(string)
	if token == "" {
		t.Fatalf("dev verification token expected, body=%s", rec.Body.String())
	}
	rec = postJSON(t, s.handleClientVerifyEmail, "/api/client/auth/verify-email", map[string]any{
		"token": token, "new_password": "victim-password-123",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify must succeed, got %d body=%s", rec.Code, rec.Body.String())
	}
	// Attacker password dead, victim password works.
	rec = postJSON(t, s.handleClientLogin, "/api/client/auth/login", map[string]any{
		"email": email, "password": "attacker-password-1",
	}, nil)
	if rec.Code == http.StatusOK {
		t.Fatal("attacker password must not work after victim verification")
	}
	rec = postJSON(t, s.handleClientLogin, "/api/client/auth/login", map[string]any{
		"email": email, "password": "victim-password-123",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("victim login must succeed, got %d body=%s", rec.Code, rec.Body.String())
	}
}

// P0-8: banned client's existing session is rejected.
func TestBannedSessionRejected(t *testing.T) {
	t.Setenv("LICENSE_DEV_EXPOSE_VERIFICATION_TOKEN", "1")
	s, lm := newSecurityTestServer(t)
	ctx := context.Background()
	email := fmt.Sprintf("banned-%d@example.com", time.Now().UnixNano())
	rec := postJSON(t, s.handleClientRegister, "/api/client/auth/register", map[string]any{
		"email": email, "password": "client-password-123",
	}, nil)
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	token, _ := resp["dev_verification_token"].(string)
	rec = postJSON(t, s.handleClientVerifyEmail, "/api/client/auth/verify-email", map[string]any{
		"token": token, "new_password": "client-password-123",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify: %d %s", rec.Code, rec.Body.String())
	}
	rec = postJSON(t, s.handleClientLogin, "/api/client/auth/login", map[string]any{
		"email": email, "password": "client-password-123",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	client, err := lm.GetClientByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lm.BanClient(ctx, client.ID, "abuse"); err != nil {
		t.Fatal(err)
	}
	s.revokeClientSessionsAndKeys(ctx, client.ID)
	req := httptest.NewRequest(http.MethodGet, "/api/client/profile", nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	profileRec := httptest.NewRecorder()
	s.handleClientProfile(profileRec, req)
	if profileRec.Code == http.StatusOK {
		t.Fatal("banned session must be rejected")
	}
}

// P0-5: XFF spoof ignored without trusted proxies.
func TestXFFSpoofIgnored(t *testing.T) {
	t.Setenv("LICENSE_TRUSTED_PROXIES", "")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.7:1234"
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	if got := clientIP(req); got != "203.0.113.7" {
		t.Fatalf("spoofed XFF must be ignored, got %s", got)
	}
}

// P0-6: empty-scope API key is denied.
func TestEmptyScopeKeyDenied(t *testing.T) {
	s, lm := newSecurityTestServer(t)
	ctx := context.Background()
	admin, err := lm.CreateAdminUser(ctx, fmt.Sprintf("empty-%d", time.Now().UnixNano()), "admin-password-123")
	if err != nil {
		t.Fatal(err)
	}
	// GenerateAPIKey now mints role-scoped keys by design; insert a
	// legacy empty-scope record directly to prove validation denies it.
	token := "legacy-empty-scope-secret-0123456789"
	if err := lm.Storage().SaveAPIKey(ctx, &APIKeyRecord{
		ID: "legacy-empty-scope", UserID: admin.ID, Hash: hashAPIKey(token),
		Prefix: "LEGACY", Scopes: nil, ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/licenses", nil)
	req.Header.Set("X-API-Key", token)
	rec := httptest.NewRecorder()
	if s.authorizeAdmin(rec, req) {
		t.Fatal("empty-scope key must be denied")
	}
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401/403, got %d", rec.Code)
	}
}

func TestReturnURLValidation(t *testing.T) {
	t.Setenv("LICENSE_SERVER_ALLOWED_ORIGINS", "https://app.example.com")
	if _, err := validateReturnURL("https://evil.example.com/phish"); err == nil {
		t.Fatal("open redirect must be rejected")
	}
	if _, err := validateReturnURL("//evil.example.com/phish"); err == nil {
		t.Fatal("protocol-relative redirect must be rejected")
	}
	if _, err := validateReturnURL("/billing/done"); err != nil {
		t.Fatalf("relative return URL must pass: %v", err)
	}
	if _, err := validateReturnURL("https://app.example.com/done"); err != nil {
		t.Fatalf("allowlisted return URL must pass: %v", err)
	}
}
