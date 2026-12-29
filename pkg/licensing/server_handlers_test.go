package licensing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientRegisterLoginProfileFlow(t *testing.T) {
	// v0.2.0: registration creates an UNVERIFIED account (uniform 202,
	// no session); the mailbox token verifies and sets the password.
	t.Setenv("LICENSE_DEV_EXPOSE_VERIFICATION_TOKEN", "1")
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatalf("failed to create license manager: %v", err)
	}
	rl := NewRateLimiter(100, time.Minute)
	s, err := NewServer(lm, ":0", nil, rl, "", "", "", true)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	regReq := map[string]string{"email": "test@example.com", "username": "testuser", "password": "supersecure-123", "name": "Test"}
	body, _ := json.Marshal(regReq)
	req := httptest.NewRequest(http.MethodPost, "/api/client/auth/register", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.handleClientRegister(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202 unverified registration, got %d, body=%s", w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatalf("unverified registration must not set a session cookie")
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	token, _ := resp["dev_verification_token"].(string)
	if token == "" {
		t.Fatalf("dev verification token expected, body=%s", w.Body.String())
	}

	// Login before verification must fail.
	loginReq := map[string]string{"email": "test@example.com", "password": "supersecure-123"}
	bl, _ := json.Marshal(loginReq)
	reqPre := httptest.NewRequest(http.MethodPost, "/api/client/auth/login", bytes.NewReader(bl))
	wPre := httptest.NewRecorder()
	s.handleClientLogin(wPre, reqPre)
	if wPre.Code == http.StatusOK {
		t.Fatalf("unverified login must fail")
	}

	// Verify email (sets password as mailbox owner).
	verifyReq := map[string]string{"token": token, "new_password": "supersecure-123"}
	vb, _ := json.Marshal(verifyReq)
	reqV := httptest.NewRequest(http.MethodPost, "/api/client/auth/verify-email", bytes.NewReader(vb))
	wV := httptest.NewRecorder()
	s.handleClientVerifyEmail(wV, reqV)
	if wV.Code != http.StatusOK {
		t.Fatalf("verify failed: %d body=%s", wV.Code, wV.Body.String())
	}

	// Login now works.
	req4 := httptest.NewRequest(http.MethodPost, "/api/client/auth/login", bytes.NewReader(bl))
	w4 := httptest.NewRecorder()
	s.handleClientLogin(w4, req4)
	if w4.Code != http.StatusOK {
		t.Fatalf("expected login 200, got %d, body=%s", w4.Code, w4.Body.String())
	}
	cookie := w4.Result().Cookies()
	if len(cookie) == 0 {
		t.Fatalf("expected cookie to be set on login")
	}

	// Profile with cookie.
	req2 := httptest.NewRequest(http.MethodGet, "/api/client/profile", nil)
	for _, c := range cookie {
		req2.AddCookie(c)
	}
	w2 := httptest.NewRecorder()
	s.handleClientProfile(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected profile 200, got %d, body=%s", w2.Code, w2.Body.String())
	}

	// Refresh token flow.
	var resp4 map[string]interface{}
	if err := json.Unmarshal(w4.Body.Bytes(), &resp4); err != nil {
		t.Fatalf("failed to decode login response: %v", err)
	}
	session := resp4["session"].(map[string]interface{})
	refresh := session["refresh_token"].(string)
	if refresh == "" {
		t.Fatalf("expected refresh token in session")
	}
	refreshReq := map[string]string{"refresh_token": refresh}
	rb, _ := json.Marshal(refreshReq)
	req5 := httptest.NewRequest(http.MethodPost, "/api/client/auth/refresh", bytes.NewReader(rb))
	w5 := httptest.NewRecorder()
	s.handleClientRefresh(w5, req5)
	if w5.Code != http.StatusOK {
		t.Fatalf("expected refresh 200, got %d, body=%s", w5.Code, w5.Body.String())
	}

	// Logout with the refreshed session cookie (refresh rotates and
	// revokes the pre-refresh session).
	req3 := httptest.NewRequest(http.MethodPost, "/api/client/auth/logout", nil)
	req3.Header.Set("Origin", "http://example.com")
	for _, c := range w5.Result().Cookies() {
		req3.AddCookie(c)
	}
	w3 := httptest.NewRecorder()
	s.handleClientLogout(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("expected logout 200, got %d, body=%s", w3.Code, w3.Body.String())
	}
}

func TestOfflineTokenGenerateValidateFlow(t *testing.T) {
	storage := NewInMemoryStorage()
	// Create manager and server
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatalf("NewLicenseManager failed: %v", err)
	}
	rl := NewRateLimiter(100, time.Minute)
	s, err := NewServer(lm, ":0", nil, rl, "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx := context.Background()
	// create product
	product := &Product{ID: "prod-1", Name: "P1", Slug: "p1", CreatedAt: time.Now(), UpdatedAt: time.Now()}
	if err := lm.Storage().SaveProduct(ctx, product); err != nil {
		t.Fatalf("failed to save product: %v", err)
	}
	// create plan
	plan := &Plan{ID: "plan-1", ProductID: product.ID, Name: "Plan1", Slug: "p1-basic", BillingCycle: "yearly", IsActive: true, CreatedAt: time.Now(), UpdatedAt: time.Now(), DurationDays: 365}
	if err := lm.Storage().SavePlan(ctx, plan); err != nil {
		t.Fatalf("failed to save plan: %v", err)
	}
	// create client
	client, err := lm.CreateClientWithPassword(ctx, "offline@example.com", "pw12345", "", "Offline", "Corp")
	if err != nil {
		t.Fatalf("CreateClientWithPassword failed: %v", err)
	}
	// generate license
	mode, interval := lm.DefaultCheckPolicy()
	license, err := lm.GenerateLicenseWithOptions(ctx, client.ID, 365*24*time.Hour, 2, plan.Slug, mode, interval, &GenerateLicenseOptions{ProductID: product.ID, PlanID: plan.ID})
	if err != nil {
		t.Fatalf("GenerateLicenseWithOptions failed: %v", err)
	}
	// add device to license
	fp := "device-1234567890abcd"
	license.Devices = map[string]*LicenseDevice{fp: {Fingerprint: fp, ActivatedAt: time.Now(), LastSeenAt: time.Now()}}
	if err := lm.storage.UpdateLicense(ctx, license); err != nil {
		t.Fatalf("failed to update license: %v", err)
	}

	// v0.2.0: offline issuance requires an active signing key and
	// returns a signed bundle; there is no unsigned issuance.
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveSigningKey(ctx, &SigningKey{ID: "offline-key-1", Name: "offline", PublicKey: pub, PrivateKey: priv, IsActive: true, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := storage.SetActiveSigningKey(ctx, "offline-key-1"); err != nil {
		t.Fatal(err)
	}

	// Create admin user and API key
	admin, err := lm.CreateAdminUser(ctx, "admin", "adminpass12345")
	if err != nil {
		t.Fatalf("CreateAdminUser failed: %v", err)
	}
	token, _, err := lm.GenerateAPIKeyWithOptions(ctx, admin.ID, APIKeyOptions{Scopes: []string{"admin:*"}, ExpiresAt: time.Now().Add(24 * time.Hour)})
	if err != nil {
		t.Fatalf("GenerateAPIKey failed: %v", err)
	}

	// Generate offline token via handler
	reqBody := map[string]any{"license_key": license.LicenseKey, "device_fingerprint": fp, "max_uses": 2, "validity_days": 7}
	b, _ := json.Marshal(reqBody)
	req := httptest.NewRequest(http.MethodPost, "/api/licenses/offline-token", bytes.NewReader(b))
	req.Header.Set("X-API-Key", token)
	w := httptest.NewRecorder()
	s.handleGenerateOfflineToken(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 for generate offline token, got %d, body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		OfflineValidationToken
		SignedBundle json.RawMessage `json:"signed_bundle"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal offline token: %v", err)
	}
	if len(resp.SignedBundle) == 0 {
		t.Fatalf("expected signed_bundle in issuance response, body=%s", w.Body.String())
	}
	// The stored token identifier is a hash, never a usable credential.
	if len(resp.Token) < 7 || resp.Token[:7] != "sha256:" {
		t.Fatalf("expected hashed token identifier, got %q", resp.Token)
	}

	// Bare token identifiers must be rejected.
	bareReq := map[string]string{"offline_token": resp.Token, "device_fingerprint": fp}
	bb, _ := json.Marshal(bareReq)
	reqBare := httptest.NewRequest(http.MethodPost, "/api/licenses/offline-validate", bytes.NewReader(bb))
	wBare := httptest.NewRecorder()
	s.handleValidateOfflineToken(wBare, reqBare)
	if wBare.Code == http.StatusOK {
		t.Fatalf("bare token validation must fail, body=%s", wBare.Body.String())
	}

	// Validate the signed bundle via handler. The bundle may be a JSON
	// object or a string; pass its exact form as offline_token.
	var bundleStr string
	if err := json.Unmarshal(resp.SignedBundle, &bundleStr); err != nil {
		bundleStr = string(resp.SignedBundle)
	}
	vreq := map[string]string{"offline_token": bundleStr, "device_fingerprint": fp}
	vb, _ := json.Marshal(vreq)
	req2 := httptest.NewRequest(http.MethodPost, "/api/licenses/offline-validate", bytes.NewReader(vb))
	req2.Header.Set("X-API-Key", token)
	w2 := httptest.NewRecorder()
	s.handleValidateOfflineToken(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 for validate offline token, got %d, body=%s", w2.Code, w2.Body.String())
	}
	var vresp map[string]interface{}
	if err := json.Unmarshal(w2.Body.Bytes(), &vresp); err != nil {
		t.Fatalf("failed to unmarshal validate response: %v", err)
	}
	if vresp["success"] != true {
		t.Fatalf("validate did not report success: %v", vresp)
	}
}

func TestClientAPIKeysCRUD(t *testing.T) {
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatalf("NewLicenseManager failed: %v", err)
	}
	rl := NewRateLimiter(100, time.Minute)
	s, err := NewServer(lm, ":0", nil, rl, "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	// Create client and register
	ctx := context.Background()
	client, err := lm.CreateClientWithPassword(ctx, "client1@example.com", "pw12345", "", "C1", "Co")
	if err != nil {
		t.Fatalf("CreateClientWithPassword failed: %v", err)
	}

	// Login to get session cookie
	loginReq := map[string]string{"email": client.Email, "password": "pw12345"}
	bl, _ := json.Marshal(loginReq)
	req := httptest.NewRequest(http.MethodPost, "/api/client/auth/login", bytes.NewReader(bl))
	w := httptest.NewRecorder()
	s.handleClientLogin(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected login 200, got %d, body=%s", w.Code, w.Body.String())
	}
	cookie := w.Result().Cookies()
	if len(cookie) == 0 {
		t.Fatalf("expected cookie to be set on client login")
	}

	// Create API key via client endpoint
	req2 := httptest.NewRequest(http.MethodPost, "/api/client/keys", nil)
	req2.Header.Set("Origin", "http://example.com")
	for _, c := range cookie {
		req2.AddCookie(c)
	}
	w2 := httptest.NewRecorder()
	s.handleClientKeys(w2, req2)
	if w2.Code != http.StatusCreated {
		t.Fatalf("expected 201 created on client key creation, got %d: %s", w2.Code, w2.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w2.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode create response: %v", err)
	}
	token := resp["token"].(string)
	if token == "" {
		t.Fatalf("expected token returned from create")
	}

	// List keys
	req3 := httptest.NewRequest(http.MethodGet, "/api/client/keys", nil)
	for _, c := range cookie {
		req3.AddCookie(c)
	}
	w3 := httptest.NewRecorder()
	s.handleClientKeys(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("expected 200 on list client keys, got %d: %s", w3.Code, w3.Body.String())
	}
	var listResp []map[string]interface{}
	if err := json.Unmarshal(w3.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("failed to decode list response: %v", err)
	}
	if len(listResp) == 0 {
		t.Fatalf("expected non-empty key list")
	}
	keyID := listResp[0]["id"].(string)

	// Delete key
	req4 := httptest.NewRequest(http.MethodDelete, "/api/client/keys/"+keyID, nil)
	req4.Header.Set("Origin", "http://example.com")
	for _, c := range cookie {
		req4.AddCookie(c)
	}
	w4 := httptest.NewRecorder()
	s.handleClientKeys(w4, req4)
	if w4.Code != http.StatusOK {
		t.Fatalf("expected 200 ok on delete, got %d: %s", w4.Code, w4.Body.String())
	}
}

func TestClientAPIKeyAuthorizationHeader(t *testing.T) {
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatalf("NewLicenseManager failed: %v", err)
	}
	rl := NewRateLimiter(100, time.Minute)
	s, err := NewServer(lm, ":0", nil, rl, "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	// Create client
	ctx := context.Background()
	client, err := lm.CreateClientWithPassword(ctx, "client2@example.com", "pw12345", "client2", "C2", "Co")
	if err != nil {
		t.Fatalf("CreateClientWithPassword failed: %v", err)
	}

	// Generate API key for client via LM directly
	token, _, err := lm.GenerateClientAPIKey(ctx, client.ID)
	if err != nil {
		t.Fatalf("GenerateClientAPIKey failed: %v", err)
	}

	// Call profile endpoint using Authorization Bearer header with API key
	req := httptest.NewRequest(http.MethodGet, "/api/client/profile", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.handleClientProfile(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected profile 200 with Authorization API key, got %d, body=%s", w.Code, w.Body.String())
	}
}

func TestClientEndpointLoginPath(t *testing.T) {
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatalf("NewLicenseManager failed: %v", err)
	}
	rl := NewRateLimiter(100, time.Minute)
	s, err := NewServer(lm, ":0", nil, rl, "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	// Create client
	ctx := context.Background()
	client, err := lm.CreateClientWithPassword(ctx, "client3@example.com", "pw12345", "client3", "C3", "Co")
	if err != nil {
		t.Fatalf("CreateClientWithPassword failed: %v", err)
	}

	// POST /client/login using username/password
	loginReq := map[string]string{"username": client.Username, "password": "pw12345"}
	bl, _ := json.Marshal(loginReq)
	req := httptest.NewRequest(http.MethodPost, "/client/login", bytes.NewReader(bl))
	w := httptest.NewRecorder()
	s.handleClientLogin(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected login 200 on /client/login, got %d: %s", w.Code, w.Body.String())
	}
}

func TestAdminAuthorizationWithBearerToken(t *testing.T) {
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatalf("NewLicenseManager failed: %v", err)
	}
	rl := NewRateLimiter(100, time.Minute)
	s, err := NewServer(lm, ":0", nil, rl, "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx := context.Background()
	admin, err := lm.CreateAdminUser(ctx, "adminx", "password12345")
	if err != nil {
		t.Fatalf("CreateAdminUser failed: %v", err)
	}
	token, _, err := lm.GenerateAPIKeyWithOptions(ctx, admin.ID, APIKeyOptions{Scopes: []string{"admin:*"}, ExpiresAt: time.Now().Add(24 * time.Hour)})
	if err != nil {
		t.Fatalf("GenerateAPIKey failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/clients", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	s.handleClients(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/clients with Authorization bearer token, got %d, body=%s", w.Code, w.Body.String())
	}
}

func TestAdminAPIKeyScopesAreEnforced(t *testing.T) {
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatalf("NewLicenseManager failed: %v", err)
	}
	s, err := NewServer(lm, ":0", nil, NewRateLimiter(100, time.Minute), "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx := context.Background()
	admin, err := lm.CreateAdminUser(ctx, "scoped-admin", "password12345")
	if err != nil {
		t.Fatalf("CreateAdminUser failed: %v", err)
	}
	token, _, err := lm.GenerateAPIKeyWithOptions(ctx, admin.ID, APIKeyOptions{Scopes: []string{"licenses:read"}})
	if err != nil {
		t.Fatalf("GenerateAPIKeyWithOptions failed: %v", err)
	}

	allowed := httptest.NewRequest(http.MethodGet, "/api/licenses", nil)
	allowed.Header.Set("Authorization", "Bearer "+token)
	allowedRecorder := httptest.NewRecorder()
	s.handleLicenses(allowedRecorder, allowed)
	if allowedRecorder.Code != http.StatusOK {
		t.Fatalf("expected licenses:read key to read licenses, got %d: %s", allowedRecorder.Code, allowedRecorder.Body.String())
	}

	denied := httptest.NewRequest(http.MethodGet, "/api/clients", nil)
	denied.Header.Set("Authorization", "Bearer "+token)
	deniedRecorder := httptest.NewRecorder()
	s.handleClients(deniedRecorder, denied)
	if deniedRecorder.Code != http.StatusForbidden {
		t.Fatalf("expected licenses:read key to be denied (403) on clients, got %d: %s", deniedRecorder.Code, deniedRecorder.Body.String())
	}
}

func TestLicenseUpgradeAPIWithScopedAPIKey(t *testing.T) {
	f := newUpgradeFixture(t)
	s, err := NewServer(f.lm, ":0", nil, NewRateLimiter(100, time.Minute), "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	admin, err := f.lm.CreateAdminUser(f.ctx, "upgrade-admin", "password12345")
	if err != nil {
		t.Fatalf("CreateAdminUser failed: %v", err)
	}
	writeToken, _, err := f.lm.GenerateAPIKeyWithOptions(f.ctx, admin.ID, APIKeyOptions{Scopes: []string{"licenses:write"}})
	if err != nil {
		t.Fatalf("GenerateAPIKeyWithOptions write failed: %v", err)
	}
	readToken, _, err := f.lm.GenerateAPIKeyWithOptions(f.ctx, admin.ID, APIKeyOptions{Scopes: []string{"licenses:read"}})
	if err != nil {
		t.Fatalf("GenerateAPIKeyWithOptions read failed: %v", err)
	}
	license := f.issueBasicLicense(t, false)

	body, _ := json.Marshal(map[string]any{"product_id": f.product.ID, "plan_id": f.pro.ID})
	denied := httptest.NewRequest(http.MethodPost, "/api/licenses/"+license.ID+"/upgrade", bytes.NewReader(body))
	denied.Header.Set("Authorization", "Bearer "+readToken)
	deniedRecorder := httptest.NewRecorder()
	s.handleLicenseActions(deniedRecorder, denied)
	if deniedRecorder.Code != http.StatusForbidden {
		t.Fatalf("expected read-only key to be denied (403), got %d: %s", deniedRecorder.Code, deniedRecorder.Body.String())
	}

	body, _ = json.Marshal(map[string]any{"product_id": f.product.ID, "plan_id": f.pro.ID, "max_devices": 5})
	req := httptest.NewRequest(http.MethodPost, "/api/licenses/"+license.ID+"/upgrade", bytes.NewReader(body))
	req.Header.Set("X-API-Key", writeToken)
	rec := httptest.NewRecorder()
	s.handleLicenseActions(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected license upgrade 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Success    bool     `json:"success"`
		OldLicense *License `json:"old_license"`
		License    *License `json:"license"`
		Plan       *Plan    `json:"plan"`
		Product    *Product `json:"product"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response failed: %v", err)
	}
	if !resp.Success || resp.License == nil || resp.License.PlanID != f.pro.ID || resp.OldLicense == nil || !resp.OldLicense.IsRevoked {
		t.Fatalf("unexpected upgrade response: %+v", resp)
	}
}

func TestSubscriptionUpgradeAPIUpdatesSubscriptionAndLicense(t *testing.T) {
	f := newUpgradeFixture(t)
	s, err := NewServer(f.lm, ":0", nil, NewRateLimiter(100, time.Minute), "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	admin, err := f.lm.CreateAdminUser(f.ctx, "sub-upgrade-admin", "password12345")
	if err != nil {
		t.Fatalf("CreateAdminUser failed: %v", err)
	}
	token, _, err := f.lm.GenerateAPIKeyWithOptions(f.ctx, admin.ID, APIKeyOptions{Scopes: []string{"subscriptions:write"}})
	if err != nil {
		t.Fatalf("GenerateAPIKeyWithOptions failed: %v", err)
	}
	license := f.issueBasicLicense(t, false)
	sub := &Subscription{
		ID:           "sub-api-upgrade",
		ClientID:     f.client.ID,
		ProductID:    f.product.ID,
		PlanID:       f.basic.ID,
		LicenseID:    license.ID,
		Status:       SubscriptionStatusActive,
		StartDate:    license.IssuedAt,
		EndDate:      license.ExpiresAt,
		BillingCycle: f.basic.BillingCycle,
	}
	if err := f.storage.SaveSubscription(f.ctx, sub); err != nil {
		t.Fatalf("SaveSubscription failed: %v", err)
	}

	body, _ := json.Marshal(map[string]any{"product_id": f.product.ID, "plan_id": f.pro.ID})
	req := httptest.NewRequest(http.MethodPost, "/api/subscriptions/"+sub.ID+"/upgrade", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.handleSubscriptionActions(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected subscription upgrade 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Success      bool          `json:"success"`
		License      *License      `json:"license"`
		Subscription *Subscription `json:"subscription"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response failed: %v", err)
	}
	if !resp.Success || resp.License == nil || resp.Subscription == nil {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if resp.Subscription.LicenseID != resp.License.ID || resp.Subscription.PlanID != f.pro.ID || resp.Subscription.BillingCycle != f.pro.BillingCycle {
		t.Fatalf("subscription not updated with upgraded license: %+v", resp.Subscription)
	}
}

func TestSubscriptionLifecycleAdminAPI(t *testing.T) {
	f := newUpgradeFixture(t)
	s, err := NewServer(f.lm, ":0", nil, NewRateLimiter(100, time.Minute), "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	admin, err := f.lm.CreateAdminUser(f.ctx, "sub-lifecycle-admin", "password12345")
	if err != nil {
		t.Fatalf("CreateAdminUser failed: %v", err)
	}
	token, _, err := f.lm.GenerateAPIKeyWithOptions(f.ctx, admin.ID, APIKeyOptions{Scopes: []string{"subscriptions:read", "subscriptions:write"}})
	if err != nil {
		t.Fatalf("GenerateAPIKeyWithOptions failed: %v", err)
	}
	license := f.issueBasicLicense(t, false)
	sub := &Subscription{
		ID:           "sub-api-lifecycle",
		ClientID:     f.client.ID,
		ProductID:    f.product.ID,
		PlanID:       f.basic.ID,
		LicenseID:    license.ID,
		Status:       SubscriptionStatusActive,
		StartDate:    license.IssuedAt,
		EndDate:      license.ExpiresAt,
		BillingCycle: f.basic.BillingCycle,
		AutoRenew:    true,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
	if err := f.storage.SaveSubscription(f.ctx, sub); err != nil {
		t.Fatalf("SaveSubscription failed: %v", err)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/api/subscriptions/"+sub.ID, nil)
	getReq.Header.Set("Authorization", "Bearer "+token)
	getRec := httptest.NewRecorder()
	s.handleSubscriptionActions(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected subscription detail 200, got %d: %s", getRec.Code, getRec.Body.String())
	}

	cancelBody, _ := json.Marshal(map[string]any{"reason": "customer requested", "at_period_end": false})
	cancelReq := httptest.NewRequest(http.MethodPost, "/api/subscriptions/"+sub.ID+"/cancel", bytes.NewReader(cancelBody))
	cancelReq.Header.Set("Authorization", "Bearer "+token)
	cancelRec := httptest.NewRecorder()
	s.handleSubscriptionActions(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("expected cancel 200, got %d: %s", cancelRec.Code, cancelRec.Body.String())
	}
	var cancelled Subscription
	if err := json.Unmarshal(cancelRec.Body.Bytes(), &cancelled); err != nil {
		t.Fatalf("decode cancel response failed: %v", err)
	}
	if cancelled.Status != SubscriptionStatusCancelled || cancelled.CancelReason != "customer requested" {
		t.Fatalf("unexpected cancelled subscription: %+v", cancelled)
	}

	// v0.2.0: a cancelled subscription cannot resume without a paid
	// invoice for the current period.
	earlyResume := httptest.NewRequest(http.MethodPost, "/api/subscriptions/"+sub.ID+"/resume", nil)
	earlyResume.Header.Set("Authorization", "Bearer "+token)
	earlyRec := httptest.NewRecorder()
	s.handleSubscriptionActions(earlyRec, earlyResume)
	if earlyRec.Code != http.StatusBadRequest {
		t.Fatalf("expected resume without paid invoice to be refused (400), got %d: %s", earlyRec.Code, earlyRec.Body.String())
	}
	now := time.Now()
	if err := f.storage.SaveBillingInvoice(f.ctx, &BillingInvoice{
		ID: "inv-resume", SubscriptionID: sub.ID, ClientID: f.client.ID, ProductID: f.product.ID, PlanID: f.basic.ID,
		Status: InvoiceStatusPaid, Currency: "USD", TotalAmount: 1000,
		PeriodStart: sub.StartDate, PeriodEnd: sub.EndDate, DueAt: now, PaidAt: now,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("SaveBillingInvoice failed: %v", err)
	}

	resumeReq := httptest.NewRequest(http.MethodPost, "/api/subscriptions/"+sub.ID+"/resume", nil)
	resumeReq.Header.Set("Authorization", "Bearer "+token)
	resumeRec := httptest.NewRecorder()
	s.handleSubscriptionActions(resumeRec, resumeReq)
	if resumeRec.Code != http.StatusOK {
		t.Fatalf("expected resume 200, got %d: %s", resumeRec.Code, resumeRec.Body.String())
	}
	var resumed Subscription
	if err := json.Unmarshal(resumeRec.Body.Bytes(), &resumed); err != nil {
		t.Fatalf("decode resume response failed: %v", err)
	}
	if resumed.Status != SubscriptionStatusActive || !resumed.CancelledAt.IsZero() || resumed.CancelReason != "" {
		t.Fatalf("unexpected resumed subscription: %+v", resumed)
	}

	notifyBody, _ := json.Marshal(map[string]any{"kind": "renewal_reminder"})
	notifyReq := httptest.NewRequest(http.MethodPost, "/api/subscriptions/"+sub.ID+"/notify", bytes.NewReader(notifyBody))
	notifyReq.Header.Set("Authorization", "Bearer "+token)
	notifyRec := httptest.NewRecorder()
	s.handleSubscriptionActions(notifyRec, notifyReq)
	if notifyRec.Code != http.StatusAccepted {
		t.Fatalf("expected notify 202, got %d: %s", notifyRec.Code, notifyRec.Body.String())
	}
	var queued struct {
		ID       string            `json:"id"`
		To       string            `json:"to"`
		Subject  string            `json:"subject"`
		Metadata map[string]string `json:"metadata"`
	}
	if err := json.Unmarshal(notifyRec.Body.Bytes(), &queued); err != nil {
		t.Fatalf("decode notify response failed: %v", err)
	}
	if queued.ID == "" || queued.To != f.client.Email || queued.Metadata["subscription_id"] != sub.ID || queued.Metadata["kind"] != "renewal_reminder" {
		t.Fatalf("unexpected queued notification: %+v", queued)
	}
}

func TestAdminAPIKeyExpiryIPAndOriginRestrictions(t *testing.T) {
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatalf("NewLicenseManager failed: %v", err)
	}
	s, err := NewServer(lm, ":0", nil, NewRateLimiter(100, time.Minute), "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx := context.Background()
	admin, err := lm.CreateAdminUser(ctx, "restricted-admin", "password12345")
	if err != nil {
		t.Fatalf("CreateAdminUser failed: %v", err)
	}
	// Minting an already-expired key is rejected in 0.2.0; mint valid
	// then age the stored record to simulate expiry.
	expired, expiredRecord, err := lm.GenerateAPIKeyWithOptions(ctx, admin.ID, APIKeyOptions{
		Scopes:    []string{"clients:read"},
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("Generate key failed: %v", err)
	}
	expiredRecord.ExpiresAt = time.Now().Add(-time.Hour)
	if err := lm.Storage().UpdateAPIKey(ctx, expiredRecord); err != nil {
		t.Fatalf("age key record: %v", err)
	}
	expiredReq := httptest.NewRequest(http.MethodGet, "/api/clients", nil)
	expiredReq.Header.Set("Authorization", "Bearer "+expired)
	expiredRecorder := httptest.NewRecorder()
	s.handleClients(expiredRecorder, expiredReq)
	if expiredRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("expected expired key denied, got %d", expiredRecorder.Code)
	}

	restricted, _, err := lm.GenerateAPIKeyWithOptions(ctx, admin.ID, APIKeyOptions{
		Scopes:         []string{"clients:read"},
		AllowedIPs:     []string{"203.0.113.0/24"},
		AllowedOrigins: []string{"https://admin.example.com"},
	})
	if err != nil {
		t.Fatalf("Generate restricted key failed: %v", err)
	}
	wrongIP := httptest.NewRequest(http.MethodGet, "/api/clients", nil)
	wrongIP.RemoteAddr = "198.51.100.7:12345"
	wrongIP.Header.Set("Authorization", "Bearer "+restricted)
	wrongIP.Header.Set("Origin", "https://admin.example.com")
	wrongIPRecorder := httptest.NewRecorder()
	s.handleClients(wrongIPRecorder, wrongIP)
	if wrongIPRecorder.Code != http.StatusForbidden {
		t.Fatalf("expected wrong IP denied (403), got %d", wrongIPRecorder.Code)
	}

	wrongOrigin := httptest.NewRequest(http.MethodGet, "/api/clients", nil)
	wrongOrigin.RemoteAddr = "203.0.113.7:12345"
	wrongOrigin.Header.Set("Authorization", "Bearer "+restricted)
	wrongOrigin.Header.Set("Origin", "https://evil.example.com")
	wrongOriginRecorder := httptest.NewRecorder()
	s.handleClients(wrongOriginRecorder, wrongOrigin)
	if wrongOriginRecorder.Code != http.StatusForbidden {
		t.Fatalf("expected wrong origin denied (403), got %d", wrongOriginRecorder.Code)
	}

	allowed := httptest.NewRequest(http.MethodGet, "/api/clients", nil)
	allowed.RemoteAddr = "203.0.113.7:12345"
	allowed.Header.Set("Authorization", "Bearer "+restricted)
	allowed.Header.Set("Origin", "https://admin.example.com")
	allowedRecorder := httptest.NewRecorder()
	s.handleClients(allowedRecorder, allowed)
	if allowedRecorder.Code != http.StatusOK {
		t.Fatalf("expected matching IP/origin allowed, got %d: %s", allowedRecorder.Code, allowedRecorder.Body.String())
	}
}

func TestAdminDeviceLifecycleHandlers(t *testing.T) {
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatalf("NewLicenseManager failed: %v", err)
	}
	rl := NewRateLimiter(100, time.Minute)
	s, err := NewServer(lm, ":0", nil, rl, "", "", "", true)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ctx := context.Background()
	admin, err := lm.CreateAdminUser(ctx, "deviceadmin", "password12345")
	if err != nil {
		t.Fatalf("CreateAdminUser failed: %v", err)
	}
	apiKey, _, err := lm.GenerateAPIKeyWithOptions(ctx, admin.ID, APIKeyOptions{Scopes: []string{"admin:*"}, ExpiresAt: time.Now().Add(24 * time.Hour)})
	if err != nil {
		t.Fatalf("GenerateAPIKey failed: %v", err)
	}
	client, err := lm.CreateClient(ctx, "device-handler@example.com")
	if err != nil {
		t.Fatalf("CreateClient failed: %v", err)
	}
	license, err := lm.GenerateLicense(ctx, client.ID, 24*time.Hour, 1, "pro", LicenseCheckModeEachRun, 0)
	if err != nil {
		t.Fatalf("GenerateLicense failed: %v", err)
	}
	const fp = "handlerdevice0001"
	license.Devices = map[string]*LicenseDevice{
		fp: {Fingerprint: fp, ActivatedAt: time.Now(), LastSeenAt: time.Now(), Status: DeviceStatusTrusted, TransportKey: []byte("12345678901234567890123456789012")},
	}
	if err := lm.storage.UpdateLicense(ctx, license); err != nil {
		t.Fatalf("UpdateLicense failed: %v", err)
	}

	revokeBody, _ := json.Marshal(map[string]string{"reason": "handler test"})
	req := httptest.NewRequest(http.MethodPost, "/api/licenses/"+license.ID+"/devices/"+fp+"/revoke", bytes.NewReader(revokeBody))
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()
	s.handleLicenseActions(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected revoke 200, got %d body=%s", w.Code, w.Body.String())
	}
	updated, err := lm.storage.GetLicense(ctx, license.ID)
	if err != nil {
		t.Fatalf("GetLicense failed: %v", err)
	}
	if got := updated.Devices[fp].Status; got != DeviceStatusRevoked {
		t.Fatalf("expected revoked device, got %s", got)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/licenses/"+license.ID+"/devices/"+fp+"/reinstate", nil)
	req.Header.Set("X-API-Key", apiKey)
	w = httptest.NewRecorder()
	s.handleLicenseActions(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected reinstate 200, got %d body=%s", w.Code, w.Body.String())
	}

	reqBody, _ := json.Marshal(map[string]int{"ttl_hours": 1})
	req = httptest.NewRequest(http.MethodPost, "/api/licenses/"+license.ID+"/devices/"+fp+"/replacement-token", bytes.NewReader(reqBody))
	req.Header.Set("X-API-Key", apiKey)
	w = httptest.NewRecorder()
	s.handleLicenseActions(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected replacement-token 200, got %d body=%s", w.Code, w.Body.String())
	}
	var tokenResp struct {
		Token       string                  `json:"token"`
		TokenRecord *DeviceReplacementToken `json:"token_record"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tokenResp); err != nil {
		t.Fatalf("decode token response failed: %v", err)
	}
	if tokenResp.Token == "" || tokenResp.TokenRecord == nil || tokenResp.TokenRecord.OldFingerprint != fp {
		t.Fatalf("unexpected token response: %+v", tokenResp)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/licenses/"+license.ID+"/device-replacement-tokens", nil)
	req.Header.Set("X-API-Key", apiKey)
	w = httptest.NewRecorder()
	s.handleLicenseActions(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected replacement-token list 200, got %d body=%s", w.Code, w.Body.String())
	}
	var tokens []*DeviceReplacementToken
	if err := json.Unmarshal(w.Body.Bytes(), &tokens); err != nil {
		t.Fatalf("decode token list failed: %v", err)
	}
	if len(tokens) != 1 || tokens[0].ID != tokenResp.TokenRecord.ID {
		t.Fatalf("unexpected token list: %+v", tokens)
	}
}
