package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	email "github.com/oarkflow/licensing/pkg/email"
	"github.com/oarkflow/licensing/pkg/licensing"
)

func newTestWebServer(t *testing.T) *WebServer {
	t.Helper()
	lm, err := licensing.NewLicenseManager(licensing.NewInMemoryStorage())
	if err != nil {
		t.Fatalf("NewLicenseManager: %v", err)
	}
	ws, err := NewWebServer(lm)
	if err != nil {
		t.Fatalf("NewWebServer: %v", err)
	}
	return ws
}

func postWebJSON(handler http.HandlerFunc, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

// Setup creates the first superadmin without an out-of-band token and mints no API key.
func TestSetupCreatesFirstAdminWithoutToken(t *testing.T) {
	ws := newTestWebServer(t)
	body := map[string]any{"username": "root", "password": "setup-password-123"}

	// Weak passwords remain rejected.
	weak := map[string]any{"username": "root", "password": "short"}
	if rec := postWebJSON(ws.handleAPISetup, "/api/auth/setup", weak, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("weak setup password must be 400, got %d", rec.Code)
	}
	rec := postWebJSON(ws.handleAPISetup, "/api/auth/setup", body, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup with token must succeed, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"role":"superadmin"`) {
		t.Fatalf("first admin must be superadmin: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "api_key") {
		t.Fatal("setup must not mint/return an API key")
	}
	// Second setup refused.
	if rec := postWebJSON(ws.handleAPISetup, "/api/auth/setup", body, nil); rec.Code != http.StatusConflict {
		t.Fatalf("second setup must be 409, got %d", rec.Code)
	}
}

// P0-4: login lockout after repeated failures, including correct
// password during lock; unknown user gets generic failure.
func TestAdminLoginLockout(t *testing.T) {
	ws := newTestWebServer(t)
	username := fmt.Sprintf("lockme-%d", time.Now().UnixNano())
	if _, err := ws.lm.CreateAdminUser(t.Context(), username, "correct-password-123"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		rec := postWebJSON(ws.handleAPILogin, "/api/auth/login", map[string]any{
			"username": username, "password": "wrong-password",
		}, nil)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("failed login %d: got %d", i, rec.Code)
		}
	}
	rec := postWebJSON(ws.handleAPILogin, "/api/auth/login", map[string]any{
		"username": username, "password": "correct-password-123",
	}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("correct password during lockout must be 429, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("lockout response must carry Retry-After")
	}
	// Unknown user: generic 401 (no enumeration).
	rec = postWebJSON(ws.handleAPILogin, "/api/auth/login", map[string]any{
		"username": "no-such-user-xyz", "password": "whatever-password",
	}, nil)
	if rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "Invalid username or password") {
		t.Fatalf("unknown user must get generic 401, got %d body=%s", rec.Code, rec.Body.String())
	}
}

// Provider secrets never leave in DTOs.
func TestProviderResponseHidesSecrets(t *testing.T) {
	resp := newProviderResponse(&email.EmailProvider{
		ID: "p1", Name: "SMTP", Slug: "smtp", Type: email.ProviderTypeSMTP,
		Config: map[string]any{
			"host": "smtp.example.com", "password": "smtp-password-value",
			"api_key": "api-key-value",
		},
	})
	raw, _ := json.Marshal(resp)
	if strings.Contains(string(raw), "smtp-password-value") ||
		strings.Contains(string(raw), "api-key-value") {
		t.Fatalf("provider DTO leaked secret: %s", raw)
	}
	if !resp.HasPassword || !resp.HasAPIKey {
		t.Fatal("has_password/has_api_key indicators must be set")
	}
}
