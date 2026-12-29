package web

// Cross-instance admin session validation + shared lockout + OIDC
// callback landing. Two WebServers on two SQLite handles sharing one
// file = multi-process-on-one-host.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/licensing/pkg/licensing"
)

func twoWebServers(t *testing.T) (a, b *WebServer) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "web-shared.db")
	makeWS := func() *WebServer {
		storage, err := licensing.NewSQLiteStorage(path)
		if err != nil {
			t.Fatalf("open storage: %v", err)
		}
		t.Cleanup(func() { _ = storage.Close() })
		lm, err := licensing.NewLicenseManager(storage)
		if err != nil {
			t.Fatalf("license manager: %v", err)
		}
		ws, err := NewWebServer(lm)
		if err != nil {
			t.Fatalf("web server: %v", err)
		}
		return ws
	}
	return makeWS(), makeWS()
}

func TestAdminSessionCrossInstanceRevocation(t *testing.T) {
	a, b := twoWebServers(t)
	user, err := a.lm.CreateAdminUser(context.Background(), "shared-admin", "correct-password-123")
	if err != nil {
		t.Fatal(err)
	}
	session := a.CreateSessionWithAuth(user.ID, user.Username, []string{"password", "totp"}, true)

	// B restores the session from storage with its MFA state intact.
	restored := b.GetSession(session.ID)
	if restored == nil {
		t.Fatal("session created on A must validate on B")
	}
	if !restored.MFAVerified || len(restored.AuthMethods) != 2 {
		t.Fatalf("MFA state must persist across instances: %+v", restored)
	}

	// Revoke on B. A may serve its cache for at most
	// sessionRevalidateTTL (documented bound), then must reject.
	b.DeleteSession(session.ID)
	if got := a.GetSession(session.ID); got == nil {
		t.Fatal("within the revalidate TTL the cache may still answer")
	}
	a.sessionsMu.Lock()
	a.sessions[session.ID].validatedAt = time.Now().Add(-sessionRevalidateTTL - time.Second)
	a.sessionsMu.Unlock()
	if got := a.GetSession(session.ID); got != nil {
		t.Fatal("revocation by B must be visible on A after the cache TTL")
	}
}

// A stored session without MFA verification for an MFA-enabled
// account (pre-v3 row shape) is invalidated fail-closed on restore.
func TestRestoredUnverifiedSessionInvalidatedForMFAAccount(t *testing.T) {
	a, b := twoWebServers(t)
	ctx := context.Background()
	user, err := a.lm.CreateAdminUser(ctx, "mfa-admin", "correct-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.lm.Auth().Store().SaveAdminMFA(ctx, &licensing.AdminMFA{
		UserID: user.ID, SecretEncrypted: "enc:v1:test", Algorithm: "SHA1",
		Enabled: true, LastCounter: -1, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	// Password-only session persisted directly (as a pre-v3 row would
	// look: mfa_verified defaults to 0).
	rawID := strings.Repeat("ab", 32)
	storage := a.lm.Storage().(*licensing.SQLiteStorage)
	if err := storage.SaveSession(ctx, &licensing.AdminSession{
		ID: rawID, UserID: user.ID, Username: user.Username,
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if got := b.GetSession(rawID); got != nil {
		t.Fatal("unverified restored session for MFA account must be invalidated")
	}
	if _, err := storage.GetSession(ctx, rawID); err == nil {
		t.Fatal("invalidated session must be deleted from storage")
	}
}

func TestAdminLoginLockoutSharedCrossInstance(t *testing.T) {
	a, b := twoWebServers(t)
	username := "lock-shared-admin"
	if _, err := a.lm.CreateAdminUser(context.Background(), username, "correct-password-123"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < licensing.LoginGuardMaxFailures; i++ {
		rec := postWebJSON(a.handleAPILogin, "/api/auth/login",
			map[string]any{"username": username, "password": "wrong-password"}, nil)
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("failed login %d on A: %d", i, rec.Code)
		}
	}
	rec := postWebJSON(b.handleAPILogin, "/api/auth/login",
		map[string]any{"username": username, "password": "correct-password-123"}, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("lockout created on A must apply on B, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestOIDCCallbackLandingRedirects(t *testing.T) {
	ws := newTestWebServer(t)
	t.Setenv("LICENSE_OIDC_ISSUER", "https://issuer.example.com")
	t.Setenv("LICENSE_OIDC_CLIENT_ID", "client-id")
	t.Setenv("LICENSE_OIDC_CLIENT_SECRET", "client-secret")
	t.Setenv("LICENSE_OIDC_REDIRECT_URL", "https://licensing.example.com/api/auth/oidc/callback")

	// Browser navigation (Accept: text/html) lands on the SPA login
	// route with a generic flag — no JSON dead-end, no error detail.
	req := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?error=access_denied", nil)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	rec := httptest.NewRecorder()
	ws.handleOIDCCallback(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login?oidc_error=1" {
		t.Fatalf("browser callback failure must redirect to /login?oidc_error=1, got %d %q",
			rec.Code, rec.Header().Get("Location"))
	}

	// API clients keep the JSON contract.
	req = httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?error=access_denied", nil)
	rec = httptest.NewRecorder()
	ws.handleOIDCCallback(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("API callback failure must be 401 JSON, got %d", rec.Code)
	}
}

func TestValidNextPath(t *testing.T) {
	cases := map[string]string{
		"/dashboard":                   "/dashboard",
		"/licenses?tab=active":         "/licenses?tab=active",
		"":                             "/",
		"//evil.example.com":           "/",
		"https://evil.example":         "/",
		`\\evil.example.com`:           "/",
		"dashboard":                    "/",
		"/ok\x7f":                      "/",
		"/" + strings.Repeat("a", 600): "/",
	}
	for input, want := range cases {
		if got := validNextPath(input, "/"); got != want {
			t.Fatalf("validNextPath(%q) = %q, want %q", input, got, want)
		}
	}
}
