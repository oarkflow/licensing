package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/licensing/pkg/auth"
)

// Full flow: setup superadmin -> enrollment gate -> enroll/confirm ->
// logout -> password login returns MFA challenge (no session) ->
// verify creates MFA session. Replay of the same code fails.
func TestMFALoginFlowAndEnrollmentGate(t *testing.T) {
	ws := newTestWebServer(t)
	t.Setenv("LICENSE_SETUP_TOKEN", "setup-token-123")
	rec := postWebJSON(ws.handleAPISetup, "/api/auth/setup",
		map[string]any{"username": "root-mfa", "password": "setup-password-123"},
		map[string]string{"X-Setup-Token": "setup-token-123"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"mfa_enrollment_required":true`) {
		t.Fatalf("setup must flag MFA enrollment: %s", rec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "session_id" {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil {
		t.Fatal("setup must set session cookie")
	}
	handler := ws.Handler()

	// Enrollment gate: dashboard blocked until MFA enabled.
	req, _ := http.NewRequest(http.MethodGet, "/api/dashboard/stats", nil)
	req.AddCookie(sessionCookie)
	gateRec := recordRequest(handler, req)
	if gateRec.Code != http.StatusForbidden {
		t.Fatalf("dashboard before MFA enrollment must be 403, got %d %s", gateRec.Code, gateRec.Body.String())
	}

	// Enroll + confirm through the real handler stack.
	enrollRec := postWithCookie(handler, "/api/auth/mfa/enroll", map[string]any{}, sessionCookie)
	if enrollRec.Code != http.StatusOK {
		t.Fatalf("enroll: %d %s", enrollRec.Code, enrollRec.Body.String())
	}
	var enroll struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(enrollRec.Body.Bytes(), &enroll); err != nil || enroll.Secret == "" {
		t.Fatalf("enroll body: %s", enrollRec.Body.String())
	}
	raw, err := auth.DecodeTOTPSecret(enroll.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := auth.TOTPCode(raw, time.Now(), auth.TOTPAlgorithmSHA1)
	confirmRec := postWithCookie(handler, "/api/auth/mfa/confirm", map[string]any{"code": code}, sessionCookie)
	if confirmRec.Code != http.StatusOK || !strings.Contains(confirmRec.Body.String(), "recovery_codes") {
		t.Fatalf("confirm: %d %s", confirmRec.Code, confirmRec.Body.String())
	}
	// Gate opens after enrollment.
	req, _ = http.NewRequest(http.MethodGet, "/api/dashboard/stats", nil)
	req.AddCookie(sessionCookie)
	if rec := recordRequest(handler, req); rec.Code != http.StatusOK {
		t.Fatalf("dashboard after MFA enrollment: %d %s", rec.Code, rec.Body.String())
	}

	// Password login now returns a challenge, not a session.
	loginRec := postWebJSON(ws.handleAPILogin, "/api/auth/login",
		map[string]any{"username": "root-mfa", "password": "setup-password-123"}, nil)
	if loginRec.Code != http.StatusOK || !strings.Contains(loginRec.Body.String(), `"mfa_required":true`) {
		t.Fatalf("MFA login challenge: %d %s", loginRec.Code, loginRec.Body.String())
	}
	for _, cookie := range loginRec.Result().Cookies() {
		if cookie.Name == "session_id" && cookie.Value != "" {
			t.Fatal("password-only login must not create a session for MFA accounts")
		}
	}
	var login struct {
		ChallengeToken string `json:"challenge_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &login); err != nil || login.ChallengeToken == "" {
		t.Fatalf("challenge body: %s", loginRec.Body.String())
	}
	// Confirm code replay fails; next-step code succeeds.
	replayRec := postWebJSON(ws.handleMFAVerifyLogin, "/api/auth/mfa/verify",
		map[string]any{"challenge_token": login.ChallengeToken, "code": code}, nil)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed confirm code must fail: %d %s", replayRec.Code, replayRec.Body.String())
	}
	nextCode, _ := auth.TOTPCode(raw, time.Now().Add(30*time.Second), auth.TOTPAlgorithmSHA1)
	verifyRec := postWebJSON(ws.handleMFAVerifyLogin, "/api/auth/mfa/verify",
		map[string]any{"challenge_token": login.ChallengeToken, "code": nextCode}, nil)
	if verifyRec.Code != http.StatusOK || !strings.Contains(verifyRec.Body.String(), `"mfa_verified":true`) {
		t.Fatalf("MFA verify: %d %s", verifyRec.Code, verifyRec.Body.String())
	}
}

func recordRequest(handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func postWithCookie(handler http.Handler, path string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	return recordRequest(handler, req)
}
