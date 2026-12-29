package licensing

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oarkflow/licensing/pkg/auth"
)

func enrollTestAdmin(t *testing.T, lm *LicenseManager, username string) (*AdminUser, string, []string) {
	t.Helper()
	ctx := context.Background()
	user, err := lm.CreateAdminUserWithRole(ctx, username, "admin-password-123", AdminRoleSuperadmin)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := lm.Auth().BeginEnroll(ctx, user, false, "127.0.0.1")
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
	codes, err := lm.Auth().ConfirmEnroll(ctx, user, code, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 10 {
		t.Fatalf("recovery codes: %d", len(codes))
	}
	return user, secret, codes
}

func nextTOTPCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	raw, err := auth.DecodeTOTPSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	code, err := auth.TOTPCode(raw, at, auth.TOTPAlgorithmSHA1)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestMFAEnrollReplayAndRecoverySingleUse(t *testing.T) {
	_, lm := newSecurityTestServer(t)
	ctx := context.Background()
	user, secret, codes := enrollTestAdmin(t, lm, "mfa-root")

	// Confirm code is burned: replaying current code fails (counter).
	current := nextTOTPCode(t, secret, time.Now())
	if lm.Auth().VerifyCode(ctx, user.ID, current) {
		t.Fatal("confirm code replay must be rejected")
	}
	// Next-step code works exactly once.
	next := nextTOTPCode(t, secret, time.Now().Add(30*time.Second))
	if !lm.Auth().VerifyCode(ctx, user.ID, next) {
		t.Fatal("next-step code must verify")
	}
	if lm.Auth().VerifyCode(ctx, user.ID, next) {
		t.Fatal("TOTP replay must be rejected")
	}
	// Recovery code single-use.
	if !lm.Auth().VerifyCode(ctx, user.ID, codes[0]) {
		t.Fatal("recovery code must verify")
	}
	if lm.Auth().VerifyCode(ctx, user.ID, codes[0]) {
		t.Fatal("recovery code reuse must be rejected")
	}
	status, err := lm.Auth().Status(ctx, user.ID, auth.RoleSuperadmin)
	if err != nil || !status.Enabled || !status.Required || status.RecoveryUnused != 9 {
		t.Fatalf("status: %+v err=%v", status, err)
	}
	// Disable requires password + code.
	if err := lm.Auth().DisableMFA(ctx, user, "wrong-password", codes[1], "127.0.0.1"); err == nil {
		t.Fatal("disable with wrong password must fail")
	}
	if err := lm.Auth().DisableMFA(ctx, user, "admin-password-123", "000000", "127.0.0.1"); err == nil {
		t.Fatal("disable with wrong code must fail")
	}
	if err := lm.Auth().DisableMFA(ctx, user, "admin-password-123", codes[1], "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if enabled, _ := lm.Auth().MFAEnabled(ctx, user.ID); enabled {
		t.Fatal("MFA must be disabled")
	}
}

func TestMFALoginChallengeBindingExpiryAttempts(t *testing.T) {
	_, lm := newSecurityTestServer(t)
	ctx := context.Background()
	user, secret, _ := enrollTestAdmin(t, lm, "mfa-challenge")
	binding := ChallengeBinding("127.0.0.1", "test-agent")

	// Wrong binding burns the challenge.
	token, err := lm.Auth().IssueChallenge(ctx, ChallengePurposeMFALogin, user, binding, "", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	code := nextTOTPCode(t, secret, time.Now().Add(30*time.Second))
	if _, err := lm.Auth().VerifyLoginChallenge(ctx, token, ChallengeBinding("10.0.0.9", "test-agent"), code, "10.0.0.9"); err == nil {
		t.Fatal("wrong-binding challenge must fail")
	}
	if _, err := lm.Auth().VerifyLoginChallenge(ctx, token, binding, code, "127.0.0.1"); err == nil {
		t.Fatal("burned challenge must stay dead")
	}

	// Expired challenge fails.
	expired, err := lm.Auth().IssueChallenge(ctx, ChallengePurposeMFALogin, user, binding, "", -time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lm.Auth().VerifyLoginChallenge(ctx, expired, binding, code, "127.0.0.1"); err == nil {
		t.Fatal("expired challenge must fail")
	}

	// Five wrong codes burn; correct code after that still fails.
	token, err = lm.Auth().IssueChallenge(ctx, ChallengePurposeMFALogin, user, binding, "", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := lm.Auth().VerifyLoginChallenge(ctx, token, binding, "000000", "127.0.0.1"); err == nil {
			t.Fatal("wrong code must fail")
		}
	}
	if _, err := lm.Auth().VerifyLoginChallenge(ctx, token, binding, code, "127.0.0.1"); err == nil {
		t.Fatal("challenge must be burned after 5 attempts")
	}

	// Happy path consumes exactly once.
	token, err = lm.Auth().IssueChallenge(ctx, ChallengePurposeMFALogin, user, binding, "", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := lm.Auth().VerifyLoginChallenge(ctx, token, binding, code, "127.0.0.1")
	if err != nil || verified.ID != user.ID {
		t.Fatalf("happy path: %v %+v", err, verified)
	}
	if _, err := lm.Auth().VerifyLoginChallenge(ctx, token, binding, code, "127.0.0.1"); err == nil {
		t.Fatal("challenge reuse must fail")
	}
}

type fakeSessionValidator struct{ info SessionAuthInfo }

func (f fakeSessionValidator) ValidateSession(string) (string, string, bool) {
	return f.info.UserID, f.info.Username, true
}
func (f fakeSessionValidator) ValidateSessionAuth(string) (SessionAuthInfo, bool) {
	return f.info, true
}

func TestStepUpEnforcementOnSensitiveMutations(t *testing.T) {
	s, lm := newSecurityTestServer(t)
	ctx := context.Background()
	user, _, _ := enrollTestAdmin(t, lm, "mfa-stepup")

	// MFA-verified long ago: signing-key mutation blocked with step-up header.
	s.SetSessionValidator(fakeSessionValidator{info: SessionAuthInfo{
		UserID: user.ID, Username: user.Username, MFAVerified: true,
		MFAVerifiedAt: time.Now().Add(-time.Hour), StepUpAt: time.Now().Add(-time.Hour),
		AuthMethods: []string{"password", "totp"},
	}})
	req := httptest.NewRequest(http.MethodPost, "/api/admin/signing-keys", strings.NewReader(`{}`))
	req.AddCookie(&http.Cookie{Name: "session_id", Value: "sess-1"})
	req.Header.Set("Origin", "http://"+req.Host)
	rec := httptest.NewRecorder()
	if s.authorizeAdmin(rec, req) {
		t.Fatal("stale MFA must not authorize signing-key mutation")
	}
	if rec.Code != http.StatusForbidden || rec.Header().Get("X-Step-Up-Required") != "mfa" {
		t.Fatalf("step-up response: %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}

	// Fresh step-up passes authorization (handler itself not invoked).
	s.SetSessionValidator(fakeSessionValidator{info: SessionAuthInfo{
		UserID: user.ID, Username: user.Username, MFAVerified: true,
		MFAVerifiedAt: time.Now(), StepUpAt: time.Now(),
		AuthMethods: []string{"password", "totp"},
	}})
	req = httptest.NewRequest(http.MethodPost, "/api/admin/signing-keys", strings.NewReader(`{}`))
	req.AddCookie(&http.Cookie{Name: "session_id", Value: "sess-1"})
	req.Header.Set("Origin", "http://"+req.Host)
	rec = httptest.NewRecorder()
	if !s.authorizeAdmin(rec, req) {
		t.Fatalf("fresh step-up must authorize: %d %s", rec.Code, rec.Body.String())
	}

	// Password-only session for MFA-enabled account: blocked everywhere.
	s.SetSessionValidator(fakeSessionValidator{info: SessionAuthInfo{
		UserID: user.ID, Username: user.Username, MFAVerified: false,
		AuthMethods: []string{"password"},
	}})
	req = httptest.NewRequest(http.MethodGet, "/api/licenses", nil)
	req.AddCookie(&http.Cookie{Name: "session_id", Value: "sess-1"})
	req.Header.Set("Origin", "http://"+req.Host)
	rec = httptest.NewRecorder()
	if s.authorizeAdmin(rec, req) {
		t.Fatal("password-only session must not authorize MFA account")
	}
	_ = ctx
}

func TestOIDCResolveLinkCollisionAndJIT(t *testing.T) {
	_, lm := newSecurityTestServer(t)
	ctx := context.Background()
	cfg := &auth.OIDCConfig{
		Issuer: "https://idp.example.com", ClientID: "client", ClientSecret: "secret",
		RedirectURL: "https://app.example.com/api/auth/oidc/callback",
		GroupsClaim: "groups",
		GroupRoles:  map[string]auth.Role{"admins": auth.RoleAdmin},
	}
	client, err := auth.NewOIDCClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	claims := &auth.OIDCClaims{
		Issuer: cfg.Issuer, Subject: "sub-1", Email: "new@example.com",
		EmailVerified: true, Groups: []string{"admins"},
	}
	// JIT off: unknown identity rejected.
	if _, err := lm.Auth().ResolveOIDCLogin(ctx, client, claims, "127.0.0.1"); err == nil {
		t.Fatal("unknown SSO identity with JIT off must be rejected")
	}
	// Email collision with existing password admin: rejected even with JIT on.
	existing, err := lm.CreateAdminUser(ctx, "boss@example.com", "admin-password-123")
	if err != nil {
		t.Fatal(err)
	}
	cfg.JITEnabled = true
	cfg.JITDomains = []string{"example.com"}
	cfg.JITDefaultRole = auth.RoleReadOnly
	collision := &auth.OIDCClaims{
		Issuer: cfg.Issuer, Subject: "sub-2", Email: "boss@example.com",
		EmailVerified: true, Groups: []string{"admins"},
	}
	if _, err := lm.Auth().ResolveOIDCLogin(ctx, client, collision, "127.0.0.1"); err == nil {
		t.Fatal("email collision must not impersonate existing admin")
	}
	// Explicit link by the account owner, then SSO login resolves.
	if err := lm.Auth().LinkOIDCIdentity(ctx, existing, collision, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	result, err := lm.Auth().ResolveOIDCLogin(ctx, client, collision, "127.0.0.1")
	if err != nil || result.User.ID != existing.ID || result.Role != auth.RoleAdmin {
		t.Fatalf("linked login: %+v err=%v", result, err)
	}
	// JIT creates a new account for allowlisted domain + mapped group.
	result, err = lm.Auth().ResolveOIDCLogin(ctx, client, claims, "127.0.0.1")
	if err != nil || !result.Created || result.Role != auth.RoleAdmin {
		t.Fatalf("JIT login: %+v err=%v", result, err)
	}
	// Second login resolves to same account, not a duplicate.
	again, err := lm.Auth().ResolveOIDCLogin(ctx, client, claims, "127.0.0.1")
	if err != nil || again.Created || again.User.ID != result.User.ID {
		t.Fatalf("repeat SSO login: %+v err=%v", again, err)
	}
}

// MFA enrollment + recovery codes survive a restart on SQLite.
func TestMFAPersistenceAcrossRestartSQLite(t *testing.T) {
	ctx := context.Background()
	dbPath := t.TempDir() + "/licensing.db"
	storage, err := NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatal(err)
	}
	user, _, codes := enrollTestAdmin(t, lm, "mfa-persist")
	if err := storage.Close(); err != nil {
		t.Fatal(err)
	}
	storage2, err := NewSQLiteStorage(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer storage2.Close()
	lm2, err := NewLicenseManager(storage2)
	if err != nil {
		t.Fatal(err)
	}
	if enabled, err := lm2.Auth().MFAEnabled(ctx, user.ID); err != nil || !enabled {
		t.Fatalf("MFA must persist across restart: enabled=%v err=%v", enabled, err)
	}
	if !lm2.Auth().VerifyCode(ctx, user.ID, codes[0]) {
		t.Fatal("recovery code must verify after restart")
	}
	if lm2.Auth().VerifyCode(ctx, user.ID, codes[0]) {
		t.Fatal("recovery code reuse after restart must fail")
	}
}
