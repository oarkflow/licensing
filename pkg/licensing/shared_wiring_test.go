package licensing

// Cross-instance shared-state wiring: two Server instances backed by
// two independent SQLiteStorage handles on the same file (the
// multi-process-on-one-host shape). Sessions, device challenges, and
// login lockout created/revoked/consumed via one must be visible via
// the other through the real HTTP handlers.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/oarkflow/licensing/pkg/audit"
)

func twoServers(t *testing.T) (a, b *Server) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "shared.db")
	makeServer := func() *Server {
		storage, err := NewSQLiteStorage(path)
		if err != nil {
			t.Fatalf("open storage: %v", err)
		}
		t.Cleanup(func() { _ = storage.Close() })
		lm, err := NewLicenseManager(storage)
		if err != nil {
			t.Fatalf("license manager: %v", err)
		}
		server, err := NewServer(lm, ":0", nil, NewRateLimiter(100000, time.Minute), "", "", "", true)
		if err != nil {
			t.Fatalf("server: %v", err)
		}
		return server
	}
	return makeServer(), makeServer()
}

func clientLogin(t *testing.T, s *Server, email, password string) *httptest.ResponseRecorder {
	t.Helper()
	return postJSON(t, s.handleClientLogin, "/api/client/auth/login",
		map[string]string{"email": email, "password": password}, nil)
}

func TestSharedClientSessionCrossInstance(t *testing.T) {
	a, b := twoServers(t)
	ctx := context.Background()
	client, err := a.lm.CreateClientWithPassword(ctx, "shared@example.com", "correct-password-123", "shareduser", "Shared", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = client

	// Login on A, use the session on B, revoke (logout) on B, and A
	// must immediately reject it.
	rec := clientLogin(t, a, "shared@example.com", "correct-password-123")
	if rec.Code != http.StatusOK {
		t.Fatalf("login on A: %d %s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		Session ClientSession `json:"session"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil {
		t.Fatal(err)
	}
	if loginResp.Session.ID == "" || loginResp.Session.RefreshToken == "" {
		t.Fatalf("login must return session + refresh token: %s", rec.Body.String())
	}
	auth := map[string]string{"Authorization": "Bearer " + loginResp.Session.ID}

	profileReq := httptest.NewRequest(http.MethodGet, "/api/client/profile", nil)
	profileReq.Header.Set("Authorization", auth["Authorization"])
	profileRec := httptest.NewRecorder()
	b.handleClientProfile(profileRec, profileReq)
	if profileRec.Code != http.StatusOK {
		t.Fatalf("profile on B with A's session: %d %s", profileRec.Code, profileRec.Body.String())
	}

	logoutRec := postJSON(t, b.handleClientLogout, "/api/client/auth/logout", map[string]any{}, auth)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout on B: %d %s", logoutRec.Code, logoutRec.Body.String())
	}
	profileReq2 := httptest.NewRequest(http.MethodGet, "/api/client/profile", nil)
	profileReq2.Header.Set("Authorization", auth["Authorization"])
	profileRec2 := httptest.NewRecorder()
	a.handleClientProfile(profileRec2, profileReq2)
	if profileRec2.Code != http.StatusUnauthorized {
		t.Fatalf("revoked-on-B session must fail on A, got %d", profileRec2.Code)
	}

	// Refresh rotation on B; replaying the old refresh token on A fails.
	rec = clientLogin(t, a, "shared@example.com", "correct-password-123")
	if rec.Code != http.StatusOK {
		t.Fatalf("second login on A: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil {
		t.Fatal(err)
	}
	refreshRec := postJSON(t, b.handleClientRefresh, "/api/client/auth/refresh",
		map[string]string{"refresh_token": loginResp.Session.RefreshToken}, nil)
	if refreshRec.Code != http.StatusOK {
		t.Fatalf("refresh on B: %d %s", refreshRec.Code, refreshRec.Body.String())
	}
	replayRec := postJSON(t, a.handleClientRefresh, "/api/client/auth/refresh",
		map[string]string{"refresh_token": loginResp.Session.RefreshToken}, nil)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("refresh replay on A must be 401, got %d %s", replayRec.Code, replayRec.Body.String())
	}
}

func TestSharedDeviceChallengeCrossInstance(t *testing.T) {
	a, b := twoServers(t)
	rec := postJSON(t, a.handleDeviceChallenge, "/api/device/challenge",
		map[string]string{"purpose": "verify"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("challenge on A: %d %s", rec.Code, rec.Body.String())
	}
	var challenge DeviceChallenge
	if err := json.Unmarshal(rec.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	proof := &DeviceProof{ChallengeID: challenge.ID, Nonce: challenge.Nonce, Purpose: "verify"}
	if err := b.consumeDeviceChallenge(context.Background(), proof, DeviceProofPurposeVerify); err != nil {
		t.Fatalf("consume on B: %v", err)
	}
	if err := a.consumeDeviceChallenge(context.Background(), proof, DeviceProofPurposeVerify); err == nil {
		t.Fatal("challenge consumed on B must be single-use on A too")
	}

	// A mismatched nonce burns the challenge (no probing retries).
	rec = postJSON(t, a.handleDeviceChallenge, "/api/device/challenge",
		map[string]string{"purpose": "activate"}, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	bad := &DeviceProof{ChallengeID: challenge.ID, Nonce: "wrong-nonce", Purpose: "activate"}
	if err := b.consumeDeviceChallenge(context.Background(), bad, DeviceProofPurposeActivate); err == nil {
		t.Fatal("nonce mismatch must fail")
	}
	good := &DeviceProof{ChallengeID: challenge.ID, Nonce: challenge.Nonce, Purpose: "activate"}
	if err := a.consumeDeviceChallenge(context.Background(), good, DeviceProofPurposeActivate); err == nil {
		t.Fatal("burned challenge must stay burned across instances")
	}
}

func TestSharedLoginLockoutCrossInstance(t *testing.T) {
	a, b := twoServers(t)
	ctx := context.Background()
	if _, err := a.lm.CreateClientWithPassword(ctx, "lockshared@example.com", "correct-password-123", "lockshared", "Lock", ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < LoginGuardMaxFailures; i++ {
		rec := clientLogin(t, a, "lockshared@example.com", "wrong-password")
		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("failed login %d on A: %d", i, rec.Code)
		}
	}
	rec := clientLogin(t, b, "lockshared@example.com", "correct-password-123")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("correct password on B during A-created lockout must be 429, got %d %s", rec.Code, rec.Body.String())
	}

	// Unknown accounts lock out via the shared guard alone (no client
	// record): failures on A must lock the account on B (429, not the
	// generic 401), proving the guard itself is shared.
	for i := 0; i < LoginGuardMaxFailures; i++ {
		_ = clientLogin(t, a, "ghost@example.com", "whatever-password")
	}
	rec = clientLogin(t, b, "ghost@example.com", "whatever-password")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("unknown-account lockout from A must be 429 on B, got %d", rec.Code)
	}
}

// failingAuditStorage simulates disk-full audit writes.
type failingAuditStorage struct{}

func (failingAuditStorage) Store(context.Context, *audit.Event) error {
	return fmt.Errorf("no space left on device")
}
func (failingAuditStorage) Retrieve(context.Context, *audit.AuditFilter) ([]*audit.Event, error) {
	return nil, nil
}
func (failingAuditStorage) Count(context.Context, *audit.AuditFilter) (int64, error) { return 0, nil }
func (failingAuditStorage) Close() error                                             { return nil }

// Audit write failure (disk full) must not turn login into a 500,
// while security events still surface the error to callers that fail
// closed, and non-security events are best-effort.
func TestAuditFailureDoesNotFailLogin(t *testing.T) {
	storage := NewInMemoryStorage()
	lm, err := NewLicenseManager(storage)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(lm, ":0", nil, NewRateLimiter(100000, time.Minute), "", "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := audit.NewAuditLogger(&audit.AuditLoggerConfig{
		Storage: failingAuditStorage{}, EnableChaining: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.auditLogger = logger

	ctx := context.Background()
	if _, err := lm.CreateClientWithPassword(ctx, "auditfail@example.com", "correct-password-123", "auditfail", "Audit", ""); err != nil {
		t.Fatal(err)
	}
	// Full middleware path: withAudit logs EventAuthLogin (security,
	// synchronous) after the handler; its failure must not change
	// the already-decided 200.
	handler := s.withAudit(http.HandlerFunc(s.handleClientLogin))
	raw, _ := json.Marshal(map[string]string{"email": "auditfail@example.com", "password": "correct-password-123"})
	req := httptest.NewRequest(http.MethodPost, "/api/client/auth/login", bytes.NewReader(raw))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login with failing audit storage must succeed, got %d %s", rec.Code, rec.Body.String())
	}
	// Failed login also stays a clean 401, not a 500.
	rec = clientLogin(t, s, "auditfail@example.com", "wrong-password")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("failed login with failing audit storage must be 401, got %d", rec.Code)
	}

	// Policy: security events report the error (fail closed for
	// callers that check); non-security events are best-effort.
	security := audit.NewEvent(audit.EventBillingGatewayChanged, audit.SeverityInfo, "billing_gateway_create", "x")
	if err := s.auditLogErr(ctx, security); err == nil {
		t.Fatal("security audit failure must be reported")
	}
	nonSecurity := audit.NewEvent(audit.EventAPIRateLimited, audit.SeverityWarning, "rate_limit", "x")
	if err := s.auditLogErr(ctx, nonSecurity); err != nil {
		t.Fatalf("non-security audit failure must be best-effort, got %v", err)
	}
}

// Schema v3 is complete at migration time: enterprise-auth tables
// and admin-session MFA columns exist before any auth code runs
// (auth DDL folded into store_migrate.go, not lazy).
func TestSchemaV3IncludesAuthTablesAndSessionMFAColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schema.db")
	storage, err := NewSQLiteStorage(path)
	if err != nil {
		t.Fatal(err)
	}
	defer storage.Close()
	if SchemaVersion != 3 {
		t.Fatalf("SchemaVersion = %d, want 3", SchemaVersion)
	}
	var version int
	if err := storage.db.QueryRow(`SELECT version FROM schema_version WHERE id = 1`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 3 {
		t.Fatalf("recorded schema_version = %d, want 3", version)
	}
	for _, table := range []string{
		"admin_mfa", "admin_recovery_codes", "oidc_identities", "auth_challenges",
		"shared_sessions", "device_challenges", "login_guard", "rate_buckets",
	} {
		var count int
		if err := storage.db.QueryRow(
			`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("table %s missing after migration", table)
		}
	}
	rows, err := storage.db.Query(`PRAGMA table_info(sessions)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		columns[name] = true
	}
	for _, column := range []string{"mfa_verified", "mfa_verified_at", "step_up_at", "auth_methods"} {
		if !columns[column] {
			t.Fatalf("sessions.%s missing after migration", column)
		}
	}
}
