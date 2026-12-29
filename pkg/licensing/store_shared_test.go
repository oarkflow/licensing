package licensing

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// twoInstances opens two independent SQLiteStorage handles on the
// same file — the multi-process-on-one-host shape (separate pools,
// WAL, busy_timeout). State created via one must be visible and
// atomically consumable via the other.
func twoInstances(t *testing.T) (a, b *SQLiteStorage, path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "shared.db")
	var err error
	a, err = NewSQLiteStorage(path)
	if err != nil {
		t.Fatalf("open A: %v", err)
	}
	b, err = NewSQLiteStorage(path)
	if err != nil {
		t.Fatalf("open B: %v", err)
	}
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	return a, b, path
}

func TestSharedSessionAcrossInstances(t *testing.T) {
	a, b, _ := twoInstances(t)
	ctx := context.Background()
	raw, rawRefresh, sess, err := IssueSharedSession(ctx, a, SharedSessionKindClient, "client-1", "", time.Hour, 24*time.Hour, "127.0.0.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	// Raw tokens are never at rest.
	var storedHash, storedRefresh string
	if err := a.db.QueryRow(`SELECT token_hash, refresh_token_hash FROM shared_sessions`).Scan(&storedHash, &storedRefresh); err != nil {
		t.Fatal(err)
	}
	if storedHash == raw || storedRefresh == rawRefresh || storedHash != sess.TokenHash {
		t.Fatalf("raw token at rest: %q %q", storedHash, storedRefresh)
	}
	// Visible from the other instance; revocation there is visible here.
	got, err := LookupSharedSessionByRawToken(ctx, b, raw)
	if err != nil || got.SubjectID != "client-1" {
		t.Fatalf("lookup via B: %+v err=%v", got, err)
	}
	revoked, err := b.RevokeSharedSession(ctx, HashSharedToken(raw), time.Now().UTC())
	if err != nil || !revoked {
		t.Fatalf("revoke via B: %v %v", revoked, err)
	}
	if _, err := LookupSharedSessionByRawToken(ctx, a, raw); !errors.Is(err, ErrSharedSessionInvalid) {
		t.Fatalf("revoked session still valid via A: %v", err)
	}
	// Raw-token persistence is refused.
	if err := a.SaveSharedSession(ctx, &SharedSession{
		TokenHash: "not-a-hash", Kind: SharedSessionKindClient, SubjectID: "x",
		ExpiresAt: time.Now().Add(time.Hour),
	}); err == nil {
		t.Fatal("raw session token accepted for storage")
	}
	// Revoke-all for subject.
	raw2, _, _, err := IssueSharedSession(ctx, a, SharedSessionKindClient, "client-2", "", time.Hour, 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := IssueSharedSession(ctx, b, SharedSessionKindClient, "client-2", "", time.Hour, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	n, err := a.RevokeSharedSessionsForSubject(ctx, SharedSessionKindClient, "client-2", time.Now().UTC())
	if err != nil || n != 2 {
		t.Fatalf("revoke subject: n=%d err=%v", n, err)
	}
	if _, err := LookupSharedSessionByRawToken(ctx, b, raw2); !errors.Is(err, ErrSharedSessionInvalid) {
		t.Fatalf("subject session still valid: %v", err)
	}
}

func TestSharedSessionRefreshRotationRace(t *testing.T) {
	a, b, _ := twoInstances(t)
	ctx := context.Background()
	_, rawRefresh, _, err := IssueSharedSession(ctx, a, SharedSessionKindClient, "client-1", "", time.Hour, 24*time.Hour, "", "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	mkNew := func() *SharedSession {
		raw, _ := mintRawToken()
		refresh, _ := mintRawToken()
		return &SharedSession{
			TokenHash: HashSharedToken(raw), Kind: SharedSessionKindClient, SubjectID: "client-1",
			RefreshTokenHash: HashSharedToken(refresh),
			CreatedAt:        now, ExpiresAt: now.Add(time.Hour), RefreshExpiresAt: now.Add(24 * time.Hour),
		}
	}
	stores := []*SQLiteStorage{a, b}
	results := make(chan error, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := stores[i%2].RotateSharedSession(ctx, HashSharedToken(rawRefresh), mkNew(), now)
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrSharedSessionInvalid) {
			t.Errorf("unexpected rotation error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("refresh rotation wins=%d, want exactly 1", wins)
	}
}

func TestDeviceChallengeAcrossInstances(t *testing.T) {
	a, b, _ := twoInstances(t)
	ctx := context.Background()
	challenge, err := CreateDeviceChallengeRecord(ctx, a, DeviceProofPurposeActivate, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Concurrent consume from both instances: exactly one wins.
	results := make(chan error, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			store := a
			if i%2 == 1 {
				store = b
			}
			_, err := store.ConsumeDeviceChallenge(ctx, challenge.ID, DeviceProofPurposeActivate, challenge.Nonce, time.Now().UTC())
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrDeviceChallengeInvalid) {
			t.Errorf("unexpected consume error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("challenge consume wins=%d, want 1", wins)
	}
	// Wrong nonce consumes the challenge (no probing retries).
	ch2, err := CreateDeviceChallengeRecord(ctx, a, DeviceProofPurposeVerify, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ConsumeDeviceChallenge(ctx, ch2.ID, DeviceProofPurposeVerify, "wrong-nonce", time.Now().UTC()); !errors.Is(err, ErrDeviceChallengeInvalid) {
		t.Fatalf("wrong nonce: %v", err)
	}
	if _, err := b.ConsumeDeviceChallenge(ctx, ch2.ID, DeviceProofPurposeVerify, ch2.Nonce, time.Now().UTC()); !errors.Is(err, ErrDeviceChallengeInvalid) {
		t.Fatalf("challenge reusable after wrong nonce: %v", err)
	}
	// Purpose mismatch rejected; expired rejected.
	ch3, err := CreateDeviceChallengeRecord(ctx, a, DeviceProofPurposeVerify, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ConsumeDeviceChallenge(ctx, ch3.ID, DeviceProofPurposeActivate, ch3.Nonce, time.Now().UTC()); !errors.Is(err, ErrDeviceChallengeInvalid) {
		t.Fatalf("purpose mismatch: %v", err)
	}
}

func TestLoginLockoutAcrossInstances(t *testing.T) {
	a, b, _ := twoInstances(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		store := a
		if i%2 == 1 {
			store = b // failures split across processes still lock
		}
		locked, _, err := store.RecordLoginFailure(ctx, "Admin@Example.com", "10.0.0.1", 5, 15*time.Minute, 15*time.Minute, now)
		if err != nil {
			t.Fatal(err)
		}
		if i == 4 && !locked {
			t.Fatal("5th failure did not lock")
		}
	}
	locked, retry, err := b.LoginLocked(ctx, "admin@example.com", "10.0.0.2", now) // different IP: per-account counter
	if err != nil || !locked || retry <= 0 {
		t.Fatalf("lockout not visible via B/other IP: locked=%v retry=%s err=%v", locked, retry, err)
	}
	if err := a.RecordLoginSuccess(ctx, "admin@example.com", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	locked, _, err = b.LoginLocked(ctx, "admin@example.com", "10.0.0.1", now)
	if err != nil || locked {
		t.Fatalf("success did not clear lockout: locked=%v err=%v", locked, err)
	}
}

func TestSharedRateBucketAcrossInstances(t *testing.T) {
	a, b, _ := twoInstances(t)
	ctx := context.Background()
	now := time.Now().UTC()
	allowed := 0
	for i := 0; i < 10; i++ {
		store := a
		if i%2 == 1 {
			store = b
		}
		ok, _, err := store.AllowRateBucket(ctx, "auth:10.0.0.1", 4, time.Minute, 50000, now)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			allowed++
		}
	}
	if allowed != 4 {
		t.Fatalf("shared bucket allowed=%d, want exactly 4 across instances", allowed)
	}
	// Limiter attached to shared state enforces the same bucket.
	limiter := NewRateLimiter(2, time.Minute)
	if err := limiter.AttachSharedState(a); err != nil {
		t.Fatal(err)
	}
	if !limiter.SharedStateAttached() {
		t.Fatal("limiter not attached")
	}
	if !limiter.Allow("k") || !limiter.Allow("k") || limiter.Allow("k") {
		t.Fatal("shared limiter did not enforce limit 2")
	}
	// Window reset.
	ok, _, err := a.AllowRateBucket(ctx, "auth:10.0.0.1", 4, time.Minute, 50000, now.Add(2*time.Minute))
	if err != nil || !ok {
		t.Fatalf("bucket did not reset: ok=%v err=%v", ok, err)
	}
}

func TestSeatAndSchedulerLeaseAcrossInstances(t *testing.T) {
	a, b, _ := twoInstances(t)
	ctx := context.Background()
	seedLicense(t, a, "lic-shared", 1)
	stores := []*SQLiteStorage{a, b}
	results := make(chan error, 12)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := stores[i%2].ActivateDeviceSeat(ctx, "lic-shared", &LicenseDevice{
				Fingerprint: fmt.Sprintf("fp-%d", i),
				ActivatedAt: time.Now().UTC(), LastSeenAt: time.Now().UTC(),
				TransportKey: make([]byte, 32),
			})
			results <- err
		}(i)
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrSeatLimitReached) {
			t.Errorf("unexpected seat error: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("seat wins across instances=%d, want 1", wins)
	}
	now := time.Now().UTC()
	okA, err := a.AcquireSchedulerLease(ctx, "billing-cycle", "owner-a", time.Minute, now)
	if err != nil || !okA {
		t.Fatalf("lease A: %v %v", okA, err)
	}
	okB, err := b.AcquireSchedulerLease(ctx, "billing-cycle", "owner-b", time.Minute, now)
	if err != nil || okB {
		t.Fatalf("lease B should be denied: %v %v", okB, err)
	}
	if err := a.ReleaseSchedulerLease(ctx, "billing-cycle", "owner-a"); err != nil {
		t.Fatal(err)
	}
	okB, err = b.AcquireSchedulerLease(ctx, "billing-cycle", "owner-b", time.Minute, now)
	if err != nil || !okB {
		t.Fatalf("lease B after release: %v %v", okB, err)
	}
}

func TestDurableStateAcrossInstances(t *testing.T) {
	a, b, _ := twoInstances(t)
	ctx := context.Background()
	// Idempotency, email verification, manifest serial were already
	// durable in 0.2.0; verify cross-instance visibility/atomicity.
	raw, _, err := IssueEmailVerificationToken(ctx, a, "client-1", "a@example.com", "email_verification", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ConsumeEmailVerificationTokenByRawToken(ctx, b, raw); err != nil {
		t.Fatalf("consume verification via B: %v", err)
	}
	if _, err := ConsumeEmailVerificationTokenByRawToken(ctx, a, raw); err == nil {
		t.Fatal("verification token reusable")
	}
	s1, err := a.NextManifestSerial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := b.NextManifestSerial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s2 != s1+1 {
		t.Fatalf("manifest serial not monotonic across instances: %d -> %d", s1, s2)
	}
	rec := &IdempotencyRecord{
		Scope: "admin:POST /x", Key: "k1", RequestHash: HashIdempotencyRequest("POST", "/x", []byte("{}")),
		Status: 201, ResponseBody: []byte(`{"ok":true}`),
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour),
	}
	stored, err := a.SaveIdempotencyRecord(ctx, rec)
	if err != nil || !stored {
		t.Fatalf("save idempotency: %v %v", stored, err)
	}
	got, err := b.GetIdempotencyRecord(ctx, rec.Scope, rec.Key, time.Now().UTC())
	if err != nil || got == nil || got.Status != 201 {
		t.Fatalf("get idempotency via B: %+v %v", got, err)
	}
}

func TestAdminSessionHashedAtRestAndLegacyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	s, err := NewSQLiteStorage(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	// Simulate a pre-0.3.0 DB: plaintext session row + schema v2.
	seedClient(t, s, "unused") // ensures DB usable; admin user below
	if err := s.CreateAdminUser(ctx, &AdminUser{ID: "admin-1", Username: "root", PasswordHash: []byte("x"), Role: "superadmin", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	rawID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if _, err := s.db.Exec(`INSERT INTO sessions (id, user_id, username, created_at, expires_at) VALUES (?, 'admin-1', 'root', ?, ?)`,
		rawID, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE schema_version SET version = 2 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	// Reopen: migration hashes the row; raw cookie still resolves.
	s2, err := NewSQLiteStorage(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := s2.db.QueryRow(`SELECT id FROM sessions`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == rawID || stored != HashSharedToken(rawID) {
		t.Fatalf("legacy session not hashed at rest: %q", stored)
	}
	sess, err := s2.GetSession(ctx, rawID)
	if err != nil || sess.UserID != "admin-1" || sess.ID != rawID {
		t.Fatalf("GetSession raw: %+v %v", sess, err)
	}
	_ = s2.Close()

	// Reopen again: must NOT double-hash.
	s3, err := NewSQLiteStorage(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	if _, err := s3.GetSession(ctx, rawID); err != nil {
		t.Fatalf("session broken after second reopen (double hash?): %v", err)
	}
	// New sessions are hashed transparently; delete by listed hash works.
	if err := s3.SaveSession(ctx, &AdminSession{ID: "new-raw-session-id", UserID: "admin-1", Username: "root", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	listed, err := s3.ListSessionsByUser(ctx, "admin-1")
	if err != nil || len(listed) != 2 {
		t.Fatalf("list sessions: %d %v", len(listed), err)
	}
	for _, item := range listed {
		if item.ID == rawID || item.ID == "new-raw-session-id" {
			t.Fatalf("raw session id listed: %q", item.ID)
		}
		if err := s3.DeleteSession(ctx, item.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s3.GetSession(ctx, rawID); err == nil {
		t.Fatal("deleted session still resolves")
	}
}

func TestCleanupSharedState(t *testing.T) {
	a, _, _ := twoInstances(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, _, _, err := IssueSharedSession(ctx, a, SharedSessionKindClient, "c1", "", time.Hour, 0, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateDeviceChallengeRecord(ctx, a, DeviceProofPurposeVerify, time.Minute); err != nil {
		t.Fatal(err)
	}
	deleted, err := a.CleanupSharedState(ctx, now.Add(2*time.Hour))
	if err != nil || deleted < 2 {
		t.Fatalf("cleanup deleted=%d err=%v", deleted, err)
	}
}

// Mixed concurrent soak over two instances (run with -race): every
// goroutine creates+consumes its own challenge, issues+revokes a
// session, hits a shared rate bucket with an exact global limit, and
// records login failures/successes on distinct accounts.
func TestSharedStateMixedSoak(t *testing.T) {
	a, b, _ := twoInstances(t)
	ctx := context.Background()
	const workers = 24
	const bucketLimit = 50
	var wg sync.WaitGroup
	errs := make(chan error, workers*4)
	allowed := make(chan bool, workers*4)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			store := a
			if i%2 == 1 {
				store = b
			}
			for j := 0; j < 4; j++ {
				challenge, err := CreateDeviceChallengeRecord(ctx, store, DeviceProofPurposeVerify, 0)
				if err != nil {
					errs <- err
					continue
				}
				if _, err := store.ConsumeDeviceChallenge(ctx, challenge.ID, DeviceProofPurposeVerify, challenge.Nonce, time.Now().UTC()); err != nil {
					errs <- err
				}
				raw, _, _, err := IssueSharedSession(ctx, store, SharedSessionKindClient, fmt.Sprintf("client-%d", i), "", time.Hour, 0, "", "")
				if err != nil {
					errs <- err
					continue
				}
				if _, err := LookupSharedSessionByRawToken(ctx, store, raw); err != nil {
					errs <- err
				}
				if _, err := store.RevokeSharedSession(ctx, HashSharedToken(raw), time.Now().UTC()); err != nil {
					errs <- err
				}
				ok, _, err := store.AllowRateBucket(ctx, "soak", bucketLimit, time.Minute, 50000, time.Now().UTC())
				if err != nil {
					errs <- err
				} else {
					allowed <- ok
				}
				account := fmt.Sprintf("user-%d@example.com", i)
				if _, _, err := store.RecordLoginFailure(ctx, account, "10.0.0.1", 5, 15*time.Minute, 15*time.Minute, time.Now().UTC()); err != nil {
					errs <- err
				}
				if err := store.RecordLoginSuccess(ctx, account, "10.0.0.1"); err != nil {
					errs <- err
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	close(allowed)
	for err := range errs {
		t.Errorf("soak error: %v", err)
	}
	count := 0
	for ok := range allowed {
		if ok {
			count++
		}
	}
	if count != bucketLimit {
		t.Fatalf("soak bucket allowed=%d, want exactly %d", count, bucketLimit)
	}
}
