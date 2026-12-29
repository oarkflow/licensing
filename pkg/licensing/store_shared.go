package licensing

// Shared/persisted state (0.3.0): admin+client sessions, device
// challenges, login lockout, and rate-limit buckets.
//
// Before 0.3.0 these lived in process memory (Server.clientSessions,
// Server.deviceChallenges, auth.DefaultLoginGuard, RateLimiter map,
// WebServer session cache), so a restart logged every client out,
// invalidated outstanding device challenges, reset lockouts/rate
// limits, and a second process sharing the same SQLite file could not
// see revocations, challenges, or lockouts created by the first.
//
// This file is the storage contract plus in-memory and JSON-file
// (PersistentStorage) implementations; store_shared_sqlite.go is the
// SQLite implementation. HTTP wiring stays with the server/web layers:
// they should type-assert Storage to SharedStateStorage and call these
// primitives instead of the in-process maps. Exact signatures are on
// the interface below; helpers IssueSharedSession /
// CreateDeviceChallengeRecord mint raw secrets and store only hashes.
//
// Honest scope: SQLite on a shared file (WAL) makes restart and
// multi-process-on-one-host safe. It is NOT multi-host HA — that needs
// a network database (e.g. Postgres) and is future work, not claimed.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	// ErrSharedSessionInvalid covers unknown, expired, and revoked
	// sessions (deliberately indistinguishable to callers).
	ErrSharedSessionInvalid = errors.New("session is invalid, expired, or revoked")
	// ErrDeviceChallengeInvalid covers unknown, expired, used, and
	// purpose/nonce-mismatched challenges.
	ErrDeviceChallengeInvalid = errors.New("device challenge is invalid, expired, or already used")
	// ErrTooManyChallenges: outstanding-challenge cap reached.
	ErrTooManyChallenges = errors.New("too many outstanding device challenges")
)

// Session kinds for SharedSession.Kind.
const (
	SharedSessionKindAdmin  = "admin"
	SharedSessionKindClient = "client"
)

// MaxOutstandingDeviceChallenges bounds the challenge table so the
// public challenge endpoint cannot grow it without limit.
const MaxOutstandingDeviceChallenges = 10000

// SharedSession is the stored form of an admin or client session.
// Only SHA-256 hashes of the session token and refresh token are ever
// persisted; raw tokens exist only in the cookie/response.
type SharedSession struct {
	TokenHash        string    `json:"token_hash"`
	Kind             string    `json:"kind"` // SharedSessionKindAdmin | SharedSessionKindClient
	SubjectID        string    `json:"subject_id"`
	Username         string    `json:"username,omitempty"`
	RefreshTokenHash string    `json:"refresh_token_hash,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at,omitempty"`
	RevokedAt        time.Time `json:"revoked_at,omitempty"`
	IPAddress        string    `json:"ip_address,omitempty"`
	UserAgent        string    `json:"user_agent,omitempty"`
}

// DeviceChallengeRecord is the stored form of a device-proof
// challenge. Only the SHA-256 hash of the nonce is persisted.
type DeviceChallengeRecord struct {
	ID         string    `json:"id"`
	NonceHash  string    `json:"nonce_hash"`
	Purpose    string    `json:"purpose"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	ConsumedAt time.Time `json:"consumed_at,omitempty"`
}

// LoginGuardEntry is one persisted lockout counter. KeyHash is
// SHA-256 of "acct:<account>" or "acctip:<account>|<ip>" so account
// identifiers are not stored in clear in this table.
type LoginGuardEntry struct {
	KeyHash     string    `json:"key_hash"`
	Failures    int       `json:"failures"`
	FirstFailAt time.Time `json:"first_fail_at"`
	LockedUntil time.Time `json:"locked_until,omitempty"`
	LastSeen    time.Time `json:"last_seen"`
}

// RateBucket is one persisted fixed-window rate-limit bucket.
// KeyHash is SHA-256 of the limiter key (which may embed IPs/emails).
type RateBucket struct {
	KeyHash string    `json:"key_hash"`
	Count   int       `json:"count"`
	ResetAt time.Time `json:"reset_at"`
}

// SharedStateStorage is implemented by SQLiteStorage,
// InMemoryStorage, and PersistentStorage. All consume/revoke/rotate
// operations are atomic: exactly one concurrent caller wins, across
// processes sharing the same SQLite file.
type SharedStateStorage interface {
	// SaveSharedSession stores a hashed session. TokenHash (and
	// RefreshTokenHash when set) must be hex SHA-256; raw tokens are
	// refused so a caller bug cannot persist a usable secret.
	SaveSharedSession(ctx context.Context, session *SharedSession) error
	// GetSharedSessionByTokenHash returns the live session or
	// ErrSharedSessionInvalid (unknown/expired/revoked).
	GetSharedSessionByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*SharedSession, error)
	// GetSharedSessionByRefreshHash is the refresh-token lookup;
	// expiry is judged against RefreshExpiresAt when set, else
	// ExpiresAt.
	GetSharedSessionByRefreshHash(ctx context.Context, refreshTokenHash string, now time.Time) (*SharedSession, error)
	// RevokeSharedSession revokes by token hash. Idempotent; returns
	// whether a live session was revoked.
	RevokeSharedSession(ctx context.Context, tokenHash string, now time.Time) (revoked bool, err error)
	// RevokeSharedSessionsForSubject revokes every live session of
	// kind+subject (password change, ban, admin disable). Returns
	// how many were revoked.
	RevokeSharedSessionsForSubject(ctx context.Context, kind, subjectID string, now time.Time) (int64, error)
	// ListSharedSessionsForSubject lists live sessions (hashes only)
	// for revocation UIs/audits.
	ListSharedSessionsForSubject(ctx context.Context, kind, subjectID string, now time.Time) ([]*SharedSession, error)
	// RotateSharedSession atomically revokes the session owning
	// refreshTokenHash and inserts newSession. Exactly one concurrent
	// rotation wins; losers get ErrSharedSessionInvalid. This closes
	// the refresh-token replay race.
	RotateSharedSession(ctx context.Context, refreshTokenHash string, newSession *SharedSession, now time.Time) (*SharedSession, error)

	// SaveDeviceChallenge stores a hashed-nonce challenge, enforcing
	// MaxOutstandingDeviceChallenges live challenges.
	SaveDeviceChallenge(ctx context.Context, challenge *DeviceChallengeRecord, now time.Time) error
	// ConsumeDeviceChallenge atomically consumes challenge id iff
	// purpose matches, nonce hashes to the stored hash, and it is
	// unexpired. Exactly one caller wins (UPDATE ... WHERE
	// consumed_at IS NULL on SQLite).
	ConsumeDeviceChallenge(ctx context.Context, id, purpose, nonce string, now time.Time) (*DeviceChallengeRecord, error)

	// LoginLocked reports persisted lockout for account (overall or
	// from ip) and the remaining lock duration.
	LoginLocked(ctx context.Context, account, ip string, now time.Time) (locked bool, retryAfter time.Duration, err error)
	// RecordLoginFailure counts a failure on both counters and locks
	// at maxFailures within window for lockFor. Returns lock state.
	RecordLoginFailure(ctx context.Context, account, ip string, maxFailures int, window, lockFor time.Duration, now time.Time) (locked bool, retryAfter time.Duration, err error)
	// RecordLoginSuccess clears both counters.
	RecordLoginSuccess(ctx context.Context, account, ip string) error

	// AllowRateBucket is the shared fixed-window limiter primitive:
	// atomically increments key's bucket (resetting when expired) and
	// reports allowed + Retry-After. Bounded: expired buckets are
	// purged opportunistically; new keys are denied when the table
	// holds maxBuckets live buckets (key-rotation guard).
	AllowRateBucket(ctx context.Context, key string, limit int, window time.Duration, maxBuckets int, now time.Time) (allowed bool, retryAfter time.Duration, err error)

	// CleanupSharedState deletes expired sessions/challenges/rate
	// buckets, stale login entries, and expired idempotency/
	// verification records. Returns rows deleted.
	CleanupSharedState(ctx context.Context, now time.Time) (int64, error)
}

var (
	_ SharedStateStorage = (*SQLiteStorage)(nil)
	_ SharedStateStorage = (*InMemoryStorage)(nil)
	_ SharedStateStorage = (*PersistentStorage)(nil)
)

// HashSharedToken returns the stored form of a raw session/refresh
// token or challenge nonce.
func HashSharedToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

func loginGuardKeyHashes(account, ip string) []string {
	account = strings.ToLower(strings.TrimSpace(account))
	return []string{
		HashSharedToken("acct:" + account),
		HashSharedToken("acctip:" + account + "|" + strings.TrimSpace(ip)),
	}
}

func validateSharedSession(session *SharedSession) error {
	if session == nil {
		return fmt.Errorf("session is nil")
	}
	if !validTokenHash(session.TokenHash) {
		return fmt.Errorf("session token must be stored as a hex sha256 hash")
	}
	if session.RefreshTokenHash != "" && !validTokenHash(session.RefreshTokenHash) {
		return fmt.Errorf("refresh token must be stored as a hex sha256 hash")
	}
	if session.Kind != SharedSessionKindAdmin && session.Kind != SharedSessionKindClient {
		return fmt.Errorf("session kind must be %q or %q", SharedSessionKindAdmin, SharedSessionKindClient)
	}
	if strings.TrimSpace(session.SubjectID) == "" {
		return fmt.Errorf("session subject_id is required")
	}
	if session.ExpiresAt.IsZero() {
		return fmt.Errorf("session expiry is required")
	}
	return nil
}

func validateDeviceChallenge(challenge *DeviceChallengeRecord) error {
	if challenge == nil {
		return fmt.Errorf("device challenge is nil")
	}
	if strings.TrimSpace(challenge.ID) == "" {
		return fmt.Errorf("device challenge id is required")
	}
	if !validTokenHash(challenge.NonceHash) {
		return fmt.Errorf("device challenge nonce must be stored as a hex sha256 hash")
	}
	if strings.TrimSpace(challenge.Purpose) == "" {
		return fmt.Errorf("device challenge purpose is required")
	}
	if challenge.ExpiresAt.IsZero() {
		return fmt.Errorf("device challenge expiry is required")
	}
	return nil
}

func cloneSharedSession(s *SharedSession) *SharedSession {
	if s == nil {
		return nil
	}
	clone := *s
	return &clone
}

func cloneDeviceChallenge(c *DeviceChallengeRecord) *DeviceChallengeRecord {
	if c == nil {
		return nil
	}
	clone := *c
	return &clone
}

func (s *SharedSession) liveAt(now time.Time) bool {
	return s != nil && s.RevokedAt.IsZero() && now.Before(s.ExpiresAt)
}

func (s *SharedSession) refreshLiveAt(now time.Time) bool {
	if s == nil || !s.RevokedAt.IsZero() || s.RefreshTokenHash == "" {
		return false
	}
	expiry := s.RefreshExpiresAt
	if expiry.IsZero() {
		expiry = s.ExpiresAt
	}
	return now.Before(expiry)
}

func mintRawToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// IssueSharedSession mints a raw session token (and refresh token
// when refreshTTL > 0), stores only hashes, and returns the raw
// tokens exactly once for the cookie/response.
func IssueSharedSession(ctx context.Context, storage Storage, kind, subjectID, username string, ttl, refreshTTL time.Duration, ip, userAgent string) (rawToken, rawRefresh string, session *SharedSession, err error) {
	shared, ok := storage.(SharedStateStorage)
	if !ok {
		return "", "", nil, fmt.Errorf("storage does not support shared sessions")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	rawToken, err = mintRawToken()
	if err != nil {
		return "", "", nil, err
	}
	now := time.Now().UTC()
	session = &SharedSession{
		TokenHash: HashSharedToken(rawToken),
		Kind:      kind,
		SubjectID: strings.TrimSpace(subjectID),
		Username:  strings.TrimSpace(username),
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
		IPAddress: ip,
		UserAgent: userAgent,
	}
	if refreshTTL > 0 {
		rawRefresh, err = mintRawToken()
		if err != nil {
			return "", "", nil, err
		}
		session.RefreshTokenHash = HashSharedToken(rawRefresh)
		session.RefreshExpiresAt = now.Add(refreshTTL)
	}
	if err := shared.SaveSharedSession(ctx, session); err != nil {
		return "", "", nil, err
	}
	return rawToken, rawRefresh, session, nil
}

// LookupSharedSessionByRawToken is the server-side helper for cookie/
// bearer presentation.
func LookupSharedSessionByRawToken(ctx context.Context, storage Storage, rawToken string) (*SharedSession, error) {
	shared, ok := storage.(SharedStateStorage)
	if !ok {
		return nil, fmt.Errorf("storage does not support shared sessions")
	}
	if strings.TrimSpace(rawToken) == "" {
		return nil, ErrSharedSessionInvalid
	}
	return shared.GetSharedSessionByTokenHash(ctx, HashSharedToken(rawToken), time.Now().UTC())
}

// CreateDeviceChallengeRecord mints a challenge, stores its nonce
// hash, and returns the wire form (ID + raw nonce) for the client.
// ttl <= 0 defaults to 5 minutes and is capped at 15 minutes.
func CreateDeviceChallengeRecord(ctx context.Context, storage Storage, purpose string, ttl time.Duration) (*DeviceChallenge, error) {
	shared, ok := storage.(SharedStateStorage)
	if !ok {
		return nil, fmt.Errorf("storage does not support shared device challenges")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	nonce, err := mintRawToken()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	record := &DeviceChallengeRecord{
		ID:        uuid.New().String(),
		NonceHash: HashSharedToken(nonce),
		Purpose:   strings.TrimSpace(purpose),
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	if err := shared.SaveDeviceChallenge(ctx, record, now); err != nil {
		return nil, err
	}
	return &DeviceChallenge{ID: record.ID, Nonce: nonce, Purpose: record.Purpose, ExpiresAt: record.ExpiresAt}, nil
}

// ---- In-memory ----

func (s *InMemoryStorage) ensureSharedMapsLocked() {
	if s.sharedSessions == nil {
		s.sharedSessions = make(map[string]*SharedSession)
	}
	if s.deviceChallenges == nil {
		s.deviceChallenges = make(map[string]*DeviceChallengeRecord)
	}
	if s.loginGuardEntries == nil {
		s.loginGuardEntries = make(map[string]*LoginGuardEntry)
	}
	if s.rateBuckets == nil {
		s.rateBuckets = make(map[string]*RateBucket)
	}
}

func (s *InMemoryStorage) SaveSharedSession(_ context.Context, session *SharedSession) error {
	if err := validateSharedSession(session); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureSharedMapsLocked()
	if _, exists := s.sharedSessions[session.TokenHash]; exists {
		return fmt.Errorf("session already exists")
	}
	if session.RefreshTokenHash != "" {
		for _, existing := range s.sharedSessions {
			if existing.RefreshTokenHash == session.RefreshTokenHash {
				return fmt.Errorf("refresh token already exists")
			}
		}
	}
	s.sharedSessions[session.TokenHash] = cloneSharedSession(session)
	return nil
}

func (s *InMemoryStorage) GetSharedSessionByTokenHash(_ context.Context, tokenHash string, now time.Time) (*SharedSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	session := s.sharedSessions[strings.TrimSpace(tokenHash)]
	if !session.liveAt(now) {
		return nil, ErrSharedSessionInvalid
	}
	return cloneSharedSession(session), nil
}

func (s *InMemoryStorage) GetSharedSessionByRefreshHash(_ context.Context, refreshTokenHash string, now time.Time) (*SharedSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, session := range s.sharedSessions {
		if session.RefreshTokenHash == strings.TrimSpace(refreshTokenHash) && session.refreshLiveAt(now) {
			return cloneSharedSession(session), nil
		}
	}
	return nil, ErrSharedSessionInvalid
}

func (s *InMemoryStorage) RevokeSharedSession(_ context.Context, tokenHash string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session := s.sharedSessions[strings.TrimSpace(tokenHash)]
	if !session.liveAt(now) {
		return false, nil
	}
	session.RevokedAt = now
	return true, nil
}

func (s *InMemoryStorage) RevokeSharedSessionsForSubject(_ context.Context, kind, subjectID string, now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var revoked int64
	for _, session := range s.sharedSessions {
		if session.Kind == kind && session.SubjectID == subjectID && session.liveAt(now) {
			session.RevokedAt = now
			revoked++
		}
	}
	return revoked, nil
}

func (s *InMemoryStorage) ListSharedSessionsForSubject(_ context.Context, kind, subjectID string, now time.Time) ([]*SharedSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*SharedSession
	for _, session := range s.sharedSessions {
		if session.Kind == kind && session.SubjectID == subjectID && session.liveAt(now) {
			out = append(out, cloneSharedSession(session))
		}
	}
	return out, nil
}

func (s *InMemoryStorage) RotateSharedSession(_ context.Context, refreshTokenHash string, newSession *SharedSession, now time.Time) (*SharedSession, error) {
	if err := validateSharedSession(newSession); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureSharedMapsLocked()
	var old *SharedSession
	for _, session := range s.sharedSessions {
		if session.RefreshTokenHash == strings.TrimSpace(refreshTokenHash) && session.refreshLiveAt(now) {
			old = session
			break
		}
	}
	if old == nil {
		return nil, ErrSharedSessionInvalid
	}
	if _, exists := s.sharedSessions[newSession.TokenHash]; exists {
		return nil, fmt.Errorf("session already exists")
	}
	old.RevokedAt = now
	s.sharedSessions[newSession.TokenHash] = cloneSharedSession(newSession)
	return cloneSharedSession(old), nil
}

func (s *InMemoryStorage) SaveDeviceChallenge(_ context.Context, challenge *DeviceChallengeRecord, now time.Time) error {
	if err := validateDeviceChallenge(challenge); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureSharedMapsLocked()
	live := 0
	for id, existing := range s.deviceChallenges {
		if !existing.ConsumedAt.IsZero() || !now.Before(existing.ExpiresAt) {
			delete(s.deviceChallenges, id)
			continue
		}
		live++
	}
	if live >= MaxOutstandingDeviceChallenges {
		return ErrTooManyChallenges
	}
	if _, exists := s.deviceChallenges[challenge.ID]; exists {
		return fmt.Errorf("device challenge already exists")
	}
	s.deviceChallenges[challenge.ID] = cloneDeviceChallenge(challenge)
	return nil
}

func (s *InMemoryStorage) ConsumeDeviceChallenge(_ context.Context, id, purpose, nonce string, now time.Time) (*DeviceChallengeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	challenge := s.deviceChallenges[strings.TrimSpace(id)]
	if challenge == nil || !challenge.ConsumedAt.IsZero() {
		return nil, ErrDeviceChallengeInvalid
	}
	// Consume even on mismatch/expiry: a presented challenge is
	// single-use, so probing cannot retry against the same ID.
	challenge.ConsumedAt = now
	if challenge.Purpose != strings.TrimSpace(purpose) ||
		challenge.NonceHash != HashSharedToken(nonce) ||
		!now.Before(challenge.ExpiresAt) {
		return nil, ErrDeviceChallengeInvalid
	}
	return cloneDeviceChallenge(challenge), nil
}

func (s *InMemoryStorage) LoginLocked(_ context.Context, account, ip string, now time.Time) (bool, time.Duration, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, key := range loginGuardKeyHashes(account, ip) {
		if entry := s.loginGuardEntries[key]; entry != nil && now.Before(entry.LockedUntil) {
			return true, entry.LockedUntil.Sub(now), nil
		}
	}
	return false, 0, nil
}

func (s *InMemoryStorage) RecordLoginFailure(_ context.Context, account, ip string, maxFailures int, window, lockFor time.Duration, now time.Time) (bool, time.Duration, error) {
	if maxFailures <= 0 {
		maxFailures = 5
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	if lockFor <= 0 {
		lockFor = 15 * time.Minute
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureSharedMapsLocked()
	locked := false
	var retry time.Duration
	for _, key := range loginGuardKeyHashes(account, ip) {
		entry := s.loginGuardEntries[key]
		if entry == nil {
			entry = &LoginGuardEntry{KeyHash: key, FirstFailAt: now}
			s.loginGuardEntries[key] = entry
		}
		if now.Sub(entry.FirstFailAt) > window && !now.Before(entry.LockedUntil) {
			entry.Failures = 0
			entry.FirstFailAt = now
		}
		entry.Failures++
		entry.LastSeen = now
		if entry.Failures >= maxFailures {
			entry.LockedUntil = now.Add(lockFor)
			locked = true
			retry = lockFor
		}
	}
	return locked, retry, nil
}

func (s *InMemoryStorage) RecordLoginSuccess(_ context.Context, account, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range loginGuardKeyHashes(account, ip) {
		delete(s.loginGuardEntries, key)
	}
	return nil
}

func (s *InMemoryStorage) AllowRateBucket(_ context.Context, key string, limit int, window time.Duration, maxBuckets int, now time.Time) (bool, time.Duration, error) {
	if limit <= 0 {
		return false, window, nil
	}
	if window <= 0 {
		window = time.Minute
	}
	if maxBuckets <= 0 {
		maxBuckets = 50000
	}
	keyHash := HashSharedToken(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureSharedMapsLocked()
	bucket := s.rateBuckets[keyHash]
	if bucket == nil || !now.Before(bucket.ResetAt) {
		if bucket == nil && len(s.rateBuckets) >= maxBuckets {
			for hash, existing := range s.rateBuckets {
				if !now.Before(existing.ResetAt) {
					delete(s.rateBuckets, hash)
				}
			}
			if len(s.rateBuckets) >= maxBuckets {
				return false, window, nil
			}
		}
		s.rateBuckets[keyHash] = &RateBucket{KeyHash: keyHash, Count: 1, ResetAt: now.Add(window)}
		return true, 0, nil
	}
	if bucket.Count >= limit {
		retry := bucket.ResetAt.Sub(now)
		if retry < time.Second {
			retry = time.Second
		}
		return false, retry, nil
	}
	bucket.Count++
	return true, 0, nil
}

func (s *InMemoryStorage) CleanupSharedState(_ context.Context, now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted int64
	for hash, session := range s.sharedSessions {
		if !session.liveAt(now) && !session.refreshLiveAt(now) {
			delete(s.sharedSessions, hash)
			deleted++
		}
	}
	for id, challenge := range s.deviceChallenges {
		if !challenge.ConsumedAt.IsZero() || !now.Before(challenge.ExpiresAt) {
			delete(s.deviceChallenges, id)
			deleted++
		}
	}
	for hash, bucket := range s.rateBuckets {
		if !now.Before(bucket.ResetAt) {
			delete(s.rateBuckets, hash)
			deleted++
		}
	}
	for hash, entry := range s.loginGuardEntries {
		if now.Sub(entry.LastSeen) > 24*time.Hour && !now.Before(entry.LockedUntil) {
			delete(s.loginGuardEntries, hash)
			deleted++
		}
	}
	for key, record := range s.idempotencyRecords {
		if !now.Before(record.ExpiresAt) {
			delete(s.idempotencyRecords, key)
			deleted++
		}
	}
	for hash, token := range s.emailVerificationTokens {
		if !token.ConsumedAt.IsZero() || !now.Before(token.ExpiresAt) {
			delete(s.emailVerificationTokens, hash)
			deleted++
		}
	}
	return deleted, nil
}

// ---- Persistent (JSON file) wrappers ----
// The file backend is dev/single-process only; these wrappers keep
// the contract complete so restart preserves sessions/challenges.

func (ps *PersistentStorage) SaveSharedSession(ctx context.Context, session *SharedSession) error {
	return ps.applyCtx(ctx, func() error { return ps.backend.SaveSharedSession(ctx, session) })
}

func (ps *PersistentStorage) GetSharedSessionByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*SharedSession, error) {
	return ps.backend.GetSharedSessionByTokenHash(ctx, tokenHash, now)
}

func (ps *PersistentStorage) GetSharedSessionByRefreshHash(ctx context.Context, refreshTokenHash string, now time.Time) (*SharedSession, error) {
	return ps.backend.GetSharedSessionByRefreshHash(ctx, refreshTokenHash, now)
}

func (ps *PersistentStorage) RevokeSharedSession(ctx context.Context, tokenHash string, now time.Time) (bool, error) {
	var revoked bool
	err := ps.applyCtx(ctx, func() error {
		var err error
		revoked, err = ps.backend.RevokeSharedSession(ctx, tokenHash, now)
		return err
	})
	return revoked, err
}

func (ps *PersistentStorage) RevokeSharedSessionsForSubject(ctx context.Context, kind, subjectID string, now time.Time) (int64, error) {
	var revoked int64
	err := ps.applyCtx(ctx, func() error {
		var err error
		revoked, err = ps.backend.RevokeSharedSessionsForSubject(ctx, kind, subjectID, now)
		return err
	})
	return revoked, err
}

func (ps *PersistentStorage) ListSharedSessionsForSubject(ctx context.Context, kind, subjectID string, now time.Time) ([]*SharedSession, error) {
	return ps.backend.ListSharedSessionsForSubject(ctx, kind, subjectID, now)
}

func (ps *PersistentStorage) RotateSharedSession(ctx context.Context, refreshTokenHash string, newSession *SharedSession, now time.Time) (*SharedSession, error) {
	var old *SharedSession
	err := ps.applyCtx(ctx, func() error {
		var err error
		old, err = ps.backend.RotateSharedSession(ctx, refreshTokenHash, newSession, now)
		return err
	})
	return old, err
}

func (ps *PersistentStorage) SaveDeviceChallenge(ctx context.Context, challenge *DeviceChallengeRecord, now time.Time) error {
	return ps.applyCtx(ctx, func() error { return ps.backend.SaveDeviceChallenge(ctx, challenge, now) })
}

func (ps *PersistentStorage) ConsumeDeviceChallenge(ctx context.Context, id, purpose, nonce string, now time.Time) (*DeviceChallengeRecord, error) {
	var record *DeviceChallengeRecord
	err := ps.applyCtx(ctx, func() error {
		var err error
		record, err = ps.backend.ConsumeDeviceChallenge(ctx, id, purpose, nonce, now)
		return err
	})
	return record, err
}

func (ps *PersistentStorage) LoginLocked(ctx context.Context, account, ip string, now time.Time) (bool, time.Duration, error) {
	return ps.backend.LoginLocked(ctx, account, ip, now)
}

func (ps *PersistentStorage) RecordLoginFailure(ctx context.Context, account, ip string, maxFailures int, window, lockFor time.Duration, now time.Time) (bool, time.Duration, error) {
	var locked bool
	var retry time.Duration
	err := ps.applyCtx(ctx, func() error {
		var err error
		locked, retry, err = ps.backend.RecordLoginFailure(ctx, account, ip, maxFailures, window, lockFor, now)
		return err
	})
	return locked, retry, err
}

func (ps *PersistentStorage) RecordLoginSuccess(ctx context.Context, account, ip string) error {
	return ps.applyCtx(ctx, func() error { return ps.backend.RecordLoginSuccess(ctx, account, ip) })
}

func (ps *PersistentStorage) AllowRateBucket(ctx context.Context, key string, limit int, window time.Duration, maxBuckets int, now time.Time) (bool, time.Duration, error) {
	var allowed bool
	var retry time.Duration
	err := ps.applyCtx(ctx, func() error {
		var err error
		allowed, retry, err = ps.backend.AllowRateBucket(ctx, key, limit, window, maxBuckets, now)
		return err
	})
	return allowed, retry, err
}

func (ps *PersistentStorage) CleanupSharedState(ctx context.Context, now time.Time) (int64, error) {
	var deleted int64
	err := ps.applyCtx(ctx, func() error {
		var err error
		deleted, err = ps.backend.CleanupSharedState(ctx, now)
		return err
	})
	return deleted, err
}
