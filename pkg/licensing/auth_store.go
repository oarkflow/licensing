package licensing

// Enterprise-auth persistence (v0.3.0): admin MFA enrollments,
// recovery codes, OIDC identities, and short-lived auth challenges.
//
// Real persistence: when storage is *SQLiteStorage the tables below
// live in the same database; their DDL (authDDL) is folded into the
// schema-v3 migration in store_migrate.go (the lazy ensure in this
// file is only an idempotent safety net). Other backends (memory/file) get the
// in-memory store: MFA/SSO state then does NOT survive restart,
// which is fail-closed for challenges but means enrollments must be
// redone; production must use SQLite (already enforced for prod).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"
)

// AdminMFA is one admin's TOTP enrollment. SecretEncrypted is the
// master-key envelope (enc:v1:...) when a master key is configured;
// in dev without a master key it is the plaintext base32 secret and
// enrollment warns loudly (prod enrollment is refused without one).
type AdminMFA struct {
	UserID          string
	SecretEncrypted string
	Algorithm       string // SHA1 | SHA256
	Enabled         bool   // false = pending confirmation
	LastCounter     int64  // last accepted TOTP counter; -1 = none
	CreatedAt       time.Time
	ConfirmedAt     time.Time
}

// RecoveryCodeRecord stores only a domain-separated SHA-256 hash.
type RecoveryCodeRecord struct {
	UserID    string
	CodeHash  string
	CreatedAt time.Time
	UsedAt    time.Time
}

// OIDCIdentity links an IdP subject to an admin account. The link is
// by (Issuer, Subject) only — email is informational, never a key.
type OIDCIdentity struct {
	Issuer    string
	Subject   string
	UserID    string
	Email     string
	CreatedAt time.Time
	LastLogin time.Time
}

// AuthChallenge is a short-lived, single-purpose, bound challenge
// (MFA login step, step-up, OIDC flow state). Only the hash of the
// bearer token is stored.
type AuthChallenge struct {
	TokenHash string
	Purpose   string // "mfa_login" | "step_up" | "oidc_flow"
	UserID    string
	Username  string
	Binding   string // e.g. IP + user-agent hash; mismatch rejects
	Data      string // purpose-specific (OIDC nonce/verifier, encrypted at rest by caller if needed)
	Attempts  int
	CreatedAt time.Time
	ExpiresAt time.Time
}

var ErrAuthChallengeInvalid = errors.New("auth challenge is invalid, expired, or already used")

// AuthStore is the persistence contract for enterprise auth.
type AuthStore interface {
	GetAdminMFA(ctx context.Context, userID string) (*AdminMFA, error) // (nil,nil) = none
	SaveAdminMFA(ctx context.Context, mfa *AdminMFA) error
	DeleteAdminMFA(ctx context.Context, userID string) error
	// UpdateMFALastCounter atomically advances the replay counter;
	// false = counter already consumed (replay) or enrollment gone.
	UpdateMFALastCounter(ctx context.Context, userID string, counter int64) (bool, error)

	ReplaceRecoveryCodes(ctx context.Context, userID string, hashes []string, now time.Time) error
	// ConsumeRecoveryCode atomically marks one code used; false = no match/already used.
	ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, now time.Time) (bool, error)
	CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error)

	GetOIDCIdentity(ctx context.Context, issuer, subject string) (*OIDCIdentity, error)
	SaveOIDCIdentity(ctx context.Context, identity *OIDCIdentity) error
	ListOIDCIdentitiesForUser(ctx context.Context, userID string) ([]*OIDCIdentity, error)
	DeleteOIDCIdentity(ctx context.Context, issuer, subject string) error

	SaveAuthChallenge(ctx context.Context, challenge *AuthChallenge) error
	// ConsumeAuthChallenge atomically deletes+returns the challenge
	// when purpose/binding match and it is unexpired. Exactly one
	// caller wins. Wrong binding burns the challenge (fail closed).
	ConsumeAuthChallenge(ctx context.Context, tokenHash, purpose, binding string, now time.Time) (*AuthChallenge, error)
	// RecordChallengeAttempt increments attempts; returns new count.
	RecordChallengeAttempt(ctx context.Context, tokenHash string) (int, error)
	DeleteAuthChallenge(ctx context.Context, tokenHash string) error
}

// authStoreFor picks SQLite persistence when available.
func authStoreFor(storage Storage) AuthStore {
	if sqlite, ok := storage.(*SQLiteStorage); ok && sqlite != nil && sqlite.db != nil {
		return &sqliteAuthStore{storage: sqlite}
	}
	return newMemoryAuthStore()
}

// --- In-memory (tests / non-SQLite backends) ---------------------------------

type memoryAuthStore struct {
	mu         sync.Mutex
	mfa        map[string]*AdminMFA
	recovery   map[string][]*RecoveryCodeRecord
	identities map[string]*OIDCIdentity // issuer\x00subject
	challenges map[string]*AuthChallenge
}

func newMemoryAuthStore() *memoryAuthStore {
	return &memoryAuthStore{
		mfa:        map[string]*AdminMFA{},
		recovery:   map[string][]*RecoveryCodeRecord{},
		identities: map[string]*OIDCIdentity{},
		challenges: map[string]*AuthChallenge{},
	}
}

func cloneMFA(m *AdminMFA) *AdminMFA {
	if m == nil {
		return nil
	}
	copied := *m
	return &copied
}

func (s *memoryAuthStore) GetAdminMFA(_ context.Context, userID string) (*AdminMFA, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneMFA(s.mfa[userID]), nil
}

func (s *memoryAuthStore) SaveAdminMFA(_ context.Context, mfa *AdminMFA) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mfa[mfa.UserID] = cloneMFA(mfa)
	return nil
}

func (s *memoryAuthStore) DeleteAdminMFA(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.mfa, userID)
	delete(s.recovery, userID)
	return nil
}

func (s *memoryAuthStore) UpdateMFALastCounter(_ context.Context, userID string, counter int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mfa := s.mfa[userID]
	if mfa == nil || !mfa.Enabled || counter <= mfa.LastCounter {
		return false, nil
	}
	mfa.LastCounter = counter
	return true, nil
}

func (s *memoryAuthStore) ReplaceRecoveryCodes(_ context.Context, userID string, hashes []string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	records := make([]*RecoveryCodeRecord, 0, len(hashes))
	for _, hash := range hashes {
		records = append(records, &RecoveryCodeRecord{UserID: userID, CodeHash: hash, CreatedAt: now})
	}
	s.recovery[userID] = records
	return nil
}

func (s *memoryAuthStore) ConsumeRecoveryCode(_ context.Context, userID, codeHash string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, record := range s.recovery[userID] {
		if record.CodeHash == codeHash && record.UsedAt.IsZero() {
			record.UsedAt = now
			return true, nil
		}
	}
	return false, nil
}

func (s *memoryAuthStore) CountUnusedRecoveryCodes(_ context.Context, userID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, record := range s.recovery[userID] {
		if record.UsedAt.IsZero() {
			count++
		}
	}
	return count, nil
}

func identityKey(issuer, subject string) string { return issuer + "\x00" + subject }

func (s *memoryAuthStore) GetOIDCIdentity(_ context.Context, issuer, subject string) (*OIDCIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	identity := s.identities[identityKey(issuer, subject)]
	if identity == nil {
		return nil, nil
	}
	copied := *identity
	return &copied, nil
}

func (s *memoryAuthStore) SaveOIDCIdentity(_ context.Context, identity *OIDCIdentity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := *identity
	s.identities[identityKey(identity.Issuer, identity.Subject)] = &copied
	return nil
}

func (s *memoryAuthStore) ListOIDCIdentitiesForUser(_ context.Context, userID string) ([]*OIDCIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*OIDCIdentity
	for _, identity := range s.identities {
		if identity.UserID == userID {
			copied := *identity
			out = append(out, &copied)
		}
	}
	return out, nil
}

func (s *memoryAuthStore) DeleteOIDCIdentity(_ context.Context, issuer, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.identities, identityKey(issuer, subject))
	return nil
}

func (s *memoryAuthStore) SaveAuthChallenge(_ context.Context, challenge *AuthChallenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copied := *challenge
	s.challenges[challenge.TokenHash] = &copied
	return nil
}

func (s *memoryAuthStore) ConsumeAuthChallenge(_ context.Context, tokenHash, purpose, binding string, now time.Time) (*AuthChallenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	challenge := s.challenges[tokenHash]
	if challenge == nil {
		return nil, ErrAuthChallengeInvalid
	}
	// Burn on any consume attempt: wrong purpose/binding/expiry must
	// not leave a reusable challenge behind.
	delete(s.challenges, tokenHash)
	if challenge.Purpose != purpose || challenge.Binding != binding || !now.Before(challenge.ExpiresAt) {
		return nil, ErrAuthChallengeInvalid
	}
	copied := *challenge
	return &copied, nil
}

func (s *memoryAuthStore) RecordChallengeAttempt(_ context.Context, tokenHash string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	challenge := s.challenges[tokenHash]
	if challenge == nil {
		return 0, ErrAuthChallengeInvalid
	}
	challenge.Attempts++
	return challenge.Attempts, nil
}

func (s *memoryAuthStore) DeleteAuthChallenge(_ context.Context, tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.challenges, tokenHash)
	return nil
}

// PeekAuthChallenge is used by the MFA service to validate a login
// challenge across multiple code attempts without consuming it on a
// typo. Memory + SQLite implementations expose it via interface
// assertion; it is NOT part of AuthStore because generic callers
// must consume.
type authChallengePeeker interface {
	PeekAuthChallenge(ctx context.Context, tokenHash string) (*AuthChallenge, error)
}

func (s *memoryAuthStore) PeekAuthChallenge(_ context.Context, tokenHash string) (*AuthChallenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	challenge := s.challenges[tokenHash]
	if challenge == nil {
		return nil, ErrAuthChallengeInvalid
	}
	copied := *challenge
	return &copied, nil
}

// --- SQLite ------------------------------------------------------------------

type sqliteAuthStore struct {
	storage   *SQLiteStorage
	ensureMu  sync.Mutex
	ensured   bool
	ensureErr error
}

var authDDL = []string{
	`CREATE TABLE IF NOT EXISTS admin_mfa (
		user_id TEXT PRIMARY KEY,
		secret_encrypted TEXT NOT NULL,
		algorithm TEXT NOT NULL DEFAULT 'SHA1',
		enabled INTEGER NOT NULL DEFAULT 0,
		last_counter INTEGER NOT NULL DEFAULT -1,
		created_at INTEGER NOT NULL,
		confirmed_at INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS admin_recovery_codes (
		user_id TEXT NOT NULL,
		code_hash TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		used_at INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (user_id, code_hash)
	)`,
	`CREATE TABLE IF NOT EXISTS oidc_identities (
		issuer TEXT NOT NULL,
		subject TEXT NOT NULL,
		user_id TEXT NOT NULL,
		email TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		last_login INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (issuer, subject)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_oidc_identities_user ON oidc_identities(user_id)`,
	`CREATE TABLE IF NOT EXISTS auth_challenges (
		token_hash TEXT PRIMARY KEY,
		purpose TEXT NOT NULL,
		user_id TEXT NOT NULL DEFAULT '',
		username TEXT NOT NULL DEFAULT '',
		binding TEXT NOT NULL DEFAULT '',
		data TEXT NOT NULL DEFAULT '',
		attempts INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	)`,
}

func (s *sqliteAuthStore) ensure(ctx context.Context) error {
	s.ensureMu.Lock()
	defer s.ensureMu.Unlock()
	if s.ensured {
		return s.ensureErr
	}
	for _, stmt := range authDDL {
		if _, err := s.storage.q(ctx).ExecContext(ctx, stmt); err != nil {
			s.ensureErr = fmt.Errorf("auth schema: %w", err)
			return s.ensureErr
		}
	}
	s.ensured = true
	return nil
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func timeFromUnix(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(v, 0).UTC()
}

func (s *sqliteAuthStore) GetAdminMFA(ctx context.Context, userID string) (*AdminMFA, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	var mfa AdminMFA
	var enabled int
	var createdAt, confirmedAt int64
	err := s.storage.q(ctx).QueryRowContext(ctx,
		`SELECT user_id, secret_encrypted, algorithm, enabled, last_counter, created_at, confirmed_at
		 FROM admin_mfa WHERE user_id = ?`, userID).
		Scan(&mfa.UserID, &mfa.SecretEncrypted, &mfa.Algorithm, &enabled, &mfa.LastCounter, &createdAt, &confirmedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	mfa.Enabled = enabled != 0
	mfa.CreatedAt = timeFromUnix(createdAt)
	mfa.ConfirmedAt = timeFromUnix(confirmedAt)
	return &mfa, nil
}

func (s *sqliteAuthStore) SaveAdminMFA(ctx context.Context, mfa *AdminMFA) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	enabled := 0
	if mfa.Enabled {
		enabled = 1
	}
	_, err := s.storage.q(ctx).ExecContext(ctx,
		`INSERT INTO admin_mfa (user_id, secret_encrypted, algorithm, enabled, last_counter, created_at, confirmed_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(user_id) DO UPDATE SET secret_encrypted=excluded.secret_encrypted,
		   algorithm=excluded.algorithm, enabled=excluded.enabled,
		   last_counter=excluded.last_counter, confirmed_at=excluded.confirmed_at`,
		mfa.UserID, mfa.SecretEncrypted, mfa.Algorithm, enabled, mfa.LastCounter,
		unixOrZero(mfa.CreatedAt), unixOrZero(mfa.ConfirmedAt))
	return err
}

func (s *sqliteAuthStore) DeleteAdminMFA(ctx context.Context, userID string) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	if _, err := s.storage.q(ctx).ExecContext(ctx, `DELETE FROM admin_mfa WHERE user_id = ?`, userID); err != nil {
		return err
	}
	_, err := s.storage.q(ctx).ExecContext(ctx, `DELETE FROM admin_recovery_codes WHERE user_id = ?`, userID)
	return err
}

func (s *sqliteAuthStore) UpdateMFALastCounter(ctx context.Context, userID string, counter int64) (bool, error) {
	if err := s.ensure(ctx); err != nil {
		return false, err
	}
	res, err := s.storage.q(ctx).ExecContext(ctx,
		`UPDATE admin_mfa SET last_counter = ? WHERE user_id = ? AND enabled = 1 AND last_counter < ?`,
		counter, userID, counter)
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	return rows == 1, nil
}

func (s *sqliteAuthStore) ReplaceRecoveryCodes(ctx context.Context, userID string, hashes []string, now time.Time) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	if _, err := s.storage.q(ctx).ExecContext(ctx, `DELETE FROM admin_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, hash := range hashes {
		if _, err := s.storage.q(ctx).ExecContext(ctx,
			`INSERT INTO admin_recovery_codes (user_id, code_hash, created_at, used_at) VALUES (?, ?, ?, 0)`,
			userID, hash, now.Unix()); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqliteAuthStore) ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, now time.Time) (bool, error) {
	if err := s.ensure(ctx); err != nil {
		return false, err
	}
	res, err := s.storage.q(ctx).ExecContext(ctx,
		`UPDATE admin_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at = 0`,
		now.Unix(), userID, codeHash)
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	return rows == 1, nil
}

func (s *sqliteAuthStore) CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error) {
	if err := s.ensure(ctx); err != nil {
		return 0, err
	}
	var count int
	err := s.storage.q(ctx).QueryRowContext(ctx,
		`SELECT COUNT(*) FROM admin_recovery_codes WHERE user_id = ? AND used_at = 0`, userID).Scan(&count)
	return count, err
}

func scanOIDCIdentity(scanner interface{ Scan(...any) error }) (*OIDCIdentity, error) {
	var identity OIDCIdentity
	var createdAt, lastLogin int64
	if err := scanner.Scan(&identity.Issuer, &identity.Subject, &identity.UserID, &identity.Email, &createdAt, &lastLogin); err != nil {
		return nil, err
	}
	identity.CreatedAt = timeFromUnix(createdAt)
	identity.LastLogin = timeFromUnix(lastLogin)
	return &identity, nil
}

const oidcIdentitySelect = `SELECT issuer, subject, user_id, email, created_at, last_login FROM oidc_identities`

func (s *sqliteAuthStore) GetOIDCIdentity(ctx context.Context, issuer, subject string) (*OIDCIdentity, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	identity, err := scanOIDCIdentity(s.storage.q(ctx).QueryRowContext(ctx,
		oidcIdentitySelect+` WHERE issuer = ? AND subject = ?`, issuer, subject))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return identity, err
}

func (s *sqliteAuthStore) SaveOIDCIdentity(ctx context.Context, identity *OIDCIdentity) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	_, err := s.storage.q(ctx).ExecContext(ctx,
		`INSERT INTO oidc_identities (issuer, subject, user_id, email, created_at, last_login)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(issuer, subject) DO UPDATE SET user_id=excluded.user_id,
		   email=excluded.email, last_login=excluded.last_login`,
		identity.Issuer, identity.Subject, identity.UserID, identity.Email,
		unixOrZero(identity.CreatedAt), unixOrZero(identity.LastLogin))
	return err
}

func (s *sqliteAuthStore) ListOIDCIdentitiesForUser(ctx context.Context, userID string) ([]*OIDCIdentity, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	rows, err := s.storage.q(ctx).QueryContext(ctx, oidcIdentitySelect+` WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*OIDCIdentity
	for rows.Next() {
		identity, err := scanOIDCIdentity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, identity)
	}
	return out, rows.Err()
}

func (s *sqliteAuthStore) DeleteOIDCIdentity(ctx context.Context, issuer, subject string) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	_, err := s.storage.q(ctx).ExecContext(ctx,
		`DELETE FROM oidc_identities WHERE issuer = ? AND subject = ?`, issuer, subject)
	return err
}

func (s *sqliteAuthStore) SaveAuthChallenge(ctx context.Context, challenge *AuthChallenge) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	// Opportunistic purge keeps the table bounded.
	_, _ = s.storage.q(ctx).ExecContext(ctx, `DELETE FROM auth_challenges WHERE expires_at < ?`, time.Now().Unix())
	_, err := s.storage.q(ctx).ExecContext(ctx,
		`INSERT INTO auth_challenges (token_hash, purpose, user_id, username, binding, data, attempts, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		challenge.TokenHash, challenge.Purpose, challenge.UserID, challenge.Username,
		challenge.Binding, challenge.Data, challenge.Attempts,
		unixOrZero(challenge.CreatedAt), unixOrZero(challenge.ExpiresAt))
	return err
}

func scanAuthChallenge(scanner interface{ Scan(...any) error }) (*AuthChallenge, error) {
	var challenge AuthChallenge
	var createdAt, expiresAt int64
	if err := scanner.Scan(&challenge.TokenHash, &challenge.Purpose, &challenge.UserID, &challenge.Username,
		&challenge.Binding, &challenge.Data, &challenge.Attempts, &createdAt, &expiresAt); err != nil {
		return nil, err
	}
	challenge.CreatedAt = timeFromUnix(createdAt)
	challenge.ExpiresAt = timeFromUnix(expiresAt)
	return &challenge, nil
}

const authChallengeSelect = `SELECT token_hash, purpose, user_id, username, binding, data, attempts, created_at, expires_at FROM auth_challenges`

func (s *sqliteAuthStore) PeekAuthChallenge(ctx context.Context, tokenHash string) (*AuthChallenge, error) {
	if err := s.ensure(ctx); err != nil {
		return nil, err
	}
	challenge, err := scanAuthChallenge(s.storage.q(ctx).QueryRowContext(ctx,
		authChallengeSelect+` WHERE token_hash = ?`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAuthChallengeInvalid
	}
	return challenge, err
}

func (s *sqliteAuthStore) ConsumeAuthChallenge(ctx context.Context, tokenHash, purpose, binding string, now time.Time) (*AuthChallenge, error) {
	challenge, err := s.PeekAuthChallenge(ctx, tokenHash)
	if err != nil {
		return nil, err
	}
	// Delete first (burn on any attempt); only the deleter proceeds.
	res, err := s.storage.q(ctx).ExecContext(ctx, `DELETE FROM auth_challenges WHERE token_hash = ?`, tokenHash)
	if err != nil {
		return nil, err
	}
	if rows, _ := res.RowsAffected(); rows != 1 {
		return nil, ErrAuthChallengeInvalid
	}
	if challenge.Purpose != purpose || challenge.Binding != binding || !now.Before(challenge.ExpiresAt) {
		return nil, ErrAuthChallengeInvalid
	}
	return challenge, nil
}

func (s *sqliteAuthStore) RecordChallengeAttempt(ctx context.Context, tokenHash string) (int, error) {
	if err := s.ensure(ctx); err != nil {
		return 0, err
	}
	if _, err := s.storage.q(ctx).ExecContext(ctx,
		`UPDATE auth_challenges SET attempts = attempts + 1 WHERE token_hash = ?`, tokenHash); err != nil {
		return 0, err
	}
	challenge, err := s.PeekAuthChallenge(ctx, tokenHash)
	if err != nil {
		return 0, err
	}
	return challenge.Attempts, nil
}

func (s *sqliteAuthStore) DeleteAuthChallenge(ctx context.Context, tokenHash string) error {
	if err := s.ensure(ctx); err != nil {
		return err
	}
	_, err := s.storage.q(ctx).ExecContext(ctx, `DELETE FROM auth_challenges WHERE token_hash = ?`, tokenHash)
	return err
}
