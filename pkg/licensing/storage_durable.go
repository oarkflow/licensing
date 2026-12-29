package licensing

// Durable cross-restart state (0.2.0): email-verification tokens,
// idempotency records, and the revocation-manifest serial counter.
//
// Before 0.2.0 these lived in process memory (api_security.go /
// core_manifest.go), so a restart invalidated outstanding verification
// links, forgot idempotency keys (a retried POST could execute twice),
// and could re-issue a manifest serial lower than one already served.
//
// This file is the storage contract plus the in-memory, SQLite, and
// JSON-file (PersistentStorage) implementations. HTTP wiring stays with
// the server: it should call IssueEmailVerificationToken /
// ConsumeEmailVerificationToken and Get/SaveIdempotencyRecord through
// the DurableStateStorage interface instead of the in-process maps.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// ErrVerificationTokenInvalid covers unknown, expired, and already
	// consumed verification tokens (deliberately indistinguishable).
	ErrVerificationTokenInvalid = errors.New("verification token is invalid, expired, or already used")
	// ErrIdempotencyConflict: a live record exists for (scope, key) with
	// a different request hash — the key was reused for another request.
	ErrIdempotencyConflict = errors.New("idempotency key already used for a different request")
)

// EmailVerificationToken is the stored form of an email-verification
// (or password-set) token. Only the SHA-256 hash of the raw token is
// ever persisted; the raw token exists only in the emailed link.
type EmailVerificationToken struct {
	TokenHash  string    `json:"token_hash"`
	ClientID   string    `json:"client_id"`
	Email      string    `json:"email,omitempty"`
	Purpose    string    `json:"purpose"` // e.g. "email_verification", "password_set"
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	ConsumedAt time.Time `json:"consumed_at,omitempty"`
}

// IdempotencyRecord is a stored response for an Idempotency-Key,
// scoped by actor+endpoint (the server builds the scope string).
type IdempotencyRecord struct {
	Scope        string    `json:"scope"`
	Key          string    `json:"key"`
	RequestHash  string    `json:"request_hash"` // hex SHA-256 of method+path+body
	Status       int       `json:"status"`
	ResponseBody []byte    `json:"response_body,omitempty"`
	ContentType  string    `json:"content_type,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// DurableStateStorage is implemented by SQLiteStorage,
// InMemoryStorage, and PersistentStorage.
type DurableStateStorage interface {
	// SaveEmailVerificationToken stores a hashed token. TokenHash must
	// be a hex SHA-256 (see HashEmailVerificationToken); raw tokens are
	// refused so a caller bug cannot persist a usable secret.
	SaveEmailVerificationToken(ctx context.Context, token *EmailVerificationToken) error
	// ConsumeEmailVerificationToken atomically marks the token consumed
	// and returns it. Exactly one caller wins; expired tokens are
	// consumed-and-rejected (single-use even when expired).
	ConsumeEmailVerificationToken(ctx context.Context, tokenHash string, now time.Time) (*EmailVerificationToken, error)
	// DeleteEmailVerificationTokensForClient revokes outstanding
	// (unconsumed) tokens for a client+purpose, e.g. before re-issue.
	DeleteEmailVerificationTokensForClient(ctx context.Context, clientID, purpose string) error
	// GetIdempotencyRecord returns the live record for (scope, key), or
	// (nil, nil) when absent/expired. Expired records are purged.
	GetIdempotencyRecord(ctx context.Context, scope, key string, now time.Time) (*IdempotencyRecord, error)
	// SaveIdempotencyRecord stores the record if no live record exists
	// for (scope, key). stored=false means a live record with the same
	// request hash already existed (replay that one). A live record
	// with a different request hash yields ErrIdempotencyConflict.
	SaveIdempotencyRecord(ctx context.Context, record *IdempotencyRecord) (stored bool, err error)
	// NextManifestSerial returns a strictly increasing revocation
	// manifest serial, persisted across restarts. The first allocation
	// seeds from the current time in nanoseconds so serials stay above
	// the pre-0.2.0 process-local time-based values.
	NextManifestSerial(ctx context.Context) (uint64, error)
}

var (
	_ DurableStateStorage = (*SQLiteStorage)(nil)
	_ DurableStateStorage = (*InMemoryStorage)(nil)
	_ DurableStateStorage = (*PersistentStorage)(nil)
)

// HashEmailVerificationToken returns the stored form of a raw token.
func HashEmailVerificationToken(rawToken string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawToken)))
	return hex.EncodeToString(sum[:])
}

// HashIdempotencyRequest hashes a request for idempotency comparison.
func HashIdempotencyRequest(method, path string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(strings.ToUpper(strings.TrimSpace(method))))
	h.Write([]byte{0})
	h.Write([]byte(path))
	h.Write([]byte{0})
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func validTokenHash(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}

func validateEmailVerificationToken(token *EmailVerificationToken) error {
	if token == nil {
		return fmt.Errorf("verification token is nil")
	}
	if !validTokenHash(token.TokenHash) {
		return fmt.Errorf("verification token must be stored as a hex sha256 hash")
	}
	if strings.TrimSpace(token.ClientID) == "" {
		return fmt.Errorf("verification token client_id is required")
	}
	if strings.TrimSpace(token.Purpose) == "" {
		return fmt.Errorf("verification token purpose is required")
	}
	if token.ExpiresAt.IsZero() {
		return fmt.Errorf("verification token expiry is required")
	}
	return nil
}

func validateIdempotencyRecord(record *IdempotencyRecord) error {
	if record == nil {
		return fmt.Errorf("idempotency record is nil")
	}
	if strings.TrimSpace(record.Scope) == "" || strings.TrimSpace(record.Key) == "" {
		return fmt.Errorf("idempotency scope and key are required")
	}
	if len(record.Key) > 128 {
		return fmt.Errorf("idempotency key is too long")
	}
	if !validTokenHash(record.RequestHash) {
		return fmt.Errorf("idempotency request hash must be a hex sha256")
	}
	if record.Status < 100 || record.Status > 599 {
		return fmt.Errorf("idempotency status is invalid")
	}
	if record.ExpiresAt.IsZero() {
		return fmt.Errorf("idempotency record expiry is required")
	}
	return nil
}

func cloneEmailVerificationToken(token *EmailVerificationToken) *EmailVerificationToken {
	if token == nil {
		return nil
	}
	clone := *token
	return &clone
}

func cloneIdempotencyRecord(record *IdempotencyRecord) *IdempotencyRecord {
	if record == nil {
		return nil
	}
	clone := *record
	clone.ResponseBody = append([]byte(nil), record.ResponseBody...)
	return &clone
}

func idempotencyMapKey(scope, key string) string { return scope + "\x00" + key }

// IssueEmailVerificationToken mints a raw verification token, revokes
// prior outstanding tokens for the same client+purpose, and stores
// only its hash. The raw token is returned exactly once (for the
// emailed link). ttl <= 0 defaults to 24h; ttl is capped at 7 days.
func IssueEmailVerificationToken(ctx context.Context, storage Storage, clientID, email, purpose string, ttl time.Duration) (string, *EmailVerificationToken, error) {
	durable, ok := storage.(DurableStateStorage)
	if !ok {
		return "", nil, fmt.Errorf("storage does not support durable verification tokens")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if ttl > 7*24*time.Hour {
		ttl = 7 * 24 * time.Hour
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	rawToken := base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now().UTC()
	record := &EmailVerificationToken{
		TokenHash: HashEmailVerificationToken(rawToken),
		ClientID:  strings.TrimSpace(clientID),
		Email:     normalizeEmail(email),
		Purpose:   strings.TrimSpace(purpose),
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	if err := durable.DeleteEmailVerificationTokensForClient(ctx, record.ClientID, record.Purpose); err != nil {
		return "", nil, err
	}
	if err := durable.SaveEmailVerificationToken(ctx, record); err != nil {
		return "", nil, err
	}
	return rawToken, record, nil
}

// ConsumeEmailVerificationTokenByRawToken is the server-side helper:
// hash the presented raw token and consume it atomically.
func ConsumeEmailVerificationTokenByRawToken(ctx context.Context, storage Storage, rawToken string) (*EmailVerificationToken, error) {
	durable, ok := storage.(DurableStateStorage)
	if !ok {
		return nil, fmt.Errorf("storage does not support durable verification tokens")
	}
	if strings.TrimSpace(rawToken) == "" {
		return nil, ErrVerificationTokenInvalid
	}
	return durable.ConsumeEmailVerificationToken(ctx, HashEmailVerificationToken(rawToken), time.Now().UTC())
}

// ---- In-memory ----

func (s *InMemoryStorage) SaveEmailVerificationToken(_ context.Context, token *EmailVerificationToken) error {
	if err := validateEmailVerificationToken(token); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.emailVerificationTokens == nil {
		s.emailVerificationTokens = make(map[string]*EmailVerificationToken)
	}
	if _, exists := s.emailVerificationTokens[token.TokenHash]; exists {
		return fmt.Errorf("verification token already exists")
	}
	s.emailVerificationTokens[token.TokenHash] = cloneEmailVerificationToken(token)
	return nil
}

func (s *InMemoryStorage) ConsumeEmailVerificationToken(_ context.Context, tokenHash string, now time.Time) (*EmailVerificationToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.emailVerificationTokens[strings.TrimSpace(tokenHash)]
	if !ok || token == nil || !token.ConsumedAt.IsZero() {
		return nil, ErrVerificationTokenInvalid
	}
	token.ConsumedAt = now // single-use even when expired
	if !now.Before(token.ExpiresAt) {
		return nil, ErrVerificationTokenInvalid
	}
	return cloneEmailVerificationToken(token), nil
}

func (s *InMemoryStorage) DeleteEmailVerificationTokensForClient(_ context.Context, clientID, purpose string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for hash, token := range s.emailVerificationTokens {
		if token != nil && token.ClientID == clientID && token.Purpose == purpose && token.ConsumedAt.IsZero() {
			delete(s.emailVerificationTokens, hash)
		}
	}
	return nil
}

func (s *InMemoryStorage) GetIdempotencyRecord(_ context.Context, scope, key string, now time.Time) (*IdempotencyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.idempotencyRecords[idempotencyMapKey(scope, key)]
	if !ok || record == nil {
		return nil, nil
	}
	if !now.Before(record.ExpiresAt) {
		delete(s.idempotencyRecords, idempotencyMapKey(scope, key))
		return nil, nil
	}
	return cloneIdempotencyRecord(record), nil
}

func (s *InMemoryStorage) SaveIdempotencyRecord(_ context.Context, record *IdempotencyRecord) (bool, error) {
	if err := validateIdempotencyRecord(record); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idempotencyRecords == nil {
		s.idempotencyRecords = make(map[string]*IdempotencyRecord)
	}
	mapKey := idempotencyMapKey(record.Scope, record.Key)
	if existing, ok := s.idempotencyRecords[mapKey]; ok && existing != nil {
		now := record.CreatedAt
		if now.IsZero() {
			now = time.Now().UTC()
		}
		if now.Before(existing.ExpiresAt) {
			if existing.RequestHash != record.RequestHash {
				return false, ErrIdempotencyConflict
			}
			return false, nil
		}
	}
	s.idempotencyRecords[mapKey] = cloneIdempotencyRecord(record)
	return true, nil
}

func (s *InMemoryStorage) NextManifestSerial(_ context.Context) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.manifestSerial == 0 {
		s.manifestSerial = uint64(time.Now().UTC().UnixNano())
	}
	s.manifestSerial++
	return s.manifestSerial, nil
}

// ---- Persistent (JSON file) wrappers ----

func (ps *PersistentStorage) SaveEmailVerificationToken(ctx context.Context, token *EmailVerificationToken) error {
	return ps.applyCtx(ctx, func() error { return ps.backend.SaveEmailVerificationToken(ctx, token) })
}

func (ps *PersistentStorage) ConsumeEmailVerificationToken(ctx context.Context, tokenHash string, now time.Time) (*EmailVerificationToken, error) {
	var token *EmailVerificationToken
	err := ps.applyCtx(ctx, func() error {
		var err error
		token, err = ps.backend.ConsumeEmailVerificationToken(ctx, tokenHash, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return token, nil
}

func (ps *PersistentStorage) DeleteEmailVerificationTokensForClient(ctx context.Context, clientID, purpose string) error {
	return ps.applyCtx(ctx, func() error {
		return ps.backend.DeleteEmailVerificationTokensForClient(ctx, clientID, purpose)
	})
}

func (ps *PersistentStorage) GetIdempotencyRecord(ctx context.Context, scope, key string, now time.Time) (*IdempotencyRecord, error) {
	// May purge an expired record, so go through applyCtx.
	var record *IdempotencyRecord
	err := ps.applyCtx(ctx, func() error {
		var err error
		record, err = ps.backend.GetIdempotencyRecord(ctx, scope, key, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return record, nil
}

func (ps *PersistentStorage) SaveIdempotencyRecord(ctx context.Context, record *IdempotencyRecord) (bool, error) {
	var stored bool
	err := ps.applyCtx(ctx, func() error {
		var err error
		stored, err = ps.backend.SaveIdempotencyRecord(ctx, record)
		return err
	})
	return stored, err
}

func (ps *PersistentStorage) NextManifestSerial(ctx context.Context) (uint64, error) {
	var serial uint64
	err := ps.applyCtx(ctx, func() error {
		var err error
		serial, err = ps.backend.NextManifestSerial(ctx)
		return err
	})
	return serial, err
}

// ---- SQLite ----

func (s *SQLiteStorage) SaveEmailVerificationToken(ctx context.Context, token *EmailVerificationToken) error {
	if err := validateEmailVerificationToken(token); err != nil {
		return err
	}
	createdAt := token.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	_, err := s.q(ctx).ExecContext(ctx, `INSERT INTO email_verification_tokens
		(token_hash, client_id, email, purpose, created_at, expires_at, consumed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		token.TokenHash, token.ClientID, nullString(token.Email), token.Purpose,
		createdAt.UTC(), token.ExpiresAt.UTC(), nullTime(token.ConsumedAt))
	if err != nil && isSQLiteUniqueErr(err) {
		return fmt.Errorf("verification token already exists")
	}
	return err
}

func (s *SQLiteStorage) ConsumeEmailVerificationToken(ctx context.Context, tokenHash string, now time.Time) (*EmailVerificationToken, error) {
	tokenHash = strings.TrimSpace(tokenHash)
	// Single conditional UPDATE: exactly one concurrent caller wins,
	// and an expired token is consumed-and-rejected (single-use even
	// when expired). The write is its own statement, so rejecting an
	// expired token does not roll the consume back.
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE email_verification_tokens
		SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL`,
		now.UTC(), tokenHash)
	if err != nil {
		return nil, err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return nil, ErrVerificationTokenInvalid
	}
	var token EmailVerificationToken
	var email sql.NullString
	var createdAt, expiresAt, consumedAt sqliteTimeValue
	err = s.q(ctx).QueryRowContext(ctx, `SELECT client_id, email, purpose, created_at, expires_at, consumed_at
		FROM email_verification_tokens WHERE token_hash = ?`, tokenHash).
		Scan(&token.ClientID, &email, &token.Purpose, &createdAt, &expiresAt, &consumedAt)
	if err != nil {
		return nil, err
	}
	token.TokenHash = tokenHash
	token.Email = email.String
	token.CreatedAt = createdAt.Time
	token.ExpiresAt = expiresAt.Time
	token.ConsumedAt = consumedAt.Time
	if !now.Before(token.ExpiresAt) {
		return nil, ErrVerificationTokenInvalid
	}
	return &token, nil
}

func (s *SQLiteStorage) DeleteEmailVerificationTokensForClient(ctx context.Context, clientID, purpose string) error {
	_, err := s.q(ctx).ExecContext(ctx, `DELETE FROM email_verification_tokens
		WHERE client_id = ? AND purpose = ? AND consumed_at IS NULL`, clientID, purpose)
	return err
}

func scanIdempotencyRecord(scanner rowScanner) (*IdempotencyRecord, error) {
	var record IdempotencyRecord
	var body []byte
	var contentType sql.NullString
	var createdAt, expiresAt sqliteTimeValue
	if err := scanner.Scan(&record.Scope, &record.Key, &record.RequestHash, &record.Status,
		&body, &contentType, &createdAt, &expiresAt); err != nil {
		return nil, err
	}
	record.ResponseBody = append([]byte(nil), body...)
	record.ContentType = contentType.String
	record.CreatedAt = createdAt.Time
	record.ExpiresAt = expiresAt.Time
	return &record, nil
}

const idempotencySelectSQL = `SELECT scope, key, request_hash, status, response_body, content_type, created_at, expires_at
	FROM idempotency_records WHERE scope = ? AND key = ?`

func (s *SQLiteStorage) GetIdempotencyRecord(ctx context.Context, scope, key string, now time.Time) (*IdempotencyRecord, error) {
	record, err := scanIdempotencyRecord(s.q(ctx).QueryRowContext(ctx, idempotencySelectSQL, scope, key))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !now.Before(record.ExpiresAt) {
		_, _ = s.q(ctx).ExecContext(ctx, `DELETE FROM idempotency_records
			WHERE scope = ? AND key = ? AND expires_at <= ?`, scope, key, now.UTC())
		return nil, nil
	}
	return record, nil
}

func (s *SQLiteStorage) SaveIdempotencyRecord(ctx context.Context, record *IdempotencyRecord) (bool, error) {
	if err := validateIdempotencyRecord(record); err != nil {
		return false, err
	}
	stored := false
	err := s.WithTx(ctx, func(ctx context.Context) error {
		existing, err := scanIdempotencyRecord(s.q(ctx).QueryRowContext(ctx, idempotencySelectSQL, record.Scope, record.Key))
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		now := record.CreatedAt
		if now.IsZero() {
			now = time.Now().UTC()
		}
		if existing != nil && now.Before(existing.ExpiresAt) {
			if existing.RequestHash != record.RequestHash {
				return ErrIdempotencyConflict
			}
			return nil // replay the first stored response
		}
		if existing != nil {
			if _, err := s.q(ctx).ExecContext(ctx, `DELETE FROM idempotency_records WHERE scope = ? AND key = ?`,
				record.Scope, record.Key); err != nil {
				return err
			}
		}
		createdAt := record.CreatedAt
		if createdAt.IsZero() {
			createdAt = now
		}
		if _, err := s.q(ctx).ExecContext(ctx, `INSERT INTO idempotency_records
			(scope, key, request_hash, status, response_body, content_type, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			record.Scope, record.Key, record.RequestHash, record.Status,
			append([]byte(nil), record.ResponseBody...), nullString(record.ContentType),
			createdAt.UTC(), record.ExpiresAt.UTC()); err != nil {
			return err
		}
		stored = true
		return nil
	})
	return stored, err
}

func (s *SQLiteStorage) NextManifestSerial(ctx context.Context) (uint64, error) {
	var serial uint64
	err := s.WithTx(ctx, func(ctx context.Context) error {
		seed := uint64(time.Now().UTC().UnixNano())
		if _, err := s.q(ctx).ExecContext(ctx, `INSERT OR IGNORE INTO storage_counters (name, value, updated_at)
			VALUES ('revocation_manifest_serial', ?, ?)`, seed, time.Now().UTC()); err != nil {
			return err
		}
		if _, err := s.q(ctx).ExecContext(ctx, `UPDATE storage_counters
			SET value = value + 1, updated_at = ? WHERE name = 'revocation_manifest_serial'`,
			time.Now().UTC()); err != nil {
			return err
		}
		return s.q(ctx).QueryRowContext(ctx, `SELECT value FROM storage_counters
			WHERE name = 'revocation_manifest_serial'`).Scan(&serial)
	})
	return serial, err
}
