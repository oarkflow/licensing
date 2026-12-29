package licensing

// SQLite implementation of SharedStateStorage (see store_shared.go).
// Atomicity across processes sharing the file comes from single
// conditional UPDATEs and BEGIN IMMEDIATE transactions (_txlock),
// with busy_timeout absorbing writer contention.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"
)

const sharedSessionColumns = `token_hash, kind, subject_id, username, refresh_token_hash,
	created_at, expires_at, refresh_expires_at, revoked_at, ip_address, user_agent`

func scanSharedSession(scanner rowScanner) (*SharedSession, error) {
	var session SharedSession
	var username, refreshHash, ip, ua sql.NullString
	var createdAt, expiresAt sqliteTimeValue
	var refreshExpiresAt, revokedAt sqliteNullTime
	if err := scanner.Scan(&session.TokenHash, &session.Kind, &session.SubjectID, &username,
		&refreshHash, &createdAt, &expiresAt, &refreshExpiresAt, &revokedAt, &ip, &ua); err != nil {
		return nil, err
	}
	session.Username = username.String
	session.RefreshTokenHash = refreshHash.String
	session.CreatedAt = createdAt.Time
	session.ExpiresAt = expiresAt.Time
	if refreshExpiresAt.Valid {
		session.RefreshExpiresAt = refreshExpiresAt.Time
	}
	if revokedAt.Valid {
		session.RevokedAt = revokedAt.Time
	}
	session.IPAddress = ip.String
	session.UserAgent = ua.String
	return &session, nil
}

func (s *SQLiteStorage) insertSharedSession(ctx context.Context, session *SharedSession) error {
	createdAt := session.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	_, err := s.q(ctx).ExecContext(ctx, `INSERT INTO shared_sessions
		(token_hash, kind, subject_id, username, refresh_token_hash, created_at,
		 expires_at, refresh_expires_at, revoked_at, ip_address, user_agent)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		session.TokenHash, session.Kind, session.SubjectID, nullString(session.Username),
		nullString(session.RefreshTokenHash), createdAt.UTC(), session.ExpiresAt.UTC(),
		nullTime(session.RefreshExpiresAt), nullTime(session.RevokedAt),
		nullString(session.IPAddress), nullString(session.UserAgent))
	if err != nil && isSQLiteUniqueErr(err) {
		return fmt.Errorf("session or refresh token already exists")
	}
	return err
}

func (s *SQLiteStorage) SaveSharedSession(ctx context.Context, session *SharedSession) error {
	if err := validateSharedSession(session); err != nil {
		return err
	}
	return withSQLiteBusyRetry(ctx, func() error { return s.insertSharedSession(ctx, session) })
}

func (s *SQLiteStorage) GetSharedSessionByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*SharedSession, error) {
	session, err := scanSharedSession(s.q(ctx).QueryRowContext(ctx,
		`SELECT `+sharedSessionColumns+` FROM shared_sessions WHERE token_hash = ?`,
		strings.TrimSpace(tokenHash)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSharedSessionInvalid
	}
	if err != nil {
		return nil, err
	}
	if !session.liveAt(now) {
		return nil, ErrSharedSessionInvalid
	}
	return session, nil
}

func (s *SQLiteStorage) GetSharedSessionByRefreshHash(ctx context.Context, refreshTokenHash string, now time.Time) (*SharedSession, error) {
	session, err := scanSharedSession(s.q(ctx).QueryRowContext(ctx,
		`SELECT `+sharedSessionColumns+` FROM shared_sessions WHERE refresh_token_hash = ?`,
		strings.TrimSpace(refreshTokenHash)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSharedSessionInvalid
	}
	if err != nil {
		return nil, err
	}
	if !session.refreshLiveAt(now) {
		return nil, ErrSharedSessionInvalid
	}
	return session, nil
}

func (s *SQLiteStorage) revokeSharedSessionOnce(ctx context.Context, tokenHash string, now time.Time) (bool, error) {
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE shared_sessions SET revoked_at = ?
		WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?`,
		now.UTC(), strings.TrimSpace(tokenHash), now.UTC())
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	return rows > 0, nil
}

func (s *SQLiteStorage) revokeSharedSessionsForSubjectOnce(ctx context.Context, kind, subjectID string, now time.Time) (int64, error) {
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE shared_sessions SET revoked_at = ?
		WHERE kind = ? AND subject_id = ? AND revoked_at IS NULL AND expires_at > ?`,
		now.UTC(), kind, subjectID, now.UTC())
	if err != nil {
		return 0, err
	}
	rows, _ := res.RowsAffected()
	return rows, nil
}

func (s *SQLiteStorage) ListSharedSessionsForSubject(ctx context.Context, kind, subjectID string, now time.Time) ([]*SharedSession, error) {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT `+sharedSessionColumns+`
		FROM shared_sessions WHERE kind = ? AND subject_id = ?
		AND revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC`,
		kind, subjectID, now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SharedSession
	for rows.Next() {
		session, err := scanSharedSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, session)
	}
	return out, rows.Err()
}

func (s *SQLiteStorage) rotateSharedSessionOnce(ctx context.Context, refreshTokenHash string, newSession *SharedSession, now time.Time) (*SharedSession, error) {
	if err := validateSharedSession(newSession); err != nil {
		return nil, err
	}
	var old *SharedSession
	err := s.WithTx(ctx, func(ctx context.Context) error {
		session, err := scanSharedSession(s.q(ctx).QueryRowContext(ctx,
			`SELECT `+sharedSessionColumns+` FROM shared_sessions WHERE refresh_token_hash = ?`,
			strings.TrimSpace(refreshTokenHash)))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSharedSessionInvalid
		}
		if err != nil {
			return err
		}
		if !session.refreshLiveAt(now) {
			return ErrSharedSessionInvalid
		}
		// Conditional revoke: a concurrent rotation that already won
		// makes this update affect 0 rows.
		res, err := s.q(ctx).ExecContext(ctx, `UPDATE shared_sessions SET revoked_at = ?
			WHERE token_hash = ? AND revoked_at IS NULL`, now.UTC(), session.TokenHash)
		if err != nil {
			return err
		}
		if rows, _ := res.RowsAffected(); rows == 0 {
			return ErrSharedSessionInvalid
		}
		if err := s.insertSharedSession(ctx, newSession); err != nil {
			return err
		}
		session.RevokedAt = now
		old = session
		return nil
	})
	if err != nil {
		return nil, err
	}
	return old, nil
}

func (s *SQLiteStorage) saveDeviceChallengeOnce(ctx context.Context, challenge *DeviceChallengeRecord, now time.Time) error {
	if err := validateDeviceChallenge(challenge); err != nil {
		return err
	}
	return s.WithTx(ctx, func(ctx context.Context) error {
		var live int
		if err := s.q(ctx).QueryRowContext(ctx, `SELECT COUNT(*) FROM device_challenges
			WHERE consumed_at IS NULL AND expires_at > ?`, now.UTC()).Scan(&live); err != nil {
			return err
		}
		if live >= MaxOutstandingDeviceChallenges {
			return ErrTooManyChallenges
		}
		createdAt := challenge.CreatedAt
		if createdAt.IsZero() {
			createdAt = now
		}
		_, err := s.q(ctx).ExecContext(ctx, `INSERT INTO device_challenges
			(id, nonce_hash, purpose, created_at, expires_at, consumed_at)
			VALUES (?, ?, ?, ?, ?, NULL)`,
			challenge.ID, challenge.NonceHash, challenge.Purpose,
			createdAt.UTC(), challenge.ExpiresAt.UTC())
		if err != nil && isSQLiteUniqueErr(err) {
			return fmt.Errorf("device challenge already exists")
		}
		return err
	})
}

func (s *SQLiteStorage) consumeDeviceChallengeOnce(ctx context.Context, id, purpose, nonce string, now time.Time) (*DeviceChallengeRecord, error) {
	id = strings.TrimSpace(id)
	// Single conditional UPDATE: exactly one concurrent caller (in
	// any process sharing the file) wins. The consume is its own
	// statement, so rejecting on purpose/nonce/expiry below does not
	// roll it back — a presented challenge is single-use.
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE device_challenges SET consumed_at = ?
		WHERE id = ? AND consumed_at IS NULL`, now.UTC(), id)
	if err != nil {
		return nil, err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return nil, ErrDeviceChallengeInvalid
	}
	var record DeviceChallengeRecord
	var createdAt, expiresAt sqliteTimeValue
	var consumedAt sqliteNullTime
	err = s.q(ctx).QueryRowContext(ctx, `SELECT id, nonce_hash, purpose, created_at, expires_at, consumed_at
		FROM device_challenges WHERE id = ?`, id).
		Scan(&record.ID, &record.NonceHash, &record.Purpose, &createdAt, &expiresAt, &consumedAt)
	if err != nil {
		return nil, err
	}
	record.CreatedAt = createdAt.Time
	record.ExpiresAt = expiresAt.Time
	if consumedAt.Valid {
		record.ConsumedAt = consumedAt.Time
	}
	if record.Purpose != strings.TrimSpace(purpose) ||
		record.NonceHash != HashSharedToken(nonce) ||
		!now.Before(record.ExpiresAt) {
		return nil, ErrDeviceChallengeInvalid
	}
	return &record, nil
}

func (s *SQLiteStorage) LoginLocked(ctx context.Context, account, ip string, now time.Time) (bool, time.Duration, error) {
	for _, key := range loginGuardKeyHashes(account, ip) {
		var lockedUntil sqliteNullTime
		err := s.q(ctx).QueryRowContext(ctx,
			`SELECT locked_until FROM login_guard WHERE key_hash = ?`, key).Scan(&lockedUntil)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, 0, err
		}
		if lockedUntil.Valid && now.Before(lockedUntil.Time) {
			return true, lockedUntil.Time.Sub(now), nil
		}
	}
	return false, 0, nil
}

func (s *SQLiteStorage) recordLoginFailureOnce(ctx context.Context, account, ip string, maxFailures int, window, lockFor time.Duration, now time.Time) (bool, time.Duration, error) {
	if maxFailures <= 0 {
		maxFailures = 5
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	if lockFor <= 0 {
		lockFor = 15 * time.Minute
	}
	locked := false
	var retry time.Duration
	err := s.WithTx(ctx, func(ctx context.Context) error {
		for _, key := range loginGuardKeyHashes(account, ip) {
			var entry LoginGuardEntry
			var firstFailAt, lastSeen sqliteTimeValue
			var lockedUntil sqliteNullTime
			err := s.q(ctx).QueryRowContext(ctx, `SELECT failures, first_fail_at, locked_until, last_seen
				FROM login_guard WHERE key_hash = ?`, key).
				Scan(&entry.Failures, &firstFailAt, &lockedUntil, &lastSeen)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			entry.KeyHash = key
			entry.FirstFailAt = firstFailAt.Time
			entry.LastSeen = lastSeen.Time
			if lockedUntil.Valid {
				entry.LockedUntil = lockedUntil.Time
			}
			if entry.FirstFailAt.IsZero() {
				entry.FirstFailAt = now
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
			if _, err := s.q(ctx).ExecContext(ctx, `INSERT INTO login_guard
				(key_hash, failures, first_fail_at, locked_until, last_seen)
				VALUES (?, ?, ?, ?, ?)
				ON CONFLICT(key_hash) DO UPDATE SET failures = excluded.failures,
					first_fail_at = excluded.first_fail_at,
					locked_until = excluded.locked_until,
					last_seen = excluded.last_seen`,
				entry.KeyHash, entry.Failures, entry.FirstFailAt.UTC(),
				nullTime(entry.LockedUntil), entry.LastSeen.UTC()); err != nil {
				return err
			}
		}
		return nil
	})
	return locked, retry, err
}

func (s *SQLiteStorage) recordLoginSuccessOnce(ctx context.Context, account, ip string) error {
	for _, key := range loginGuardKeyHashes(account, ip) {
		if _, err := s.q(ctx).ExecContext(ctx, `DELETE FROM login_guard WHERE key_hash = ?`, key); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStorage) allowRateBucketOnce(ctx context.Context, key string, limit int, window time.Duration, maxBuckets int, now time.Time) (bool, time.Duration, error) {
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
	allowed := false
	var retry time.Duration
	err := s.WithTx(ctx, func(ctx context.Context) error {
		var count int
		var resetAt sqliteTimeValue
		err := s.q(ctx).QueryRowContext(ctx,
			`SELECT count, reset_at FROM rate_buckets WHERE key_hash = ?`, keyHash).
			Scan(&count, &resetAt)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if errors.Is(err, sql.ErrNoRows) || !now.Before(resetAt.Time) {
			if errors.Is(err, sql.ErrNoRows) {
				var live int
				if err := s.q(ctx).QueryRowContext(ctx,
					`SELECT COUNT(*) FROM rate_buckets WHERE reset_at > ?`, now.UTC()).Scan(&live); err != nil {
					return err
				}
				if live >= maxBuckets {
					if _, err := s.q(ctx).ExecContext(ctx,
						`DELETE FROM rate_buckets WHERE reset_at <= ?`, now.UTC()); err != nil {
						return err
					}
					if err := s.q(ctx).QueryRowContext(ctx,
						`SELECT COUNT(*) FROM rate_buckets WHERE reset_at > ?`, now.UTC()).Scan(&live); err != nil {
						return err
					}
					if live >= maxBuckets {
						retry = window
						return nil
					}
				}
			}
			if _, err := s.q(ctx).ExecContext(ctx, `INSERT INTO rate_buckets (key_hash, count, reset_at)
				VALUES (?, 1, ?)
				ON CONFLICT(key_hash) DO UPDATE SET count = 1, reset_at = excluded.reset_at`,
				keyHash, now.Add(window).UTC()); err != nil {
				return err
			}
			allowed = true
			return nil
		}
		if count >= limit {
			retry = resetAt.Time.Sub(now)
			if retry < time.Second {
				retry = time.Second
			}
			return nil
		}
		if _, err := s.q(ctx).ExecContext(ctx,
			`UPDATE rate_buckets SET count = count + 1 WHERE key_hash = ?`, keyHash); err != nil {
			return err
		}
		allowed = true
		return nil
	})
	return allowed, retry, err
}

func (s *SQLiteStorage) cleanupSharedStateOnce(ctx context.Context, now time.Time) (int64, error) {
	stmts := []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM shared_sessions WHERE
			(expires_at <= ? AND (refresh_expires_at IS NULL OR refresh_expires_at <= ?))
			OR (revoked_at IS NOT NULL AND revoked_at <= ?)`,
			[]any{now.UTC(), now.UTC(), now.Add(-24 * time.Hour).UTC()}},
		{`DELETE FROM device_challenges WHERE expires_at <= ? OR consumed_at IS NOT NULL`,
			[]any{now.UTC()}},
		{`DELETE FROM rate_buckets WHERE reset_at <= ?`, []any{now.UTC()}},
		{`DELETE FROM login_guard WHERE last_seen <= ? AND (locked_until IS NULL OR locked_until <= ?)`,
			[]any{now.Add(-24 * time.Hour).UTC(), now.UTC()}},
		{`DELETE FROM idempotency_records WHERE expires_at <= ?`, []any{now.UTC()}},
		{`DELETE FROM email_verification_tokens WHERE expires_at <= ? OR consumed_at IS NOT NULL`,
			[]any{now.UTC()}},
		{`DELETE FROM sessions WHERE expires_at <= ?`, []any{now.UTC()}},
	}
	var deleted int64
	for _, stmt := range stmts {
		res, err := s.q(ctx).ExecContext(ctx, stmt.sql, stmt.args...)
		if err != nil {
			return deleted, err
		}
		rows, _ := res.RowsAffected()
		deleted += rows
	}
	return deleted, nil
}

// isSQLiteBusyErr reports writer contention. busy_timeout absorbs
// most of it; under multi-process load a statement can still surface
// SQLITE_BUSY, which is transient — retrying the whole atomic
// operation (never a partial statement) is safe because each
// operation here is a single statement or a rolled-back transaction.
func isSQLiteBusyErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked") ||
		strings.Contains(msg, "SQLITE_BUSY")
}

func withSQLiteBusyRetry(ctx context.Context, fn func() error) error {
	var err error
	backoff := 10 * time.Millisecond
	for attempt := 0; attempt < 10; attempt++ {
		if err = fn(); !isSQLiteBusyErr(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff + time.Duration(rand.Int64N(int64(backoff)))):
		}
		if backoff < 320*time.Millisecond {
			backoff *= 2
		}
	}
	return err
}

// Busy-retry wrappers: each operation is atomic (single statement or
// rolled-back tx), so retrying on SQLITE_BUSY cannot double-apply.

func (s *SQLiteStorage) RevokeSharedSession(ctx context.Context, tokenHash string, now time.Time) (bool, error) {
	var out bool
	err := withSQLiteBusyRetry(ctx, func() error {
		var err error
		out, err = s.revokeSharedSessionOnce(ctx, tokenHash, now)
		return err
	})
	return out, err
}

func (s *SQLiteStorage) RevokeSharedSessionsForSubject(ctx context.Context, kind, subjectID string, now time.Time) (int64, error) {
	var out int64
	err := withSQLiteBusyRetry(ctx, func() error {
		var err error
		out, err = s.revokeSharedSessionsForSubjectOnce(ctx, kind, subjectID, now)
		return err
	})
	return out, err
}

func (s *SQLiteStorage) RotateSharedSession(ctx context.Context, refreshTokenHash string, newSession *SharedSession, now time.Time) (*SharedSession, error) {
	var out *SharedSession
	err := withSQLiteBusyRetry(ctx, func() error {
		var err error
		out, err = s.rotateSharedSessionOnce(ctx, refreshTokenHash, newSession, now)
		return err
	})
	return out, err
}

func (s *SQLiteStorage) SaveDeviceChallenge(ctx context.Context, challenge *DeviceChallengeRecord, now time.Time) error {
	return withSQLiteBusyRetry(ctx, func() error { return s.saveDeviceChallengeOnce(ctx, challenge, now) })
}

func (s *SQLiteStorage) ConsumeDeviceChallenge(ctx context.Context, id, purpose, nonce string, now time.Time) (*DeviceChallengeRecord, error) {
	var out *DeviceChallengeRecord
	err := withSQLiteBusyRetry(ctx, func() error {
		var err error
		out, err = s.consumeDeviceChallengeOnce(ctx, id, purpose, nonce, now)
		return err
	})
	return out, err
}

func (s *SQLiteStorage) RecordLoginFailure(ctx context.Context, account, ip string, maxFailures int, window, lockFor time.Duration, now time.Time) (bool, time.Duration, error) {
	var locked bool
	var retry time.Duration
	err := withSQLiteBusyRetry(ctx, func() error {
		var err error
		locked, retry, err = s.recordLoginFailureOnce(ctx, account, ip, maxFailures, window, lockFor, now)
		return err
	})
	return locked, retry, err
}

func (s *SQLiteStorage) RecordLoginSuccess(ctx context.Context, account, ip string) error {
	return withSQLiteBusyRetry(ctx, func() error { return s.recordLoginSuccessOnce(ctx, account, ip) })
}

func (s *SQLiteStorage) AllowRateBucket(ctx context.Context, key string, limit int, window time.Duration, maxBuckets int, now time.Time) (bool, time.Duration, error) {
	var allowed bool
	var retry time.Duration
	err := withSQLiteBusyRetry(ctx, func() error {
		var err error
		allowed, retry, err = s.allowRateBucketOnce(ctx, key, limit, window, maxBuckets, now)
		return err
	})
	return allowed, retry, err
}

func (s *SQLiteStorage) CleanupSharedState(ctx context.Context, now time.Time) (int64, error) {
	var out int64
	err := withSQLiteBusyRetry(ctx, func() error {
		var err error
		out, err = s.cleanupSharedStateOnce(ctx, now)
		return err
	})
	return out, err
}
