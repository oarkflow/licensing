package licensing

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/oarkflow/squealx"
)

// SchemaVersion is the current runtime schema version. Migrations are
// additive and idempotent DDL applied by the binary itself at startup
// (there is no external migrator). Before upgrading a production database,
// take a backup: `licensing-server backup --db <path> --out <dir>`.
// Downgrading to a binary that does not know a newer schema version is
// refused (fail-closed) instead of silently running against it.
const SchemaVersion = 3

func ensureAtomicSchema(db *squealx.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		version INTEGER NOT NULL,
		applied_at TIMESTAMP NOT NULL
	)`); err != nil {
		return fmt.Errorf("schema_version table: %w", err)
	}
	var current int
	err := db.QueryRow(`SELECT version FROM schema_version WHERE id = 1`).Scan(&current)
	if err != nil && !strings.Contains(err.Error(), "no rows") {
		return fmt.Errorf("read schema_version: %w", err)
	}
	if current > SchemaVersion {
		return fmt.Errorf("database schema version %d is newer than this binary supports (%d); refusing to start", current, SchemaVersion)
	}

	// CAS version columns (additive).
	for _, col := range []struct{ table, name, def string }{
		{"licenses", "version", "INTEGER NOT NULL DEFAULT 1"},
		{"subscriptions", "version", "INTEGER NOT NULL DEFAULT 1"},
		{"billing_invoices", "version", "INTEGER NOT NULL DEFAULT 1"},
		{"billing_invoices", "claim_token", "TEXT"},
		{"billing_invoices", "claim_expires_at", "TIMESTAMP"},
		{"coupons", "version", "INTEGER NOT NULL DEFAULT 1"},
		{"products", "version", "INTEGER NOT NULL DEFAULT 1"},
		{"products", "deleted_at", "TIMESTAMP"},
		{"device_trials", "email_lower", "TEXT"},
		// Persisted admin RBAC role (0.2.0); backfilled below.
		{"admin_users", "role", "TEXT"},
		// Client login lockout state: before 0.2.0 these struct fields
		// were silently dropped by SQLite save/load, so lockouts reset
		// on every restart (and on every reload within a process).
		{"clients", "login_attempts", "INTEGER NOT NULL DEFAULT 0"},
		{"clients", "account_locked_until", "TIMESTAMP"},
		{"clients", "last_login", "TIMESTAMP"},
		// Admin session MFA state (0.3.0): persisted so a session
		// restored by another process/restart keeps exactly the MFA
		// verification it earned at login/step-up — never more
		// (pre-0.3.0 rows default mfa_verified=0 and are invalidated
		// for MFA-enabled accounts on restore; see pkg/web GetSession).
		{"sessions", "mfa_verified", "INTEGER NOT NULL DEFAULT 0"},
		{"sessions", "mfa_verified_at", "TIMESTAMP"},
		{"sessions", "step_up_at", "TIMESTAMP"},
		{"sessions", "auth_methods", "TEXT"},
	} {
		if err := ensureSQLiteColumn(db, col.table, col.name, col.def); err != nil {
			return err
		}
	}
	if _, err := db.Exec(`UPDATE device_trials SET email_lower = LOWER(TRIM(email)) WHERE email_lower IS NULL OR email_lower = ''`); err != nil {
		return fmt.Errorf("backfill device_trials.email_lower: %w", err)
	}

	// Archive (never silently drop) rows that would violate new unique
	// constraints, keeping the earliest row of each duplicate group.
	if err := archiveDuplicates(db, "coupon_redemptions", "coupon_id, license_id", "redeemed_at"); err != nil {
		return err
	}
	if err := archiveDuplicates(db, "billing_invoices", "subscription_id, period_start", "created_at"); err != nil {
		return err
	}
	if err := archiveDuplicates(db, "device_trials", "email_lower, product_id", "created_at"); err != nil {
		return err
	}

	// Backfill admin roles for pre-0.2.0 rows: role-less accounts become
	// admin, and if no superadmin exists the earliest-created role-less
	// account becomes the bootstrap superadmin (mirrors the in-process
	// resolution pkg/auth used before roles were persisted). Explicit
	// roles are never changed.
	if _, err := db.Exec(`UPDATE admin_users SET role = 'superadmin'
		WHERE id = (SELECT id FROM admin_users
			WHERE role IS NULL OR TRIM(role) = ''
			ORDER BY created_at ASC, id ASC LIMIT 1)
		AND NOT EXISTS (SELECT 1 FROM admin_users WHERE role = 'superadmin')`); err != nil {
		return fmt.Errorf("seed bootstrap admin role: %w", err)
	}
	if _, err := db.Exec(`UPDATE admin_users SET role = 'admin'
		WHERE role IS NULL OR TRIM(role) = ''`); err != nil {
		return fmt.Errorf("backfill admin_users.role: %w", err)
	}

	stmts := []string{
		// One redemption per (coupon, license).
		`CREATE UNIQUE INDEX IF NOT EXISTS uq_coupon_redemptions_coupon_license ON coupon_redemptions(coupon_id, license_id)`,
		// One live invoice per subscription period (voided invoices may be reissued).
		`CREATE UNIQUE INDEX IF NOT EXISTS uq_billing_invoices_sub_period ON billing_invoices(subscription_id, period_start) WHERE status != 'void'`,
		// Webhook idempotency (also in CREATE TABLE for fresh DBs).
		`CREATE UNIQUE INDEX IF NOT EXISTS uq_billing_webhook_gateway_event ON billing_webhook_events(gateway_id, event_id)`,
		// One trial per (email, product).
		`CREATE UNIQUE INDEX IF NOT EXISTS uq_device_trials_email_product ON device_trials(email_lower, product_id) WHERE product_id IS NOT NULL AND email_lower IS NOT NULL AND email_lower != ''`,
		// Device seat uniqueness is the license_devices PK (license_id, fingerprint);
		// client email uniqueness is clients.email_lower UNIQUE. Indexes for hot paths:
		`CREATE INDEX IF NOT EXISTS idx_licenses_product_id ON licenses(product_id)`,
		`CREATE INDEX IF NOT EXISTS idx_billing_invoices_due_next_attempt ON billing_invoices(status, due_at, next_payment_attempt_at)`,
		`CREATE INDEX IF NOT EXISTS idx_subscriptions_status_next_billing ON subscriptions(status, next_billing_date)`,
		`CREATE INDEX IF NOT EXISTS idx_email_messages_sending_attempt ON email_messages(status, last_attempt_at)`,
		// Durable verification tokens / idempotency / counters (0.2.0,
		// see storage_durable.go). Token hashes only, never raw tokens.
		`CREATE TABLE IF NOT EXISTS email_verification_tokens (
			token_hash TEXT PRIMARY KEY,
			client_id TEXT NOT NULL,
			email TEXT,
			purpose TEXT NOT NULL,
			created_at TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			consumed_at TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_email_verification_client ON email_verification_tokens(client_id, purpose)`,
		`CREATE TABLE IF NOT EXISTS idempotency_records (
			scope TEXT NOT NULL,
			key TEXT NOT NULL,
			request_hash TEXT NOT NULL,
			status INTEGER NOT NULL,
			response_body BLOB,
			content_type TEXT,
			created_at TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			PRIMARY KEY(scope, key)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_records(expires_at)`,
		`CREATE TABLE IF NOT EXISTS storage_counters (
			name TEXT PRIMARY KEY,
			value INTEGER NOT NULL,
			updated_at TIMESTAMP NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS scheduler_leases (
			name TEXT PRIMARY KEY,
			owner TEXT NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL
		)`,
		// Shared state (0.3.0, store_shared.go): hashed admin/client
		// sessions, device challenges, login lockout, rate buckets.
		// Raw tokens/nonces are never stored.
		`CREATE TABLE IF NOT EXISTS shared_sessions (
			token_hash TEXT PRIMARY KEY,
			kind TEXT NOT NULL,
			subject_id TEXT NOT NULL,
			username TEXT,
			refresh_token_hash TEXT UNIQUE,
			created_at TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			refresh_expires_at TIMESTAMP,
			revoked_at TIMESTAMP,
			ip_address TEXT,
			user_agent TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_shared_sessions_subject ON shared_sessions(kind, subject_id)`,
		`CREATE INDEX IF NOT EXISTS idx_shared_sessions_expires ON shared_sessions(expires_at)`,
		`CREATE TABLE IF NOT EXISTS device_challenges (
			id TEXT PRIMARY KEY,
			nonce_hash TEXT NOT NULL,
			purpose TEXT NOT NULL,
			created_at TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			consumed_at TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_device_challenges_live ON device_challenges(consumed_at, expires_at)`,
		`CREATE TABLE IF NOT EXISTS login_guard (
			key_hash TEXT PRIMARY KEY,
			failures INTEGER NOT NULL DEFAULT 0,
			first_fail_at TIMESTAMP NOT NULL,
			locked_until TIMESTAMP,
			last_seen TIMESTAMP NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS rate_buckets (
			key_hash TEXT PRIMARY KEY,
			count INTEGER NOT NULL DEFAULT 0,
			reset_at TIMESTAMP NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_rate_buckets_reset ON rate_buckets(reset_at)`,
	}
	// Enterprise-auth tables (admin_mfa, recovery codes, OIDC
	// identities, auth challenges) are part of schema v3 — folded in
	// from auth_store.go's former lazy DDL so a migrated database is
	// complete before the server accepts traffic. authDDL stays
	// defined in auth_store.go next to its queries; the lazy ensure
	// there remains as an idempotent no-op safety net.
	stmts = append(stmts, authDDL...)
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("atomic schema migration failed (%s): %w", firstWords(stmt), err)
		}
	}
	// 0.3.0: admin session IDs were stored in plaintext in `sessions`
	// (a DB leak was a session hijack). Hash them in place exactly
	// once, gated on the pre-upgrade schema version — raw IDs are
	// 64-char hex, indistinguishable from hashes, so this must never
	// run twice. SaveSession/GetSession hash transparently from now
	// on, so existing cookies keep working.
	if current < 3 {
		if err := hashExistingAdminSessions(db); err != nil {
			return err
		}
	}
	if _, err := db.Exec(`INSERT INTO schema_version (id, version, applied_at) VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET version = excluded.version, applied_at = excluded.applied_at`,
		SchemaVersion, time.Now().UTC()); err != nil {
		return fmt.Errorf("record schema_version: %w", err)
	}
	return nil
}

func firstWords(s string) string {
	fields := strings.Fields(s)
	if len(fields) > 6 {
		fields = fields[:6]
	}
	return strings.Join(fields, " ")
}

// archiveDuplicates moves duplicate rows (all but the earliest per key group)
// into <table>_duplicates_archive so a unique index can be created without
// destroying records. No-op when there are no duplicates. For
// billing_invoices only non-void rows participate; for device_trials only
// rows with a product and email.
func archiveDuplicates(db *squealx.DB, table, keyCols, orderCol string) error {
	where := ""
	switch table {
	case "billing_invoices":
		where = "WHERE status != 'void'"
	case "device_trials":
		where = "WHERE product_id IS NOT NULL AND email_lower IS NOT NULL AND email_lower != ''"
	}
	var dupGroups int
	q := fmt.Sprintf(`SELECT COUNT(*) FROM (SELECT 1 FROM %s %s GROUP BY %s HAVING COUNT(*) > 1)`, table, where, keyCols)
	if err := db.QueryRow(q).Scan(&dupGroups); err != nil {
		return fmt.Errorf("check duplicates in %s: %w", table, err)
	}
	if dupGroups == 0 {
		return nil
	}
	if table == "billing_invoices" {
		// Never archive-delete an invoice that has payment attempts: that is
		// financial history. Fail closed for manual resolution instead.
		var withAttempts int
		q := `SELECT COUNT(*) FROM billing_invoices bi WHERE bi.status != 'void'
			AND EXISTS (SELECT 1 FROM payment_attempts pa WHERE pa.invoice_id = bi.id)
			AND bi.rowid NOT IN (SELECT MIN(rowid) FROM billing_invoices WHERE status != 'void' GROUP BY subscription_id, period_start)`
		if err := db.QueryRow(q).Scan(&withAttempts); err != nil {
			return fmt.Errorf("check duplicate invoices with payment attempts: %w", err)
		}
		if withAttempts > 0 {
			return fmt.Errorf("migration blocked: %d duplicate billing invoice(s) have payment attempts; resolve manually (void the duplicates) after taking a backup, then restart", withAttempts)
		}
	}
	archive := table + "_duplicates_archive"
	log.Printf("WARNING: %s has %d duplicate key group(s) for (%s); archiving later duplicates to %s (earliest kept). Back up before upgrading if this is unexpected.", table, dupGroups, keyCols, archive)
	// Archive table mirrors the source columns plus archived_at. Created via
	// CREATE TABLE AS with zero rows, then filled.
	if _, err := db.Exec(fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s AS SELECT *, CURRENT_TIMESTAMP AS archived_at FROM %s WHERE 0`, archive, table)); err != nil {
		return fmt.Errorf("create %s: %w", archive, err)
	}
	// rowid identifies the earliest row per group (tables here are rowid tables).
	keep := fmt.Sprintf(`SELECT MIN(rowid) FROM %s %s GROUP BY %s`, table, where, keyCols)
	_ = orderCol // earliest = smallest rowid (insertion order); orderCol kept for documentation
	if _, err := db.Exec(fmt.Sprintf(`INSERT INTO %s SELECT *, CURRENT_TIMESTAMP FROM %s %s AND rowid NOT IN (%s)`,
		archive, table, whereOrAnd(where), keep)); err != nil {
		// whereOrAnd already includes WHERE; fix double-WHERE by construction below.
		return fmt.Errorf("archive duplicates from %s: %w", table, err)
	}
	if _, err := db.Exec(fmt.Sprintf(`DELETE FROM %s %s AND rowid NOT IN (%s)`, table, whereOrAnd(where), keep)); err != nil {
		return fmt.Errorf("delete archived duplicates from %s: %w", table, err)
	}
	return nil
}

func whereOrAnd(where string) string {
	if strings.TrimSpace(where) == "" {
		return "WHERE 1=1"
	}
	return where
}

func hashExistingAdminSessions(db *squealx.DB) error {
	rows, err := db.Query(`SELECT id FROM sessions`)
	if err != nil {
		return fmt.Errorf("read sessions for hashing: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	for _, id := range ids {
		sum := sha256.Sum256([]byte(id))
		hashed := hex.EncodeToString(sum[:])
		if _, err := db.Exec(`UPDATE sessions SET id = ? WHERE id = ?`, hashed, id); err != nil {
			return fmt.Errorf("hash existing admin session: %w", err)
		}
	}
	if len(ids) > 0 {
		log.Printf("hashed %d existing admin session id(s) at rest (schema v3)", len(ids))
	}
	return nil
}
