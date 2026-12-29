package licensing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/date"
	"github.com/oarkflow/squealx"
	"github.com/oarkflow/squealx/drivers/sqlite"
)

type SQLiteStorage struct {
	db   *squealx.DB
	path string

	healthMu      sync.Mutex
	healthChecked time.Time
	healthErr     error

	entMu    sync.RWMutex
	entCache map[string]entitlementCacheEntry
}

type entitlementCacheEntry struct {
	value   *LicenseEntitlements
	expires time.Time
}

// NewSQLiteStorage opens (creating if needed) the SQLite database at path,
// applies additive idempotent migrations, and returns storage backed by a
// WAL connection pool: concurrent readers, writers serialized by SQLite
// with busy_timeout. Transactions use BEGIN IMMEDIATE (_txlock) so
// read-check-write sequences inside withTx cannot interleave with another
// writer. synchronous=NORMAL is the default durability/RPO choice (power
// loss may drop the last commits); set
// LICENSE_SERVER_SQLITE_SYNCHRONOUS=FULL for fsync-per-commit.
func NewSQLiteStorage(path string) (*SQLiteStorage, error) {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	if cleaned == "" || cleaned == "." {
		return nil, fmt.Errorf("sqlite storage path is required")
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, fmt.Errorf("failed to create sqlite directory: %w", err)
	}
	db, err := sqlite.Open(sqliteDSN(abs), "sqlite")
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database: %w", err)
	}
	maxOpen := sqliteEnvInt("LICENSE_SERVER_SQLITE_MAX_OPEN_CONNS", 8)
	if maxOpen < 2 {
		maxOpen = 2 // WAL readers must not queue behind one writer connection
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(0)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite ping failed: %w", err)
	}
	for _, ensure := range []func(*squealx.DB) error{ensureSQLiteSchema, ensureProductSchema, ensureAtomicSchema} {
		if err := ensure(db); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return &SQLiteStorage{db: db, path: abs, entCache: make(map[string]entitlementCacheEntry)}, nil
}

func sqliteDSN(absPath string) string {
	syncMode := strings.ToUpper(strings.TrimSpace(os.Getenv("LICENSE_SERVER_SQLITE_SYNCHRONOUS")))
	if syncMode != "FULL" && syncMode != "EXTRA" {
		syncMode = "NORMAL"
	}
	q := url.Values{}
	for _, pragma := range []string{
		"foreign_keys(1)",
		"journal_mode(WAL)",
		"synchronous(" + syncMode + ")",
		fmt.Sprintf("busy_timeout(%d)", sqliteBusyTimeoutMS()),
		"cache_size(-16384)",
		"wal_autocheckpoint(1000)",
		"journal_size_limit(67108864)",
		"temp_store(MEMORY)",
		"mmap_size(268435456)",
	} {
		q.Add("_pragma", pragma)
	}
	q.Set("_txlock", "immediate")
	u := url.URL{Scheme: "file", Path: absPath, RawQuery: q.Encode()}
	return u.String()
}

// sqliteBusyTimeoutMS is how long a writer waits for the SQLite
// write lock before SQLITE_BUSY. Default 10s (multi-process shared
// file); LICENSE_SERVER_SQLITE_BUSY_TIMEOUT_MS overrides, clamped
// to [1s, 60s].
func sqliteBusyTimeoutMS() int {
	ms := sqliteEnvInt("LICENSE_SERVER_SQLITE_BUSY_TIMEOUT_MS", 10000)
	if ms < 1000 {
		ms = 1000
	}
	if ms > 60000 {
		ms = 60000
	}
	return ms
}

func sqliteEnvInt(key string, def int) int {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			return n
		}
	}
	return def
}

// Path returns the absolute database file path.
func (s *SQLiteStorage) Path() string { return s.path }

// Close checkpoints the WAL and closes the pool. Safe to call once at
// shutdown; storage must not be used afterwards.
func (s *SQLiteStorage) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return s.db.Close()
}

// Ping is the cheap liveness check (no table scan).
func (s *SQLiteStorage) Ping(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("sqlite storage is not initialized")
	}
	return s.db.PingContext(ctx)
}

// HealthCheck pings and returns the cached PRAGMA quick_check result,
// refreshed at most every 5 minutes, so /metrics scrapes and load-balancer
// health checks never trigger a full-database scan per request.
func (s *SQLiteStorage) HealthCheck(ctx context.Context) error {
	if err := s.Ping(ctx); err != nil {
		return err
	}
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if time.Since(s.healthChecked) < 5*time.Minute && !s.healthChecked.IsZero() {
		return s.healthErr
	}
	var result string
	err := s.q(ctx).QueryRowContext(ctx, "PRAGMA quick_check;").Scan(&result)
	if err == nil && !strings.EqualFold(strings.TrimSpace(result), "ok") {
		err = fmt.Errorf("sqlite quick_check failed: %s", result)
	}
	s.healthChecked = time.Now()
	s.healthErr = err
	return err
}

// ReadinessCheck verifies the DB answers and its directory has free space.
func (s *SQLiteStorage) ReadinessCheck(ctx context.Context) error {
	if err := s.Ping(ctx); err != nil {
		return err
	}
	if free, err := diskFreeBytes(filepath.Dir(s.path)); err == nil && free < 16<<20 {
		return fmt.Errorf("low disk space for sqlite directory: %d bytes free", free)
	}
	return nil
}

func ensureSQLiteSchema(db *squealx.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS clients (
			id TEXT PRIMARY KEY,
					email TEXT NOT NULL,
					email_lower TEXT NOT NULL UNIQUE,
					username TEXT,
			    password_hash BLOB,
			name TEXT,
			company_name TEXT,
			status TEXT NOT NULL,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			banned_at TIMESTAMP,
			ban_reason TEXT
		);`,
		`CREATE TABLE IF NOT EXISTS licenses (
			id TEXT PRIMARY KEY,
			client_id TEXT NOT NULL,
			email TEXT NOT NULL,
			plan_slug TEXT NOT NULL,
			license_key TEXT NOT NULL,
			license_key_norm TEXT NOT NULL UNIQUE,
			is_revoked INTEGER NOT NULL DEFAULT 0,
			revoked_at TIMESTAMP,
			revoke_reason TEXT,
			is_activated INTEGER NOT NULL DEFAULT 0,
			issued_at TIMESTAMP NOT NULL,
			last_activated_at TIMESTAMP,
			expires_at TIMESTAMP NOT NULL,
			current_activations INTEGER NOT NULL DEFAULT 0,
			max_devices INTEGER NOT NULL DEFAULT 0,
			check_mode TEXT NOT NULL DEFAULT 'custom',
			check_interval_seconds INTEGER NOT NULL DEFAULT 0,
			next_check_at TIMESTAMP,
			last_check_at TIMESTAMP,
			FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS license_devices (
			license_id TEXT NOT NULL,
			fingerprint TEXT NOT NULL,
            activated_at TIMESTAMP NOT NULL,
            last_seen_at TIMESTAMP NOT NULL,
            transport_key BLOB NOT NULL,
			status TEXT NOT NULL DEFAULT 'trusted',
			label TEXT,
			hardware_fingerprint TEXT,
			hardware_confidence TEXT,
			last_ip TEXT,
			last_user_agent TEXT,
			app_version TEXT,
			proof_version INTEGER NOT NULL DEFAULT 0,
			device_key_id TEXT,
			device_public_key BLOB,
			public_key_algorithm TEXT,
			key_provider TEXT,
			attestation_type TEXT,
			attestation_status TEXT,
			last_proof_at TIMESTAMP,
			revoked_at TIMESTAMP,
			revoked_reason TEXT,
			replaced_by_fingerprint TEXT,
			replacement_token_id TEXT,
            PRIMARY KEY(license_id, fingerprint),
            FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE CASCADE
        );`,
		`CREATE TABLE IF NOT EXISTS device_replacement_tokens (
			id TEXT PRIMARY KEY,
			token_hash TEXT NOT NULL UNIQUE,
			license_id TEXT NOT NULL,
			old_fingerprint TEXT NOT NULL,
			replacement_fingerprint TEXT,
			created_at TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			used_at TIMESTAMP,
			created_by TEXT,
			revoked_at TIMESTAMP,
			FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS license_authorized_users (
			license_id TEXT NOT NULL,
			email TEXT NOT NULL,
			email_lower TEXT NOT NULL,
			subject_client_id TEXT NOT NULL,
			provider_client_id TEXT NOT NULL,
			granted_at TIMESTAMP NOT NULL,
			PRIMARY KEY(license_id, email_lower),
			FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS activation_records (
            id TEXT PRIMARY KEY,
            license_id TEXT NOT NULL,
            client_id TEXT NOT NULL,
            device_fingerprint TEXT NOT NULL,
            ip_address TEXT,
            user_agent TEXT,
            success INTEGER NOT NULL,
            message TEXT,
            timestamp TIMESTAMP NOT NULL,
            FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE CASCADE,
            FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE
        );`,
		`CREATE TABLE IF NOT EXISTS admin_users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            password_hash BLOB NOT NULL,
            created_at TIMESTAMP NOT NULL,
            updated_at TIMESTAMP NOT NULL
        );`,
		`CREATE TABLE IF NOT EXISTS api_keys (
			id TEXT PRIMARY KEY,
			user_id TEXT,
			client_id TEXT,
			hash TEXT NOT NULL UNIQUE,
			prefix TEXT NOT NULL,
			scopes TEXT,
			allowed_ips TEXT,
			allowed_origins TEXT,
			expires_at TIMESTAMP,
			created_at TIMESTAMP NOT NULL,
			last_used_at TIMESTAMP,
			FOREIGN KEY(user_id) REFERENCES admin_users(id) ON DELETE CASCADE,
			FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_licenses_client_id ON licenses(client_id);`,
		`CREATE INDEX IF NOT EXISTS idx_activation_records_license_id ON activation_records(license_id);`,
		`CREATE INDEX IF NOT EXISTS idx_activation_records_client_id ON activation_records(client_id);`,
		`CREATE INDEX IF NOT EXISTS idx_license_authorized_users_license_id ON license_authorized_users(license_id);`,
		`CREATE TABLE IF NOT EXISTS email_providers (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			slug TEXT NOT NULL,
			slug_lower TEXT NOT NULL UNIQUE,
			type TEXT NOT NULL,
			config TEXT NOT NULL,
			priority INTEGER NOT NULL DEFAULT 100,
			max_retries INTEGER NOT NULL DEFAULT 3,
			retry_base_ms INTEGER NOT NULL DEFAULT 1000,
			retry_max_ms INTEGER NOT NULL DEFAULT 60000,
			retry_jitter_pct REAL NOT NULL DEFAULT 0.25,
			is_default INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			success_count INTEGER NOT NULL DEFAULT 0,
			failure_count INTEGER NOT NULL DEFAULT 0,
			metadata TEXT,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL
		);`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_email_providers_slug ON email_providers(slug_lower);`,
		// idx_clients_username_lower is created after schema migration using LOWER(username) to avoid depending on username_lower column
		// idx_api_keys_client_id is created after schema migration using ensureSQLiteColumn
		`CREATE TABLE IF NOT EXISTS email_templates (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			slug TEXT NOT NULL,
			slug_lower TEXT NOT NULL UNIQUE,
			category TEXT NOT NULL,
			subject TEXT NOT NULL,
			html_body TEXT,
			text_body TEXT,
			description TEXT,
			metadata TEXT,
			default_provider_id TEXT REFERENCES email_providers(id),
			max_retries_override INTEGER,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_email_templates_category ON email_templates(category);`,
		`CREATE TABLE IF NOT EXISTS email_template_routes (
			id TEXT PRIMARY KEY,
			template_id TEXT REFERENCES email_templates(id) ON DELETE CASCADE,
			category TEXT,
			provider_id TEXT NOT NULL REFERENCES email_providers(id),
			priority INTEGER NOT NULL,
			retry_limit_override INTEGER,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL,
			CHECK (template_id IS NOT NULL OR category IS NOT NULL)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_email_template_routes_template ON email_template_routes(template_id);`,
		`CREATE INDEX IF NOT EXISTS idx_email_template_routes_category ON email_template_routes(category);`,
		`CREATE TABLE IF NOT EXISTS email_messages (
			id TEXT PRIMARY KEY,
			template_id TEXT REFERENCES email_templates(id),
			provider_id TEXT REFERENCES email_providers(id),
			to_address TEXT NOT NULL,
			cc TEXT,
			bcc TEXT,
			subject TEXT NOT NULL,
			rendered_html TEXT,
			rendered_text TEXT,
			variables TEXT,
			metadata TEXT,
			status TEXT NOT NULL,
			retry_count INTEGER NOT NULL DEFAULT 0,
			failover_count INTEGER NOT NULL DEFAULT 0,
			max_retries INTEGER NOT NULL DEFAULT 0,
			last_error TEXT,
			next_attempt_at TIMESTAMP,
			last_attempt_at TIMESTAMP,
			created_at TIMESTAMP NOT NULL,
			updated_at TIMESTAMP NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_email_messages_status_next_attempt ON email_messages(status, next_attempt_at);`,
		`CREATE INDEX IF NOT EXISTS idx_email_messages_template ON email_messages(template_id);`,
		`CREATE TABLE IF NOT EXISTS email_attachments (
			id TEXT PRIMARY KEY,
			message_id TEXT NOT NULL REFERENCES email_messages(id) ON DELETE CASCADE,
			filename TEXT NOT NULL,
			content_type TEXT NOT NULL,
			data BLOB NOT NULL,
			size INTEGER NOT NULL DEFAULT 0,
			created_at TIMESTAMP NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_email_attachments_message ON email_attachments(message_id);`,
		`CREATE TABLE IF NOT EXISTS email_events (
			id TEXT PRIMARY KEY,
			message_id TEXT NOT NULL REFERENCES email_messages(id) ON DELETE CASCADE,
			provider_id TEXT NOT NULL REFERENCES email_providers(id),
			event_type TEXT NOT NULL,
			payload TEXT,
			created_at TIMESTAMP NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_email_events_message_id ON email_events(message_id);`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			username TEXT NOT NULL,
			created_at TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			FOREIGN KEY(user_id) REFERENCES admin_users(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("sqlite schema migration failed: %w", err)
		}
	}
	// Ensure the username_lower column exists in clients and admin_users for compatibility
	// Ensure we have a case-insensitive unique index on username using LOWER(username)
	// First ensure the clients.username column exists (older DBs may not have it)
	if err := ensureSQLiteColumn(db, "clients", "username", "TEXT"); err != nil {
		return err
	}
	if _, err := db.Exec(`UPDATE clients SET username = NULL WHERE TRIM(COALESCE(username, '')) = ''`); err != nil {
		return fmt.Errorf("sqlite schema migration failed normalizing blank client usernames: %w", err)
	}
	// Use an expression index so we don't need to maintain a duplicate column in the schema.
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_clients_username_lower ON clients(LOWER(username))`); err != nil {
		// If the SQLite version does not support expression indexes, gracefully ignore and continue.
		if strings.Contains(err.Error(), "syntax error") || strings.Contains(err.Error(), "no such function") {
			// continue
		} else {
			return fmt.Errorf("sqlite schema migration failed creating clients username index: %w", err)
		}
	}
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_admin_users_username_lower ON admin_users(LOWER(username))`); err != nil {
		if strings.Contains(err.Error(), "syntax error") || strings.Contains(err.Error(), "no such function") {
			// continue
		} else {
			return fmt.Errorf("sqlite schema migration failed creating admin_users username index: %w", err)
		}
	}
	if err := ensureClientProfileColumns(db); err != nil {
		return err
	}
	// Ensure api_keys.client_id exists and create index after column migration
	if err := ensureSQLiteColumn(db, "api_keys", "client_id", "TEXT"); err != nil {
		return err
	}
	for _, col := range []struct {
		name string
		def  string
	}{
		{name: "scopes", def: "TEXT"},
		{name: "allowed_ips", def: "TEXT"},
		{name: "allowed_origins", def: "TEXT"},
		{name: "expires_at", def: "TIMESTAMP"},
	} {
		if err := ensureSQLiteColumn(db, "api_keys", col.name, col.def); err != nil {
			return err
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_api_keys_client_id ON api_keys(client_id)`); err != nil {
		// If there is a sqlite error due to older versions, it's fine to continue
		if strings.Contains(err.Error(), "no such column") {
			return fmt.Errorf("sqlite schema migration failed: api_keys.client_id column not available: %w", err)
		}
		return fmt.Errorf("sqlite schema migration failed: %w", err)
	}
	if err := ensureSQLiteColumn(db, "licenses", "max_devices", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "licenses", "plan_slug", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "licenses", "product_id", "TEXT"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "licenses", "plan_id", "TEXT"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "licenses", "entitlements", "TEXT"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "licenses", "check_mode", "TEXT NOT NULL DEFAULT 'custom'"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "licenses", "check_interval_seconds", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "licenses", "next_check_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "licenses", "last_check_at", "TIMESTAMP"); err != nil {
		return err
	}
	hasMaxActivations, err := sqliteColumnExists(db, "licenses", "max_activations")
	if err != nil {
		return err
	}
	if hasMaxActivations {
		if _, err := db.Exec(`UPDATE licenses SET max_devices = CASE WHEN max_devices = 0 THEN max_activations ELSE max_devices END`); err != nil {
			return fmt.Errorf("sqlite migration update failed: %w", err)
		}
	}
	// Add trial-related columns to licenses table
	if err := ensureSQLiteColumn(db, "licenses", "is_trial", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "licenses", "trial_started_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "licenses", "trial_device_fingerprint", "TEXT"); err != nil {
		return err
	}
	for _, col := range []struct {
		name string
		def  string
	}{
		{"status", "TEXT NOT NULL DEFAULT 'trusted'"},
		{"label", "TEXT"},
		{"hardware_fingerprint", "TEXT"},
		{"hardware_confidence", "TEXT"},
		{"last_ip", "TEXT"},
		{"last_user_agent", "TEXT"},
		{"app_version", "TEXT"},
		{"proof_version", "INTEGER NOT NULL DEFAULT 0"},
		{"device_key_id", "TEXT"},
		{"device_public_key", "BLOB"},
		{"public_key_algorithm", "TEXT"},
		{"key_provider", "TEXT"},
		{"attestation_type", "TEXT"},
		{"attestation_status", "TEXT"},
		{"last_proof_at", "TIMESTAMP"},
		{"revoked_at", "TIMESTAMP"},
		{"revoked_reason", "TEXT"},
		{"replaced_by_fingerprint", "TEXT"},
		{"replacement_token_id", "TEXT"},
	} {
		if err := ensureSQLiteColumn(db, "license_devices", col.name, col.def); err != nil {
			return err
		}
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS device_replacement_tokens (
		id TEXT PRIMARY KEY,
		token_hash TEXT NOT NULL UNIQUE,
		license_id TEXT NOT NULL,
		old_fingerprint TEXT NOT NULL,
		replacement_fingerprint TEXT,
		created_at TIMESTAMP NOT NULL,
		expires_at TIMESTAMP NOT NULL,
		used_at TIMESTAMP,
		created_by TEXT,
		revoked_at TIMESTAMP,
		FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE CASCADE
	);`); err != nil {
		return fmt.Errorf("failed to create device_replacement_tokens table: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_device_replacement_tokens_license ON device_replacement_tokens(license_id);`); err != nil {
		return fmt.Errorf("failed to create device replacement token license index: %w", err)
	}
	// Create device_trials table to track devices that have used trial licenses
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS device_trials (
		device_fingerprint TEXT PRIMARY KEY,
		license_id TEXT NOT NULL,
		client_id TEXT NOT NULL,
		email TEXT NOT NULL,
		product_id TEXT,
		trial_started_at TIMESTAMP NOT NULL,
		trial_expires_at TIMESTAMP NOT NULL,
		created_at TIMESTAMP NOT NULL,
		FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE CASCADE
	);`)
	if err != nil {
		return fmt.Errorf("failed to create device_trials table: %w", err)
	}
	_, err = db.Exec(`CREATE INDEX IF NOT EXISTS idx_device_trials_license_id ON device_trials(license_id);`)
	if err != nil {
		return fmt.Errorf("failed to create device_trials index: %w", err)
	}

	// Create offline validation tables
	if err := ensureOfflineValidationSchema(db); err != nil {
		return fmt.Errorf("failed to create offline validation schema: %w", err)
	}

	return nil
}

func ensureSQLiteColumn(db *squealx.DB, table, column, definition string) error {
	exists, err := sqliteColumnExists(db, table, column)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	stmt := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition)
	if _, err := db.Exec(stmt); err != nil {
		return fmt.Errorf("failed to add column %s: %w", column, err)
	}
	return nil
}

func ensureClientProfileColumns(db *squealx.DB) error {
	if err := ensureSQLiteColumn(db, "clients", "name", "TEXT"); err != nil {
		return err
	}
	if err := ensureSQLiteColumn(db, "clients", "company_name", "TEXT"); err != nil {
		return err
	}
	return nil
}

func sqliteColumnExists(db *squealx.DB, table, column string) (bool, error) {
	query := fmt.Sprintf("PRAGMA table_info(%s);", table)
	rows, err := db.Query(query)
	if err != nil {
		return false, fmt.Errorf("failed to inspect table %s: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid    int
			name   string
			dummy1 interface{}
			dummy2 interface{}
			dummy3 interface{}
			dummy4 interface{}
		)
		if err := rows.Scan(&cid, &name, &dummy1, &dummy2, &dummy3, &dummy4); err != nil {
			return false, fmt.Errorf("failed to scan table info: %w", err)
		}
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("failed to iterate table info: %w", err)
	}
	return false, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

type sqliteTimeValue struct {
	time.Time
}

func (stv *sqliteTimeValue) Scan(value any) error {
	if value == nil {
		stv.Time = time.Time{}
		return nil
	}
	t, err := parseSQLiteTime(value)
	if err != nil {
		return err
	}
	stv.Time = t.UTC()
	return nil
}

type sqliteNullTime struct {
	Time  time.Time
	Valid bool
}

func (snt *sqliteNullTime) Scan(value any) error {
	if value == nil {
		snt.Valid = false
		snt.Time = time.Time{}
		return nil
	}
	t, err := parseSQLiteTime(value)
	if err != nil {
		return err
	}
	snt.Time = t.UTC()
	snt.Valid = true
	return nil
}

func parseSQLiteTime(value any) (time.Time, error) {
	switch v := value.(type) {
	case time.Time:
		return v, nil
	case string:
		return parseSQLiteTimeString(v)
	case []byte:
		return parseSQLiteTimeString(string(v))
	default:
		return time.Time{}, fmt.Errorf("unsupported time value type %T", value)
	}
}

func parseSQLiteTimeString(input string) (time.Time, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return time.Time{}, nil
	}
	t, err := date.Parse(s)
	if err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("unable to parse time %q", s)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func intToBool(v int) bool {
	return v != 0
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullStringSliceJSON(values []string) any {
	if len(values) == 0 {
		return nil
	}
	data, err := json.Marshal(values)
	if err != nil {
		return nil
	}
	return string(data)
}

func parseStringSliceJSON(raw sql.NullString) []string {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil
	}
	var values []string
	if err := json.Unmarshal([]byte(raw.String), &values); err != nil {
		return nil
	}
	return values
}

func scanAPIKeyRow(scanner rowScanner) (*APIKeyRecord, error) {
	var key APIKeyRecord
	var userID sql.NullString
	var clientID sql.NullString
	var createdAt sqliteTimeValue
	var lastUsed sqliteNullTime
	var scopes sql.NullString
	var allowedIPs sql.NullString
	var allowedOrigins sql.NullString
	var expiresAt sqliteNullTime
	if err := scanner.Scan(&key.ID, &userID, &clientID, &key.Hash, &key.Prefix, &scopes, &allowedIPs, &allowedOrigins, &expiresAt, &createdAt, &lastUsed); err != nil {
		return nil, err
	}
	if userID.Valid {
		key.UserID = userID.String
	}
	if clientID.Valid {
		key.ClientID = clientID.String
	}
	key.Scopes = parseStringSliceJSON(scopes)
	key.AllowedIPs = parseStringSliceJSON(allowedIPs)
	key.AllowedOrigins = parseStringSliceJSON(allowedOrigins)
	if expiresAt.Valid {
		key.ExpiresAt = expiresAt.Time
	}
	key.CreatedAt = createdAt.Time
	if lastUsed.Valid {
		key.LastUsed = lastUsed.Time
	}
	return &key, nil
}

func scanClientRow(scanner rowScanner) (*Client, error) {
	var c Client
	var createdAt, updatedAt sqliteTimeValue
	var banned sqliteNullTime
	var banReason sql.NullString
	var name sql.NullString
	var company sql.NullString
	var username sql.NullString
	var passwordHash []byte
	var lockedUntil, lastLogin sqliteNullTime
	if err := scanner.Scan(
		&c.ID,
		&c.Email,
		&username,
		&passwordHash,
		&name,
		&company,
		&c.Status,
		&createdAt,
		&updatedAt,
		&banned,
		&banReason,
		&c.LoginAttempts,
		&lockedUntil,
		&lastLogin,
	); err != nil {
		return nil, err
	}
	if username.Valid {
		c.Username = username.String
	}
	if len(passwordHash) > 0 {
		c.PasswordHash = append([]byte(nil), passwordHash...)
	}
	if name.Valid {
		c.Name = name.String
	}
	if company.Valid {
		c.CompanyName = company.String
	}
	c.CreatedAt = createdAt.Time
	c.UpdatedAt = updatedAt.Time
	if banned.Valid {
		c.BannedAt = banned.Time
	}
	if banReason.Valid {
		c.BanReason = banReason.String
	}
	if lockedUntil.Valid {
		c.AccountLockedUntil = lockedUntil.Time
	}
	if lastLogin.Valid {
		c.LastLogin = lastLogin.Time
	}
	return &c, nil
}

const clientSelectColumns = `id, email, username, password_hash, name, company_name, status, created_at, updated_at, banned_at, ban_reason, login_attempts, account_locked_until, last_login`

func scanLicenseRow(scanner rowScanner) (*License, error) {
	var lic License
	var productID, planID sql.NullString
	var revokedAt, lastActivated sqliteNullTime
	var revokeReason sql.NullString
	var issuedAt, expiresAt sqliteTimeValue
	var isRevoked, isActivated, isTrial int
	var checkMode sql.NullString
	var checkInterval sql.NullInt64
	var nextCheck, lastCheck, trialStartedAt sqliteNullTime
	var entitlementsJSON, trialDeviceFingerprint sql.NullString
	if err := scanner.Scan(
		&lic.ID,
		&lic.ClientID,
		&lic.Email,
		&productID,
		&planID,
		&lic.PlanSlug,
		&lic.LicenseKey,
		&isRevoked,
		&revokedAt,
		&revokeReason,
		&isActivated,
		&issuedAt,
		&lastActivated,
		&expiresAt,
		&lic.CurrentActivations,
		&lic.MaxDevices,
		&checkMode,
		&checkInterval,
		&nextCheck,
		&lastCheck,
		&entitlementsJSON,
		&isTrial,
		&trialStartedAt,
		&trialDeviceFingerprint,
		&lic.Version,
	); err != nil {
		return nil, err
	}
	lic.IsRevoked = isRevoked == 1
	lic.IsActivated = isActivated == 1
	lic.IsTrial = isTrial == 1
	lic.IssuedAt = issuedAt.Time
	lic.ExpiresAt = expiresAt.Time
	if productID.Valid {
		lic.ProductID = productID.String
	}
	if planID.Valid {
		lic.PlanID = planID.String
	}
	if revokedAt.Valid {
		lic.RevokedAt = revokedAt.Time
	}
	if revokeReason.Valid {
		lic.RevokeReason = revokeReason.String
	}
	if lastActivated.Valid {
		lic.LastActivatedAt = lastActivated.Time
	}
	if checkInterval.Valid {
		lic.CheckIntervalSecs = checkInterval.Int64
	}
	lic.CheckMode = ParseLicenseCheckMode(checkMode.String)
	if nextCheck.Valid {
		lic.NextCheckAt = nextCheck.Time
	}
	if lastCheck.Valid {
		lic.LastCheckAt = lastCheck.Time
	}
	if entitlementsJSON.Valid && entitlementsJSON.String != "" {
		var entitlements LicenseEntitlements
		if err := json.Unmarshal([]byte(entitlementsJSON.String), &entitlements); err == nil {
			lic.Entitlements = &entitlements
		}
	}
	if trialStartedAt.Valid {
		lic.TrialStartedAt = trialStartedAt.Time
	}
	if trialDeviceFingerprint.Valid {
		lic.TrialDeviceFingerprint = trialDeviceFingerprint.String
	}
	lic.Devices = make(map[string]*LicenseDevice)
	return &lic, nil
}

func (s *SQLiteStorage) SaveClient(ctx context.Context, client *Client) error {
	if client == nil {
		return fmt.Errorf("client is nil")
	}
	query := `INSERT INTO clients (id, email, email_lower, username, password_hash, name, company_name, status, created_at, updated_at, banned_at, ban_reason, login_attempts, account_locked_until, last_login)
			  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.q(ctx).ExecContext(ctx, query,
		client.ID,
		client.Email,
		normalizeEmail(client.Email),
		nullString(strings.TrimSpace(client.Username)),
		client.PasswordHash,
		client.Name,
		client.CompanyName,
		client.Status,
		client.CreatedAt,
		client.UpdatedAt,
		nullTime(client.BannedAt),
		client.BanReason,
		client.LoginAttempts,
		nullTime(client.AccountLockedUntil),
		nullTime(client.LastLogin),
	)
	if err != nil {
		if isSQLiteUniqueErr(err) {
			return errClientExists
		}
		return err
	}
	return nil
}

func (s *SQLiteStorage) UpdateClient(ctx context.Context, client *Client) error {
	if client == nil {
		return fmt.Errorf("client is nil")
	}
	query := `UPDATE clients
			  SET email = ?, email_lower = ?, username = ?, password_hash = ?, name = ?, company_name = ?, status = ?, created_at = ?, updated_at = ?, banned_at = ?, ban_reason = ?, login_attempts = ?, account_locked_until = ?, last_login = ?
			  WHERE id = ?`
	res, err := s.q(ctx).ExecContext(ctx, query,
		client.Email,
		normalizeEmail(client.Email),
		nullString(strings.TrimSpace(client.Username)),
		client.PasswordHash,
		client.Name,
		client.CompanyName,
		client.Status,
		client.CreatedAt,
		client.UpdatedAt,
		nullTime(client.BannedAt),
		client.BanReason,
		client.LoginAttempts,
		nullTime(client.AccountLockedUntil),
		nullTime(client.LastLogin),
		client.ID,
	)
	if err != nil {
		if isSQLiteUniqueErr(err) {
			return errClientExists
		}
		return err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return errClientMissing
	}
	return nil
}

func (s *SQLiteStorage) GetClient(ctx context.Context, clientID string) (*Client, error) {
	query := `SELECT ` + clientSelectColumns + `
			  FROM clients WHERE id = ?`
	row := s.q(ctx).QueryRowContext(ctx, query, clientID)
	client, err := scanClientRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errClientMissing
	}
	if err != nil {
		return nil, err
	}
	return cloneClient(client), nil
}

func (s *SQLiteStorage) GetClientByEmail(ctx context.Context, email string) (*Client, error) {
	query := `SELECT ` + clientSelectColumns + `
			  FROM clients WHERE email_lower = ?`
	row := s.q(ctx).QueryRowContext(ctx, query, normalizeEmail(email))
	client, err := scanClientRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errClientMissing
	}
	if err != nil {
		return nil, err
	}
	return cloneClient(client), nil
}

func (s *SQLiteStorage) GetClientByUsername(ctx context.Context, username string) (*Client, error) {
	query := `SELECT ` + clientSelectColumns + `
			  FROM clients WHERE LOWER(username) = ?`
	row := s.q(ctx).QueryRowContext(ctx, query, strings.ToLower(strings.TrimSpace(username)))
	client, err := scanClientRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errClientMissing
	}
	if err != nil {
		return nil, err
	}
	return cloneClient(client), nil
}

func (s *SQLiteStorage) ListClients(ctx context.Context) ([]*Client, error) {
	query := `SELECT ` + clientSelectColumns + `
	          FROM clients ORDER BY created_at ASC`
	rows, err := s.q(ctx).QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var clients []*Client
	for rows.Next() {
		client, err := scanClientRow(rows)
		if err != nil {
			return nil, err
		}
		clients = append(clients, cloneClient(client))
	}
	return clients, rows.Err()
}

func (s *SQLiteStorage) SaveLicense(ctx context.Context, license *License) error {
	if err := validateLicenseForWrite(license); err != nil {
		return err
	}
	license.Version = 1
	return s.withTx(ctx, func(tx squealx.SQLTx) error {
		var entitlementsJSON sql.NullString
		if license.Entitlements != nil {
			data, err := json.Marshal(license.Entitlements)
			if err != nil {
				return fmt.Errorf("failed to marshal entitlements: %w", err)
			}
			entitlementsJSON = sql.NullString{String: string(data), Valid: true}
		}
		query := `INSERT INTO licenses (
			id, client_id, email, product_id, plan_id, plan_slug, license_key, license_key_norm, is_revoked, revoked_at,
			revoke_reason, is_activated, issued_at, last_activated_at, expires_at, current_activations, max_devices,
			check_mode, check_interval_seconds, next_check_at, last_check_at, entitlements,
			is_trial, trial_started_at, trial_device_fingerprint, version)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`
		_, err := tx.ExecContext(ctx, query,
			license.ID,
			license.ClientID,
			license.Email,
			nullString(license.ProductID),
			nullString(license.PlanID),
			license.PlanSlug,
			license.LicenseKey,
			normalizeLicenseKey(license.LicenseKey),
			boolToInt(license.IsRevoked),
			nullTime(license.RevokedAt),
			license.RevokeReason,
			boolToInt(license.IsActivated),
			license.IssuedAt,
			nullTime(license.LastActivatedAt),
			license.ExpiresAt,
			license.CurrentActivations,
			effectiveMaxDevices(license.MaxDevices),
			license.CheckMode.String(),
			license.CheckIntervalSecs,
			nullTime(license.NextCheckAt),
			nullTime(license.LastCheckAt),
			entitlementsJSON,
			boolToInt(license.IsTrial),
			nullTime(license.TrialStartedAt),
			nullString(license.TrialDeviceFingerprint),
		)
		if err != nil {
			if isSQLiteUniqueErr(err) {
				return errLicenseExists
			}
			return err
		}
		if err := s.replaceDevices(ctx, tx, license.ID, license.Devices); err != nil {
			return err
		}
		return s.replaceAuthorizedUsers(ctx, tx, license.ID, license.AuthorizedUsers)
	})
}

// UpdateLicense writes the full license row. If license.Version > 0 the
// write is compare-and-swap: it fails with ErrVersionConflict when the row
// changed since the caller read it (the normal read-modify-write path,
// since reads populate Version). Version == 0 is a blind legacy write and
// should not be used on hot paths; prefer the atomic primitives in
// store_atomic.go (ActivateDeviceSeat, TouchDevice, ...).
func (s *SQLiteStorage) UpdateLicense(ctx context.Context, license *License) error {
	if err := validateLicenseForWrite(license); err != nil {
		return err
	}
	return s.withTx(ctx, func(tx squealx.SQLTx) error {
		var entitlementsJSON sql.NullString
		if license.Entitlements != nil {
			data, err := json.Marshal(license.Entitlements)
			if err != nil {
				return fmt.Errorf("failed to marshal entitlements: %w", err)
			}
			entitlementsJSON = sql.NullString{String: string(data), Valid: true}
		}
		query := `UPDATE licenses SET
			client_id = ?, email = ?, product_id = ?, plan_id = ?, plan_slug = ?, license_key = ?, license_key_norm = ?,
	            is_revoked = ?, revoked_at = ?, revoke_reason = ?, is_activated = ?, issued_at = ?,
	            last_activated_at = ?, expires_at = ?, current_activations = ?, max_devices = ?,
	            check_mode = ?, check_interval_seconds = ?, next_check_at = ?, last_check_at = ?, entitlements = ?,
	            is_trial = ?, trial_started_at = ?, trial_device_fingerprint = ?,
	            version = version + 1
	            WHERE id = ? AND (? = 0 OR version = ?)`
		res, err := tx.ExecContext(ctx, query,
			license.ClientID,
			license.Email,
			nullString(license.ProductID),
			nullString(license.PlanID),
			license.PlanSlug,
			license.LicenseKey,
			normalizeLicenseKey(license.LicenseKey),
			boolToInt(license.IsRevoked),
			nullTime(license.RevokedAt),
			license.RevokeReason,
			boolToInt(license.IsActivated),
			license.IssuedAt,
			nullTime(license.LastActivatedAt),
			license.ExpiresAt,
			license.CurrentActivations,
			effectiveMaxDevices(license.MaxDevices),
			license.CheckMode.String(),
			license.CheckIntervalSecs,
			nullTime(license.NextCheckAt),
			nullTime(license.LastCheckAt),
			entitlementsJSON,
			boolToInt(license.IsTrial),
			nullTime(license.TrialStartedAt),
			nullString(license.TrialDeviceFingerprint),
			license.ID, license.Version, license.Version,
		)
		if err != nil {
			if isSQLiteUniqueErr(err) {
				return errLicenseExists
			}
			return err
		}
		rows, _ := res.RowsAffected()
		if rows == 0 {
			if license.Version > 0 {
				if _, gerr := s.getLicenseVersionTx(ctx, tx, license.ID); gerr == nil {
					return ErrVersionConflict
				}
			}
			return errLicenseMissing
		}
		if v, verr := s.getLicenseVersionTx(ctx, tx, license.ID); verr == nil {
			license.Version = v
		}
		if err := s.replaceDevices(ctx, tx, license.ID, license.Devices); err != nil {
			return err
		}
		return s.replaceAuthorizedUsers(ctx, tx, license.ID, license.AuthorizedUsers)
	})
}

func (s *SQLiteStorage) GetLicense(ctx context.Context, licenseID string) (*License, error) {
	query := `SELECT id, client_id, email, product_id, plan_id, plan_slug, license_key, is_revoked, revoked_at,
		revoke_reason, is_activated, issued_at, last_activated_at, expires_at,
		current_activations, max_devices, check_mode, check_interval_seconds, next_check_at, last_check_at, entitlements,
		is_trial, trial_started_at, trial_device_fingerprint, version
		FROM licenses WHERE id = ?`
	row := s.q(ctx).QueryRowContext(ctx, query, licenseID)
	license, err := scanLicenseRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errLicenseMissing
	}
	if err != nil {
		return nil, err
	}
	if err := s.loadDevices(ctx, license); err != nil {
		return nil, err
	}
	if err := s.loadAuthorizedUsers(ctx, license); err != nil {
		return nil, err
	}
	return cloneLicense(license), nil
}

func (s *SQLiteStorage) GetLicenseByKey(ctx context.Context, licenseKey string) (*License, error) {
	query := `SELECT id, client_id, email, product_id, plan_id, plan_slug, license_key, is_revoked, revoked_at,
		revoke_reason, is_activated, issued_at, last_activated_at, expires_at,
		current_activations, max_devices, check_mode, check_interval_seconds, next_check_at, last_check_at, entitlements,
		is_trial, trial_started_at, trial_device_fingerprint, version
		FROM licenses WHERE license_key_norm = ?`
	row := s.q(ctx).QueryRowContext(ctx, query, normalizeLicenseKey(licenseKey))
	license, err := scanLicenseRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errLicenseMissing
	}
	if err != nil {
		return nil, err
	}
	if err := s.loadDevices(ctx, license); err != nil {
		return nil, err
	}
	if err := s.loadAuthorizedUsers(ctx, license); err != nil {
		return nil, err
	}
	return cloneLicense(license), nil
}

func (s *SQLiteStorage) ListLicenses(ctx context.Context) ([]*License, error) {
	query := `SELECT id, client_id, email, product_id, plan_id, plan_slug, license_key, is_revoked, revoked_at,
		revoke_reason, is_activated, issued_at, last_activated_at, expires_at,
		current_activations, max_devices, check_mode, check_interval_seconds, next_check_at, last_check_at, entitlements,
		is_trial, trial_started_at, trial_device_fingerprint, version
		FROM licenses ORDER BY issued_at DESC`
	rows, err := s.q(ctx).QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rawLicenses []*License
	for rows.Next() {
		license, err := scanLicenseRow(rows)
		if err != nil {
			return nil, err
		}
		rawLicenses = append(rawLicenses, license)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	licenses := make([]*License, 0, len(rawLicenses))
	for _, license := range rawLicenses {
		if err := s.loadDevices(ctx, license); err != nil {
			return nil, err
		}
		if err := s.loadAuthorizedUsers(ctx, license); err != nil {
			return nil, err
		}
		licenses = append(licenses, cloneLicense(license))
	}
	return licenses, nil
}

func (s *SQLiteStorage) replaceDevices(ctx context.Context, tx squealx.SQLTx, licenseID string, devices map[string]*LicenseDevice) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM license_devices WHERE license_id = ?`, licenseID); err != nil {
		return err
	}
	if len(devices) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO license_devices (
		license_id, fingerprint, activated_at, last_seen_at, transport_key,
		status, label, hardware_fingerprint, hardware_confidence, last_ip, last_user_agent, app_version,
		proof_version, device_key_id, device_public_key, public_key_algorithm, key_provider,
		attestation_type, attestation_status, last_proof_at,
		revoked_at, revoked_reason, replaced_by_fingerprint, replacement_token_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for fingerprint, device := range devices {
		if device == nil {
			continue
		}
		transport := append([]byte(nil), device.TransportKey...)
		devicePublicKey := append([]byte(nil), device.DevicePublicKey...)
		if _, err := stmt.ExecContext(ctx,
			licenseID, fingerprint, device.ActivatedAt, device.LastSeenAt, transport,
			normalizeDeviceStatus(device.Status), nullString(device.Label), nullString(device.HardwareFingerprint),
			nullString(device.HardwareConfidence),
			nullString(device.LastIP), nullString(device.LastUserAgent), nullString(device.AppVersion),
			device.ProofVersion, nullString(device.DeviceKeyID), devicePublicKey,
			nullString(device.PublicKeyAlgorithm), nullString(device.KeyProvider),
			nullString(device.AttestationType), nullString(device.AttestationStatus), nullTime(device.LastProofAt),
			nullTime(device.RevokedAt), nullString(device.RevokedReason), nullString(device.ReplacedByFingerprint),
			nullString(device.ReplacementTokenID),
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStorage) loadDevices(ctx context.Context, license *License) error {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT fingerprint, activated_at, last_seen_at, transport_key,
		status, label, hardware_fingerprint, hardware_confidence, last_ip, last_user_agent, app_version,
		proof_version, device_key_id, device_public_key, public_key_algorithm, key_provider,
		attestation_type, attestation_status, last_proof_at,
		revoked_at, revoked_reason, replaced_by_fingerprint, replacement_token_id
        FROM license_devices WHERE license_id = ?`, license.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	license.Devices = make(map[string]*LicenseDevice)
	for rows.Next() {
		var device LicenseDevice
		var transport, publicKey []byte
		var activatedAt, lastSeen sqliteTimeValue
		var status, label, hardwareFingerprint, hardwareConfidence, lastIP, lastUserAgent, appVersion sql.NullString
		var deviceKeyID, publicKeyAlg, keyProvider, attestationType, attestationStatus sql.NullString
		var revokedReason, replacedByFingerprint, replacementTokenID sql.NullString
		var lastProofAt, revokedAt sqliteNullTime
		if err := rows.Scan(
			&device.Fingerprint, &activatedAt, &lastSeen, &transport,
			&status, &label, &hardwareFingerprint, &hardwareConfidence, &lastIP, &lastUserAgent, &appVersion,
			&device.ProofVersion, &deviceKeyID, &publicKey, &publicKeyAlg, &keyProvider,
			&attestationType, &attestationStatus, &lastProofAt,
			&revokedAt, &revokedReason, &replacedByFingerprint, &replacementTokenID,
		); err != nil {
			return err
		}
		device.ActivatedAt = activatedAt.Time
		device.LastSeenAt = lastSeen.Time
		device.TransportKey = append([]byte(nil), transport...)
		device.DevicePublicKey = append([]byte(nil), publicKey...)
		if status.Valid {
			device.Status = normalizeDeviceStatus(status.String)
		} else {
			device.Status = DeviceStatusTrusted
		}
		if label.Valid {
			device.Label = label.String
		}
		if hardwareFingerprint.Valid {
			device.HardwareFingerprint = hardwareFingerprint.String
		}
		if hardwareConfidence.Valid {
			device.HardwareConfidence = hardwareConfidence.String
		}
		if lastIP.Valid {
			device.LastIP = lastIP.String
		}
		if lastUserAgent.Valid {
			device.LastUserAgent = lastUserAgent.String
		}
		if appVersion.Valid {
			device.AppVersion = appVersion.String
		}
		if deviceKeyID.Valid {
			device.DeviceKeyID = deviceKeyID.String
		}
		if publicKeyAlg.Valid {
			device.PublicKeyAlgorithm = publicKeyAlg.String
		}
		if keyProvider.Valid {
			device.KeyProvider = keyProvider.String
		}
		if attestationType.Valid {
			device.AttestationType = attestationType.String
		}
		if attestationStatus.Valid {
			device.AttestationStatus = attestationStatus.String
		}
		if lastProofAt.Valid {
			device.LastProofAt = lastProofAt.Time
		}
		if revokedAt.Valid {
			device.RevokedAt = revokedAt.Time
		}
		if revokedReason.Valid {
			device.RevokedReason = revokedReason.String
		}
		if replacedByFingerprint.Valid {
			device.ReplacedByFingerprint = replacedByFingerprint.String
		}
		if replacementTokenID.Valid {
			device.ReplacementTokenID = replacementTokenID.String
		}
		license.Devices[device.Fingerprint] = &device
	}
	if err := rows.Err(); err != nil {
		return err
	}
	refreshLicenseDeviceStats(license)
	return nil
}

func (s *SQLiteStorage) replaceAuthorizedUsers(ctx context.Context, tx squealx.SQLTx, licenseID string, users map[string]*LicenseIdentity) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM license_authorized_users WHERE license_id = ?`, licenseID); err != nil {
		return err
	}
	if len(users) == 0 {
		return nil
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO license_authorized_users (license_id, email, email_lower, subject_client_id, provider_client_id, granted_at)
	        VALUES (?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, user := range users {
		if user == nil {
			continue
		}
		subjectID := strings.TrimSpace(user.ClientID)
		if subjectID == "" {
			return fmt.Errorf("authorized user missing client_id")
		}
		providerID := strings.TrimSpace(user.ProviderClientID)
		if providerID == "" {
			return fmt.Errorf("authorized user missing provider_client_id")
		}
		if _, err := stmt.ExecContext(ctx,
			licenseID,
			user.Email,
			normalizeEmail(user.Email),
			subjectID,
			providerID,
			user.GrantedAt,
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStorage) loadAuthorizedUsers(ctx context.Context, license *License) error {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT email, subject_client_id, provider_client_id, granted_at
        FROM license_authorized_users WHERE license_id = ?`, license.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	var users map[string]*LicenseIdentity
	for rows.Next() {
		var ident LicenseIdentity
		var grantedAt sqliteTimeValue
		if err := rows.Scan(&ident.Email, &ident.ClientID, &ident.ProviderClientID, &grantedAt); err != nil {
			return err
		}
		ident.GrantedAt = grantedAt.Time
		if users == nil {
			users = make(map[string]*LicenseIdentity)
		}
		copyIdent := ident
		users[licenseIdentityKey(ident.Email)] = &copyIdent
	}
	if err := rows.Err(); err != nil {
		return err
	}
	license.AuthorizedUsers = users
	return nil
}

func (s *SQLiteStorage) RecordActivation(ctx context.Context, record *ActivationRecord) error {
	if record == nil {
		return fmt.Errorf("record is nil")
	}
	query := `INSERT INTO activation_records (id, license_id, client_id, device_fingerprint, ip_address, user_agent, success, message, timestamp)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.q(ctx).ExecContext(ctx, query,
		record.ID,
		record.LicenseID,
		record.ClientID,
		record.DeviceFingerprint,
		record.IPAddress,
		record.UserAgent,
		boolToInt(record.Success),
		record.Message,
		record.Timestamp,
	)
	return err
}

func (s *SQLiteStorage) ListActivations(ctx context.Context, licenseID string) ([]*ActivationRecord, error) {
	query := `SELECT id, license_id, client_id, device_fingerprint, ip_address, user_agent, success, message, timestamp
              FROM activation_records WHERE license_id = ? ORDER BY timestamp DESC`
	rows, err := s.q(ctx).QueryContext(ctx, query, licenseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []*ActivationRecord
	for rows.Next() {
		var rec ActivationRecord
		var success int
		var timestamp sqliteTimeValue
		if err := rows.Scan(
			&rec.ID,
			&rec.LicenseID,
			&rec.ClientID,
			&rec.DeviceFingerprint,
			&rec.IPAddress,
			&rec.UserAgent,
			&success,
			&rec.Message,
			&timestamp,
		); err != nil {
			return nil, err
		}
		rec.Timestamp = timestamp.Time
		rec.Success = success == 1
		records = append(records, cloneActivationRecord(&rec))
	}
	return records, rows.Err()
}

func (s *SQLiteStorage) CreateAdminUser(ctx context.Context, user *AdminUser) error {
	if user == nil {
		return fmt.Errorf("admin user is nil")
	}
	role := normalizeAdminRole(user.Role)
	if role == "" {
		if strings.TrimSpace(user.Role) != "" {
			return fmt.Errorf("unknown admin role %q", user.Role)
		}
		role = AdminRoleAdmin
	}
	user.Role = role
	query := `INSERT INTO admin_users (id, username, password_hash, role, created_at, updated_at)
			  VALUES (?, ?, ?, ?, ?, ?)`
	_, err := s.q(ctx).ExecContext(ctx, query,
		user.ID,
		user.Username,
		user.PasswordHash,
		role,
		user.CreatedAt,
		user.UpdatedAt,
	)
	if err != nil {
		if isSQLiteUniqueErr(err) {
			return errUserExists
		}
		return err
	}
	return nil
}

func (s *SQLiteStorage) UpdateAdminUser(ctx context.Context, user *AdminUser) error {
	if user == nil {
		return fmt.Errorf("admin user is nil")
	}
	role := normalizeAdminRole(user.Role)
	if role == "" && strings.TrimSpace(user.Role) != "" {
		return fmt.Errorf("unknown admin role %q", user.Role)
	}
	// Empty role preserves the stored role (COALESCE), never downgrades.
	query := `UPDATE admin_users SET username = ?, password_hash = ?,
		role = COALESCE(NULLIF(?, ''), role, 'admin'), updated_at = ? WHERE id = ?`
	res, err := s.q(ctx).ExecContext(ctx, query,
		user.Username,
		user.PasswordHash,
		role,
		user.UpdatedAt,
		user.ID,
	)
	if err != nil {
		return err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return errUserMissing
	}
	return nil
}

func (s *SQLiteStorage) GetAdminUser(ctx context.Context, userID string) (*AdminUser, error) {
	query := `SELECT id, username, password_hash, role, created_at, updated_at FROM admin_users WHERE id = ?`
	row := s.q(ctx).QueryRowContext(ctx, query, userID)
	var user AdminUser
	var role sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	if err := row.Scan(&user.ID, &user.Username, &user.PasswordHash, &role, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errUserMissing
		}
		return nil, err
	}
	user.Role = normalizeAdminRole(role.String)
	user.CreatedAt = createdAt.Time
	user.UpdatedAt = updatedAt.Time
	return cloneAdminUser(&user), nil
}

func (s *SQLiteStorage) GetAdminUserByUsername(ctx context.Context, username string) (*AdminUser, error) {
	query := `SELECT id, username, password_hash, role, created_at, updated_at FROM admin_users WHERE LOWER(username) = ?`
	row := s.q(ctx).QueryRowContext(ctx, query, strings.ToLower(strings.TrimSpace(username)))
	var user AdminUser
	var role sql.NullString
	var createdAt, updatedAt sqliteTimeValue
	if err := row.Scan(&user.ID, &user.Username, &user.PasswordHash, &role, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errUserMissing
		}
		return nil, err
	}
	user.Role = normalizeAdminRole(role.String)
	user.CreatedAt = createdAt.Time
	user.UpdatedAt = updatedAt.Time
	return cloneAdminUser(&user), nil
}

func (s *SQLiteStorage) ListAdminUsers(ctx context.Context) ([]*AdminUser, error) {
	query := `SELECT id, username, password_hash, role, created_at, updated_at FROM admin_users ORDER BY created_at ASC`
	rows, err := s.q(ctx).QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []*AdminUser
	for rows.Next() {
		var user AdminUser
		var role sql.NullString
		var createdAt, updatedAt sqliteTimeValue
		if err := rows.Scan(&user.ID, &user.Username, &user.PasswordHash, &role, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		user.Role = normalizeAdminRole(role.String)
		user.CreatedAt = createdAt.Time
		user.UpdatedAt = updatedAt.Time
		users = append(users, cloneAdminUser(&user))
	}
	return users, rows.Err()
}

func (s *SQLiteStorage) DeleteAdminUser(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("user id is required")
	}
	query := `DELETE FROM admin_users WHERE id = ?`
	res, err := s.q(ctx).ExecContext(ctx, query, userID)
	if err != nil {
		return err
	}
	if rows, err := res.RowsAffected(); err == nil && rows == 0 {
		return errUserMissing
	}
	return nil
}

func (s *SQLiteStorage) SaveAPIKey(ctx context.Context, key *APIKeyRecord) error {
	if key == nil {
		return fmt.Errorf("api key is nil")
	}
	query := `INSERT INTO api_keys (id, user_id, client_id, hash, prefix, scopes, allowed_ips, allowed_origins, expires_at, created_at, last_used_at)
				  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.q(ctx).ExecContext(ctx, query,
		key.ID,
		nullString(key.UserID),
		nullString(key.ClientID),
		key.Hash,
		key.Prefix,
		nullStringSliceJSON(key.Scopes),
		nullStringSliceJSON(key.AllowedIPs),
		nullStringSliceJSON(key.AllowedOrigins),
		nullTime(key.ExpiresAt),
		key.CreatedAt,
		nullTime(key.LastUsed),
	)
	if err != nil {
		if isSQLiteUniqueErr(err) {
			return errAPIKeyExists
		}
		return err
	}
	return nil
}

func (s *SQLiteStorage) UpdateAPIKey(ctx context.Context, key *APIKeyRecord) error {
	if key == nil {
		return fmt.Errorf("api key is nil")
	}
	query := `UPDATE api_keys SET user_id = ?, client_id = ?, hash = ?, prefix = ?, scopes = ?, allowed_ips = ?, allowed_origins = ?, expires_at = ?, created_at = ?, last_used_at = ? WHERE id = ?`
	res, err := s.q(ctx).ExecContext(ctx, query,
		nullString(key.UserID),
		nullString(key.ClientID),
		key.Hash,
		key.Prefix,
		nullStringSliceJSON(key.Scopes),
		nullStringSliceJSON(key.AllowedIPs),
		nullStringSliceJSON(key.AllowedOrigins),
		nullTime(key.ExpiresAt),
		key.CreatedAt,
		nullTime(key.LastUsed),
		key.ID,
	)
	if err != nil {
		return err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return errAPIKeyMissing
	}
	return nil
}

func (s *SQLiteStorage) DeleteAPIKey(ctx context.Context, keyID string) error {
	query := `DELETE FROM api_keys WHERE id = ?`
	res, err := s.q(ctx).ExecContext(ctx, query, keyID)
	if err != nil {
		return err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return errAPIKeyMissing
	}
	return nil
}

func (s *SQLiteStorage) GetAPIKeyByHash(ctx context.Context, hash string) (*APIKeyRecord, error) {
	query := `SELECT id, user_id, client_id, hash, prefix, scopes, allowed_ips, allowed_origins, expires_at, created_at, last_used_at FROM api_keys WHERE hash = ?`
	row := s.q(ctx).QueryRowContext(ctx, query, hash)
	key, err := scanAPIKeyRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errAPIKeyMissing
		}
		return nil, err
	}
	return cloneAPIKeyRecord(key), nil
}

func (s *SQLiteStorage) ListAPIKeysByUser(ctx context.Context, userID string) ([]*APIKeyRecord, error) {
	query := `SELECT id, user_id, client_id, hash, prefix, scopes, allowed_ips, allowed_origins, expires_at, created_at, last_used_at FROM api_keys WHERE user_id = ? ORDER BY created_at ASC`
	rows, err := s.q(ctx).QueryContext(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []*APIKeyRecord
	for rows.Next() {
		key, err := scanAPIKeyRow(rows)
		if err != nil {
			return nil, err
		}
		keys = append(keys, cloneAPIKeyRecord(key))
	}
	return keys, rows.Err()
}

func (s *SQLiteStorage) withTx(ctx context.Context, fn func(squealx.SQLTx) error) error {
	return s.WithTx(ctx, func(ctx context.Context) error {
		return fn(ctx.Value(txContextKey{}).(squealx.SQLTx))
	})
}

func isSQLiteUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "unique constraint failed")
}

func (s *SQLiteStorage) ListAPIKeysByClient(ctx context.Context, clientID string) ([]*APIKeyRecord, error) {
	query := `SELECT id, user_id, client_id, hash, prefix, scopes, allowed_ips, allowed_origins, expires_at, created_at, last_used_at FROM api_keys WHERE client_id = ? ORDER BY created_at ASC`
	rows, err := s.q(ctx).QueryContext(ctx, query, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []*APIKeyRecord
	for rows.Next() {
		key, err := scanAPIKeyRow(rows)
		if err != nil {
			return nil, err
		}
		keys = append(keys, cloneAPIKeyRecord(key))
	}
	return keys, rows.Err()
}

// ==================== Device Trial Methods ====================

func (s *SQLiteStorage) SaveDeviceTrial(ctx context.Context, trial *DeviceTrial) error {
	if trial == nil {
		return fmt.Errorf("device trial is nil")
	}
	query := `INSERT INTO device_trials (device_fingerprint, license_id, client_id, email, email_lower, product_id, trial_started_at, trial_expires_at, created_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.q(ctx).ExecContext(ctx, query,
		trial.DeviceFingerprint,
		trial.LicenseID,
		trial.ClientID,
		trial.Email,
		normalizeEmail(trial.Email),
		nullString(trial.ProductID),
		trial.TrialStartedAt,
		trial.TrialExpiresAt,
		trial.CreatedAt,
	)
	if err != nil {
		if isSQLiteUniqueErr(err) {
			return errDeviceTrialExists
		}
		return err
	}
	return nil
}

func (s *SQLiteStorage) GetDeviceTrial(ctx context.Context, deviceFingerprint string) (*DeviceTrial, error) {
	query := `SELECT device_fingerprint, license_id, client_id, email, product_id, trial_started_at, trial_expires_at, created_at
              FROM device_trials WHERE device_fingerprint = ?`
	row := s.q(ctx).QueryRowContext(ctx, query, deviceFingerprint)
	var trial DeviceTrial
	var productID sql.NullString
	var trialStarted, trialExpires, createdAt sqliteTimeValue
	if err := row.Scan(
		&trial.DeviceFingerprint,
		&trial.LicenseID,
		&trial.ClientID,
		&trial.Email,
		&productID,
		&trialStarted,
		&trialExpires,
		&createdAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errDeviceTrialMissing
		}
		return nil, err
	}
	if productID.Valid {
		trial.ProductID = productID.String
	}
	trial.TrialStartedAt = trialStarted.Time
	trial.TrialExpiresAt = trialExpires.Time
	trial.CreatedAt = createdAt.Time
	return &trial, nil
}

func (s *SQLiteStorage) HasDeviceUsedTrial(ctx context.Context, deviceFingerprint string) (bool, error) {
	query := `SELECT 1 FROM device_trials WHERE device_fingerprint = ? LIMIT 1`
	row := s.q(ctx).QueryRowContext(ctx, query, deviceFingerprint)
	var dummy int
	if err := row.Scan(&dummy); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (s *SQLiteStorage) ListDeviceTrials(ctx context.Context) ([]*DeviceTrial, error) {
	query := `SELECT device_fingerprint, license_id, client_id, email, product_id, trial_started_at, trial_expires_at, created_at
              FROM device_trials ORDER BY created_at DESC`
	rows, err := s.q(ctx).QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var trials []*DeviceTrial
	for rows.Next() {
		var trial DeviceTrial
		var productID sql.NullString
		var trialStarted, trialExpires, createdAt sqliteTimeValue
		if err := rows.Scan(
			&trial.DeviceFingerprint,
			&trial.LicenseID,
			&trial.ClientID,
			&trial.Email,
			&productID,
			&trialStarted,
			&trialExpires,
			&createdAt,
		); err != nil {
			return nil, err
		}
		if productID.Valid {
			trial.ProductID = productID.String
		}
		trial.TrialStartedAt = trialStarted.Time
		trial.TrialExpiresAt = trialExpires.Time
		trial.CreatedAt = createdAt.Time
		trials = append(trials, &trial)
	}
	return trials, rows.Err()
}

// ==================== Session Storage Methods ====================

// AdminSession represents a persistent admin session. Since 0.3.0
// the session ID is stored only as its SHA-256 hash (SaveSession /
// GetSession / DeleteSession hash transparently, so callers keep
// passing the raw cookie value; ListSessionsByUser returns hashes,
// which DeleteSession also accepts). MFA state is persisted with the
// session (schema v3 columns) so validation by another process sees
// exactly the verification earned at login/step-up. New code should
// prefer the SharedStateStorage primitives (store_shared.go) for
// client sessions, refresh rotation, and revocation.
type AdminSession struct {
	ID            string
	UserID        string
	Username      string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	MFAVerified   bool
	MFAVerifiedAt time.Time
	StepUpAt      time.Time
	AuthMethods   []string // e.g. ["password","totp"], ["oidc"]
}

// ErrSessionMissing is returned when a session is not found
var ErrSessionMissing = errors.New("session not found")

const adminSessionColumns = `id, user_id, username, created_at, expires_at,
	mfa_verified, mfa_verified_at, step_up_at, auth_methods`

func scanAdminSession(scanner interface{ Scan(...any) error }) (*AdminSession, error) {
	var session AdminSession
	var createdAt, expiresAt, mfaVerifiedAt, stepUpAt sqliteTimeValue
	var mfaVerified int
	var authMethods sql.NullString
	if err := scanner.Scan(&session.ID, &session.UserID, &session.Username, &createdAt, &expiresAt,
		&mfaVerified, &mfaVerifiedAt, &stepUpAt, &authMethods); err != nil {
		return nil, err
	}
	session.CreatedAt = createdAt.Time
	session.ExpiresAt = expiresAt.Time
	session.MFAVerified = mfaVerified != 0
	session.MFAVerifiedAt = mfaVerifiedAt.Time
	session.StepUpAt = stepUpAt.Time
	if authMethods.Valid && strings.TrimSpace(authMethods.String) != "" {
		session.AuthMethods = strings.Split(authMethods.String, ",")
	}
	return &session, nil
}

// SaveSession upserts a session (insert at login, update on MFA
// step-up / enrollment confirm / profile rename).
func (s *SQLiteStorage) SaveSession(ctx context.Context, session *AdminSession) error {
	if session == nil {
		return fmt.Errorf("session is nil")
	}
	mfaVerified := 0
	if session.MFAVerified {
		mfaVerified = 1
	}
	query := `INSERT INTO sessions (id, user_id, username, created_at, expires_at,
		mfa_verified, mfa_verified_at, step_up_at, auth_methods)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET user_id=excluded.user_id,
			username=excluded.username, expires_at=excluded.expires_at,
			mfa_verified=excluded.mfa_verified,
			mfa_verified_at=excluded.mfa_verified_at,
			step_up_at=excluded.step_up_at,
			auth_methods=excluded.auth_methods`
	_, err := s.q(ctx).ExecContext(ctx, query,
		HashSharedToken(session.ID),
		session.UserID,
		session.Username,
		session.CreatedAt,
		session.ExpiresAt,
		mfaVerified,
		nullTime(session.MFAVerifiedAt),
		nullTime(session.StepUpAt),
		nullString(strings.Join(session.AuthMethods, ",")),
	)
	return err
}

func (s *SQLiteStorage) GetSession(ctx context.Context, sessionID string) (*AdminSession, error) {
	query := `SELECT ` + adminSessionColumns + ` FROM sessions WHERE id = ?`
	session, err := scanAdminSession(s.q(ctx).QueryRowContext(ctx, query, HashSharedToken(sessionID)))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSessionMissing
		}
		return nil, err
	}
	session.ID = sessionID // present the raw ID the caller holds, not the hash
	return session, nil
}

func (s *SQLiteStorage) DeleteSession(ctx context.Context, sessionID string) error {
	// Accept both the raw cookie value and the stored hash (as
	// returned by ListSessionsByUser).
	query := `DELETE FROM sessions WHERE id = ? OR id = ?`
	_, err := s.q(ctx).ExecContext(ctx, query, HashSharedToken(sessionID), sessionID)
	return err
}

func (s *SQLiteStorage) DeleteExpiredSessions(ctx context.Context) error {
	query := `DELETE FROM sessions WHERE expires_at < ?`
	_, err := s.q(ctx).ExecContext(ctx, query, time.Now())
	return err
}

func (s *SQLiteStorage) ListSessionsByUser(ctx context.Context, userID string) ([]*AdminSession, error) {
	query := `SELECT ` + adminSessionColumns + ` FROM sessions WHERE user_id = ? ORDER BY created_at DESC`
	rows, err := s.q(ctx).QueryContext(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sessions []*AdminSession
	for rows.Next() {
		session, err := scanAdminSession(rows)
		if err != nil {
			return nil, err
		}
		// ID stays the stored hash here (raw value unknown); DeleteSession accepts it.
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

func (s *SQLiteStorage) SaveDeviceReplacementToken(ctx context.Context, token *DeviceReplacementToken) error {
	if token == nil {
		return fmt.Errorf("device replacement token is nil")
	}
	_, err := s.q(ctx).ExecContext(ctx, `INSERT INTO device_replacement_tokens (
		id, token_hash, license_id, old_fingerprint, replacement_fingerprint,
		created_at, expires_at, used_at, created_by, revoked_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		token.ID, token.TokenHash, token.LicenseID, token.OldFingerprint, nullString(token.ReplacementFingerprint),
		token.CreatedAt, token.ExpiresAt, nullTime(token.UsedAt), nullString(token.CreatedBy), nullTime(token.RevokedAt),
	)
	return err
}

func (s *SQLiteStorage) UpdateDeviceReplacementToken(ctx context.Context, token *DeviceReplacementToken) error {
	if token == nil {
		return fmt.Errorf("device replacement token is nil")
	}
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE device_replacement_tokens SET
		token_hash = ?, license_id = ?, old_fingerprint = ?, replacement_fingerprint = ?,
		created_at = ?, expires_at = ?, used_at = ?, created_by = ?, revoked_at = ?
		WHERE id = ?`,
		token.TokenHash, token.LicenseID, token.OldFingerprint, nullString(token.ReplacementFingerprint),
		token.CreatedAt, token.ExpiresAt, nullTime(token.UsedAt), nullString(token.CreatedBy), nullTime(token.RevokedAt),
		token.ID,
	)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return errDeviceReplacementTokenMissing
	}
	return nil
}

func (s *SQLiteStorage) GetDeviceReplacementToken(ctx context.Context, tokenID string) (*DeviceReplacementToken, error) {
	row := s.q(ctx).QueryRowContext(ctx, `SELECT id, token_hash, license_id, old_fingerprint, replacement_fingerprint,
		created_at, expires_at, used_at, created_by, revoked_at
		FROM device_replacement_tokens WHERE id = ?`, tokenID)
	return scanDeviceReplacementToken(row)
}

func (s *SQLiteStorage) GetDeviceReplacementTokenByHash(ctx context.Context, tokenHash string) (*DeviceReplacementToken, error) {
	row := s.q(ctx).QueryRowContext(ctx, `SELECT id, token_hash, license_id, old_fingerprint, replacement_fingerprint,
		created_at, expires_at, used_at, created_by, revoked_at
		FROM device_replacement_tokens WHERE token_hash = ?`, tokenHash)
	return scanDeviceReplacementToken(row)
}

func (s *SQLiteStorage) ListDeviceReplacementTokensByLicense(ctx context.Context, licenseID string) ([]*DeviceReplacementToken, error) {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT id, token_hash, license_id, old_fingerprint, replacement_fingerprint,
		created_at, expires_at, used_at, created_by, revoked_at
		FROM device_replacement_tokens WHERE license_id = ? ORDER BY created_at DESC`, licenseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tokens := []*DeviceReplacementToken{}
	for rows.Next() {
		token, err := scanDeviceReplacementToken(rows)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, token)
	}
	return tokens, rows.Err()
}

type deviceReplacementTokenScanner interface {
	Scan(dest ...interface{}) error
}

func scanDeviceReplacementToken(scanner deviceReplacementTokenScanner) (*DeviceReplacementToken, error) {
	var token DeviceReplacementToken
	var replacementFingerprint, createdBy sql.NullString
	var createdAt, expiresAt sqliteTimeValue
	var usedAt, revokedAt sqliteNullTime
	if err := scanner.Scan(
		&token.ID, &token.TokenHash, &token.LicenseID, &token.OldFingerprint, &replacementFingerprint,
		&createdAt, &expiresAt, &usedAt, &createdBy, &revokedAt,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errDeviceReplacementTokenMissing
		}
		return nil, err
	}
	token.CreatedAt = createdAt.Time
	token.ExpiresAt = expiresAt.Time
	if replacementFingerprint.Valid {
		token.ReplacementFingerprint = replacementFingerprint.String
	}
	if usedAt.Valid {
		token.UsedAt = usedAt.Time
	}
	if createdBy.Valid {
		token.CreatedBy = createdBy.String
	}
	if revokedAt.Valid {
		token.RevokedAt = revokedAt.Time
	}
	return &token, nil
}
