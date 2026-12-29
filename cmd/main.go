package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/oarkflow/licensing/pkg/audit"
	"github.com/oarkflow/licensing/pkg/auth"
	licensingclient "github.com/oarkflow/licensing/pkg/client"
	"github.com/oarkflow/licensing/pkg/licensing"
	"github.com/oarkflow/licensing/pkg/utils"
	"github.com/oarkflow/licensing/pkg/web"
	_ "modernc.org/sqlite"
)

// buildVersion is stamped by release builds (-ldflags -X main.buildVersion=...);
// the default matches the 0.3.0 release line.
var buildVersion = "0.3.0"

// ==================== Main ====================

func main() {
	args := os.Args[1:]
	command := ""
	if len(args) > 0 {
		command = args[0]
		args = args[1:]
	}
	// --help/--version/unknown commands exit cleanly with NO side effects:
	// no dotenv load, no DB migration, no port bind.
	switch command {
	case "--help", "-h", "help":
		printUsage()
		return
	case "--version", "-version", "version":
		fmt.Printf("licensing-server %s (schema %d)\n", buildVersion, licensing.SchemaVersion)
		return
	case "", "server", "check-config", "audit-verify", "device-fingerprint", "fingerprint", "device", "backup", "restore", "migrate", "signing-key":
		// known commands fall through
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", command)
		printUsage()
		os.Exit(2)
	}
	if err := loadDotEnvConfig(); err != nil {
		log.Fatalf("Failed to load dotenv configuration: %v", err)
	}
	switch command {
	case "device-fingerprint", "fingerprint", "device":
		runDeviceFingerprintCommand(args)
	case "check-config":
		runCheckConfigCommand(args)
	case "audit-verify":
		runAuditVerifyCommand(args)
	case "backup":
		runBackupCommand(args)
	case "restore":
		runRestoreCommand(args)
	case "migrate":
		runMigrateCommand(args)
	case "signing-key":
		runSigningKeyCommand(args)
	default: // "", "server"
		runServerCommand(args)
	}
}

func printUsage() {
	fmt.Println("Usage: licensing-server <command> [options]")
	fmt.Println("  server              Start the license server (default; loopback bind unless configured)")
	fmt.Println("  check-config        Validate configuration without binding HTTP or migrating a DB")
	fmt.Println("  audit-verify        Verify the audit hash chain (read-only; missing DB is an error)")
	fmt.Println("  backup              Back up DB (+audit DB/signing key) with checksums: backup --out <dir>")
	fmt.Println("  restore             Verify and restore a backup: restore --from <dir> [--force] [--verify-only]")
	fmt.Println("  migrate             Apply runtime schema migrations: migrate [--db <path>]")
	fmt.Println("  signing-key         Online RSA key status/rotate/activate/revoke: signing-key <status|rotate|activate|revoke>")
	fmt.Println("  device-fingerprint  Print local device fingerprint info")
	fmt.Println("  version             Print version and exit")
	fmt.Println("  help                This help")
}

func runDeviceFingerprintCommand(args []string) {
	fs := flag.NewFlagSet("device-fingerprint", flag.ContinueOnError)
	configDir := fs.String("config-dir", "", fmt.Sprintf("Directory for local licensing data (default $HOME/%s)", licensingclient.DefaultConfigDir))
	deviceKeyProvider := fs.String("device-key-provider", "software", "Device proof key provider: software, os, tpm, or auto")
	deviceKeyFile := fs.String("device-key-file", "", "Software device proof key file; use a persistent mounted path for containers")
	deviceKeyName := fs.String("device-key-name", "", "OS keyring account/key label")
	tpmDevice := fs.String("tpm-device", "", "TPM device path for device proof")
	jsonOutput := fs.Bool("json", false, "Print device identity as JSON")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}

	client, err := licensingclient.New(licensingclient.Config{
		ConfigDir:         strings.TrimSpace(*configDir),
		DeviceKeyProvider: strings.TrimSpace(*deviceKeyProvider),
		DeviceKeyFile:     strings.TrimSpace(*deviceKeyFile),
		DeviceKeyName:     strings.TrimSpace(*deviceKeyName),
		TPMDevice:         strings.TrimSpace(*tpmDevice),
	})
	if err != nil {
		log.Fatalf("Failed to prepare device identity: %v", err)
	}
	identity, err := client.CurrentDeviceIdentity()
	if err != nil {
		log.Fatalf("Failed to read device identity: %v", err)
	}

	if *jsonOutput {
		encoded, err := json.MarshalIndent(identity, "", "  ")
		if err != nil {
			log.Fatalf("Failed to encode device identity: %v", err)
		}
		fmt.Println(string(encoded))
		return
	}

	fmt.Println("Device Fingerprint Info")
	fmt.Println("-----------------------")
	fmt.Printf("Fingerprint:          %s\n", identity.Fingerprint)
	fmt.Printf("Key ID:               %s\n", identity.KeyID)
	fmt.Printf("Key provider:         %s\n", identity.KeyProvider)
	fmt.Printf("Proof algorithm:      %s\n", identity.PublicKeyAlgorithm)
	if strings.TrimSpace(identity.HardwareFingerprint) != "" {
		fmt.Printf("Hardware fingerprint: %s\n", identity.HardwareFingerprint)
	}
	if strings.TrimSpace(identity.HardwareConfidence) != "" {
		fmt.Printf("Hardware confidence:  %s\n", identity.HardwareConfidence)
	}
	if strings.TrimSpace(identity.Platform) != "" {
		fmt.Printf("Platform:             %s\n", identity.Platform)
	}
	if strings.TrimSpace(identity.Label) != "" {
		fmt.Printf("Label:                %s\n", identity.Label)
	}
	fmt.Printf("Container:            %t\n", identity.IsContainer)
}

func runServerCommand(args []string) {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	httpServer := fs.String("http-addr", defaultHTTPAddr(), "HTTP server address (default loopback)")
	defaultAllowInsecure := envBool("LICENSE_SERVER_ALLOW_INSECURE_HTTP") || envBool("LICENSE_SERVER_TLS_TERMINATED_BY_PROXY")
	allowInsecureHTTP := fs.Bool("allow-insecure-http", defaultAllowInsecure, "Allow HTTP without local TLS (loopback development or trusted reverse proxy only)")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	if *httpServer == "" {
		*httpServer = "127.0.0.1:6601"
	}
	fmt.Println("╔═══════════════════════════════════════════╗")
	fmt.Println("║    License Manager Server                 ║")
	fmt.Println("║    Hardware-Secured Licensing System      ║")
	fmt.Println("╚═══════════════════════════════════════════╝")
	fmt.Println()
	ctx := context.Background()

	runWithDistributionLicense(ctx, func(ctx context.Context) {
		runLicensedServer(ctx, *httpServer, *allowInsecureHTTP)
	})
}

func runCheckConfigCommand(args []string) {
	fs := flag.NewFlagSet("check-config", flag.ContinueOnError)
	httpServer := fs.String("http-addr", defaultHTTPAddr(), "HTTP server address (default loopback)")
	defaultAllowInsecure := envBool("LICENSE_SERVER_ALLOW_INSECURE_HTTP") || envBool("LICENSE_SERVER_TLS_TERMINATED_BY_PROXY")
	allowInsecureHTTP := fs.Bool("allow-insecure-http", defaultAllowInsecure, "Allow HTTP without local TLS (loopback development or trusted reverse proxy only)")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	apiKeys := legacyAPIKeysFromEnv()
	cfg := productionConfigFromEnv(*httpServer, *allowInsecureHTTP, apiKeys)
	if err := validateProductionConfig(cfg); err != nil {
		log.Fatalf("Configuration check failed: %v", err)
	}
	if err := checkConfiguredPaths(cfg); err != nil {
		log.Fatalf("Configuration check failed: %v", err)
	}
	fmt.Println("configuration ok")
}

// checkConfiguredPaths stats configured filesystem locations without
// creating or migrating anything: parent directories for DB/audit/backup
// marker paths must already exist (or be "."), and TLS/key files that are
// configured must be readable regular files.
func checkConfiguredPaths(cfg productionConfig) error {
	for label, path := range map[string]string{
		"sqlite database": cfg.SQLitePath,
		"audit database":  cfg.AuditPath,
		"backup marker":   cfg.BackupMarkerPath,
		"file storage":    cfg.FileStoragePath,
	} {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		dir := filepath.Dir(path)
		info, err := os.Stat(dir)
		if err != nil {
			return fmt.Errorf("%s directory %s is not accessible: %w", label, dir, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s directory %s is not a directory", label, dir)
		}
		if existing, err := os.Stat(path); err == nil && existing.IsDir() {
			return fmt.Errorf("%s path %s is a directory, expected a file", label, path)
		}
	}
	for label, path := range map[string]string{
		"TLS certificate": cfg.TLSCert,
		"TLS key":         cfg.TLSKey,
		"signing key":     cfg.KeyFile,
	} {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("%s %s is not readable: %w", label, path, err)
		}
		if info.IsDir() {
			return fmt.Errorf("%s %s is a directory, expected a file", label, path)
		}
	}
	return nil
}

// runAuditVerifyCommand verifies the FULL audit chain read-only. A missing
// database/table is an error (never "checked=0 valid"), and --limit is
// explicit: partial verification is reported as partial and fails unless
// --allow-partial is given.
func runAuditVerifyCommand(args []string) {
	fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	limit := fs.Int("limit", 0, "Verify only the oldest N events (0 = all; partial verification fails unless --allow-partial)")
	allowPartial := fs.Bool("allow-partial", false, "Accept partial verification when --limit truncates the chain")
	auditPath := fs.String("audit-db", defaultAuditDBPath(), "SQLite audit database path")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	if strings.TrimSpace(*auditPath) == "" {
		log.Fatalf("audit-verify: audit database path is required")
	}
	if _, err := os.Stat(*auditPath); err != nil {
		log.Fatalf("audit-verify: audit database not found: %s", *auditPath)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Clean(*auditPath)+"?mode=ro")
	if err != nil {
		log.Fatalf("audit-verify: open: %v", err)
	}
	defer db.Close()
	var tableCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='audit_logs'`).Scan(&tableCount); err != nil {
		log.Fatalf("audit-verify: inspect schema: %v", err)
	}
	if tableCount == 0 {
		log.Fatalf("audit-verify: no audit_logs table in %s (wrong database?)", *auditPath)
	}
	var total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_logs`).Scan(&total); err != nil {
		log.Fatalf("audit-verify: count: %v", err)
	}
	if total == 0 {
		log.Fatalf("audit-verify: audit log is empty in %s; refusing to report an empty chain as valid", *auditPath)
	}

	checked := 0
	prevHash := ""
	var chainErrors []string
	const batch = 1000
	for offset := 0; offset < total; offset += batch {
		if *limit > 0 && checked >= *limit {
			break
		}
		rows, err := db.Query(`SELECT id, type, severity, timestamp, actor_id, actor_type, actor_ip,
			resource_id, resource_type, action, result, message, metadata, error_code, error_message,
			session_id, request_id, user_agent, location, hash, signature, prev_hash
			FROM audit_logs ORDER BY timestamp ASC, rowid ASC LIMIT ? OFFSET ?`, batch, offset)
		if err != nil {
			log.Fatalf("audit-verify: query: %v", err)
		}
		var events []*audit.Event
		for rows.Next() {
			event, err := scanAuditEvent(rows)
			if err != nil {
				rows.Close()
				log.Fatalf("audit-verify: scan: %v", err)
			}
			events = append(events, event)
			if *limit > 0 && checked+len(events) >= *limit {
				break
			}
		}
		rows.Close()
		if len(events) > 0 && checked > 0 && events[0].PrevHash != prevHash {
			chainErrors = append(chainErrors, fmt.Sprintf("chain broken at event %d (expected prev_hash %s, got %s)", checked, prevHash, events[0].PrevHash))
		}
		for i, event := range events {
			if got := auditEventHash(event); got != event.Hash {
				chainErrors = append(chainErrors, fmt.Sprintf("event %d (%s): hash mismatch", checked+i, event.ID))
			}
			if i > 0 && event.PrevHash != events[i-1].Hash {
				chainErrors = append(chainErrors, fmt.Sprintf("event %d (%s): chain broken", checked+i, event.ID))
			}
		}
		if len(events) > 0 {
			prevHash = events[len(events)-1].Hash
		}
		checked += len(events)
	}
	partial := checked < total
	if len(chainErrors) > 0 {
		fmt.Printf("audit chain INVALID: checked=%d total=%d errors=%d\n", checked, total, len(chainErrors))
		for _, e := range chainErrors {
			fmt.Printf("- %s\n", e)
		}
		os.Exit(1)
	}
	if partial && !*allowPartial {
		fmt.Printf("audit chain PARTIAL: checked=%d of %d events (use --limit 0 for full verification or --allow-partial)\n", checked, total)
		os.Exit(1)
	}
	fmt.Printf("audit chain valid: checked=%d total=%d partial=%t\n", checked, total, partial)
}

// auditEventHash mirrors pkg/audit calculateEventHash: SHA-256 of the JSON
// event with hash/signature cleared. Keep in sync with pkg/audit.
func auditEventHash(event *audit.Event) string {
	clone := *event
	clone.Hash = ""
	clone.Signature = ""
	data, err := json.Marshal(clone)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func scanAuditEvent(rows *sql.Rows) (*audit.Event, error) {
	var event audit.Event
	var actorID, actorType, actorIP, resourceID, resourceType sql.NullString
	var metadata, errorCode, errorMessage, sessionID, requestID, userAgent, location sql.NullString
	var hash, signature, prevHash sql.NullString
	var ts time.Time
	if err := rows.Scan(&event.ID, &event.Type, &event.Severity, &ts, &actorID, &actorType, &actorIP,
		&resourceID, &resourceType, &event.Action, &event.Result, &event.Message, &metadata,
		&errorCode, &errorMessage, &sessionID, &requestID, &userAgent, &location,
		&hash, &signature, &prevHash); err != nil {
		return nil, err
	}
	event.Timestamp = ts
	event.ActorID, event.ActorType, event.ActorIP = actorID.String, actorType.String, actorIP.String
	event.ResourceID, event.ResourceType = resourceID.String, resourceType.String
	event.ErrorCode, event.ErrorMessage = errorCode.String, errorMessage.String
	event.SessionID, event.RequestID, event.UserAgent = sessionID.String, requestID.String, userAgent.String
	event.Hash, event.Signature, event.PrevHash = hash.String, signature.String, prevHash.String
	if metadata.Valid && strings.TrimSpace(metadata.String) != "" && metadata.String != "null" {
		_ = json.Unmarshal([]byte(metadata.String), &event.Metadata)
	}
	if location.Valid && strings.TrimSpace(location.String) != "" && location.String != "null" {
		var loc audit.Location
		if err := json.Unmarshal([]byte(location.String), &loc); err == nil {
			event.Location = &loc
		}
	}
	return &event, nil
}

func runLicensedServer(ctx context.Context, httpServer string, allowInsecureHTTP bool) {
	// Validate configuration BEFORE creating/migrating storage or writing
	// keys: a refused config must have no side effects.
	apiKeys := legacyAPIKeysFromEnv()
	tlsCert := os.Getenv("LICENSE_SERVER_TLS_CERT")
	tlsKey := os.Getenv("LICENSE_SERVER_TLS_KEY")
	clientCA := os.Getenv("LICENSE_SERVER_CLIENT_CA")
	cfg := productionConfigFromEnv(httpServer, allowInsecureHTTP, apiKeys)
	cfg.TLSCert = tlsCert
	cfg.TLSKey = tlsKey
	if err := validateProductionConfig(cfg); err != nil {
		log.Fatalf("Invalid runtime configuration: %v", err)
	}

	storage, storageMode, err := licensing.BuildStorageFromEnv()
	if err != nil {
		log.Fatalf("Failed to configure storage: %v", err)
	}
	// Instance mode (0.3.0). Default: single-instance lock for SQLite.
	// LICENSE_SERVER_MULTI_PROCESS=true (legacy alias
	// LICENSE_SERVER_ALLOW_MULTI_PROCESS) explicitly opts into
	// multi-process on ONE host sharing the same SQLite file (WAL):
	// sessions/challenges/lockout/rate buckets/idempotency/manifest
	// serial are persisted shared state and the scheduler is
	// lease-guarded. It is NOT multi-host HA — SQLite shared-file
	// does not work over network filesystems; that needs a network
	// database (future work). Requirements are enforced fail-closed.
	multiProcess := multiProcessEnabled()
	sqliteStorage, isSQLite := storage.(*licensing.SQLiteStorage)
	if multiProcess {
		if err := validateMultiProcessStorage(storage, storageMode); err != nil {
			log.Fatalf("%v", err)
		}
		log.Printf("multi-process mode: sharing SQLite file %s across processes on this host (WAL, persisted sessions/challenges/lockout/rate buckets, scheduler lease). This is not multi-host HA.", sqliteStorage.Path())
	} else if isSQLite {
		release, err := acquireInstanceLock(sqliteStorage.Path() + ".lock")
		if err != nil {
			log.Fatalf("Failed to acquire instance lock: %v", err)
		}
		defer release()
	}
	lm, err := licensing.NewLicenseManager(storage)
	if err != nil {
		log.Fatalf("Failed to initialize License Manager: %v", err)
	}
	mode, interval, err := resolveDefaultCheckPolicyFromEnv()
	if err != nil {
		log.Fatalf("Invalid default check policy: %v", err)
	}
	lm.SetDefaultCheckPolicy(mode, interval)
	log.Printf("Storage backend: %s", storageMode)
	if pubPath := lm.PublicKeyPath(); pubPath != "" {
		log.Printf("Public key stored at %s", pubPath)
	}
	log.Printf("Signing provider: %s", lm.SigningProviderID())
	adminUsers, err := lm.ListAdminUsers(ctx)
	if err != nil {
		log.Fatalf("Failed to inspect admin users: %v", err)
	}
	if len(adminUsers) == 0 {
		// First boot: setup requires LICENSE_SETUP_TOKEN. When the
		// operator has not configured one, generate a random token,
		// print it exactly once to the console, and set it in-process
		// for the web setup handler (never persisted). It is not
		// generated when an admin already exists, and the web handler
		// clears it after the first admin is created.
		if strings.TrimSpace(os.Getenv("LICENSE_SETUP_TOKEN")) == "" {
			raw := make([]byte, 32)
			if _, err := rand.Read(raw); err != nil {
				log.Fatalf("Failed to generate setup token: %v", err)
			}
			setupToken := base64.RawURLEncoding.EncodeToString(raw)
			if err := os.Setenv("LICENSE_SETUP_TOKEN", setupToken); err != nil {
				log.Fatalf("Failed to set generated setup token: %v", err)
			}
			fmt.Println("╔══════════════════════════════════════════════════════════════╗")
			fmt.Println("║  FIRST-TIME SETUP: no administrator exists yet.               ║")
			fmt.Println("║  Open /setup and enter this one-time setup token:             ║")
			fmt.Printf("║  %s  ║\n", setupToken)
			fmt.Println("║  It is shown once and cleared after setup completes.         ║")
			fmt.Println("╚══════════════════════════════════════════════════════════════╝")
		} else {
			log.Printf("No admin users found. Open the /setup page and enter the configured LICENSE_SETUP_TOKEN to create the first administrator.")
		}
	}
	if err := lm.BackfillLicenseCheckPolicy(ctx); err != nil {
		log.Fatalf("Failed to apply default check policy: %v", err)
	}
	if len(apiKeys) > 0 {
		log.Printf("Loaded %d legacy admin API key(s) from environment", len(apiKeys))
	}
	rateLimitConfig, err := licensing.RateLimitConfigFromEnv()
	if err != nil {
		log.Fatalf("Invalid rate limit configuration: %v", err)
	}
	rateLimiter := licensing.NewRateLimiterWithConfig(rateLimitConfig)
	if multiProcess || envBool("LICENSE_SERVER_RATE_LIMIT_SHARED") {
		if err := rateLimiter.AttachSharedState(storage); err != nil {
			log.Fatalf("Failed to attach shared rate limiter: %v", err)
		}
		log.Printf("rate limiter: shared persisted buckets")
	}
	server, err := licensing.NewServer(lm, httpServer, apiKeys, rateLimiter, tlsCert, tlsKey, clientCA, allowInsecureHTTP)
	if err != nil {
		log.Fatalf("Failed to initialize server: %v", err)
	}
	webServer, err := web.NewWebServer(lm)
	if err != nil {
		log.Fatalf("Failed to initialize web UI: %v", err)
	}
	webServer.SetServer(server)
	server.SetWebHandler(webServer.Handler())
	server.SetSessionValidator(webServer)
	log.Printf("Web Admin UI available at %s", httpServer)

	// Background scheduler (renewals/retries/reminders/grace/webhook/email).
	schedCtx, stopScheduler := context.WithCancel(ctx)
	startScheduler(schedCtx, storage, server)

	// Graceful shutdown: SIGTERM/SIGINT drains HTTP (when the server
	// exposes Shutdown), stops the scheduler, flushes audit/email (when
	// exposed), then closes license manager and storage.
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Start() }()

	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)

	select {
	case err := <-serverErr:
		stopScheduler()
		closeStorageAndManager(lm, storage)
		if err != nil {
			log.Fatalf("Server error: %v", err)
		}
	case sig := <-signals:
		log.Printf("Received %s; shutting down gracefully...", sig)
		stopScheduler()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if shutdowner, ok := any(server).(interface{ Shutdown(context.Context) error }); ok {
			if err := shutdowner.Shutdown(shutdownCtx); err != nil {
				log.Printf("HTTP shutdown: %v", err)
			}
		} else {
			// Server does not expose Shutdown yet (integrator wiring):
			// in-flight requests cannot be drained from cmd.
			log.Printf("WARNING: server has no Shutdown method; in-flight HTTP requests will be cut on exit")
		}
		if flusher, ok := any(server).(interface{ Flush(context.Context) error }); ok {
			if err := flusher.Flush(shutdownCtx); err != nil {
				log.Printf("Flush audit/email: %v", err)
			}
		}
		cancel()
		closeStorageAndManager(lm, storage)
		log.Printf("Shutdown complete")
	}
}

func closeStorageAndManager(lm *licensing.LicenseManager, storage licensing.Storage) {
	if err := lm.Close(); err != nil {
		log.Printf("Error closing license manager: %v", err)
	}
	if closer, ok := storage.(interface{ Close() error }); ok {
		if err := closer.Close(); err != nil {
			log.Printf("Error closing storage: %v", err)
		}
	}
}

// defaultHTTPAddr binds loopback by default. Exposing the server requires
// an explicit LICENSE_SERVER_HTTP_ADDR (and TLS or proxy termination; see
// validateProductionConfig).
func defaultHTTPAddr() string {
	if raw := strings.TrimSpace(os.Getenv("LICENSE_SERVER_HTTP_ADDR")); raw != "" {
		return raw
	}
	if raw := strings.TrimSpace(os.Getenv("PORT")); raw != "" {
		return "127.0.0.1:" + strings.TrimPrefix(raw, ":")
	}
	return "127.0.0.1:6601"
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return strings.TrimSpace(addr) == ""
	}
	if host == "" {
		return false // ":6601" binds all interfaces
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func legacyAPIKeysFromEnv() []string {
	apiKeys := utils.ParseAPIKeys(os.Getenv("LICENSE_SERVER_API_KEYS"))
	if len(apiKeys) == 0 {
		if single := strings.TrimSpace(os.Getenv("LICENSE_SERVER_API_KEY")); single != "" {
			apiKeys = append(apiKeys, single)
		}
	}
	return apiKeys
}

type productionConfig struct {
	HTTPAddr           string
	AllowInsecure      bool
	StorageMode        string
	SQLitePath         string
	FileStoragePath    string
	TLSCert            string
	TLSKey             string
	ProxyTLSTerminated bool
	AuditPath          string
	BackupMarkerPath   string
	SigningProviderID  string
	KeyProvider        string
	KeyFile            string
	LegacyAPIKeys      []string
}

func productionConfigFromEnv(httpAddr string, allowInsecure bool, apiKeys []string) productionConfig {
	return productionConfig{
		HTTPAddr:           httpAddr,
		AllowInsecure:      allowInsecure,
		StorageMode:        storageModeFromEnv(),
		SQLitePath:         strings.TrimSpace(os.Getenv("LICENSE_SERVER_STORAGE_SQLITE_PATH")),
		FileStoragePath:    strings.TrimSpace(os.Getenv("LICENSE_SERVER_STORAGE_FILE")),
		TLSCert:            strings.TrimSpace(os.Getenv("LICENSE_SERVER_TLS_CERT")),
		TLSKey:             strings.TrimSpace(os.Getenv("LICENSE_SERVER_TLS_KEY")),
		ProxyTLSTerminated: envBool("LICENSE_SERVER_TLS_TERMINATED_BY_PROXY"),
		AuditPath:          strings.TrimSpace(os.Getenv("LICENSE_SERVER_AUDIT_DB_PATH")),
		BackupMarkerPath:   strings.TrimSpace(os.Getenv("LICENSE_SERVER_BACKUP_MARKER_FILE")),
		SigningProviderID:  signingProviderIDFromEnv(),
		KeyProvider:        strings.TrimSpace(os.Getenv("LICENSE_SERVER_KEY_PROVIDER")),
		KeyFile:            strings.TrimSpace(os.Getenv("LICENSE_SERVER_KEY_FILE")),
		LegacyAPIKeys:      apiKeys,
	}
}

func storageModeFromEnv() string {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("LICENSE_SERVER_STORAGE")))
	if mode == "" || mode == "sql" || mode == "sqlite3" {
		return "sqlite"
	}
	return mode
}

func signingProviderIDFromEnv() string {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("LICENSE_SERVER_KEY_PROVIDER")))
	switch mode {
	case "", "software", "memory", "soft", "dev":
		return "software"
	default:
		return mode
	}
}

func validateProductionConfig(cfg productionConfig) error {
	env := strings.ToLower(strings.TrimSpace(os.Getenv("APP_ENV")))
	if len(cfg.LegacyAPIKeys) == 0 {
		log.Printf("No legacy admin API keys in environment; rely on web setup/session auth and stored API keys")
	}
	// Always-on guards (not APP_ENV-gated): a non-loopback bind without TLS
	// or trusted proxy termination is refused in every environment unless
	// the operator explicitly opts into unsafe HTTP.
	if !isLoopbackAddr(cfg.HTTPAddr) && !cfg.ProxyTLSTerminated &&
		(strings.TrimSpace(cfg.TLSCert) == "" || strings.TrimSpace(cfg.TLSKey) == "") &&
		!envBool("LICENSE_SERVER_ALLOW_UNSAFE_HTTP") {
		return fmt.Errorf("refusing non-loopback bind %q without TLS: set LICENSE_SERVER_TLS_CERT/KEY, terminate TLS at a trusted proxy (LICENSE_SERVER_TLS_TERMINATED_BY_PROXY=true), bind loopback, or explicitly set LICENSE_SERVER_ALLOW_UNSAFE_HTTP=true", cfg.HTTPAddr)
	}
	if cfg.AllowInsecure && !cfg.ProxyTLSTerminated && !isLoopbackAddr(cfg.HTTPAddr) && !envBool("LICENSE_SERVER_ALLOW_UNSAFE_HTTP") {
		return fmt.Errorf("insecure HTTP on non-loopback bind %q requires LICENSE_SERVER_ALLOW_UNSAFE_HTTP=true (explicit unsafe opt-in)", cfg.HTTPAddr)
	}
	// OIDC + MFA policy are validated in every environment: partial
	// SSO config or a typo'd MFA role must fail at startup, not at
	// first login. Unconfigured OIDC is cleanly disabled.
	if _, err := auth.LoadOIDCConfig(); err != nil {
		return fmt.Errorf("invalid OIDC configuration: %w", err)
	}
	if err := licensing.ValidateMFARequiredRolesEnv(); err != nil {
		return err
	}
	if env != "prod" && env != "production" {
		return nil
	}

	if cfg.AllowInsecure && !cfg.ProxyTLSTerminated {
		return fmt.Errorf("insecure HTTP is forbidden when APP_ENV=%q unless LICENSE_SERVER_TLS_TERMINATED_BY_PROXY=true", env)
	}
	if cfg.ProxyTLSTerminated && !cfg.AllowInsecure {
		return fmt.Errorf("LICENSE_SERVER_TLS_TERMINATED_BY_PROXY=true requires internal HTTP; set LICENSE_SERVER_ALLOW_INSECURE_HTTP=true or do not pass --allow-insecure-http=false")
	}
	if !cfg.ProxyTLSTerminated {
		if strings.TrimSpace(cfg.TLSCert) == "" || strings.TrimSpace(cfg.TLSKey) == "" {
			return fmt.Errorf("TLS cert/key are required when APP_ENV=%q unless LICENSE_SERVER_TLS_TERMINATED_BY_PROXY=true", env)
		}
		if err := requireReadableAbsFile("TLS certificate", cfg.TLSCert); err != nil {
			return err
		}
		if err := requireReadableAbsFile("TLS key", cfg.TLSKey); err != nil {
			return err
		}
	}
	if !envBoolDefault("LICENSE_SERVER_AUDIT_ENABLED", true) {
		return fmt.Errorf("audit logging cannot be disabled when APP_ENV=%q", env)
	}
	if len(cfg.LegacyAPIKeys) > 0 && !envBool("LICENSE_SERVER_ALLOW_LEGACY_ENV_KEYS_IN_PROD") {
		return fmt.Errorf("legacy env API keys are disabled in production; use stored scoped API keys or set LICENSE_SERVER_ALLOW_LEGACY_ENV_KEYS_IN_PROD=true for break-glass")
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.StorageMode))
	if mode == "" {
		mode = "sqlite"
	}
	if mode == "memory" && !envBool("LICENSE_SERVER_ALLOW_MEMORY_STORAGE_IN_PROD") {
		return fmt.Errorf("memory storage is not allowed in production")
	}
	if mode == "file" || mode == "disk" || mode == "persistent" {
		return fmt.Errorf("file/json storage is not allowed in production; use sqlite")
	}
	if mode != "sqlite" && !strings.HasPrefix(mode, "sqlite:") {
		return fmt.Errorf("unsupported production storage mode %q; use sqlite", cfg.StorageMode)
	}
	sqlitePath := strings.TrimSpace(cfg.SQLitePath)
	if sqlitePath == "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.StorageMode)), "sqlite:") {
		sqlitePath = strings.TrimPrefix(strings.TrimSpace(cfg.StorageMode), "sqlite:")
	}
	if sqlitePath == "" {
		return fmt.Errorf("LICENSE_SERVER_STORAGE_SQLITE_PATH must be set to an absolute managed SQLite path in production")
	}
	if !filepath.IsAbs(sqlitePath) {
		return fmt.Errorf("sqlite path must be absolute in production: %s", sqlitePath)
	}
	if filepath.Base(filepath.Clean(sqlitePath)) == "licensing.db" && filepath.Dir(filepath.Clean(sqlitePath)) == "." {
		return fmt.Errorf("sqlite path must not be local licensing.db in production")
	}
	if cfg.AuditPath != "" && !filepath.IsAbs(cfg.AuditPath) {
		return fmt.Errorf("audit database path must be absolute in production: %s", cfg.AuditPath)
	}
	if cfg.BackupMarkerPath != "" && !filepath.IsAbs(cfg.BackupMarkerPath) {
		return fmt.Errorf("backup marker path must be absolute in production: %s", cfg.BackupMarkerPath)
	}
	signingProvider := strings.ToLower(strings.TrimSpace(cfg.SigningProviderID))
	if signingProvider == "" {
		signingProvider = signingProviderIDFromEnv()
	}
	if (signingProvider == "software" || strings.HasPrefix(signingProvider, "software-")) && !envBool("LICENSE_SERVER_ALLOW_SOFTWARE_KEYS_IN_PROD") {
		return fmt.Errorf("software signing provider is not allowed in production; use file or TPM provider")
	}
	keyProvider := strings.ToLower(strings.TrimSpace(cfg.KeyProvider))
	if keyProvider == "file" || keyProvider == "pem" {
		if err := requireReadableAbsFile("signing key", cfg.KeyFile); err != nil {
			return err
		}
	}
	// MFA-required roles in production need a master key: without one
	// enrollment is refused (TOTP secrets would be plaintext at rest)
	// and required-role admins would be locked behind the enrollment
	// gate forever. Escape hatch: set LICENSE_SERVER_MASTER_KEY (or
	// LICENSE_SERVER_MASTER_PASSPHRASE), or explicitly disable the
	// requirement with LICENSE_MFA_REQUIRED_ROLES=none.
	if licensing.MFARequiredRolesConfigured() && !licensing.MasterKeyConfigured() {
		return fmt.Errorf("LICENSE_MFA_REQUIRED_ROLES requires MFA in production but no master key is configured: set LICENSE_SERVER_MASTER_KEY or LICENSE_SERVER_MASTER_PASSPHRASE so TOTP secrets are encrypted at rest, or set LICENSE_MFA_REQUIRED_ROLES=none to explicitly disable required MFA")
	}
	return nil
}

func requireReadableAbsFile(label, path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("%s path is required", label)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s path must be absolute in production: %s", label, path)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s path is not readable: %w", label, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s path must be a file, got directory: %s", label, path)
	}
	return nil
}

func defaultAuditDBPath() string {
	if auditPath := strings.TrimSpace(os.Getenv("LICENSE_SERVER_AUDIT_DB_PATH")); auditPath != "" {
		return auditPath
	}
	if sqlitePath := strings.TrimSpace(os.Getenv("LICENSE_SERVER_STORAGE_SQLITE_PATH")); sqlitePath != "" {
		return sqlitePath
	}
	if homeDir, err := os.UserHomeDir(); err == nil {
		return filepath.Join(homeDir, ".licensing", "data", "audit.db")
	}
	return "./data/audit.db"
}

func envBoolDefault(key string, defaultVal bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return defaultVal
	}
	switch strings.ToLower(raw) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func envBool(key string) bool {
	val := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch val {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func resolveDefaultCheckPolicyFromEnv() (licensing.LicenseCheckMode, time.Duration, error) {
	modeRaw := strings.TrimSpace(os.Getenv("LICENSE_SERVER_DEFAULT_CHECK_MODE"))
	intervalRaw := strings.TrimSpace(os.Getenv("LICENSE_SERVER_DEFAULT_CHECK_INTERVAL"))
	// Default is custom/24h, never yearly: yearly/none only when the
	// operator explicitly configures them.
	mode := licensing.LicenseCheckModeCustom
	if modeRaw != "" {
		mode = licensing.ParseLicenseCheckMode(modeRaw)
	}
	interval := 24 * time.Hour
	if mode == licensing.LicenseCheckModeCustom && intervalRaw != "" {
		parsed, err := time.ParseDuration(intervalRaw)
		if err != nil || parsed <= 0 {
			return licensing.LicenseCheckModeCustom, 0, fmt.Errorf("invalid LICENSE_SERVER_DEFAULT_CHECK_INTERVAL: %q", intervalRaw)
		}
		interval = parsed
	}
	if mode != licensing.LicenseCheckModeCustom {
		interval = 0
	}
	return mode, interval, nil
}

// multiProcessEnabled reports the explicit multi-process opt-in
// (legacy alias LICENSE_SERVER_ALLOW_MULTI_PROCESS).
func multiProcessEnabled() bool {
	return envBool("LICENSE_SERVER_MULTI_PROCESS") || envBool("LICENSE_SERVER_ALLOW_MULTI_PROCESS")
}

// validateMultiProcessStorage enforces multi-process requirements
// fail-closed: SQLite shared file (WAL) + shared-state primitives +
// scheduler lease. Anything else cannot share state across
// processes and must stay single-instance.
func validateMultiProcessStorage(storage licensing.Storage, storageMode string) error {
	if _, ok := storage.(*licensing.SQLiteStorage); !ok {
		return fmt.Errorf("LICENSE_SERVER_MULTI_PROCESS=true requires SQLite storage (shared file, WAL); storage mode %q cannot share state across processes", storageMode)
	}
	if _, ok := storage.(licensing.SharedStateStorage); !ok {
		return fmt.Errorf("LICENSE_SERVER_MULTI_PROCESS=true requires shared-state storage support")
	}
	if _, ok := storage.(licensing.AtomicStorage); !ok {
		return fmt.Errorf("LICENSE_SERVER_MULTI_PROCESS=true requires scheduler-lease (atomic) storage support")
	}
	return nil
}
