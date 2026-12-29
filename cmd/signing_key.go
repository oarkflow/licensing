package main

// Online RSA signing-key operator CLI (v0.3.0):
//
//	licensing-server signing-key status
//	licensing-server signing-key rotate [--activate] [--lifetime-days N] [--out transition.json]
//	licensing-server signing-key activate --new-key-id <id>
//	licensing-server signing-key revoke --key-id <id> [--lifetime-days N] [--out revocation.json]
//
// The key file is LICENSE_SERVER_KEY_FILE (or --key-file); the
// passphrase comes from LICENSE_SERVER_KEY_PASSPHRASE. The CLI refuses
// to generate a first key silently (the file must already exist —
// start the server once or provision the key), refuses ephemeral/TPM
// providers, and never prints private key material. Rotation stages
// the new key beside the active file with a signed transition
// statement; activation requires that statement to still verify
// (overlap). Revocation persists beside the key file and is merged
// into the server's signed revocation manifest.
//
// Audit: when the audit DB already exists, a pre-mutation event must
// be written before rotate/activate/revoke proceeds (fail closed).
// When no audit DB exists yet, the CLI warns on stderr and proceeds —
// host access to the 0600 key file is the gate, and creating a stray
// audit DB from the CLI would fork the chain. Stop the server (or
// accept that it keeps signing with the old key until restart/reload
// via the admin API) before activating from the CLI.

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oarkflow/licensing/pkg/audit"
	"github.com/oarkflow/licensing/pkg/licensing"
	"github.com/oarkflow/zlog"
)

func runSigningKeyCommand(args []string) {
	// stdout is reserved for the JSON result; library log lines
	// (e.g. unencrypted-key warnings) go to stderr.
	zlog.SetDefault(zlog.New(zlog.Options{
		Level: zlog.InfoLevel,
		Sink:  zlog.NewWriterSink(os.Stderr, zlog.NewJSONEncoder(), zlog.TraceLevel),
	}))
	if len(args) == 0 {
		printSigningKeyUsage()
		os.Exit(2)
	}
	subcommand, rest := args[0], args[1:]
	switch subcommand {
	case "status", "rotate", "activate", "revoke":
	case "--help", "-h", "help":
		printSigningKeyUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown signing-key subcommand %q\n\n", subcommand)
		printSigningKeyUsage()
		os.Exit(2)
	}

	fs := flag.NewFlagSet("signing-key "+subcommand, flag.ContinueOnError)
	keyFile := fs.String("key-file", "", "Online signing key file (default LICENSE_SERVER_KEY_FILE or ~/.licensing/server_signing_key.pem)")
	activate := fs.Bool("activate", false, "rotate only: activate the new key immediately after staging")
	newKeyID := fs.String("new-key-id", "", "activate only: staged key id to activate")
	keyID := fs.String("key-id", "", "revoke only: key id to revoke")
	lifetimeDays := fs.Int("lifetime-days", 30, "transition/revocation statement lifetime in days (1-90)")
	out := fs.String("out", "", "also write the transition/revocation statement JSON to this file")
	auditDB := fs.String("audit-db", "", "audit database path (default LICENSE_SERVER_AUDIT_DB_PATH or standard location)")
	if err := fs.Parse(rest); err != nil {
		os.Exit(2)
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "signing-key %s: unexpected arguments %v\n", subcommand, fs.Args())
		os.Exit(2)
	}
	if *lifetimeDays < 1 || *lifetimeDays > 90 {
		log.Fatalf("signing-key: --lifetime-days must be within [1, 90]")
	}

	providerMode := strings.ToLower(strings.TrimSpace(os.Getenv("LICENSE_SERVER_KEY_PROVIDER")))
	switch providerMode {
	case "", "file", "pem":
	default:
		log.Fatalf("signing-key: provider %q cannot be rotated/revoked from this CLI; only the persistent file provider is supported (ephemeral keys must not become trust anchors, TPM keys rotate via the hardware procedure)", providerMode)
	}
	path := strings.TrimSpace(*keyFile)
	if path == "" {
		resolved, err := licensing.OnlineSigningKeyFilePath()
		if err != nil {
			log.Fatalf("signing-key: %v", err)
		}
		path = resolved
	}
	if _, err := os.Stat(path); err != nil {
		log.Fatalf("signing-key: key file %s does not exist; refusing to generate one silently (start the server once or provision the key first)", path)
	}
	provider, err := licensing.NewFileKeyProvider(path, os.Getenv("LICENSE_SERVER_KEY_PASSPHRASE"))
	if err != nil {
		log.Fatalf("signing-key: load key file: %v", err)
	}
	defer func() { _ = provider.Close() }()

	lifetime := time.Duration(*lifetimeDays) * 24 * time.Hour
	switch subcommand {
	case "status":
		status, err := licensing.OnlineSigningKeyStatusFor(provider)
		if err != nil {
			log.Fatalf("signing-key status: %v", err)
		}
		printJSON(status)
	case "rotate":
		auditSigningKeyAction(*auditDB, "online_signing_key_rotate", "", "attempt")
		result, err := licensing.RotateOnlineSigningKey(provider, lifetime, *activate)
		if err != nil {
			auditSigningKeyAction(*auditDB, "online_signing_key_rotate", "", "failure")
			log.Fatalf("signing-key rotate: %v", err)
		}
		if result.Activated {
			writeProvisionedPublicKey(result.NewPublicKeyPEM)
		}
		writeStatementOut(*out, result.Transition)
		auditSigningKeyAction(*auditDB, "online_signing_key_rotate", result.NewKeyID, "success")
		printJSON(result)
		if !result.Activated {
			fmt.Fprintf(os.Stderr, "staged only: distribute the transition statement, let clients accept it (overlap), then run: signing-key activate --new-key-id %s\n", result.NewKeyID)
		}
	case "activate":
		if strings.TrimSpace(*newKeyID) == "" {
			log.Fatalf("signing-key activate: --new-key-id is required")
		}
		auditSigningKeyAction(*auditDB, "online_signing_key_activate", strings.TrimSpace(*newKeyID), "attempt")
		result, err := licensing.ActivateStagedOnlineSigningKey(provider, *newKeyID)
		if err != nil {
			auditSigningKeyAction(*auditDB, "online_signing_key_activate", strings.TrimSpace(*newKeyID), "failure")
			log.Fatalf("signing-key activate: %v", err)
		}
		writeProvisionedPublicKey(result.NewPublicKeyPEM)
		auditSigningKeyAction(*auditDB, "online_signing_key_activate", result.NewKeyID, "success")
		printJSON(result)
		fmt.Fprintln(os.Stderr, "activated on disk; a running server keeps the old key in memory until restarted (or rotate via the admin API, which reloads in-process)")
	case "revoke":
		if strings.TrimSpace(*keyID) == "" {
			log.Fatalf("signing-key revoke: --key-id is required")
		}
		auditSigningKeyAction(*auditDB, "online_signing_key_revoke", strings.TrimSpace(*keyID), "attempt")
		statement, revokedPath, err := licensing.RevokeOnlineSigningKey(provider, *keyID, lifetime)
		if err != nil {
			auditSigningKeyAction(*auditDB, "online_signing_key_revoke", strings.TrimSpace(*keyID), "failure")
			log.Fatalf("signing-key revoke: %v", err)
		}
		writeStatementOut(*out, statement)
		auditSigningKeyAction(*auditDB, "online_signing_key_revoke", strings.ToLower(strings.TrimSpace(*keyID)), "success")
		printJSON(map[string]any{
			"revocation":        statement,
			"revoked_keys_file": revokedPath,
			"manifest_includes": true,
		})
	}
}

func printSigningKeyUsage() {
	fmt.Println("Usage: licensing-server signing-key <status|rotate|activate|revoke> [options]")
	fmt.Println("  status                         Show active online RSA key id, staged keys, revoked ids")
	fmt.Println("  rotate [--activate]            Stage a new persistent key + signed transition (overlap); --activate swaps immediately")
	fmt.Println("  activate --new-key-id <id>     Activate a staged key (transition must still verify)")
	fmt.Println("  revoke --key-id <id>           Signed revocation + persist for the revocation manifest (active key cannot self-revoke)")
	fmt.Println("Options: --key-file <path> --lifetime-days <1-90> --out <statement.json> --audit-db <path>")
}

func printJSON(value any) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		log.Fatalf("signing-key: encode output: %v", err)
	}
	fmt.Println(string(raw))
}

func writeStatementOut(path string, statement any) {
	if strings.TrimSpace(path) == "" {
		return
	}
	raw, err := json.MarshalIndent(statement, "", "  ")
	if err != nil {
		log.Fatalf("signing-key: encode statement: %v", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		log.Fatalf("signing-key: write --out %s: %v (statement is also printed on stdout)", path, err)
	}
	if _, err := file.Write(append(raw, '\n')); err != nil {
		_ = file.Close()
		log.Fatalf("signing-key: write --out %s: %v", path, err)
	}
	if err := file.Close(); err != nil {
		log.Fatalf("signing-key: write --out %s: %v", path, err)
	}
}

// writeProvisionedPublicKey refreshes LICENSE_SERVER_PUBLIC_KEY_PATH
// (or ~/.licensing/server_public_key.pem) after CLI activation.
func writeProvisionedPublicKey(pubPEM string) {
	path := strings.TrimSpace(os.Getenv("LICENSE_SERVER_PUBLIC_KEY_PATH"))
	if path == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not resolve public key path: %v\n", err)
			return
		}
		path = filepath.Join(homeDir, ".licensing", "server_public_key.pem")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not create public key directory: %v\n", err)
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(pubPEM), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not write public key file: %v\n", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not finalize public key file: %v\n", err)
	}
}

// auditSigningKeyAction appends to the existing audit DB. Missing DB:
// warn and proceed. Existing DB but write fails: for "attempt" events
// this is fatal (fail closed before mutating); success/failure events
// after the fact are reported loudly but do not undo the operation.
func auditSigningKeyAction(auditDBPath, action, resourceID, result string) {
	path := strings.TrimSpace(auditDBPath)
	if path == "" {
		path = defaultAuditDBPath()
	}
	if _, err := os.Stat(path); err != nil {
		if result == "attempt" {
			fmt.Fprintf(os.Stderr, "warning: audit database %s does not exist; proceeding without an audit event (host key-file access is the gate)\n", path)
		}
		return
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Clean(path)+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		auditSigningKeyFatal(action, result, err)
		return
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	storage, err := audit.NewSQLiteStorage(db)
	if err != nil {
		auditSigningKeyFatal(action, result, err)
		return
	}
	logger, err := audit.NewAuditLogger(&audit.AuditLoggerConfig{
		Storage: storage, Async: false, BufferSize: 16, EnableChaining: true,
	})
	if err != nil {
		auditSigningKeyFatal(action, result, err)
		return
	}
	event := audit.NewEvent(audit.EventAdminAction, audit.SeverityWarning, action, "operator CLI: "+action).
		WithActor("cli-operator", "admin", "").
		WithResource(resourceID, "online_signing_key").WithResult(result).
		WithMetadata("via", "cli")
	if err := logger.Log(context.Background(), event); err != nil {
		_ = logger.Close()
		auditSigningKeyFatal(action, result, err)
		return
	}
	if err := logger.Close(); err != nil {
		auditSigningKeyFatal(action, result, err)
	}
}

func auditSigningKeyFatal(action, result string, err error) {
	if result == "attempt" {
		log.Fatalf("signing-key: audit write failed before %s; refusing to proceed: %v", action, err)
	}
	fmt.Fprintf(os.Stderr, "ERROR: audit write failed for %s (%s): %v\n", action, result, err)
}
