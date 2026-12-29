package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oarkflow/licensing/pkg/licensing"
)

// Backup/restore as first-class CLI commands (no sqlite3 CLI required, works
// in the container image). A backup is a directory:
//
//	licensing-backup-<UTC timestamp>/
//	  manifest.json        (version, schema version, per-file SHA-256)
//	  licensing.db         (VACUUM INTO snapshot, integrity-checked)
//	  audit.db             (if a separate audit DB exists)
//	  signing-key.pem      (if --key-file / LICENSE_SERVER_KEY_FILE set)
//
// Signing keys stored in the DB (signing_keys table) are inside licensing.db.
// Restore verifies every checksum and integrity BEFORE swapping any file,
// refuses to overwrite without --force, and preserves replaced files as
// <target>.pre-restore-<timestamp>.

type backupManifest struct {
	Version       string            `json:"version"`
	SchemaVersion int               `json:"schema_version"`
	CreatedAt     string            `json:"created_at"`
	Files         map[string]string `json:"files"` // name -> sha256 hex
	Notes         []string          `json:"notes,omitempty"`
}

func runBackupCommand(args []string) {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	dbPath := fs.String("db", defaultSQLitePath(), "SQLite database path")
	auditPath := fs.String("audit-db", strings.TrimSpace(os.Getenv("LICENSE_SERVER_AUDIT_DB_PATH")), "Separate audit DB path (backed up if it exists and differs from --db)")
	keyFile := fs.String("key-file", strings.TrimSpace(os.Getenv("LICENSE_SERVER_KEY_FILE")), "Signing key file to include")
	outDir := fs.String("out", "", "Backup output directory (required)")
	force := fs.Bool("force", false, "Allow writing into an existing backup directory")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	if strings.TrimSpace(*outDir) == "" {
		log.Fatalf("backup: --out is required")
	}
	if _, err := os.Stat(*dbPath); err != nil {
		log.Fatalf("backup: database not found: %s", *dbPath)
	}
	ts := time.Now().UTC().Format("20060102T150405Z")
	dest := filepath.Join(*outDir, "licensing-backup-"+ts)
	if _, err := os.Stat(dest); err == nil && !*force {
		log.Fatalf("backup: %s already exists (use --force to overwrite)", dest)
	}
	if err := os.MkdirAll(dest, 0o700); err != nil {
		log.Fatalf("backup: %v", err)
	}
	manifest := backupManifest{
		Version:       buildVersion,
		SchemaVersion: licensing.SchemaVersion,
		CreatedAt:     ts,
		Files:         map[string]string{},
		Notes:         []string{"signing_keys table (offline signing keys) is inside licensing.db"},
	}
	addDB := func(src, name string) {
		dst := filepath.Join(dest, name)
		if err := vacuumInto(src, dst); err != nil {
			log.Fatalf("backup: %s: %v", name, err)
		}
		if err := integrityCheck(dst); err != nil {
			log.Fatalf("backup: %s integrity: %v", name, err)
		}
		sum, err := fileSHA256(dst)
		if err != nil {
			log.Fatalf("backup: %v", err)
		}
		manifest.Files[name] = sum
	}
	addDB(*dbPath, "licensing.db")
	if *auditPath != "" && filepath.Clean(*auditPath) != filepath.Clean(*dbPath) {
		if _, err := os.Stat(*auditPath); err == nil {
			addDB(*auditPath, "audit.db")
		} else {
			manifest.Notes = append(manifest.Notes, "audit DB not found at backup time: "+*auditPath)
		}
	}
	if *keyFile != "" {
		if data, err := os.ReadFile(*keyFile); err == nil {
			dst := filepath.Join(dest, "signing-key.pem")
			if err := os.WriteFile(dst, data, 0o600); err != nil {
				log.Fatalf("backup: signing key: %v", err)
			}
			sum, _ := fileSHA256(dst)
			manifest.Files["signing-key.pem"] = sum
		} else {
			manifest.Notes = append(manifest.Notes, "signing key file not readable at backup time: "+*keyFile)
		}
	} else {
		manifest.Notes = append(manifest.Notes, "no --key-file given: file-based signing key NOT included; back it up separately")
	}
	encoded, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(dest, "manifest.json"), encoded, 0o600); err != nil {
		log.Fatalf("backup: manifest: %v", err)
	}
	if marker := strings.TrimSpace(os.Getenv("LICENSE_SERVER_BACKUP_MARKER_FILE")); marker != "" {
		_ = os.MkdirAll(filepath.Dir(marker), 0o700)
		markerJSON, _ := json.Marshal(map[string]string{"backup_dir": dest, "created_at": ts, "integrity": "ok"})
		if err := os.WriteFile(marker, markerJSON, 0o600); err != nil {
			log.Printf("backup: warning: write marker: %v", err)
		}
	}
	fmt.Printf("backup created: %s\n", dest)
}

func runRestoreCommand(args []string) {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	from := fs.String("from", "", "Backup directory created by `backup` (required)")
	dbPath := fs.String("db", defaultSQLitePath(), "Target SQLite database path")
	auditPath := fs.String("audit-db", strings.TrimSpace(os.Getenv("LICENSE_SERVER_AUDIT_DB_PATH")), "Target audit DB path")
	keyFile := fs.String("key-file", strings.TrimSpace(os.Getenv("LICENSE_SERVER_KEY_FILE")), "Target signing key file")
	force := fs.Bool("force", false, "Confirm the service is stopped and existing files may be replaced (preserved as .pre-restore-*)")
	verifyOnly := fs.Bool("verify-only", false, "Verify checksums/integrity only; do not swap files")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	if strings.TrimSpace(*from) == "" {
		log.Fatalf("restore: --from is required")
	}
	manifestData, err := os.ReadFile(filepath.Join(*from, "manifest.json"))
	if err != nil {
		log.Fatalf("restore: read manifest: %v", err)
	}
	var manifest backupManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		log.Fatalf("restore: parse manifest: %v", err)
	}
	// Verify EVERYTHING before touching targets.
	for name, want := range manifest.Files {
		path := filepath.Join(*from, name)
		got, err := fileSHA256(path)
		if err != nil {
			log.Fatalf("restore: %s: %v", name, err)
		}
		if got != want {
			log.Fatalf("restore: checksum mismatch for %s (manifest %s, actual %s); refusing", name, want, got)
		}
		if strings.HasSuffix(name, ".db") {
			if err := integrityCheck(path); err != nil {
				log.Fatalf("restore: %s integrity: %v", name, err)
			}
		}
	}
	fmt.Printf("backup verified: version=%s schema=%d files=%d\n", manifest.Version, manifest.SchemaVersion, len(manifest.Files))
	if *verifyOnly {
		fmt.Println("verify-only: no files changed")
		return
	}
	if manifest.SchemaVersion > licensing.SchemaVersion {
		log.Fatalf("restore: backup schema %d newer than this binary (%d); refusing", manifest.SchemaVersion, licensing.SchemaVersion)
	}
	targets := map[string]string{"licensing.db": *dbPath}
	if _, ok := manifest.Files["audit.db"]; ok && *auditPath != "" {
		targets["audit.db"] = *auditPath
	}
	if _, ok := manifest.Files["signing-key.pem"]; ok && *keyFile != "" {
		targets["signing-key.pem"] = *keyFile
	}
	for _, target := range targets {
		if target == "" {
			continue
		}
		if _, err := os.Stat(target); err == nil && !*force {
			log.Fatalf("restore: %s exists; stop the service and pass --force to replace it (previous file is preserved)", target)
		}
	}
	ts := time.Now().UTC().Format("20060102T150405Z")
	for name, target := range targets {
		if target == "" {
			continue
		}
		if err := swapFile(filepath.Join(*from, name), target, ts); err != nil {
			log.Fatalf("restore: %s -> %s: %v", name, target, err)
		}
		fmt.Printf("restored %s -> %s\n", name, target)
	}
	fmt.Println("restore complete; start the service and run `audit-verify`")
}

func swapFile(src, target, ts string) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	stage, err := os.CreateTemp(dir, ".restore-stage-*")
	if err != nil {
		return err
	}
	stagePath := stage.Name()
	defer os.Remove(stagePath)
	in, err := os.Open(src)
	if err != nil {
		stage.Close()
		return err
	}
	if _, err := io.Copy(stage, in); err != nil {
		in.Close()
		stage.Close()
		return err
	}
	in.Close()
	if err := stage.Chmod(0o600); err != nil {
		stage.Close()
		return err
	}
	if err := stage.Sync(); err != nil {
		stage.Close()
		return err
	}
	stage.Close()
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if _, err := os.Stat(target + suffix); err == nil {
			preserved := target + suffix + ".pre-restore-" + ts
			if err := os.Rename(target+suffix, preserved); err != nil {
				return err
			}
			fmt.Printf("preserved previous %s as %s\n", target+suffix, preserved)
		}
	}
	return os.Rename(stagePath, target)
}

func vacuumInto(src, dst string) error {
	db, err := sql.Open("sqlite", "file:"+src+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	_ = os.Remove(dst)
	escaped := strings.ReplaceAll(dst, "'", "''")
	_, err = db.Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped))
	if err != nil {
		return err
	}
	return os.Chmod(dst, 0o600)
}

func integrityCheck(path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		return err
	}
	defer db.Close()
	var result string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("integrity_check: %s", result)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func defaultSQLitePath() string {
	if path := strings.TrimSpace(os.Getenv("LICENSE_SERVER_STORAGE_SQLITE_PATH")); path != "" {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "licensing.db"
	}
	return filepath.Join(home, ".licensing", "data", "licensing.db")
}

func runMigrateCommand(args []string) {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	dbPath := fs.String("db", defaultSQLitePath(), "SQLite database path")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	fmt.Println("note: take a backup first (`licensing-server backup --db <path> --out <dir>`) before migrating production data")
	storage, err := licensing.NewSQLiteStorage(*dbPath)
	if err != nil {
		log.Fatalf("migrate: %v", err)
	}
	defer storage.Close()
	fmt.Printf("migrations applied: schema_version=%d db=%s\n", licensing.SchemaVersion, storage.Path())
}
