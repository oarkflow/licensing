package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestDefaultHTTPAddrLoopback(t *testing.T) {
	t.Setenv("LICENSE_SERVER_HTTP_ADDR", "")
	t.Setenv("PORT", "")
	if got := defaultHTTPAddr(); got != "127.0.0.1:6601" {
		t.Fatalf("default addr=%q want loopback 127.0.0.1:6601", got)
	}
	t.Setenv("PORT", "7000")
	if got := defaultHTTPAddr(); got != "127.0.0.1:7000" {
		t.Fatalf("PORT addr=%q want 127.0.0.1:7000", got)
	}
	t.Setenv("LICENSE_SERVER_HTTP_ADDR", "0.0.0.0:6601")
	if got := defaultHTTPAddr(); got != "0.0.0.0:6601" {
		t.Fatalf("explicit addr=%q want honored verbatim", got)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:6601":   true,
		"[::1]:6601":       true,
		"localhost:6601":   true,
		"":                 true, // unset: caller substitutes loopback default
		":6601":            false,
		"0.0.0.0:6601":     false,
		"192.168.1.5:6601": false,
		"example.com:6601": false,
	} {
		if got := isLoopbackAddr(addr); got != want {
			t.Errorf("isLoopbackAddr(%q)=%v want %v", addr, got, want)
		}
	}
}

// Non-loopback plain HTTP is refused in every environment, not only prod.
func TestValidateConfigNonLoopbackGuardAlwaysOn(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("LICENSE_SERVER_ALLOW_UNSAFE_HTTP", "")
	err := validateProductionConfig(productionConfig{HTTPAddr: "0.0.0.0:6601"})
	if err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("expected non-loopback refusal outside prod, got %v", err)
	}
	t.Setenv("LICENSE_SERVER_ALLOW_UNSAFE_HTTP", "true")
	if err := validateProductionConfig(productionConfig{HTTPAddr: "0.0.0.0:6601", AllowInsecure: true}); err != nil {
		t.Fatalf("explicit unsafe opt-in should pass dev guard: %v", err)
	}
	t.Setenv("LICENSE_SERVER_ALLOW_UNSAFE_HTTP", "")
	if err := validateProductionConfig(productionConfig{HTTPAddr: "127.0.0.1:6601", AllowInsecure: true}); err != nil {
		t.Fatalf("loopback dev HTTP should pass: %v", err)
	}
}

func makeSQLiteDB(t *testing.T, path, marker string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE marker (v TEXT); INSERT INTO marker VALUES (?)`, marker); err != nil {
		t.Fatal(err)
	}
}

func readMarker(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v string
	if err := db.QueryRow(`SELECT v FROM marker`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Backup -> verify -> restore round-trip through the actual CLI commands,
// including checksum verification and pre-restore preservation.
func TestBackupRestoreRoundTripCLI(t *testing.T) {
	t.Setenv("LICENSE_SERVER_AUDIT_DB_PATH", "")
	t.Setenv("LICENSE_SERVER_KEY_FILE", "")
	t.Setenv("LICENSE_SERVER_BACKUP_MARKER_FILE", "")
	dir := t.TempDir()
	src := filepath.Join(dir, "licensing.db")
	makeSQLiteDB(t, src, "original")

	out := filepath.Join(dir, "backups")
	runBackupCommand([]string{"--db", src, "--out", out})
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 1 {
		t.Fatalf("backup entries=%v err=%v", entries, err)
	}
	backupDir := filepath.Join(out, entries[0].Name())
	for _, name := range []string{"manifest.json", "licensing.db"} {
		if _, err := os.Stat(filepath.Join(backupDir, name)); err != nil {
			t.Fatalf("backup missing %s: %v", name, err)
		}
	}

	target := filepath.Join(dir, "restored.db")
	runRestoreCommand([]string{"--from", backupDir, "--db", target, "--verify-only"})
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("verify-only created target file")
	}
	runRestoreCommand([]string{"--from", backupDir, "--db", target})
	if got := readMarker(t, target); got != "original" {
		t.Fatalf("restored marker=%q want original", got)
	}

	// Force-restore over an existing DB preserves the previous file.
	makeSQLiteDB(t, filepath.Join(dir, "other.db"), "other")
	runRestoreCommand([]string{"--from", backupDir, "--db", target, "--force"})
	preserved, _ := filepath.Glob(target + ".pre-restore-*")
	if len(preserved) != 1 {
		t.Fatalf("pre-restore preserved files=%v want exactly 1", preserved)
	}
	if got := readMarker(t, target); got != "original" {
		t.Fatalf("force-restored marker=%q want original", got)
	}
}

func TestSwapFilePreservesPreviousAndChecksum(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	target := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(src, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := swapFile(src, target, "20261229T000000Z"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "new" {
		t.Fatalf("target=%q want new", got)
	}
	preserved, _ := os.ReadFile(target + ".pre-restore-20261229T000000Z")
	if string(preserved) != "old" {
		t.Fatalf("preserved=%q want old", preserved)
	}
	sum, err := fileSHA256(target)
	if err != nil || len(sum) != 64 {
		t.Fatalf("sha256=%q err=%v", sum, err)
	}
	if err := integrityCheck(target); err == nil {
		t.Fatal("integrityCheck accepted a non-SQLite file")
	}
}
