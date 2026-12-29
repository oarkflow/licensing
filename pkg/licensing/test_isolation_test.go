package licensing

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain isolates every test in this package from the developer's real
// ~/.licensing: audit DB, signing key file, and HOME all point into a
// per-run temp directory. Individual tests may still t.Setenv narrower
// paths. This also prevents SQLITE_BUSY from parallel servers sharing
// one audit DB file across test binaries/runs.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "licensing-pkg-test-")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("HOME", dir)
	_ = os.Setenv("LICENSE_SERVER_AUDIT_DB_PATH", filepath.Join(dir, "audit.db"))
	_ = os.Setenv("LICENSE_SERVER_KEY_FILE", filepath.Join(dir, "server_signing_key.pem"))
	_ = os.Setenv("LICENSE_SERVER_STORAGE_SQLITE_PATH", "")
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
