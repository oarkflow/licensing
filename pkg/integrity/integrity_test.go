package integrity

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseTracerPid(t *testing.T) {
	passed, err := parseTracerPid("Name:\ttest\nTracerPid:\t0\n")
	if err != nil || !passed {
		t.Fatalf("TracerPid 0 should pass: passed=%v err=%v", passed, err)
	}
	passed, err = parseTracerPid("TracerPid:\t1234\n")
	if err != nil || passed {
		t.Fatalf("TracerPid 1234 should fail: passed=%v err=%v", passed, err)
	}
	if _, err := parseTracerPid("Name:\ttest\n"); err == nil {
		t.Fatal("missing TracerPid should error, not pass")
	}
}

func TestBinaryIntegrityRequiresExpectedHash(t *testing.T) {
	if passed, err := checkBinaryIntegrity(""); err == nil || passed {
		t.Fatal("binary integrity without expected hash must fail closed")
	}
	if passed, err := checkBinaryIntegrity("0000000000000000000000000000000000000000000000000000000000000000"); err != nil || passed {
		t.Fatalf("wrong expected hash should fail without error: passed=%v err=%v", passed, err)
	}
}

func TestRunChecksErrorCountsAsFailure(t *testing.T) {
	d := &TamperDetector{}
	d.AddCheck("broken", "always errors", func() (bool, error) {
		return true, errTest
	})
	result, err := d.RunChecks()
	if err != nil {
		t.Fatal(err)
	}
	if !result.TamperingDetected || result.FailedChecks != 1 || result.PassedChecks != 0 {
		t.Fatalf("errored check must count as failed: %+v", result)
	}
}

var errTest = &testError{"boom"}

type testError struct{ msg string }

func (e *testError) Error() string { return e.msg }

func TestVerifyLicenseIntegrityNoPlaceboDefaults(t *testing.T) {
	// Empty inputs must not pass.
	check := VerifyLicenseIntegrity(LicenseIntegrityInputs{})
	if check.Overall {
		t.Fatal("empty inputs passed license integrity")
	}
	now := time.Now()
	good := VerifyLicenseIntegrity(LicenseIntegrityInputs{
		LicenseID:           "lic-1",
		SignatureValid:      true,
		ChecksumValid:       true,
		ExpiresAt:           now.Add(time.Hour),
		Now:                 now,
		ExpectedFingerprint: "fp-1",
		ActualFingerprint:   "fp-1",
	})
	if !good.Overall {
		t.Fatalf("complete valid inputs should pass: %+v", good)
	}
	expired := VerifyLicenseIntegrity(LicenseIntegrityInputs{
		SignatureValid: true, ChecksumValid: true,
		ExpiresAt: now.Add(-time.Hour), Now: now,
		ExpectedFingerprint: "fp-1", ActualFingerprint: "fp-1",
	})
	if expired.Overall || expired.NotExpired {
		t.Fatal("expired license passed")
	}
}

func TestVerifierExpectedChecksum(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	v := NewVerifier()
	if err := v.RegisterExpectedChecksum(path, ChecksumData([]byte("hello"))); err != nil {
		t.Fatal(err)
	}
	ok, err := v.VerifyFile(path)
	if err != nil || !ok {
		t.Fatalf("verify failed: ok=%v err=%v", ok, err)
	}
	if err := os.WriteFile(path, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok, err = v.VerifyFile(path)
	if err != nil || ok {
		t.Fatal("tampered file verified")
	}
}
