package auth

import (
	"testing"
	"time"
)

// RFC 6238 Appendix B vectors (SHA1, 8-digit truncated to our 6).
func TestTOTPRFCVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	vectors := []struct {
		unix int64
		code string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, v := range vectors {
		code, err := TOTPCode(secret, time.Unix(v.unix, 0), TOTPAlgorithmSHA1)
		if err != nil {
			t.Fatal(err)
		}
		if code != v.code {
			t.Fatalf("t=%d: got %s want %s", v.unix, code, v.code)
		}
		matched, ok := VerifyTOTP(secret, code, time.Unix(v.unix, 0), TOTPAlgorithmSHA1)
		if !ok || matched != uint64(v.unix/30) {
			t.Fatalf("verify t=%d: matched=%d ok=%v", v.unix, matched, ok)
		}
	}
	// SHA256 vector (RFC 6238, secret is 32 ASCII bytes).
	secret256 := []byte("12345678901234567890123456789012")
	code, err := TOTPCode(secret256, time.Unix(59, 0), TOTPAlgorithmSHA256)
	if err != nil || code != "119246" {
		t.Fatalf("SHA256 vector: got %s err=%v", code, err)
	}
	// Window: previous step accepted, two steps ago rejected.
	now := time.Unix(59+60, 0)
	if _, ok := VerifyTOTP(secret, "287082", now, TOTPAlgorithmSHA1); ok {
		t.Fatal("code two steps old must be rejected")
	}
	if _, ok := VerifyTOTP(secret, "28708", time.Unix(59, 0), TOTPAlgorithmSHA1); ok {
		t.Fatal("short code must be rejected")
	}
	if _, ok := VerifyTOTP(secret, "abcdef", time.Unix(59, 0), TOTPAlgorithmSHA1); ok {
		t.Fatal("non-numeric code must be rejected")
	}
}

func TestTOTPSecretRoundTripAndRecoveryCodes(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := DecodeTOTPSecret(secret)
	if err != nil || len(raw) != TOTPSecretBytes {
		t.Fatalf("decode: len=%d err=%v", len(raw), err)
	}
	if _, err := DecodeTOTPSecret("not!base32"); err == nil {
		t.Fatal("invalid secret must error")
	}
	codes, err := GenerateRecoveryCodes(10)
	if err != nil || len(codes) != 10 {
		t.Fatalf("recovery codes: %d err=%v", len(codes), err)
	}
	seen := map[string]bool{}
	for _, code := range codes {
		if seen[code] || len(NormalizeRecoveryCode(code)) != 12 {
			t.Fatalf("bad recovery code %q", code)
		}
		seen[code] = true
	}
	uri := TOTPProvisioningURI("Licensing", "root@example.com", secret, TOTPAlgorithmSHA1)
	if uri == "" || secret == "" {
		t.Fatal("provisioning URI empty")
	}
}
