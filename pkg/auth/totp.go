package auth

// TOTP (RFC 6238) + HOTP (RFC 4226), stdlib only.
//
// Security properties: 30s period, ±1 step acceptance window,
// constant-time code comparison, and verification returns the matched
// counter so callers MUST persist it and reject counters <= the last
// accepted one (replay prevention). VerifyTOTP alone does not prevent
// replay within the window; the licensing MFA service enforces the
// monotonic counter.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TOTPAlgorithm selects the HMAC hash. SHA1 is the interoperable
// default (authenticator apps); SHA256 is supported for enrollment
// where the client supports it.
type TOTPAlgorithm string

const (
	TOTPAlgorithmSHA1   TOTPAlgorithm = "SHA1"
	TOTPAlgorithmSHA256 TOTPAlgorithm = "SHA256"
)

const (
	// TOTPPeriod is the RFC 6238 time step.
	TOTPPeriod = 30 * time.Second
	// TOTPDigits is the code length.
	TOTPDigits = 6
	// TOTPSecretBytes is the generated secret length (160 bits).
	TOTPSecretBytes = 20
)

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret returns a fresh random secret, base32-encoded
// (the form authenticator apps accept).
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return totpBase32.EncodeToString(raw), nil
}

// DecodeTOTPSecret accepts base32 with or without padding/spaces.
func DecodeTOTPSecret(secret string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(secret)))
	if cleaned == "" {
		return nil, fmt.Errorf("empty TOTP secret")
	}
	if raw, err := totpBase32.DecodeString(cleaned); err == nil && len(raw) >= 10 {
		return raw, nil
	}
	padded := cleaned
	for len(padded)%8 != 0 {
		padded += "="
	}
	raw, err := base32.StdEncoding.DecodeString(padded)
	if err != nil || len(raw) < 10 {
		return nil, fmt.Errorf("invalid TOTP secret")
	}
	return raw, nil
}

func totpHash(algo TOTPAlgorithm) (func() hash.Hash, error) {
	switch TOTPAlgorithm(strings.ToUpper(strings.TrimSpace(string(algo)))) {
	case "", TOTPAlgorithmSHA1:
		return sha1.New, nil
	case TOTPAlgorithmSHA256:
		return sha256.New, nil
	default:
		return nil, fmt.Errorf("unsupported TOTP algorithm %q", algo)
	}
}

// HOTPCode computes the RFC 4226 code for a counter.
func HOTPCode(secret []byte, counter uint64, algo TOTPAlgorithm) (string, error) {
	hashFn, err := totpHash(algo)
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(hashFn, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	mod := uint32(1)
	for i := 0; i < TOTPDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", TOTPDigits, value%mod), nil
}

// TOTPCode computes the code for time t.
func TOTPCode(secret []byte, t time.Time, algo TOTPAlgorithm) (string, error) {
	return HOTPCode(secret, uint64(t.Unix()/int64(TOTPPeriod/time.Second)), algo)
}

// VerifyTOTP checks code against counters for t-30s, t, t+30s in
// constant time and returns the matched counter. Callers must reject
// matched <= lastAcceptedCounter (replay) and persist matched.
func VerifyTOTP(secret []byte, code string, t time.Time, algo TOTPAlgorithm) (matched uint64, ok bool) {
	code = strings.TrimSpace(code)
	if len(code) != TOTPDigits {
		return 0, false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	current := t.Unix() / int64(TOTPPeriod/time.Second)
	found := false
	for delta := int64(-1); delta <= 1; delta++ {
		counter := current + delta
		if counter < 0 {
			continue
		}
		expected, err := HOTPCode(secret, uint64(counter), algo)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			matched = uint64(counter)
			found = true // keep scanning: no early-exit timing signal
		}
	}
	return matched, found
}

// TOTPProvisioningURI builds the otpauth:// URI shown once at enroll.
func TOTPProvisioningURI(issuer, account, secret string, algo TOTPAlgorithm) string {
	if issuer == "" {
		issuer = "Licensing"
	}
	if algo == "" {
		algo = TOTPAlgorithmSHA1
	}
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", string(algo))
	q.Set("digits", strconv.Itoa(TOTPDigits))
	q.Set("period", strconv.Itoa(int(TOTPPeriod/time.Second)))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// GenerateRecoveryCodes returns n single-use codes (XXXX-XXXX-XXXX,
// Crockford-ish alphabet without ambiguous chars). Only hashes of
// these may be stored (see HashRecoveryCode in the MFA service).
func GenerateRecoveryCodes(n int) ([]string, error) {
	if n <= 0 {
		n = 10
	}
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	codes := make([]string, 0, n)
	for len(codes) < n {
		raw := make([]byte, 12)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		var b strings.Builder
		for i, v := range raw {
			if i == 4 || i == 8 {
				b.WriteByte('-')
			}
			b.WriteByte(alphabet[int(v)%len(alphabet)])
		}
		codes = append(codes, b.String())
	}
	return codes, nil
}

// NormalizeRecoveryCode canonicalizes user input for hashing.
func NormalizeRecoveryCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}
