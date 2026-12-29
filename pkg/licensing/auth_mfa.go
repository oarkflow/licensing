package licensing

// Enterprise auth service (v0.3.0): TOTP MFA + OIDC identity
// resolution on top of AuthStore (auth_store.go).
//
// WebAuthn is NOT implemented (no clean stdlib-only implementation;
// faking attestation would be worse than absence) and SAML is NOT
// implemented. TOTP + OIDC are the supported second factor / SSO.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/licensing/pkg/auth"
	zlog "github.com/oarkflow/zlog"
)

// AuthAuditFunc receives enterprise-auth audit events. The Server
// wires this to the signed audit log; nil = log line only.
type AuthAuditFunc func(ctx context.Context, action, userID, username, ip, result string)

// AuthService owns MFA + OIDC state for one LicenseManager.
type AuthService struct {
	lm    *LicenseManager
	store AuthStore
	audit AuthAuditFunc
	now   func() time.Time
}

var authServices sync.Map // *LicenseManager -> *AuthService

// Auth returns the (shared) enterprise-auth service for lm. Shared so
// the in-memory fallback store is consistent between web + API.
func (lm *LicenseManager) Auth() *AuthService {
	if existing, ok := authServices.Load(lm); ok {
		return existing.(*AuthService)
	}
	service := &AuthService{lm: lm, store: authStoreFor(lm.storage), now: time.Now}
	actual, _ := authServices.LoadOrStore(lm, service)
	return actual.(*AuthService)
}

// SetAuditHook wires audit events (called by Server construction).
func (s *AuthService) SetAuditHook(fn AuthAuditFunc) { s.audit = fn }

// Store exposes persistence for integrators/tests.
func (s *AuthService) Store() AuthStore { return s.store }

func (s *AuthService) auditEvent(ctx context.Context, action string, user *AdminUser, ip, result string) {
	userID, username := "", ""
	if user != nil {
		userID, username = user.ID, user.Username
	}
	if s.audit != nil {
		s.audit(ctx, action, userID, username, ip, result)
		return
	}
	zlog.Info("licensing auth event", zlog.String("action", action),
		zlog.String("user_id", userID), zlog.String("result", result))
}

// MFARequiredForRole reports the admin MFA policy. MFA is optional by
// default; deployments can require it for selected roles with
// LICENSE_MFA_REQUIRED_ROLES (or disable it explicitly with "none").
func MFARequiredForRole(role auth.Role) bool {
	raw, set := os.LookupEnv("LICENSE_MFA_REQUIRED_ROLES")
	if !set || strings.TrimSpace(raw) == "" {
		raw = "none"
	}
	if strings.EqualFold(strings.TrimSpace(raw), "none") {
		return false
	}
	for _, entry := range strings.Split(raw, ",") {
		if auth.NormalizeRole(entry) == auth.NormalizeRole(string(role)) && role != "" {
			return true
		}
	}
	return false
}

// MFARequiredRolesConfigured reports whether any role is MFA-required
// by policy (optional by default; configure LICENSE_MFA_REQUIRED_ROLES
// to require enrollment for selected roles).
func MFARequiredRolesConfigured() bool {
	for _, role := range []auth.Role{auth.RoleSuperadmin, auth.RoleAdmin, auth.RoleBilling, auth.RoleSupport, auth.RoleReadOnly} {
		if MFARequiredForRole(role) {
			return true
		}
	}
	return false
}

// ValidateMFARequiredRolesEnv rejects unknown role names in
// LICENSE_MFA_REQUIRED_ROLES: a typo must not silently disable MFA
// for the intended role.
func ValidateMFARequiredRolesEnv() error {
	raw, set := os.LookupEnv("LICENSE_MFA_REQUIRED_ROLES")
	if !set || strings.TrimSpace(raw) == "" || strings.EqualFold(strings.TrimSpace(raw), "none") {
		return nil
	}
	for _, entry := range strings.Split(raw, ",") {
		if auth.NormalizeRole(entry) == "" {
			return fmt.Errorf("LICENSE_MFA_REQUIRED_ROLES: unknown role %q", strings.TrimSpace(entry))
		}
	}
	return nil
}

// MFAStatus is the non-secret enrollment state for UI/API.
type MFAStatus struct {
	Enabled         bool `json:"enabled"`
	Pending         bool `json:"pending"`
	Required        bool `json:"required"`
	RecoveryUnused  int  `json:"recovery_codes_unused"`
	MasterKeyBacked bool `json:"master_key_backed"`
}

// Status returns enrollment state for a user+role.
func (s *AuthService) Status(ctx context.Context, userID string, role auth.Role) (*MFAStatus, error) {
	mfa, err := s.store.GetAdminMFA(ctx, userID)
	if err != nil {
		return nil, err
	}
	status := &MFAStatus{Required: MFARequiredForRole(role), MasterKeyBacked: MasterKeyConfigured()}
	if mfa != nil {
		status.Enabled = mfa.Enabled
		status.Pending = !mfa.Enabled
	}
	if status.Enabled {
		if count, err := s.store.CountUnusedRecoveryCodes(ctx, userID); err == nil {
			status.RecoveryUnused = count
		}
	}
	return status, nil
}

// MFAEnabled reports whether login must challenge this user.
func (s *AuthService) MFAEnabled(ctx context.Context, userID string) (bool, error) {
	mfa, err := s.store.GetAdminMFA(ctx, userID)
	if err != nil {
		return false, err
	}
	return mfa != nil && mfa.Enabled, nil
}

func mfaSecretAAD(userID string) []byte { return []byte("licensing/admin-mfa-secret/" + userID) }

// BeginEnroll creates a pending enrollment and returns the secret +
// otpauth URI exactly once. Replacing an enabled enrollment requires
// force=true, which handlers must gate on password + current MFA.
func (s *AuthService) BeginEnroll(ctx context.Context, user *AdminUser, force bool, ip string) (secret, uri string, err error) {
	if user == nil || user.ID == "" {
		return "", "", fmt.Errorf("admin user required")
	}
	if auth.IsProduction() && !MasterKeyConfigured() {
		return "", "", fmt.Errorf("MFA enrollment refused in production without LICENSE_SERVER_MASTER_KEY or LICENSE_SERVER_MASTER_PASSPHRASE (TOTP secrets must be encrypted at rest)")
	}
	existing, err := s.store.GetAdminMFA(ctx, user.ID)
	if err != nil {
		return "", "", err
	}
	if existing != nil && existing.Enabled && !force {
		return "", "", fmt.Errorf("MFA already enabled; disable or re-enroll with password + current code")
	}
	secret, err = auth.GenerateTOTPSecret()
	if err != nil {
		return "", "", err
	}
	encrypted, err := encryptSecret([]byte(secret), mfaSecretAAD(user.ID))
	if err != nil {
		return "", "", err
	}
	if !MasterKeyConfigured() {
		zlog.Warn("licensing: MFA secret stored without master-key encryption (dev only); set LICENSE_SERVER_MASTER_KEY for production",
			zlog.String("operation", "mfa_enroll"))
	}
	now := s.now().UTC()
	if err := s.store.SaveAdminMFA(ctx, &AdminMFA{
		UserID: user.ID, SecretEncrypted: string(encrypted),
		Algorithm: string(auth.TOTPAlgorithmSHA1), Enabled: false,
		LastCounter: -1, CreatedAt: now,
	}); err != nil {
		return "", "", err
	}
	s.auditEvent(ctx, "mfa.enroll.begin", user, ip, "success")
	issuer := strings.TrimSpace(os.Getenv("LICENSE_MFA_ISSUER"))
	return secret, auth.TOTPProvisioningURI(issuer, user.Username, secret, auth.TOTPAlgorithmSHA1), nil
}

func (s *AuthService) decryptMFASecret(mfa *AdminMFA) ([]byte, error) {
	plaintext, err := decryptSecret([]byte(mfa.SecretEncrypted), mfaSecretAAD(mfa.UserID))
	if err != nil {
		return nil, err
	}
	return auth.DecodeTOTPSecret(string(plaintext))
}

const recoveryCodeDomain = "licensing/recovery-code/v1\x00"

func hashRecoveryCode(userID, code string) string {
	sum := sha256.Sum256([]byte(recoveryCodeDomain + userID + "\x00" + auth.NormalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

// ConfirmEnroll verifies a code against the pending enrollment,
// enables MFA, and returns 10 recovery codes exactly once.
func (s *AuthService) ConfirmEnroll(ctx context.Context, user *AdminUser, code, ip string) ([]string, error) {
	mfa, err := s.store.GetAdminMFA(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if mfa == nil || mfa.Enabled {
		return nil, fmt.Errorf("no pending MFA enrollment")
	}
	secret, err := s.decryptMFASecret(mfa)
	if err != nil {
		return nil, err
	}
	matched, ok := auth.VerifyTOTP(secret, code, s.now(), auth.TOTPAlgorithm(mfa.Algorithm))
	if !ok {
		s.auditEvent(ctx, "mfa.enroll.confirm", user, ip, "failure")
		return nil, fmt.Errorf("invalid MFA code")
	}
	now := s.now().UTC()
	mfa.Enabled = true
	mfa.ConfirmedAt = now
	mfa.LastCounter = int64(matched) // confirm code cannot be replayed at login
	if err := s.store.SaveAdminMFA(ctx, mfa); err != nil {
		return nil, err
	}
	codes, err := s.regenerateRecoveryCodes(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	s.auditEvent(ctx, "mfa.enroll.confirm", user, ip, "success")
	return codes, nil
}

func (s *AuthService) regenerateRecoveryCodes(ctx context.Context, userID string) ([]string, error) {
	codes, err := auth.GenerateRecoveryCodes(10)
	if err != nil {
		return nil, err
	}
	hashes := make([]string, len(codes))
	for i, code := range codes {
		hashes[i] = hashRecoveryCode(userID, code)
	}
	if err := s.store.ReplaceRecoveryCodes(ctx, userID, hashes, s.now().UTC()); err != nil {
		return nil, err
	}
	return codes, nil
}

// RegenerateRecoveryCodes replaces recovery codes (handler must gate
// on password + MFA/step-up) and returns the new set once.
func (s *AuthService) RegenerateRecoveryCodes(ctx context.Context, user *AdminUser, ip string) ([]string, error) {
	enabled, err := s.MFAEnabled(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, fmt.Errorf("MFA is not enabled")
	}
	codes, err := s.regenerateRecoveryCodes(ctx, user.ID)
	if err == nil {
		s.auditEvent(ctx, "mfa.recovery.regenerate", user, ip, "success")
	}
	return codes, err
}

// VerifyCode checks a TOTP code (replay-safe) or a recovery code
// (single-use). Used for login challenge, step-up, and disable.
func (s *AuthService) VerifyCode(ctx context.Context, userID, code string) bool {
	code = strings.TrimSpace(code)
	if code == "" {
		return false
	}
	mfa, err := s.store.GetAdminMFA(ctx, userID)
	if err != nil || mfa == nil || !mfa.Enabled {
		return false
	}
	if len(auth.NormalizeRecoveryCode(code)) == 12 && !isAllDigits(code) {
		consumed, err := s.store.ConsumeRecoveryCode(ctx, userID, hashRecoveryCode(userID, code), s.now().UTC())
		return err == nil && consumed
	}
	secret, err := s.decryptMFASecret(mfa)
	if err != nil {
		return false
	}
	matched, ok := auth.VerifyTOTP(secret, code, s.now(), auth.TOTPAlgorithm(mfa.Algorithm))
	if !ok {
		return false
	}
	advanced, err := s.store.UpdateMFALastCounter(ctx, userID, int64(matched))
	return err == nil && advanced
}

func isAllDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

// DisableMFA requires the account password plus a valid MFA/recovery
// code. Policy-required roles may disable only to re-enroll: callers
// (login flow) will force enrollment again before granting a session.
func (s *AuthService) DisableMFA(ctx context.Context, user *AdminUser, password, code, ip string) error {
	if _, err := s.lm.AuthenticateAdmin(ctx, user.Username, password); err != nil {
		s.auditEvent(ctx, "mfa.disable", user, ip, "failure")
		return fmt.Errorf("invalid credentials")
	}
	if !s.VerifyCode(ctx, user.ID, code) {
		s.auditEvent(ctx, "mfa.disable", user, ip, "failure")
		return fmt.Errorf("invalid MFA code")
	}
	if err := s.store.DeleteAdminMFA(ctx, user.ID); err != nil {
		return err
	}
	s.auditEvent(ctx, "mfa.disable", user, ip, "success")
	return nil
}

// --- Login / step-up challenges ----------------------------------------------

const (
	ChallengePurposeMFALogin = "mfa_login"
	ChallengePurposeOIDCFlow = "oidc_flow"
	maxChallengeAttempts     = 5
	loginChallengeTTL        = 5 * time.Minute
)

func hashChallengeToken(token string) string {
	sum := sha256.Sum256([]byte("licensing/auth-challenge/v1\x00" + token))
	return hex.EncodeToString(sum[:])
}

// ChallengeBinding binds a challenge to client IP + user agent.
func ChallengeBinding(ip, userAgent string) string {
	sum := sha256.Sum256([]byte(ip + "\x00" + userAgent))
	return hex.EncodeToString(sum[:])
}

// IssueChallenge creates a bound, short-lived challenge token.
func (s *AuthService) IssueChallenge(ctx context.Context, purpose string, user *AdminUser, binding, data string, ttl time.Duration) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now().UTC()
	challenge := &AuthChallenge{
		TokenHash: hashChallengeToken(token), Purpose: purpose, Binding: binding,
		Data: data, CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	if user != nil {
		challenge.UserID = user.ID
		challenge.Username = user.Username
	}
	if err := s.store.SaveAuthChallenge(ctx, challenge); err != nil {
		return "", err
	}
	return token, nil
}

var ErrMFAChallengeFailed = errors.New("invalid MFA code")

// VerifyLoginChallenge validates binding/expiry/attempts, then the
// code. Wrong codes count toward a 5-attempt burn; success consumes
// the challenge. Returns the authenticated admin.
func (s *AuthService) VerifyLoginChallenge(ctx context.Context, token, binding, code, ip string) (*AdminUser, error) {
	peeker, ok := s.store.(authChallengePeeker)
	if !ok {
		return nil, fmt.Errorf("auth store does not support challenge verification")
	}
	tokenHash := hashChallengeToken(token)
	challenge, err := peeker.PeekAuthChallenge(ctx, tokenHash)
	if err != nil {
		return nil, ErrMFAChallengeFailed
	}
	now := s.now()
	if challenge.Purpose != ChallengePurposeMFALogin || challenge.Binding != binding ||
		!now.Before(challenge.ExpiresAt) || challenge.Attempts >= maxChallengeAttempts {
		_ = s.store.DeleteAuthChallenge(ctx, tokenHash)
		return nil, ErrMFAChallengeFailed
	}
	user, err := s.lm.storage.GetAdminUser(ctx, challenge.UserID)
	if err != nil || user == nil {
		_ = s.store.DeleteAuthChallenge(ctx, tokenHash)
		return nil, ErrMFAChallengeFailed
	}
	if !s.VerifyCode(ctx, user.ID, code) {
		attempts, _ := s.store.RecordChallengeAttempt(ctx, tokenHash)
		if attempts >= maxChallengeAttempts {
			_ = s.store.DeleteAuthChallenge(ctx, tokenHash)
		}
		s.auditEvent(ctx, "mfa.login.verify", user, ip, "failure")
		return nil, ErrMFAChallengeFailed
	}
	if _, err := s.store.ConsumeAuthChallenge(ctx, tokenHash, ChallengePurposeMFALogin, binding, now); err != nil {
		return nil, ErrMFAChallengeFailed
	}
	s.auditEvent(ctx, "mfa.login.verify", user, ip, "success")
	return user, nil
}

// AuditAuth records an auth event from handlers (SSO, step-up, ...).
func (s *AuthService) AuditAuth(ctx context.Context, action string, user *AdminUser, ip, result string) {
	s.auditEvent(ctx, action, user, ip, result)
}

// ConsumeFlowChallenge consumes a non-MFA flow challenge (OIDC).
func (s *AuthService) ConsumeFlowChallenge(ctx context.Context, token, purpose, binding string) (*AuthChallenge, error) {
	return s.store.ConsumeAuthChallenge(ctx, hashChallengeToken(token), purpose, binding, s.now())
}
