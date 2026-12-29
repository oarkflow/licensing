package licensing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/oarkflow/licensing/pkg/auth"
	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
	zlog "github.com/oarkflow/zlog"
	"golang.org/x/crypto/bcrypt"
)

const (
	licenseKeyEntropyBytes  = 21
	licenseKeyChecksumBytes = 4
	licenseKeyGroupSize     = 5
)

var licenseKeyEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

const (
	defaultCustomCheckInterval = 24 * time.Hour
	minCustomCheckInterval     = 5 * time.Minute
	// maxCustomCheckInterval caps how long a client may go between
	// server checks under a custom policy (revocation latency bound).
	maxCustomCheckInterval = 7 * 24 * time.Hour
)

// normalizeCheckMode maps an unset/unknown mode to the safe default:
// a custom 24-hour check interval. Before 0.2.0 the default was yearly,
// so a revoked license could keep verifying locally for up to a year
// even while online. Explicitly configured modes (including yearly and
// none) are operator choices and are preserved; the client additionally
// caps effective check latency (see pkg/client MaxCheckInterval).
func normalizeCheckMode(mode LicenseCheckMode) LicenseCheckMode {
	switch mode {
	case LicenseCheckModeNone,
		LicenseCheckModeEachRun,
		LicenseCheckModeMonthly,
		LicenseCheckModeYearly,
		LicenseCheckModeCustom:
		return mode
	default:
		return LicenseCheckModeCustom
	}
}

func normalizeCheckInterval(mode LicenseCheckMode, interval time.Duration) time.Duration {
	if mode != LicenseCheckModeCustom {
		return 0
	}
	if interval < minCustomCheckInterval {
		return defaultCustomCheckInterval
	}
	if interval > maxCustomCheckInterval {
		return maxCustomCheckInterval
	}
	return interval
}

func ensureLicenseCheckDefaults(license *License) {
	if license == nil {
		return
	}
	license.CheckMode = normalizeCheckMode(license.CheckMode)
	if license.CheckMode == LicenseCheckModeCustom {
		if license.CheckIntervalSecs <= 0 {
			license.CheckIntervalSecs = int64(defaultCustomCheckInterval.Seconds())
		}
	} else {
		license.CheckIntervalSecs = 0
	}
}

func computeNextCheck(license *License, from time.Time) time.Time {
	if license == nil {
		return time.Time{}
	}
	mode := normalizeCheckMode(license.CheckMode)
	if mode == LicenseCheckModeNone {
		return time.Time{}
	}
	location := from.Location()
	switch mode {
	case LicenseCheckModeEachRun:
		return from
	case LicenseCheckModeMonthly:
		year, month, _ := from.Date()
		return time.Date(year, month+1, 1, 0, 0, 0, 0, location)
	case LicenseCheckModeYearly:
		return from.AddDate(1, 0, 0)
	case LicenseCheckModeCustom:
		interval := time.Duration(license.CheckIntervalSecs) * time.Second
		if interval <= 0 {
			interval = defaultCustomCheckInterval
		}
		return from.Add(interval)
	default:
		return from
	}
}

func (lm *LicenseManager) applyLicenseCheckDefaults(license *License) {
	if license == nil {
		return
	}
	ensureLicenseCheckDefaults(license)
	if license.CheckMode == LicenseCheckModeCustom && license.CheckIntervalSecs <= 0 {
		_, interval := lm.DefaultCheckPolicy()
		license.CheckIntervalSecs = int64(interval.Seconds())
	}
	if license.CheckMode == LicenseCheckModeCustom {
		_, interval := lm.DefaultCheckPolicy()
		desired := int64(interval.Seconds())
		if desired <= 0 {
			desired = int64(defaultCustomCheckInterval.Seconds())
		}
		legacyDefault := int64(defaultCustomCheckInterval.Seconds())
		if license.CheckIntervalSecs == legacyDefault && desired != legacyDefault {
			license.CheckIntervalSecs = desired
		}
	}
	if license.CheckMode == LicenseCheckModeNone {
		license.CheckIntervalSecs = 0
	}
}

func (lm *LicenseManager) markServerCheck(license *License, now time.Time) {
	if license == nil {
		return
	}
	lm.applyLicenseCheckDefaults(license)
	if license.CheckMode == LicenseCheckModeNone {
		license.LastCheckAt = time.Time{}
		license.NextCheckAt = time.Time{}
		return
	}
	license.LastCheckAt = now
	license.NextCheckAt = computeNextCheck(license, now)
}

type LicenseManager struct {
	storage              Storage
	signer               SigningProvider
	signerID             string
	offlineSigner        OfflineSigningProvider
	offlineSignerID      string
	publicKeyPath        string
	mu                   sync.RWMutex
	defaultCheckMode     LicenseCheckMode
	defaultCheckInterval time.Duration
	// locks serializes license-core mutations within this process;
	// cross-process atomicity comes from AtomicStorage (core_atomic.go).
	locks coreLocks
	// envelopeSerial is the monotonic serial stamped into license
	// envelopes for client anti-rollback. Seeded from wall-clock
	// nanoseconds; see core_manifest.go for the honest limits.
	envelopeSerial atomic.Uint64
	// appVaultLimiter bounds bundle-key releases per license+device.
	appVaultMu       sync.Mutex
	appVaultAttempts map[string][]time.Time
}

// nextEnvelopeSerial returns a strictly increasing serial.
func (lm *LicenseManager) nextEnvelopeSerial() uint64 {
	for {
		now := uint64(time.Now().UTC().UnixNano())
		current := lm.envelopeSerial.Load()
		next := now
		if current >= next {
			next = current + 1
		}
		if lm.envelopeSerial.CompareAndSwap(current, next) {
			return next
		}
	}
}

func NewLicenseManager(storage Storage) (*LicenseManager, error) {
	if storage == nil {
		return nil, fmt.Errorf("storage implementation is required")
	}

	signer, err := BuildSigningProviderFromEnv()
	if err != nil {
		return nil, fmt.Errorf("failed to configure signing provider: %w", err)
	}

	lm := &LicenseManager{
		storage:              storage,
		signer:               signer,
		signerID:             signer.ID(),
		offlineSigner:        nil,
		offlineSignerID:      "",
		defaultCheckMode:     LicenseCheckModeCustom,
		defaultCheckInterval: defaultCustomCheckInterval,
	}

	// Configure offline signing provider. A misconfigured provider is a
	// startup error, not a silent downgrade to unsigned offline bundles.
	offSigner, err := BuildOfflineSigningProviderFromEnv(storage)
	if err != nil {
		_ = signer.Close()
		return nil, fmt.Errorf("failed to configure offline signing provider: %w", err)
	}
	lm.offlineSigner = offSigner
	if id, err := offSigner.ActiveKeyID(); err == nil {
		lm.offlineSignerID = id
	}

	path, err := lm.savePublicKey()
	if err != nil {
		_ = signer.Close()
		return nil, fmt.Errorf("failed to save public key: %w", err)
	}
	lm.publicKeyPath = path

	return lm, nil
}

func (lm *LicenseManager) savePublicKey() (string, error) {
	if lm.signer == nil {
		return "", fmt.Errorf("signing provider is not configured")
	}
	pubKey := lm.signer.PublicKey()
	if pubKey == nil {
		return "", fmt.Errorf("signing provider returned nil public key")
	}
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return "", err
	}

	pubKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubKeyBytes,
	})

	pubKeyPath := strings.TrimSpace(os.Getenv("LICENSE_SERVER_PUBLIC_KEY_PATH"))
	if pubKeyPath == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("failed to resolve home directory: %w", err)
		}
		pubKeyPath = filepath.Join(homeDir, ".licensing", "server_public_key.pem")
	} else if !filepath.IsAbs(pubKeyPath) {
		return "", fmt.Errorf("LICENSE_SERVER_PUBLIC_KEY_PATH must be absolute")
	}
	secureDir := filepath.Dir(pubKeyPath)
	if err := os.MkdirAll(secureDir, 0o700); err != nil {
		return "", fmt.Errorf("failed to create secure directory: %w", err)
	}
	tmpPath := pubKeyPath + ".tmp"
	if err := os.WriteFile(tmpPath, pubKeyPEM, 0o600); err != nil {
		return "", fmt.Errorf("failed to write public key: %w", err)
	}
	if err := os.Rename(tmpPath, pubKeyPath); err != nil {
		return "", fmt.Errorf("failed to finalize public key: %w", err)
	}
	return pubKeyPath, nil
}

func (lm *LicenseManager) PublicKeyPath() string {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.publicKeyPath
}

func (lm *LicenseManager) SigningProviderID() string {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.signerID
}

func (lm *LicenseManager) SetDefaultCheckPolicy(mode LicenseCheckMode, interval time.Duration) {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	mode = normalizeCheckMode(mode)
	lm.defaultCheckMode = mode
	if mode != LicenseCheckModeCustom {
		interval = 0
	}
	if interval <= 0 && mode == LicenseCheckModeCustom {
		interval = defaultCustomCheckInterval
	}
	lm.defaultCheckInterval = interval
}

func (lm *LicenseManager) DefaultCheckPolicy() (LicenseCheckMode, time.Duration) {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	mode := normalizeCheckMode(lm.defaultCheckMode)
	interval := lm.defaultCheckInterval
	if mode == LicenseCheckModeCustom && interval <= 0 {
		interval = defaultCustomCheckInterval
	}
	return mode, interval
}

// Storage returns the underlying storage implementation.
func (lm *LicenseManager) Storage() Storage {
	return lm.storage
}

// ensureLicenseEntitlements computes and attaches entitlements to a license if they're missing.
// It tries to look up the plan by ID first, then by slug if needed.
func (lm *LicenseManager) ensureLicenseEntitlements(ctx context.Context, license *License) error {
	if license == nil {
		return nil
	}

	// If entitlements already exist, nothing to do
	if license.Entitlements != nil {
		return nil
	}

	// Try to get product and plan IDs
	productID := strings.TrimSpace(license.ProductID)
	planID := strings.TrimSpace(license.PlanID)
	planSlug := strings.TrimSpace(license.PlanSlug)

	// If we don't have plan info, we can't compute entitlements
	if planSlug == "" && planID == "" {
		return nil
	}

	// If we have planID and productID, compute entitlements directly
	if productID != "" && planID != "" {
		entitlements, err := lm.computeLicenseEntitlementsWithCoupons(ctx, license)
		if err != nil {
			return fmt.Errorf("failed to compute entitlements: %w", err)
		}
		license.Entitlements = entitlements
		return nil
	}

	// Try to find plan by ID first
	var plan *Plan
	var err error
	if planID != "" {
		plan, err = lm.storage.GetPlan(ctx, planID)
	}

	// If not found by ID, try by slug
	if plan == nil && planSlug != "" {
		plan, err = lm.storage.FindPlanBySlug(ctx, planSlug)
	}

	if plan == nil {
		if productID == "" && planID == "" {
			// Legacy slug-only license with no plan record: no
			// entitlements to compute; the license itself still verifies.
			return nil
		}
		if err != nil {
			return fmt.Errorf("failed to find plan: %w", err)
		}
		return fmt.Errorf("plan not found for license entitlements")
	}

	// Update license with plan info if missing
	if license.ProductID == "" {
		license.ProductID = plan.ProductID
	}
	if license.PlanID == "" {
		license.PlanID = plan.ID
	}

	// Compute entitlements
	entitlements, err := lm.computeLicenseEntitlementsWithCoupons(ctx, license)
	if err != nil {
		return fmt.Errorf("failed to compute entitlements: %w", err)
	}
	license.Entitlements = entitlements
	return nil
}

func (lm *LicenseManager) Close() error {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	if lm.signer != nil {
		err := lm.signer.Close()
		lm.signer = nil
		return err
	}
	return nil
}

// MinAdminPasswordLength is the 0.2.0 admin password policy minimum.
const MinAdminPasswordLength = 12

func validateAdminPassword(password string) error {
	if utf8.RuneCountInString(password) < MinAdminPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinAdminPasswordLength)
	}
	if len(password) > 72 { // bcrypt input limit; reject, never truncate
		return fmt.Errorf("password must be at most 72 bytes")
	}
	return nil
}

// EnsureDefaultAdmin seeds the bootstrap superadmin (persisted role
// superadmin) with an explicitly scoped, expiring API key when no
// admin exists yet.
func (lm *LicenseManager) EnsureDefaultAdmin(ctx context.Context) (*AdminUser, string, string, error) {
	users, err := lm.storage.ListAdminUsers(ctx)
	if err != nil {
		return nil, "", "", err
	}
	if len(users) > 0 {
		return nil, "", "", nil
	}
	password, err := lm.randomSecret(16)
	if err != nil {
		return nil, "", "", err
	}
	user, err := lm.CreateAdminUserWithRole(ctx, "admin", password, AdminRoleSuperadmin)
	if err != nil {
		return nil, "", "", err
	}
	apiKey, _, err := lm.GenerateAPIKeyWithOptions(ctx, user.ID, APIKeyOptions{
		Scopes:    []string{"admin:*"},
		ExpiresAt: time.Now().Add(90 * 24 * time.Hour),
	})
	if err != nil {
		return user, password, "", err
	}
	return user, password, apiKey, nil
}

// CreateAdminUser creates an admin with the default persisted role
// "admin". Use CreateAdminUserWithRole for any other role.
func (lm *LicenseManager) CreateAdminUser(ctx context.Context, username, password string) (*AdminUser, error) {
	return lm.CreateAdminUserWithRole(ctx, username, password, AdminRoleAdmin)
}

func (lm *LicenseManager) CreateAdminUserWithRole(ctx context.Context, username, password, role string) (*AdminUser, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, fmt.Errorf("admin username is required")
	}
	if err := validateAdminPassword(password); err != nil {
		return nil, err
	}
	normalizedRole := normalizeAdminRole(role)
	if normalizedRole == "" {
		return nil, fmt.Errorf("unknown admin role %q", role)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}
	now := time.Now()
	user := &AdminUser{
		ID:           uuid.New().String(),
		Username:     username,
		PasswordHash: hash,
		Role:         normalizedRole,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := lm.storage.CreateAdminUser(ctx, user); err != nil {
		return nil, err
	}
	return user, nil
}

// SetAdminUserRole persists a new role for an admin account. This is
// the durable replacement for in-process role assignment: the server
// must call this (not only auth.AssignRole) so roles survive restart.
func (lm *LicenseManager) SetAdminUserRole(ctx context.Context, userID, role string) (*AdminUser, error) {
	normalizedRole := normalizeAdminRole(role)
	if normalizedRole == "" {
		return nil, fmt.Errorf("unknown admin role %q", role)
	}
	user, err := lm.storage.GetAdminUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	user.Role = normalizedRole
	user.UpdatedAt = time.Now()
	if err := lm.storage.UpdateAdminUser(ctx, user); err != nil {
		return nil, err
	}
	return user, nil
}

// AuthenticateAdmin verifies admin credentials and returns the user if valid
func (lm *LicenseManager) AuthenticateAdmin(ctx context.Context, username, password string) (*AdminUser, error) {
	user, err := lm.storage.GetAdminUserByUsername(ctx, username)
	if err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}
	if err := bcrypt.CompareHashAndPassword(user.PasswordHash, []byte(password)); err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}
	return user, nil
}

func (lm *LicenseManager) ListAdminUsers(ctx context.Context) ([]*AdminUser, error) {
	return lm.storage.ListAdminUsers(ctx)
}

// GetAdminUser retrieves an admin user by ID
func (lm *LicenseManager) GetAdminUser(ctx context.Context, userID string) (*AdminUser, error) {
	return lm.storage.GetAdminUser(ctx, userID)
}

// ChangeAdminPassword changes an admin user's password
func (lm *LicenseManager) ChangeAdminPassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	user, err := lm.storage.GetAdminUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("user not found")
	}

	if err := bcrypt.CompareHashAndPassword(user.PasswordHash, []byte(currentPassword)); err != nil {
		return fmt.Errorf("current password is incorrect")
	}

	if err := validateAdminPassword(newPassword); err != nil {
		return err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	user.PasswordHash = hash
	user.UpdatedAt = time.Now()

	return lm.storage.UpdateAdminUser(ctx, user)
}

// UpdateAdminUser updates the username for an admin user
func (lm *LicenseManager) UpdateAdminUser(ctx context.Context, userID, username string) (*AdminUser, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, fmt.Errorf("username is required")
	}
	user, err := lm.storage.GetAdminUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(user.Username, username) {
		return user, nil
	}
	user.Username = username
	user.UpdatedAt = time.Now()
	if err := lm.storage.UpdateAdminUser(ctx, user); err != nil {
		return nil, err
	}
	return user, nil
}

// DeleteAdminUser removes an admin user unless it is the last remaining account
func (lm *LicenseManager) DeleteAdminUser(ctx context.Context, userID string) error {
	users, err := lm.storage.ListAdminUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) <= 1 {
		return fmt.Errorf("cannot delete the last admin user")
	}
	return lm.storage.DeleteAdminUser(ctx, userID)
}

type APIKeyOptions struct {
	Scopes         []string
	AllowedIPs     []string
	AllowedOrigins []string
	ExpiresAt      time.Time
}

func normalizeStringList(values []string) []string {
	seen := map[string]struct{}{}
	var normalized []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		normalized = append(normalized, value)
	}
	return normalized
}

// API key policy (0.2.0): no empty-scope keys and no non-expiring
// keys are minted, and validation rejects both (legacy records must
// be re-issued). Defaults: role-derived scopes for admin keys,
// licenses:read for client keys, 90-day expiry, 365-day maximum.
const (
	defaultAPIKeyLifetime = 90 * 24 * time.Hour
	maxAPIKeyLifetime     = 365 * 24 * time.Hour
)

// clientAPIKeyScopes is the allowlist a client (non-admin) key may carry.
var clientAPIKeyScopes = map[string]bool{
	"licenses:read": true, "catalog:read": true,
	"subscriptions:read": true, "billing:read": true,
}

func normalizeAPIKeyExpiry(expiresAt, now time.Time) (time.Time, error) {
	if expiresAt.IsZero() {
		return now.Add(defaultAPIKeyLifetime), nil
	}
	if !expiresAt.After(now) {
		return time.Time{}, fmt.Errorf("api key expiry must be in the future")
	}
	if expiresAt.After(now.Add(maxAPIKeyLifetime)) {
		return time.Time{}, fmt.Errorf("api key expiry must be within %d days", int(maxAPIKeyLifetime.Hours()/24))
	}
	return expiresAt, nil
}

func validateAPIKeyScopes(scopes []string, clientKey bool) ([]string, error) {
	normalized := normalizeStringList(scopes)
	for i, scope := range normalized {
		normalized[i] = strings.ToLower(scope)
	}
	normalized = normalizeStringList(normalized)
	for _, scope := range normalized {
		if clientKey {
			if !clientAPIKeyScopes[scope] {
				return nil, fmt.Errorf("scope %q is not allowed for client api keys", scope)
			}
		} else if !auth.KnownScopes[scope] {
			return nil, fmt.Errorf("unknown api key scope %q", scope)
		}
	}
	return normalized, nil
}

// GenerateAPIKey mints an admin key with explicit role-derived scopes
// and a default expiry. It never creates an empty-scope key; an
// account with no recognized persisted role gets an error instead.
func (lm *LicenseManager) GenerateAPIKey(ctx context.Context, userID string) (string, *APIKeyRecord, error) {
	return lm.GenerateAPIKeyWithOptions(ctx, userID, APIKeyOptions{})
}

func (lm *LicenseManager) GenerateAPIKeyWithOptions(ctx context.Context, userID string, opts APIKeyOptions) (string, *APIKeyRecord, error) {
	user, err := lm.storage.GetAdminUser(ctx, userID)
	if err != nil {
		return "", nil, err
	}
	scopes, err := validateAPIKeyScopes(opts.Scopes, false)
	if err != nil {
		return "", nil, err
	}
	if len(scopes) == 0 {
		// Default to the account's persisted role scopes — explicit,
		// never empty, never broader than the role.
		scopes = auth.RoleScopes(auth.Role(normalizeAdminRole(user.Role)))
		if len(scopes) == 0 {
			return "", nil, fmt.Errorf("api key scopes are required (account has no recognized role)")
		}
	}
	now := time.Now()
	expiresAt, err := normalizeAPIKeyExpiry(opts.ExpiresAt, now)
	if err != nil {
		return "", nil, err
	}
	secret, err := lm.randomSecret(24)
	if err != nil {
		return "", nil, err
	}
	record := &APIKeyRecord{
		ID:             uuid.New().String(),
		UserID:         userID,
		Hash:           hashAPIKey(secret),
		Prefix:         strings.ToUpper(secret[:8]),
		Scopes:         scopes,
		AllowedIPs:     normalizeStringList(opts.AllowedIPs),
		AllowedOrigins: normalizeStringList(opts.AllowedOrigins),
		ExpiresAt:      expiresAt,
		CreatedAt:      now,
	}
	if err := lm.storage.SaveAPIKey(ctx, record); err != nil {
		return "", nil, err
	}
	return secret, record, nil
}

func (lm *LicenseManager) ListAPIKeysByUser(ctx context.Context, userID string) ([]*APIKeyRecord, error) {
	if _, err := lm.storage.GetAdminUser(ctx, userID); err != nil {
		return nil, err
	}
	return lm.storage.ListAPIKeysByUser(ctx, userID)
}

// GenerateClientAPIKey generates a least-scope, expiring API key
// associated with a client (non-admin): licenses:read, 90 days.
func (lm *LicenseManager) GenerateClientAPIKey(ctx context.Context, clientID string) (string, *APIKeyRecord, error) {
	return lm.GenerateClientAPIKeyWithOptions(ctx, clientID, APIKeyOptions{})
}

func (lm *LicenseManager) GenerateClientAPIKeyWithOptions(ctx context.Context, clientID string, opts APIKeyOptions) (string, *APIKeyRecord, error) {
	client, err := lm.GetClient(ctx, clientID)
	if err != nil {
		return "", nil, err
	}
	if client.Status == ClientStatusBanned {
		return "", nil, fmt.Errorf("client is banned")
	}
	scopes, err := validateAPIKeyScopes(opts.Scopes, true)
	if err != nil {
		return "", nil, err
	}
	if len(scopes) == 0 {
		scopes = []string{"licenses:read"}
	}
	now := time.Now()
	expiresAt, err := normalizeAPIKeyExpiry(opts.ExpiresAt, now)
	if err != nil {
		return "", nil, err
	}
	secret, err := lm.randomSecret(24)
	if err != nil {
		return "", nil, err
	}
	record := &APIKeyRecord{
		ID:             uuid.New().String(),
		ClientID:       clientID,
		Hash:           hashAPIKey(secret),
		Prefix:         strings.ToUpper(secret[:8]),
		Scopes:         scopes,
		AllowedIPs:     normalizeStringList(opts.AllowedIPs),
		AllowedOrigins: normalizeStringList(opts.AllowedOrigins),
		ExpiresAt:      expiresAt,
		CreatedAt:      now,
	}
	if err := lm.storage.SaveAPIKey(ctx, record); err != nil {
		return "", nil, err
	}
	return secret, record, nil
}

// ListAPIKeysByClient returns all API keys belonging to a client
func (lm *LicenseManager) ListAPIKeysByClient(ctx context.Context, clientID string) ([]*APIKeyRecord, error) {
	if _, err := lm.GetClient(ctx, clientID); err != nil {
		return nil, err
	}
	return lm.storage.ListAPIKeysByClient(ctx, clientID)
}

// touchAPIKeyLastUsed records key use via the throttled atomic update
// when available, instead of a full-row read-modify-write per request.
func (lm *LicenseManager) touchAPIKeyLastUsed(ctx context.Context, record *APIKeyRecord) {
	now := time.Now()
	record.LastUsed = now
	if atomic, ok := lm.atomicStorage(); ok {
		if _, err := atomic.TouchAPIKeyLastUsed(ctx, record.ID, now); err != nil {
			zlog.Error("failed to update api key usage", zlog.Err(err))
		}
		return
	}
	if err := lm.storage.UpdateAPIKey(ctx, record); err != nil {
		zlog.Error("failed to update api key usage", zlog.Err(err))
	}
}

func validateAPIKeyRecordUsable(record *APIKeyRecord) error {
	if len(normalizeStringList(record.Scopes)) == 0 {
		return fmt.Errorf("api key has no scopes; re-issue it with explicit scopes")
	}
	if record.ExpiresAt.IsZero() {
		return fmt.Errorf("api key has no expiry; re-issue it with an expiry")
	}
	if time.Now().After(record.ExpiresAt) {
		return fmt.Errorf("api key expired")
	}
	return nil
}

// ValidateClientAPIKey validates an API key and returns the associated client if it's a client key
func (lm *LicenseManager) ValidateClientAPIKey(ctx context.Context, token string) (*Client, *APIKeyRecord, error) {
	if token == "" {
		return nil, nil, fmt.Errorf("api key required")
	}
	record, err := lm.storage.GetAPIKeyByHash(ctx, hashAPIKey(token))
	if err != nil {
		return nil, nil, err
	}
	if record.ClientID == "" {
		return nil, nil, fmt.Errorf("not a client API key")
	}
	if err := validateAPIKeyRecordUsable(record); err != nil {
		return nil, nil, err
	}
	client, err := lm.GetClient(ctx, record.ClientID)
	if err != nil {
		return nil, nil, err
	}
	if !clientUsable(client) {
		return nil, nil, fmt.Errorf("client is not active")
	}
	lm.touchAPIKeyLastUsed(ctx, record)
	return client, record, nil
}

// RevokeAPIKey deletes an API key by ID
func (lm *LicenseManager) RevokeAPIKey(ctx context.Context, keyID string) error {
	return lm.storage.DeleteAPIKey(ctx, keyID)
}

// DeleteAPIKey deletes an API key by ID (alias for RevokeAPIKey)
func (lm *LicenseManager) DeleteAPIKey(ctx context.Context, keyID string) error {
	return lm.storage.DeleteAPIKey(ctx, keyID)
}

func (lm *LicenseManager) ValidateAPIKey(ctx context.Context, token string) (*AdminUser, error) {
	user, _, err := lm.ValidateAPIKeyRecord(ctx, token)
	return user, err
}

func (lm *LicenseManager) ValidateAPIKeyRecord(ctx context.Context, token string) (*AdminUser, *APIKeyRecord, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, nil, fmt.Errorf("api key required")
	}
	record, err := lm.storage.GetAPIKeyByHash(ctx, hashAPIKey(token))
	if err != nil {
		return nil, nil, err
	}
	if record.UserID == "" {
		return nil, nil, fmt.Errorf("not an admin API key")
	}
	if err := validateAPIKeyRecordUsable(record); err != nil {
		return nil, nil, err
	}
	user, err := lm.storage.GetAdminUser(ctx, record.UserID)
	if err != nil {
		return nil, nil, err
	}
	lm.touchAPIKeyLastUsed(ctx, record)
	return user, record, nil
}

func (lm *LicenseManager) CreateClient(ctx context.Context, email string) (*Client, error) {
	return lm.CreateClientWithProfile(ctx, email, "", "", "")
}

func (lm *LicenseManager) CreateClientWithProfile(ctx context.Context, email, username, name, company string) (*Client, error) {
	email = strings.TrimSpace(email)
	if !emailRegex.MatchString(email) {
		return nil, fmt.Errorf("invalid email address")
	}

	now := time.Now()
	client := &Client{
		ID:          uuid.New().String(),
		Username:    strings.TrimSpace(username),
		Email:       email,
		Name:        strings.TrimSpace(name),
		CompanyName: strings.TrimSpace(company),
		Status:      ClientStatusActive,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if err := lm.storage.SaveClient(ctx, client); err != nil {
		if errors.Is(err, errClientExists) {
			return nil, fmt.Errorf("client with email already exists")
		}
		return nil, fmt.Errorf("failed to save client: %w", err)
	}

	return client, nil
}

// CreateClientWithPassword creates a client with a password (local auth). Password is hashed using bcrypt.
func (lm *LicenseManager) CreateClientWithPassword(ctx context.Context, email, password, username, name, company string) (*Client, error) {
	if strings.TrimSpace(password) == "" {
		return nil, fmt.Errorf("password is required")
	}
	client, err := lm.CreateClientWithProfile(ctx, email, username, name, company)
	if err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}
	client.PasswordHash = hash
	if err := lm.storage.UpdateClient(ctx, client); err != nil {
		return nil, fmt.Errorf("failed to save client password: %w", err)
	}
	return client, nil
}

// VerifyClientPassword verifies an email/password combination and returns the client if valid.
func (lm *LicenseManager) VerifyClientPassword(ctx context.Context, email, password string) (*Client, error) {
	client, err := lm.storage.GetClientByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	if len(client.PasswordHash) == 0 {
		return nil, fmt.Errorf("password auth not configured for this client")
	}
	if err := bcrypt.CompareHashAndPassword(client.PasswordHash, []byte(password)); err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}
	return client, nil
}

// VerifyClientPasswordByUsername verifies an username/password combination and returns the client if valid.
func (lm *LicenseManager) VerifyClientPasswordByUsername(ctx context.Context, username, password string) (*Client, error) {
	client, err := lm.storage.GetClientByUsername(ctx, username)
	if err != nil {
		return nil, err
	}
	if len(client.PasswordHash) == 0 {
		return nil, fmt.Errorf("password auth not configured for this client")
	}
	if err := bcrypt.CompareHashAndPassword(client.PasswordHash, []byte(password)); err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}
	return client, nil
}

func (lm *LicenseManager) UpdateClientProfile(ctx context.Context, client *Client, name, company string) (*Client, error) {
	if client == nil {
		return nil, fmt.Errorf("client is required")
	}
	trimmedName := strings.TrimSpace(name)
	trimmedCompany := strings.TrimSpace(company)
	changed := false
	if trimmedName != "" && trimmedName != client.Name {
		client.Name = trimmedName
		changed = true
	}
	if trimmedCompany != "" && trimmedCompany != client.CompanyName {
		client.CompanyName = trimmedCompany
		changed = true
	}
	if !changed {
		return client, nil
	}
	client.UpdatedAt = time.Now()
	if err := lm.storage.UpdateClient(ctx, client); err != nil {
		return nil, fmt.Errorf("failed to update client: %w", err)
	}
	return client, nil
}

func (lm *LicenseManager) GetClientByEmail(ctx context.Context, email string) (*Client, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, fmt.Errorf("email is required")
	}
	client, err := lm.storage.GetClientByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	return client, nil
}

func (lm *LicenseManager) GetClientByUsername(ctx context.Context, username string) (*Client, error) {
	return lm.storage.GetClientByUsername(ctx, username)
}

// GetClient retrieves a client by ID
func (lm *LicenseManager) GetClient(ctx context.Context, clientID string) (*Client, error) {
	return lm.storage.GetClient(ctx, clientID)
}

func (lm *LicenseManager) ListClients(ctx context.Context) ([]*Client, error) {
	return lm.storage.ListClients(ctx)
}

func (lm *LicenseManager) BanClient(ctx context.Context, clientID, reason string) (*Client, error) {
	client, err := lm.storage.GetClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if client.Status == ClientStatusBanned {
		return client, nil
	}
	client.Status = ClientStatusBanned
	client.BannedAt = time.Now()
	client.BanReason = strings.TrimSpace(reason)
	client.UpdatedAt = time.Now()
	if err := lm.storage.UpdateClient(ctx, client); err != nil {
		return nil, fmt.Errorf("failed to update client: %w", err)
	}
	return client, nil
}

func (lm *LicenseManager) UnbanClient(ctx context.Context, clientID string) (*Client, error) {
	client, err := lm.storage.GetClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	client.Status = ClientStatusActive
	client.BannedAt = time.Time{}
	client.BanReason = ""
	client.UpdatedAt = time.Now()
	if err := lm.storage.UpdateClient(ctx, client); err != nil {
		return nil, fmt.Errorf("failed to update client: %w", err)
	}
	return client, nil
}

// GenerateLicenseOptions contains optional parameters for license generation.
type GenerateLicenseOptions struct {
	ProductID     string
	PlanID        string
	IsTrial       bool
	FeatureScopes []FeatureScopeSelection
}

type UpgradeLicenseOptions struct {
	ProductID    string
	PlanID       string
	MaxDevices   int
	DurationDays int
	Trial        bool
	Metadata     map[string]string
}

type UpgradeLicenseResult struct {
	OldLicense   *License      `json:"old_license"`
	License      *License      `json:"license"`
	Subscription *Subscription `json:"subscription,omitempty"`
	Product      *Product      `json:"product"`
	Plan         *Plan         `json:"plan"`
}

func (lm *LicenseManager) GenerateLicense(ctx context.Context, clientID string, duration time.Duration, maxDevices int, planSlug string, mode LicenseCheckMode, interval time.Duration) (*License, error) {
	return lm.GenerateLicenseWithOptions(ctx, clientID, duration, maxDevices, planSlug, mode, interval, nil)
}

func (lm *LicenseManager) GenerateLicenseWithOptions(ctx context.Context, clientID string, duration time.Duration, maxDevices int, planSlug string, mode LicenseCheckMode, interval time.Duration, opts *GenerateLicenseOptions) (*License, error) {
	// maxDevices <= 0 means "plan default" (plan MaxDevices, itself
	// defaulting to 1 when 0) — never unlimited. An explicit positive
	// value is the operator's seat limit for this license.
	planSlug = strings.TrimSpace(planSlug)
	if planSlug == "" {
		return nil, fmt.Errorf("plan slug is required")
	}
	mode = normalizeCheckMode(mode)
	interval = normalizeCheckInterval(mode, interval)
	if mode == LicenseCheckModeCustom && interval <= 0 {
		_, defaultInterval := lm.DefaultCheckPolicy()
		interval = normalizeCheckInterval(mode, defaultInterval)
	}
	client, err := lm.storage.GetClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if client.Status == ClientStatusBanned {
		return nil, fmt.Errorf("client is banned")
	}

	var productID, planID string
	var featureSelections []FeatureScopeSelection
	var entitlements *LicenseEntitlements
	var isTrial bool
	var trialStartedAt time.Time
	if opts != nil {
		productID = strings.TrimSpace(opts.ProductID)
		planID = strings.TrimSpace(opts.PlanID)
		if len(opts.FeatureScopes) > 0 {
			featureSelections = opts.FeatureScopes
		}

		if productID != "" && planID != "" {
			plan, err := lm.storage.GetPlan(ctx, planID)
			if err != nil {
				return nil, fmt.Errorf("failed to get plan: %w", err)
			}
			if plan.ProductID != productID {
				return nil, fmt.Errorf("plan does not belong to the specified product")
			}
			if !plan.IsActive {
				return nil, fmt.Errorf("plan is not active")
			}
			planSlug = plan.Slug
			if maxDevices <= 0 {
				maxDevices = plan.EffectiveMaxDevices()
			}
			if plan.IsTrial || opts.IsTrial {
				isTrial = true
				trialStartedAt = time.Now()
			}
			entitlements, err = lm.storage.ComputeLicenseEntitlements(ctx, productID, planID)
			if err != nil {
				return nil, fmt.Errorf("failed to compute entitlements: %w", err)
			}
		}
	}
	if len(featureSelections) > 0 && (productID == "" || planID == "") {
		return nil, fmt.Errorf("feature scopes require both product_id and plan_id")
	}
	if entitlements != nil && len(featureSelections) > 0 {
		applyFeatureScopeSelections(entitlements, featureSelections)
	}

	maxDevices = effectiveMaxDevices(maxDevices)
	licenseKey, err := lm.generateLicenseKey(client.Email, client.ID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	license := &License{
		ID:                 uuid.New().String(),
		ClientID:           clientID,
		Email:              client.Email,
		ProductID:          productID,
		PlanID:             planID,
		PlanSlug:           planSlug,
		LicenseKey:         licenseKey,
		IsRevoked:          false,
		IsActivated:        false,
		IssuedAt:           now,
		ExpiresAt:          now.Add(duration),
		MaxDevices:         maxDevices,
		Devices:            make(map[string]*LicenseDevice),
		CurrentActivations: 0,
		CheckMode:          mode,
		CheckIntervalSecs:  int64(interval.Seconds()),
		Entitlements:       entitlements,
		IsTrial:            isTrial,
		TrialStartedAt:     trialStartedAt,
	}
	lm.applyLicenseCheckDefaults(license)
	refreshLicenseDeviceStats(license)

	if err := lm.storage.SaveLicense(ctx, license); err != nil {
		if errors.Is(err, errLicenseExists) {
			return nil, fmt.Errorf("license already exists")
		}
		return nil, fmt.Errorf("failed to save license: %w", err)
	}
	return license, nil
}

// UpdateLicenseEntitlements recomputes a license's entitlements and applies overrides.
func (lm *LicenseManager) UpdateLicenseEntitlements(ctx context.Context, licenseID string, selections []FeatureScopeSelection) (*License, error) {
	if strings.TrimSpace(licenseID) == "" {
		return nil, fmt.Errorf("license_id is required")
	}
	return lm.mutateLicenseByID(ctx, licenseID, func(ctx context.Context, license *License) error {
		entitlements, err := lm.computeLicenseEntitlementsWithCoupons(ctx, license)
		if err != nil {
			return err
		}
		if len(selections) > 0 {
			applyFeatureScopeSelections(entitlements, selections)
		}
		license.Entitlements = entitlements
		return nil
	})
}

func (lm *LicenseManager) computeLicenseEntitlementsWithCoupons(ctx context.Context, license *License) (*LicenseEntitlements, error) {
	if license == nil {
		return nil, fmt.Errorf("license is required")
	}
	productID := strings.TrimSpace(license.ProductID)
	planID := strings.TrimSpace(license.PlanID)
	if productID == "" || planID == "" {
		return nil, fmt.Errorf("license is missing product or plan information")
	}
	entitlements, err := lm.storage.ComputeLicenseEntitlements(ctx, productID, planID)
	if err != nil {
		return nil, err
	}
	if err := lm.applyRedeemedCouponsToEntitlements(ctx, license, entitlements); err != nil {
		return nil, err
	}
	return entitlements, nil
}

func (lm *LicenseManager) applyRedeemedCouponsToEntitlements(ctx context.Context, license *License, entitlements *LicenseEntitlements) error {
	if license == nil || entitlements == nil {
		return nil
	}
	redemptions, err := lm.storage.ListCouponRedemptionsByLicense(ctx, license.ID)
	if err != nil {
		return err
	}
	if len(redemptions) == 0 {
		return nil
	}
	coupons := make([]*CouponCode, 0, len(redemptions))
	for _, redemption := range redemptions {
		coupon, err := lm.storage.GetCouponCode(ctx, redemption.CouponID)
		if err != nil {
			if errors.Is(err, errCouponMissing) {
				continue
			}
			return err
		}
		coupons = append(coupons, coupon)
	}
	applyCouponPatches(entitlements, coupons)
	return nil
}

// minCouponCodeLength is the entropy floor for admin-chosen coupon
// codes. Codes are bearer secrets stored only as hashes; short codes
// are guessable even with rate limiting. Empty code generates a strong
// random code, returned once via the returned record's Code field
// before hashing (callers must capture it; storage holds only the hash).
const minCouponCodeLength = 16

func (lm *LicenseManager) CreateCouponCode(ctx context.Context, coupon *CouponCode) (*CouponCode, error) {
	if coupon == nil {
		return nil, fmt.Errorf("coupon is required")
	}
	coupon.Code = normalizeCouponCode(coupon.Code)
	if strings.TrimSpace(coupon.Name) == "" {
		return nil, fmt.Errorf("coupon name is required")
	}
	generatedCode := ""
	if coupon.Code == "" {
		secret, err := lm.randomSecret(16)
		if err != nil {
			return nil, err
		}
		generatedCode = secret
		coupon.Code = secret
	} else if len(coupon.Code) < minCouponCodeLength {
		return nil, fmt.Errorf("coupon code must be at least %d characters (or empty to generate one)", minCouponCodeLength)
	}
	now := time.Now()
	if coupon.ID == "" {
		coupon.ID = uuid.New().String()
	}
	if coupon.CreatedAt.IsZero() {
		coupon.CreatedAt = now
	}
	coupon.UpdatedAt = now
	if !coupon.StartsAt.IsZero() && !coupon.ExpiresAt.IsZero() && coupon.ExpiresAt.Before(coupon.StartsAt) {
		return nil, fmt.Errorf("expires_at must be after starts_at")
	}
	// Store only the hash; the plaintext code exists only in this call.
	plainCode := coupon.Code
	coupon.Code = storedCouponCodeValue(plainCode)
	if err := lm.storage.SaveCouponCode(ctx, coupon); err != nil {
		return nil, err
	}
	result := cloneCouponCode(coupon)
	if generatedCode != "" {
		// Surface the generated code exactly once to the creator.
		result.Code = generatedCode
	} else {
		result.Code = plainCode
	}
	return result, nil
}

func (lm *LicenseManager) UpdateCouponCode(ctx context.Context, coupon *CouponCode) (*CouponCode, error) {
	if coupon == nil || strings.TrimSpace(coupon.ID) == "" {
		return nil, fmt.Errorf("coupon id is required")
	}
	existing, err := lm.storage.GetCouponCode(ctx, coupon.ID)
	if err != nil {
		return nil, err
	}
	if code := normalizeCouponCode(coupon.Code); code != "" && !strings.HasPrefix(code, strings.ToUpper(storedHashPrefix)) {
		if len(code) < minCouponCodeLength {
			return nil, fmt.Errorf("coupon code must be at least %d characters", minCouponCodeLength)
		}
		existing.Code = storedCouponCodeValue(code)
	}
	existing.Name = strings.TrimSpace(coupon.Name)
	existing.Description = strings.TrimSpace(coupon.Description)
	existing.ProductID = strings.TrimSpace(coupon.ProductID)
	existing.AllowedClientIDs = append([]string(nil), coupon.AllowedClientIDs...)
	existing.MaxRedemptions = coupon.MaxRedemptions
	existing.MaxRedemptionsPerClient = coupon.MaxRedemptionsPerClient
	existing.IsActive = coupon.IsActive
	existing.StartsAt = coupon.StartsAt
	existing.ExpiresAt = coupon.ExpiresAt
	existing.Metadata = cloneStringMap(coupon.Metadata)
	existing.Features = cloneCouponCode(coupon).Features
	existing.UpdatedAt = time.Now()
	if err := lm.storage.UpdateCouponCode(ctx, existing); err != nil {
		return nil, err
	}
	return existing, nil
}

func (lm *LicenseManager) ListCouponCodes(ctx context.Context) ([]*CouponCode, error) {
	return lm.storage.ListCouponCodes(ctx)
}

func (lm *LicenseManager) RedeemCouponCode(ctx context.Context, licenseID, code, redeemedBy string) (*License, *CouponRedemption, error) {
	if strings.TrimSpace(licenseID) == "" || strings.TrimSpace(code) == "" {
		return nil, nil, fmt.Errorf("license_id and code are required")
	}
	codeHash := storedCouponCodeValue(code)
	// Learn the license key first so locks are always taken in the same
	// order (coupon -> license -> storage tx) as every other path.
	preliminary, err := lm.storage.GetLicense(ctx, licenseID)
	if err != nil {
		return nil, nil, err
	}
	// Serialize redemption of this coupon and mutation of this license
	// within the process; the storage transaction + atomic redemption
	// primitive make limit checks atomic across processes.
	unlockCoupon := lm.lockCoupon(codeHash)
	defer unlockCoupon()
	unlockLicense := lm.lockLicenseKey(preliminary.LicenseKey)
	defer unlockLicense()

	var resultLicense *License
	var resultRedemption *CouponRedemption
	err = retryOnVersionConflict(5, func() error {
		return lm.withTx(ctx, func(ctx context.Context) error {
			// Re-read inside the transaction/under lock and re-verify.
			license, err := lm.storage.GetLicense(ctx, licenseID)
			if err != nil {
				return err
			}
			now := time.Now()
			if license.IsRevoked {
				return fmt.Errorf("license has been revoked")
			}
			if !license.ExpiresAt.IsZero() && now.After(license.ExpiresAt) {
				return fmt.Errorf("license has expired")
			}
			coupon, err := lm.storage.GetCouponCodeByCode(ctx, codeHash)
			if err != nil {
				return fmt.Errorf("invalid coupon code")
			}
			if !coupon.IsActive {
				return fmt.Errorf("coupon is inactive")
			}
			if !coupon.StartsAt.IsZero() && now.Before(coupon.StartsAt) {
				return fmt.Errorf("coupon is not active yet")
			}
			if !coupon.ExpiresAt.IsZero() && now.After(coupon.ExpiresAt) {
				return fmt.Errorf("coupon has expired")
			}
			if coupon.ProductID != "" && coupon.ProductID != license.ProductID {
				return fmt.Errorf("coupon does not apply to this product")
			}
			if len(coupon.AllowedClientIDs) > 0 {
				allowed := false
				for _, clientID := range coupon.AllowedClientIDs {
					if strings.TrimSpace(clientID) == license.ClientID {
						allowed = true
						break
					}
				}
				if !allowed {
					return fmt.Errorf("coupon is restricted to specific clients")
				}
			}
			redemption := &CouponRedemption{
				ID:         uuid.New().String(),
				CouponID:   coupon.ID,
				CouponCode: codeHash, // hashed at rest, never the plaintext code
				LicenseID:  license.ID,
				ClientID:   license.ClientID,
				RedeemedBy: strings.TrimSpace(redeemedBy),
				RedeemedAt: now,
			}
			if atomic, ok := lm.atomicStorage(); ok {
				if err := atomic.RedeemCouponAtomic(ctx, redemption, coupon.MaxRedemptions, coupon.MaxRedemptionsPerClient); err != nil {
					return err
				}
			} else {
				// Fallback: count-then-save under the coupon lock.
				couponRedemptions, err := lm.storage.ListCouponRedemptionsByCoupon(ctx, coupon.ID)
				if err != nil {
					return err
				}
				if coupon.MaxRedemptions > 0 && len(couponRedemptions) >= coupon.MaxRedemptions {
					return fmt.Errorf("coupon redemption limit reached")
				}
				clientRedemptions, err := lm.storage.ListCouponRedemptionsByClient(ctx, license.ClientID)
				if err != nil {
					return err
				}
				perClientCount := 0
				for _, existing := range clientRedemptions {
					if existing.CouponID == coupon.ID {
						perClientCount++
						if existing.LicenseID == license.ID {
							return fmt.Errorf("coupon already redeemed for this license")
						}
					}
				}
				if coupon.MaxRedemptionsPerClient > 0 && perClientCount >= coupon.MaxRedemptionsPerClient {
					return fmt.Errorf("client redemption limit reached for coupon")
				}
				if err := lm.storage.SaveCouponRedemption(ctx, redemption); err != nil {
					return err
				}
			}
			entitlements, err := lm.computeLicenseEntitlementsWithCoupons(ctx, license)
			if err != nil {
				return err
			}
			license.Entitlements = entitlements
			if err := lm.storage.UpdateLicense(ctx, license); err != nil {
				return err
			}
			resultLicense = license
			resultRedemption = redemption
			return nil
		})
	})
	if err != nil {
		return nil, nil, err
	}
	return resultLicense, resultRedemption, nil
}

func applyFeatureScopeSelections(entitlements *LicenseEntitlements, selections []FeatureScopeSelection) {
	if entitlements == nil || len(selections) == 0 {
		return
	}

	findFeature := func(selection FeatureScopeSelection) (string, FeatureGrant, bool) {
		if slug := strings.TrimSpace(selection.FeatureSlug); slug != "" {
			grant, ok := entitlements.Features[slug]
			return slug, grant, ok
		}
		if id := strings.TrimSpace(selection.FeatureID); id != "" {
			for slug, grant := range entitlements.Features {
				if grant.FeatureID == id {
					return slug, grant, true
				}
			}
		}
		return "", FeatureGrant{}, false
	}

	findScope := func(grant FeatureGrant, selection ScopeSelection) (string, ScopeGrant, bool) {
		if slug := strings.TrimSpace(selection.ScopeSlug); slug != "" {
			scopeGrant, ok := grant.Scopes[slug]
			return slug, scopeGrant, ok
		}
		if id := strings.TrimSpace(selection.ScopeID); id != "" {
			for slug, scopeGrant := range grant.Scopes {
				if scopeGrant.ScopeID == id {
					return slug, scopeGrant, true
				}
			}
		}
		return "", ScopeGrant{}, false
	}

	for _, feature := range selections {
		slug, grant, ok := findFeature(feature)
		if !ok {
			continue
		}
		grant.Enabled = feature.Enabled
		if len(feature.Scopes) > 0 && grant.Scopes == nil {
			grant.Scopes = make(map[string]ScopeGrant)
		}
		for _, scope := range feature.Scopes {
			scopeSlug, scopeGrant, exists := findScope(grant, scope)
			if !exists {
				continue
			}
			scopeGrant.Permission = normalizeScopePermission(scope.Permission)
			scopeGrant.Limit = scope.Limit
			if scope.Metadata != nil {
				scopeGrant.Metadata = mergeStringMaps(scopeGrant.Metadata, scope.Metadata)
				flags, settings, limits, usage, restrictions := parseEntitlementDecorations(scopeGrant.Metadata)
				scopeGrant.Flags = flags
				scopeGrant.Settings = settings
				scopeGrant.Limits = limits
				scopeGrant.Usage = usage
				if len(restrictions) > 0 {
					scopeGrant.Restrictions = restrictions
				}
			}
			grant.Scopes[scopeSlug] = scopeGrant
		}
		if !feature.Enabled {
			for key, scopeGrant := range grant.Scopes {
				scopeGrant.Permission = ScopePermissionDeny
				grant.Scopes[key] = scopeGrant
			}
		}
		entitlements.Features[slug] = grant
	}
}

// TrialLicenseRequest contains the parameters for generating a trial license.
//
// TrialDurationDays is deprecated and IGNORED: trial duration, features
// and device count come only from the server-side trial plan. Before
// 0.2.0 the client could request an arbitrary duration (e.g. 36500
// days) and received all product features with unlimited devices.
type TrialLicenseRequest struct {
	Email             string
	DeviceFingerprint string
	ProductID         string
	TrialDurationDays int // deprecated: ignored, server trial plan controls duration
	SubscriptionURL   string
	DeviceProof       *DeviceProof
}

// TrialLicenseResponse contains the result of a trial license request.
// It carries the same device-sealed ActivationResponse as a normal
// activation; the plaintext license, license key and client ID are
// never returned (they exist only inside the sealed envelope).
type TrialLicenseResponse struct {
	Success         bool                `json:"success"`
	Message         string              `json:"message"`
	Activation      *ActivationResponse `json:"activation,omitempty"`
	ProductID       string              `json:"product_id,omitempty"`
	PlanSlug        string              `json:"plan_slug,omitempty"`
	AlreadyUsed     bool                `json:"already_used"`
	SubscriptionURL string              `json:"subscription_url,omitempty"`
	ExpiresAt       time.Time           `json:"expires_at,omitempty"`
}

// DefaultTrialDuration applies when the trial plan sets no duration.
const DefaultTrialDuration = 14 * 24 * time.Hour

// MaxTrialDuration is the hard cap on trial length regardless of plan
// configuration.
const MaxTrialDuration = 30 * 24 * time.Hour

// maxTrialDevices caps trial seats even if the trial plan allows more.
const maxTrialDevices = 5

// GenerateTrialLicense issues a trial from the product's server-side
// trial plan: duration, entitlements and device count are plan-defined
// (hard-capped), the requesting device is enrolled immediately, and
// the response is a device-sealed activation envelope.
//
// Repeat-trial resistance is keyed by email+product, device
// fingerprint+product, and the (unverified) hardware fingerprint claim
// +product. Honest limits: email ownership is not verified here (the
// integrator should gate trial issuance behind email verification for
// stronger abuse resistance), and a determined attacker with fresh
// emails/hardware can still obtain trials; velocity limiting at the
// server edge is also required.
func (lm *LicenseManager) GenerateTrialLicense(ctx context.Context, req *TrialLicenseRequest) (*TrialLicenseResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("trial request is required")
	}
	email := normalizeEmail(req.Email)
	if !emailRegex.MatchString(email) {
		return nil, fmt.Errorf("invalid email address")
	}
	fingerprint := normalizeDeviceFingerprint(req.DeviceFingerprint)
	if err := validateProofDeviceFingerprint(fingerprint); err != nil {
		return nil, err
	}
	productID := strings.TrimSpace(req.ProductID)
	if productID == "" {
		return nil, fmt.Errorf("product_id is required for a trial")
	}
	product, err := lm.storage.GetProduct(ctx, productID)
	if err != nil || product == nil {
		if bySlug, slugErr := lm.storage.GetProductBySlug(ctx, productID); slugErr == nil && bySlug != nil {
			product = bySlug
		} else {
			return nil, fmt.Errorf("product not found")
		}
	}
	if !product.DeletedAt.IsZero() {
		return nil, fmt.Errorf("product is not active")
	}
	plan, err := lm.storage.GetTrialPlanForProduct(ctx, product.ID)
	if err != nil || plan == nil {
		return nil, fmt.Errorf("trial is not offered for this product")
	}
	if !plan.IsActive {
		return nil, fmt.Errorf("trial plan is not active")
	}
	proofReq := &ActivationRequest{
		Email:             email,
		DeviceFingerprint: fingerprint,
		ProductID:         product.ID,
		DeviceProof:       req.DeviceProof,
	}
	proofPublicKey, err := verifyRequestDeviceProof(proofReq, DeviceProofPurposeTrial, nil)
	if err != nil {
		return nil, err
	}
	hardwareFingerprint := ""
	if req.DeviceProof != nil && req.DeviceProof.Attestation != nil {
		if claimed := strings.TrimSpace(req.DeviceProof.Attestation["hardware_fingerprint"]); claimed != "" && validateHardwareFingerprint(claimed) == nil {
			hardwareFingerprint = claimed
		}
	}

	// Serialize trial issuance for this email+product and device+product.
	unlockEmail := lm.lockTrial(email + "|" + product.ID)
	defer unlockEmail()
	unlockDevice := lm.lockTrial(fingerprint + "|" + product.ID)
	defer unlockDevice()

	alreadyUsed := func(expiresAt time.Time) (*TrialLicenseResponse, error) {
		return &TrialLicenseResponse{
			Success:         false,
			Message:         "A trial has already been used for this product. Please purchase a subscription.",
			ProductID:       product.ID,
			AlreadyUsed:     true,
			SubscriptionURL: req.SubscriptionURL,
			ExpiresAt:       expiresAt,
		}, nil
	}

	var response *TrialLicenseResponse
	err = lm.withTx(ctx, func(ctx context.Context) error {
		trials, err := lm.storage.ListDeviceTrials(ctx)
		if err != nil {
			return fmt.Errorf("failed to check trial status: %w", err)
		}
		for _, existing := range trials {
			if existing == nil || existing.ProductID != product.ID {
				continue
			}
			if normalizeEmail(existing.Email) == email || existing.DeviceFingerprint == fingerprint {
				resp, err := alreadyUsed(existing.TrialExpiresAt)
				response = resp
				return err
			}
		}
		if hardwareFingerprint != "" {
			licenses, err := lm.storage.ListLicenses(ctx)
			if err != nil {
				return err
			}
			for _, existing := range licenses {
				if existing == nil || !existing.IsTrial || existing.ProductID != product.ID {
					continue
				}
				for _, device := range existing.Devices {
					if device != nil && device.HardwareFingerprint == hardwareFingerprint {
						resp, err := alreadyUsed(existing.ExpiresAt)
						response = resp
						return err
					}
				}
			}
		}

		client, err := lm.storage.GetClientByEmail(ctx, email)
		if err != nil || client == nil {
			client, err = lm.CreateClient(ctx, email)
			if err != nil {
				return fmt.Errorf("failed to create client: %w", err)
			}
		}
		if client.Status == ClientStatusBanned {
			response = &TrialLicenseResponse{Success: false, Message: "Client is banned", ProductID: product.ID}
			return nil
		}

		duration := DefaultTrialDuration
		if plan.TrialDays > 0 {
			duration = time.Duration(plan.TrialDays) * 24 * time.Hour
		} else if plan.DurationDays > 0 {
			duration = time.Duration(plan.DurationDays) * 24 * time.Hour
		}
		if duration > MaxTrialDuration {
			duration = MaxTrialDuration
		}
		if duration <= 0 {
			return fmt.Errorf("trial plan has no valid duration")
		}
		// Plan MaxDevices 0 means the default 1 seat, not unlimited.
		maxDevices := plan.EffectiveMaxDevices()
		if maxDevices > maxTrialDevices {
			maxDevices = maxTrialDevices
		}
		entitlements, err := lm.storage.ComputeLicenseEntitlements(ctx, product.ID, plan.ID)
		if err != nil {
			return fmt.Errorf("failed to compute trial entitlements: %w", err)
		}
		now := time.Now()
		expiresAt := now.Add(duration)
		licenseKey, err := lm.generateLicenseKey(email, client.ID)
		if err != nil {
			return err
		}
		device := &LicenseDevice{
			Fingerprint: fingerprint,
			Status:      DeviceStatusTrusted,
			ActivatedAt: now,
			LastSeenAt:  now,
		}
		applyDeviceProof(device, req.DeviceProof, proofPublicKey, now)
		licenseID := uuid.New().String()
		sessionKey, err := lm.rotateDeviceTransportKey(licenseID, device)
		if err != nil {
			return err
		}
		license := &License{
			ID:                     licenseID,
			ClientID:               client.ID,
			Email:                  email,
			ProductID:              product.ID,
			PlanID:                 plan.ID,
			PlanSlug:               plan.Slug,
			LicenseKey:             licenseKey,
			IsActivated:            true,
			IssuedAt:               now,
			ExpiresAt:              expiresAt,
			LastActivatedAt:        now,
			MaxDevices:             maxDevices,
			Devices:                map[string]*LicenseDevice{fingerprint: device},
			CheckMode:              LicenseCheckModeEachRun,
			IsTrial:                true,
			TrialStartedAt:         now,
			TrialDeviceFingerprint: fingerprint,
			Entitlements:           entitlements,
		}
		ensureLicenseCheckDefaults(license)
		lm.markServerCheck(license, now)
		refreshLicenseDeviceStats(license)
		deviceTrial := &DeviceTrial{
			DeviceFingerprint: fingerprint,
			LicenseID:         license.ID,
			ClientID:          client.ID,
			Email:             email,
			ProductID:         product.ID,
			TrialStartedAt:    now,
			TrialExpiresAt:    expiresAt,
			CreatedAt:         now,
		}
		if atomic, ok := lm.atomicStorage(); ok {
			if err := atomic.SaveTrialLicenseAtomic(ctx, license, deviceTrial); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "exist") || strings.Contains(strings.ToLower(err.Error()), "unique") {
					resp, respErr := alreadyUsed(expiresAt)
					response = resp
					return respErr
				}
				return fmt.Errorf("failed to save trial license: %w", err)
			}
		} else {
			if err := lm.storage.SaveLicense(ctx, license); err != nil {
				return fmt.Errorf("failed to save trial license: %w", err)
			}
			if err := lm.storage.SaveDeviceTrial(ctx, deviceTrial); err != nil {
				// Compensate with the full record, never a partial struct.
				license.IsRevoked = true
				license.RevokedAt = time.Now()
				license.RevokeReason = "trial registration failed"
				_ = lm.storage.UpdateLicense(ctx, license)
				resp, respErr := alreadyUsed(expiresAt)
				response = resp
				return respErr
			}
		}
		activation, err := lm.issueEncryptedLicenseResponse(license, &LicenseIdentity{ClientID: client.ID, Email: email, ProviderClientID: client.ID}, device, sessionKey)
		if err != nil {
			return err
		}
		zlog.Info("trial license issued", zlog.String("operation", "generate_trial_license"), zlog.String("licenseID", license.ID), zlog.String("productID", product.ID), zlog.Time("expiresAt", expiresAt))
		response = &TrialLicenseResponse{
			Success:         true,
			Message:         fmt.Sprintf("Trial license activated. Expires on %s", expiresAt.Format("2006-01-02")),
			Activation:      activation,
			ProductID:       product.ID,
			PlanSlug:        plan.Slug,
			SubscriptionURL: req.SubscriptionURL,
			ExpiresAt:       expiresAt,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

// HasDeviceUsedTrial checks if a device has already used a trial license.
func (lm *LicenseManager) HasDeviceUsedTrial(ctx context.Context, deviceFingerprint string) (bool, error) {
	return lm.storage.HasDeviceUsedTrial(ctx, deviceFingerprint)
}

// GetDeviceTrial retrieves the trial information for a device.
func (lm *LicenseManager) GetDeviceTrial(ctx context.Context, deviceFingerprint string) (*DeviceTrial, error) {
	return lm.storage.GetDeviceTrial(ctx, deviceFingerprint)
}

func (lm *LicenseManager) RevokeLicense(ctx context.Context, licenseID, reason string) (*License, error) {
	preliminary, err := lm.storage.GetLicense(ctx, licenseID)
	if err != nil {
		return nil, err
	}
	unlock := lm.lockLicenseKey(preliminary.LicenseKey)
	defer unlock()
	now := time.Now()
	if atomic, ok := lm.atomicStorage(); ok {
		if _, err := atomic.RevokeLicenseAtomic(ctx, licenseID, strings.TrimSpace(reason), now); err != nil {
			return nil, fmt.Errorf("failed to revoke license: %w", err)
		}
		return lm.storage.GetLicense(ctx, licenseID)
	}
	return lm.mutateLicenseByIDLocked(ctx, licenseID, func(ctx context.Context, license *License) error {
		license.IsRevoked = true
		license.RevokedAt = now
		license.RevokeReason = strings.TrimSpace(reason)
		return nil
	})
}

func (lm *LicenseManager) ReinstateLicense(ctx context.Context, licenseID string) (*License, error) {
	return lm.mutateLicenseByID(ctx, licenseID, func(ctx context.Context, license *License) error {
		license.IsRevoked = false
		license.RevokedAt = time.Time{}
		license.RevokeReason = ""
		return nil
	})
}

func (lm *LicenseManager) UpgradeLicense(ctx context.Context, licenseID string, opts UpgradeLicenseOptions) (*UpgradeLicenseResult, error) {
	licenseID = strings.TrimSpace(licenseID)
	if licenseID == "" {
		return nil, fmt.Errorf("license_id is required")
	}
	preliminary, err := lm.storage.GetLicense(ctx, licenseID)
	if err != nil {
		return nil, err
	}
	unlock := lm.lockLicenseKey(preliminary.LicenseKey)
	defer unlock()
	var result *UpgradeLicenseResult
	err = lm.withTx(ctx, func(ctx context.Context) error {
		oldLicense, err := lm.storage.GetLicense(ctx, licenseID)
		if err != nil {
			return err
		}
		if oldLicense.IsRevoked {
			return fmt.Errorf("license is revoked")
		}
		productID := strings.TrimSpace(opts.ProductID)
		if productID == "" {
			productID = strings.TrimSpace(oldLicense.ProductID)
		}
		planID := strings.TrimSpace(opts.PlanID)
		if productID == "" || planID == "" {
			return fmt.Errorf("product_id and plan_id are required")
		}
		product, err := lm.storage.GetProduct(ctx, productID)
		if err != nil {
			return fmt.Errorf("product not found: %w", err)
		}
		plan, err := lm.storage.GetPlan(ctx, planID)
		if err != nil {
			return fmt.Errorf("plan not found: %w", err)
		}
		if plan.ProductID != product.ID {
			return fmt.Errorf("plan does not belong to the specified product")
		}
		if !plan.IsActive {
			return fmt.Errorf("plan is not active")
		}
		if strings.TrimSpace(oldLicense.ProductID) != "" && oldLicense.ProductID != product.ID {
			return fmt.Errorf("target product does not match existing license product")
		}
		carriedDevices := cloneTrustedUpgradeDevices(oldLicense.Devices)
		carriedDeviceCount := len(carriedDevices)
		maxDevices := resolveUpgradeMaxDevices(opts.MaxDevices, plan, oldLicense, carriedDeviceCount)
		if opts.Trial && maxDevices > maxTrialDevices {
			maxDevices = maxTrialDevices
		}
		if maxDevices > 0 && carriedDeviceCount > maxDevices {
			return fmt.Errorf("max_devices %d is below carried device count %d", maxDevices, carriedDeviceCount)
		}
		duration := resolveUpgradeDuration(opts.DurationDays, opts.Trial, plan)
		if opts.Trial && duration > MaxTrialDuration {
			duration = MaxTrialDuration
		}
		mode, interval := lm.DefaultCheckPolicy()
		if oldLicense.CheckMode != "" {
			mode = normalizeCheckMode(oldLicense.CheckMode)
			interval = time.Duration(oldLicense.CheckIntervalSecs) * time.Second
		}
		newLicense, err := lm.GenerateLicenseWithOptions(ctx, oldLicense.ClientID, duration, maxDevices, plan.Slug, mode, interval, &GenerateLicenseOptions{
			ProductID: product.ID,
			PlanID:    plan.ID,
			IsTrial:   opts.Trial,
		})
		if err != nil {
			return err
		}
		newLicense.Devices = carriedDevices
		newLicense.IsActivated = carriedDeviceCount > 0
		if newLicense.IsActivated {
			newLicense.LastActivatedAt = latestDeviceSeenAt(carriedDevices)
		}
		refreshLicenseDeviceStats(newLicense)
		if err := lm.storage.UpdateLicense(ctx, newLicense); err != nil {
			return fmt.Errorf("failed to persist upgraded license devices: %w", err)
		}
		// Revoke the old license in the same transaction (lock already held).
		revokedOld, err := lm.mutateLicenseByIDLocked(ctx, oldLicense.ID, func(ctx context.Context, license *License) error {
			license.IsRevoked = true
			license.RevokedAt = time.Now()
			license.RevokeReason = fmt.Sprintf("upgraded to %s", newLicense.ID)
			return nil
		})
		if err != nil {
			return fmt.Errorf("failed to revoke previous license: %w", err)
		}
		subscription, err := lm.updateSubscriptionForUpgrade(ctx, revokedOld, newLicense, product, plan)
		if err != nil {
			return fmt.Errorf("failed to update subscription after creating upgraded license %s: %w", newLicense.ID, err)
		}
		result = &UpgradeLicenseResult{
			OldLicense:   revokedOld,
			License:      newLicense,
			Subscription: subscription,
			Product:      product,
			Plan:         plan,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (lm *LicenseManager) UpgradeSubscription(ctx context.Context, subscriptionID string, opts UpgradeLicenseOptions) (*UpgradeLicenseResult, error) {
	subscriptionID = strings.TrimSpace(subscriptionID)
	if subscriptionID == "" {
		return nil, fmt.Errorf("subscription_id is required")
	}
	subscription, err := lm.storage.GetSubscription(ctx, subscriptionID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(subscription.LicenseID) == "" {
		return nil, fmt.Errorf("subscription has no license")
	}
	if strings.TrimSpace(opts.ProductID) == "" {
		opts.ProductID = subscription.ProductID
	}
	return lm.UpgradeLicense(ctx, subscription.LicenseID, opts)
}

func (lm *LicenseManager) updateSubscriptionForUpgrade(ctx context.Context, oldLicense, newLicense *License, product *Product, plan *Plan) (*Subscription, error) {
	if oldLicense == nil || newLicense == nil || product == nil || plan == nil {
		return nil, nil
	}
	subs, err := lm.storage.ListSubscriptionsByClient(ctx, oldLicense.ClientID)
	if err != nil {
		return nil, err
	}
	for _, sub := range subs {
		if sub == nil || sub.LicenseID != oldLicense.ID {
			continue
		}
		sub.ProductID = product.ID
		sub.PlanID = plan.ID
		sub.LicenseID = newLicense.ID
		sub.Status = SubscriptionStatusActive
		sub.BillingCycle = plan.BillingCycle
		sub.EndDate = newLicense.ExpiresAt
		if plan.BillingCycle == "monthly" || plan.BillingCycle == "yearly" {
			sub.NextBillingDate = newLicense.ExpiresAt
		} else {
			sub.NextBillingDate = time.Time{}
		}
		sub.CancelledAt = time.Time{}
		sub.CancelReason = ""
		if err := lm.storage.UpdateSubscription(ctx, sub); err != nil {
			return nil, err
		}
		return sub, nil
	}
	return nil, nil
}

func cloneTrustedUpgradeDevices(devices map[string]*LicenseDevice) map[string]*LicenseDevice {
	cloned := make(map[string]*LicenseDevice)
	for fingerprint, device := range devices {
		if device == nil {
			continue
		}
		status := deviceStatusExact(device)
		if status != DeviceStatusTrusted && status != DeviceStatusReplacementPending {
			continue
		}
		copyDevice := *device
		copyDevice.Status = status
		if len(device.TransportKey) > 0 {
			copyDevice.TransportKey = append([]byte(nil), device.TransportKey...)
		}
		if len(device.DevicePublicKey) > 0 {
			copyDevice.DevicePublicKey = append([]byte(nil), device.DevicePublicKey...)
		}
		cloned[fingerprint] = &copyDevice
	}
	return cloned
}

func latestDeviceSeenAt(devices map[string]*LicenseDevice) time.Time {
	var latest time.Time
	for _, device := range devices {
		if device == nil {
			continue
		}
		if device.LastSeenAt.After(latest) {
			latest = device.LastSeenAt
		}
		if device.ActivatedAt.After(latest) {
			latest = device.ActivatedAt
		}
	}
	return latest
}

func resolveUpgradeMaxDevices(requested int, plan *Plan, oldLicense *License, carriedDevices int) int {
	maxDevices := requested
	explicit := requested > 0
	if maxDevices <= 0 && plan != nil && plan.MaxDevices > 0 {
		maxDevices = plan.MaxDevices
	}
	if maxDevices <= 0 && plan != nil && plan.MinDevices > 0 {
		maxDevices = plan.MinDevices
	}
	if maxDevices <= 0 && oldLicense != nil {
		maxDevices = oldLicense.MaxDevices
	}
	if explicit && maxDevices > 0 && maxDevices < carriedDevices {
		return maxDevices
	}
	if maxDevices > 0 && maxDevices < carriedDevices {
		return carriedDevices
	}
	// 0 means the default 1 seat, never unlimited; carried devices
	// already handled above can raise it.
	return effectiveMaxDevices(maxDevices)
}

func resolveUpgradeDuration(durationDays int, trial bool, plan *Plan) time.Duration {
	if durationDays > 0 {
		return time.Duration(durationDays) * 24 * time.Hour
	}
	if plan != nil {
		if trial && plan.TrialDays > 0 {
			return time.Duration(plan.TrialDays) * 24 * time.Hour
		}
		if plan.DurationDays > 0 {
			return time.Duration(plan.DurationDays) * 24 * time.Hour
		}
		switch plan.BillingCycle {
		case "monthly":
			return 30 * 24 * time.Hour
		case "lifetime":
			return 100 * 365 * 24 * time.Hour
		default:
			return 365 * 24 * time.Hour
		}
	}
	return 365 * 24 * time.Hour
}

// BackfillLicenseCheckPolicy migrates licenses with unset/unknown check
// modes to the safe default (custom, 24h). Explicitly configured modes
// are preserved. Each license is updated under its lock with CAS retry
// so a concurrent revocation is never overwritten.
func (lm *LicenseManager) BackfillLicenseCheckPolicy(ctx context.Context) error {
	if lm.storage == nil {
		return fmt.Errorf("storage not configured")
	}
	licenses, err := lm.storage.ListLicenses(ctx)
	if err != nil {
		return err
	}
	modeDefault, intervalDefault := lm.DefaultCheckPolicy()
	now := time.Now()
	for _, listed := range licenses {
		if listed == nil {
			continue
		}
		rawMode := strings.TrimSpace(string(listed.CheckMode))
		known := rawMode == string(LicenseCheckModeNone) || rawMode == string(LicenseCheckModeEachRun) ||
			rawMode == string(LicenseCheckModeMonthly) || rawMode == string(LicenseCheckModeYearly) ||
			rawMode == string(LicenseCheckModeCustom)
		needsMode := !known
		needsInterval := normalizeCheckMode(listed.CheckMode) == LicenseCheckModeCustom && listed.CheckIntervalSecs <= 0
		needsNext := normalizeCheckMode(listed.CheckMode) != LicenseCheckModeNone && listed.NextCheckAt.IsZero()
		if !needsMode && !needsInterval && !needsNext {
			continue
		}
		if _, err := lm.mutateLicenseByID(ctx, listed.ID, func(ctx context.Context, license *License) error {
			raw := strings.TrimSpace(string(license.CheckMode))
			switch LicenseCheckMode(raw) {
			case LicenseCheckModeNone, LicenseCheckModeEachRun, LicenseCheckModeMonthly, LicenseCheckModeYearly, LicenseCheckModeCustom:
				// explicit operator choice: keep
			default:
				license.CheckMode = modeDefault
			}
			if license.CheckMode == LicenseCheckModeCustom && license.CheckIntervalSecs <= 0 {
				license.CheckIntervalSecs = int64(intervalDefault.Seconds())
			}
			if license.CheckMode != LicenseCheckModeNone && license.NextCheckAt.IsZero() {
				license.NextCheckAt = computeNextCheck(license, now)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// generateLicenseKey mints a license key with 168 bits of CSPRNG
// entropy plus a 4-byte checksum. The checksum is keyed by client ID
// and email (neither secret), so it is typo detection only, not
// integrity protection; verifyLicenseKeyChecksum enforces it on
// activation/verification so mistyped keys fail fast.
func (lm *LicenseManager) generateLicenseKey(email, clientID string) (string, error) {
	entropy, err := lm.randomBytes(licenseKeyEntropyBytes)
	if err != nil {
		return "", fmt.Errorf("failed to obtain random bytes for license key: %w", err)
	}
	checksum := lm.licenseKeyChecksum(entropy, email, clientID)
	raw := append(entropy, checksum...)
	encoded := strings.ToUpper(licenseKeyEncoding.EncodeToString(raw))
	return chunkLicenseKey(encoded, licenseKeyGroupSize), nil
}

// verifyLicenseKeyChecksum checks the embedded checksum against the
// license record's email/client. Keys minted before checksums existed
// in this exact form will fail; all keys this package mints carry it.
func (lm *LicenseManager) verifyLicenseKeyChecksum(license *License) error {
	if license == nil {
		return fmt.Errorf("license is required")
	}
	cleaned := normalizeLicenseKey(license.LicenseKey)
	raw, err := licenseKeyEncoding.DecodeString(cleaned)
	if err != nil {
		return fmt.Errorf("invalid license key encoding")
	}
	if len(raw) != licenseKeyEntropyBytes+licenseKeyChecksumBytes {
		return fmt.Errorf("invalid license key length")
	}
	expected := lm.licenseKeyChecksum(raw[:licenseKeyEntropyBytes], license.Email, license.ClientID)
	if subtle.ConstantTimeCompare(raw[licenseKeyEntropyBytes:], expected) != 1 {
		return fmt.Errorf("license key checksum mismatch")
	}
	return nil
}

func (lm *LicenseManager) licenseKeyChecksum(entropy []byte, email, clientID string) []byte {
	keyMaterial := strings.TrimSpace(clientID)
	if keyMaterial == "" {
		keyMaterial = "default-license-key"
	}
	mac := hmac.New(sha256.New, []byte(keyMaterial))
	mac.Write(entropy)
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(email))))
	sum := mac.Sum(nil)
	checksum := make([]byte, licenseKeyChecksumBytes)
	copy(checksum, sum[:licenseKeyChecksumBytes])
	return checksum
}

func chunkLicenseKey(value string, groupSize int) string {
	if groupSize <= 0 {
		return value
	}
	var parts []string
	for i := 0; i < len(value); i += groupSize {
		end := i + groupSize
		if end > len(value) {
			end = len(value)
		}
		parts = append(parts, value[i:end])
	}
	return strings.Join(parts, "-")
}

func (lm *LicenseManager) randomSecret(numBytes int) (string, error) {
	if numBytes <= 0 {
		numBytes = 16
	}
	raw, err := lm.randomBytes(numBytes)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(raw)), nil
}

func hashAPIKey(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

func (lm *LicenseManager) randomBytes(numBytes int) ([]byte, error) {
	if numBytes <= 0 {
		return nil, fmt.Errorf("numBytes must be positive")
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("failed to read secure random bytes: %w", err)
	}
	return buf, nil
}

func verifyRequestDeviceProof(req *ActivationRequest, purpose string, existing *LicenseDevice) ([]byte, error) {
	if req == nil {
		return nil, fmt.Errorf("activation request missing")
	}
	req.DeviceFingerprint = normalizeDeviceFingerprint(req.DeviceFingerprint)
	if err := validateProofDeviceFingerprint(req.DeviceFingerprint); err != nil {
		return nil, err
	}
	proof := req.DeviceProof
	if proof == nil {
		return nil, fmt.Errorf("device proof required")
	}
	proof.Fingerprint = normalizeDeviceFingerprint(proof.Fingerprint)
	if normalizeDeviceProofPurpose(proof.Purpose) != normalizeDeviceProofPurpose(purpose) {
		return nil, fmt.Errorf("device proof purpose mismatch")
	}
	if strings.TrimSpace(proof.ChallengeID) == "" || strings.TrimSpace(proof.Nonce) == "" {
		return nil, fmt.Errorf("device proof challenge missing")
	}
	if proof.Fingerprint != req.DeviceFingerprint {
		return nil, fmt.Errorf("device proof fingerprint mismatch")
	}
	payload := DeviceProofPayload{
		Purpose:     purpose,
		ChallengeID: proof.ChallengeID,
		Nonce:       proof.Nonce,
		LicenseKey:  req.LicenseKey,
		ClientID:    req.ClientID,
		Email:       req.Email,
		ProductID:   req.ProductID,
		Fingerprint: req.DeviceFingerprint,
	}
	publicKey, err := VerifyDeviceProofSignature(proof, payload)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(strings.TrimSpace(proof.PublicKeyAlgorithm), DeviceProofAlgorithmRSAPSSSHA256) {
		parsed, err := x509.ParsePKIXPublicKey(publicKey)
		if err != nil {
			return nil, fmt.Errorf("invalid rsa device proof public key: %w", err)
		}
		rsaPub, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("device proof public key is not RSA")
		}
		if rsaPub.N.BitLen() < minSigningKeyBits {
			return nil, fmt.Errorf("rsa device key too small: %d bits (minimum %d)", rsaPub.N.BitLen(), minSigningKeyBits)
		}
	}
	if existing != nil && len(existing.DevicePublicKey) > 0 && !bytes.Equal(existing.DevicePublicKey, publicKey) {
		return nil, fmt.Errorf("device proof public key mismatch")
	}
	return publicKey, nil
}

// applyDeviceProof records the verified proof key and the device's
// self-reported attestation claims. Attestation is NOT part of the
// signed proof payload and is not verified against any hardware root,
// so it is stored explicitly as unverified: AttestationStatus is
// always "unverified" and claimed values are prefixed accordingly.
// Policy and UI must not treat these fields as observed facts.
func applyDeviceProof(device *LicenseDevice, proof *DeviceProof, publicKey []byte, now time.Time) {
	if device == nil || proof == nil || len(publicKey) == 0 {
		return
	}
	device.ProofVersion = DeviceProofVersionV2
	device.DeviceKeyID = DeviceProofPublicKeyID(publicKey)
	device.DevicePublicKey = append([]byte(nil), publicKey...)
	device.PublicKeyAlgorithm = strings.ToLower(strings.TrimSpace(proof.PublicKeyAlgorithm))
	device.KeyProvider = strings.TrimSpace(proof.KeyProvider)
	if proof.Attestation != nil {
		if claimedType := strings.TrimSpace(proof.Attestation["type"]); claimedType != "" {
			device.AttestationType = "unverified:" + claimedType
		}
		device.AttestationStatus = "unverified"
		if hardwareFingerprint := strings.TrimSpace(proof.Attestation["hardware_fingerprint"]); hardwareFingerprint != "" {
			if err := validateHardwareFingerprint(hardwareFingerprint); err != nil {
				device.HardwareFingerprint = ""
				device.AttestationStatus = "unverified:rejected-hardware-fingerprint"
			} else {
				device.HardwareFingerprint = hardwareFingerprint
			}
		}
		if hardwareConfidence := strings.TrimSpace(proof.Attestation["hardware_confidence"]); hardwareConfidence != "" {
			device.HardwareConfidence = "unverified:" + hardwareConfidence
		}
		if label := strings.TrimSpace(proof.Attestation["label"]); label != "" {
			device.Label = label
		}
	}
	device.LastProofAt = now
}

func deviceReplacementTokenHash(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

// deviceStatusExact returns the stored status without the fail-open
// normalization in licensing.go (which maps unknown values to trusted).
// Empty status is legacy data from before statuses existed and is
// treated as trusted; any other unknown value fails closed.
func deviceStatusExact(device *LicenseDevice) string {
	if device == nil {
		return ""
	}
	status := strings.TrimSpace(device.Status)
	if status == "" {
		return DeviceStatusTrusted
	}
	return status
}

func deviceCanVerify(device *LicenseDevice) bool {
	return device != nil && deviceStatusExact(device) == DeviceStatusTrusted
}

func deviceCanActivate(device *LicenseDevice) bool {
	if device == nil {
		return true
	}
	// A replacement_pending device may not re-activate itself; only the
	// replacement device presenting the one-time token may take the seat.
	return deviceStatusExact(device) == DeviceStatusTrusted
}

func (lm *LicenseManager) IssueDeviceReplacementToken(ctx context.Context, licenseID, oldFingerprint, createdBy string, ttl time.Duration) (*DeviceReplacementToken, string, error) {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if ttl > 7*24*time.Hour {
		ttl = 7 * 24 * time.Hour
	}
	oldFingerprint = strings.TrimSpace(oldFingerprint)
	if oldFingerprint == "" {
		return nil, "", fmt.Errorf("old fingerprint is required")
	}
	var issued *DeviceReplacementToken
	var tokenValue string
	_, err := lm.mutateLicenseByID(ctx, strings.TrimSpace(licenseID), func(ctx context.Context, license *License) error {
		if license.IsRevoked {
			return fmt.Errorf("license has been revoked")
		}
		device, ok := license.Devices[oldFingerprint]
		if !ok || device == nil {
			return fmt.Errorf("device not found")
		}
		if status := deviceStatusExact(device); status != DeviceStatusTrusted && status != DeviceStatusReplacementPending {
			return fmt.Errorf("device is %s and cannot be replaced", status)
		}
		now := time.Now().UTC()
		raw, err := lm.randomBytes(32)
		if err != nil {
			return err
		}
		tokenValue = base64.RawURLEncoding.EncodeToString(raw)
		token := &DeviceReplacementToken{
			ID:             uuid.New().String(),
			TokenHash:      deviceReplacementTokenHash(tokenValue),
			LicenseID:      license.ID,
			OldFingerprint: oldFingerprint,
			CreatedAt:      now,
			ExpiresAt:      now.Add(ttl),
			CreatedBy:      strings.TrimSpace(createdBy),
		}
		if err := lm.storage.SaveDeviceReplacementToken(ctx, token); err != nil {
			return err
		}
		device.Status = DeviceStatusReplacementPending
		device.ReplacementTokenID = token.ID
		issued = token
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return issued, tokenValue, nil
}

func (lm *LicenseManager) ListDeviceReplacementTokens(ctx context.Context, licenseID string) ([]*DeviceReplacementToken, error) {
	return lm.storage.ListDeviceReplacementTokensByLicense(ctx, strings.TrimSpace(licenseID))
}

func (lm *LicenseManager) RevokeDevice(ctx context.Context, licenseID, fingerprint, reason string) (*License, error) {
	fingerprint = strings.TrimSpace(fingerprint)
	return lm.mutateLicenseByID(ctx, strings.TrimSpace(licenseID), func(ctx context.Context, license *License) error {
		device, ok := license.Devices[fingerprint]
		if !ok || device == nil {
			return fmt.Errorf("device not found")
		}
		device.Status = DeviceStatusRevoked
		device.RevokedAt = time.Now().UTC()
		device.RevokedReason = strings.TrimSpace(reason)
		return nil
	})
}

func (lm *LicenseManager) ReinstateDevice(ctx context.Context, licenseID, fingerprint string) (*License, error) {
	fingerprint = strings.TrimSpace(fingerprint)
	return lm.mutateLicenseByID(ctx, strings.TrimSpace(licenseID), func(ctx context.Context, license *License) error {
		device, ok := license.Devices[fingerprint]
		if !ok || device == nil {
			return fmt.Errorf("device not found")
		}
		device.Status = DeviceStatusTrusted
		device.RevokedAt = time.Time{}
		device.RevokedReason = ""
		device.ReplacementTokenID = ""
		refreshLicenseDeviceStats(license)
		if license.DeviceCount > license.MaxDevices {
			return fmt.Errorf("maximum devices (%d) would be exceeded", license.MaxDevices)
		}
		return nil
	})
}

// consumeReplacementToken validates and spends a one-time replacement
// token. Spending is a single conditional update when storage supports
// it, so concurrent presentations cannot both succeed. The caller must
// hold the license lock / be inside the license transaction; the old
// device is marked replaced on the in-memory license record, which the
// caller persists in the same transaction.
func (lm *LicenseManager) consumeReplacementToken(ctx context.Context, license *License, newFingerprint, tokenValue string, now time.Time) (*DeviceReplacementToken, error) {
	tokenValue = strings.TrimSpace(tokenValue)
	if tokenValue == "" {
		return nil, nil
	}
	tokenHash := deviceReplacementTokenHash(tokenValue)
	token, err := lm.storage.GetDeviceReplacementTokenByHash(ctx, tokenHash)
	if err != nil {
		return nil, fmt.Errorf("invalid replacement token")
	}
	if token.LicenseID != license.ID {
		return nil, fmt.Errorf("replacement token is not valid for this license")
	}
	if !token.UsedAt.IsZero() {
		return nil, fmt.Errorf("replacement token has already been used")
	}
	if !token.RevokedAt.IsZero() {
		return nil, fmt.Errorf("replacement token has been revoked")
	}
	if now.After(token.ExpiresAt) {
		return nil, fmt.Errorf("replacement token expired")
	}
	oldDevice, ok := license.Devices[token.OldFingerprint]
	if !ok || oldDevice == nil {
		return nil, fmt.Errorf("replacement source device not found")
	}
	newFingerprint = strings.TrimSpace(newFingerprint)
	if token.OldFingerprint == newFingerprint {
		return nil, fmt.Errorf("replacement device must be different")
	}
	if atomic, ok := lm.atomicStorage(); ok {
		spent, err := atomic.SpendReplacementToken(ctx, tokenHash, newFingerprint, now)
		if err != nil {
			return nil, fmt.Errorf("replacement token has already been used")
		}
		token = spent
	} else {
		token.UsedAt = now
		token.ReplacementFingerprint = newFingerprint
		if err := lm.storage.UpdateDeviceReplacementToken(ctx, token); err != nil {
			return nil, err
		}
	}
	oldDevice.Status = DeviceStatusReplaced
	oldDevice.ReplacedByFingerprint = newFingerprint
	oldDevice.ReplacementTokenID = token.ID
	return token, nil
}

// persistDeviceActivation writes an activation/verify through the
// storage atomics when available: ActivateDeviceSeat for a new device
// (seat check + insert in one transaction), TouchDevice for an
// existing trusted device (one-row update incl. rotated transport
// key), MarkDeviceReplaced first in the replacement flow so the old
// seat frees, then the targeted license activation-state update. The
// caller has already verified identity and device proof and holds the
// license lock/transaction, so all of it commits or rolls back
// together. Storage without atomics falls back to the full-row
// UpdateLicense under the same lock/CAS discipline.
func (lm *LicenseManager) persistDeviceActivation(ctx context.Context, license *License, device *LicenseDevice, isNewDevice bool, replaced *DeviceReplacementToken) error {
	atomic, ok := lm.atomicStorage()
	if !ok {
		return lm.storage.UpdateLicense(ctx, license)
	}
	state, hasState := lm.storage.(LicenseActivationStateStorage)
	if replaced != nil {
		if !hasState {
			return lm.storage.UpdateLicense(ctx, license)
		}
		if err := state.MarkDeviceReplaced(ctx, license.ID, replaced.OldFingerprint,
			device.Fingerprint, replaced.ID); err != nil {
			return err
		}
	}
	if isNewDevice {
		if _, err := atomic.ActivateDeviceSeat(ctx, license.ID, device); err != nil {
			return err
		}
	} else {
		if err := atomic.TouchDevice(ctx, license.ID, device); err != nil {
			return err
		}
	}
	if hasState {
		return state.UpdateLicenseActivationState(ctx, license)
	}
	// Atomic seats without the targeted state update: reload for the
	// current CAS version, reapply activation fields, full-row update.
	reloaded, err := lm.storage.GetLicense(ctx, license.ID)
	if err != nil {
		return err
	}
	reloaded.IsActivated = true
	reloaded.LastActivatedAt = license.LastActivatedAt
	reloaded.ProductID = license.ProductID
	reloaded.PlanID = license.PlanID
	reloaded.MaxDevices = license.MaxDevices
	reloaded.CheckMode = license.CheckMode
	reloaded.CheckIntervalSecs = license.CheckIntervalSecs
	reloaded.NextCheckAt = license.NextCheckAt
	reloaded.LastCheckAt = license.LastCheckAt
	reloaded.Entitlements = license.Entitlements
	refreshLicenseDeviceStats(reloaded)
	return lm.storage.UpdateLicense(ctx, reloaded)
}

// ActivateLicense activates (or re-activates) a device. The whole
// read-check-write-sign sequence runs under the per-license lock and,
// when storage supports it, a storage transaction with CAS update, so
// concurrent activations cannot exceed the seat limit and a concurrent
// revocation cannot be overwritten by a stale activation. The signed
// envelope is issued only after the updated license is persisted.
func (lm *LicenseManager) ActivateLicense(ctx context.Context, reqPtr *ActivationRequest) (*ActivationResponse, error) {
	if reqPtr == nil {
		return &ActivationResponse{Success: false, Message: "Activation request required"}, nil
	}
	req := *reqPtr
	if req.LicenseKey == "" || req.DeviceFingerprint == "" {
		return &ActivationResponse{Success: false, Message: "License key and device fingerprint required"}, nil
	}
	if strings.TrimSpace(req.ClientID) == "" {
		return &ActivationResponse{Success: false, Message: "client_id is required"}, nil
	}
	req.ClientID = strings.TrimSpace(req.ClientID)
	req.DeviceFingerprint = normalizeDeviceFingerprint(req.DeviceFingerprint)
	req.LicenseKey = normalizeLicenseKey(req.LicenseKey)
	unlock := lm.lockLicenseKey(req.LicenseKey)
	defer unlock()
	var response *ActivationResponse
	err := retryOnVersionConflict(5, func() error {
		return lm.withTx(ctx, func(ctx context.Context) error {
			resp, err := lm.activateLicenseTx(ctx, req)
			if err != nil {
				return err
			}
			response = resp
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

func (lm *LicenseManager) activateLicenseTx(ctx context.Context, req ActivationRequest) (*ActivationResponse, error) {
	license, err := lm.storage.GetLicenseByKey(ctx, req.LicenseKey)
	if err != nil {
		lm.recordActivationAttempt(ctx, nil, &req, false, "Invalid license key")
		return &ActivationResponse{Success: false, Message: "Invalid license key"}, nil
	}
	fail := func(message string) (*ActivationResponse, error) {
		lm.recordActivationAttempt(ctx, license, &req, false, message)
		return &ActivationResponse{Success: false, Message: message}, nil
	}
	if err := lm.verifyLicenseKeyChecksum(license); err != nil {
		return fail("Invalid license key")
	}
	if err := lm.validateLicenseProduct(ctx, license, req.ProductID); err != nil {
		return fail(err.Error())
	}
	if err := lm.checkClientBanned(ctx, license.ClientID); err != nil {
		return fail(err.Error())
	}
	now := time.Now()
	if license.IsRevoked {
		return fail("License has been revoked")
	}
	if now.After(license.ExpiresAt) {
		return fail("License has expired")
	}
	// Activation never creates or attaches identities: the email/client
	// must already be the license owner or a pre-authorized identity.
	identity, _, err := lm.resolveLicenseIdentity(license, &req, false)
	if err != nil {
		return fail(err.Error())
	}
	if license.Devices == nil {
		license.Devices = make(map[string]*LicenseDevice)
	}
	existingDevice := license.Devices[req.DeviceFingerprint]
	isNewDevice := existingDevice == nil
	if !isNewDevice && !deviceCanActivate(existingDevice) {
		return fail(fmt.Sprintf("Device is %s and cannot activate", deviceStatusExact(existingDevice)))
	}
	proofPublicKey, err := verifyRequestDeviceProof(&req, DeviceProofPurposeActivate, existingDevice)
	if err != nil {
		return fail(err.Error())
	}
	var replaced *DeviceReplacementToken
	if strings.TrimSpace(req.ReplacementToken) != "" {
		if !isNewDevice {
			return fail("Replacement token can only be used by a new device")
		}
		var err error
		replaced, err = lm.consumeReplacementToken(ctx, license, req.DeviceFingerprint, req.ReplacementToken, now)
		if err != nil {
			return fail(err.Error())
		}
	} else if isNewDevice {
		refreshLicenseDeviceStats(license)
		if license.DeviceCount >= license.MaxDevices {
			return fail("Maximum number of devices reached")
		}
	}
	device := existingDevice
	if device == nil {
		device = &LicenseDevice{Fingerprint: req.DeviceFingerprint, ActivatedAt: now}
		license.Devices[req.DeviceFingerprint] = device
	}
	device.Status = DeviceStatusTrusted
	device.LastSeenAt = now
	device.LastIP = req.IPAddress
	device.LastUserAgent = req.UserAgent
	device.AppVersion = req.AppVersion
	applyDeviceProof(device, req.DeviceProof, proofPublicKey, now)
	// Rotate the session/transport key on every activation; the new key
	// travels only inside the device-sealed envelope.
	sessionKey, err := lm.rotateDeviceTransportKey(license.ID, device)
	if err != nil {
		return nil, err
	}
	license.IsActivated = true
	license.LastActivatedAt = now
	ensureLicenseCheckDefaults(license)
	lm.markServerCheck(license, now)
	refreshLicenseDeviceStats(license)
	if err := lm.ensureLicenseEntitlements(ctx, license); err != nil {
		return nil, err
	}
	if err := lm.persistDeviceActivation(ctx, license, device, isNewDevice, replaced); err != nil {
		if errors.Is(err, ErrSeatLimitReached) && replaced == nil {
			return fail("Maximum number of devices reached")
		}
		// Any other failure (incl. seat failure after a replacement
		// token was spent) rolls the transaction back, un-spending
		// the token instead of stranding the old device as replaced.
		return nil, fmt.Errorf("failed to update license: %w", err)
	}
	response, err := lm.issueEncryptedLicenseResponse(license, identity, device, sessionKey)
	if err != nil {
		return nil, err
	}
	lm.recordActivationAttempt(ctx, license, &req, true, "Activation successful")
	return response, nil
}

// VerifyLicense re-verifies an activated device and issues a fresh
// device-sealed envelope with a rotated session key. Same locking /
// transaction / CAS discipline as ActivateLicense.
func (lm *LicenseManager) VerifyLicense(ctx context.Context, reqPtr *ActivationRequest) (*ActivationResponse, error) {
	if reqPtr == nil {
		return &ActivationResponse{Success: false, Message: "Verification request required"}, nil
	}
	req := *reqPtr
	if req.LicenseKey == "" || req.DeviceFingerprint == "" {
		return &ActivationResponse{Success: false, Message: "License key and device fingerprint required"}, nil
	}
	if strings.TrimSpace(req.ClientID) == "" {
		return &ActivationResponse{Success: false, Message: "client_id is required"}, nil
	}
	req.ClientID = strings.TrimSpace(req.ClientID)
	req.DeviceFingerprint = normalizeDeviceFingerprint(req.DeviceFingerprint)
	req.LicenseKey = normalizeLicenseKey(req.LicenseKey)
	unlock := lm.lockLicenseKey(req.LicenseKey)
	defer unlock()
	var response *ActivationResponse
	err := retryOnVersionConflict(5, func() error {
		return lm.withTx(ctx, func(ctx context.Context) error {
			resp, err := lm.verifyLicenseTx(ctx, req)
			if err != nil {
				return err
			}
			response = resp
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

func (lm *LicenseManager) verifyLicenseTx(ctx context.Context, req ActivationRequest) (*ActivationResponse, error) {
	license, err := lm.storage.GetLicenseByKey(ctx, req.LicenseKey)
	if err != nil {
		return &ActivationResponse{Success: false, Message: "Invalid license key"}, nil
	}
	fail := func(message string) (*ActivationResponse, error) {
		return &ActivationResponse{Success: false, Message: message}, nil
	}
	if err := lm.verifyLicenseKeyChecksum(license); err != nil {
		return fail("Invalid license key")
	}
	if err := lm.validateLicenseProduct(ctx, license, req.ProductID); err != nil {
		return fail(err.Error())
	}
	if err := lm.checkClientBanned(ctx, license.ClientID); err != nil {
		return fail(err.Error())
	}
	now := time.Now()
	if license.IsRevoked {
		return fail("License has been revoked")
	}
	if now.After(license.ExpiresAt) {
		return fail("License has expired")
	}
	identity, _, err := lm.resolveLicenseIdentity(license, &req, false)
	if err != nil {
		return fail(err.Error())
	}
	device, exists := license.Devices[req.DeviceFingerprint]
	if !exists || device == nil {
		return fail("Device not activated")
	}
	if !deviceCanVerify(device) {
		return fail(fmt.Sprintf("Device is %s and cannot verify", deviceStatusExact(device)))
	}
	proofPublicKey, err := verifyRequestDeviceProof(&req, DeviceProofPurposeVerify, device)
	if err != nil {
		return fail(err.Error())
	}
	device.LastSeenAt = now
	device.LastIP = req.IPAddress
	device.LastUserAgent = req.UserAgent
	device.AppVersion = req.AppVersion
	applyDeviceProof(device, req.DeviceProof, proofPublicKey, now)
	sessionKey, err := lm.rotateDeviceTransportKey(license.ID, device)
	if err != nil {
		return nil, err
	}
	license.LastActivatedAt = now
	ensureLicenseCheckDefaults(license)
	lm.markServerCheck(license, now)
	refreshLicenseDeviceStats(license)
	if err := lm.ensureLicenseEntitlements(ctx, license); err != nil {
		return nil, err
	}
	if err := lm.persistDeviceActivation(ctx, license, device, false, nil); err != nil {
		return nil, fmt.Errorf("failed to update license: %w", err)
	}
	return lm.issueEncryptedLicenseResponse(license, identity, device, sessionKey)
}

// validateLicenseProduct enforces the product binding fail-closed: a
// product-bound license requires the request to name the same product
// (by ID or slug); a product-less legacy license rejects a product
// claim it cannot satisfy.
func (lm *LicenseManager) validateLicenseProduct(ctx context.Context, license *License, requestedProductID string) error {
	requested := strings.TrimSpace(requestedProductID)
	if strings.TrimSpace(license.ProductID) == "" {
		if requested != "" {
			return fmt.Errorf("license is not bound to product %q", requested)
		}
		return nil
	}
	if requested == "" {
		return fmt.Errorf("product_id is required for this license")
	}
	if requested == license.ProductID {
		return nil
	}
	if product, err := lm.storage.GetProduct(ctx, license.ProductID); err == nil && product != nil && requested == product.Slug {
		return nil
	}
	return fmt.Errorf("license is not valid for this product")
}

func (lm *LicenseManager) recordActivationAttempt(ctx context.Context, license *License, req *ActivationRequest, success bool, message string) {
	if license == nil || req == nil {
		return
	}
	record := &ActivationRecord{
		ID:                uuid.New().String(),
		LicenseID:         license.ID,
		ClientID:          license.ClientID,
		DeviceFingerprint: req.DeviceFingerprint,
		IPAddress:         req.IPAddress,
		UserAgent:         req.UserAgent,
		Success:           success,
		Message:           message,
		Timestamp:         time.Now(),
	}
	if err := lm.storage.RecordActivation(ctx, record); err != nil {
		zlog.Error("failed to record activation audit", zlog.Err(err), zlog.String("operation", "record_activation_attempt"), zlog.String("licenseID", record.LicenseID), zlog.String("deviceFingerprint", record.DeviceFingerprint))
	}
}

func (lm *LicenseManager) GetLicense(ctx context.Context, licenseKey string) (*License, error) {
	return lm.storage.GetLicenseByKey(ctx, normalizeLicenseKey(licenseKey))
}

// GetLicenseByID loads a license by its ID and ensures entitlements are computed
// so that callers (e.g., API responses) receive a fully-populated license object
// including feature grants and scopes.
func (lm *LicenseManager) GetLicenseByID(ctx context.Context, licenseID string) (*License, error) {
	license, err := lm.storage.GetLicense(ctx, licenseID)
	if err != nil {
		return nil, err
	}
	// Compute entitlements if missing; don't fail the request if this errors.
	if err := lm.ensureLicenseEntitlements(ctx, license); err != nil {
		zlog.Warn("failed to compute entitlements", zlog.Err(err), zlog.String("operation", "get_license_by_id"), zlog.String("licenseID", license.ID))
	}
	return license, nil
}

func (lm *LicenseManager) ListLicenses(ctx context.Context) ([]*License, error) {
	return lm.storage.ListLicenses(ctx)
}

func (lm *LicenseManager) ListActivations(ctx context.Context, licenseID string) ([]*ActivationRecord, error) {
	return lm.storage.ListActivations(ctx, licenseID)
}

// DeleteDevice removes a device from a license by fingerprint
func (lm *LicenseManager) DeleteDevice(ctx context.Context, licenseID, fingerprint string) error {
	_, err := lm.mutateLicenseByID(ctx, licenseID, func(ctx context.Context, license *License) error {
		if license.Devices == nil {
			return fmt.Errorf("no devices found on this license")
		}
		if _, exists := license.Devices[fingerprint]; !exists {
			return fmt.Errorf("device not found")
		}
		delete(license.Devices, fingerprint)
		return nil
	})
	return err
}

// Offline Validation Token Management

// GenerateOfflineValidationToken issues a signed offline bundle for an
// activated device. The raw token is generated, hashed, and only the
// hash is stored and embedded in the bundle; the bundle (not a bare
// token) is the credential. Issuance fails closed when no offline
// signing key is available — it never silently returns an unsigned or
// empty bundle. The returned token record's Token field is the stored
// hash form, not a usable secret.
func (lm *LicenseManager) GenerateOfflineValidationToken(ctx context.Context, licenseKey, deviceFingerprint string, maxUses int, validityDays int) (*OfflineValidationToken, string, error) {
	if validityDays <= 0 || validityDays > 90 {
		return nil, "", fmt.Errorf("validity days must be between 1 and 90")
	}
	if maxUses <= 0 || maxUses > 10000 {
		return nil, "", fmt.Errorf("max uses must be between 1 and 10000")
	}
	licenseKey = normalizeLicenseKey(licenseKey)
	deviceFingerprint = strings.TrimSpace(deviceFingerprint)
	if deviceFingerprint == "" {
		return nil, "", fmt.Errorf("device fingerprint is required")
	}
	unlock := lm.lockLicenseKey(licenseKey)
	defer unlock()
	var issued *OfflineValidationToken
	var signedBundle string
	err := lm.withTx(ctx, func(ctx context.Context) error {
		license, err := lm.storage.GetLicenseByKey(ctx, licenseKey)
		if err != nil {
			return fmt.Errorf("license not found")
		}
		now := time.Now().UTC()
		if license.IsRevoked {
			return fmt.Errorf("license has been revoked")
		}
		if now.After(license.ExpiresAt) {
			return fmt.Errorf("license has expired")
		}
		device := license.Devices[deviceFingerprint]
		if device == nil {
			return fmt.Errorf("device not found in license")
		}
		if !deviceCanVerify(device) {
			return fmt.Errorf("device is %s and cannot receive offline bundles", deviceStatusExact(device))
		}
		if err := lm.ensureLicenseEntitlements(ctx, license); err != nil {
			return err
		}
		keyID, err := lm.activeOfflineSigningKeyID(ctx)
		if err != nil {
			return fmt.Errorf("offline signing key unavailable: %w", err)
		}
		if isOfflineSigningKeyRevoked(keyID) {
			return fmt.Errorf("offline signing key %q is revoked", keyID)
		}
		rawTokenBytes, err := lm.randomBytes(32)
		if err != nil {
			return fmt.Errorf("failed to generate token: %w", err)
		}
		rawToken := base64.RawURLEncoding.EncodeToString(rawTokenBytes)
		validUntil := now.AddDate(0, 0, validityDays)
		if validUntil.After(license.ExpiresAt) {
			validUntil = license.ExpiresAt
		}
		var entitlementsJSON json.RawMessage
		if license.Entitlements != nil {
			entitlementsJSON, err = json.Marshal(license.Entitlements)
			if err != nil {
				return err
			}
		} else if license.ProductID != "" {
			return fmt.Errorf("license entitlements unavailable for offline bundle")
		}
		payload := &licensingcrypto.OfflineBundlePayload{
			TokenHash:         licensingcrypto.HashOfflineToken(rawToken),
			LicenseID:         license.ID,
			LicenseKeyHash:    licensingcrypto.HashLicenseKey(license.LicenseKey),
			ClientID:          license.ClientID,
			DeviceFingerprint: deviceFingerprint,
			ProductID:         license.ProductID,
			PlanSlug:          license.PlanSlug,
			Entitlements:      entitlementsJSON,
			IssuedAt:          now.Format(time.RFC3339),
			NotBefore:         now.Format(time.RFC3339),
			ValidUntil:        validUntil.Format(time.RFC3339),
			MaxUses:           maxUses,
			SigningKeyID:      keyID,
		}
		bundle, err := licensingcrypto.MarshalAndSignOfflineBundle(payload, func(signingBytes []byte) ([]byte, error) {
			sig, signedWith, err := lm.signOfflinePayload(ctx, signingBytes)
			if err != nil {
				return nil, err
			}
			if signedWith != keyID {
				return nil, fmt.Errorf("offline signing key changed during issuance")
			}
			return sig, nil
		})
		if err != nil {
			return fmt.Errorf("failed to sign offline bundle: %w", err)
		}
		offlineToken := &OfflineValidationToken{
			Token:             storedOfflineTokenValue(rawToken),
			LicenseKey:        license.LicenseKey,
			ClientID:          license.ClientID,
			DeviceFingerprint: deviceFingerprint,
			ValidUntil:        validUntil,
			UsageCount:        0,
			MaxUses:           maxUses,
			IsRevoked:         false,
			CreatedAt:         now,
			SigningKeyID:      keyID,
		}
		if err := lm.storage.SaveOfflineValidationToken(ctx, offlineToken); err != nil {
			return fmt.Errorf("failed to save offline validation token: %w", err)
		}
		issued = offlineToken
		signedBundle = bundle
		zlog.Info("offline bundle issued", zlog.String("operation", "generate_offline_validation_token"), zlog.String("licenseID", license.ID), zlog.String("signingKeyID", keyID), zlog.Int("maxUses", maxUses))
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return issued, signedBundle, nil
}

// GetOfflineValidationToken retrieves a token record by raw token or
// stored hash form.
func (lm *LicenseManager) GetOfflineValidationToken(ctx context.Context, token string) (*OfflineValidationToken, error) {
	return lm.storage.GetOfflineValidationToken(ctx, normalizeStoredTokenArg(token))
}

// ValidateOfflineToken validates a signed offline bundle server-side
// and consumes one use atomically. Bare (unsigned) tokens are rejected:
// the bundle signature, device binding, validity window and max-uses
// are all enforced. The returned license is a sanitized copy (no
// devices, authorized users, email or license key).
func (lm *LicenseManager) ValidateOfflineToken(ctx context.Context, token string, deviceFingerprint string) (*License, *OfflineValidationToken, error) {
	token = strings.TrimSpace(token)
	deviceFingerprint = strings.TrimSpace(deviceFingerprint)
	if deviceFingerprint == "" {
		return nil, nil, fmt.Errorf("device fingerprint is required")
	}
	if !strings.HasPrefix(token, "{") {
		return nil, nil, fmt.Errorf("signed offline bundle required; bare tokens are not accepted")
	}
	raw, signature, payload, err := licensingcrypto.ParseSignedOfflineBundle(token)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid offline bundle: %w", err)
	}
	if payload.SigningKeyID == "" || isOfflineSigningKeyRevoked(payload.SigningKeyID) {
		return nil, nil, fmt.Errorf("offline bundle signing key is revoked or missing")
	}
	publicKey, err := lm.offlineSigningPublicKey(ctx, payload.SigningKeyID)
	if err != nil {
		return nil, nil, fmt.Errorf("offline bundle signing key unavailable")
	}
	if len(publicKey) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(publicKey), licensingcrypto.BundleSigningBytes(raw), signature) {
		return nil, nil, fmt.Errorf("invalid offline bundle signature")
	}
	now := time.Now().UTC()
	notBefore, err := time.Parse(time.RFC3339, payload.NotBefore)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid offline bundle not_before")
	}
	validUntil, err := time.Parse(time.RFC3339, payload.ValidUntil)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid offline bundle valid_until")
	}
	if now.Add(5 * time.Minute).Before(notBefore) {
		return nil, nil, fmt.Errorf("offline bundle is not valid yet")
	}
	if now.After(validUntil) {
		return nil, nil, fmt.Errorf("offline bundle has expired")
	}
	if payload.DeviceFingerprint != deviceFingerprint {
		return nil, nil, fmt.Errorf("device fingerprint does not match offline bundle")
	}
	if payload.MaxUses <= 0 {
		return nil, nil, fmt.Errorf("offline bundle has invalid max_uses")
	}
	storedToken := storedTokenValueFromHash(payload.TokenHash)
	unlock := lm.lockOfflineToken(storedToken)
	defer unlock()
	var resultLicense *License
	var resultToken *OfflineValidationToken
	err = lm.withTx(ctx, func(ctx context.Context) error {
		record, err := lm.storage.GetOfflineValidationToken(ctx, storedToken)
		if err != nil {
			return fmt.Errorf("offline bundle token not recognized")
		}
		if record.IsRevoked {
			return fmt.Errorf("offline validation token has been revoked")
		}
		if record.DeviceFingerprint != deviceFingerprint || record.MaxUses != payload.MaxUses ||
			record.SigningKeyID != payload.SigningKeyID || record.ValidUntil.Unix() != validUntil.Unix() {
			return fmt.Errorf("offline bundle does not match token record")
		}
		license, err := lm.storage.GetLicenseByKey(ctx, record.LicenseKey)
		if err != nil {
			return fmt.Errorf("license not found")
		}
		if license.ID != payload.LicenseID || licensingcrypto.HashLicenseKey(license.LicenseKey) != payload.LicenseKeyHash {
			return fmt.Errorf("offline bundle does not match license")
		}
		if license.IsRevoked {
			return fmt.Errorf("license has been revoked")
		}
		if now.After(license.ExpiresAt) {
			return fmt.Errorf("license has expired")
		}
		device := license.Devices[deviceFingerprint]
		if device == nil || !deviceCanVerify(device) {
			return fmt.Errorf("device is not trusted for this license")
		}
		if atomic, ok := lm.atomicStorage(); ok {
			if _, err := atomic.ConsumeOfflineTokenUse(ctx, storedToken, now); err != nil {
				return fmt.Errorf("offline validation token has exceeded maximum uses")
			}
			record, err = lm.storage.GetOfflineValidationToken(ctx, storedToken)
			if err != nil {
				return err
			}
		} else {
			if record.UsageCount >= record.MaxUses {
				return fmt.Errorf("offline validation token has exceeded maximum uses")
			}
			record.UsageCount++
			if err := lm.storage.UpdateOfflineValidationToken(ctx, record); err != nil {
				return err
			}
		}
		validationLog := &OfflineValidationLog{
			ID:                uuid.New().String(),
			Token:             storedToken,
			LicenseKey:        license.LicenseKey,
			ClientID:          license.ClientID,
			DeviceFingerprint: deviceFingerprint,
			ValidationTime:    now,
			Success:           true,
		}
		if err := lm.storage.SaveOfflineValidationLog(ctx, validationLog); err != nil {
			zlog.Warn("failed to log offline validation", zlog.Err(err), zlog.String("operation", "validate_offline_token"), zlog.String("licenseID", license.ID))
		}
		sanitized := *license
		sanitized.Devices = nil
		sanitized.AuthorizedUsers = nil
		sanitized.Email = ""
		sanitized.LicenseKey = ""
		resultLicense = &sanitized
		resultToken = record
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return resultLicense, resultToken, nil
}

// RevokeOfflineValidationToken revokes a token given the raw token or
// its stored hash form.
func (lm *LicenseManager) RevokeOfflineValidationToken(ctx context.Context, token string, revokedBy string, reason string) error {
	storedToken := normalizeStoredTokenArg(token)
	unlock := lm.lockOfflineToken(storedToken)
	defer unlock()
	return lm.withTx(ctx, func(ctx context.Context) error {
		record, err := lm.storage.GetOfflineValidationToken(ctx, storedToken)
		if err != nil {
			return fmt.Errorf("offline validation token not found")
		}
		if record.IsRevoked {
			return nil
		}
		record.IsRevoked = true
		record.RevokedAt = time.Now()
		record.RevokedBy = revokedBy
		record.RevokedReason = reason
		if err := lm.storage.UpdateOfflineValidationToken(ctx, record); err != nil {
			return fmt.Errorf("failed to revoke offline validation token: %w", err)
		}
		return nil
	})
}

// ListOfflineValidationTokens lists token records for a license. Token
// fields are stored hashes, not usable secrets.
func (lm *LicenseManager) ListOfflineValidationTokens(ctx context.Context, licenseKey string) ([]*OfflineValidationToken, error) {
	return lm.storage.FindOfflineValidationTokensByLicense(ctx, normalizeLicenseKey(licenseKey))
}

func (lm *LicenseManager) ListOfflineValidationTokensByClient(ctx context.Context, clientID string) ([]*OfflineValidationToken, error) {
	return lm.storage.FindOfflineValidationTokensByClient(ctx, clientID)
}

func (lm *LicenseManager) GetOfflineValidationLogs(ctx context.Context, token string) ([]*OfflineValidationLog, error) {
	return lm.storage.ListOfflineValidationLogs(ctx, normalizeStoredTokenArg(token))
}

func (lm *LicenseManager) GetOfflineValidationLogsByLicense(ctx context.Context, licenseKey string) ([]*OfflineValidationLog, error) {
	return lm.storage.FindOfflineValidationLogsByLicense(ctx, normalizeLicenseKey(licenseKey))
}

func (lm *LicenseManager) GetOfflineValidationLogsByClient(ctx context.Context, clientID string) ([]*OfflineValidationLog, error) {
	return lm.storage.FindOfflineValidationLogsByClient(ctx, clientID)
}
