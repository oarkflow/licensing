package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
	"github.com/oarkflow/licensing/pkg/device"
	licensingcore "github.com/oarkflow/licensing/pkg/licensing"
	"github.com/oarkflow/licensing/pkg/utils"
)

const (
	DefaultLicenseFile = ".license.dat"
	DefaultConfigDir   = ".licensing"
	DefaultServerURL   = "https://localhost:6601"
	EnvServerURL       = "LICENSE_CLIENT_SERVER"
)

const (
	headerSecureFlag  = "X-License-Secure"
	headerFingerprint = "X-Device-Fingerprint"
	headerLicenseKey  = "X-License-Key"
)

const (
	defaultAppName     = "LicensingClient"
	defaultAppVersion  = "0.0.1"
	defaultHTTPTimeout = 15 * time.Second
)

const checksumFileSuffix = ".chk"

const (
	checkModeNone    = "none"
	checkModeEachRun = "each_execution"
	checkModeMonthly = "monthly"
	checkModeYearly  = "yearly"
	checkModeCustom  = "custom"
)

const (
	backgroundRetryDelay = 5 * time.Minute
	defaultCustomWait    = 24 * time.Hour
)

var ErrServerUnavailable = errors.New("license server unavailable")

// Config controls how the licensing client persists data and contacts the server.
type Config struct {
	ConfigDir       string
	DefaultDir      string
	LicenseFile     string
	ServerURL       string
	AppName         string
	AppVersion      string
	ProductID       string // Product ID or slug to validate license against
	HTTPTimeout     time.Duration
	MaxOfflineGrace time.Duration // maximum cached use after last successful check
	CACertPath      string
	// TrustedSigningPublicKeysPEM is the server's RSA public key set, supplied by
	// the application independently of the downloaded or stored license.
	TrustedSigningPublicKeysPEM []string
	// RevokedSigningKeyIDs are server signing key IDs that must never be
	// trusted again, even if present in TrustedSigningPublicKeysPEM.
	RevokedSigningKeyIDs []string
	// AllowLegacyLicenseFormat accepts the pre-0.2.0 license format whose
	// encryption key was derivable from the public fingerprint+nonce.
	// Default false; enable only for migration, then re-activate.
	AllowLegacyLicenseFormat bool
	// MaxCheckInterval caps how long the client goes between server
	// checks regardless of server check mode (revocation latency bound).
	// Default 7 days.
	MaxCheckInterval time.Duration
	// AllowNoCheckMode honors a server "none" check mode. Default false:
	// "none" is treated as a 24h custom check.
	AllowNoCheckMode bool
	// RequireHardwareDeviceKey fails closed unless the device key is in
	// a TPM; auto provider downgrade is otherwise logged via Logger.
	RequireHardwareDeviceKey bool
	// Logger receives progress/downgrade messages. The library never
	// prints to stdout. Nil discards messages.
	Logger            func(format string, args ...interface{})
	AllowInsecureHTTP bool
	DeviceKeyFile     string
	DeviceKeyProvider string // auto, tpm, os, or software
	DeviceKeyName     string // stable OS keyring account/key label
	TPMDevice         string
}

// Client manages license activation and verification for Go applications.
type Client struct {
	config             Config
	configDir          string
	licensePath        string
	checksumPath       string
	productID          string
	publicKey          *rsa.PublicKey
	trustedSigningKeys [][]byte
	revokedSigningKeys map[string]bool
	httpClient         *http.Client
	sessionKey         []byte
	boundFingerprint   string
	boundLicenseKey    string
}

func (lc *Client) logf(format string, args ...interface{}) {
	if lc != nil && lc.config.Logger != nil {
		lc.config.Logger(format, args...)
	}
}

// ActivationRequest is sent to the licensing server.
type ActivationRequest struct {
	Email             string                     `json:"email"`
	ClientID          string                     `json:"client_id,omitempty"`
	LicenseKey        string                     `json:"license_key"`
	DeviceFingerprint string                     `json:"device_fingerprint"`
	ProductID         string                     `json:"product_id,omitempty"` // Product ID or slug to validate license against
	ReplacementToken  string                     `json:"replacement_token,omitempty"`
	DeviceProof       *licensingcore.DeviceProof `json:"device_proof,omitempty"`
}

// ActivationResponse is returned by the licensing server.
type ActivationResponse struct {
	Success          bool      `json:"success"`
	Message          string    `json:"message"`
	EncryptedLicense string    `json:"encrypted_license,omitempty"`
	Nonce            string    `json:"nonce,omitempty"`
	Signature        string    `json:"signature,omitempty"`
	PublicKey        string    `json:"public_key,omitempty"`
	ExpiresAt        time.Time `json:"expires_at,omitempty"`
}

type DeviceChallengeResponse struct {
	ChallengeID string    `json:"challenge_id"`
	Nonce       string    `json:"nonce"`
	Purpose     string    `json:"purpose"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// DeviceIdentity describes the stable local identity used for device proof.
// Fingerprint is derived from the registered device public key and is therefore
// stable as long as the device key persists. HardwareFingerprint is diagnostic
// only and is not trusted as proof of possession.
type DeviceIdentity struct {
	Fingerprint         string `json:"fingerprint"`
	KeyID               string `json:"key_id"`
	KeyProvider         string `json:"key_provider"`
	PublicKeyAlgorithm  string `json:"public_key_alg"`
	HardwareFingerprint string `json:"hardware_fingerprint,omitempty"`
	HardwareConfidence  string `json:"hardware_confidence,omitempty"`
	Platform            string `json:"platform,omitempty"`
	Label               string `json:"label,omitempty"`
	IsContainer         bool   `json:"is_container,omitempty"`
}

// StoredLicense is the encrypted payload persisted locally. Version 2
// stores the exact device-sealed envelope bytes; only the enrolled
// device key can decrypt them. EncryptedData/Nonce are the legacy v1
// fields, accepted only with Config.AllowLegacyLicenseFormat.
type StoredLicense struct {
	Version           int       `json:"version,omitempty"`
	Envelope          []byte    `json:"envelope,omitempty"`
	SigningKeyID      string    `json:"signing_key_id,omitempty"`
	Serial            uint64    `json:"serial,omitempty"`
	EncryptedData     []byte    `json:"encrypted_data,omitempty"`
	Nonce             []byte    `json:"nonce,omitempty"`
	Signature         []byte    `json:"signature"`
	PublicKey         []byte    `json:"public_key"`
	DeviceFingerprint string    `json:"device_fingerprint"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// LicenseData is the decrypted license information consumed by applications.
type LicenseData struct {
	ID                 string               `json:"id"`
	ClientID           string               `json:"client_id"`
	SubjectClientID    string               `json:"subject_client_id"`
	Email              string               `json:"email"`
	ProductID          string               `json:"product_id,omitempty"`
	PlanID             string               `json:"plan_id,omitempty"`
	PlanSlug           string               `json:"plan_slug"`
	Relationship       string               `json:"relationship"`
	GrantedBy          string               `json:"granted_by,omitempty"`
	LicenseKey         string               `json:"license_key"`
	IssuedAt           time.Time            `json:"issued_at"`
	ExpiresAt          time.Time            `json:"expires_at"`
	LastActivatedAt    time.Time            `json:"last_activated_at"`
	CurrentActivations int                  `json:"current_activations"`
	MaxDevices         int                  `json:"max_devices"`
	DeviceCount        int                  `json:"device_count"`
	IsRevoked          bool                 `json:"is_revoked"`
	RevokedAt          time.Time            `json:"revoked_at"`
	RevokeReason       string               `json:"revoke_reason"`
	Devices            []LicenseDevice      `json:"devices"`
	DeviceFingerprint  string               `json:"-"`
	CheckMode          string               `json:"check_mode"`
	CheckIntervalSecs  int64                `json:"check_interval_secs"`
	EnvelopeSerial     uint64               `json:"envelope_serial,omitempty"`
	SigningKeyID       string               `json:"signing_key_id,omitempty"`
	PayloadIssuedAt    time.Time            `json:"payload_issued_at,omitempty"`
	NextCheckAt        time.Time            `json:"next_check_at"`
	LastCheckAt        time.Time            `json:"last_check_at"`
	Entitlements       *LicenseEntitlements `json:"entitlements,omitempty"`

	// Trial-related fields
	IsTrial        bool      `json:"is_trial"`
	TrialStartedAt time.Time `json:"trial_started_at,omitempty"`
	TrialExpiresAt time.Time `json:"trial_expires_at,omitempty"`
}

// TrialStatus represents the current status of a trial license.
type TrialStatus int

const (
	// TrialStatusNotTrial indicates this is not a trial license.
	TrialStatusNotTrial TrialStatus = iota
	// TrialStatusActive indicates the trial is currently active.
	TrialStatusActive
	// TrialStatusExpired indicates the trial has expired.
	TrialStatusExpired
)

// TrialInfo contains information about the trial status and expiration.
type TrialInfo struct {
	Status          TrialStatus
	IsTrial         bool
	IsExpired       bool
	DaysRemaining   int
	ExpiresAt       time.Time
	Message         string
	SubscriptionURL string
}

// GetTrialInfo returns detailed information about the trial status.
func (ld *LicenseData) GetTrialInfo() TrialInfo {
	info := TrialInfo{
		IsTrial:   ld.IsTrial,
		ExpiresAt: ld.TrialExpiresAt,
	}

	if !ld.IsTrial {
		info.Status = TrialStatusNotTrial
		info.Message = "This is a licensed version."
		return info
	}

	now := time.Now()
	expiresAt := ld.TrialExpiresAt
	if expiresAt.IsZero() {
		expiresAt = ld.ExpiresAt
	}

	if now.After(expiresAt) {
		info.Status = TrialStatusExpired
		info.IsExpired = true
		info.DaysRemaining = 0
		info.Message = "Your trial has expired. Please subscribe to continue using the application."
		return info
	}

	remaining := expiresAt.Sub(now)
	info.DaysRemaining = int(remaining.Hours() / 24)
	info.Status = TrialStatusActive
	info.IsExpired = false

	if info.DaysRemaining <= 3 {
		info.Message = fmt.Sprintf("Your trial expires in %d day(s). Please subscribe to continue using the application.", info.DaysRemaining)
	} else {
		info.Message = fmt.Sprintf("Trial active: %d days remaining.", info.DaysRemaining)
	}

	return info
}

// IsTrialExpired returns true if this is a trial license that has expired.
func (ld *LicenseData) IsTrialExpired() bool {
	if !ld.IsTrial {
		return false
	}
	expiresAt := ld.TrialExpiresAt
	if expiresAt.IsZero() {
		expiresAt = ld.ExpiresAt
	}
	return time.Now().After(expiresAt)
}

// IsTrialActive returns true if this is an active (non-expired) trial license.
func (ld *LicenseData) IsTrialActive() bool {
	if !ld.IsTrial {
		return false
	}
	expiresAt := ld.TrialExpiresAt
	if expiresAt.IsZero() {
		expiresAt = ld.ExpiresAt
	}
	return time.Now().Before(expiresAt)
}

// TrialDaysRemaining returns the number of days remaining in the trial.
// Returns 0 if not a trial or if expired.
func (ld *LicenseData) TrialDaysRemaining() int {
	if !ld.IsTrial {
		return 0
	}
	expiresAt := ld.TrialExpiresAt
	if expiresAt.IsZero() {
		expiresAt = ld.ExpiresAt
	}
	remaining := time.Until(expiresAt)
	if remaining <= 0 {
		return 0
	}
	return int(remaining.Hours() / 24)
}

// ScopePermission defines the permission level for a scope.
type ScopePermission string

const (
	ScopePermissionAllow ScopePermission = "allow"
	ScopePermissionDeny  ScopePermission = "deny"
	ScopePermissionLimit ScopePermission = "limit"
)

// LicenseEntitlements contains all features and scopes granted by a license.
type LicenseEntitlements struct {
	ProductID   string                  `json:"product_id"`
	ProductSlug string                  `json:"product_slug"`
	PlanID      string                  `json:"plan_id"`
	PlanSlug    string                  `json:"plan_slug"`
	Features    map[string]FeatureGrant `json:"features"`
}

// FeatureGrant represents a feature enabled for a license.
type FeatureGrant struct {
	FeatureID   string                `json:"feature_id"`
	FeatureSlug string                `json:"feature_slug"`
	Type        string                `json:"type,omitempty"`
	Category    string                `json:"category,omitempty"`
	Enabled     bool                  `json:"enabled"`
	Metadata    map[string]string     `json:"metadata,omitempty"`
	Flags       map[string]bool       `json:"flags,omitempty"`
	Settings    map[string]string     `json:"settings,omitempty"`
	Limits      map[string]int        `json:"limits,omitempty"`
	Usage       map[string]UsageGrant `json:"usage,omitempty"`
	Scopes      map[string]ScopeGrant `json:"scopes,omitempty"`
}

// ScopeGrant represents a scope permission granted for a feature.
type ScopeGrant struct {
	ScopeID    string                 `json:"scope_id"`
	ScopeSlug  string                 `json:"scope_slug"`
	Permission ScopePermission        `json:"permission"`
	Limit      int                    `json:"limit,omitempty"`
	Metadata   map[string]interface{} `json:"metadata,omitempty"`
	Flags      map[string]bool        `json:"flags,omitempty"`
	Settings   map[string]string      `json:"settings,omitempty"`
	Limits     map[string]int         `json:"limits,omitempty"`
	Usage      map[string]UsageGrant  `json:"usage,omitempty"`
	// Restrictions express usage-limiting constraints evaluated by the client.
	// Optional and backward-compatible: absence preserves prior behavior.
	Restrictions []ScopeRestriction `json:"restrictions,omitempty"`
}

type UsageGrant struct {
	Limit         int               `json:"limit,omitempty"`
	WindowSeconds int               `json:"window_seconds,omitempty"`
	Current       int               `json:"current,omitempty"`
	ResetAt       time.Time         `json:"reset_at,omitempty"`
	Strategy      string            `json:"strategy,omitempty"`
	Metadata      map[string]string `json:"metadata,omitempty"`
}

// UsageRestrictionType enumerates supported restriction kinds.
type UsageRestrictionType string

const (
	UsageRestrictionStorage UsageRestrictionType = "storage"
	UsageRestrictionUser    UsageRestrictionType = "user"
	UsageRestrictionDevice  UsageRestrictionType = "device"
)

// ScopeRestriction describes a single usage restriction for a scope.
type ScopeRestriction struct {
	Type          UsageRestrictionType `json:"type"`
	Limit         int                  `json:"limit,omitempty"`
	WindowSeconds int                  `json:"window_seconds,omitempty"`
	Metadata      map[string]string    `json:"metadata,omitempty"`
}

// SubjectType identifies the subject the restriction applies to.
type SubjectType string

const (
	SubjectTypeStorage SubjectType = "storage"
	SubjectTypeUser    SubjectType = "user"
	SubjectTypeDevice  SubjectType = "device"
)

// UsageContext supplies context for performing restricted operations.
type UsageContext struct {
	SubjectType SubjectType
	SubjectID   string
	Amount      int // amount requested (1 means a single unit)
}

// CanPerformWithContext evaluates scope restrictions against a UsageContext.
// It returns allowed (bool), an effective limit (0 means unlimited), and an optional message.
func (ld *LicenseData) CanPerformWithContext(featureSlug, scopeSlug string, ctx UsageContext) (bool, int, string) {
	scope, ok := ld.GetScope(featureSlug, scopeSlug)
	if !ok {
		return false, 0, "scope not granted"
	}
	if scope.Permission == ScopePermissionDeny {
		return false, 0, "scope denied"
	}
	// Default limit from scope.Limit (if Permission == limit)
	effectiveLimit := scope.Limit
	// If there are no restrictions, fall back to simple limit check
	if len(scope.Restrictions) == 0 {
		if scope.Permission == ScopePermissionLimit && effectiveLimit > 0 && ctx.Amount > effectiveLimit {
			return false, effectiveLimit, "exceeds configured limit"
		}
		return true, effectiveLimit, ""
	}

	// Evaluate restrictions: if any restriction of the relevant type denies the request, deny.
	for _, r := range scope.Restrictions {
		switch r.Type {
		case UsageRestrictionStorage:
			if ctx.SubjectType == SubjectTypeStorage || ctx.SubjectType == "" {
				if r.Limit > 0 {
					if ctx.Amount == 0 {
						ctx.Amount = 1
					}
					if ctx.Amount > r.Limit {
						return false, r.Limit, "storage limit exceeded"
					}
					if effectiveLimit == 0 || r.Limit < effectiveLimit {
						effectiveLimit = r.Limit
					}
				}
			}
		case UsageRestrictionUser:
			if ctx.SubjectType == SubjectTypeUser {
				if r.Limit > 0 {
					if ctx.Amount == 0 {
						ctx.Amount = 1
					}
					if ctx.Amount > r.Limit {
						return false, r.Limit, "user limit exceeded"
					}
					if effectiveLimit == 0 || r.Limit < effectiveLimit {
						effectiveLimit = r.Limit
					}
				}
			}
		case UsageRestrictionDevice:
			if ctx.SubjectType == SubjectTypeDevice {
				if r.Limit > 0 {
					if ctx.Amount == 0 {
						ctx.Amount = 1
					}
					if ctx.Amount > r.Limit {
						return false, r.Limit, "device limit exceeded"
					}
					if effectiveLimit == 0 || r.Limit < effectiveLimit {
						effectiveLimit = r.Limit
					}
				}
			}
		}
	}

	return true, effectiveLimit, ""
}

// HasFeature checks if the license has access to a specific feature by slug.
func (ld *LicenseData) HasFeature(featureSlug string) bool {
	if ld.Entitlements == nil || ld.Entitlements.Features == nil {
		return false
	}
	feature, exists := ld.Entitlements.Features[featureSlug]
	return exists && feature.Enabled
}

// GetFeature returns the feature grant for a given feature slug.
func (ld *LicenseData) GetFeature(featureSlug string) (FeatureGrant, bool) {
	if ld.Entitlements == nil || ld.Entitlements.Features == nil {
		return FeatureGrant{}, false
	}
	feature, exists := ld.Entitlements.Features[featureSlug]
	return feature, exists && feature.Enabled
}

// HasScope checks if the license has access to a specific scope within a feature.
func (ld *LicenseData) HasScope(featureSlug, scopeSlug string) bool {
	feature, hasFeature := ld.GetFeature(featureSlug)
	if !hasFeature {
		return false
	}
	scope, exists := feature.Scopes[scopeSlug]
	return exists && (scope.Permission == ScopePermissionAllow || scope.Permission == ScopePermissionLimit)
}

// GetScope returns the scope grant for a given feature and scope slug.
func (ld *LicenseData) GetScope(featureSlug, scopeSlug string) (ScopeGrant, bool) {
	feature, hasFeature := ld.GetFeature(featureSlug)
	if !hasFeature {
		return ScopeGrant{}, false
	}
	scope, exists := feature.Scopes[scopeSlug]
	return scope, exists && (scope.Permission == ScopePermissionAllow || scope.Permission == ScopePermissionLimit)
}

// CanPerform checks if the license allows performing an operation (scope) on a feature.
// Returns true if the scope is allowed, along with any limit.
func (ld *LicenseData) CanPerform(featureSlug, scopeSlug string) (allowed bool, limit int) {
	scope, hasScope := ld.GetScope(featureSlug, scopeSlug)
	if !hasScope {
		return false, 0
	}
	if scope.Permission == ScopePermissionDeny {
		return false, 0
	}
	return true, scope.Limit
}

// LicenseDevice represents device metadata tied to a license.
type LicenseDevice struct {
	Fingerprint string    `json:"fingerprint"`
	ActivatedAt time.Time `json:"activated_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// CredentialsFile represents a JSON file containing license activation credentials.
type CredentialsFile struct {
	Email      string `json:"email"`
	ClientID   string `json:"client_id"`
	LicenseKey string `json:"license_key"`
}

// TrialRequest is sent to the licensing server to request a trial license.
type TrialRequest struct {
	Email             string                     `json:"email"`
	DeviceFingerprint string                     `json:"device_fingerprint"`
	ProductID         string                     `json:"product_id,omitempty"`
	PlanID            string                     `json:"plan_id,omitempty"`
	TrialDays         int                        `json:"trial_days,omitempty"`
	DeviceProof       *licensingcore.DeviceProof `json:"device_proof,omitempty"`
}

// TrialCheckRequest is sent to check if a device is eligible for trial.
type TrialCheckRequest struct {
	DeviceFingerprint string `json:"device_fingerprint"`
	ProductID         string `json:"product_id,omitempty"`
}

// TrialCheckResponse is returned when checking trial eligibility.
// Both the SDK shape (eligible/has_used_trial) and the server shape
// (eligible_for_trial/trial_used) are accepted.
type TrialCheckResponse struct {
	Eligible        bool      `json:"eligible"`
	HasUsedTrial    bool      `json:"has_used_trial"`
	TrialExpiresAt  time.Time `json:"trial_expires_at,omitempty"`
	Message         string    `json:"message"`
	SubscriptionURL string    `json:"subscription_url,omitempty"`
}

func (r *TrialCheckResponse) UnmarshalJSON(data []byte) error {
	var raw struct {
		Eligible         *bool     `json:"eligible"`
		EligibleForTrial *bool     `json:"eligible_for_trial"`
		HasUsedTrial     *bool     `json:"has_used_trial"`
		TrialUsed        *bool     `json:"trial_used"`
		TrialExpiresAt   time.Time `json:"trial_expires_at,omitempty"`
		Message          string    `json:"message"`
		SubscriptionURL  string    `json:"subscription_url,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw.Eligible != nil {
		r.Eligible = *raw.Eligible
	} else if raw.EligibleForTrial != nil {
		r.Eligible = *raw.EligibleForTrial
	}
	if raw.HasUsedTrial != nil {
		r.HasUsedTrial = *raw.HasUsedTrial
	} else if raw.TrialUsed != nil {
		r.HasUsedTrial = *raw.TrialUsed
	}
	r.TrialExpiresAt = raw.TrialExpiresAt
	r.Message = raw.Message
	r.SubscriptionURL = raw.SubscriptionURL
	return nil
}

// LoadCredentialsFile loads license activation credentials from a JSON file.
// The file should contain: {"email": "...", "client_id": "...", "license_key": "..."}
func LoadCredentialsFile(path string) (*CredentialsFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read credentials file: %w", err)
	}

	var creds CredentialsFile
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("failed to parse credentials file: %w", err)
	}

	if creds.Email == "" {
		return nil, errors.New("credentials file missing 'email' field")
	}
	if creds.ClientID == "" {
		return nil, errors.New("credentials file missing 'client_id' field")
	}
	if creds.LicenseKey == "" {
		return nil, errors.New("credentials file missing 'license_key' field")
	}

	return &creds, nil
}

// New constructs a licensing client using the provided configuration.
func New(cfg Config) (*Client, error) {
	normalized, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}

	httpClient, err := buildHTTPClient(normalized)
	if err != nil {
		return nil, err
	}

	trustedKeys, err := parseTrustedSigningKeys(normalized.TrustedSigningPublicKeysPEM)
	if err != nil {
		return nil, err
	}
	revoked := make(map[string]bool)
	for _, id := range normalized.RevokedSigningKeyIDs {
		if id = strings.TrimSpace(id); id != "" {
			revoked[id] = true
		}
	}
	client := &Client{
		config:             normalized,
		configDir:          normalized.ConfigDir,
		licensePath:        filepath.Join(normalized.ConfigDir, normalized.LicenseFile),
		checksumPath:       filepath.Join(normalized.ConfigDir, normalized.LicenseFile+checksumFileSuffix),
		productID:          strings.TrimSpace(normalized.ProductID),
		httpClient:         httpClient,
		trustedSigningKeys: trustedKeys,
		revokedSigningKeys: revoked,
	}

	return client, nil
}

func normalizeConfig(cfg Config) (Config, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return Config{}, fmt.Errorf("failed to get home directory: %w", err)
	}

	cfg.ConfigDir = strings.TrimSpace(cfg.ConfigDir)
	if cfg.ConfigDir == "" {
		if device.IsRunningInContainer() {
			cfg.ConfigDir = containerPersistentConfigDir()
		}
		if cfg.ConfigDir == "" {
			cfg.ConfigDir = DefaultConfigDir
		}
	}
	if !filepath.IsAbs(cfg.ConfigDir) {
		cfg.ConfigDir = filepath.Join(homeDir, cfg.ConfigDir)
	}
	if err := os.MkdirAll(cfg.ConfigDir, 0o700); err != nil {
		return Config{}, fmt.Errorf("failed to create config directory: %w", err)
	}

	cfg.LicenseFile = strings.TrimSpace(cfg.LicenseFile)
	if cfg.LicenseFile == "" {
		cfg.LicenseFile = DefaultLicenseFile
	}

	serverURL := strings.TrimSpace(cfg.ServerURL)
	if serverURL == "" {
		serverURL = DefaultServerURL
	}
	parsedURL, err := url.Parse(serverURL)
	if err != nil {
		return Config{}, fmt.Errorf("invalid server URL: %w", err)
	}
	if parsedURL.Scheme == "" {
		parsedURL.Scheme = "https"
	}
	if parsedURL.Host == "" {
		return Config{}, fmt.Errorf("server URL must include host")
	}
	scheme := strings.ToLower(parsedURL.Scheme)
	if scheme != "https" && scheme != "http" {
		return Config{}, fmt.Errorf("unsupported server URL scheme: %s", scheme)
	}
	if scheme == "http" && !cfg.AllowInsecureHTTP {
		return Config{}, fmt.Errorf("http endpoints are disabled; rerun with --allow-insecure-http for development")
	}
	cfg.ServerURL = strings.TrimRight(parsedURL.String(), "/")

	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = defaultHTTPTimeout
	}
	if cfg.MaxOfflineGrace <= 0 {
		cfg.MaxOfflineGrace = 24 * time.Hour
	}
	if cfg.MaxOfflineGrace > 30*24*time.Hour {
		cfg.MaxOfflineGrace = 30 * 24 * time.Hour
	}
	if cfg.MaxCheckInterval <= 0 {
		cfg.MaxCheckInterval = 7 * 24 * time.Hour
	}
	if cfg.MaxCheckInterval < 5*time.Minute {
		cfg.MaxCheckInterval = 5 * time.Minute
	}
	if cfg.MaxCheckInterval > 30*24*time.Hour {
		cfg.MaxCheckInterval = 30 * 24 * time.Hour
	}

	if strings.TrimSpace(cfg.AppName) == "" {
		cfg.AppName = defaultAppName
	}
	if strings.TrimSpace(cfg.AppVersion) == "" {
		cfg.AppVersion = defaultAppVersion
	}
	if strings.TrimSpace(cfg.CACertPath) != "" {
		if _, err := os.Stat(cfg.CACertPath); err != nil {
			return Config{}, fmt.Errorf("failed to access CA certificate: %w", err)
		}
	}
	cfg.DeviceKeyFile = strings.TrimSpace(cfg.DeviceKeyFile)
	if cfg.DeviceKeyFile != "" && !filepath.IsAbs(cfg.DeviceKeyFile) {
		cfg.DeviceKeyFile = filepath.Join(cfg.ConfigDir, cfg.DeviceKeyFile)
	}
	cfg.DeviceKeyProvider = strings.ToLower(strings.TrimSpace(cfg.DeviceKeyProvider))
	cfg.DeviceKeyName = strings.TrimSpace(cfg.DeviceKeyName)
	cfg.TPMDevice = strings.TrimSpace(cfg.TPMDevice)

	return cfg, nil
}

func buildHTTPClient(cfg Config) (*http.Client, error) {
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	var transport *http.Transport
	if ok {
		transport = baseTransport.Clone()
	} else {
		transport = &http.Transport{}
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(cfg.CACertPath) != "" {
		caBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("failed to parse CA certificate")
		}
		tlsConfig.RootCAs = pool
	}
	transport.TLSClientConfig = tlsConfig
	return &http.Client{
		Timeout:   cfg.HTTPTimeout,
		Transport: transport,
	}, nil
}

func normalizeLicenseKey(key string) string {
	cleaned := strings.ToUpper(strings.TrimSpace(key))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	return cleaned
}

func (lc *Client) baseURL() string {
	if lc.config.ServerURL != "" {
		return lc.config.ServerURL
	}
	return DefaultServerURL
}

func (lc *Client) apiURL(path string) string {
	base := lc.baseURL()
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return base + path
}

// ServerURL exposes the configured licensing server endpoint.
func (lc *Client) ServerURL() string {
	return lc.baseURL()
}

func (lc *Client) userAgent() string {
	return fmt.Sprintf("%s/%s", lc.config.AppName, lc.config.AppVersion)
}

func (lc *Client) requestDeviceChallenge(ctx context.Context, purpose string) (*DeviceChallengeResponse, error) {
	body, err := json.Marshal(map[string]string{"purpose": purpose})
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, lc.apiURL("/api/device/challenge"), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("failed to build device challenge request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", lc.userAgent())
	resp, err := lc.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrServerUnavailable, err)
	}
	defer resp.Body.Close()
	plaintext, err := lc.readSecureResponse(resp)
	if err != nil {
		return nil, err
	}
	var challenge DeviceChallengeResponse
	if err := json.Unmarshal(plaintext, &challenge); err != nil {
		return nil, fmt.Errorf("failed to decode device challenge: %w", err)
	}
	if challenge.ChallengeID == "" || challenge.Nonce == "" {
		return nil, fmt.Errorf("device challenge missing cryptographic material")
	}
	return &challenge, nil
}

// IsActivated reports only whether a license file exists locally; it
// does not validate it. Call Verify for a validity decision.
func (lc *Client) IsActivated() bool {
	_, err := os.Stat(lc.licensePath)
	return err == nil
}

// Activate runs the device enrollment flow with the licensing server.
func (lc *Client) Activate(email, clientID, licenseKey string) error {
	return lc.ActivateWithReplacementToken(email, clientID, licenseKey, "")
}

// ActivateWithReplacementToken enrolls this device using an admin-issued one-time
// replacement token. Passing an empty token behaves like Activate.
func (lc *Client) ActivateWithReplacementToken(email, clientID, licenseKey, replacementToken string) error {
	lc.logf("starting license activation")
	email = strings.TrimSpace(email)
	clientID = strings.TrimSpace(clientID)
	licenseKey = strings.TrimSpace(licenseKey)
	replacementToken = strings.TrimSpace(replacementToken)
	if clientID == "" {
		return fmt.Errorf("client ID is required for activation")
	}

	keyProvider, err := newDeviceKeyProvider(lc.config)
	if err != nil {
		return fmt.Errorf("failed to prepare device key: %w", err)
	}
	defer closeDeviceKeyProvider(keyProvider)
	fingerprint := deviceFingerprintFromProvider(keyProvider)
	lc.logf("device id %s", truncateFingerprint(fingerprint))

	activationReq := ActivationRequest{
		Email:             email,
		ClientID:          clientID,
		LicenseKey:        licenseKey,
		DeviceFingerprint: fingerprint,
		ProductID:         lc.productID,
		ReplacementToken:  replacementToken,
	}
	challenge, err := lc.requestDeviceChallenge(context.Background(), licensingcore.DeviceProofPurposeActivate)
	if err != nil {
		return fmt.Errorf("failed to obtain device proof challenge: %w", err)
	}
	proof, err := buildDeviceProof(context.Background(), keyProvider, challenge, licensingcore.DeviceProofPurposeActivate, activationReq)
	if err != nil {
		return fmt.Errorf("failed to build device proof: %w", err)
	}
	activationReq.DeviceProof = proof

	reqBody, err := json.Marshal(activationReq)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}
	requestBody, encrypted, err := lc.encryptPayload(fingerprint, licenseKey, reqBody)
	if err != nil {
		return fmt.Errorf("failed to encrypt activation payload: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, lc.apiURL("/api/activate"), bytes.NewBuffer(requestBody))
	if err != nil {
		return fmt.Errorf("failed to build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", lc.userAgent())
	req.Header.Set("X-App-Version", lc.config.AppVersion)
	req.Header.Set(headerFingerprint, fingerprint)
	req.Header.Set(headerLicenseKey, normalizeLicenseKey(licenseKey))
	if encrypted {
		req.Header.Set(headerSecureFlag, "1")
	}
	resp, err := lc.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to contact license server: %w", err)
	}
	defer resp.Body.Close()

	plaintext, err := lc.readSecureResponse(resp)
	if err != nil {
		return err
	}

	var activationResp ActivationResponse
	if err := json.Unmarshal(plaintext, &activationResp); err != nil {
		return fmt.Errorf("failed to decode response: %w", err)
	}

	if !activationResp.Success {
		return fmt.Errorf("activation failed: %s", activationResp.Message)
	}
	if activationResp.EncryptedLicense == "" || activationResp.Signature == "" || activationResp.PublicKey == "" {
		return fmt.Errorf("activation payload missing cryptographic material")
	}
	storedLicense, err := lc.buildStoredLicenseFromResponse(&activationResp, fingerprint)
	if err != nil {
		return err
	}
	licenseData, err := lc.decryptLicense(storedLicense)
	if err != nil {
		return err
	}
	if err := lc.writeLicenseFile(storedLicense, licenseData); err != nil {
		return err
	}
	lc.logf("license saved to %s", lc.licensePath)
	return nil
}

// writeLicenseFile persists the stored license and its authenticated
// anti-rollback state. State is written for the exact file bytes; a
// failure leaves the previous license/state pair untouched where
// possible.
func (lc *Client) writeLicenseFile(stored *StoredLicense, data *LicenseData) error {
	if stored == nil || data == nil {
		return fmt.Errorf("license payload missing")
	}
	licenseJSON, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("failed to marshal stored license: %w", err)
	}
	provider, err := newDeviceKeyProvider(lc.config)
	if err != nil {
		return fmt.Errorf("failed to prepare device key: %w", err)
	}
	defer closeDeviceKeyProvider(provider)
	tmpPath := lc.licensePath + ".tmp"
	if err := os.WriteFile(tmpPath, licenseJSON, 0o600); err != nil {
		return fmt.Errorf("failed to write license: %w", err)
	}
	if err := lc.persistLicenseState(provider, stored, data, licenseJSON); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to secure license state: %w", err)
	}
	if err := os.Rename(tmpPath, lc.licensePath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to finalize license: %w", err)
	}
	return nil
}

func (lc *Client) encryptPayload(fingerprint, licenseKey string, plaintext []byte) ([]byte, bool, error) {
	if lc.canUseSessionKey(fingerprint, licenseKey) {
		envelope, err := utils.EncryptEnvelope(lc.sessionKey, plaintext)
		if err != nil {
			return nil, false, err
		}
		payload, err := json.Marshal(envelope)
		if err != nil {
			return nil, false, err
		}
		return payload, true, nil
	}
	return plaintext, false, nil
}

func (lc *Client) decryptPayload(ciphertext []byte) ([]byte, error) {
	if len(lc.sessionKey) != 32 {
		return nil, fmt.Errorf("secure payload received before session key available")
	}
	var envelope utils.SecureEnvelope
	if err := json.Unmarshal(ciphertext, &envelope); err != nil {
		return nil, fmt.Errorf("failed to parse secure envelope: %w", err)
	}
	return utils.DecryptEnvelope(lc.sessionKey, &envelope)
}

func (lc *Client) canUseSessionKey(fingerprint, licenseKey string) bool {
	if len(lc.sessionKey) != 32 {
		return false
	}
	if fingerprint == "" || lc.boundFingerprint != fingerprint {
		return false
	}
	return lc.boundLicenseKey != "" && lc.boundLicenseKey == normalizeLicenseKey(licenseKey)
}

func (lc *Client) bindSessionKey(sessionKey []byte, fingerprint, licenseKey string) {
	if len(sessionKey) != 32 {
		return
	}
	lc.sessionKey = append([]byte(nil), sessionKey...)
	lc.boundFingerprint = fingerprint
	lc.boundLicenseKey = normalizeLicenseKey(licenseKey)
}

func (lc *Client) readSecureResponse(resp *http.Response) ([]byte, error) {
	if resp == nil {
		return nil, fmt.Errorf("response missing")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("failed to read server response: %w", err)
	}
	secure := strings.EqualFold(resp.Header.Get(headerSecureFlag), "1")
	plaintext := body
	if secure {
		var decryptErr error
		plaintext, decryptErr = lc.decryptPayload(body)
		if decryptErr != nil {
			if resp.StatusCode >= http.StatusOK && resp.StatusCode < 300 {
				return nil, fmt.Errorf("failed to decrypt server payload: %w", decryptErr)
			}
			return nil, fmt.Errorf("license server responded %s: %s", resp.Status, strings.TrimSpace(string(body)))
		}
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= 300 {
		var errPayload map[string]string
		if err := json.Unmarshal(plaintext, &errPayload); err == nil {
			if msg := strings.TrimSpace(errPayload["error"]); msg != "" {
				return nil, fmt.Errorf("license server responded %s: %s", resp.Status, msg)
			}
		}
		return nil, fmt.Errorf("license server responded %s: %s", resp.Status, strings.TrimSpace(string(plaintext)))
	}
	return plaintext, nil
}

// buildStoredLicenseFromResponse verifies the server signature over
// the exact envelope bytes against a pinned trusted key before the
// license is stored. Self-signed/forged licenses are rejected. Legacy
// v1 responses are rejected unless AllowLegacyLicenseFormat is set.
func (lc *Client) buildStoredLicenseFromResponse(resp *ActivationResponse, fingerprint string) (*StoredLicense, error) {
	if resp == nil {
		return nil, fmt.Errorf("activation response missing")
	}
	if strings.TrimSpace(resp.EncryptedLicense) == "" || strings.TrimSpace(resp.Signature) == "" || strings.TrimSpace(resp.PublicKey) == "" {
		return nil, fmt.Errorf("activation payload missing cryptographic material")
	}
	envelopeRaw, err := hex.DecodeString(strings.TrimSpace(resp.EncryptedLicense))
	if err != nil {
		return nil, fmt.Errorf("failed to decode encrypted license: %w", err)
	}
	signature, err := hex.DecodeString(strings.TrimSpace(resp.Signature))
	if err != nil {
		return nil, fmt.Errorf("failed to decode signature: %w", err)
	}
	_, publicKeyDER, err := licensingcrypto.ParseRSAPublicKeyPEM(resp.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	if err := lc.requireTrustedSigningKey(publicKeyDER); err != nil {
		return nil, err
	}
	publicKey, err := parseRSAPublicDER(publicKeyDER)
	if err != nil {
		return nil, err
	}
	if envelope, parseErr := licensingcrypto.ParseDeviceEnvelope(envelopeRaw); parseErr == nil {
		if envelope.Fingerprint != strings.TrimSpace(fingerprint) {
			return nil, fmt.Errorf("license envelope fingerprint mismatch")
		}
		keyID := licensingcrypto.SigningKeyIDFromDER(publicKeyDER)
		if envelope.SigningKeyID != keyID {
			return nil, fmt.Errorf("license envelope signing key mismatch")
		}
		if lc.isSigningKeyRevoked(envelope.SigningKeyID) {
			return nil, fmt.Errorf("license signing key is revoked")
		}
		digest := licensingcrypto.LicenseEnvelopeDigest(envelopeRaw, fingerprint)
		if err := rsa.VerifyPSS(publicKey, crypto.SHA256, digest, signature, nil); err != nil {
			return nil, fmt.Errorf("signature verification failed: %w", err)
		}
		lc.publicKey = publicKey
		return &StoredLicense{
			Version:           2,
			Envelope:          envelopeRaw,
			SigningKeyID:      envelope.SigningKeyID,
			Serial:            envelope.Serial,
			Signature:         signature,
			PublicKey:         publicKeyDER,
			DeviceFingerprint: fingerprint,
			ExpiresAt:         resp.ExpiresAt,
		}, nil
	}
	// Not a v2 envelope: legacy v1 format.
	if !lc.config.AllowLegacyLicenseFormat {
		return nil, fmt.Errorf("legacy license format rejected; re-activate against a 0.2.0 server (or set AllowLegacyLicenseFormat for migration)")
	}
	lc.logf("warning: accepting legacy v1 license format; re-activate to upgrade")
	nonce, err := hex.DecodeString(strings.TrimSpace(resp.Nonce))
	if err != nil || len(nonce) == 0 {
		return nil, fmt.Errorf("legacy activation payload missing nonce")
	}
	combined := append(append([]byte(nil), envelopeRaw...), []byte(strings.TrimSpace(fingerprint))...)
	combinedHash := sha256.Sum256(combined)
	if err := rsa.VerifyPSS(publicKey, crypto.SHA256, combinedHash[:], signature, nil); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}
	lc.publicKey = publicKey
	return &StoredLicense{
		Version:           1,
		EncryptedData:     envelopeRaw,
		Nonce:             nonce,
		Signature:         signature,
		PublicKey:         publicKeyDER,
		DeviceFingerprint: fingerprint,
		ExpiresAt:         resp.ExpiresAt,
	}, nil
}

func (lc *Client) loadStoredLicense(raw []byte) (*StoredLicense, error) {
	var stored StoredLicense
	if err := json.Unmarshal(raw, &stored); err != nil {
		return nil, fmt.Errorf("failed to parse license file: %w", err)
	}
	if err := lc.validateStoredLicenseSignature(&stored); err != nil {
		return nil, err
	}
	return &stored, nil
}

func (lc *Client) validateStoredLicenseSignature(stored *StoredLicense) error {
	if stored == nil {
		return fmt.Errorf("stored license missing")
	}
	if err := lc.requireTrustedSigningKey(stored.PublicKey); err != nil {
		return err
	}
	publicKey, err := parseRSAPublicDER(stored.PublicKey)
	if err != nil {
		return err
	}
	lc.publicKey = publicKey
	if len(stored.Envelope) > 0 {
		envelope, err := licensingcrypto.ParseDeviceEnvelope(stored.Envelope)
		if err != nil {
			return fmt.Errorf("stored license envelope invalid: %w", err)
		}
		if envelope.Fingerprint != stored.DeviceFingerprint {
			return fmt.Errorf("stored license fingerprint mismatch - license may be tampered")
		}
		if envelope.SigningKeyID != stored.SigningKeyID || envelope.Serial != stored.Serial {
			return fmt.Errorf("stored license metadata mismatch - license may be tampered")
		}
		if envelope.SigningKeyID != licensingcrypto.SigningKeyIDFromDER(stored.PublicKey) {
			return fmt.Errorf("stored license signing key mismatch")
		}
		digest := licensingcrypto.LicenseEnvelopeDigest(stored.Envelope, stored.DeviceFingerprint)
		if err := rsa.VerifyPSS(publicKey, crypto.SHA256, digest, stored.Signature, nil); err != nil {
			return fmt.Errorf("signature verification failed - license may be tampered: %w", err)
		}
		return nil
	}
	if !lc.config.AllowLegacyLicenseFormat {
		return fmt.Errorf("legacy license format rejected; re-activate against a 0.2.0 server (or set AllowLegacyLicenseFormat for migration)")
	}
	combined := append(append([]byte(nil), stored.EncryptedData...), []byte(strings.TrimSpace(stored.DeviceFingerprint))...)
	combinedHash := sha256.Sum256(combined)
	if err := rsa.VerifyPSS(publicKey, crypto.SHA256, combinedHash[:], stored.Signature, nil); err != nil {
		return fmt.Errorf("signature verification failed - license may be tampered: %w", err)
	}
	return nil
}

func (lc *Client) refreshLicenseFromServer(ctx context.Context, stored *StoredLicense, cached *LicenseData) (*StoredLicense, *LicenseData, error) {
	if stored == nil {
		return nil, nil, fmt.Errorf("stored license missing")
	}
	var (
		licenseData *LicenseData
		err         error
	)
	if cached != nil {
		licenseData = cached
	} else {
		licenseData, err = lc.decryptLicense(stored)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decrypt license for server verification: %w", err)
		}
	}
	verificationReq := ActivationRequest{
		Email:             licenseData.Email,
		LicenseKey:        licenseData.LicenseKey,
		DeviceFingerprint: stored.DeviceFingerprint,
		ClientID:          strings.TrimSpace(licenseData.ClientID),
		ProductID:         lc.productID,
	}
	keyProvider, err := newDeviceKeyProvider(lc.config)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to prepare device key: %w", err)
	}
	defer closeDeviceKeyProvider(keyProvider)
	challenge, err := lc.requestDeviceChallenge(ctx, licensingcore.DeviceProofPurposeVerify)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to obtain device proof challenge: %w", err)
	}
	proof, err := buildDeviceProof(ctx, keyProvider, challenge, licensingcore.DeviceProofPurposeVerify, verificationReq)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build device proof: %w", err)
	}
	verificationReq.DeviceProof = proof
	body, err := json.Marshal(verificationReq)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal verification request: %w", err)
	}
	secureBody, encrypted, err := lc.encryptPayload(stored.DeviceFingerprint, verificationReq.LicenseKey, body)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encrypt verification payload: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, lc.apiURL("/api/verify"), bytes.NewBuffer(secureBody))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build verification request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", lc.userAgent())
	req.Header.Set("X-App-Version", lc.config.AppVersion)
	req.Header.Set(headerFingerprint, stored.DeviceFingerprint)
	req.Header.Set(headerLicenseKey, normalizeLicenseKey(verificationReq.LicenseKey))
	if encrypted {
		req.Header.Set(headerSecureFlag, "1")
	}
	resp, err := lc.httpClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrServerUnavailable, err)
	}
	defer resp.Body.Close()
	plaintext, err := lc.readSecureResponse(resp)
	if err != nil {
		return nil, nil, err
	}
	var verificationResp ActivationResponse
	if err := json.Unmarshal(plaintext, &verificationResp); err != nil {
		return nil, nil, fmt.Errorf("failed to decode verification response: %w", err)
	}
	if !verificationResp.Success {
		message := verificationResp.Message
		if message == "" {
			message = "license verification failed"
		}
		return nil, nil, fmt.Errorf("server rejected license verification: %s", message)
	}
	updated, err := lc.buildStoredLicenseFromResponse(&verificationResp, stored.DeviceFingerprint)
	if err != nil {
		return nil, nil, err
	}
	freshData, err := lc.decryptLicense(updated)
	if err != nil {
		return nil, nil, err
	}
	if freshData.ExpiresAt.IsZero() || !updated.ExpiresAt.Equal(freshData.ExpiresAt) {
		return nil, nil, fmt.Errorf("refreshed license expiry does not match signed license expiry")
	}
	if lc.productID != "" && freshData.ProductID != lc.productID {
		return nil, nil, fmt.Errorf("refreshed license product does not match configured product")
	}
	if updated.Serial < stored.Serial {
		return nil, nil, fmt.Errorf("refreshed license serial rollback rejected")
	}
	lc.logf("license refreshed from server")
	if err := lc.writeLicenseFile(updated, freshData); err != nil {
		return nil, nil, err
	}
	return updated, freshData, nil
}

func normalizeClientCheckMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case checkModeNone:
		return checkModeNone
	case checkModeMonthly:
		return checkModeMonthly
	case checkModeYearly:
		return checkModeYearly
	case checkModeCustom:
		return checkModeCustom
	default:
		return checkModeEachRun
	}
}

// enforceRemoteSchedule decides whether a server check is due. Server
// check modes are capped by MaxCheckInterval so revocation latency is
// bounded even for yearly/none policies (none is honored only with
// AllowNoCheckMode). When the server is unavailable, cached use is
// allowed only within MaxOfflineGrace of the last successful check,
// measured against effective (watermark) time. Server rejection
// always fails closed.
func (lc *Client) enforceRemoteSchedule(ctx context.Context, stored *StoredLicense, license *LicenseData, effectiveNow time.Time) (*LicenseData, error) {
	if license == nil {
		return nil, fmt.Errorf("license payload missing")
	}
	mode := normalizeClientCheckMode(license.CheckMode)
	if mode == checkModeNone && lc.config.AllowNoCheckMode {
		return license, nil
	}
	lastCheck := license.LastCheckAt
	if lastCheck.IsZero() || license.LastActivatedAt.After(lastCheck) {
		lastCheck = license.LastActivatedAt
	}
	due := false
	switch {
	case mode == checkModeEachRun:
		due = true
	case lastCheck.IsZero():
		due = true
	case !effectiveNow.Before(lastCheck.Add(lc.config.MaxCheckInterval)):
		due = true
	case !license.NextCheckAt.IsZero() && !effectiveNow.Before(license.NextCheckAt):
		due = true
	case license.NextCheckAt.IsZero() && mode != checkModeCustom:
		// Monthly/yearly with no next-check must not mean "never".
		due = !effectiveNow.Before(lastCheck.Add(lc.config.MaxCheckInterval))
	}
	if !due {
		return license, nil
	}
	_, refreshed, err := lc.refreshLicenseFromServer(ctx, stored, license)
	if err != nil {
		if errors.Is(err, ErrServerUnavailable) {
			if lastCheck.IsZero() || effectiveNow.Sub(lastCheck) > lc.config.MaxOfflineGrace {
				return nil, fmt.Errorf("online license check required after offline grace period: %w", err)
			}
			lc.logf("license server unavailable; continuing with cached license within offline grace")
			return license, nil
		}
		return nil, err
	}
	return refreshed, nil
}

func (lc *Client) ensureLicenseFileSecure(info os.FileInfo) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("license file %s has insecure permissions (%#o) - run 'chmod 600'", lc.licensePath, info.Mode().Perm())
	}
	return nil
}

// Verify loads, decrypts, and validates the stored license file,
// enforcing signature, device binding, authenticated anti-rollback
// state (serial + clock watermark), expiry/revocation against
// effective time, and the capped server-check schedule.
func (lc *Client) Verify() (*LicenseData, error) {
	info, err := os.Stat(lc.licensePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("license not found - please activate first")
		}
		return nil, fmt.Errorf("failed to stat license file: %w", err)
	}
	if err := lc.ensureLicenseFileSecure(info); err != nil {
		return nil, err
	}
	licenseJSON, err := os.ReadFile(lc.licensePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read license file: %w", err)
	}
	storedLicense, err := lc.loadStoredLicense(licenseJSON)
	if err != nil {
		return nil, err
	}
	provider, err := newDeviceKeyProvider(lc.config)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare device key: %w", err)
	}
	defer closeDeviceKeyProvider(provider)
	currentFingerprint := deviceFingerprintFromProvider(provider)
	if storedLicense.DeviceFingerprint != currentFingerprint {
		return nil, fmt.Errorf("device fingerprint mismatch - license is tied to different device")
	}
	effectiveNow, _, err := lc.verifyLicenseState(provider, storedLicense, licenseJSON)
	if err != nil {
		if errors.Is(err, errChecksumMissing) {
			// Missing state is recoverable only by a fresh server-issued
			// license (device-proof refresh); never by local acceptance.
			lc.logf("license state missing; revalidating with server")
			recovered, recoveredData, recErr := lc.refreshLicenseFromServer(context.Background(), storedLicense, nil)
			if recErr != nil {
				return nil, recErr
			}
			storedLicense = recovered
			licenseJSON, err = os.ReadFile(lc.licensePath)
			if err != nil {
				return nil, fmt.Errorf("failed to read refreshed license file: %w", err)
			}
			effectiveNow, _, err = lc.verifyLicenseState(provider, storedLicense, licenseJSON)
			if err != nil {
				return nil, err
			}
			_ = recoveredData
		} else {
			return nil, err
		}
	}
	licenseData, err := lc.decryptLicense(storedLicense)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt license: %w", err)
	}
	if licenseData.ExpiresAt.IsZero() || !storedLicense.ExpiresAt.Equal(licenseData.ExpiresAt) {
		return nil, fmt.Errorf("stored license expiry does not match signed license expiry")
	}
	if lc.productID != "" && licenseData.ProductID != lc.productID {
		return nil, fmt.Errorf("license product does not match configured product")
	}
	licenseData, err = lc.enforceRemoteSchedule(context.Background(), storedLicense, licenseData, effectiveNow)
	if err != nil {
		return nil, err
	}
	// Recompute effective time after a possible refresh.
	if refreshedJSON, readErr := os.ReadFile(lc.licensePath); readErr == nil {
		if refreshedStored, loadErr := lc.loadStoredLicense(refreshedJSON); loadErr == nil {
			if eff, _, stateErr := lc.verifyLicenseState(provider, refreshedStored, refreshedJSON); stateErr == nil && eff.After(effectiveNow) {
				effectiveNow = eff
			}
			storedLicense = refreshedStored
			licenseJSON = refreshedJSON
		}
	}
	if !effectiveNow.Before(licenseData.ExpiresAt) {
		return nil, fmt.Errorf("license expired on %s", licenseData.ExpiresAt.Format("2006-01-02"))
	}
	if licenseData.IsRevoked {
		reason := licenseData.RevokeReason
		if reason == "" {
			reason = "no reason provided"
		}
		return nil, fmt.Errorf("license revoked: %s", reason)
	}
	// Advance the watermark on successful verification.
	_ = lc.persistLicenseState(provider, storedLicense, licenseData, licenseJSON)
	return licenseData, nil
}

// CheckTrialEligibility checks if this device is eligible for a trial license.
func (lc *Client) CheckTrialEligibility(productID string) (*TrialCheckResponse, error) {
	fingerprint, err := lc.generateDeviceFingerprint()
	if err != nil {
		return nil, fmt.Errorf("failed to generate fingerprint: %w", err)
	}
	return lc.checkTrialEligibilityWithFingerprint(productID, fingerprint)
}

func (lc *Client) checkTrialEligibilityWithFingerprint(productID, fingerprint string) (*TrialCheckResponse, error) {
	checkReq := TrialCheckRequest{
		DeviceFingerprint: fingerprint,
		ProductID:         productID,
	}

	reqBody, err := json.Marshal(checkReq)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal trial check request: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, lc.apiURL("/api/trial/check"), bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", lc.userAgent())
	req.Header.Set("X-App-Version", lc.config.AppVersion)
	req.Header.Set(headerFingerprint, fingerprint)

	resp, err := lc.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrServerUnavailable, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= 300 {
		var errPayload map[string]string
		if json.Unmarshal(body, &errPayload) == nil {
			if msg := errPayload["error"]; msg != "" {
				return nil, fmt.Errorf("trial check failed: %s", msg)
			}
		}
		return nil, fmt.Errorf("trial check failed: %s", resp.Status)
	}

	var checkResp TrialCheckResponse
	if err := json.Unmarshal(body, &checkResp); err != nil {
		return nil, fmt.Errorf("failed to decode trial check response: %w", err)
	}

	return &checkResp, nil
}

// RequestTrial requests a trial license for the current device.
// planID and trialDays are deprecated and ignored: the server-side
// trial plan controls duration, features and device count. This will
// fail if a trial has already been used for the product.
func (lc *Client) RequestTrial(email, productID, planID string, trialDays int) (*LicenseData, error) {
	_ = planID
	_ = trialDays
	lc.logf("starting trial activation")
	email = strings.TrimSpace(email)
	productID = strings.TrimSpace(productID)
	if productID == "" {
		productID = lc.productID
	}
	if productID == "" {
		return nil, fmt.Errorf("product ID is required for a trial")
	}
	keyProvider, err := newDeviceKeyProvider(lc.config)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare device key: %w", err)
	}
	defer closeDeviceKeyProvider(keyProvider)
	fingerprint := deviceFingerprintFromProvider(keyProvider)
	eligibility, err := lc.checkTrialEligibilityWithFingerprint(productID, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("failed to check trial eligibility: %w", err)
	}
	if !eligibility.Eligible {
		return nil, fmt.Errorf("trial not available: %s", eligibility.Message)
	}
	trialReq := TrialRequest{
		Email:             email,
		DeviceFingerprint: fingerprint,
		ProductID:         productID,
	}
	trialActivationReq := ActivationRequest{
		Email:             email,
		DeviceFingerprint: fingerprint,
		ProductID:         productID,
	}
	challenge, err := lc.requestDeviceChallenge(context.Background(), licensingcore.DeviceProofPurposeTrial)
	if err != nil {
		return nil, fmt.Errorf("failed to obtain device proof challenge: %w", err)
	}
	proof, err := buildDeviceProof(context.Background(), keyProvider, challenge, licensingcore.DeviceProofPurposeTrial, trialActivationReq)
	if err != nil {
		return nil, fmt.Errorf("failed to build device proof: %w", err)
	}
	trialReq.DeviceProof = proof
	reqBody, err := json.Marshal(trialReq)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal trial request: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, lc.apiURL("/api/trial"), bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", lc.userAgent())
	req.Header.Set("X-App-Version", lc.config.AppVersion)
	req.Header.Set(headerFingerprint, fingerprint)
	resp, err := lc.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrServerUnavailable, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("failed to read server response: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= 300 {
		var errPayload map[string]string
		if json.Unmarshal(body, &errPayload) == nil {
			if msg := errPayload["error"]; msg != "" {
				return nil, fmt.Errorf("trial activation failed: %s", msg)
			}
		}
		return nil, fmt.Errorf("trial activation failed: %s", resp.Status)
	}
	var trialResp struct {
		Success     bool                `json:"success"`
		Message     string              `json:"message"`
		AlreadyUsed bool                `json:"already_used"`
		Activation  *ActivationResponse `json:"activation,omitempty"`
	}
	if err := json.Unmarshal(body, &trialResp); err != nil {
		return nil, fmt.Errorf("failed to decode trial response: %w", err)
	}
	if !trialResp.Success || trialResp.Activation == nil {
		if trialResp.AlreadyUsed {
			return nil, fmt.Errorf("trial already used for this product")
		}
		return nil, fmt.Errorf("trial activation failed: %s", trialResp.Message)
	}
	storedLicense, err := lc.buildStoredLicenseFromResponse(trialResp.Activation, fingerprint)
	if err != nil {
		return nil, err
	}
	licenseData, err := lc.decryptLicense(storedLicense)
	if err != nil {
		return nil, err
	}
	if err := lc.writeLicenseFile(storedLicense, licenseData); err != nil {
		return nil, err
	}
	lc.logf("trial license saved; expires %s", licenseData.ExpiresAt.Format("2006-01-02"))
	return licenseData, nil
}

// GetDeviceFingerprint returns the current device's fingerprint.
// This can be used to display to users or for debugging purposes.
func (lc *Client) GetDeviceFingerprint() (string, error) {
	return lc.generateDeviceFingerprint()
}

// CurrentDeviceIdentity returns the proof-key-backed identity used by the SDK.
func (lc *Client) CurrentDeviceIdentity() (*DeviceIdentity, error) {
	keyProvider, err := newDeviceKeyProvider(lc.config)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare device key: %w", err)
	}
	defer closeDeviceKeyProvider(keyProvider)
	return lc.deviceIdentityFromProvider(keyProvider), nil
}

// decryptLicense opens the device-sealed envelope with the enrolled
// device key. Only this device can decrypt it; tampering with the
// envelope, fingerprint, or header fails AEAD/signature checks.
func (lc *Client) decryptLicense(stored *StoredLicense) (*LicenseData, error) {
	if stored == nil {
		return nil, fmt.Errorf("stored license missing")
	}
	var decryptedPackage []byte
	if len(stored.Envelope) > 0 {
		provider, err := newDeviceKeyProvider(lc.config)
		if err != nil {
			return nil, fmt.Errorf("failed to prepare device key: %w", err)
		}
		defer closeDeviceKeyProvider(provider)
		if deviceFingerprintFromProvider(provider) != stored.DeviceFingerprint {
			return nil, fmt.Errorf("device key does not match stored license fingerprint")
		}
		envelope, err := licensingcrypto.ParseDeviceEnvelope(stored.Envelope)
		if err != nil {
			return nil, err
		}
		decryptedPackage, err = openDeviceEnvelope(provider, envelope)
		if err != nil {
			return nil, fmt.Errorf("decryption failed: %w", err)
		}
	} else {
		if !lc.config.AllowLegacyLicenseFormat {
			return nil, fmt.Errorf("legacy license format rejected; re-activate against a 0.2.0 server")
		}
		transportKey, err := legacyDeriveTransportKey(stored.DeviceFingerprint, stored.Nonce)
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(transportKey)
		if err != nil {
			return nil, err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		decryptedPackage, err = gcm.Open(nil, stored.Nonce, stored.EncryptedData, nil)
		if err != nil {
			return nil, fmt.Errorf("decryption failed: %w", err)
		}
	}
	if len(decryptedPackage) < 32 {
		return nil, fmt.Errorf("decrypted payload too small")
	}
	sessionKey := append([]byte(nil), decryptedPackage[:32]...)
	licenseJSON := decryptedPackage[32:]
	licenseData, err := parseLicensePayload(licenseJSON)
	if err != nil {
		return nil, err
	}
	if licenseData.ID == "" || licenseData.ClientID == "" || licenseData.LicenseKey == "" || licenseData.ExpiresAt.IsZero() {
		return nil, fmt.Errorf("license payload missing required fields")
	}
	if len(stored.Envelope) > 0 {
		if licenseData.EnvelopeSerial != 0 && licenseData.EnvelopeSerial != stored.Serial {
			return nil, fmt.Errorf("license payload serial mismatch")
		}
		if licenseData.SigningKeyID != "" && licenseData.SigningKeyID != stored.SigningKeyID {
			return nil, fmt.Errorf("license payload signing key mismatch")
		}
	}
	licenseData.DeviceFingerprint = stored.DeviceFingerprint
	lc.bindSessionKey(sessionKey, stored.DeviceFingerprint, licenseData.LicenseKey)
	return licenseData, nil
}

// openDeviceEnvelope decrypts with whichever device key type is enrolled.
func openDeviceEnvelope(provider deviceKeyProvider, envelope *licensingcrypto.DeviceEnvelope) ([]byte, error) {
	if ed, ok := provider.(ed25519DeviceKeyProvider); ok {
		return envelope.OpenWithEd25519DeviceKey(ed.Ed25519PrivateKey())
	}
	if rsaProvider, ok := provider.(interface {
		DecryptOAEP([]byte) ([]byte, error)
	}); ok {
		return envelope.OpenWithRSADeviceKey(rsaProvider.DecryptOAEP)
	}
	return nil, fmt.Errorf("device key provider cannot decrypt license envelopes")
}

// parseLicensePayload decodes the signed payload. Devices arrive as a
// map keyed by fingerprint (only this device is included by 0.2.0
// servers); legacy payloads may use a list.
func parseLicensePayload(licenseJSON []byte) (*LicenseData, error) {
	type payloadAlias LicenseData
	var raw struct {
		payloadAlias
		Devices            json.RawMessage `json:"devices"`
		CheckIntervalSecs  int64           `json:"check_interval_secs"`
		CheckIntervalSecs2 int64           `json:"check_interval_seconds"`
	}
	if err := json.Unmarshal(licenseJSON, &raw); err != nil {
		return nil, fmt.Errorf("failed to unmarshal license: %w", err)
	}
	data := LicenseData(raw.payloadAlias)
	if raw.CheckIntervalSecs != 0 {
		data.CheckIntervalSecs = raw.CheckIntervalSecs
	} else if raw.CheckIntervalSecs2 != 0 {
		data.CheckIntervalSecs = raw.CheckIntervalSecs2
	}
	if len(raw.Devices) > 0 {
		var deviceMap map[string]LicenseDevice
		if err := json.Unmarshal(raw.Devices, &deviceMap); err == nil {
			for fingerprint, device := range deviceMap {
				if device.Fingerprint == "" {
					device.Fingerprint = fingerprint
				}
				data.Devices = append(data.Devices, device)
			}
		} else {
			var deviceList []LicenseDevice
			if err := json.Unmarshal(raw.Devices, &deviceList); err != nil {
				return nil, fmt.Errorf("failed to unmarshal license devices: %w", err)
			}
			data.Devices = deviceList
		}
	}
	return &data, nil
}

// legacyDeriveTransportKey is the pre-0.2.0 key derivation from public
// fingerprint+nonce. It is retained only behind
// AllowLegacyLicenseFormat for migration; it provides no confidentiality.
func legacyDeriveTransportKey(fingerprint string, nonce []byte) ([]byte, error) {
	if fingerprint == "" {
		return nil, fmt.Errorf("device fingerprint missing")
	}
	if len(nonce) == 0 {
		return nil, fmt.Errorf("nonce missing")
	}
	material := fingerprint + hex.EncodeToString(nonce)
	hash := sha256.Sum256([]byte(material))
	return hash[:], nil
}

// Device fingerprinting helpers -------------------------------------------------

func (lc *Client) generateDeviceFingerprint() (string, error) {
	keyProvider, err := newDeviceKeyProvider(lc.config)
	if err != nil {
		return "", fmt.Errorf("failed to prepare device key: %w", err)
	}
	defer closeDeviceKeyProvider(keyProvider)
	return deviceFingerprintFromProvider(keyProvider), nil
}

func (lc *Client) deviceIdentityFromProvider(provider deviceKeyProvider) *DeviceIdentity {
	fingerprint := deviceFingerprintFromProvider(provider)
	identity := &DeviceIdentity{
		Fingerprint:        fingerprint,
		KeyID:              fingerprint,
		KeyProvider:        provider.KeyProvider(),
		PublicKeyAlgorithm: provider.PublicKeyAlgorithm(),
		Platform:           runtime.GOOS,
	}
	if info, err := device.GetInfo(); err == nil && info != nil {
		identity.HardwareFingerprint = info.Fingerprint
		if len(info.IdentifierConfidence) > 0 {
			identity.HardwareConfidence = formatIdentifierConfidence(info.IdentifierConfidence)
		}
		identity.Platform = info.Platform
		identity.IsContainer = info.IsContainer
		if strings.TrimSpace(info.Name) != "" {
			identity.Label = fmt.Sprintf("%s-%s", strings.TrimSpace(info.Name), truncateFingerprint(fingerprint))
		} else if strings.TrimSpace(info.Label) != "" {
			identity.Label = info.Label
		}
	}
	if identity.Label == "" {
		identity.Label = fmt.Sprintf("%s-%s", identity.KeyProvider, truncateFingerprint(fingerprint))
	}
	return identity
}

func deviceFingerprintFromProvider(provider deviceKeyProvider) string {
	if provider == nil {
		return ""
	}
	return licensingcore.DeviceProofFingerprint(provider.PublicKeyAlgorithm(), provider.PublicKeyBytes())
}

func truncateFingerprint(fp string) string {
	if len(fp) <= 16 {
		return fp
	}
	return fp[:16]
}

func (lc *Client) nextCheckWait(license *LicenseData) time.Duration {
	wait := defaultCustomWait
	if license != nil && !license.NextCheckAt.IsZero() {
		wait = time.Until(license.NextCheckAt)
	} else if license != nil && license.CheckIntervalSecs > 0 {
		wait = time.Duration(license.CheckIntervalSecs) * time.Second
	}
	if wait < time.Minute {
		wait = time.Minute
	}
	if wait > lc.config.MaxCheckInterval {
		wait = lc.config.MaxCheckInterval
	}
	return wait
}

func (lc *Client) RunBackgroundVerification(ctx context.Context, initial *LicenseData, logf func(string, ...interface{}), onUpdate func(*LicenseData)) error {
	if lc == nil {
		return fmt.Errorf("client not initialized")
	}
	if initial == nil {
		return fmt.Errorf("initial license data required")
	}
	if normalizeClientCheckMode(initial.CheckMode) == checkModeNone && lc.config.AllowNoCheckMode {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	current := initial
	var waitOverride time.Duration
	for {
		wait := waitOverride
		if wait <= 0 {
			wait = lc.nextCheckWait(current)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		licenseBytes, err := os.ReadFile(lc.licensePath)
		if err != nil {
			return fmt.Errorf("background verification failed to read license: %w", err)
		}
		stored, err := lc.loadStoredLicense(licenseBytes)
		if err != nil {
			return fmt.Errorf("background verification failed to parse license: %w", err)
		}
		_, refreshed, err := lc.refreshLicenseFromServer(ctx, stored, current)
		if err != nil {
			if errors.Is(err, ErrServerUnavailable) {
				if logf != nil {
					logf("license server unavailable; retrying background check in %s", backgroundRetryDelay)
				}
				waitOverride = backgroundRetryDelay
				continue
			}
			return err
		}
		waitOverride = 0
		current = refreshed
		if onUpdate != nil {
			onUpdate(refreshed)
		}
	}
}
