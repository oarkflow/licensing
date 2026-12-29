// Package auth holds the role/scope model, login lockout, password policy
// and trusted-proxy handling shared by the licensing API and the web UI.
//
// RBAC model (v0.2.0): every admin account has exactly one role. Roles map
// to API scopes; the same scope strings are used for API keys, so a session
// and a key are authorized by identical rules. Unknown/empty role or scope
// always denies (fail closed). "admin:*" is god-scope and is only ever
// granted to the superadmin role or to an API key explicitly created by a
// superadmin.
//
// Role persistence: AdminUser has no role column yet (storage worker owns
// that schema). Until it lands, roles resolve from, in order:
//  1. an in-process assignment made through AssignRole (admin user create /
//     setup in this process),
//  2. LICENSE_ADMIN_ROLES="username:role,user-id:role" from the environment,
//  3. the earliest-created admin account is the bootstrap superadmin,
//  4. every other pre-existing account is "admin" (never superadmin).
//
// Integrator: persist the role on AdminUser and seed AssignRole from
// storage at startup; the resolution order above then becomes a fallback.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

// Role is an admin account role.
type Role string

const (
	RoleSuperadmin Role = "superadmin"
	RoleAdmin      Role = "admin"
	RoleBilling    Role = "billing"
	RoleSupport    Role = "support"
	RoleReadOnly   Role = "readonly"
	// Legacy aliases kept for source compatibility; normalized on use.
	RoleManager   Role = "manager" // == admin
	RoleAPIClient Role = "api_client"
)

// NormalizeRole canonicalizes a role string; unknown roles return "".
func NormalizeRole(raw string) Role {
	switch Role(strings.ToLower(strings.TrimSpace(raw))) {
	case RoleSuperadmin:
		return RoleSuperadmin
	case RoleAdmin, RoleManager:
		return RoleAdmin
	case RoleBilling:
		return RoleBilling
	case RoleSupport:
		return RoleSupport
	case RoleReadOnly, "read-only", "read_only":
		return RoleReadOnly
	case RoleAPIClient:
		return RoleAPIClient
	}
	return ""
}

// ValidRole reports whether raw names a known role.
func ValidRole(raw string) bool { return NormalizeRole(raw) != "" }

// roleScopes is the single source of truth for role -> API scopes.
var roleScopes = map[Role][]string{
	RoleSuperadmin: {"admin:*"},
	RoleAdmin: {
		"licenses:*", "clients:*", "catalog:*", "coupons:*", "subscriptions:*",
		"billing:read", "billing:write", "signing:read", "audit:read", "admin:read",
	},
	RoleBilling: {
		"billing:read", "billing:write", "billing:approval",
		"subscriptions:read", "clients:read", "licenses:read", "catalog:read",
	},
	RoleSupport: {
		"licenses:read", "licenses:write", "clients:read",
		"catalog:read", "subscriptions:read", "billing:read",
	},
	RoleReadOnly: {
		"licenses:read", "clients:read", "catalog:read",
		"subscriptions:read", "billing:read", "coupons:read",
	},
	RoleAPIClient: {"licenses:read", "catalog:read"},
}

// RoleScopes returns the scopes granted to a role (nil for unknown roles).
func RoleScopes(role Role) []string {
	scopes := roleScopes[NormalizeRole(string(role))]
	out := make([]string, len(scopes))
	copy(out, scopes)
	return out
}

// KnownScopes is the allowlist of scope strings an API key may carry.
var KnownScopes = map[string]bool{
	"admin:*": true, "admin:read": true, "admin:write": true,
	"licenses:read": true, "licenses:write": true, "licenses:*": true,
	"clients:read": true, "clients:write": true, "clients:*": true,
	"catalog:read": true, "catalog:write": true, "catalog:*": true,
	"coupons:read": true, "coupons:write": true, "coupons:*": true,
	"subscriptions:read": true, "subscriptions:write": true, "subscriptions:*": true,
	"billing:read": true, "billing:write": true, "billing:gateway": true,
	"billing:approval": true, "billing:*": true,
	"signing:read": true, "signing:write": true, "signing:*": true,
	"audit:read": true,
}

// ScopeMatches reports whether a granted scope satisfies a required scope.
// Empty granted or required never matches (empty scopes = deny).
func ScopeMatches(granted, required string) bool {
	granted = strings.TrimSpace(strings.ToLower(granted))
	required = strings.TrimSpace(strings.ToLower(required))
	if granted == "" || required == "" {
		return false
	}
	if granted == "admin:*" || granted == required {
		return true
	}
	if strings.HasSuffix(granted, ":*") {
		return strings.HasPrefix(required, strings.TrimSuffix(granted, "*"))
	}
	// write implies read within the same resource, never the reverse.
	if strings.HasSuffix(required, ":read") && strings.HasSuffix(granted, ":write") {
		return strings.TrimSuffix(required, ":read") == strings.TrimSuffix(granted, ":write")
	}
	return false
}

// ScopesAllow reports whether any granted scope satisfies required.
func ScopesAllow(granted []string, required string) bool {
	for _, scope := range granted {
		if ScopeMatches(scope, required) {
			return true
		}
	}
	return false
}

// RoleAllows reports whether role may perform an operation needing scope.
func RoleAllows(role Role, requiredScope string) bool {
	return ScopesAllow(RoleScopes(role), requiredScope)
}

// --- Role assignments -------------------------------------------------------

var (
	roleMu          sync.RWMutex
	roleAssignments = map[string]Role{} // userID or lowercase username -> role
)

// AssignRole records an explicit role for an admin user ID and/or username.
func AssignRole(userID, username string, role Role) {
	normalized := NormalizeRole(string(role))
	if normalized == "" {
		return
	}
	roleMu.Lock()
	defer roleMu.Unlock()
	if strings.TrimSpace(userID) != "" {
		roleAssignments["id:"+strings.TrimSpace(userID)] = normalized
	}
	if strings.TrimSpace(username) != "" {
		roleAssignments["name:"+strings.ToLower(strings.TrimSpace(username))] = normalized
	}
}

// envRole parses LICENSE_ADMIN_ROLES once per call (cheap, test-friendly).
func envRole(userID, username string) Role {
	raw := strings.TrimSpace(os.Getenv("LICENSE_ADMIN_ROLES"))
	if raw == "" {
		return ""
	}
	for _, pair := range strings.Split(raw, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(pair), ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == userID || strings.EqualFold(key, username) {
			if role := NormalizeRole(value); role != "" {
				return role
			}
		}
	}
	return ""
}

// ResolveRole determines an admin account's role. isBootstrapOwner must be
// true only for the earliest-created admin account. Unknown accounts get
// RoleAdmin only when they are known to exist (caller verified identity);
// pass exists=false to fail closed with "".
func ResolveRole(userID, username string, isBootstrapOwner, exists bool) Role {
	if !exists {
		return ""
	}
	roleMu.RLock()
	if role, ok := roleAssignments["id:"+strings.TrimSpace(userID)]; ok {
		roleMu.RUnlock()
		return role
	}
	if role, ok := roleAssignments["name:"+strings.ToLower(strings.TrimSpace(username))]; ok {
		roleMu.RUnlock()
		return role
	}
	roleMu.RUnlock()
	if role := envRole(userID, username); role != "" {
		return role
	}
	if isBootstrapOwner {
		return RoleSuperadmin
	}
	return RoleAdmin
}

// --- Password policy --------------------------------------------------------

// MinPasswordLength is the minimum password length for admin and client
// accounts (v0.2.0; was 8 for admins, none for clients).
const MinPasswordLength = 12

// ValidatePassword enforces the password policy.
func ValidatePassword(password string) error {
	if utf8.RuneCountInString(password) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	if len(password) > 72 { // bcrypt input limit; reject instead of truncating
		return fmt.Errorf("password must be at most 72 bytes")
	}
	return nil
}

var (
	dummyHashOnce sync.Once
	dummyHash     []byte
)

// DummyBcryptCompare burns one bcrypt comparison so unknown-user logins
// take the same time as wrong-password logins (no timing enumeration).
func DummyBcryptCompare(password string) {
	dummyHashOnce.Do(func() {
		dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy-password-for-timing"), bcrypt.DefaultCost)
	})
	_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
}

// --- Login lockout ----------------------------------------------------------

// LoginGuard tracks failed logins per account+IP and per account, with
// bounded memory. It complements (does not replace) IP rate limiting:
// rotating IPs still trips the per-account counter. State is in-process;
// Client.LoginAttempts/AccountLockedUntil are updated by callers where the
// record supports it. Integrator: persist admin attempts with the role
// column so lockout survives restarts/multi-node.
type LoginGuard struct {
	mu          sync.Mutex
	entries     map[string]*loginEntry
	maxFailures int
	lockFor     time.Duration
	window      time.Duration
	maxEntries  int
	now         func() time.Time
}

type loginEntry struct {
	failures    int
	firstFailAt time.Time
	lockedUntil time.Time
	lastSeen    time.Time
}

// NewLoginGuard builds a guard: maxFailures within window locks for lockFor.
func NewLoginGuard(maxFailures int, window, lockFor time.Duration) *LoginGuard {
	if maxFailures <= 0 {
		maxFailures = 5
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	if lockFor <= 0 {
		lockFor = 15 * time.Minute
	}
	return &LoginGuard{
		entries:     map[string]*loginEntry{},
		maxFailures: maxFailures,
		window:      window,
		lockFor:     lockFor,
		maxEntries:  10000,
		now:         time.Now,
	}
}

// DefaultLoginGuard is the legacy in-process guard. The licensing
// API and web UI no longer use it (0.3.0): lockout is persisted
// shared state (licensing.LoginLocked / RecordLoginFailure), so it
// survives restart and is visible across processes. Kept for API
// compatibility; do not wire new login paths to it.
var DefaultLoginGuard = NewLoginGuard(5, 15*time.Minute, 15*time.Minute)

func (g *LoginGuard) keys(account, ip string) []string {
	account = strings.ToLower(strings.TrimSpace(account))
	return []string{"acct:" + account, "acctip:" + account + "|" + strings.TrimSpace(ip)}
}

// Locked reports whether the account (from this IP or overall) is locked,
// and for how much longer.
func (g *LoginGuard) Locked(account, ip string) (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	for _, key := range g.keys(account, ip) {
		if entry := g.entries[key]; entry != nil && now.Before(entry.lockedUntil) {
			return true, time.Until(entry.lockedUntil)
		}
	}
	return false, 0
}

// RecordFailure counts a failed attempt and locks at the threshold.
// Returns true when this failure triggered (or is inside) a lockout.
func (g *LoginGuard) RecordFailure(account, ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.evictLocked(now)
	locked := false
	for _, key := range g.keys(account, ip) {
		entry := g.entries[key]
		if entry == nil {
			entry = &loginEntry{firstFailAt: now}
			g.entries[key] = entry
		}
		if now.Sub(entry.firstFailAt) > g.window && !now.Before(entry.lockedUntil) {
			entry.failures = 0
			entry.firstFailAt = now
		}
		entry.failures++
		entry.lastSeen = now
		if entry.failures >= g.maxFailures {
			entry.lockedUntil = now.Add(g.lockFor)
			locked = true
		}
	}
	return locked
}

// RecordSuccess clears failure state for the account.
func (g *LoginGuard) RecordSuccess(account, ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, key := range g.keys(account, ip) {
		delete(g.entries, key)
	}
}

func (g *LoginGuard) evictLocked(now time.Time) {
	if len(g.entries) < g.maxEntries/2 {
		return
	}
	for key, entry := range g.entries {
		if now.Sub(entry.lastSeen) > g.window && !now.Before(entry.lockedUntil) {
			delete(g.entries, key)
		}
	}
	for len(g.entries) >= g.maxEntries {
		var oldestKey string
		var oldest time.Time
		for key, entry := range g.entries {
			if oldestKey == "" || entry.lastSeen.Before(oldest) {
				oldestKey, oldest = key, entry.lastSeen
			}
		}
		delete(g.entries, oldestKey)
	}
}

// --- Trusted proxies / client IP --------------------------------------------

// IsProduction reports whether APP_ENV marks a production deployment.
func IsProduction() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("APP_ENV"))) {
	case "prod", "production":
		return true
	}
	return false
}

// TrustedProxyCIDRs parses LICENSE_TRUSTED_PROXIES (comma-separated IPs or
// CIDRs). Empty means: trust nobody — X-Forwarded-For is ignored.
func TrustedProxyCIDRs() []*net.IPNet {
	raw := strings.TrimSpace(os.Getenv("LICENSE_TRUSTED_PROXIES"))
	if raw == "" {
		return nil
	}
	var nets []*net.IPNet
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			if ip := net.ParseIP(part); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				part = fmt.Sprintf("%s/%d", part, bits)
			}
		}
		if _, network, err := net.ParseCIDR(part); err == nil {
			nets = append(nets, network)
		}
	}
	return nets
}

func remoteIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

// ClientIP returns the real client IP. X-Forwarded-For is honored only
// when the direct peer is a configured trusted proxy; the chain is then
// walked right-to-left past trusted hops so a client cannot spoof entries
// a trusted proxy appended after its own.
func ClientIP(r *http.Request) string {
	peer := remoteIP(r)
	trusted := TrustedProxyCIDRs()
	if len(trusted) == 0 {
		return peer
	}
	peerIP := net.ParseIP(peer)
	if peerIP == nil || !ipInNets(peerIP, trusted) {
		return peer
	}
	forwarded := r.Header.Get("X-Forwarded-For")
	if strings.TrimSpace(forwarded) == "" {
		return peer
	}
	parts := strings.Split(forwarded, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		ip := net.ParseIP(candidate)
		if ip == nil {
			return peer // malformed chain: fail closed to peer
		}
		if !ipInNets(ip, trusted) {
			return candidate
		}
	}
	return strings.TrimSpace(parts[0])
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	for _, network := range nets {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// IsLoopbackRequest reports whether the direct peer is loopback.
func IsLoopbackRequest(r *http.Request) bool {
	ip := net.ParseIP(remoteIP(r))
	return ip != nil && ip.IsLoopback()
}

// SecureRequest reports whether the request arrived over TLS, honoring
// X-Forwarded-Proto only from a trusted proxy.
func SecureRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	trusted := TrustedProxyCIDRs()
	if len(trusted) == 0 {
		return false
	}
	if peerIP := net.ParseIP(remoteIP(r)); peerIP == nil || !ipInNets(peerIP, trusted) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// --- Legacy permission model (kept for pkg/examples compatibility) ----------

// Permission represents a specific permission (legacy fine-grained names).
type Permission string

const (
	PermissionLicenseCreate Permission = "license:create"
	PermissionLicenseRead   Permission = "license:read"
	PermissionLicenseUpdate Permission = "license:update"
	PermissionLicenseRevoke Permission = "license:revoke"
	PermissionLicenseDelete Permission = "license:delete"

	PermissionProductCreate Permission = "product:create"
	PermissionProductRead   Permission = "product:read"
	PermissionProductUpdate Permission = "product:update"
	PermissionProductDelete Permission = "product:delete"

	PermissionPlanCreate Permission = "plan:create"
	PermissionPlanRead   Permission = "plan:read"
	PermissionPlanUpdate Permission = "plan:update"
	PermissionPlanDelete Permission = "plan:delete"

	PermissionBillingRead       Permission = "billing:read"
	PermissionBillingWrite      Permission = "billing:write"
	PermissionBillingGateway    Permission = "billing:gateway"
	PermissionBillingApproval   Permission = "billing:approval"
	PermissionBillingCollection Permission = "billing:collection"

	PermissionAdminAccess  Permission = "admin:access"
	PermissionUserManage   Permission = "user:manage"
	PermissionConfigManage Permission = "config:manage"
	PermissionAuditView    Permission = "audit:view"
	PermissionAPIKeyManage Permission = "apikey:manage"

	PermissionReportView   Permission = "report:view"
	PermissionReportExport Permission = "report:export"
)

// permissionScope maps legacy permissions onto API scopes.
var permissionScope = map[Permission]string{
	PermissionLicenseCreate: "licenses:write", PermissionLicenseRead: "licenses:read",
	PermissionLicenseUpdate: "licenses:write", PermissionLicenseRevoke: "licenses:write",
	PermissionLicenseDelete: "licenses:write",
	PermissionProductCreate: "catalog:write", PermissionProductRead: "catalog:read",
	PermissionProductUpdate: "catalog:write", PermissionProductDelete: "catalog:write",
	PermissionPlanCreate: "catalog:write", PermissionPlanRead: "catalog:read",
	PermissionPlanUpdate: "catalog:write", PermissionPlanDelete: "catalog:write",
	PermissionBillingRead: "billing:read", PermissionBillingWrite: "billing:write",
	PermissionBillingGateway: "billing:gateway", PermissionBillingApproval: "billing:approval",
	PermissionBillingCollection: "billing:write",
	PermissionAdminAccess:       "admin:read", PermissionUserManage: "admin:write",
	PermissionConfigManage: "admin:write", PermissionAuditView: "audit:read",
	PermissionAPIKeyManage: "admin:write",
	PermissionReportView:   "licenses:read", PermissionReportExport: "licenses:read",
}

// RolePermissions is derived from roleScopes so the two models cannot drift.
var RolePermissions = buildRolePermissions()

func buildRolePermissions() map[Role][]Permission {
	out := map[Role][]Permission{}
	for role := range roleScopes {
		for permission, scope := range permissionScope {
			if RoleAllows(role, scope) {
				out[role] = append(out[role], permission)
			}
		}
		sort.Slice(out[role], func(i, j int) bool { return out[role][i] < out[role][j] })
	}
	return out
}

// User represents a system user (legacy in-memory model).
type User struct {
	ID           string                 `json:"id"`
	Username     string                 `json:"username"`
	Email        string                 `json:"email"`
	PasswordHash string                 `json:"-"`
	Roles        []Role                 `json:"roles"`
	Permissions  []Permission           `json:"permissions"`
	MFAEnabled   bool                   `json:"mfa_enabled"`
	MFASecret    string                 `json:"-"`
	CreatedAt    time.Time              `json:"created_at"`
	UpdatedAt    time.Time              `json:"updated_at"`
	LastLogin    time.Time              `json:"last_login"`
	Disabled     bool                   `json:"disabled"`
	Metadata     map[string]interface{} `json:"metadata,omitempty"`
}

// HasPermission checks role scopes plus explicit custom permissions.
func (u *User) HasPermission(permission Permission) bool {
	if u == nil || u.Disabled {
		return false
	}
	for _, p := range u.Permissions {
		if p == permission {
			return true
		}
	}
	scope, ok := permissionScope[permission]
	if !ok {
		return false
	}
	for _, role := range u.Roles {
		if RoleAllows(role, scope) {
			return true
		}
	}
	return false
}

// HasRole checks if user has a specific role.
func (u *User) HasRole(role Role) bool {
	if u == nil {
		return false
	}
	for _, r := range u.Roles {
		if NormalizeRole(string(r)) == NormalizeRole(string(role)) && NormalizeRole(string(role)) != "" {
			return true
		}
	}
	return false
}

// GetAllPermissions returns role-derived plus custom permissions.
func (u *User) GetAllPermissions() []Permission {
	permMap := map[Permission]bool{}
	if u != nil {
		for _, p := range u.Permissions {
			permMap[p] = true
		}
		for _, role := range u.Roles {
			for _, p := range RolePermissions[NormalizeRole(string(role))] {
				permMap[p] = true
			}
		}
	}
	permissions := make([]Permission, 0, len(permMap))
	for p := range permMap {
		permissions = append(permissions, p)
	}
	sort.Slice(permissions, func(i, j int) bool { return permissions[i] < permissions[j] })
	return permissions
}

// PasswordHasher handles Argon2id password hashing (legacy; the licensing
// manager uses bcrypt — do not mix stores).
type PasswordHasher struct {
	time    uint32
	memory  uint32
	threads uint8
	keyLen  uint32
}

// NewPasswordHasher creates a password hasher with secure defaults.
func NewPasswordHasher() *PasswordHasher {
	return &PasswordHasher{time: 1, memory: 64 * 1024, threads: 4, keyLen: 32}
}

// Hash hashes a password using Argon2id.
func (h *PasswordHasher) Hash(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, h.time, h.memory, h.threads, h.keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, h.memory, h.time, h.threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash)), nil
}

// Verify verifies a password against an encoded Argon2id hash. Parameters
// from the stored hash are bounds-checked so a hostile hash cannot force
// unbounded CPU/memory.
func (h *PasswordHasher) Verify(password, encodedHash string) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid hash format")
	}
	var version int
	var memory, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false, errors.New("invalid hash version")
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &threads); err != nil {
		return false, errors.New("invalid hash parameters")
	}
	if memory < 8*1024 || memory > 1024*1024 || timeCost < 1 || timeCost > 10 || threads < 1 || threads > 16 {
		return false, errors.New("hash parameters out of bounds")
	}
	saltBytes, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(saltBytes) < 8 || len(saltBytes) > 64 {
		return false, errors.New("invalid salt")
	}
	hashBytes, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(hashBytes) < 16 || len(hashBytes) > 64 {
		return false, errors.New("invalid hash")
	}
	computed := argon2.IDKey([]byte(password), saltBytes, timeCost, memory, threads, uint32(len(hashBytes)))
	return subtle.ConstantTimeCompare(hashBytes, computed) == 1, nil
}

// Session represents a user session (legacy model).
type Session struct {
	ID           string                 `json:"id"`
	UserID       string                 `json:"user_id"`
	CreatedAt    time.Time              `json:"created_at"`
	ExpiresAt    time.Time              `json:"expires_at"`
	IP           string                 `json:"ip"`
	UserAgent    string                 `json:"user_agent"`
	RefreshToken string                 `json:"-"`
	MFAVerified  bool                   `json:"mfa_verified"`
	Metadata     map[string]interface{} `json:"metadata,omitempty"`
}

// IsValid checks if session is valid.
func (s *Session) IsValid() bool { return s != nil && time.Now().Before(s.ExpiresAt) }

// RequiresMFA reports whether MFA still needs verifying. NOTE: no MFA
// enrollment/verification flow exists yet; this must not be read as
// "MFA is enforced" anywhere.
func (s *Session) RequiresMFA() bool { return s == nil || !s.MFAVerified }

// APIKey represents an API key (legacy in-memory model).
type APIKey struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Key         string       `json:"-"` // plaintext shown once at creation by caller, never serialized
	KeyHash     string       `json:"-"`
	UserID      string       `json:"user_id"`
	Scopes      []Permission `json:"scopes"`
	CreatedAt   time.Time    `json:"created_at"`
	ExpiresAt   *time.Time   `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time   `json:"last_used_at,omitempty"`
	Disabled    bool         `json:"disabled"`
	Description string       `json:"description,omitempty"`
	RateLimit   int          `json:"rate_limit"`
}

// IsValid checks if API key is valid. Keys without expiry are invalid in
// this model: expiring keys are mandatory (v0.2.0).
func (k *APIKey) IsValid() bool {
	if k == nil || k.Disabled || k.ExpiresAt == nil {
		return false
	}
	return time.Now().Before(*k.ExpiresAt)
}

// HasScope checks if API key has a specific scope. Empty scopes deny.
func (k *APIKey) HasScope(scope Permission) bool {
	if k == nil {
		return false
	}
	for _, s := range k.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// AccessControl manages in-memory users/keys (legacy; the real store is
// licensing.Storage). Thread-safe and fail-closed.
type AccessControl struct {
	mu      sync.RWMutex
	users   map[string]*User
	apiKeys map[string]*APIKey
}

// NewAccessControl creates an access control manager.
func NewAccessControl() *AccessControl {
	return &AccessControl{users: map[string]*User{}, apiKeys: map[string]*APIKey{}}
}

// AddUser registers a user in the in-memory model.
func (ac *AccessControl) AddUser(user *User) {
	if user == nil {
		return
	}
	ac.mu.Lock()
	defer ac.mu.Unlock()
	ac.users[user.ID] = user
}

// AddAPIKey registers an API key in the in-memory model.
func (ac *AccessControl) AddAPIKey(key *APIKey) {
	if key == nil {
		return
	}
	ac.mu.Lock()
	defer ac.mu.Unlock()
	ac.apiKeys[key.ID] = key
}

// CheckPermission checks if user has permission.
func (ac *AccessControl) CheckPermission(userID string, permission Permission) error {
	ac.mu.RLock()
	user, exists := ac.users[userID]
	ac.mu.RUnlock()
	if !exists {
		return errors.New("user not found")
	}
	if user.Disabled {
		return errors.New("user is disabled")
	}
	if !user.HasPermission(permission) {
		return fmt.Errorf("user does not have permission: %s", permission)
	}
	return nil
}

// CheckAPIKeyPermission checks if API key has permission.
func (ac *AccessControl) CheckAPIKeyPermission(keyID string, scope Permission) error {
	ac.mu.RLock()
	apiKey, exists := ac.apiKeys[keyID]
	ac.mu.RUnlock()
	if !exists {
		return errors.New("API key not found")
	}
	if !apiKey.IsValid() {
		return errors.New("API key is invalid or expired")
	}
	if !apiKey.HasScope(scope) {
		return fmt.Errorf("API key does not have scope: %s", scope)
	}
	return nil
}

// AuditContext contains context for audit logging.
type AuditContext struct {
	UserID    string
	SessionID string
	IP        string
	UserAgent string
	Action    string
}

// AuthenticationResult represents the result of authentication.
type AuthenticationResult struct {
	Success      bool
	User         *User
	Session      *Session
	RequiresMFA  bool
	Error        string
	FailedReason string
}

// RateLimiter is a bounded, thread-safe fixed-window limiter (legacy model;
// the API uses licensing.RateLimiter).
type RateLimiter struct {
	mu       sync.Mutex
	requests map[string][]time.Time
	limit    int
	window   time.Duration
	maxKeys  int
}

// NewRateLimiter creates a rate limiter.
func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	if limit <= 0 {
		limit = 60
	}
	if window <= 0 {
		window = time.Minute
	}
	return &RateLimiter{requests: map[string][]time.Time{}, limit: limit, window: window, maxKeys: 10000}
}

// Allow checks if request is allowed.
func (r *RateLimiter) Allow(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-r.window)
	valid := r.requests[key][:0]
	for _, t := range r.requests[key] {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	if len(valid) >= r.limit {
		r.requests[key] = valid
		return false
	}
	if _, exists := r.requests[key]; !exists && len(r.requests) >= r.maxKeys {
		for k, times := range r.requests {
			if len(times) == 0 || !times[len(times)-1].After(cutoff) {
				delete(r.requests, k)
			}
		}
		if len(r.requests) >= r.maxKeys {
			return false
		}
	}
	r.requests[key] = append(valid, now)
	return true
}

// Reset resets rate limit for a key.
func (r *RateLimiter) Reset(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.requests, key)
}
