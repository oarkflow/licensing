package licensing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/oarkflow/licensing/pkg/audit"
	"github.com/oarkflow/licensing/pkg/auth"
	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
	email "github.com/oarkflow/licensing/pkg/email"
	"github.com/oarkflow/licensing/pkg/utils"
	_ "modernc.org/sqlite"
)

type Server struct {
	lm                  *LicenseManager
	port                string
	rateLimiter         *RateLimiter
	legacyAPIKeyHashes  [][]byte
	tlsCertPath         string
	tlsKeyPath          string
	clientCAPath        string
	allowInsecureHTTP   bool
	webHandler          http.Handler     // Optional web UI handler
	sessionValidator    SessionValidator // Optional session validator for cookie-based auth
	emailTemplateLoader *EmailTemplateLoader
	// In-memory client sessions (for client authentication). Persist via storage in future.
	clientSessions    map[string]*ClientSession
	clientSessionsMu  sync.RWMutex
	deviceChallenges  map[string]*DeviceChallenge
	deviceChallengeMu sync.Mutex
	metrics           *serverMetrics
	auditLogger       *audit.AuditLogger
	auditIncludePing  bool
	auditDB           *sql.DB
	emailQueueCancel  context.CancelFunc
	emailQueueWG      sync.WaitGroup
	emailMu           sync.Mutex
	emailStopped      bool
	emailStopDone     chan struct{}
	httpMu            sync.Mutex
	httpServer        *http.Server
	shuttingDown      bool
	healthCacheMu     sync.Mutex
	healthCacheValue  int
	healthCacheAt     time.Time
}

type serverMetrics struct {
	startedAt            time.Time
	requestsTotal        atomic.Uint64
	requestsLive         atomic.Uint64
	requests2xx          atomic.Uint64
	requests4xx          atomic.Uint64
	requests5xx          atomic.Uint64
	latencyNanos         atomic.Uint64
	responseBytes        atomic.Uint64
	auditWriteFailures   atomic.Uint64
	rateLimitHits        atomic.Uint64
	activationRequests   atomic.Uint64
	verificationRequests atomic.Uint64
	emailQueueSent       atomic.Uint64
	emailQueueFailures   atomic.Uint64
	emailQueueRetries    atomic.Uint64
}

// SessionValidator validates session cookies for authentication
type SessionValidator interface {
	ValidateSession(sessionID string) (userID string, username string, ok bool)
}

type adminUserResponse struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Role      string    `json:"role,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type apiKeyMetadata struct {
	ID             string    `json:"id"`
	UserID         string    `json:"user_id"`
	ClientID       string    `json:"client_id,omitempty"`
	Prefix         string    `json:"prefix"`
	Scopes         []string  `json:"scopes,omitempty"`
	AllowedIPs     []string  `json:"allowed_ips,omitempty"`
	AllowedOrigins []string  `json:"allowed_origins,omitempty"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	LastUsed       time.Time `json:"last_used_at,omitempty"`
}

type apiKeyIssueResponse struct {
	Token    string         `json:"token"`
	Metadata apiKeyMetadata `json:"metadata"`
}

type emailDispatchResult struct {
	Queued    bool   `json:"queued"`
	Sent      bool   `json:"sent,omitempty"`
	MessageID string `json:"message_id,omitempty"`
	Error     string `json:"error,omitempty"`
}

type DeviceChallenge struct {
	ID        string    `json:"challenge_id"`
	Nonce     string    `json:"nonce"`
	Purpose   string    `json:"purpose"`
	ExpiresAt time.Time `json:"expires_at"`
	Used      bool      `json:"-"`
}

type deviceChallengeRequest struct {
	Purpose string `json:"purpose"`
}

func newAdminUserResponse(user *AdminUser) adminUserResponse {
	if user == nil {
		return adminUserResponse{}
	}
	return adminUserResponse{
		ID:        user.ID,
		Username:  user.Username,
		CreatedAt: user.CreatedAt,
		UpdatedAt: user.UpdatedAt,
	}
}

func newAPIKeyMetadata(record *APIKeyRecord) apiKeyMetadata {
	if record == nil {
		return apiKeyMetadata{}
	}
	return apiKeyMetadata{
		ID:             record.ID,
		UserID:         record.UserID,
		ClientID:       record.ClientID,
		Prefix:         record.Prefix,
		Scopes:         record.Scopes,
		AllowedIPs:     record.AllowedIPs,
		AllowedOrigins: record.AllowedOrigins,
		ExpiresAt:      record.ExpiresAt,
		CreatedAt:      record.CreatedAt,
		LastUsed:       record.LastUsed,
	}
}

// apiKeyOptionsFromRequest validates key-creation input. Defaults are
// least-privilege (v0.2.0): no scopes requested means licenses:read only
// (never admin:*), and every key expires (default 90 days, max 365).
// Granting admin:* is checked against the creator in the handler.
func apiKeyOptionsFromRequest(req createAPIKeyRequest) (APIKeyOptions, error) {
	var opts APIKeyOptions
	opts.Scopes = normalizeStringList(req.Scopes)
	opts.AllowedIPs = normalizeStringList(req.AllowedIPs)
	opts.AllowedOrigins = normalizeStringList(req.AllowedOrigins)
	if len(opts.Scopes) == 0 {
		opts.Scopes = []string{"licenses:read"}
	}
	for i, scope := range opts.Scopes {
		scope = strings.ToLower(strings.TrimSpace(scope))
		if !auth.KnownScopes[scope] {
			return opts, fmt.Errorf("unknown scope %q", scope)
		}
		opts.Scopes[i] = scope
	}
	for _, raw := range opts.AllowedIPs {
		if strings.Contains(raw, "/") {
			if _, _, err := net.ParseCIDR(raw); err != nil {
				return opts, fmt.Errorf("invalid allowed IP CIDR %q", raw)
			}
			continue
		}
		if net.ParseIP(raw) == nil {
			return opts, fmt.Errorf("invalid allowed IP %q", raw)
		}
	}
	if strings.TrimSpace(req.ExpiresAt) != "" {
		expiresAt, err := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt))
		if err != nil {
			return opts, fmt.Errorf("expires_at must be RFC3339")
		}
		opts.ExpiresAt = expiresAt
	}
	if req.TTLHours > 0 {
		opts.ExpiresAt = time.Now().Add(time.Duration(req.TTLHours) * time.Hour)
	}
	if opts.ExpiresAt.IsZero() {
		opts.ExpiresAt = time.Now().Add(90 * 24 * time.Hour)
	}
	if !opts.ExpiresAt.After(time.Now()) {
		return opts, fmt.Errorf("expires_at must be in the future")
	}
	if opts.ExpiresAt.After(time.Now().Add(365 * 24 * time.Hour)) {
		return opts, fmt.Errorf("api key expiry must be within 365 days")
	}
	return opts, nil
}

func NewServer(lm *LicenseManager, port string, apiKeys []string, limiter *RateLimiter, tlsCertPath, tlsKeyPath, clientCAPath string, allowInsecure bool) (*Server, error) {
	var hashes [][]byte
	var err error
	if len(apiKeys) > 0 {
		hashes, err = utils.HashAPIKeys(apiKeys)
		if err != nil {
			return nil, err
		}
	}
	if limiter == nil {
		limiter = NewRateLimiter(60, time.Minute)
	}
	if !allowInsecure && (strings.TrimSpace(tlsCertPath) == "" || strings.TrimSpace(tlsKeyPath) == "") {
		return nil, fmt.Errorf("tls cert/key required unless insecure HTTP is enabled for local development; set LICENSE_SERVER_ALLOW_INSECURE_HTTP=1 or pass --allow-insecure-http")
	}
	// Initialize email template loader with embedded templates
	// This allows the server to run as a standalone binary
	emailTemplateLoader := NewEmailTemplateLoader(TemplatesFS)
	if err := emailTemplateLoader.LoadTemplates(); err != nil {
		return nil, fmt.Errorf("failed to load email templates: %w", err)
	}

	server := &Server{
		lm:                  lm,
		port:                port,
		rateLimiter:         limiter,
		legacyAPIKeyHashes:  hashes,
		tlsCertPath:         tlsCertPath,
		tlsKeyPath:          tlsKeyPath,
		clientCAPath:        clientCAPath,
		allowInsecureHTTP:   allowInsecure,
		emailTemplateLoader: emailTemplateLoader,
		clientSessions:      map[string]*ClientSession{},
		deviceChallenges:    map[string]*DeviceChallenge{},
		metrics:             &serverMetrics{startedAt: time.Now()},
	}
	if err := server.initAuditLogger(); err != nil {
		return nil, err
	}
	return server, nil
}

// SetWebHandler sets an optional web UI handler for the server
// The web handler will handle all non-API routes (everything not starting with /api/ or /health)
func (s *Server) SetWebHandler(h http.Handler) {
	s.webHandler = h
}

// SetSessionValidator sets an optional session validator for cookie-based authentication
func (s *Server) SetSessionValidator(v SessionValidator) {
	s.sessionValidator = v
}

// clientIP ignores X-Forwarded-For unless the direct peer is a
// configured trusted proxy (LICENSE_TRUSTED_PROXIES). See pkg/auth.
func clientIP(r *http.Request) string {
	return auth.ClientIP(r)
}

func isSecureRequest(r *http.Request) bool {
	return auth.SecureRequest(r)
}

func (s *Server) enforceRateLimit(w http.ResponseWriter, r *http.Request) bool {
	if s.rateLimiter == nil {
		return true
	}
	ip := clientIP(r)

	// Authenticated admin (session or scoped API key): per-account bucket
	// in addition to the IP bucket, so one account cannot hide behind
	// rotating IPs and one IP cannot exhaust another account's budget.
	if actor := s.actorFromRequest(r); actor != nil {
		if allowed, retry := s.rateLimiter.AllowWithRetryAfter("acct:"+actor.UserID, s.rateLimiter.adminMaxReqs); !allowed {
			s.recordRateLimitHit(r, "admin_account")
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
			s.respondError(w, http.StatusTooManyRequests, "Too many requests")
			return false
		}
		if allowed, retry := s.rateLimiter.AllowWithRetryAfter("admin:"+ip, s.rateLimiter.adminMaxReqs); !allowed {
			s.recordRateLimitHit(r, "admin")
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
			s.respondError(w, http.StatusTooManyRequests, "Too many requests")
			return false
		}
		return true
	}

	if !s.allowByRequestClass(ip, r) {
		s.recordRateLimitHit(r, "default")
		w.Header().Set("Retry-After", "60")
		s.respondError(w, http.StatusTooManyRequests, "Too many requests")
		return false
	}
	return true
}

func (s *Server) enforceClientRateLimit(w http.ResponseWriter, r *http.Request) bool {
	if s.rateLimiter == nil {
		return true
	}
	ip := clientIP(r)
	if !s.allowByRequestClass(ip, r) {
		s.recordRateLimitHit(r, "client")
		w.Header().Set("Retry-After", "60")
		s.respondClientError(w, http.StatusTooManyRequests, "Too many requests", nil)
		return false
	}
	return true
}

func (s *Server) allowByRequestClass(ip string, r *http.Request) bool {
	path := ""
	if r != nil && r.URL != nil {
		path = r.URL.Path
	}
	switch {
	case path == "/api/activate":
		return s.rateLimiter.AllowActivation(ip)
	case path == "/api/verify":
		return s.rateLimiter.AllowVerification(ip)
	case strings.HasPrefix(path, "/api/client/auth/"), path == "/api/trial", path == "/api/trial/check":
		return s.rateLimiter.AllowWithLimit("auth:"+ip, s.rateLimiter.clientAuthMaxReqs)
	default:
		return s.rateLimiter.Allow(ip)
	}
}

func (s *Server) recordRateLimitHit(r *http.Request, bucket string) {
	if s.metrics != nil {
		s.metrics.rateLimitHits.Add(1)
	}
	path := ""
	method := ""
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
		method = r.Method
		if r.URL != nil {
			path = r.URL.Path
		}
	}
	actorID, actorType := s.resolveAuditActor(r)
	event := audit.NewEvent(audit.EventAPIRateLimited, audit.SeverityWarning, "rate_limit", fmt.Sprintf("rate limit hit for %s", path)).
		WithActor(actorID, actorType, clientIP(r)).
		WithResult("failure").
		WithMetadata("path", path).
		WithMetadata("method", method).
		WithMetadata("bucket", bucket)
	s.auditLog(ctx, event)
}

// authorizeAdmin authenticates (session role or API-key scopes — one
// model, see pkg/auth) and authorizes against the scope the route needs.
// Cookie-authenticated mutations also pass the CSRF Origin check.
func (s *Server) authorizeAdmin(w http.ResponseWriter, r *http.Request) bool {
	requiredScope := requiredAdminScope(r)
	actor := s.actorFromRequest(r)
	if actor != nil {
		if actor.Via == "api_key" {
			// Key must also satisfy its own IP/origin restrictions, and
			// empty scopes deny (legacy empty-scope keys no longer pass).
			record := &APIKeyRecord{ID: actor.KeyID, Scopes: actor.Scopes}
			if full, err := s.apiKeyRecordByID(r.Context(), actor.KeyID); err == nil && full != nil {
				record = full
			}
			if !s.apiKeyAllowedForRequest(record, r, requiredScope) {
				s.respondError(w, http.StatusForbidden, "Forbidden: insufficient scope")
				s.auditUnauthorized(r, requiredScope)
				return false
			}
			return true
		}
		if !auth.ScopesAllow(actor.Scopes, requiredScope) {
			s.respondError(w, http.StatusForbidden, "Forbidden: insufficient scope")
			s.auditUnauthorized(r, requiredScope)
			return false
		}
		if actor.Via == "session" && !csrfCheck(r) {
			s.respondError(w, http.StatusForbidden, "Forbidden: origin check failed")
			s.auditUnauthorized(r, requiredScope)
			return false
		}
		return true
	}
	s.respondError(w, http.StatusUnauthorized, "Unauthorized")
	s.auditUnauthorized(r, requiredScope)
	return false
}

func (s *Server) auditUnauthorized(r *http.Request, requiredScope string) {
	actorID, actorType := s.resolveAuditActor(r)
	s.auditLog(r.Context(), audit.NewEvent(audit.EventSecurityUnauthorized, audit.SeverityWarning, "admin_authorize", fmt.Sprintf("unauthorized admin request: %s %s", r.Method, r.URL.Path)).
		WithActor(actorID, actorType, clientIP(r)).
		WithResult("failure").
		WithMetadata("path", r.URL.Path).
		WithMetadata("required_scope", requiredScope))
}

// apiKeyRecordByID finds a key record by ID via its owner listing.
// INTEGRATOR: add Storage.GetAPIKeyByID; this scan is O(keys of owner).
func (s *Server) apiKeyRecordByID(ctx context.Context, keyID string) (*APIKeyRecord, error) {
	users, err := s.lm.ListAdminUsers(ctx)
	if err != nil {
		return nil, err
	}
	for _, user := range users {
		keys, err := s.lm.Storage().ListAPIKeysByUser(ctx, user.ID)
		if err != nil {
			continue
		}
		for _, key := range keys {
			if key.ID == keyID {
				return key, nil
			}
		}
	}
	return nil, fmt.Errorf("api key not found")
}

// requiredAdminScope maps every admin route to the scope it needs.
// Billing, signing-key and admin-user routes have their own scopes —
// they no longer fall back to generic admin:read/write.
func requiredAdminScope(r *http.Request) string {
	if r == nil || r.URL == nil {
		return "admin:*"
	}
	path := strings.TrimSpace(r.URL.Path)
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	read := method == http.MethodGet || method == http.MethodHead
	verb := "write"
	if read {
		verb = "read"
	}
	switch {
	case strings.HasPrefix(path, "/api/billing/gateways"):
		if read {
			return "billing:read"
		}
		return "billing:gateway"
	case strings.HasPrefix(path, "/api/billing/approvals"):
		if read {
			return "billing:read"
		}
		return "billing:approval"
	case strings.HasPrefix(path, "/api/billing/"):
		return "billing:" + verb
	case strings.HasPrefix(path, "/api/admin/signing-keys"):
		return "signing:" + verb
	case strings.HasPrefix(path, "/api/admin/audit"):
		return "audit:read"
	case strings.HasPrefix(path, "/api/admin/"):
		return "admin:" + verb
	case strings.HasPrefix(path, "/api/licenses/offline-token"), strings.HasPrefix(path, "/api/licenses/offline-validate"), strings.HasPrefix(path, "/api/licenses/offline-tokens"), strings.HasPrefix(path, "/api/licenses/offline-logs"):
		return "licenses:" + verb
	case strings.HasPrefix(path, "/api/licenses"):
		return "licenses:" + verb
	case strings.HasPrefix(path, "/api/subscriptions"), path == "/api/subscribe":
		return "subscriptions:" + verb
	case strings.HasPrefix(path, "/api/clients"):
		return "clients:" + verb
	case strings.HasPrefix(path, "/api/products"), strings.HasPrefix(path, "/api/entitlements"):
		return "catalog:" + verb
	case strings.HasPrefix(path, "/api/coupons"):
		return "coupons:" + verb
	default:
		return "admin:" + verb
	}
}

func scopeMatches(granted, required string) bool {
	return auth.ScopeMatches(granted, required)
}

func (s *Server) apiKeyAllowedForRequest(record *APIKeyRecord, r *http.Request, requiredScope string) bool {
	if record == nil {
		return false
	}
	// Empty scopes deny. Expiry is enforced here too (defense in depth;
	// ValidateAPIKeyRecord also checks it).
	if len(record.Scopes) == 0 {
		return false
	}
	if !record.ExpiresAt.IsZero() && time.Now().After(record.ExpiresAt) {
		return false
	}
	if !auth.ScopesAllow(record.Scopes, requiredScope) {
		return false
	}
	if len(record.AllowedOrigins) > 0 {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			origin = strings.TrimSpace(r.Header.Get("Referer"))
		}
		origin = strings.TrimRight(origin, "/")
		matched := false
		for _, allowed := range record.AllowedOrigins {
			if strings.TrimRight(strings.TrimSpace(allowed), "/") == origin {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if len(record.AllowedIPs) > 0 {
		ip := net.ParseIP(clientIP(r))
		if ip == nil {
			return false
		}
		matched := false
		for _, raw := range record.AllowedIPs {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if strings.Contains(raw, "/") {
				if _, network, err := net.ParseCIDR(raw); err == nil && network.Contains(ip) {
					matched = true
					break
				}
				continue
			}
			if allowedIP := net.ParseIP(raw); allowedIP != nil && allowedIP.Equal(ip) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// decodeJSONBody decodes exactly one JSON object with unknown fields
// rejected (mass-assignment guard) under a size limit.
func (s *Server) decodeJSONBody(w http.ResponseWriter, r *http.Request, dst interface{}, limit int64) bool {
	body := http.MaxBytesReader(w, r.Body, limit)
	defer body.Close()
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		s.respondError(w, http.StatusBadRequest, "Invalid request body")
		return false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		s.respondError(w, http.StatusBadRequest, "Request body must contain a single JSON object")
		return false
	}
	return true
}

func (s *Server) respondJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Printf("failed to write JSON response: %v", err)
	}
}

func (s *Server) respondError(w http.ResponseWriter, status int, message string, details ...map[string]interface{}) {
	if len(details) > 0 && details[0] != nil {
		s.respondJSON(w, status, map[string]interface{}{
			"error":   message,
			"details": details[0],
		})
	} else {
		s.respondJSON(w, status, map[string]string{"error": message})
	}
}

func (s *Server) respondClientJSON(w http.ResponseWriter, status int, payload interface{}, transportKey []byte) {
	w.Header().Set("Content-Type", "application/json")
	if len(transportKey) == 32 {
		data, err := json.Marshal(payload)
		if err != nil {
			log.Printf("failed to marshal secure payload: %v", err)
			s.respondError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		envelope, err := utils.EncryptEnvelope(transportKey, data)
		if err != nil {
			log.Printf("failed to encrypt payload: %v", err)
			s.respondError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		w.Header().Set("X-License-Secure", "1")
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(envelope); err != nil {
			log.Printf("failed to write secure response: %v", err)
		}
		return
	}
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Printf("failed to write JSON response: %v", err)
	}
}

func (s *Server) respondClientError(w http.ResponseWriter, status int, message string, transportKey []byte, details ...map[string]interface{}) {
	var payload interface{}
	if len(details) > 0 && details[0] != nil {
		payload = map[string]interface{}{
			"error":   message,
			"details": details[0],
		}
	} else {
		payload = map[string]string{"error": message}
	}

	if len(transportKey) == 32 {
		s.respondClientJSON(w, status, payload, transportKey)
		return
	}
	s.respondJSON(w, status, payload)
}

func (s *Server) enqueueEmailWithAttachments(ctx context.Context, to, subject, htmlBody, textBody string, metadata map[string]string, attachments []*email.EmailAttachment) (*emailDispatchResult, error) {
	to = strings.TrimSpace(to)
	if to == "" {
		return nil, fmt.Errorf("recipient email is required")
	}
	storage := s.lm.Storage()
	if storage == nil {
		return nil, fmt.Errorf("email storage backend unavailable")
	}
	msg := &email.EmailMessage{
		ID:           uuid.New().String(),
		To:           to,
		Subject:      subject,
		RenderedHTML: htmlBody,
		RenderedText: textBody,
		Status:       email.MessageStatusQueued,
		MaxRetries:   3,
		Metadata:     metadata,
		Attachments:  attachments,
	}
	if err := storage.EnqueueEmail(ctx, msg); err != nil {
		return nil, err
	}
	return &emailDispatchResult{Queued: true, MessageID: msg.ID}, nil
}

// SendEmailNow sends an email immediately using the first active SMTP provider
func (s *Server) SendEmailNow(ctx context.Context, to, subject, htmlBody, textBody string, attachments []*email.EmailAttachment) (*emailDispatchResult, error) {
	return s.sendEmailNow(ctx, to, subject, htmlBody, textBody, attachments)
}

// EmailTemplateLoader returns the email template loader
func (s *Server) EmailTemplateLoader() *EmailTemplateLoader {
	return s.emailTemplateLoader
}

// sendEmailNow sends an email immediately using the first active SMTP provider
func (s *Server) sendEmailNow(ctx context.Context, to, subject, htmlBody, textBody string, attachments []*email.EmailAttachment) (*emailDispatchResult, error) {
	validatedTo, err := validateMailbox(to)
	if err != nil {
		return nil, err
	}
	to = validatedTo
	subject = sanitizeEmailHeader(subject)

	storage := s.lm.Storage()
	if storage == nil {
		return nil, fmt.Errorf("storage backend unavailable")
	}

	// Get an active email provider (only enabled ones)
	providers, err := storage.ListEmailProviders(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("failed to list email providers: %w", err)
	}
	log.Printf("📧 Found %d enabled email providers", len(providers))
	if len(providers) == 0 {
		// Check if any providers exist but are disabled
		allProviders, checkErr := storage.ListEmailProviders(ctx, true)
		if checkErr == nil && len(allProviders) > 0 {
			return nil, fmt.Errorf("email provider(s) exist but none are enabled - please enable an SMTP provider in /messaging/providers")
		}
		return nil, fmt.Errorf("no email providers configured - please configure an SMTP provider in /messaging/providers")
	}

	// Use the first active SMTP provider (prefer default if available)
	var provider *email.EmailProvider
	for _, p := range providers {
		log.Printf("📧 Checking provider: %s (type=%s, enabled=%t, default=%t)", p.Name, p.Type, p.Enabled, p.IsDefault)
		if p.Type == email.ProviderTypeSMTP && p.Enabled {
			if p.IsDefault {
				provider = p
				break
			}
			if provider == nil {
				provider = p
			}
		}
	}
	if provider == nil {
		return nil, fmt.Errorf("no active SMTP provider found - please enable an SMTP provider in /messaging/providers")
	}
	log.Printf("📧 Using email provider: %s (%s)", provider.Name, provider.Slug)

	// Extract SMTP config
	config := provider.Config
	host := getConfigString(config, "host")
	port := getConfigInt(config, "port", 587)
	username := getConfigString(config, "username")
	password := getConfigString(config, "password")
	fromEmail := getConfigString(config, "from_email")
	fromName := getConfigString(config, "from_name")
	useTLS := getConfigBool(config, "use_tls")
	startTLS := getConfigBool(config, "start_tls")
	skipVerify := getConfigBool(config, "skip_tls_verify")
	timeout := time.Duration(getConfigInt(config, "timeout_seconds", 30)) * time.Second

	if host == "" {
		return nil, fmt.Errorf("SMTP host not configured")
	}
	if fromEmail == "" {
		return nil, fmt.Errorf("from_email not configured")
	}
	if validatedFrom, err := validateMailbox(fromEmail); err == nil {
		fromEmail = validatedFrom
	} else {
		return nil, fmt.Errorf("from_email is invalid")
	}
	fromName = sanitizeEmailHeader(fromName)
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("SMTP port is invalid")
	}

	// Build the email message
	msgID := uuid.New().String()
	boundary := fmt.Sprintf("===%s===", msgID)

	var msgBuilder strings.Builder

	// Headers
	if fromName != "" {
		msgBuilder.WriteString(fmt.Sprintf("From: %s <%s>\r\n", fromName, fromEmail))
	} else {
		msgBuilder.WriteString(fmt.Sprintf("From: %s\r\n", fromEmail))
	}
	msgBuilder.WriteString(fmt.Sprintf("To: %s\r\n", to))
	msgBuilder.WriteString(fmt.Sprintf("Subject: %s\r\n", subject))
	msgBuilder.WriteString(fmt.Sprintf("Message-ID: <%s@%s>\r\n", msgID, host))
	msgBuilder.WriteString("MIME-Version: 1.0\r\n")

	hasAttachments := len(attachments) > 0

	if hasAttachments {
		msgBuilder.WriteString(fmt.Sprintf("Content-Type: multipart/mixed; boundary=\"%s\"\r\n", boundary))
		msgBuilder.WriteString("\r\n")

		// Text part
		if textBody != "" {
			msgBuilder.WriteString(fmt.Sprintf("--%s\r\n", boundary))
			msgBuilder.WriteString("Content-Type: text/plain; charset=\"utf-8\"\r\n")
			msgBuilder.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
			msgBuilder.WriteString(textBody)
			msgBuilder.WriteString("\r\n")
		}

		// HTML part
		if htmlBody != "" {
			msgBuilder.WriteString(fmt.Sprintf("--%s\r\n", boundary))
			msgBuilder.WriteString("Content-Type: text/html; charset=\"utf-8\"\r\n")
			msgBuilder.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
			msgBuilder.WriteString(htmlBody)
			msgBuilder.WriteString("\r\n")
		}

		// Attachments
		for _, att := range attachments {
			msgBuilder.WriteString(fmt.Sprintf("--%s\r\n", boundary))
			msgBuilder.WriteString(fmt.Sprintf("Content-Type: %s; name=\"%s\"\r\n", sanitizeEmailHeader(att.ContentType), sanitizeEmailHeader(att.Filename)))
			msgBuilder.WriteString("Content-Transfer-Encoding: base64\r\n")
			msgBuilder.WriteString(fmt.Sprintf("Content-Disposition: attachment; filename=\"%s\"\r\n\r\n", sanitizeEmailHeader(att.Filename)))
			msgBuilder.WriteString(base64.StdEncoding.EncodeToString(att.Data))
			msgBuilder.WriteString("\r\n")
		}

		msgBuilder.WriteString(fmt.Sprintf("--%s--\r\n", boundary))
	} else {
		// Simple multipart/alternative for text+html
		altBoundary := fmt.Sprintf("===alt%s===", msgID)
		msgBuilder.WriteString(fmt.Sprintf("Content-Type: multipart/alternative; boundary=\"%s\"\r\n", altBoundary))
		msgBuilder.WriteString("\r\n")

		if textBody != "" {
			msgBuilder.WriteString(fmt.Sprintf("--%s\r\n", altBoundary))
			msgBuilder.WriteString("Content-Type: text/plain; charset=\"utf-8\"\r\n\r\n")
			msgBuilder.WriteString(textBody)
			msgBuilder.WriteString("\r\n")
		}

		if htmlBody != "" {
			msgBuilder.WriteString(fmt.Sprintf("--%s\r\n", altBoundary))
			msgBuilder.WriteString("Content-Type: text/html; charset=\"utf-8\"\r\n\r\n")
			msgBuilder.WriteString(htmlBody)
			msgBuilder.WriteString("\r\n")
		}

		msgBuilder.WriteString(fmt.Sprintf("--%s--\r\n", altBoundary))
	}

	// Connect to SMTP server (egress policy + validated-IP dial).
	tlsCfg, err := smtpTLSConfig(host, skipVerify)
	if err != nil {
		return nil, err
	}
	rawConn, err := dialSMTP(ctx, host, port, timeout)
	if err != nil {
		return nil, fmt.Errorf("SMTP dial failed: %w", err)
	}
	var conn net.Conn = rawConn
	if useTLS {
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, fmt.Errorf("SMTP TLS handshake failed: %w", err)
		}
		conn = tlsConn
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return nil, fmt.Errorf("SMTP client init failed: %w", err)
	}
	defer client.Close()

	// STARTTLS is fail-closed when configured: no plaintext fallback,
	// and credentials are never sent over an unencrypted connection
	// unless the operator explicitly opted into plaintext SMTP.
	if !useTLS && startTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return nil, fmt.Errorf("SMTP server does not advertise STARTTLS")
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return nil, fmt.Errorf("SMTP STARTTLS failed: %w", err)
		}
	}
	if !useTLS && !startTLS && username != "" && !envBoolDefault("LICENSE_SMTP_ALLOW_PLAINTEXT_AUTH", false) {
		return nil, fmt.Errorf("refusing to send SMTP credentials without TLS; enable use_tls/start_tls or set LICENSE_SMTP_ALLOW_PLAINTEXT_AUTH=1 for a trusted internal relay")
	}

	// Auth if credentials provided
	if username != "" {
		auth := smtp.PlainAuth("", username, password, host)
		if err := client.Auth(auth); err != nil {
			return nil, fmt.Errorf("SMTP auth failed: %w", err)
		}
	}

	// Send the email
	if err := client.Mail(fromEmail); err != nil {
		return nil, fmt.Errorf("SMTP MAIL FROM failed: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return nil, fmt.Errorf("SMTP RCPT TO failed: %w", err)
	}

	wc, err := client.Data()
	if err != nil {
		return nil, fmt.Errorf("SMTP DATA failed: %w", err)
	}

	if _, err := io.WriteString(wc, msgBuilder.String()); err != nil {
		wc.Close()
		return nil, fmt.Errorf("SMTP write failed: %w", err)
	}
	if err := wc.Close(); err != nil {
		return nil, fmt.Errorf("SMTP close data failed: %w", err)
	}

	// Try to quit gracefully, but don't fail if quit fails
	// Some SMTP servers may not support QUIT or may have already closed the connection
	if err := client.Quit(); err != nil {
		// Log at debug level since this is often expected behavior
		log.Printf("Debug: SMTP quit failed (but email sent successfully): %v", err)
	}

	return &emailDispatchResult{Queued: false, Sent: true, MessageID: msgID}, nil
}

func (s *Server) startEmailQueueWorker() {
	if !envBoolDefault("LICENSE_SERVER_EMAIL_QUEUE_ENABLED", true) {
		log.Printf("📭 Email queue worker disabled")
		return
	}
	if s.lm == nil || s.lm.Storage() == nil {
		log.Printf("📭 Email queue worker skipped: storage unavailable")
		return
	}
	interval := envDurationDefault("LICENSE_SERVER_EMAIL_QUEUE_POLL_INTERVAL", 15*time.Second)
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.emailMu.Lock()
	if s.emailStopped {
		s.emailMu.Unlock()
		cancel()
		return
	}
	s.emailQueueCancel = cancel
	s.emailQueueWG.Add(1)
	s.emailMu.Unlock()
	go func() {
		defer s.emailQueueWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		log.Printf("📬 Email queue worker started (poll interval: %s)", interval)
		for {
			s.processQueuedEmailBatch(ctx)
			select {
			case <-ctx.Done():
				log.Printf("📭 Email queue worker stopped")
				return
			case <-ticker.C:
			}
		}
	}()
}

// stopEmailQueueWorker is idempotent and concurrency-safe: the first
// caller cancels and waits, concurrent callers wait for that to finish,
// and a worker started after stop is refused (see startEmailQueueWorker).
func (s *Server) stopEmailQueueWorker() {
	s.emailMu.Lock()
	if s.emailStopped {
		done := s.emailStopDone
		s.emailMu.Unlock()
		if done != nil {
			<-done
		}
		return
	}
	s.emailStopped = true
	s.emailStopDone = make(chan struct{})
	done := s.emailStopDone
	cancel := s.emailQueueCancel
	s.emailQueueCancel = nil
	s.emailMu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.emailQueueWG.Wait()
	close(done)
}

// Shutdown drains in-flight HTTP requests and stops the email queue
// worker. It is safe to call before Start (Start then returns nil
// without serving) and more than once. Audit/email flushing is Flush.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.httpMu.Lock()
	s.shuttingDown = true
	srv := s.httpServer
	s.httpMu.Unlock()
	var err error
	if srv != nil {
		err = srv.Shutdown(ctx)
	}
	s.stopEmailQueueWorker()
	return err
}

// Flush processes one bounded drain of due queued email, stops the
// email worker, and flushes the audit logger. Call after Shutdown;
// queued-but-not-due or failed mail stays persisted for the next start
// (never silently dropped). Safe to call when no worker/audit logger
// is configured.
func (s *Server) Flush(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var errs []error
	if s.lm != nil && s.lm.Storage() != nil && envBoolDefault("LICENSE_SERVER_EMAIL_QUEUE_ENABLED", true) {
		// Bounded drain: at most 10 batches (each capped by
		// LICENSE_SERVER_EMAIL_QUEUE_MAX_PER_TICK) or ctx expiry.
		for i := 0; i < 10 && ctx.Err() == nil; i++ {
			before := uint64(0)
			if s.metrics != nil {
				before = s.metrics.emailQueueSent.Load() + s.metrics.emailQueueFailures.Load() + s.metrics.emailQueueRetries.Load()
			}
			s.processQueuedEmailBatch(ctx)
			if s.metrics == nil {
				break
			}
			after := s.metrics.emailQueueSent.Load() + s.metrics.emailQueueFailures.Load() + s.metrics.emailQueueRetries.Load()
			if after == before {
				break // queue empty (or lease failed; logged by batch)
			}
		}
	}
	s.stopEmailQueueWorker()
	if s.auditLogger != nil {
		if err := s.auditLogger.Flush(ctx); err != nil {
			errs = append(errs, fmt.Errorf("flush audit logger: %w", err))
		}
	}
	// The server owns the audit DB handle it opened in initAuditLogger.
	if s.auditDB != nil {
		if err := s.auditDB.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close audit db: %w", err))
		}
		s.auditDB = nil
	}
	return errors.Join(errs...)
}

func (s *Server) processQueuedEmailBatch(ctx context.Context) {
	maxPerTick := envIntOrDefault("LICENSE_SERVER_EMAIL_QUEUE_MAX_PER_TICK", 10)
	if maxPerTick <= 0 {
		maxPerTick = 10
	}
	for i := 0; i < maxPerTick; i++ {
		if ctx.Err() != nil {
			return
		}
		msg, err := s.lm.Storage().LeaseNextEmail(ctx, time.Now().UTC())
		if err != nil {
			log.Printf("email queue lease failed: %v", err)
			return
		}
		if msg == nil {
			return
		}
		s.processQueuedEmail(ctx, msg)
	}
}

func (s *Server) processQueuedEmail(ctx context.Context, msg *email.EmailMessage) {
	if msg == nil {
		return
	}
	if _, err := s.sendEmailNow(ctx, msg.To, msg.Subject, msg.RenderedHTML, msg.RenderedText, msg.Attachments); err != nil {
		s.markQueuedEmailFailed(ctx, msg, err)
		return
	}
	msg.Status = email.MessageStatusSent
	msg.LastError = ""
	msg.UpdatedAt = time.Now().UTC()
	if err := s.lm.Storage().UpdateEmailMessage(ctx, msg); err != nil {
		log.Printf("failed to mark queued email %s as sent: %v", msg.ID, err)
		if s.metrics != nil {
			s.metrics.emailQueueFailures.Add(1)
		}
		return
	}
	if s.metrics != nil {
		s.metrics.emailQueueSent.Add(1)
	}
}

func (s *Server) markQueuedEmailFailed(ctx context.Context, msg *email.EmailMessage, sendErr error) {
	now := time.Now().UTC()
	msg.RetryCount++
	msg.LastError = sendErr.Error()
	msg.UpdatedAt = now
	if msg.MaxRetries <= 0 {
		msg.MaxRetries = 3
	}
	if msg.RetryCount >= msg.MaxRetries {
		msg.Status = email.MessageStatusFailed
		if s.metrics != nil {
			s.metrics.emailQueueFailures.Add(1)
		}
	} else {
		msg.Status = email.MessageStatusRetrying
		msg.NextAttemptAt = now.Add(emailRetryDelay(msg.RetryCount))
		if s.metrics != nil {
			s.metrics.emailQueueRetries.Add(1)
		}
	}
	if err := s.lm.Storage().UpdateEmailMessage(ctx, msg); err != nil {
		log.Printf("failed to update queued email %s after send failure: %v", msg.ID, err)
		if s.metrics != nil {
			s.metrics.emailQueueFailures.Add(1)
		}
	}
}

func emailRetryDelay(retryCount int) time.Duration {
	if retryCount <= 0 {
		return time.Minute
	}
	delay := time.Minute * time.Duration(1<<(retryCount-1))
	maxDelay := envDurationDefault("LICENSE_SERVER_EMAIL_QUEUE_MAX_RETRY_DELAY", 30*time.Minute)
	if maxDelay <= 0 {
		maxDelay = 30 * time.Minute
	}
	if delay > maxDelay {
		return maxDelay
	}
	return delay
}

func envDurationDefault(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil {
		log.Printf("invalid %s=%q, using %s: %v", key, raw, fallback, err)
		return fallback
	}
	return parsed
}

func envIntOrDefault(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		log.Printf("invalid %s=%q, using %d: %v", key, raw, fallback, err)
		return fallback
	}
	return parsed
}

// Helper functions for config parsing
func getConfigString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	val, ok := m[key]
	if !ok || val == nil {
		return ""
	}
	if s, ok := val.(string); ok {
		return strings.TrimSpace(s)
	}
	return fmt.Sprintf("%v", val)
}

func getConfigInt(m map[string]any, key string, defaultVal int) int {
	if m == nil {
		return defaultVal
	}
	val, ok := m[key]
	if !ok || val == nil {
		return defaultVal
	}
	switch v := val.(type) {
	case int:
		return v
	case float64:
		return int(v)
	case string:
		var i int
		fmt.Sscanf(v, "%d", &i)
		return i
	}
	return defaultVal
}

func getConfigBool(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	val, ok := m[key]
	if !ok || val == nil {
		return false
	}
	if b, ok := val.(bool); ok {
		return b
	}
	return false
}

// sendLicenseEmailToClient sends a license email to the client asynchronously
func (s *Server) sendLicenseEmailToClient(ctx context.Context, clientID string, license *License) {
	log.Printf("📧 Starting license email process for client %s", clientID)

	// Get client information
	client, err := s.lm.GetClient(ctx, clientID)
	if err != nil {
		log.Printf("❌ failed to get client %s for license email: %v", clientID, err)
		return
	}
	log.Printf("📧 Got client info: %s (%s)", client.Name, client.Email)

	// Get product information
	product, err := s.lm.Storage().GetProduct(ctx, license.ProductID)
	if err != nil {
		log.Printf("❌ failed to get product %s for license email: %v", license.ProductID, err)
		return
	}
	log.Printf("📧 Got product info: %s", product.Name)

	// Prepare minimal license data for email (only essential fields)
	minimalLicenseData := map[string]string{
		"email":       client.Email,
		"license_key": license.LicenseKey,
		"client_id":   license.ClientID,
	}
	licenseJSON, err := json.MarshalIndent(minimalLicenseData, "", "  ")
	if err != nil {
		log.Printf("failed to marshal license JSON for email: %v", err)
		return
	}

	// Prepare email template data
	clientLabel := client.Name
	if clientLabel == "" {
		clientLabel = client.Email
	}

	productLabel := product.Name
	if productLabel == "" {
		productLabel = product.Slug
	}

	licenseSubject := fmt.Sprintf("%s license credentials", productLabel)
	jsonBody := string(licenseJSON)

	// Render license email using template
	licenseTemplateData := EmailTemplateData{
		ClientName:  clientLabel,
		ProductName: productLabel,
		Email:       client.Email,
		LicenseJSON: jsonBody,
		SupportURL:  "https://support.example.com",
		DocsURL:     "https://docs.example.com",
	}

	licenseHTML, err := s.emailTemplateLoader.RenderTemplate("license_email", licenseTemplateData)
	if err != nil {
		log.Printf("failed to render license email template: %v", err)
		// Fallback to simple HTML if template rendering fails
		licenseHTML = fmt.Sprintf("<p>Hi %s,</p><p>Here are the license credentials for %s. We have also attached the <code>license.json</code> file to this email for your convenience.</p><pre style=\"padding:12px;background:#0f172a;color:#e2e8f0;border-radius:8px;white-space:pre-wrap;\">%s</pre><p>Keep this file private and secure.</p><p>Thanks,<br/>The Licensing Team</p>", html.EscapeString(clientLabel), html.EscapeString(productLabel), html.EscapeString(jsonBody))
	}

	licenseText := fmt.Sprintf("Hi %s,\n\nHere are the license credentials for %s. We have also attached the license.json file to this email for your convenience.\n\nKeep this file private and secure.\n\nThanks,\nThe Licensing Team", clientLabel, productLabel)

	// Create the JSON file attachment
	licenseAttachment := &email.EmailAttachment{
		Filename:    "license.json",
		ContentType: "application/json",
		Data:        licenseJSON,
		Size:        int64(len(licenseJSON)),
	}

	attachments := []*email.EmailAttachment{licenseAttachment}
	if res, err := s.sendEmailNow(ctx, client.Email, licenseSubject, licenseHTML, licenseText, attachments); err != nil {
		log.Printf("❌ failed to send license email for %s: %v", client.Email, err)
		queued, queueErr := s.enqueueEmailWithAttachments(ctx, client.Email, licenseSubject, licenseHTML, licenseText, map[string]string{
			"kind":       "license_credentials",
			"client_id":  client.ID,
			"license_id": license.ID,
			"product_id": license.ProductID,
		}, attachments)
		if queueErr != nil {
			log.Printf("❌ failed to queue license email for %s after send failure: %v", client.Email, queueErr)
			return
		}
		log.Printf("📬 license email queued for %s after send failure (message ID: %s)", client.Email, queued.MessageID)
	} else {
		log.Printf("✅ license email sent successfully to %s (message ID: %s)", client.Email, res.MessageID)
	}
}

func (s *Server) decodeClientJSONBody(w http.ResponseWriter, r *http.Request, dst interface{}, limit int64) ([]byte, bool) {
	body := http.MaxBytesReader(w, r.Body, limit)
	defer body.Close()
	payload, err := io.ReadAll(body)
	if err != nil {
		s.respondClientError(w, http.StatusBadRequest, "Failed to read request body", nil)
		return nil, false
	}
	fingerprint := strings.TrimSpace(r.Header.Get("X-Device-Fingerprint"))
	licenseKey := strings.TrimSpace(r.Header.Get("X-License-Key"))
	secure := strings.EqualFold(strings.TrimSpace(r.Header.Get("X-License-Secure")), "1")
	var transportKey []byte
	if secure {
		if fingerprint == "" || licenseKey == "" {
			s.respondClientError(w, http.StatusBadRequest, "Secure payload missing fingerprint or license key", nil)
			return nil, false
		}
		// Try current then previous transport key: if a verify response
		// carrying the rotated key was lost, the client still holds the
		// previous key and must not desync permanently. The response is
		// encrypted with whichever key decrypted the request.
		keys, err := s.lm.getDeviceTransportKeys(r.Context(), licenseKey, fingerprint)
		if err != nil || len(keys) == 0 {
			s.respondClientError(w, http.StatusUnauthorized, "Device not authorized for secure transport", nil)
			return nil, false
		}
		var envelope utils.SecureEnvelope
		if err := json.Unmarshal(payload, &envelope); err != nil {
			s.respondClientError(w, http.StatusBadRequest, "Invalid secure envelope", nil)
			return nil, false
		}
		decrypted := false
		for _, key := range keys {
			if plain, err := utils.DecryptEnvelope(key, &envelope); err == nil {
				payload, transportKey, decrypted = plain, key, true
				break
			}
		}
		if !decrypted {
			s.respondClientError(w, http.StatusBadRequest, "Failed to decrypt payload", nil)
			return nil, false
		}
	}
	if err := json.Unmarshal(payload, dst); err != nil {
		s.respondClientError(w, http.StatusBadRequest, "Invalid request body", transportKey, map[string]interface{}{
			"expected":         "Valid JSON object",
			"error_type":       "json_decode_failed",
			"parse_error":      err.Error(),
			"suggested_action": "Ensure the request body contains valid JSON",
		})
		return nil, false
	}
	return transportKey, true
}

func normalizeDeviceProofPurpose(purpose string) string {
	switch strings.ToLower(strings.TrimSpace(purpose)) {
	case DeviceProofPurposeActivate:
		return DeviceProofPurposeActivate
	case DeviceProofPurposeVerify:
		return DeviceProofPurposeVerify
	case DeviceProofPurposeTrial:
		return DeviceProofPurposeTrial
	case appVaultProofPurpose:
		return appVaultProofPurpose
	case couponProofPurpose:
		return couponProofPurpose
	default:
		return ""
	}
}

func (s *Server) handleDeviceChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondClientError(w, http.StatusMethodNotAllowed, "Method not allowed", nil)
		return
	}
	if !s.enforceClientRateLimit(w, r) {
		return
	}
	var req deviceChallengeRequest
	if !s.decodeJSONBody(w, r, &req, 8<<10) {
		return
	}
	purpose := normalizeDeviceProofPurpose(req.Purpose)
	if purpose == "" {
		s.respondError(w, http.StatusBadRequest, "invalid device challenge purpose")
		return
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		s.respondError(w, http.StatusInternalServerError, "failed to generate device challenge")
		return
	}
	challenge := &DeviceChallenge{
		ID:        uuid.New().String(),
		Nonce:     EncodeDeviceProofBytes(nonce),
		Purpose:   purpose,
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	s.deviceChallengeMu.Lock()
	if s.deviceChallenges == nil {
		s.deviceChallenges = map[string]*DeviceChallenge{}
	}
	now := time.Now()
	for id, existing := range s.deviceChallenges {
		if existing == nil || existing.Used || now.After(existing.ExpiresAt) {
			delete(s.deviceChallenges, id)
		}
	}
	if len(s.deviceChallenges) >= 10000 {
		s.deviceChallengeMu.Unlock()
		w.Header().Set("Retry-After", "60")
		s.respondError(w, http.StatusTooManyRequests, "Too many outstanding device challenges")
		return
	}
	s.deviceChallenges[challenge.ID] = challenge
	s.deviceChallengeMu.Unlock()

	s.respondJSON(w, http.StatusCreated, challenge)
}

func (s *Server) consumeDeviceChallenge(proof *DeviceProof, purpose string) error {
	if proof == nil {
		return fmt.Errorf("device proof required")
	}
	purpose = normalizeDeviceProofPurpose(purpose)
	if purpose == "" {
		return fmt.Errorf("invalid device proof purpose")
	}
	if normalizeDeviceProofPurpose(proof.Purpose) != purpose {
		return fmt.Errorf("device proof purpose mismatch")
	}
	s.deviceChallengeMu.Lock()
	defer s.deviceChallengeMu.Unlock()
	challenge, ok := s.deviceChallenges[strings.TrimSpace(proof.ChallengeID)]
	if !ok || challenge == nil {
		return fmt.Errorf("device challenge not found")
	}
	if challenge.Used {
		return fmt.Errorf("device challenge already used")
	}
	if time.Now().After(challenge.ExpiresAt) {
		delete(s.deviceChallenges, challenge.ID)
		return fmt.Errorf("device challenge expired")
	}
	if challenge.Purpose != purpose {
		return fmt.Errorf("device challenge purpose mismatch")
	}
	if challenge.Nonce != strings.TrimSpace(proof.Nonce) {
		return fmt.Errorf("device challenge nonce mismatch")
	}
	challenge.Used = true
	delete(s.deviceChallenges, challenge.ID)
	return nil
}

// withRecover turns handler panics into a generic 500 (never a dropped
// connection or a stack trace to the client).
func (s *Server) withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("panic recovered %s %s: %v", r.Method, r.URL.Path, recovered)
				s.respondError(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		w.Header().Set("X-Request-ID", uuid.New().String())
		next.ServeHTTP(w, r)
	})
}

func envBoolDefault(key string, defaultVal bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return defaultVal
	}
	switch strings.ToLower(raw) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func (s *Server) initAuditLogger() error {
	if !envBoolDefault("LICENSE_SERVER_AUDIT_ENABLED", true) {
		return nil
	}
	auditPath := strings.TrimSpace(os.Getenv("LICENSE_SERVER_AUDIT_DB_PATH"))
	if auditPath == "" {
		if sqlitePath := strings.TrimSpace(os.Getenv("LICENSE_SERVER_STORAGE_SQLITE_PATH")); sqlitePath != "" {
			auditPath = sqlitePath
		} else if homeDir, err := os.UserHomeDir(); err == nil {
			auditPath = filepath.Join(homeDir, ".licensing", "data", "audit.db")
		} else {
			auditPath = "./data/audit.db"
		}
	}
	if err := os.MkdirAll(filepath.Dir(auditPath), 0o700); err != nil {
		return fmt.Errorf("create audit directory: %w", err)
	}
	// WAL + busy_timeout: concurrent servers/tests sharing one audit DB
	// must wait briefly instead of failing SQLITE_BUSY on init.
	auditDSN := "file:" + auditPath + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", auditDSN)
	if err != nil {
		return fmt.Errorf("open audit sqlite db: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)
	storage, err := audit.NewSQLiteStorage(db)
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("initialize audit storage: %w", err)
	}
	bufferSize := 2000
	if raw := strings.TrimSpace(os.Getenv("LICENSE_SERVER_AUDIT_BUFFER_SIZE")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			bufferSize = parsed
		}
	}
	logger, err := audit.NewAuditLogger(&audit.AuditLoggerConfig{
		Storage: storage,
		// Async is only a queue for non-security events; security events
		// are always written synchronously by the logger (fail-closed).
		Async:          envBoolDefault("LICENSE_SERVER_AUDIT_ASYNC", true),
		BufferSize:     bufferSize,
		EnableChaining: true, // chaining is not optional in v0.2.0
		Signer:         auditSignerFromEnv(),
	})
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("initialize audit logger: %w", err)
	}
	s.auditLogger = logger
	s.auditDB = db
	s.auditIncludePing = envBoolDefault("LICENSE_SERVER_AUDIT_INCLUDE_HEALTH", false)
	log.Printf("🧾 Audit logging enabled (sqlite: %s)", auditPath)
	return nil
}

func (s *Server) auditLog(ctx context.Context, event *audit.Event) {
	_ = s.auditLogErr(ctx, event)
}

// auditLogErr writes an audit event and reports failure. Security events
// are synchronous in the logger; callers performing security-sensitive
// mutations must check this error and fail the operation closed.
// A nil logger (audit disabled by env) is itself a failure for security
// events in production.
func (s *Server) auditLogErr(ctx context.Context, event *audit.Event) error {
	if event == nil {
		return nil
	}
	if s.auditLogger == nil {
		if audit.IsSecurityEvent(event) && auth.IsProduction() {
			return fmt.Errorf("audit logger is disabled; refusing security-sensitive operation in production")
		}
		return nil
	}
	if err := s.auditLogger.Log(ctx, event); err != nil {
		if s.metrics != nil {
			s.metrics.auditWriteFailures.Add(1)
		}
		log.Printf("failed to write audit event: %v", err)
		return err
	}
	return nil
}

// auditSignerFromEnv builds an Ed25519 checkpoint signer from
// LICENSE_AUDIT_SIGNING_KEY (base64 32-byte seed or 64-byte private key).
// INTEGRATOR/cmd: provision this key from the same secret store as the
// license signing key; without it events are hash-chained but unsigned
// and VerifyChain reports that honestly.
func auditSignerFromEnv() audit.Signer {
	raw := strings.TrimSpace(os.Getenv("LICENSE_AUDIT_SIGNING_KEY"))
	if raw == "" {
		return nil
	}
	signer, err := audit.NewEd25519Signer(raw)
	if err != nil {
		log.Printf("WARNING: LICENSE_AUDIT_SIGNING_KEY is invalid (%v); audit events will be unsigned", err)
		return nil
	}
	return signer
}

func (s *Server) resolveAuditActor(r *http.Request) (string, string) {
	if r == nil {
		return "anonymous", "unknown"
	}
	providedKey := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if providedKey != "" {
		if rec, err := s.lm.ValidateAPIKey(r.Context(), providedKey); err == nil {
			return rec.ID, "admin_api_key"
		}
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if auth != "" {
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			token := strings.TrimSpace(parts[1])
			if token != "" {
				if rec, err := s.lm.ValidateAPIKey(r.Context(), token); err == nil {
					return rec.ID, "admin_api_key"
				}
			}
		}
	}
	if s.sessionValidator != nil {
		if cookie, err := r.Cookie("session_id"); err == nil && cookie.Value != "" {
			if userID, _, ok := s.sessionValidator.ValidateSession(cookie.Value); ok {
				return userID, "admin_session"
			}
		}
	}
	return "anonymous", "unknown"
}

func (s *Server) withAudit(next http.Handler) http.Handler {
	if s.auditLogger == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.auditIncludePing && (r.URL.Path == "/health" || r.URL.Path == "/metrics") {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		actorID, actorType := s.resolveAuditActor(r)
		result := "success"
		severity := audit.SeverityInfo
		if status >= 400 {
			result = "failure"
			severity = audit.SeverityWarning
		}
		if status >= 500 {
			severity = audit.SeverityError
		}
		eventType, resourceType, action := auditClassification(r, status)
		event := audit.NewEvent(eventType, severity, action, fmt.Sprintf("%s %s", r.Method, r.URL.Path)).
			WithActor(actorID, actorType, clientIP(r)).
			WithResult(result).
			WithRequest(uuid.New().String(), "", r.UserAgent()).
			WithMetadata("method", r.Method).
			WithMetadata("path", r.URL.Path).
			WithMetadata("status_code", status).
			WithMetadata("duration_ms", time.Since(start).Milliseconds()).
			WithMetadata("response_bytes", rec.bytes)
		if resourceType != "" {
			event.WithResource("", resourceType)
		}
		s.auditLog(r.Context(), event)
	})
}

func auditClassification(r *http.Request, status int) (audit.EventType, string, string) {
	if r == nil || r.URL == nil {
		return audit.EventAPIRequest, "http_request", "http_request"
	}
	method := strings.ToUpper(r.Method)
	path := r.URL.Path
	if path == "/api/auth/login" || path == "/api/client/auth/login" {
		if status >= 400 {
			return audit.EventAuthFailed, "auth", "auth_login"
		}
		return audit.EventAuthLogin, "auth", "auth_login"
	}
	if path == "/api/auth/logout" || path == "/api/client/auth/logout" {
		return audit.EventAuthLogout, "auth", "auth_logout"
	}
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return audit.EventAPIRequest, "http_request", "http_request"
	}
	switch {
	case strings.HasPrefix(path, "/api/products"):
		if strings.Contains(path, "/scopes") {
			return audit.EventConfigChanged, "scope", "scope_mutation"
		}
		if strings.Contains(path, "/plans") {
			return planAuditEvent(method), "plan", "plan_mutation"
		}
		if strings.Contains(path, "/features") {
			return featureAuditEvent(method), "feature", "feature_mutation"
		}
		return productAuditEvent(method), "product", "product_mutation"
	case strings.Contains(path, "/upgrade") && strings.HasPrefix(path, "/api/licenses/"):
		return audit.EventLicenseUpdated, "license", "license_upgrade"
	case strings.Contains(path, "/revoke") && strings.HasPrefix(path, "/api/licenses/"):
		return audit.EventLicenseRevoked, "license", "license_revoke"
	case strings.HasPrefix(path, "/api/licenses"), strings.HasPrefix(path, "/api/admin/licenses/provision"):
		return audit.EventLicenseCreated, "license", "license_mutation"
	case strings.Contains(path, "/upgrade") && strings.HasPrefix(path, "/api/subscriptions/"):
		return audit.EventLicenseUpdated, "subscription", "subscription_upgrade"
	case strings.HasPrefix(path, "/api/subscriptions"):
		return audit.EventAdminAction, "subscription", "subscription_mutation"
	case strings.HasPrefix(path, "/api/admin/api-keys"):
		return audit.EventAdminAction, "api_key", "api_key_mutation"
	case strings.HasPrefix(path, "/api/admin/signing-keys"):
		return audit.EventKeyRotated, "signing_key", "signing_key_mutation"
	default:
		return audit.EventAPIRequest, "http_request", "http_request"
	}
}

func productAuditEvent(method string) audit.EventType {
	switch method {
	case http.MethodPost:
		return audit.EventProductCreated
	case http.MethodDelete:
		return audit.EventProductDeleted
	default:
		return audit.EventProductUpdated
	}
}

func planAuditEvent(method string) audit.EventType {
	switch method {
	case http.MethodPost:
		return audit.EventPlanCreated
	case http.MethodDelete:
		return audit.EventPlanDeleted
	default:
		return audit.EventPlanUpdated
	}
}

func featureAuditEvent(method string) audit.EventType {
	switch method {
	case http.MethodPost:
		return audit.EventConfigChanged
	case http.MethodDelete:
		return audit.EventConfigChanged
	default:
		return audit.EventConfigChanged
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if sr.status == 0 {
		sr.status = http.StatusOK
	}
	n, err := sr.ResponseWriter.Write(p)
	sr.bytes += n
	return n, err
}

func (s *Server) withMetrics(next http.Handler) http.Handler {
	if s.metrics == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		s.metrics.requestsTotal.Add(1)
		s.metrics.requestsLive.Add(1)
		defer s.metrics.requestsLive.Add(^uint64(0))

		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)

		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		switch {
		case status >= 500:
			s.metrics.requests5xx.Add(1)
		case status >= 400:
			s.metrics.requests4xx.Add(1)
		default:
			s.metrics.requests2xx.Add(1)
		}
		s.metrics.responseBytes.Add(uint64(rec.bytes))
		s.metrics.latencyNanos.Add(uint64(time.Since(start).Nanoseconds()))
	})
}

func metricsEnabled() bool {
	raw := strings.TrimSpace(os.Getenv("LICENSE_SERVER_METRICS_ENABLED"))
	if raw != "" {
		switch strings.ToLower(raw) {
		case "1", "true", "yes", "on":
			return true
		default:
			return false
		}
	}
	// Enabled by default; access is gated in handleMetrics.
	return true
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	// /metrics requires an admin actor or a loopback peer in every
	// environment (previously unauthenticated outside production).
	if !auth.IsLoopbackRequest(r) {
		actor := s.actorFromRequest(r)
		if actor == nil || !auth.ScopesAllow(actor.Scopes, "audit:read") {
			s.respondError(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
	}
	if s.metrics == nil {
		http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
		return
	}
	total := s.metrics.requestsTotal.Load()
	latencyNanos := s.metrics.latencyNanos.Load()
	avgLatency := 0.0
	if total > 0 {
		avgLatency = (float64(latencyNanos) / float64(total)) / float64(time.Second)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# HELP licensing_http_requests_total Total HTTP requests handled.\n")
	fmt.Fprintf(w, "# TYPE licensing_http_requests_total counter\n")
	fmt.Fprintf(w, "licensing_http_requests_total %d\n", total)
	fmt.Fprintf(w, "# HELP licensing_http_requests_in_flight Current in-flight HTTP requests.\n")
	fmt.Fprintf(w, "# TYPE licensing_http_requests_in_flight gauge\n")
	fmt.Fprintf(w, "licensing_http_requests_in_flight %d\n", s.metrics.requestsLive.Load())
	fmt.Fprintf(w, "# HELP licensing_http_requests_2xx_total Total successful HTTP requests.\n")
	fmt.Fprintf(w, "# TYPE licensing_http_requests_2xx_total counter\n")
	fmt.Fprintf(w, "licensing_http_requests_2xx_total %d\n", s.metrics.requests2xx.Load())
	fmt.Fprintf(w, "# HELP licensing_http_requests_4xx_total Total client error HTTP requests.\n")
	fmt.Fprintf(w, "# TYPE licensing_http_requests_4xx_total counter\n")
	fmt.Fprintf(w, "licensing_http_requests_4xx_total %d\n", s.metrics.requests4xx.Load())
	fmt.Fprintf(w, "# HELP licensing_http_requests_5xx_total Total server error HTTP requests.\n")
	fmt.Fprintf(w, "# TYPE licensing_http_requests_5xx_total counter\n")
	fmt.Fprintf(w, "licensing_http_requests_5xx_total %d\n", s.metrics.requests5xx.Load())
	fmt.Fprintf(w, "# HELP licensing_http_response_bytes_total Total bytes written in HTTP responses.\n")
	fmt.Fprintf(w, "# TYPE licensing_http_response_bytes_total counter\n")
	fmt.Fprintf(w, "licensing_http_response_bytes_total %d\n", s.metrics.responseBytes.Load())
	fmt.Fprintf(w, "# HELP licensing_http_request_duration_seconds_avg Average request duration in seconds.\n")
	fmt.Fprintf(w, "# TYPE licensing_http_request_duration_seconds_avg gauge\n")
	fmt.Fprintf(w, "licensing_http_request_duration_seconds_avg %f\n", avgLatency)
	fmt.Fprintf(w, "# HELP licensing_process_uptime_seconds Process uptime in seconds.\n")
	fmt.Fprintf(w, "# TYPE licensing_process_uptime_seconds gauge\n")
	fmt.Fprintf(w, "licensing_process_uptime_seconds %d\n", int64(time.Since(s.metrics.startedAt).Seconds()))
	fmt.Fprintf(w, "# HELP licensing_process_goroutines Number of goroutines.\n")
	fmt.Fprintf(w, "# TYPE licensing_process_goroutines gauge\n")
	fmt.Fprintf(w, "licensing_process_goroutines %d\n", runtime.NumGoroutine())
	fmt.Fprintf(w, "# HELP licensing_audit_write_failures_total Total audit write failures.\n")
	fmt.Fprintf(w, "# TYPE licensing_audit_write_failures_total counter\n")
	fmt.Fprintf(w, "licensing_audit_write_failures_total %d\n", s.metrics.auditWriteFailures.Load())
	fmt.Fprintf(w, "# HELP licensing_rate_limit_hits_total Total rate limit denials.\n")
	fmt.Fprintf(w, "# TYPE licensing_rate_limit_hits_total counter\n")
	fmt.Fprintf(w, "licensing_rate_limit_hits_total %d\n", s.metrics.rateLimitHits.Load())
	fmt.Fprintf(w, "# HELP licensing_activation_requests_total Total activation endpoint requests.\n")
	fmt.Fprintf(w, "# TYPE licensing_activation_requests_total counter\n")
	fmt.Fprintf(w, "licensing_activation_requests_total %d\n", s.metrics.activationRequests.Load())
	fmt.Fprintf(w, "# HELP licensing_verification_requests_total Total verification endpoint requests.\n")
	fmt.Fprintf(w, "# TYPE licensing_verification_requests_total counter\n")
	fmt.Fprintf(w, "licensing_verification_requests_total %d\n", s.metrics.verificationRequests.Load())
	fmt.Fprintf(w, "# HELP licensing_email_queue_sent_total Total queued emails sent by the worker.\n")
	fmt.Fprintf(w, "# TYPE licensing_email_queue_sent_total counter\n")
	fmt.Fprintf(w, "licensing_email_queue_sent_total %d\n", s.metrics.emailQueueSent.Load())
	fmt.Fprintf(w, "# HELP licensing_email_queue_failures_total Total queued email permanent or update failures.\n")
	fmt.Fprintf(w, "# TYPE licensing_email_queue_failures_total counter\n")
	fmt.Fprintf(w, "licensing_email_queue_failures_total %d\n", s.metrics.emailQueueFailures.Load())
	fmt.Fprintf(w, "# HELP licensing_email_queue_retries_total Total queued email retry schedules.\n")
	fmt.Fprintf(w, "# TYPE licensing_email_queue_retries_total counter\n")
	fmt.Fprintf(w, "licensing_email_queue_retries_total %d\n", s.metrics.emailQueueRetries.Load())
	fmt.Fprintf(w, "# HELP licensing_sqlite_health_ok SQLite health status, 1 when quick_check succeeds.\n")
	fmt.Fprintf(w, "# TYPE licensing_sqlite_health_ok gauge\n")
	fmt.Fprintf(w, "licensing_sqlite_health_ok %d\n", s.sqliteHealthValue())
	if ts, ok := backupMarkerTimestamp(); ok {
		fmt.Fprintf(w, "# HELP licensing_sqlite_backup_last_success_timestamp_seconds Last successful SQLite backup timestamp from marker file.\n")
		fmt.Fprintf(w, "# TYPE licensing_sqlite_backup_last_success_timestamp_seconds gauge\n")
		fmt.Fprintf(w, "licensing_sqlite_backup_last_success_timestamp_seconds %d\n", ts)
	}
}

type storageHealthChecker interface {
	HealthCheck(context.Context) error
}

// sqliteHealthValue caches the storage health result for ~15s so
// frequent /metrics scrapes never trigger a storage check per scrape
// (the SQLite HealthCheck additionally caches quick_check itself).
func (s *Server) sqliteHealthValue() int {
	if s == nil || s.lm == nil || s.lm.storage == nil {
		return 0
	}
	s.healthCacheMu.Lock()
	defer s.healthCacheMu.Unlock()
	if !s.healthCacheAt.IsZero() && time.Since(s.healthCacheAt) < 15*time.Second {
		return s.healthCacheValue
	}
	value := 0
	if checker, ok := s.lm.storage.(storageHealthChecker); ok {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := checker.HealthCheck(ctx); err == nil {
			value = 1
		}
		cancel()
	}
	s.healthCacheValue = value
	s.healthCacheAt = time.Now()
	return value
}

func backupMarkerTimestamp() (int64, bool) {
	path := strings.TrimSpace(os.Getenv("LICENSE_SERVER_BACKUP_MARKER_FILE"))
	if path == "" {
		return 0, false
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	return info.ModTime().Unix(), true
}

func (s *Server) getAllowedOrigins() []string {
	return allowedOrigins()
}

func (s *Server) isOriginAllowed(origin string) bool {
	return origin != "" && originAllowed(origin)
}

// withCORS rejects disallowed origins outright (handler not executed)
// instead of running the mutation without CORS headers. No-Origin
// requests (non-browser clients) pass without CORS headers; they still
// need API-key/session auth in the handlers. Vary: Origin always.
func (s *Server) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		// Same-origin browser requests (the bundled admin UI) are not
		// cross-origin and always pass; the allowlist governs
		// cross-origin callers only.
		sameOrigin := false
		if parsed, err := url.Parse(origin); err == nil && parsed.Host == r.Host {
			sameOrigin = true
		}
		if !sameOrigin && !s.isOriginAllowed(origin) {
			s.respondError(w, http.StatusForbidden, "Origin not allowed")
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, X-Device-Fingerprint, X-License-Key, X-License-Secure, X-CSRF-Token, Idempotency-Key")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Max-Age", "600")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func setSecurityHeaders(w http.ResponseWriter) {
	headers := w.Header()
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("X-Frame-Options", "DENY")
	headers.Set("Referrer-Policy", "no-referrer")
	headers.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	headers.Set("Permissions-Policy", "geolocation=()")
	headers.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	headers.Set("Cache-Control", "no-store")
}

func (s *Server) hasTLSConfig() bool {
	return s.tlsCertPath != "" && s.tlsKeyPath != ""
}

func (s *Server) buildTLSConfig() (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if s.clientCAPath != "" {
		caBytes, err := os.ReadFile(s.clientCAPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("failed to parse client CA certificate")
		}
		config.ClientCAs = pool
		config.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return config, nil
}

func (s *Server) handleActivate(w http.ResponseWriter, r *http.Request) {
	if s.metrics != nil {
		s.metrics.activationRequests.Add(1)
	}
	if r.Method != http.MethodPost {
		s.respondClientError(w, http.StatusMethodNotAllowed, "Method not allowed", nil)
		return
	}
	if !s.enforceClientRateLimit(w, r) {
		return
	}

	var req ActivationRequest
	transportKey, ok := s.decodeClientJSONBody(w, r, &req, maxActivationPayloadBytes)
	if !ok {
		return
	}
	if err := validateActivationRequest(&req); err != nil {
		s.respondClientError(w, http.StatusBadRequest, err.Error(), transportKey)
		return
	}
	if err := s.consumeDeviceChallenge(req.DeviceProof, DeviceProofPurposeActivate); err != nil {
		s.respondClientError(w, http.StatusBadRequest, err.Error(), transportKey)
		return
	}
	req.LicenseKey = normalizeLicenseKey(req.LicenseKey)
	req.IPAddress = clientIP(r)
	req.UserAgent = r.UserAgent()
	req.AppVersion = strings.TrimSpace(r.Header.Get("X-App-Version"))

	resp, err := s.lm.ActivateLicense(r.Context(), &req)
	if err != nil {
		s.respondClientError(w, http.StatusInternalServerError, "internal server error", transportKey)
		return
	}
	s.respondClientJSON(w, http.StatusOK, resp, transportKey)
}

// --- Client session helpers ---
func (s *Server) createClientSession(_ context.Context, clientID, ip, ua string) (*ClientSession, error) {
	s.clientSessionsMu.Lock()
	defer s.clientSessionsMu.Unlock()
	sid := uuid.New().String()
	// Generate refresh token
	rtb := make([]byte, 32)
	if _, err := rand.Read(rtb); err != nil {
		return nil, err
	}
	refresh := base64.RawURLEncoding.EncodeToString(rtb)
	now := time.Now()
	sess := &ClientSession{
		ID:           sid,
		ClientID:     clientID,
		RefreshToken: refresh,
		CreatedAt:    now,
		ExpiresAt:    now.Add(7 * 24 * time.Hour),
		IPAddress:    ip,
		UserAgent:    ua,
	}
	if s.clientSessions == nil {
		s.clientSessions = map[string]*ClientSession{}
	}
	s.clientSessions[sid] = sess
	return sess, nil
}

func (s *Server) getClientSessionByID(sessionID string) (*ClientSession, bool) {
	s.clientSessionsMu.RLock()
	defer s.clientSessionsMu.RUnlock()
	if s.clientSessions == nil {
		return nil, false
	}
	sess, ok := s.clientSessions[sessionID]
	if !ok || sess == nil {
		return nil, false
	}
	if sess.Revoked || time.Now().After(sess.ExpiresAt) {
		return nil, false
	}
	return sess, true
}

func (s *Server) findClientSessionByRefreshToken(refresh string) (*ClientSession, bool) {
	s.clientSessionsMu.RLock()
	defer s.clientSessionsMu.RUnlock()
	for _, sess := range s.clientSessions {
		if sess != nil && sess.RefreshToken == refresh && !sess.Revoked && time.Now().Before(sess.ExpiresAt) {
			return sess, true
		}
	}
	return nil, false
}

func (s *Server) revokeClientSession(sessionID string) {
	s.clientSessionsMu.Lock()
	defer s.clientSessionsMu.Unlock()
	if s.clientSessions == nil {
		return
	}
	if s.clientSessions[sessionID] != nil {
		s.clientSessions[sessionID].Revoked = true
	}
}

// getClientFromRequest authenticates a client via client API key,
// Bearer session, or client_session cookie. Banned and unverified
// clients are rejected on every path (sessions and keys included), and
// expired client keys are refused even though the manager lookup
// returns them.
func (s *Server) getClientFromRequest(r *http.Request) (*Client, *ClientSession, error) {
	validateKey := func(token string) (*Client, error) {
		client, record, err := s.lm.ValidateClientAPIKey(r.Context(), token)
		if err != nil {
			return nil, err
		}
		// v0.2.0: client keys must expire; legacy no-expiry keys deny.
		if record == nil || record.ExpiresAt.IsZero() || time.Now().After(record.ExpiresAt) {
			return nil, fmt.Errorf("api key expired")
		}
		if !clientUsable(client) {
			return nil, fmt.Errorf("client account is not active")
		}
		return client, nil
	}
	if providedKey := strings.TrimSpace(r.Header.Get("X-API-Key")); providedKey != "" {
		client, err := validateKey(providedKey)
		if err != nil {
			return nil, nil, err
		}
		return client, nil, nil
	}

	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader == "" {
		cookie, err := r.Cookie("client_session")
		if err != nil || cookie.Value == "" {
			return nil, nil, fmt.Errorf("missing auth")
		}
		authHeader = cookie.Value
	} else if parts := strings.SplitN(authHeader, " ", 2); len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		authHeader = strings.TrimSpace(parts[1])
	}
	if authHeader == "" {
		return nil, nil, fmt.Errorf("missing auth token")
	}
	if sess, ok := s.getClientSessionByID(authHeader); ok {
		client, err := s.lm.GetClient(r.Context(), sess.ClientID)
		if err != nil {
			return nil, nil, err
		}
		if !clientUsable(client) {
			s.revokeClientSession(sess.ID)
			return nil, nil, fmt.Errorf("client account is not active")
		}
		return client, sess, nil
	}
	client, err := validateKey(authHeader)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid or expired session")
	}
	return client, nil, nil
}

// --- Client auth handlers ---
// handleClientRegister creates an UNVERIFIED client and mails a
// verification token. No session is issued: unverified accounts cannot
// log in or transact, which also neutralizes account pre-hijacking (an
// attacker registering someone else's email gains nothing; the mailbox
// owner verifies and sets the password via the token).
func (s *Server) handleClientRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	var req struct {
		Email    string `json:"email"`
		Username string `json:"username,omitempty"`
		Password string `json:"password"`
		Name     string `json:"name,omitempty"`
		Company  string `json:"company_name,omitempty"`
	}
	if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return
	}
	emailAddr := strings.ToLower(strings.TrimSpace(req.Email))
	if emailAddr == "" || req.Password == "" {
		s.respondError(w, http.StatusBadRequest, "email and password are required")
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		s.respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Uniform response whether or not the email already exists, so
	// registration cannot enumerate accounts. An existing unverified
	// account simply gets a fresh verification token.
	if existing, err := s.lm.GetClientByEmail(r.Context(), emailAddr); err == nil && existing != nil {
		resp := map[string]interface{}{
			"verification_required": true,
			"message":               "If this email can be registered, a verification link has been sent.",
		}
		if existing.Status == ClientStatusUnverified {
			if devExposeVerificationToken() {
				if token, err := s.issueVerificationToken(r.Context(), existing); err == nil {
					resp["dev_verification_token"] = token
				}
			} else {
				_ = s.sendVerificationEmail(r.Context(), existing)
			}
		}
		s.respondJSON(w, http.StatusAccepted, resp)
		return
	}
	client, err := s.lm.CreateClientWithPassword(r.Context(), emailAddr, req.Password, strings.TrimSpace(req.Username), req.Name, req.Company)
	if err != nil {
		s.respondJSON(w, http.StatusAccepted, map[string]interface{}{
			"verification_required": true,
			"message":               "If this email can be registered, a verification link has been sent.",
		})
		return
	}
	client.Status = ClientStatusUnverified
	client.UpdatedAt = time.Now()
	if err := s.lm.Storage().UpdateClient(r.Context(), client); err != nil {
		s.respondInternalError(w, "mark client unverified", err)
		return
	}
	resp := map[string]interface{}{
		"verification_required": true,
		"message":               "If this email can be registered, a verification link has been sent.",
	}
	if devExposeVerificationToken() {
		if token, err := s.issueVerificationToken(r.Context(), client); err == nil {
			resp["dev_verification_token"] = token
		}
	} else {
		_ = s.sendVerificationEmail(r.Context(), client)
	}
	s.respondJSON(w, http.StatusAccepted, resp)
}

// handleClientVerifyEmail consumes a verification token, activates the
// account, and optionally sets a new password (the pre-hijack defense:
// whoever controls the mailbox controls the password).
func (s *Server) handleClientVerifyEmail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	var req struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password,omitempty"`
	}
	if !s.decodeJSONBody(w, r, &req, maxActivationPayloadBytes) {
		return
	}
	clientID, ok := s.consumeVerificationToken(r.Context(), req.Token)
	if !ok {
		s.respondError(w, http.StatusBadRequest, "invalid or expired verification token")
		return
	}
	client, err := s.lm.GetClient(r.Context(), clientID)
	if err != nil || client == nil {
		s.respondError(w, http.StatusBadRequest, "invalid or expired verification token")
		return
	}
	if client.Status == ClientStatusBanned {
		s.respondError(w, http.StatusForbidden, "account is banned")
		return
	}
	if req.NewPassword != "" {
		if err := auth.ValidatePassword(req.NewPassword); err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := hashClientPassword(req.NewPassword)
		if err != nil {
			s.respondInternalError(w, "hash client password", err)
			return
		}
		client.PasswordHash = hash
		// Password set via mailbox token: kill any sessions/keys an
		// attacker may have created pre-verification.
		s.revokeClientSessionsAndKeys(r.Context(), client.ID)
	}
	client.Status = ClientStatusActive
	client.LoginAttempts = 0
	client.AccountLockedUntil = time.Time{}
	client.UpdatedAt = time.Now()
	if err := s.lm.Storage().UpdateClient(r.Context(), client); err != nil {
		s.respondInternalError(w, "activate verified client", err)
		return
	}
	s.respondJSON(w, http.StatusOK, map[string]interface{}{"verified": true, "client": newClientResponse(client)})
}

// handleClientResendVerification re-mails a verification token with a
// uniform response (no enumeration).
func (s *Server) handleClientResendVerification(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if !s.decodeJSONBody(w, r, &req, maxActivationPayloadBytes) {
		return
	}
	if client, err := s.lm.GetClientByEmail(r.Context(), strings.ToLower(strings.TrimSpace(req.Email))); err == nil && client != nil && client.Status == ClientStatusUnverified {
		_ = s.sendVerificationEmail(r.Context(), client)
	}
	s.respondJSON(w, http.StatusAccepted, map[string]interface{}{
		"message": "If this email needs verification, a link has been sent.",
	})
}

func (s *Server) setClientSessionCookie(w http.ResponseWriter, r *http.Request, sess *ClientSession) {
	http.SetCookie(w, &http.Cookie{
		Name: "client_session", Value: sess.ID, Path: "/",
		HttpOnly: true, Secure: isSecureRequest(r),
		SameSite: http.SameSiteLaxMode, Expires: sess.ExpiresAt,
	})
}

// handleClientLogin enforces lockout (per-account + per-IP, persisted on
// the client record), banned/unverified rejection, and constant-shape
// failures with a dummy bcrypt compare for unknown accounts.
func (s *Server) handleClientLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	var req struct {
		Email    string `json:"email,omitempty"`
		Username string `json:"username,omitempty"`
		Password string `json:"password"`
	}
	if !s.decodeJSONBody(w, r, &req, maxActivationPayloadBytes) {
		return
	}
	account := strings.ToLower(strings.TrimSpace(req.Email))
	if account == "" {
		account = strings.ToLower(strings.TrimSpace(req.Username))
	}
	ip := clientIP(r)
	if locked, retry := auth.DefaultLoginGuard.Locked("client:"+account, ip); locked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		s.respondError(w, http.StatusTooManyRequests, "Too many failed login attempts; try again later")
		return
	}
	// Resolve the account first so lockout/ban/verification state and
	// timing are uniform.
	var client *Client
	var lookupErr error
	if strings.TrimSpace(req.Username) != "" {
		client, lookupErr = s.lm.GetClientByUsername(r.Context(), strings.TrimSpace(req.Username))
	} else {
		client, lookupErr = s.lm.GetClientByEmail(r.Context(), account)
	}
	fail := func() {
		auth.DefaultLoginGuard.RecordFailure("client:"+account, ip)
		if client != nil {
			client.LoginAttempts++
			if client.LoginAttempts >= 5 {
				client.AccountLockedUntil = time.Now().Add(15 * time.Minute)
			}
			client.UpdatedAt = time.Now()
			_ = s.lm.Storage().UpdateClient(r.Context(), client)
		}
		s.auditLog(r.Context(), audit.NewEvent(audit.EventAuthFailed, audit.SeverityWarning, "client_login", "client login failed").
			WithActor(account, "client", ip).WithResult("failure"))
		s.respondError(w, http.StatusUnauthorized, "invalid credentials")
	}
	if lookupErr != nil || client == nil || len(client.PasswordHash) == 0 {
		auth.DummyBcryptCompare(req.Password)
		fail()
		return
	}
	if !client.AccountLockedUntil.IsZero() && time.Now().Before(client.AccountLockedUntil) {
		w.Header().Set("Retry-After", strconv.Itoa(int(time.Until(client.AccountLockedUntil).Seconds())+1))
		s.respondError(w, http.StatusTooManyRequests, "Too many failed login attempts; try again later")
		return
	}
	verified, err := func() (*Client, error) {
		if strings.TrimSpace(req.Username) != "" {
			return s.lm.VerifyClientPasswordByUsername(r.Context(), strings.TrimSpace(req.Username), req.Password)
		}
		return s.lm.VerifyClientPassword(r.Context(), account, req.Password)
	}()
	if err != nil || verified == nil {
		fail()
		return
	}
	if !clientUsable(verified) {
		// Correct password but banned/unverified: say so plainly (the
		// caller proved credential knowledge; this is not enumeration).
		if verified.Status == ClientStatusUnverified {
			s.respondError(w, http.StatusForbidden, "email verification required")
		} else {
			s.respondError(w, http.StatusForbidden, "account is not active")
		}
		return
	}
	auth.DefaultLoginGuard.RecordSuccess("client:"+account, ip)
	verified.LoginAttempts = 0
	verified.AccountLockedUntil = time.Time{}
	verified.LastLogin = time.Now()
	verified.UpdatedAt = time.Now()
	_ = s.lm.Storage().UpdateClient(r.Context(), verified)
	sess, err := s.createClientSession(r.Context(), verified.ID, ip, r.UserAgent())
	if err != nil {
		s.respondInternalError(w, "create client session", err)
		return
	}
	s.setClientSessionCookie(w, r, sess)
	s.respondJSON(w, http.StatusOK, map[string]interface{}{"client": newClientResponse(verified), "session": sess})
}

// handleClientLogout revokes the session when there is one. API-key
// callers have no session (previously this panicked on a nil session).
func (s *Server) handleClientLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	client, sess, err := s.getClientFromRequest(r)
	if err != nil {
		s.respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if sess != nil {
		s.revokeClientSession(sess.ID)
	}
	http.SetCookie(w, &http.Cookie{
		Name: "client_session", Value: "", Path: "/", HttpOnly: true,
		Secure: isSecureRequest(r), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(-1 * time.Hour), MaxAge: -1,
	})
	s.respondJSON(w, http.StatusOK, map[string]interface{}{"message": "logged out", "client": client.ID})
}

// handleClientChangePassword changes the password and revokes every
// other session and API key for the account.
func (s *Server) handleClientChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !csrfCheck(r) {
		s.respondError(w, http.StatusForbidden, "Forbidden: origin check failed")
		return
	}
	client, sess, err := s.getClientFromRequest(r)
	if err != nil || sess == nil {
		s.respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !s.decodeJSONBody(w, r, &req, maxActivationPayloadBytes) {
		return
	}
	if _, err := s.lm.VerifyClientPassword(r.Context(), client.Email, req.CurrentPassword); err != nil {
		s.respondError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if err := auth.ValidatePassword(req.NewPassword); err != nil {
		s.respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := hashClientPassword(req.NewPassword)
	if err != nil {
		s.respondInternalError(w, "hash client password", err)
		return
	}
	client.PasswordHash = hash
	client.UpdatedAt = time.Now()
	if err := s.lm.Storage().UpdateClient(r.Context(), client); err != nil {
		s.respondInternalError(w, "update client password", err)
		return
	}
	s.revokeClientSessionsAndKeys(r.Context(), client.ID)
	s.respondJSON(w, http.StatusOK, map[string]string{"message": "password updated; all sessions and API keys revoked"})
}

func (s *Server) handleClientKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && !csrfCheck(r) {
		s.respondError(w, http.StatusForbidden, "Forbidden: origin check failed")
		return
	}
	client, _, err := s.getClientFromRequest(r)
	if err != nil {
		s.respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	// Accept both /api/client/keys and /api/client/keys/{keyID}
	tail := strings.TrimPrefix(r.URL.Path, "/api/client/keys")
	tail = strings.Trim(tail, "/")

	switch r.Method {
	case http.MethodGet:
		// list keys for this client
		keys, err := s.lm.ListAPIKeysByClient(r.Context(), client.ID)
		if err != nil {
			s.respondClientError(w, http.StatusInternalServerError, "internal server error", nil)
			return
		}
		resp := make([]apiKeyMetadata, 0, len(keys))
		for _, k := range keys {
			resp = append(resp, newAPIKeyMetadata(k))
		}
		if resp == nil {
			resp = []apiKeyMetadata{}
		}
		s.respondClientJSON(w, http.StatusOK, resp, nil)
		return
	case http.MethodPost:
		// create a new key for this client
		token, record, err := s.lm.GenerateClientAPIKey(r.Context(), client.ID)
		if err != nil {
			s.respondClientError(w, http.StatusBadRequest, "api key could not be created", nil)
			return
		}
		s.respondClientJSON(w, http.StatusCreated, map[string]interface{}{"token": token, "metadata": newAPIKeyMetadata(record)}, nil)
		return
	case http.MethodDelete:
		if tail == "" {
			s.respondClientError(w, http.StatusBadRequest, "api key id required", nil)
			return
		}
		keyID := tail
		// Ensure the key belongs to this client
		// First fetch key by checking ListAPIKeysByClient
		keys, err := s.lm.ListAPIKeysByClient(r.Context(), client.ID)
		if err != nil {
			s.respondClientError(w, http.StatusInternalServerError, "internal server error", nil)
			return
		}
		found := false
		for _, k := range keys {
			if k.ID == keyID {
				found = true
				break
			}
		}
		if !found {
			s.respondClientError(w, http.StatusNotFound, "api key not found", nil)
			return
		}
		if err := s.lm.DeleteAPIKey(r.Context(), keyID); err != nil {
			s.respondClientError(w, http.StatusInternalServerError, "internal server error", nil)
			return
		}
		s.respondClientJSON(w, http.StatusOK, map[string]string{"message": "api key deleted"}, nil)
		return
	default:
		s.respondClientError(w, http.StatusMethodNotAllowed, "Method not allowed", nil)
		return
	}
}

func (s *Server) handleClientProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	client, _, err := s.getClientFromRequest(r)
	if err != nil {
		s.respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	s.respondJSON(w, http.StatusOK, newClientResponse(client))
}

func (s *Server) handleClientRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !s.decodeJSONBody(w, r, &req, maxActivationPayloadBytes) {
		return
	}
	if strings.TrimSpace(req.RefreshToken) == "" {
		s.respondError(w, http.StatusBadRequest, "refresh_token is required")
		return
	}
	oldSess, ok := s.findClientSessionByRefreshToken(req.RefreshToken)
	if !ok || oldSess == nil {
		s.respondError(w, http.StatusUnauthorized, "invalid refresh token")
		return
	}
	if client, err := s.lm.GetClient(r.Context(), oldSess.ClientID); err != nil || !clientUsable(client) {
		s.revokeClientSession(oldSess.ID)
		s.respondError(w, http.StatusUnauthorized, "invalid refresh token")
		return
	}
	// Create a new session (rotate)
	newSess, err := s.createClientSession(r.Context(), oldSess.ClientID, clientIP(r), r.UserAgent())
	if err != nil {
		s.respondError(w, http.StatusInternalServerError, "failed to refresh session")
		return
	}
	// Revoke old session
	s.revokeClientSession(oldSess.ID)
	// Return new session details
	s.setClientSessionCookie(w, r, newSess)
	client, _ := s.lm.GetClient(r.Context(), newSess.ClientID)
	s.respondJSON(w, http.StatusOK, map[string]interface{}{"client": newClientResponse(client), "session": newSess})
}

// Client API keys are minted with least scope + expiry by the manager
// (GenerateClientAPIKey); no server-side hardening workaround remains.

// Offline token generation - admin-only for now
func (s *Server) handleGenerateOfflineToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	var req struct {
		LicenseKey        string `json:"license_key"`
		DeviceFingerprint string `json:"device_fingerprint"`
		MaxUses           int    `json:"max_uses"`
		ValidityDays      int    `json:"validity_days"`
	}
	if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return
	}
	if req.ValidityDays <= 0 {
		req.ValidityDays = 30
	}
	if req.ValidityDays > 365 {
		s.respondError(w, http.StatusBadRequest, "validity_days must be at most 365")
		return
	}
	if req.MaxUses <= 0 {
		req.MaxUses = 30
	}
	if req.MaxUses > 10000 {
		s.respondError(w, http.StatusBadRequest, "max_uses must be at most 10000")
		return
	}
	token, signedBundle, err := s.lm.GenerateOfflineValidationToken(r.Context(), req.LicenseKey, req.DeviceFingerprint, req.MaxUses, req.ValidityDays)
	if err != nil {
		s.respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Fail closed: an unsigned offline token must never be issued.
	if strings.TrimSpace(signedBundle) == "" || token == nil {
		s.respondError(w, http.StatusServiceUnavailable, "signed offline bundle unavailable")
		return
	}
	// signed_bundle is the credential clients must store/present; the
	// embedded token fields are metadata only (token value is the
	// stored SHA-256 identifier, not a usable credential).
	s.respondJSON(w, http.StatusCreated, struct {
		SignedBundle json.RawMessage `json:"signed_bundle"`
		*OfflineValidationToken
	}{SignedBundle: json.RawMessage(signedBundle), OfflineValidationToken: token})
}

// Public endpoint exposing the active offline signing public key
func (s *Server) handleGetActiveSigningPublicKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	// Prefer the configured offline signer provider for the public key; fall back to storage
	var keyID string
	var pub []byte
	if s.lm != nil && s.lm.offlineSigner != nil {
		if id, err := s.lm.offlineSigner.ActiveKeyID(); err == nil {
			keyID = id
			if b, err2 := s.lm.offlineSigner.PublicKey(id); err2 == nil {
				pub = b
			}
		}
	}
	if keyID == "" || len(pub) == 0 {
		storage := s.lm.Storage()
		if storage == nil {
			s.respondError(w, http.StatusInternalServerError, "storage backend unavailable")
			return
		}
		key, err := storage.GetActiveSigningKey(r.Context())
		if err != nil {
			s.respondError(w, http.StatusNotFound, err.Error())
			return
		}
		keyID = key.ID
		pub = key.PublicKey
	}
	resp := map[string]string{"key_id": keyID, "public_key": base64.StdEncoding.EncodeToString(pub)}
	s.respondJSON(w, http.StatusOK, resp)
}

// GET /api/keys/offline-signing-public/{id}
// Returns the public key for a specific signing key id.
func (s *Server) handleGetSigningPublicKeyByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/api/keys/offline-signing-public/")
	id = strings.TrimSpace(id)
	if id == "" {
		s.respondError(w, http.StatusBadRequest, "signing key id required")
		return
	}

	storage := s.lm.Storage()
	if storage == nil {
		s.respondError(w, http.StatusInternalServerError, "storage backend unavailable")
		return
	}

	key, err := storage.GetSigningKey(r.Context(), id)
	if err != nil {
		s.respondError(w, http.StatusNotFound, err.Error())
		return
	}
	if len(key.PublicKey) == 0 {
		s.respondError(w, http.StatusNotFound, "public key not available for requested id")
		return
	}

	resp := map[string]string{"key_id": key.ID, "public_key": base64.StdEncoding.EncodeToString(key.PublicKey)}
	s.respondJSON(w, http.StatusOK, resp)
}

// handleGetRevocationManifest serves the canonical signed revocation
// manifest from lm.BuildRevocationManifest: the exact signed bytes as
// "manifest", plus "signature" and "signing_key_id". There is no
// plaintext, no "since" filtering (a filtered manifest cannot be
// verified against the full-manifest signature/serial), and no
// unsigned fallback: if signing is unavailable the endpoint fails
// closed with 503.
func (s *Server) handleGetRevocationManifest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if strings.TrimSpace(r.URL.Query().Get("since")) != "" {
		s.respondError(w, http.StatusBadRequest, "since filtering is not supported for signed revocation manifests; fetch the full manifest")
		return
	}
	manifest, err := s.lm.BuildRevocationManifest(r.Context())
	if err != nil || manifest == nil || len(manifest.ManifestRaw) == 0 || manifest.Signature == "" || manifest.SigningKeyID == "" {
		log.Printf("revocation manifest unavailable: %v", err)
		s.respondError(w, http.StatusServiceUnavailable, "signed revocation manifest unavailable")
		return
	}
	s.respondJSON(w, http.StatusOK, struct {
		Manifest     json.RawMessage `json:"manifest"`
		Signature    string          `json:"signature"`
		SigningKeyID string          `json:"signing_key_id"`
	}{
		Manifest:     json.RawMessage(manifest.ManifestRaw),
		Signature:    manifest.Signature,
		SigningKeyID: manifest.SigningKeyID,
	})
}

// Admin endpoints to manage signing keys
func (s *Server) handleAdminSigningKeys(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		keys, err := s.lm.Storage().ListSigningKeys(r.Context())
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		// Respond with public info only
		out := make([]map[string]interface{}, 0, len(keys))
		for _, k := range keys {
			out = append(out, map[string]interface{}{
				"id":         k.ID,
				"name":       k.Name,
				"public_key": base64.StdEncoding.EncodeToString(k.PublicKey),
				"is_active":  k.IsActive,
				"created_at": k.CreatedAt,
			})
		}
		s.respondJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var req struct {
			Name     string `json:"name,omitempty"`
			Activate bool   `json:"activate,omitempty"`
		}
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		// Generate an ed25519 key pair
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		key := &SigningKey{
			ID:         uuid.New().String(),
			Name:       strings.TrimSpace(req.Name),
			PublicKey:  pub,
			PrivateKey: priv,
			IsActive:   req.Activate,
			CreatedAt:  time.Now().UTC(),
		}
		if err := s.lm.Storage().SaveSigningKey(r.Context(), key); err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		if req.Activate {
			if err := s.lm.Storage().SetActiveSigningKey(r.Context(), key.ID); err != nil {
				s.respondInternalError(w, "request failed", err)
				return
			}
		}
		s.respondJSON(w, http.StatusCreated, map[string]interface{}{
			"id":         key.ID,
			"name":       key.Name,
			"public_key": base64.StdEncoding.EncodeToString(key.PublicKey),
			"is_active":  key.IsActive,
			"created_at": key.CreatedAt,
		})
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleAdminSigningKeyActions(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/api/admin/signing-keys/")
	id := strings.TrimSpace(path)
	if id == "" {
		s.respondError(w, http.StatusBadRequest, "signing key id is required")
		return
	}

	switch r.Method {
	case http.MethodPost:
		// only action supported today: activate
		q := strings.TrimSpace(r.URL.Query().Get("action"))
		if q == "activate" {
			if err := s.lm.Storage().SetActiveSigningKey(r.Context(), id); err != nil {
				s.respondInternalError(w, "request failed", err)
				return
			}
			s.respondJSON(w, http.StatusOK, map[string]string{"message": "activated"})
			return
		}
		s.respondError(w, http.StatusBadRequest, "action is required (e.g. action=activate)")
	case http.MethodDelete:
		s.respondError(w, http.StatusMethodNotAllowed, "signing key deletion is not supported; retain old keys for existing offline bundles")
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

// handleValidateOfflineToken validates (and consumes one use of) a
// signed offline bundle. It requires either an authorized admin actor
// or a fresh device proof (purpose "verify", challenge consumed)
// verified against the license's pinned device key BEFORE the use is
// consumed. The response is minimal: validity and remaining uses only,
// never the license or token records.
func (s *Server) handleValidateOfflineToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	var req struct {
		OfflineToken      string       `json:"offline_token"`
		DeviceFingerprint string       `json:"device_fingerprint"`
		LicenseKey        string       `json:"license_key,omitempty"`
		ClientID          string       `json:"client_id,omitempty"`
		Email             string       `json:"email,omitempty"`
		DeviceProof       *DeviceProof `json:"device_proof,omitempty"`
	}
	if !s.decodeJSONBody(w, r, &req, maxActivationPayloadBytes) {
		return
	}
	req.OfflineToken = strings.TrimSpace(req.OfflineToken)
	req.DeviceFingerprint = strings.TrimSpace(req.DeviceFingerprint)
	if req.OfflineToken == "" || req.DeviceFingerprint == "" {
		s.respondError(w, http.StatusBadRequest, "offline_token and device_fingerprint are required")
		return
	}
	if s.actorFromRequest(r) != nil {
		if !s.authorizeAdmin(w, r) {
			return
		}
	} else {
		if err := s.verifyOfflineValidateDeviceProof(r, &req); err != nil {
			s.respondError(w, http.StatusUnauthorized, "device proof verification failed")
			return
		}
	}
	license, token, err := s.lm.ValidateOfflineToken(r.Context(), req.OfflineToken, req.DeviceFingerprint)
	if err != nil {
		s.respondError(w, http.StatusBadRequest, "offline token validation failed")
		return
	}
	remaining := token.MaxUses - token.UsageCount
	if remaining < 0 {
		remaining = 0
	}
	s.respondJSON(w, http.StatusOK, map[string]any{
		"success":        true,
		"valid":          true,
		"license_id":     license.ID,
		"valid_until":    token.ValidUntil,
		"remaining_uses": remaining,
	})
}

// verifyOfflineValidateDeviceProof binds the caller to the bundle's
// license/device via a consumed challenge + pinned-key signature,
// without consuming an offline use.
func (s *Server) verifyOfflineValidateDeviceProof(r *http.Request, req *struct {
	OfflineToken      string       `json:"offline_token"`
	DeviceFingerprint string       `json:"device_fingerprint"`
	LicenseKey        string       `json:"license_key,omitempty"`
	ClientID          string       `json:"client_id,omitempty"`
	Email             string       `json:"email,omitempty"`
	DeviceProof       *DeviceProof `json:"device_proof,omitempty"`
}) error {
	if req.DeviceProof == nil {
		return fmt.Errorf("device proof required")
	}
	_, _, payload, err := licensingcrypto.ParseSignedOfflineBundle(req.OfflineToken)
	if err != nil || payload == nil || payload.LicenseID == "" {
		return fmt.Errorf("invalid offline bundle")
	}
	if payload.DeviceFingerprint != req.DeviceFingerprint {
		return fmt.Errorf("device fingerprint does not match offline bundle")
	}
	license, err := s.lm.storage.GetLicense(r.Context(), payload.LicenseID)
	if err != nil || license == nil {
		return fmt.Errorf("license not found")
	}
	if license.IsRevoked || (!license.ExpiresAt.IsZero() && time.Now().After(license.ExpiresAt)) {
		return fmt.Errorf("license is not active")
	}
	// Any identity material supplied must match the license exactly;
	// omitted fields fall back to the stored values the device signed.
	licenseKey := normalizeLicenseKey(req.LicenseKey)
	if licenseKey == "" {
		licenseKey = normalizeLicenseKey(license.LicenseKey)
	} else if subtle.ConstantTimeCompare([]byte(licenseKey), []byte(normalizeLicenseKey(license.LicenseKey))) != 1 {
		return fmt.Errorf("license key mismatch")
	}
	clientID := strings.TrimSpace(req.ClientID)
	if clientID == "" {
		clientID = license.ClientID
	} else if clientID != license.ClientID {
		return fmt.Errorf("client mismatch")
	}
	email := normalizeEmail(req.Email)
	if email == "" {
		email = normalizeEmail(license.Email)
	} else if email != normalizeEmail(license.Email) {
		return fmt.Errorf("email mismatch")
	}
	device := license.Devices[req.DeviceFingerprint]
	if device == nil || !deviceCanVerify(device) {
		return fmt.Errorf("device is not trusted for this license")
	}
	if err := s.consumeDeviceChallenge(req.DeviceProof, DeviceProofPurposeVerify); err != nil {
		return err
	}
	proofReq := &ActivationRequest{
		LicenseKey: licenseKey, ClientID: clientID, Email: email,
		ProductID: license.ProductID, DeviceFingerprint: req.DeviceFingerprint,
		DeviceProof: req.DeviceProof,
	}
	_, err = verifyRequestDeviceProof(proofReq, DeviceProofPurposeVerify, device)
	return err
}

// List offline tokens - admin-only. Optional query params: license_key or client_id
func (s *Server) handleListOfflineTokens(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	q := r.URL.Query()
	licenseKey := strings.TrimSpace(q.Get("license_key"))
	clientID := strings.TrimSpace(q.Get("client_id"))
	var tokens []*OfflineValidationToken
	var err error
	if licenseKey != "" {
		tokens, err = s.lm.ListOfflineValidationTokens(r.Context(), licenseKey)
	} else if clientID != "" {
		tokens, err = s.lm.ListOfflineValidationTokensByClient(r.Context(), clientID)
	} else {
		tokens, err = s.lm.Storage().ListOfflineValidationTokens(r.Context())
	}
	if err != nil {
		s.respondInternalError(w, "request failed", err)
		return
	}
	if tokens == nil {
		tokens = []*OfflineValidationToken{}
	}
	s.respondJSON(w, http.StatusOK, tokens)
}

// List offline validation logs - admin-only. Optional params: token, license_key, client_id
func (s *Server) handleListOfflineLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	q := r.URL.Query()
	token := strings.TrimSpace(q.Get("token"))
	licenseKey := strings.TrimSpace(q.Get("license_key"))
	clientID := strings.TrimSpace(q.Get("client_id"))
	var logs []*OfflineValidationLog
	var err error
	if token != "" {
		logs, err = s.lm.GetOfflineValidationLogs(r.Context(), token)
	} else if licenseKey != "" {
		logs, err = s.lm.GetOfflineValidationLogsByLicense(r.Context(), licenseKey)
	} else if clientID != "" {
		logs, err = s.lm.GetOfflineValidationLogsByClient(r.Context(), clientID)
	} else {
		s.respondError(w, http.StatusBadRequest, "token, license_key, or client_id is required")
		return
	}
	if err != nil {
		s.respondInternalError(w, "request failed", err)
		return
	}
	if logs == nil {
		logs = []*OfflineValidationLog{}
	}
	s.respondJSON(w, http.StatusOK, logs)
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if s.metrics != nil {
		s.metrics.verificationRequests.Add(1)
	}
	if r.Method != http.MethodPost {
		s.respondClientError(w, http.StatusMethodNotAllowed, "Method not allowed", nil)
		return
	}
	if !s.enforceClientRateLimit(w, r) {
		return
	}
	var req ActivationRequest
	transportKey, ok := s.decodeClientJSONBody(w, r, &req, maxActivationPayloadBytes)
	if !ok {
		return
	}
	if err := validateActivationRequest(&req); err != nil {
		s.respondClientError(w, http.StatusBadRequest, err.Error(), transportKey)
		return
	}
	if err := s.consumeDeviceChallenge(req.DeviceProof, DeviceProofPurposeVerify); err != nil {
		s.respondClientError(w, http.StatusBadRequest, err.Error(), transportKey)
		return
	}
	req.LicenseKey = normalizeLicenseKey(req.LicenseKey)
	req.IPAddress = clientIP(r)
	req.UserAgent = r.UserAgent()
	req.AppVersion = strings.TrimSpace(r.Header.Get("X-App-Version"))
	resp, err := s.lm.VerifyLicense(r.Context(), &req)
	if err != nil {
		s.respondClientError(w, http.StatusInternalServerError, "internal server error", transportKey)
		return
	}
	s.respondClientJSON(w, http.StatusOK, resp, transportKey)
}

// handleTrial issues a trial license. Duration is server-capped
// (LICENSE_TRIAL_MAX_DAYS, hard ceiling 90) regardless of the request;
// over-cap requests are rejected, not silently honored. Features and
// device count come from the product's trial plan in the manager —
// the request cannot widen them. Rate-limited per IP and per email.
func (s *Server) handleTrial(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondClientError(w, http.StatusMethodNotAllowed, "Method not allowed", nil)
		return
	}
	if !s.enforceClientRateLimit(w, r) {
		return
	}
	var req trialLicenseAPIRequest
	if !s.decodeJSONBody(w, r, &req, maxActivationPayloadBytes) {
		return
	}
	if req.TrialDurationDays < 0 || req.TrialDurationDays > trialCapDays() {
		s.respondError(w, http.StatusBadRequest, fmt.Sprintf("trial_duration_days must be between 1 and %d", trialCapDays()))
		return
	}
	if s.rateLimiter != nil {
		emailKey := "trial:" + strings.ToLower(strings.TrimSpace(req.Email))
		if allowed, retry := s.rateLimiter.AllowWithRetryAfter(emailKey, 3); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
			s.respondError(w, http.StatusTooManyRequests, "Too many trial requests")
			return
		}
	}
	if err := s.consumeDeviceChallenge(req.DeviceProof, DeviceProofPurposeTrial); err != nil {
		s.respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := validateReturnURL(req.SubscriptionURL); err != nil {
		s.respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Omitted duration stays 0 = trial-plan default; the manager caps
	// it. Defaulting to the cap here would widen a shorter trial plan.
	durationDays := req.TrialDurationDays
	trialReq := &TrialLicenseRequest{
		Email:             strings.ToLower(strings.TrimSpace(req.Email)),
		DeviceFingerprint: req.DeviceFingerprint,
		ProductID:         req.ProductID,
		TrialDurationDays: durationDays,
		SubscriptionURL:   req.SubscriptionURL,
		DeviceProof:       req.DeviceProof,
	}
	resp, err := s.lm.GenerateTrialLicense(r.Context(), trialReq)
	if err != nil {
		s.respondError(w, http.StatusBadRequest, "trial could not be issued")
		log.Printf("trial issuance failed: %v", err)
		return
	}
	if !resp.Success {
		status := http.StatusOK
		if resp.AlreadyUsed {
			status = http.StatusConflict
		}
		s.respondJSON(w, status, resp)
		return
	}
	s.respondJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleTrialCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}

	var fingerprint string
	if r.Method == http.MethodGet {
		fingerprint = strings.TrimSpace(r.URL.Query().Get("device_fingerprint"))
	} else {
		var req struct {
			DeviceFingerprint string `json:"device_fingerprint"`
		}
		if !s.decodeJSONBody(w, r, &req, maxActivationPayloadBytes) {
			return
		}
		fingerprint = strings.TrimSpace(req.DeviceFingerprint)
	}

	if fingerprint == "" {
		s.respondError(w, http.StatusBadRequest, "device_fingerprint is required")
		return
	}

	hasUsed, err := s.lm.HasDeviceUsedTrial(r.Context(), fingerprint)
	if err != nil {
		s.respondInternalError(w, "request failed", err)
		return
	}

	resp := map[string]interface{}{
		"device_fingerprint": fingerprint,
		"trial_used":         hasUsed,
		"eligible_for_trial": !hasUsed,
	}

	if hasUsed {
		trial, err := s.lm.GetDeviceTrial(r.Context(), fingerprint)
		if err == nil {
			resp["trial_started_at"] = trial.TrialStartedAt
			resp["trial_expires_at"] = trial.TrialExpiresAt
			resp["trial_expired"] = time.Now().After(trial.TrialExpiresAt)
		}
	}

	s.respondJSON(w, http.StatusOK, resp)
}

// SubscribeRequest represents a subscription creation request.
type SubscribeRequest struct {
	Email            string            `json:"email"`
	ProductID        string            `json:"product_id"`
	PlanID           string            `json:"plan_id"`
	StartDate        string            `json:"start_date,omitempty"`    // ISO 8601 format, defaults to now
	DurationDays     int               `json:"duration_days,omitempty"` // Overrides billing cycle if set
	MaxDevices       int               `json:"max_devices,omitempty"`   // Defaults to 1
	Quantity         int               `json:"quantity,omitempty"`
	GatewayID        string            `json:"gateway_id,omitempty"`
	PaymentMethodID  string            `json:"payment_method_id,omitempty"`
	CollectionMethod string            `json:"collection_method,omitempty"`
	AutoRenew        *bool             `json:"auto_renew,omitempty"`
	GracePeriodDays  int               `json:"grace_period_days,omitempty"`
	SendEmail        bool              `json:"send_email,omitempty"` // Send welcome email to customer
	IsTrial          bool              `json:"is_trial,omitempty"`   // Force trial mode regardless of plan
	Metadata         map[string]string `json:"metadata,omitempty"`   // Additional metadata
}

func (s *Server) handleSubscribe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	var req SubscribeRequest
	if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return
	}

	email := strings.TrimSpace(req.Email)
	productID := strings.TrimSpace(req.ProductID)
	planID := strings.TrimSpace(req.PlanID)

	if email == "" || productID == "" || planID == "" {
		s.respondError(w, http.StatusBadRequest, "email, product_id, and plan_id are required")
		return
	}

	ctx := r.Context()

	// Verify product exists
	product, err := s.lm.Storage().GetProduct(ctx, productID)
	if err != nil {
		s.respondError(w, http.StatusBadRequest, "product not found")
		return
	}

	// Verify plan exists and belongs to product
	plan, err := s.lm.Storage().GetPlan(ctx, planID)
	if err != nil {
		s.respondError(w, http.StatusBadRequest, "plan not found")
		return
	}
	if plan.ProductID != productID {
		s.respondError(w, http.StatusBadRequest, "plan does not belong to the specified product")
		return
	}

	// Get or create client. An existing unverified (possibly
	// pre-registered by an attacker) account is never silently adopted:
	// it stays unverified and the mailbox owner gets a verification /
	// password-set token. Banned clients cannot subscribe.
	client, err := s.lm.GetClientByEmail(ctx, email)
	clientCreated := false
	if err != nil {
		client, err = s.lm.CreateClient(ctx, email)
		if err != nil {
			s.respondInternalError(w, "create subscribe client", err)
			return
		}
		clientCreated = true
	}
	if client.Status == ClientStatusBanned {
		s.respondError(w, http.StatusForbidden, "client is banned")
		return
	}
	if client.Status == ClientStatusUnverified {
		_ = s.sendVerificationEmail(ctx, client)
	}
	_ = clientCreated
	if req.DurationDays < 0 || req.DurationDays > 3660 {
		s.respondError(w, http.StatusBadRequest, "duration_days out of range")
		return
	}
	if req.MaxDevices < 0 || req.MaxDevices > 10000 || req.Quantity < 0 || req.Quantity > 10000 {
		s.respondError(w, http.StatusBadRequest, "max_devices/quantity out of range")
		return
	}
	if plan.MaxDevices > 0 && req.MaxDevices > plan.MaxDevices {
		s.respondError(w, http.StatusBadRequest, "max_devices exceeds plan limit")
		return
	}

	// Parse start date
	startDate := time.Now()
	if req.StartDate != "" {
		parsed, err := time.Parse(time.RFC3339, req.StartDate)
		if err != nil {
			parsed, err = time.Parse("2006-01-02", req.StartDate)
			if err != nil {
				s.respondError(w, http.StatusBadRequest, "invalid start_date format, use ISO 8601 (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ)")
				return
			}
		}
		startDate = parsed
	}

	// Calculate end date based on billing cycle or custom duration
	var endDate time.Time
	var nextBillingDate time.Time
	billingCycle := plan.BillingCycle
	if req.IsTrial && plan.TrialDays > 0 {
		endDate = startDate.AddDate(0, 0, plan.TrialDays)
	} else if req.DurationDays > 0 {
		endDate = startDate.AddDate(0, 0, req.DurationDays)
	} else {
		switch billingCycle {
		case "monthly":
			endDate = startDate.AddDate(0, 1, 0)
			nextBillingDate = endDate
		case "yearly":
			endDate = startDate.AddDate(1, 0, 0)
			nextBillingDate = endDate
		case "lifetime":
			endDate = startDate.AddDate(100, 0, 0) // 100 years
		default:
			endDate = startDate.AddDate(1, 0, 0) // Default to yearly
			nextBillingDate = endDate
		}
	}

	maxDevices := req.MaxDevices
	if maxDevices <= 0 {
		maxDevices = 1
	}
	quantity := req.Quantity
	if quantity <= 0 {
		quantity = maxDevices
	}
	if quantity <= 0 {
		quantity = 1
	}
	autoRenew := true
	if req.AutoRenew != nil {
		autoRenew = *req.AutoRenew
	}
	collectionMethod := strings.TrimSpace(req.CollectionMethod)
	if collectionMethod == "" {
		collectionMethod = CollectionMethodAutomatic
	}
	gracePeriodDays := req.GracePeriodDays
	if gracePeriodDays <= 0 {
		gracePeriodDays = 7
	}

	// Payment/approval gating (v0.2.0): a paid plan starts PENDING with
	// an open invoice; the license is issued expired and only becomes
	// usable when MarkInvoicePaid extends it after verified payment.
	// Free plans and plan trials activate immediately. Approval-required
	// subscriptions additionally wait for a billing approval decision.
	actor := s.actorFromRequest(r)
	requestedBy := ""
	if actor != nil {
		requestedBy = actor.UserID
	}
	planPrice := plan.PricePerDevice
	if planPrice <= 0 {
		planPrice = plan.Price
	}
	isTrial := req.IsTrial || plan.IsTrial
	requiresApproval := collectionMethod == CollectionMethodManual
	var gateway *PaymentGatewayConfig
	if strings.TrimSpace(req.GatewayID) != "" {
		gateway, err = s.lm.Storage().GetPaymentGateway(ctx, strings.TrimSpace(req.GatewayID))
		if err != nil {
			s.respondError(w, http.StatusBadRequest, "payment gateway not found")
			return
		}
		if !gateway.Enabled {
			s.respondError(w, http.StatusBadRequest, "payment gateway is disabled")
			return
		}
		if gateway.RequiresApproval {
			requiresApproval = true
		}
	}
	paymentRequired := !isTrial && planPrice > 0
	now := time.Now()
	subscription := &Subscription{
		ID:               uuid.New().String(),
		ClientID:         client.ID,
		ProductID:        productID,
		PlanID:           planID,
		Status:           SubscriptionStatusActive,
		StartDate:        startDate,
		EndDate:          endDate,
		BillingCycle:     billingCycle,
		NextBillingDate:  nextBillingDate,
		AutoRenew:        autoRenew,
		CollectionMethod: collectionMethod,
		GatewayID:        strings.TrimSpace(req.GatewayID),
		PaymentMethodID:  strings.TrimSpace(req.PaymentMethodID),
		Quantity:         quantity,
		GracePeriodDays:  gracePeriodDays,
		ApprovalStatus:   ApprovalStatusApproved,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if paymentRequired || requiresApproval {
		subscription.Status = SubscriptionStatusPending
	}
	if requiresApproval {
		subscription.ApprovalStatus = ApprovalStatusPending
	}

	duration := endDate.Sub(startDate)
	mode, interval := s.lm.DefaultCheckPolicy()
	opts := &GenerateLicenseOptions{ProductID: productID, PlanID: planID, IsTrial: isTrial}
	license, err := s.lm.GenerateLicenseWithOptions(ctx, client.ID, duration, maxDevices, plan.Slug, mode, interval, opts)
	if err != nil {
		s.respondInternalError(w, "generate subscription license", err)
		return
	}
	if subscription.Status == SubscriptionStatusPending {
		// Expired until paid/approved: activation checks expiry, and
		// MarkInvoicePaid extends ExpiresAt to the invoice period end.
		license.ExpiresAt = now
		if err := s.lm.Storage().UpdateLicense(ctx, license); err != nil {
			s.respondInternalError(w, "park pending license", err)
			return
		}
	}
	subscription.LicenseID = license.ID
	if err := s.lm.Storage().SaveSubscription(ctx, subscription); err != nil {
		s.respondInternalError(w, "save subscription", err)
		return
	}

	var invoice *BillingInvoice
	if paymentRequired {
		invoice, err = s.billingManager().NewInvoiceFromSubscription(ctx, subscription)
		if err != nil {
			s.respondInternalError(w, "create subscription invoice", err)
			return
		}
		// Bind the initial invoice to this exact period/amount/gateway.
		invoice.PeriodStart = startDate
		invoice.PeriodEnd = endDate
		invoice.DueAt = now
		invoice.GatewayID = subscription.GatewayID
		if requiresApproval {
			invoice.Status = InvoiceStatusPendingPayment
		} else {
			invoice.Status = InvoiceStatusOpen
		}
		if err := s.lm.Storage().SaveBillingInvoice(ctx, invoice); err != nil {
			s.respondInternalError(w, "save subscription invoice", err)
			return
		}
	}
	var approval *BillingApprovalRequest
	if requiresApproval {
		approval = &BillingApprovalRequest{
			ID: uuid.New().String(), SubjectType: "subscription", SubjectID: subscription.ID,
			ClientID: client.ID, Status: ApprovalStatusPending,
			RequestedBy: requestedBy, RequestedAt: now, CreatedAt: now, UpdatedAt: now,
		}
		if err := s.lm.Storage().SaveBillingApprovalRequest(ctx, approval); err != nil {
			s.respondInternalError(w, "save billing approval", err)
			return
		}
		_ = s.queueBillingApprovalNotification(ctx, approval, "requested")
	}
	_ = s.auditLogErr(ctx, audit.NewEvent(audit.EventBillingSubscriptionChanged, audit.SeverityInfo, "subscription_create", "subscription created").
		WithActor(requestedBy, "admin", clientIP(r)).WithResource(subscription.ID, "subscription").
		WithResult(subscription.Status).
		WithMetadata("payment_required", paymentRequired).
		WithMetadata("approval_required", requiresApproval))

	resp := map[string]interface{}{
		"success":           true,
		"message":           "Subscription created",
		"subscription":      subscription,
		"payment_required":  paymentRequired,
		"approval_required": requiresApproval,
		"client":            map[string]interface{}{"id": client.ID, "email": client.Email},
		"product":           map[string]interface{}{"id": product.ID, "name": product.Name, "slug": product.Slug},
		"plan":              map[string]interface{}{"id": plan.ID, "name": plan.Name, "slug": plan.Slug, "billing_cycle": plan.BillingCycle},
	}
	if subscription.Status == SubscriptionStatusActive {
		resp["license"] = map[string]interface{}{
			"id": license.ID, "license_key": license.LicenseKey,
			"plan_slug": license.PlanSlug, "expires_at": license.ExpiresAt,
			"max_devices": license.MaxDevices,
		}
		if req.SendEmail {
			emails := s.sendSubscriptionEmails(ctx, client, product, plan, subscription, license)
			resp["emails"] = emails
			resp["email_sent"] = emailResultsSent(emails)
		}
	} else {
		// No license key disclosure before payment/approval.
		resp["license"] = map[string]interface{}{"id": license.ID, "status": "pending_payment_or_approval"}
	}
	if invoice != nil {
		resp["invoice"] = invoice
	}
	if approval != nil {
		resp["approval"] = approval
	}
	s.respondJSON(w, http.StatusCreated, resp)
}

func (s *Server) sendSubscriptionEmails(ctx context.Context, client *Client, product *Product, plan *Plan, subscription *Subscription, license *License) map[string]emailDispatchResult {
	emails := make(map[string]emailDispatchResult)
	if client == nil || product == nil || plan == nil || license == nil {
		emails["error"] = emailDispatchResult{Sent: false, Error: "missing subscription email data"}
		return emails
	}
	clientLabel := client.Name
	if clientLabel == "" {
		clientLabel = client.Email
	}
	productLabel := product.Name
	if productLabel == "" {
		productLabel = product.Slug
	}
	planLabel := plan.Name
	if planLabel == "" {
		planLabel = plan.Slug
	}
	baseMetadata := map[string]string{
		"client_id":  client.ID,
		"license_id": license.ID,
		"product_id": license.ProductID,
		"plan_id":    license.PlanID,
	}
	if subscription != nil {
		baseMetadata["subscription_id"] = subscription.ID
	}

	welcomeSubject := fmt.Sprintf("Welcome to %s", productLabel)
	welcomeTemplateData := EmailTemplateData{
		ClientName:  clientLabel,
		PlanName:    planLabel,
		ProductName: productLabel,
		Email:       client.Email,
		SupportURL:  "https://support.example.com",
		DocsURL:     "https://docs.example.com",
	}
	welcomeHTML, err := s.emailTemplateLoader.RenderTemplate("welcome_email", welcomeTemplateData)
	if err != nil {
		log.Printf("failed to render subscribe welcome email template: %v", err)
		welcomeHTML = fmt.Sprintf("<p>Hi %s,</p><p>You're now set up on the <strong>%s</strong> plan for %s.</p><p>We'll send your license JSON separately. Save it securely before activating devices.</p><p>Thanks,<br/>The Licensing Team</p>", html.EscapeString(clientLabel), html.EscapeString(planLabel), html.EscapeString(productLabel))
	}
	welcomeText := fmt.Sprintf("Hi %s,\n\nYou're now set up on the %s plan for %s. We'll send your license JSON separately. Save it securely before activating devices.\n\nThanks,\nThe Licensing Team", clientLabel, planLabel, productLabel)
	emails["welcome"] = s.sendOrQueueEmail(ctx, client.Email, welcomeSubject, welcomeHTML, welcomeText, cloneStringMetadata(baseMetadata, "kind", "subscription_welcome"), nil)

	licensePayload := map[string]any{
		"email":       client.Email,
		"client_id":   client.ID,
		"license_key": license.LicenseKey,
		"plan_slug":   license.PlanSlug,
		"plan_id":     license.PlanID,
		"product_id":  license.ProductID,
		"expires_at":  license.ExpiresAt,
		"max_devices": license.MaxDevices,
	}
	licenseJSON, err := json.MarshalIndent(licensePayload, "", "  ")
	if err != nil {
		emails["license"] = emailDispatchResult{Sent: false, Error: fmt.Sprintf("failed to marshal license payload: %v", err)}
		return emails
	}
	licenseSubject := fmt.Sprintf("%s license credentials", productLabel)
	licenseTemplateData := EmailTemplateData{
		ClientName:  clientLabel,
		ProductName: productLabel,
		Email:       client.Email,
		LicenseJSON: string(licenseJSON),
		SupportURL:  "https://support.example.com",
		DocsURL:     "https://docs.example.com",
	}
	licenseHTML, err := s.emailTemplateLoader.RenderTemplate("license_email", licenseTemplateData)
	if err != nil {
		log.Printf("failed to render subscribe license email template: %v", err)
		licenseHTML = fmt.Sprintf("<p>Hi %s,</p><p>Here are your license credentials. We have also attached <code>license.json</code>.</p><pre style=\"padding:12px;background:#0f172a;color:#e2e8f0;border-radius:8px;white-space:pre-wrap;\">%s</pre><p>Keep this file private and secure.</p><p>Thanks,<br/>The Licensing Team</p>", html.EscapeString(clientLabel), html.EscapeString(string(licenseJSON)))
	}
	licenseText := fmt.Sprintf("Hi %s,\n\nHere are your license credentials. We have also attached license.json.\n\nKeep this file private and secure.\n\nThanks,\nThe Licensing Team", clientLabel)
	licenseAttachment := &email.EmailAttachment{
		Filename:    "license.json",
		ContentType: "application/json",
		Data:        licenseJSON,
		Size:        int64(len(licenseJSON)),
	}
	emails["license"] = s.sendOrQueueEmail(ctx, client.Email, licenseSubject, licenseHTML, licenseText, cloneStringMetadata(baseMetadata, "kind", "license_credentials"), []*email.EmailAttachment{licenseAttachment})
	return emails
}

func (s *Server) sendOrQueueEmail(ctx context.Context, to, subject, htmlBody, textBody string, metadata map[string]string, attachments []*email.EmailAttachment) emailDispatchResult {
	if res, err := s.sendEmailNow(ctx, to, subject, htmlBody, textBody, attachments); err == nil && res != nil {
		return *res
	} else if err != nil {
		queued, queueErr := s.enqueueEmailWithAttachments(ctx, to, subject, htmlBody, textBody, metadata, attachments)
		if queueErr != nil {
			return emailDispatchResult{Sent: false, Error: fmt.Sprintf("%s; queue failed: %v", err.Error(), queueErr)}
		}
		return *queued
	}
	return emailDispatchResult{Sent: false, Error: "email send returned no result"}
}

func cloneStringMetadata(src map[string]string, extraKey, extraValue string) map[string]string {
	dst := make(map[string]string, len(src)+1)
	for k, v := range src {
		dst[k] = v
	}
	if extraKey != "" {
		dst[extraKey] = extraValue
	}
	return dst
}

func emailResultsSent(results map[string]emailDispatchResult) bool {
	if len(results) == 0 {
		return false
	}
	for _, res := range results {
		if !res.Sent {
			return false
		}
	}
	return true
}

func (s *Server) handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	ctx := r.Context()

	switch r.Method {
	case http.MethodGet:
		clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
		page, paginated, pageErr := parseAdminPage(r)
		if pageErr != nil {
			s.respondError(w, http.StatusBadRequest, pageErr.Error())
			return
		}
		var subs []*Subscription
		var err error
		if clientID != "" {
			subs, err = s.lm.Storage().ListSubscriptionsByClient(ctx, clientID)
			if err == nil && paginated {
				subs = setPageHeaders(w, page, slicePage(page, subs))
			}
		} else if paginated {
			if atomic, ok := s.lm.storage.(AtomicStorage); ok {
				subs, err = atomic.ListSubscriptionsPage(ctx, Page{Limit: page.Limit + 1, Offset: page.Offset})
			} else if all, listErr := s.lm.Storage().ListSubscriptions(ctx); listErr != nil {
				err = listErr
			} else {
				subs = slicePage(page, all)
			}
			if err == nil {
				subs = setPageHeaders(w, page, subs)
			}
		} else {
			subs, err = s.lm.Storage().ListSubscriptions(ctx)
		}
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		if subs == nil {
			subs = []*Subscription{}
		}
		s.respondJSON(w, http.StatusOK, subs)
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleSubscriptionActions(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/subscriptions/") {
		http.NotFound(w, r)
		return
	}
	tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/subscriptions/"), "/")
	parts := strings.Split(tail, "/")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		http.NotFound(w, r)
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	subscriptionID := strings.TrimSpace(parts[0])
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		sub, err := s.lm.Storage().GetSubscription(r.Context(), subscriptionID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, err.Error())
			return
		}
		invoices, _ := s.lm.Storage().ListBillingInvoicesBySubscription(r.Context(), subscriptionID)
		s.respondJSON(w, http.StatusOK, map[string]any{
			"subscription": sub,
			"invoices":     invoices,
		})
		return
	}
	switch parts[1] {
	case "upgrade":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		result, err := s.decodeAndUpgradeSubscription(w, r, subscriptionID)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		if result == nil {
			return
		}
		s.respondJSON(w, http.StatusOK, upgradeLicenseResponse(result))
	case "cancel":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var req struct {
			Reason      string `json:"reason,omitempty"`
			AtPeriodEnd bool   `json:"at_period_end,omitempty"`
		}
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		sub, err := s.billingManager().CancelSubscription(r.Context(), subscriptionID, req.Reason, req.AtPeriodEnd)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.auditLog(r.Context(), audit.NewEvent(audit.EventBillingSubscriptionChanged, audit.SeverityInfo, "subscription_cancel", "subscription cancelled").
			WithResource(subscriptionID, "subscription").WithResult("success"))
		s.respondJSON(w, http.StatusOK, sub)
	case "resume":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		sub, err := s.billingManager().ResumeSubscription(r.Context(), subscriptionID)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.auditLog(r.Context(), audit.NewEvent(audit.EventBillingSubscriptionChanged, audit.SeverityInfo, "subscription_resume", "subscription resumed").
			WithResource(subscriptionID, "subscription").WithResult("success"))
		s.respondJSON(w, http.StatusOK, sub)
	case "notify":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var req struct {
			Kind string `json:"kind,omitempty"`
		}
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		result, err := s.queueSubscriptionNotification(r.Context(), subscriptionID, req.Kind)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.auditLog(r.Context(), audit.NewEvent(audit.EventBillingSubscriptionChanged, audit.SeverityInfo, "subscription_notify", "subscription notification queued").
			WithResource(subscriptionID, "subscription").WithResult("success").WithMetadata("kind", result.Metadata["kind"]))
		s.respondJSON(w, http.StatusAccepted, result)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) queueSubscriptionNotification(ctx context.Context, subscriptionID, kind string) (*email.EmailMessage, error) {
	sub, err := s.lm.Storage().GetSubscription(ctx, strings.TrimSpace(subscriptionID))
	if err != nil {
		return nil, err
	}
	client, err := s.lm.Storage().GetClient(ctx, sub.ClientID)
	if err != nil {
		return nil, err
	}
	product, err := s.lm.Storage().GetProduct(ctx, sub.ProductID)
	if err != nil {
		return nil, err
	}
	plan, err := s.lm.Storage().GetPlan(ctx, sub.PlanID)
	if err != nil {
		return nil, err
	}

	kind = strings.TrimSpace(kind)
	if kind == "" {
		if sub.Status == SubscriptionStatusPastDue {
			kind = "payment_retry"
		} else {
			kind = "renewal_reminder"
		}
	}
	templateName := "billing_renewal_reminder"
	subject := "Subscription renewal reminder"
	renewalDate := sub.NextBillingDate
	if renewalDate.IsZero() {
		renewalDate = sub.EndDate
	}
	if renewalDate.IsZero() {
		renewalDate = time.Now()
	}
	text := fmt.Sprintf("Your %s subscription on the %s plan renews on %s.", product.Name, plan.Name, renewalDate.Format("2006-01-02"))
	if kind == "payment_retry" || sub.Status == SubscriptionStatusPastDue {
		kind = "payment_retry"
		templateName = "billing_payment_retry"
		subject = "Payment retry reminder"
		text = fmt.Sprintf("Your %s subscription payment is past due. Please update payment before %s.", product.Name, sub.EndDate.AddDate(0, 0, sub.GracePeriodDays).Format("2006-01-02"))
	}

	clientLabel := client.Name
	if clientLabel == "" {
		clientLabel = client.Email
	}
	productLabel := product.Name
	if productLabel == "" {
		productLabel = product.Slug
	}
	planLabel := plan.Name
	if planLabel == "" {
		planLabel = plan.Slug
	}
	data := EmailTemplateData{
		ClientName:  clientLabel,
		ProductName: productLabel,
		PlanName:    planLabel,
		Email:       client.Email,
		CompanyName: "Licensing Team",
		SupportURL:  "https://support.example.com",
		DocsURL:     "https://docs.example.com",
	}
	htmlBody, err := s.emailTemplateLoader.RenderTemplate(templateName, data)
	if err != nil {
		htmlBody = "<p>" + html.EscapeString(text) + "</p>"
	}
	now := time.Now()
	msg := &email.EmailMessage{
		ID:           uuid.New().String(),
		To:           client.Email,
		Subject:      subject,
		RenderedText: text,
		RenderedHTML: htmlBody,
		Variables: map[string]any{
			"subscription_id":   sub.ID,
			"next_billing_date": sub.NextBillingDate,
			"status":            sub.Status,
			"kind":              kind,
		},
		Metadata: map[string]string{
			"category":        "billing",
			"kind":            kind,
			"subscription_id": sub.ID,
			"client_id":       sub.ClientID,
			"product_id":      sub.ProductID,
			"plan_id":         sub.PlanID,
		},
		Status:        email.MessageStatusQueued,
		MaxRetries:    3,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := s.lm.Storage().EnqueueEmail(ctx, msg); err != nil {
		return nil, err
	}
	sub.LastReminderAt = now
	sub.NextReminderAt = now.Add(24 * time.Hour)
	_ = s.lm.Storage().UpdateSubscription(ctx, sub)
	return msg, nil
}

func (s *Server) billingManager() *BillingManager {
	return NewBillingManager(s.lm.Storage(), nil)
}

// gatewayConfigAllowlist: only these config keys may be stored. Secrets
// are write-only — responses use redactPaymentGateway (allowlist DTO).
var gatewayConfigAllowlist = map[string]bool{
	"account_id": true, "api_key": true, "webhook_secret": true,
	"webhook_signing_secret": true, "signing_secret": true,
	"checkout_url": true, "setup_url": true, "invoice_url": true,
	"payment_instructions_url": true, "publishable_key": true,
}

type gatewayRequest struct {
	Name              string            `json:"name"`
	Provider          string            `json:"provider"`
	Environment       string            `json:"environment,omitempty"`
	Enabled           *bool             `json:"enabled,omitempty"`
	IsDefault         bool              `json:"is_default,omitempty"`
	SupportsRecurring bool              `json:"supports_recurring,omitempty"`
	RequiresApproval  bool              `json:"requires_approval,omitempty"`
	Config            map[string]string `json:"config,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
}

func (req *gatewayRequest) validate() error {
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	switch req.Provider {
	case BillingGatewayStripe, BillingGatewayManual, BillingGatewayPayPal:
	default:
		return fmt.Errorf("provider must be stripe, manual, or paypal")
	}
	if strings.TrimSpace(req.Name) == "" {
		return fmt.Errorf("name is required")
	}
	switch strings.ToLower(strings.TrimSpace(req.Environment)) {
	case "", "test", "live", "production", "sandbox":
	default:
		return fmt.Errorf("environment must be test or live")
	}
	for key := range req.Config {
		if !gatewayConfigAllowlist[strings.ToLower(strings.TrimSpace(key))] {
			return fmt.Errorf("config key %q is not allowed", key)
		}
	}
	if len(req.Metadata) > 32 {
		return fmt.Errorf("metadata is limited to 32 entries")
	}
	return nil
}

func (s *Server) handleBillingGateways(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		gateways, err := s.lm.Storage().ListPaymentGateways(ctx)
		if err != nil {
			s.respondInternalError(w, "list gateways", err)
			return
		}
		if gateways == nil {
			gateways = []*PaymentGatewayConfig{}
		}
		s.respondJSON(w, http.StatusOK, redactPaymentGateways(gateways))
	case http.MethodPost:
		var req gatewayRequest
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		if err := req.validate(); err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		now := time.Now()
		gateway := &PaymentGatewayConfig{
			ID: uuid.New().String(), Name: strings.TrimSpace(req.Name),
			Provider: req.Provider, Environment: strings.ToLower(strings.TrimSpace(req.Environment)),
			IsDefault: req.IsDefault, SupportsRecurring: req.SupportsRecurring,
			RequiresApproval: req.RequiresApproval, Config: req.Config, Metadata: req.Metadata,
			CreatedAt: now, UpdatedAt: now,
		}
		if gateway.Environment == "" {
			gateway.Environment = "test"
		}
		// New gateways start disabled unless explicitly enabled, and a
		// webhook-capable gateway cannot be enabled without a secret.
		gateway.Enabled = req.Enabled != nil && *req.Enabled
		if gateway.Enabled && gatewayWebhookSecret(gateway) == "" {
			s.respondError(w, http.StatusBadRequest, "webhook_secret is required to enable a gateway")
			return
		}
		if err := s.lm.Storage().SavePaymentGateway(ctx, gateway); err != nil {
			s.respondInternalError(w, "save gateway", err)
			return
		}
		actor := s.actorFromRequest(r)
		actorID := ""
		if actor != nil {
			actorID = actor.UserID
		}
		if err := s.auditLogErr(ctx, audit.NewEvent(audit.EventBillingGatewayChanged, audit.SeverityInfo, "billing_gateway_create", "billing gateway created").
			WithActor(actorID, "admin", clientIP(r)).WithResource(gateway.ID, "billing_gateway").WithResult("success")); err != nil {
			s.respondInternalError(w, "audit gateway create", err)
			return
		}
		s.respondJSON(w, http.StatusCreated, redactPaymentGateway(gateway))
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleBillingGatewayActions(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/billing/gateways/") {
		http.NotFound(w, r)
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	gatewayID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/billing/gateways/"), "/")
	if gatewayID == "" || strings.Contains(gatewayID, "/") {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		gateway, err := s.lm.Storage().GetPaymentGateway(ctx, gatewayID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, "payment gateway not found")
			return
		}
		s.respondJSON(w, http.StatusOK, redactPaymentGateway(gateway))
	case http.MethodPut, http.MethodPatch:
		existing, err := s.lm.Storage().GetPaymentGateway(ctx, gatewayID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, "payment gateway not found")
			return
		}
		var req gatewayRequest
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		if req.Provider == "" {
			req.Provider = existing.Provider
		}
		if req.Name == "" {
			req.Name = existing.Name
		}
		if err := req.validate(); err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Provider != existing.Provider {
			s.respondError(w, http.StatusBadRequest, "gateway provider cannot be changed")
			return
		}
		existing.Name = strings.TrimSpace(req.Name)
		if req.Environment != "" {
			existing.Environment = strings.ToLower(strings.TrimSpace(req.Environment))
		}
		if req.Enabled != nil {
			existing.Enabled = *req.Enabled
		}
		existing.IsDefault = req.IsDefault
		existing.SupportsRecurring = req.SupportsRecurring
		existing.RequiresApproval = req.RequiresApproval
		if req.Config != nil {
			if existing.Config == nil {
				existing.Config = map[string]string{}
			}
			for key, value := range req.Config {
				// Masked placeholders from a redacted read must not
				// overwrite the stored secret.
				if value == "********" {
					continue
				}
				existing.Config[key] = value
			}
		}
		if req.Metadata != nil {
			existing.Metadata = req.Metadata
		}
		if existing.Enabled && gatewayWebhookSecret(existing) == "" {
			s.respondError(w, http.StatusBadRequest, "webhook_secret is required to enable a gateway")
			return
		}
		existing.UpdatedAt = time.Now()
		if err := s.lm.Storage().UpdatePaymentGateway(ctx, existing); err != nil {
			s.respondInternalError(w, "update gateway", err)
			return
		}
		actor := s.actorFromRequest(r)
		actorID := ""
		if actor != nil {
			actorID = actor.UserID
		}
		if err := s.auditLogErr(ctx, audit.NewEvent(audit.EventBillingGatewayChanged, audit.SeverityInfo, "billing_gateway_update", "billing gateway updated").
			WithActor(actorID, "admin", clientIP(r)).WithResource(existing.ID, "billing_gateway").WithResult("success")); err != nil {
			s.respondInternalError(w, "audit gateway update", err)
			return
		}
		s.respondJSON(w, http.StatusOK, redactPaymentGateway(existing))
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleBillingInvoices(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	ctx := r.Context()
	if r.Method == http.MethodPost {
		var req struct {
			SubscriptionID string `json:"subscription_id"`
		}
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		sub, err := s.lm.Storage().GetSubscription(ctx, strings.TrimSpace(req.SubscriptionID))
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		invoice, err := s.billingManager().NewInvoiceFromSubscription(ctx, sub)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.lm.Storage().SaveBillingInvoice(ctx, invoice); err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.auditLog(ctx, audit.NewEvent(audit.EventBillingInvoiceChanged, audit.SeverityInfo, "billing_invoice_create", "billing invoice created").
			WithResource(invoice.ID, "billing_invoice").WithResult("success"))
		s.respondJSON(w, http.StatusCreated, invoice)
		return
	}
	subscriptionID := strings.TrimSpace(r.URL.Query().Get("subscription_id"))
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	if subscriptionID != "" {
		invoices, err := s.lm.Storage().ListBillingInvoicesBySubscription(ctx, subscriptionID)
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		if invoices == nil {
			invoices = []*BillingInvoice{}
		}
		s.respondJSON(w, http.StatusOK, invoices)
		return
	}
	if clientID != "" {
		invoices, err := s.lm.Storage().ListBillingInvoicesByClient(ctx, clientID)
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		if invoices == nil {
			invoices = []*BillingInvoice{}
		}
		s.respondJSON(w, http.StatusOK, invoices)
		return
	}
	s.respondError(w, http.StatusBadRequest, "subscription_id or client_id is required")
}

func (s *Server) handleBillingInvoiceActions(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/billing/invoices/") {
		http.NotFound(w, r)
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/billing/invoices/"), "/")
	parts := strings.Split(tail, "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	invoiceID := parts[0]
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		invoice, err := s.lm.Storage().GetBillingInvoice(ctx, invoiceID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, err.Error())
			return
		}
		attempts, _ := s.lm.Storage().ListPaymentAttemptsByInvoice(ctx, invoiceID)
		s.respondJSON(w, http.StatusOK, map[string]any{"invoice": invoice, "attempts": attempts})
		return
	}
	switch parts[1] {
	case "pay":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var req struct {
			GatewayPaymentIntentID string `json:"gateway_payment_intent_id,omitempty"`
		}
		if r.ContentLength != 0 && !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		if err := s.billingManager().MarkInvoicePaid(ctx, invoiceID, req.GatewayPaymentIntentID); err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.auditLog(ctx, audit.NewEvent(audit.EventBillingPaymentChanged, audit.SeverityInfo, "billing_invoice_paid", "billing invoice marked paid").
			WithResource(invoiceID, "billing_invoice").WithResult("success"))
		invoice, _ := s.lm.Storage().GetBillingInvoice(ctx, invoiceID)
		s.respondJSON(w, http.StatusOK, invoice)
	case "attempts":
		if r.Method != http.MethodGet {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		attempts, err := s.lm.Storage().ListPaymentAttemptsByInvoice(ctx, invoiceID)
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		if attempts == nil {
			attempts = []*PaymentAttempt{}
		}
		s.respondJSON(w, http.StatusOK, attempts)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleBillingPaymentMethods(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	if clientID == "" {
		s.respondError(w, http.StatusBadRequest, "client_id is required")
		return
	}
	methods, err := s.lm.Storage().ListPaymentMethodsByClient(r.Context(), clientID)
	if err != nil {
		s.respondInternalError(w, "request failed", err)
		return
	}
	if methods == nil {
		methods = []*PaymentMethod{}
	}
	s.respondJSON(w, http.StatusOK, methods)
}

func (s *Server) handleBillingPaymentMethodActions(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/billing/payment-methods/") {
		http.NotFound(w, r)
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/billing/payment-methods/"), "/")
	parts := strings.Split(tail, "/")
	if len(parts) < 2 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	ctx := r.Context()
	method, err := s.lm.Storage().GetPaymentMethod(ctx, parts[0])
	if err != nil {
		s.respondError(w, http.StatusNotFound, "payment method not found")
		return
	}
	switch parts[1] {
	case "disable":
		method.Status = PaymentMethodStatusDisabled
		method.IsDefault = false
	case "enable":
		method.Status = PaymentMethodStatusActive
	case "default":
		methods, _ := s.lm.Storage().ListPaymentMethodsByClient(ctx, method.ClientID)
		for _, other := range methods {
			if other.ID != method.ID && other.IsDefault {
				other.IsDefault = false
				_ = s.lm.Storage().UpdatePaymentMethod(ctx, other)
			}
		}
		method.Status = PaymentMethodStatusActive
		method.IsDefault = true
	default:
		http.NotFound(w, r)
		return
	}
	if err := s.lm.Storage().UpdatePaymentMethod(ctx, method); err != nil {
		s.respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.auditLog(ctx, audit.NewEvent(audit.EventBillingPaymentChanged, audit.SeverityInfo, "billing_payment_method_update", "payment method updated").
		WithResource(method.ID, "payment_method").WithResult(method.Status))
	s.respondJSON(w, http.StatusOK, method)
}

func (s *Server) handleBillingApprovals(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		status := strings.TrimSpace(r.URL.Query().Get("status"))
		approvals, err := s.lm.Storage().ListBillingApprovalRequests(ctx, status)
		if err != nil {
			s.respondInternalError(w, "list approvals", err)
			return
		}
		if approvals == nil {
			approvals = []*BillingApprovalRequest{}
		}
		s.respondJSON(w, http.StatusOK, approvals)
	case http.MethodPost:
		// Allowlist DTO: status/decided_by cannot be mass-assigned.
		var req struct {
			SubjectType string `json:"subject_type"`
			SubjectID   string `json:"subject_id"`
			ClientID    string `json:"client_id,omitempty"`
			Reason      string `json:"reason,omitempty"`
		}
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		if strings.TrimSpace(req.SubjectType) == "" || strings.TrimSpace(req.SubjectID) == "" {
			s.respondError(w, http.StatusBadRequest, "subject_type and subject_id are required")
			return
		}
		actor := s.actorFromRequest(r)
		requestedBy := ""
		if actor != nil {
			requestedBy = actor.UserID
		}
		now := time.Now()
		approval := &BillingApprovalRequest{
			ID: uuid.New().String(), SubjectType: strings.TrimSpace(req.SubjectType),
			SubjectID: strings.TrimSpace(req.SubjectID), ClientID: strings.TrimSpace(req.ClientID),
			Status: ApprovalStatusPending, Reason: strings.TrimSpace(req.Reason),
			RequestedBy: requestedBy, RequestedAt: now, CreatedAt: now, UpdatedAt: now,
		}
		if err := s.lm.Storage().SaveBillingApprovalRequest(ctx, approval); err != nil {
			s.respondInternalError(w, "save approval", err)
			return
		}
		_ = s.queueBillingApprovalNotification(ctx, approval, "requested")
		s.respondJSON(w, http.StatusCreated, approval)
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

// handleBillingApprovalActions decides an approval. decided_by comes
// from the authenticated session/key (never the body), separation of
// duties forbids deciding your own request, and the decision gates the
// subscription: approve + paid invoice activates; reject cancels and
// voids open invoices.
func (s *Server) handleBillingApprovalActions(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/billing/approvals/") {
		http.NotFound(w, r)
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/billing/approvals/"), "/")
	parts := strings.Split(tail, "/")
	if len(parts) < 2 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	ctx := r.Context()
	approval, err := s.lm.Storage().GetBillingApprovalRequest(ctx, parts[0])
	if err != nil {
		s.respondError(w, http.StatusNotFound, "approval not found")
		return
	}
	if approval.Status != ApprovalStatusPending {
		s.respondError(w, http.StatusConflict, "approval has already been decided")
		return
	}
	actor := s.actorFromRequest(r)
	if actor == nil {
		s.respondError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if approval.RequestedBy != "" && approval.RequestedBy == actor.UserID {
		s.respondError(w, http.StatusForbidden, "separation of duties: requester cannot decide their own approval")
		return
	}
	var req struct {
		Reason string `json:"reason,omitempty"`
	}
	if r.ContentLength != 0 {
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
	}
	switch parts[1] {
	case "approve":
		approval.Status = ApprovalStatusApproved
	case "reject":
		approval.Status = ApprovalStatusRejected
	default:
		http.NotFound(w, r)
		return
	}
	approval.DecidedBy = actor.UserID
	if strings.TrimSpace(req.Reason) != "" {
		approval.Reason = strings.TrimSpace(req.Reason)
	}
	approval.DecidedAt = time.Now()
	approval.UpdatedAt = time.Now()
	if err := s.lm.Storage().UpdateBillingApprovalRequest(ctx, approval); err != nil {
		s.respondInternalError(w, "update approval", err)
		return
	}
	// Gate the subscription transition on the decision.
	if approval.SubjectType == "subscription" {
		if sub, err := s.lm.Storage().GetSubscription(ctx, approval.SubjectID); err == nil && sub != nil {
			if approval.Status == ApprovalStatusRejected {
				sub.Status = SubscriptionStatusCancelled
				sub.ApprovalStatus = ApprovalStatusRejected
				sub.AutoRenew = false
				sub.CancelledAt = time.Now()
				sub.CancelReason = "billing approval rejected"
				_ = s.lm.Storage().UpdateSubscription(ctx, sub)
				if invoices, err := s.lm.Storage().ListBillingInvoicesBySubscription(ctx, sub.ID); err == nil {
					for _, invoice := range invoices {
						if invoice.Status == InvoiceStatusOpen || invoice.Status == InvoiceStatusPendingPayment {
							invoice.Status = InvoiceStatusVoid
							invoice.VoidedAt = time.Now()
							_ = s.lm.Storage().UpdateBillingInvoice(ctx, invoice)
						}
					}
				}
			} else {
				sub.ApprovalStatus = ApprovalStatusApproved
				// Activate only when a paid invoice covers the period;
				// otherwise payment (webhook/MarkInvoicePaid) activates.
				paid := false
				if invoices, err := s.lm.Storage().ListBillingInvoicesBySubscription(ctx, sub.ID); err == nil {
					for _, invoice := range invoices {
						if invoice.Status == InvoiceStatusPaid && invoice.PeriodEnd.After(time.Now()) {
							paid = true
						}
						if invoice.Status == InvoiceStatusPendingPayment {
							invoice.Status = InvoiceStatusOpen
							_ = s.lm.Storage().UpdateBillingInvoice(ctx, invoice)
						}
					}
				}
				if paid && sub.Status == SubscriptionStatusPending {
					sub.Status = SubscriptionStatusActive
					if license, err := s.lm.Storage().GetLicense(ctx, sub.LicenseID); err == nil && license != nil && !license.IsRevoked && license.ExpiresAt.Before(sub.EndDate) {
						license.ExpiresAt = sub.EndDate
						_ = s.lm.Storage().UpdateLicense(ctx, license)
					}
				}
				sub.UpdatedAt = time.Now()
				_ = s.lm.Storage().UpdateSubscription(ctx, sub)
			}
		}
	}
	if err := s.auditLogErr(ctx, audit.NewEvent(audit.EventBillingApproval, audit.SeverityInfo, "billing_approval_decision", "billing approval decided").
		WithActor(actor.UserID, "admin", clientIP(r)).WithResource(approval.ID, "billing_approval").WithResult(approval.Status)); err != nil {
		s.respondInternalError(w, "audit approval decision", err)
		return
	}
	_ = s.queueBillingApprovalNotification(ctx, approval, "decided")
	s.respondJSON(w, http.StatusOK, approval)
}

// handleBillingWebhooks receives gateway webhooks. Fail-closed:
// gateway must exist AND be enabled, signature must verify against the
// configured secret (adapter), duplicates replay as no-op success only
// when previously processed — a failed reconcile stays retryable and is
// re-attempted on redelivery. Responses never echo payload/signature.
func (s *Server) handleBillingWebhooks(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/billing/webhooks/") {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	gatewayID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/billing/webhooks/"), "/")
	if gatewayID == "" || strings.Contains(gatewayID, "/") {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	gateway, err := s.lm.Storage().GetPaymentGateway(ctx, gatewayID)
	if err != nil {
		s.respondError(w, http.StatusNotFound, "payment gateway not found")
		return
	}
	if !gateway.Enabled {
		s.respondError(w, http.StatusForbidden, "payment gateway is disabled")
		return
	}
	adapter := DefaultBillingAdapters()[gateway.Provider]
	if adapter == nil {
		s.respondError(w, http.StatusBadRequest, "payment gateway adapter is not registered")
		return
	}
	payload, err := io.ReadAll(io.LimitReader(r.Body, maxAdminPayloadBytes))
	if err != nil {
		s.respondError(w, http.StatusBadRequest, "failed to read webhook payload")
		return
	}
	signature := strings.TrimSpace(r.Header.Get("Stripe-Signature"))
	if signature == "" {
		signature = strings.TrimSpace(r.Header.Get("X-Webhook-Signature"))
	}
	verified, err := adapter.VerifyWebhook(ctx, gateway, payload, signature)
	if err != nil {
		s.auditLog(ctx, audit.NewEvent(audit.EventBillingWebhook, audit.SeverityWarning, "billing_webhook_rejected", "webhook signature verification failed").
			WithActor(gateway.ID, "gateway", clientIP(r)).WithResult("failure"))
		s.respondError(w, http.StatusBadRequest, "webhook verification failed")
		return
	}
	now := time.Now()
	var event *BillingWebhookEvent
	if existing, err := s.lm.Storage().GetBillingWebhookEventByProviderEvent(ctx, gateway.ID, verified.EventID); err == nil && existing != nil {
		if existing.Status == WebhookStatusProcessed {
			s.respondJSON(w, http.StatusOK, map[string]any{"duplicate": true, "event_id": existing.EventID, "status": existing.Status})
			return
		}
		// Failed/received: retry reconcile on redelivery instead of
		// treating it as a processed duplicate forever.
		event = existing
		event.Payload = string(payload)
		event.Metadata = verified.Metadata
		event.UpdatedAt = now
	} else {
		event = &BillingWebhookEvent{
			ID: uuid.New().String(), GatewayID: gateway.ID, Provider: gateway.Provider,
			EventID: verified.EventID, EventType: verified.EventType,
			Status: WebhookStatusReceived, Payload: string(payload),
			// Signature is stored for forensics but never returned by APIs.
			Signature: signature, CorrelationID: verified.CorrelationID,
			Metadata: verified.Metadata, ReceivedAt: now, CreatedAt: now, UpdatedAt: now,
		}
		if err := s.lm.Storage().SaveBillingWebhookEvent(ctx, event); err != nil {
			// Concurrent redelivery may have inserted first; re-read and
			// apply the same duplicate/retry logic.
			if existing, lookupErr := s.lm.Storage().GetBillingWebhookEventByProviderEvent(ctx, gateway.ID, verified.EventID); lookupErr == nil && existing != nil {
				if existing.Status == WebhookStatusProcessed {
					s.respondJSON(w, http.StatusOK, map[string]any{"duplicate": true, "event_id": existing.EventID, "status": existing.Status})
					return
				}
				event = existing
			} else {
				s.respondInternalError(w, "save webhook event", err)
				return
			}
		}
	}
	if err := s.reconcileBillingWebhook(ctx, event); err != nil {
		event.Status = WebhookStatusFailed
		event.ErrorMessage = "reconciliation failed"
		event.UpdatedAt = time.Now()
		_ = s.lm.Storage().UpdateBillingWebhookEvent(ctx, event)
		log.Printf("webhook reconcile failed gateway=%s event=%s: %v", gateway.ID, event.EventID, err)
		// 500 invites gateway retry; the event remains retryable.
		s.respondError(w, http.StatusInternalServerError, "webhook reconciliation failed")
		return
	}
	event.Status = WebhookStatusProcessed
	event.ProcessedAt = time.Now()
	event.ErrorMessage = ""
	event.UpdatedAt = time.Now()
	_ = s.lm.Storage().UpdateBillingWebhookEvent(ctx, event)
	s.auditLog(ctx, audit.NewEvent(audit.EventBillingWebhook, audit.SeverityInfo, "billing_webhook_processed", "billing webhook processed").
		WithActor(gateway.ID, "gateway", clientIP(r)).WithResource(event.ID, "billing_webhook").WithResult("success"))
	s.respondJSON(w, http.StatusAccepted, map[string]any{
		"event_id": event.EventID, "event_type": event.EventType, "status": event.Status,
	})
}

func (s *Server) handleBillingJobs(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		Action    string `json:"action"`
		DueBefore string `json:"due_before,omitempty"`
	}
	if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return
	}
	dueBefore := time.Now()
	if strings.TrimSpace(req.DueBefore) != "" {
		parsed, err := time.Parse(time.RFC3339, req.DueBefore)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, "invalid due_before")
			return
		}
		dueBefore = parsed
	}
	var result *BillingRunResult
	var err error
	switch strings.TrimSpace(req.Action) {
	case "generate_invoices":
		result, err = s.billingManager().GenerateRenewalInvoices(r.Context(), dueBefore)
	case "process_due":
		result, err = s.billingManager().ProcessDueInvoices(r.Context(), dueBefore)
	case "queue_reminders":
		result, err = s.billingManager().QueueBillingReminders(r.Context(), dueBefore)
	default:
		s.respondError(w, http.StatusBadRequest, "action must be generate_invoices, process_due, or queue_reminders")
		return
	}
	if err != nil {
		s.respondInternalError(w, "request failed", err)
		return
	}
	s.auditLog(r.Context(), audit.NewEvent(audit.EventBillingJob, audit.SeverityInfo, "billing_job_run", "billing job completed").
		WithResource(req.Action, "billing_job").WithResult("success"))
	s.respondJSON(w, http.StatusOK, result)
}

// reconcileBillingWebhook applies a verified webhook. Binding rules:
// the invoice must belong to this gateway (or be unbound, then it binds
// now), amount and currency must match the invoice exactly when the
// event carries them, and the invoice state machine is enforced by
// MarkInvoicePaid (already-paid = no-op, void = reject, never
// un-revoke). Subscription cancellation only applies to subscriptions
// bound to this gateway/customer.
func (s *Server) reconcileBillingWebhook(ctx context.Context, event *BillingWebhookEvent) error {
	if event == nil {
		return fmt.Errorf("webhook event is nil")
	}
	metadata := cloneStringMap(event.Metadata)
	if metadata == nil {
		metadata = map[string]string{}
	}
	s.mergeBillingWebhookPayloadMetadata(event.Payload, metadata)
	// Stamp the originating webhook event so redelivery/reprocessing can
	// recognize an already-recorded attempt and stay idempotent.
	if event.EventID != "" {
		metadata["webhook_event_id"] = event.EventID
	}
	eventType := strings.ToLower(event.EventType)

	isPaid := strings.Contains(eventType, "paid") || strings.Contains(eventType, "succeeded") || strings.Contains(eventType, "completed")
	isFailed := strings.Contains(eventType, "failed")
	isSubDeleted := strings.Contains(eventType, "subscription") &&
		(strings.Contains(eventType, "deleted") || strings.Contains(eventType, "canceled") || strings.Contains(eventType, "cancelled"))

	if isSubDeleted {
		subID := strings.TrimSpace(firstNonEmpty(metadata["subscription_id"], metadata["local_subscription_id"]))
		var sub *Subscription
		var err error
		if subID != "" {
			sub, err = s.lm.Storage().GetSubscription(ctx, subID)
			if err != nil {
				return err
			}
		} else if gatewaySubID := strings.TrimSpace(metadata["gateway_subscription_id"]); gatewaySubID != "" {
			subs, err := s.lm.Storage().ListSubscriptions(ctx)
			if err != nil {
				return err
			}
			for _, candidate := range subs {
				if candidate.GatewaySubscriptionID == gatewaySubID {
					sub = candidate
					break
				}
			}
			if sub == nil {
				return fmt.Errorf("subscription not found for gateway subscription")
			}
		} else {
			return nil // nothing identifiable to cancel; acknowledge
		}
		if sub.Status == SubscriptionStatusCancelled {
			return nil // idempotent redelivery/reprocess
		}
		if sub.GatewayID != "" && sub.GatewayID != event.GatewayID {
			return fmt.Errorf("subscription is bound to a different gateway")
		}
		if customer := strings.TrimSpace(metadata["gateway_customer_id"]); customer != "" && sub.GatewayCustomerID != "" && sub.GatewayCustomerID != customer {
			return fmt.Errorf("subscription is bound to a different gateway customer")
		}
		sub.Status = SubscriptionStatusCancelled
		sub.AutoRenew = false
		sub.CancelledAt = time.Now()
		if sub.CancelReason == "" {
			sub.CancelReason = "gateway webhook"
		}
		sub.UpdatedAt = time.Now()
		return s.lm.Storage().UpdateSubscription(ctx, sub)
	}

	if !isPaid && !isFailed {
		return nil // verified but not actionable; acknowledge
	}
	invoiceID := strings.TrimSpace(firstNonEmpty(metadata["invoice_id"], metadata["billing_invoice_id"], metadata["client_reference_id"]))
	if invoiceID == "" {
		return fmt.Errorf("webhook event does not identify an invoice")
	}
	invoice, err := s.lm.Storage().GetBillingInvoice(ctx, invoiceID)
	if err != nil {
		return err
	}
	if invoice.GatewayID != "" && invoice.GatewayID != event.GatewayID {
		return fmt.Errorf("invoice is bound to a different gateway")
	}
	if sub, err := s.lm.Storage().GetSubscription(ctx, invoice.SubscriptionID); err == nil && sub != nil {
		if customer := strings.TrimSpace(metadata["gateway_customer_id"]); customer != "" && sub.GatewayCustomerID != "" && sub.GatewayCustomerID != customer {
			return fmt.Errorf("invoice subscription is bound to a different gateway customer")
		}
	}
	if amountRaw := strings.TrimSpace(metadata["amount"]); amountRaw != "" {
		amount, err := strconv.ParseInt(amountRaw, 10, 64)
		if err != nil || amount != invoice.TotalAmount {
			return fmt.Errorf("webhook amount does not match invoice total")
		}
	} else if isPaid {
		// A paid event without an amount cannot be bound to the invoice
		// total; refuse rather than trusting the invoice ID alone.
		return fmt.Errorf("paid webhook event carries no amount to bind")
	}
	if currency := strings.TrimSpace(metadata["currency"]); currency != "" &&
		!strings.EqualFold(currency, invoice.Currency) {
		return fmt.Errorf("webhook currency does not match invoice currency")
	}

	if isPaid {
		if invoice.Status == InvoiceStatusPaid {
			return nil // idempotent redelivery
		}
		attempt := &PaymentAttempt{
			ID: uuid.New().String(), InvoiceID: invoice.ID,
			SubscriptionID: invoice.SubscriptionID, GatewayID: event.GatewayID,
			Status: PaymentAttemptStatusSucceeded, Amount: invoice.TotalAmount,
			Currency:               invoice.Currency,
			GatewayPaymentIntentID: firstNonEmpty(metadata["payment_intent_id"], metadata["charge_id"], event.EventID),
			AttemptedAt:            time.Now(), Metadata: metadata,
			CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}
		if err := s.lm.Storage().SavePaymentAttempt(ctx, attempt); err != nil {
			return err
		}
		return s.billingManager().MarkInvoicePaid(ctx, invoiceID, attempt.GatewayPaymentIntentID)
	}

	// Payment failed: only open invoices transition; paid/void are final.
	if invoice.Status == InvoiceStatusPaid || invoice.Status == InvoiceStatusVoid {
		return nil
	}
	if event.EventID != "" {
		if attempts, err := s.lm.Storage().ListPaymentAttemptsByInvoice(ctx, invoice.ID); err == nil {
			for _, attempt := range attempts {
				if attempt != nil && attempt.Status == PaymentAttemptStatusFailed &&
					attempt.Metadata["webhook_event_id"] == event.EventID {
					return nil // this webhook already applied; do not double-count
				}
			}
		}
	}
	invoice.Status = InvoiceStatusPaymentFailed
	invoice.AttemptCount++
	invoice.NextPaymentAttemptAt = time.Now().Add(24 * time.Hour)
	invoice.UpdatedAt = time.Now()
	if err := s.lm.Storage().UpdateBillingInvoice(ctx, invoice); err != nil {
		return err
	}
	attempt := &PaymentAttempt{
		ID: uuid.New().String(), InvoiceID: invoice.ID,
		SubscriptionID: invoice.SubscriptionID, GatewayID: event.GatewayID,
		Status: PaymentAttemptStatusFailed, Amount: invoice.TotalAmount,
		Currency: invoice.Currency, ErrorCode: metadata["failure_code"],
		ErrorMessage: firstNonEmpty(metadata["failure_message"], metadata["error_message"]),
		AttemptedAt:  time.Now(), NextRetryAt: invoice.NextPaymentAttemptAt,
		Metadata: metadata, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	if err := s.lm.Storage().SavePaymentAttempt(ctx, attempt); err != nil {
		return err
	}
	return s.billingManager().markSubscriptionPastDue(ctx, invoice.SubscriptionID)
}

func (s *Server) mergeBillingWebhookPayloadMetadata(payload string, metadata map[string]string) {
	if strings.TrimSpace(payload) == "" {
		return
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(payload), &body); err != nil {
		return
	}
	candidates := []map[string]any{body}
	if data, ok := body["data"].(map[string]any); ok {
		candidates = append(candidates, data)
		if object, ok := data["object"].(map[string]any); ok {
			candidates = append(candidates, object)
		}
	}
	for _, candidate := range candidates {
		mergeStringValue(metadata, "invoice_id", candidate["invoice_id"])
		mergeStringValue(metadata, "invoice_id", candidate["client_reference_id"])
		mergeStringValue(metadata, "payment_intent_id", candidate["payment_intent"])
		mergeStringValue(metadata, "payment_intent_id", candidate["payment_intent_id"])
		mergeStringValue(metadata, "charge_id", candidate["charge"])
		mergeStringValue(metadata, "subscription_id", candidate["subscription_id"])
		mergeStringValue(metadata, "local_subscription_id", candidate["local_subscription_id"])
		mergeStringValue(metadata, "amount", candidate["amount_total"])
		mergeStringValue(metadata, "amount", candidate["amount_paid"])
		mergeStringValue(metadata, "amount", candidate["amount"])
		mergeStringValue(metadata, "currency", candidate["currency"])
		mergeStringValue(metadata, "gateway_customer_id", candidate["customer"])
		mergeStringValue(metadata, "gateway_customer_id", candidate["customer_id"])
		mergeStringValue(metadata, "gateway_subscription_id", candidate["subscription"])
		mergeStringValue(metadata, "failure_code", candidate["failure_code"])
		mergeStringValue(metadata, "failure_message", candidate["failure_message"])
		if nested, ok := candidate["metadata"].(map[string]any); ok {
			for key, value := range nested {
				mergeStringValue(metadata, key, value)
			}
		}
	}
}

func mergeStringValue(dst map[string]string, key string, value any) {
	if strings.TrimSpace(dst[key]) != "" || value == nil {
		return
	}
	switch v := value.(type) {
	case string:
		dst[key] = v
	case float64:
		dst[key] = strconv.FormatInt(int64(v), 10)
	}
}

func (s *Server) queueBillingApprovalNotification(ctx context.Context, approval *BillingApprovalRequest, event string) error {
	if approval == nil || strings.TrimSpace(approval.ClientID) == "" {
		return nil
	}
	client, err := s.lm.Storage().GetClient(ctx, approval.ClientID)
	if err != nil || strings.TrimSpace(client.Email) == "" {
		return err
	}
	now := time.Now()
	subject := "Billing approval requested"
	body := fmt.Sprintf("A billing approval is requested for %s %s.", approval.SubjectType, approval.SubjectID)
	if event == "decided" {
		subject = "Billing approval " + approval.Status
		body = fmt.Sprintf("Your billing approval for %s %s was %s.", approval.SubjectType, approval.SubjectID, approval.Status)
	}
	msg := &email.EmailMessage{
		ID:           uuid.New().String(),
		To:           client.Email,
		Subject:      subject,
		RenderedText: body,
		RenderedHTML: "<p>" + html.EscapeString(body) + "</p>",
		Variables: map[string]any{
			"approval_id":  approval.ID,
			"subject_type": approval.SubjectType,
			"subject_id":   approval.SubjectID,
			"status":       approval.Status,
		},
		Metadata: map[string]string{
			"category":    "billing",
			"kind":        "approval_" + event,
			"approval_id": approval.ID,
			"client_id":   approval.ClientID,
		},
		Status:        email.MessageStatusQueued,
		MaxRetries:    3,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	return s.lm.Storage().EnqueueEmail(ctx, msg)
}

// gatewayResponse is the allowlist DTO for gateways: only non-secret
// config keys are ever returned, regardless of what is stored.
type gatewayResponse struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Provider          string            `json:"provider"`
	Environment       string            `json:"environment"`
	Enabled           bool              `json:"enabled"`
	IsDefault         bool              `json:"is_default"`
	SupportsRecurring bool              `json:"supports_recurring"`
	RequiresApproval  bool              `json:"requires_approval"`
	Config            map[string]string `json:"config,omitempty"`
	HasWebhookSecret  bool              `json:"has_webhook_secret"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

var gatewayPublicConfigKeys = map[string]bool{
	"account_id": true, "publishable_key": true, "checkout_url": true,
	"setup_url": true, "invoice_url": true, "payment_instructions_url": true,
}

func redactPaymentGateways(gateways []*PaymentGatewayConfig) []gatewayResponse {
	out := make([]gatewayResponse, 0, len(gateways))
	for _, gateway := range gateways {
		out = append(out, redactPaymentGateway(gateway))
	}
	return out
}

func redactPaymentGateway(gateway *PaymentGatewayConfig) gatewayResponse {
	if gateway == nil {
		return gatewayResponse{}
	}
	resp := gatewayResponse{
		ID: gateway.ID, Name: gateway.Name, Provider: gateway.Provider,
		Environment: gateway.Environment, Enabled: gateway.Enabled,
		IsDefault: gateway.IsDefault, SupportsRecurring: gateway.SupportsRecurring,
		RequiresApproval: gateway.RequiresApproval,
		HasWebhookSecret: gatewayWebhookSecret(gateway) != "",
		CreatedAt:        gateway.CreatedAt, UpdatedAt: gateway.UpdatedAt,
	}
	for key, value := range gateway.Config {
		if gatewayPublicConfigKeys[strings.ToLower(key)] {
			if resp.Config == nil {
				resp.Config = map[string]string{}
			}
			resp.Config[key] = value
		}
	}
	return resp
}

func isSensitiveConfigKey(key string) bool {
	key = strings.ToLower(key)
	for _, part := range []string{"secret", "token", "password", "private", "api_key", "apikey", "access_key", "webhook"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}

func (s *Server) handleClientBilling(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	client, _, err := s.getClientFromRequest(r)
	if err != nil {
		s.respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	ctx := r.Context()
	subs, err := s.lm.Storage().ListSubscriptionsByClient(ctx, client.ID)
	if err != nil {
		s.respondInternalError(w, "request failed", err)
		return
	}
	var current *Subscription
	for _, sub := range subs {
		if current == nil || sub.CreatedAt.After(current.CreatedAt) {
			current = sub
		}
	}
	methods, _ := s.lm.Storage().ListPaymentMethodsByClient(ctx, client.ID)
	var invoices []*BillingInvoice
	if current != nil {
		invoices, _ = s.lm.Storage().ListBillingInvoicesBySubscription(ctx, current.ID)
	} else {
		invoices, _ = s.lm.Storage().ListBillingInvoicesByClient(ctx, client.ID)
	}
	s.respondJSON(w, http.StatusOK, map[string]any{
		"client":          client,
		"subscription":    current,
		"subscriptions":   subs,
		"invoices":        invoices,
		"payment_methods": methods,
	})
}

func (s *Server) handleClientBillingActions(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/client/billing/") {
		http.NotFound(w, r)
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	client, _, err := s.getClientFromRequest(r)
	if err != nil {
		s.respondError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	action := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/client/billing/"), "/")
	var req struct {
		SubscriptionID string `json:"subscription_id"`
		GatewayID      string `json:"gateway_id,omitempty"`
		SuccessURL     string `json:"success_url,omitempty"`
		CancelURL      string `json:"cancel_url,omitempty"`
		ReturnURL      string `json:"return_url,omitempty"`
		Reason         string `json:"reason,omitempty"`
		AtPeriodEnd    bool   `json:"at_period_end,omitempty"`
	}
	if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return
	}
	ctx := r.Context()
	if !csrfCheck(r) {
		s.respondError(w, http.StatusForbidden, "Forbidden: origin check failed")
		return
	}
	for _, raw := range []string{req.SuccessURL, req.CancelURL, req.ReturnURL} {
		if _, err := validateReturnURL(raw); err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	switch action {
	case "setup-payment-method":
		gateway, err := s.lm.Storage().GetPaymentGateway(ctx, strings.TrimSpace(req.GatewayID))
		if err != nil || !gateway.Enabled {
			s.respondError(w, http.StatusBadRequest, "payment gateway not found or disabled")
			return
		}
		adapter := DefaultBillingAdapters()[gateway.Provider]
		if adapter == nil {
			s.respondError(w, http.StatusBadRequest, "payment gateway adapter is not registered")
			return
		}
		session, err := adapter.CreatePaymentMethodSetup(ctx, gateway, PaymentMethodSetupRequest{
			ClientID:  client.ID,
			ReturnURL: req.ReturnURL,
		})
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.respondJSON(w, http.StatusOK, session)
	case "cancel":
		sub, err := s.getClientOwnedSubscription(ctx, client.ID, req.SubscriptionID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, "subscription not found")
			return
		}
		updated, err := s.billingManager().CancelSubscription(ctx, sub.ID, req.Reason, req.AtPeriodEnd)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.respondJSON(w, http.StatusOK, updated)
	case "resume":
		sub, err := s.getClientOwnedSubscription(ctx, client.ID, req.SubscriptionID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, "subscription not found")
			return
		}
		// Client resume requires payment: a cancelled/expired
		// subscription needs a paid invoice covering now (enforced in
		// ResumeSubscription); an approval-rejected one needs an admin.
		if sub.ApprovalStatus == ApprovalStatusRejected || sub.ApprovalStatus == ApprovalStatusPending {
			s.respondError(w, http.StatusForbidden, "subscription requires admin approval to resume")
			return
		}
		updated, err := s.billingManager().ResumeSubscription(ctx, sub.ID)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.respondJSON(w, http.StatusOK, updated)
	case "renew":
		sub, err := s.getClientOwnedSubscription(ctx, client.ID, req.SubscriptionID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, "subscription not found")
			return
		}
		if existing, err := s.lm.Storage().ListBillingInvoicesBySubscription(ctx, sub.ID); err == nil {
			for _, candidate := range existing {
				if candidate.Status == InvoiceStatusOpen || candidate.Status == InvoiceStatusPendingPayment {
					s.respondJSON(w, http.StatusOK, candidate)
					return
				}
			}
		}
		invoice, err := s.billingManager().NewInvoiceFromSubscription(ctx, sub)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.lm.Storage().SaveBillingInvoice(ctx, invoice); err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.respondJSON(w, http.StatusCreated, invoice)
	case "checkout":
		sub, err := s.getClientOwnedSubscription(ctx, client.ID, req.SubscriptionID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, "subscription not found")
			return
		}
		gatewayID := strings.TrimSpace(req.GatewayID)
		if gatewayID == "" {
			gatewayID = sub.GatewayID
		}
		gateway, err := s.lm.Storage().GetPaymentGateway(ctx, gatewayID)
		if err != nil || !gateway.Enabled {
			s.respondError(w, http.StatusBadRequest, "payment gateway not found or disabled")
			return
		}
		adapter := DefaultBillingAdapters()[gateway.Provider]
		if adapter == nil {
			s.respondError(w, http.StatusBadRequest, "payment gateway adapter is not registered")
			return
		}
		var invoice *BillingInvoice
		if existing, err := s.lm.Storage().ListBillingInvoicesBySubscription(ctx, sub.ID); err == nil {
			for _, candidate := range existing {
				if (candidate.Status == InvoiceStatusOpen || candidate.Status == InvoiceStatusPendingPayment) &&
					(candidate.GatewayID == "" || candidate.GatewayID == gateway.ID) {
					invoice = candidate
					break
				}
			}
		}
		if invoice != nil {
			session, err := adapter.CreateCheckoutSession(ctx, gateway, CheckoutSessionRequest{
				Subscription: sub, Invoice: invoice,
				SuccessURL: req.SuccessURL, CancelURL: req.CancelURL,
			})
			if err != nil {
				s.respondError(w, http.StatusBadRequest, "checkout could not be created")
				return
			}
			s.respondJSON(w, http.StatusOK, map[string]any{"invoice": invoice, "checkout": session})
			return
		}
		invoice, err = s.billingManager().NewInvoiceFromSubscription(ctx, sub)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		invoice.GatewayID = gateway.ID
		if err := s.lm.Storage().SaveBillingInvoice(ctx, invoice); err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		session, err := adapter.CreateCheckoutSession(ctx, gateway, CheckoutSessionRequest{
			Subscription: sub,
			Invoice:      invoice,
			SuccessURL:   req.SuccessURL,
			CancelURL:    req.CancelURL,
		})
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.respondJSON(w, http.StatusCreated, map[string]any{"invoice": invoice, "checkout": session})
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) getClientOwnedSubscription(ctx context.Context, clientID, subscriptionID string) (*Subscription, error) {
	sub, err := s.lm.Storage().GetSubscription(ctx, strings.TrimSpace(subscriptionID))
	if err != nil || sub.ClientID != clientID {
		return nil, fmt.Errorf("subscription not found")
	}
	return sub, nil
}

func (s *Server) decodeAndUpgradeLicense(w http.ResponseWriter, r *http.Request, licenseID string) (*UpgradeLicenseResult, error) {
	var req upgradePlanRequest
	if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return nil, nil
	}
	return s.lm.UpgradeLicense(r.Context(), licenseID, UpgradeLicenseOptions{
		ProductID:    req.ProductID,
		PlanID:       req.PlanID,
		MaxDevices:   req.MaxDevices,
		DurationDays: req.DurationDays,
		Trial:        req.Trial,
		Metadata:     req.Metadata,
	})
}

func (s *Server) decodeAndUpgradeSubscription(w http.ResponseWriter, r *http.Request, subscriptionID string) (*UpgradeLicenseResult, error) {
	var req upgradePlanRequest
	if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return nil, nil
	}
	return s.lm.UpgradeSubscription(r.Context(), subscriptionID, UpgradeLicenseOptions{
		ProductID:    req.ProductID,
		PlanID:       req.PlanID,
		MaxDevices:   req.MaxDevices,
		DurationDays: req.DurationDays,
		Trial:        req.Trial,
		Metadata:     req.Metadata,
	})
}

func upgradeLicenseResponse(result *UpgradeLicenseResult) map[string]interface{} {
	resp := map[string]interface{}{
		"success": true,
	}
	if result == nil {
		return resp
	}
	resp["old_license"] = result.OldLicense
	resp["license"] = result.License
	resp["product"] = result.Product
	resp["plan"] = result.Plan
	if result.Subscription != nil {
		resp["subscription"] = result.Subscription
	}
	return resp
}

func (s *Server) handleProvisionLicense(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	var req provisionLicenseRequest
	if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return
	}
	ctx := r.Context()
	emailAddr := strings.TrimSpace(req.Email)
	if !emailRegex.MatchString(emailAddr) {
		s.respondError(w, http.StatusBadRequest, "invalid email address")
		return
	}

	planID := strings.TrimSpace(req.PlanID)
	productID := strings.TrimSpace(req.ProductID)

	// Validate that both product_id and plan_id are provided
	if planID == "" {
		s.respondError(w, http.StatusBadRequest, "plan_id is required")
		return
	}
	if productID == "" {
		s.respondError(w, http.StatusBadRequest, "product_id is required")
		return
	}

	// Get the plan
	plan, planErr := s.lm.Storage().GetPlan(ctx, planID)
	if planErr != nil {
		s.respondError(w, http.StatusBadRequest, "plan not found")
		return
	}
	if !plan.IsActive {
		s.respondError(w, http.StatusBadRequest, "plan is not active")
		return
	}

	// Get the product
	product, productErr := s.lm.Storage().GetProduct(ctx, productID)
	if productErr != nil || product == nil {
		s.respondError(w, http.StatusBadRequest, "product not found")
		return
	}
	if plan.ProductID != "" && plan.ProductID != product.ID {
		s.respondError(w, http.StatusBadRequest, "plan does not belong to specified product")
		return
	}

	// Derive max_devices from plan
	maxDevices := plan.MaxDevices
	if maxDevices <= 0 {
		// Fallback to min_devices if max_devices is not set
		if plan.MinDevices > 0 {
			maxDevices = plan.MinDevices
		} else {
			maxDevices = 1
		}
	}

	// Derive duration from plan
	var duration time.Duration
	if req.IsTrial && plan.TrialDays > 0 {
		duration = time.Duration(plan.TrialDays) * 24 * time.Hour
	} else if plan.DurationDays > 0 {
		duration = time.Duration(plan.DurationDays) * 24 * time.Hour
	} else {
		// Calculate duration based on billing cycle if duration_days not set
		switch plan.BillingCycle {
		case "monthly":
			duration = 30 * 24 * time.Hour
		case "yearly":
			duration = 365 * 24 * time.Hour
		case "lifetime":
			duration = 100 * 365 * 24 * time.Hour // 100 years for lifetime
		default:
			duration = 365 * 24 * time.Hour // Default to yearly
		}
	}

	// Use default check policy
	mode, interval := s.lm.DefaultCheckPolicy()

	planSlug := plan.Slug

	client, err := s.lm.GetClientByEmail(ctx, emailAddr)
	clientCreated := false
	if err != nil {
		if errors.Is(err, errClientMissing) {
			client, err = s.lm.CreateClientWithProfile(ctx, emailAddr, "", req.Name, req.CompanyName)
			if err != nil {
				s.respondError(w, http.StatusBadRequest, err.Error())
				return
			}
			clientCreated = true
		} else {
			s.respondInternalError(w, "request failed", err)
			return
		}
	} else {
		if client.Status == ClientStatusBanned {
			s.respondError(w, http.StatusForbidden, "client is banned")
			return
		}
		if client.Status == ClientStatusUnverified {
			// Admin-provisioned license for a possibly pre-registered
			// account: mailbox owner gets the verification/password-set
			// token; the account stays unverified until they use it.
			_ = s.sendVerificationEmail(ctx, client)
		}
		if _, err := s.lm.UpdateClientProfile(ctx, client, req.Name, req.CompanyName); err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
	}

	ops := &GenerateLicenseOptions{ProductID: productID, PlanID: planID, IsTrial: req.IsTrial}
	license, err := s.lm.GenerateLicenseWithOptions(ctx, client.ID, duration, maxDevices, planSlug, mode, interval, ops)
	if err != nil {
		s.respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	clientLabel := client.Name
	if clientLabel == "" {
		clientLabel = client.Email
	}
	planLabel := plan.Name
	if planLabel == "" {
		planLabel = plan.Slug
	}
	productLabel := "your account"
	if product.Name != "" {
		productLabel = product.Name
	}

	emails := make(map[string]emailDispatchResult)
	welcomeSubject := fmt.Sprintf("Welcome to %s", productLabel)

	// Render welcome email using template
	welcomeTemplateData := EmailTemplateData{
		ClientName:  clientLabel,
		PlanName:    planLabel,
		ProductName: productLabel,
		Email:       client.Email,
		SupportURL:  "https://support.example.com",
		DocsURL:     "https://docs.example.com",
	}
	welcomeHTML, err := s.emailTemplateLoader.RenderTemplate("welcome_email", welcomeTemplateData)
	if err != nil {
		log.Printf("failed to render welcome email template: %v", err)
		// Fallback to simple text if template rendering fails
		welcomeHTML = fmt.Sprintf("<p>Hi %s,</p><p>You're now set up on the <strong>%s</strong> plan for %s.</p><p>We'll send your license JSON in a separate email momentarily. Save it securely before activating devices.</p><p>Thanks,<br/>The Licensing Team</p>", html.EscapeString(clientLabel), html.EscapeString(planLabel), html.EscapeString(productLabel))
	}

	welcomeText := fmt.Sprintf("Hi %s,\n\nYou're now set up on the %s plan (%s). We'll send your license JSON in a separate email right away. Keep an eye on your inbox and store the JSON securely before activating devices.\n\nThanks,\nThe Licensing Team", clientLabel, planLabel, productLabel)
	if res, err := s.sendEmailNow(ctx, client.Email, welcomeSubject, welcomeHTML, welcomeText, nil); err != nil {
		emails["welcome"] = emailDispatchResult{Sent: false, Error: err.Error()}
		log.Printf("failed to send welcome email for %s: %v", client.Email, err)
	} else {
		emails["welcome"] = *res
	}

	licensePayload := map[string]any{
		"email":       client.Email,
		"client_id":   client.ID,
		"license_key": license.LicenseKey,
		"plan_slug":   license.PlanSlug,
		"plan_id":     license.PlanID,
		"product_id":  license.ProductID,
		"expires_at":  license.ExpiresAt,
		"max_devices": license.MaxDevices,
	}
	if planLabel != "" {
		licensePayload["plan_name"] = planLabel
	}
	licenseJSON, err := json.MarshalIndent(licensePayload, "", "  ")
	if err != nil {
		log.Printf("failed to marshal license payload for email: %v", err)
	}
	licenseSubject := fmt.Sprintf("%s license credentials", productLabel)
	jsonBody := string(licenseJSON)

	// Render license email using template
	licenseTemplateData := EmailTemplateData{
		ClientName:  clientLabel,
		ProductName: productLabel,
		Email:       client.Email,
		LicenseJSON: jsonBody,
		SupportURL:  "https://support.example.com",
		DocsURL:     "https://docs.example.com",
	}
	licenseHTML, err := s.emailTemplateLoader.RenderTemplate("license_email", licenseTemplateData)
	if err != nil {
		log.Printf("failed to render license email template: %v", err)
		// Fallback to simple HTML if template rendering fails
		licenseHTML = fmt.Sprintf("<p>Hi %s,</p><p>Here are the license credentials. We have also attached the <code>license.json</code> file to this email for your convenience.</p><pre style=\"padding:12px;background:#0f172a;color:#e2e8f0;border-radius:8px;white-space:pre-wrap;\">%s</pre><p>Keep this file private and secure.</p><p>Thanks,<br/>The Licensing Team</p>", html.EscapeString(clientLabel), html.EscapeString(jsonBody))
	}

	licenseText := fmt.Sprintf("Hi %s,\n\nHere are the license credentials. We have also attached the license.json file to this email for your convenience.\n\nKeep this file private and secure.\n\nThanks,\nThe Licensing Team", clientLabel)

	// Create the JSON file attachment
	licenseAttachment := &email.EmailAttachment{
		Filename:    "license.json",
		ContentType: "application/json",
		Data:        licenseJSON,
		Size:        int64(len(licenseJSON)),
	}

	licenseAttachments := []*email.EmailAttachment{licenseAttachment}
	if res, err := s.sendEmailNow(ctx, client.Email, licenseSubject, licenseHTML, licenseText, licenseAttachments); err != nil {
		queued, queueErr := s.enqueueEmailWithAttachments(ctx, client.Email, licenseSubject, licenseHTML, licenseText, map[string]string{
			"kind":       "license_credentials",
			"client_id":  client.ID,
			"license_id": license.ID,
			"product_id": license.ProductID,
		}, licenseAttachments)
		if queueErr != nil {
			emails["license"] = emailDispatchResult{Sent: false, Error: fmt.Sprintf("%s; queue failed: %v", err.Error(), queueErr)}
		} else {
			emails["license"] = *queued
		}
		log.Printf("failed to send license email for %s: %v", client.Email, err)
	} else {
		emails["license"] = *res
	}

	response := map[string]any{
		"client":         client,
		"license":        license,
		"client_created": clientCreated,
		"plan":           plan,
		"product":        product,
		"emails":         emails,
	}
	s.respondJSON(w, http.StatusCreated, response)
}

func (s *Server) handleLicenses(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		page, paginated, err := parseAdminPage(r)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		var licenses []*License
		if paginated {
			if atomic, ok := s.lm.storage.(AtomicStorage); ok {
				licenses, err = atomic.ListLicensesPage(r.Context(), Page{Limit: page.Limit + 1, Offset: page.Offset})
			} else if all, listErr := s.lm.ListLicenses(r.Context()); listErr != nil {
				err = listErr
			} else {
				licenses = slicePage(page, all)
			}
			if err == nil {
				licenses = setPageHeaders(w, page, licenses)
			}
		} else {
			licenses, err = s.lm.ListLicenses(r.Context())
		}
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		s.respondJSON(w, http.StatusOK, newLicenseListResponses(licenses))
	case http.MethodPost:
		var req createLicenseRequest
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		plan := strings.TrimSpace(req.PlanSlug)
		if req.ClientID == "" || req.DurationDays <= 0 || req.MaxDevices <= 0 || plan == "" {
			s.respondError(w, http.StatusBadRequest, "client_id, duration_days, max_devices, plan_slug must be provided")
			return
		}
		duration := time.Duration(req.DurationDays) * 24 * time.Hour
		interval := time.Duration(req.CheckIntervalSeconds) * time.Second
		if interval < 0 {
			interval = 0
		}
		modeInput := strings.TrimSpace(req.CheckMode)
		mode := ParseLicenseCheckMode(modeInput)
		if modeInput == "" {
			mode, interval = s.lm.DefaultCheckPolicy()
		} else if mode == LicenseCheckModeCustom && interval <= 0 {
			_, defaultInterval := s.lm.DefaultCheckPolicy()
			interval = defaultInterval
		}

		// Build options with product and plan IDs if provided
		var opts *GenerateLicenseOptions
		productID := strings.TrimSpace(req.ProductID)
		planID := strings.TrimSpace(req.PlanID)
		if len(req.FeatureScopes) > 0 && (productID == "" || planID == "") {
			s.respondError(w, http.StatusBadRequest, "feature scopes require product_id and plan_id")
			return
		}
		if productID != "" || planID != "" || len(req.FeatureScopes) > 0 {
			opts = &GenerateLicenseOptions{
				ProductID:     productID,
				PlanID:        planID,
				IsTrial:       req.IsTrial,
				FeatureScopes: req.FeatureScopes,
			}
		}

		license, err := s.lm.GenerateLicenseWithOptions(r.Context(), req.ClientID, duration, req.MaxDevices, plan, mode, interval, opts)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}

		// Send license email to client asynchronously
		go s.sendLicenseEmailToClient(context.Background(), req.ClientID, license)

		s.respondJSON(w, http.StatusCreated, license)
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		users, err := s.lm.ListAdminUsers(r.Context())
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		resp := make([]adminUserResponse, 0, len(users))
		for _, user := range users {
			entry := newAdminUserResponse(user)
			entry.Role = string(s.roleForAdmin(r.Context(), user.ID, user.Username))
			resp = append(resp, entry)
		}
		if resp == nil {
			resp = []adminUserResponse{}
		}
		s.respondJSON(w, http.StatusOK, resp)
	case http.MethodPost:
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Role     string `json:"role,omitempty"`
		}
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		if err := auth.ValidatePassword(req.Password); err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		role := auth.NormalizeRole(req.Role)
		if req.Role != "" && role == "" {
			s.respondError(w, http.StatusBadRequest, "unknown role")
			return
		}
		if role == "" {
			role = auth.RoleAdmin
		}
		actor := s.actorFromRequest(r)
		if role == auth.RoleSuperadmin && (actor == nil || actor.Role != auth.RoleSuperadmin) {
			s.respondError(w, http.StatusForbidden, "only a superadmin can create a superadmin")
			return
		}
		user, err := s.lm.CreateAdminUserWithRole(r.Context(), req.Username, req.Password, string(role))
		if err != nil {
			s.respondError(w, http.StatusBadRequest, "admin user could not be created")
			return
		}
		auth.AssignRole(user.ID, user.Username, role) // in-process cache; persisted Role is authoritative
		entry := newAdminUserResponse(user)
		entry.Role = string(role)
		s.respondJSON(w, http.StatusCreated, entry)
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleAdminAPIKeys(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		userID := strings.TrimSpace(r.URL.Query().Get("user_id"))
		if userID == "" {
			s.respondError(w, http.StatusBadRequest, "user_id is required")
			return
		}
		keys, err := s.lm.ListAPIKeysByUser(r.Context(), userID)
		if err != nil {
			if errors.Is(err, errUserMissing) {
				s.respondError(w, http.StatusNotFound, "admin user not found")
			} else {
				s.respondInternalError(w, "request failed", err)
			}
			return
		}
		resp := make([]apiKeyMetadata, 0, len(keys))
		for _, key := range keys {
			resp = append(resp, newAPIKeyMetadata(key))
		}
		if resp == nil {
			resp = []apiKeyMetadata{}
		}
		s.respondJSON(w, http.StatusOK, resp)
	case http.MethodPost:
		var req createAPIKeyRequest
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		req.UserID = strings.TrimSpace(req.UserID)
		if req.UserID == "" {
			s.respondError(w, http.StatusBadRequest, "user_id is required")
			return
		}
		opts, err := apiKeyOptionsFromRequest(req)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		actor := s.actorFromRequest(r)
		for _, scope := range opts.Scopes {
			if scope == "admin:*" && (actor == nil || actor.Role != auth.RoleSuperadmin) {
				s.respondError(w, http.StatusForbidden, "only a superadmin can grant admin:* scope")
				return
			}
			// A key cannot exceed its creator's own scopes.
			if actor != nil && actor.Via == "api_key" && !auth.ScopesAllow(actor.Scopes, strings.Replace(scope, ":*", ":write", 1)) {
				s.respondError(w, http.StatusForbidden, "api key scope exceeds creator scope")
				return
			}
		}
		token, record, err := s.lm.GenerateAPIKeyWithOptions(r.Context(), req.UserID, opts)
		if err != nil {
			if errors.Is(err, errUserMissing) {
				s.respondError(w, http.StatusNotFound, "admin user not found")
			} else {
				s.respondError(w, http.StatusBadRequest, err.Error())
			}
			return
		}
		resp := apiKeyIssueResponse{
			Token:    token,
			Metadata: newAPIKeyMetadata(record),
		}
		s.respondJSON(w, http.StatusCreated, resp)
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleAdminAPIKeyActions(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	// Extract the API key ID from the path: /api/admin/api-keys/{id}
	path := strings.TrimPrefix(r.URL.Path, "/api/admin/api-keys/")
	keyID := strings.TrimSpace(path)
	if keyID == "" {
		s.respondError(w, http.StatusBadRequest, "API key ID is required")
		return
	}

	switch r.Method {
	case http.MethodDelete:
		err := s.lm.DeleteAPIKey(r.Context(), keyID)
		if err != nil {
			if errors.Is(err, errAPIKeyMissing) {
				s.respondError(w, http.StatusNotFound, "API key not found")
			} else {
				s.respondInternalError(w, "request failed", err)
			}
			return
		}
		s.respondJSON(w, http.StatusOK, map[string]string{"message": "API key deleted"})
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

// handleHealth is a readiness probe: it verifies storage answers
// (ReadinessCheck, else Ping) and returns 503 when it does not. It is
// exempt from rate limiting (no enforce* call) and from audit logging
// unless LICENSE_SERVER_AUDIT_INCLUDE_HEALTH is set. Error details are
// never exposed to unauthenticated probers.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if s.lm == nil || s.lm.storage == nil {
		s.respondJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	var err error
	if checker, ok := s.lm.storage.(interface{ ReadinessCheck(context.Context) error }); ok {
		err = checker.ReadinessCheck(ctx)
	} else if pinger, ok := s.lm.storage.(interface{ Ping(context.Context) error }); ok {
		err = pinger.Ping(ctx)
	}
	if err != nil {
		log.Printf("health readiness check failed: %v", err)
		s.respondJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	s.respondJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	if s.auditLogger == nil {
		s.respondError(w, http.StatusServiceUnavailable, "audit logger is not enabled")
		return
	}
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
			if limit > 1000 {
				limit = 1000
			}
		}
	}
	offset := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("offset")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 0 {
			offset = parsed
		}
	}
	filter := &audit.AuditFilter{
		ActorID: actorIDParam(r.URL.Query().Get("actor_id")),
		Result:  strings.TrimSpace(r.URL.Query().Get("result")),
		Limit:   limit,
		Offset:  offset,
	}
	if et := strings.TrimSpace(r.URL.Query().Get("event_type")); et != "" {
		filter.EventTypes = []audit.EventType{audit.EventType(et)}
	}
	if sv := strings.TrimSpace(r.URL.Query().Get("severity")); sv != "" {
		filter.Severities = []audit.Severity{audit.Severity(sv)}
	}
	events, err := s.auditLogger.Query(r.Context(), filter)
	if err != nil {
		s.respondInternalError(w, "request failed", err)
		return
	}
	if events == nil {
		events = []*audit.Event{}
	}
	s.respondJSON(w, http.StatusOK, events)
}

func actorIDParam(v string) string {
	return strings.TrimSpace(v)
}

func (s *Server) handleAuditComplianceReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	if s.auditLogger == nil {
		s.respondError(w, http.StatusServiceUnavailable, "audit logger is not enabled")
		return
	}
	framework := strings.TrimSpace(r.URL.Query().Get("framework"))
	if framework == "" {
		framework = "internal"
	}
	days := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 3650 {
			days = parsed
		}
	}
	end := time.Now().UTC()
	start := end.AddDate(0, 0, -days)
	report, err := s.auditLogger.GenerateComplianceReport(r.Context(), framework, start, end)
	if err != nil {
		s.respondInternalError(w, "request failed", err)
		return
	}
	if s.metrics != nil && s.metrics.auditWriteFailures.Load() > 0 {
		report.Violations = append(report.Violations, audit.ComplianceViolation{
			ID:          fmt.Sprintf("audit-write-failures-%d", time.Now().Unix()),
			Type:        "audit_write_failures",
			Severity:    audit.SeverityError,
			Description: fmt.Sprintf("Audit write failures observed by this process: %d", s.metrics.auditWriteFailures.Load()),
			Timestamp:   time.Now().UTC(),
			Remediation: "Inspect audit storage health, disk permissions, and database availability; treat missing audit writes as a compliance incident.",
		})
		report.Recommendations = append(report.Recommendations, "Investigate audit write failures and verify the audit chain after storage recovery.")
	}
	s.respondJSON(w, http.StatusOK, report)
}

func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	if s.auditLogger == nil {
		s.respondError(w, http.StatusServiceUnavailable, "audit logger is not enabled")
		return
	}
	limit := 5000
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
			if limit > 50000 {
				limit = 50000
			}
		}
	}
	filter := &audit.AuditFilter{Limit: limit}
	events, err := s.auditLogger.Query(r.Context(), filter)
	if err != nil {
		s.respondInternalError(w, "request failed", err)
		return
	}
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	valid, errors := s.auditLogger.VerifyChain(r.Context(), events)
	if errors == nil {
		errors = []string{}
	}
	status := http.StatusOK
	if !valid {
		status = http.StatusConflict
	}
	s.respondJSON(w, status, map[string]any{
		"valid":   valid,
		"errors":  errors,
		"checked": len(events),
		"limit":   limit,
	})
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	switch r.Method {
	case http.MethodGet:
		page, paginated, err := parseAdminPage(r)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		var clients []*Client
		if paginated {
			if atomic, ok := s.lm.storage.(AtomicStorage); ok {
				clients, err = atomic.ListClientsPage(r.Context(), Page{Limit: page.Limit + 1, Offset: page.Offset})
			} else if all, listErr := s.lm.ListClients(r.Context()); listErr != nil {
				err = listErr
			} else {
				clients = slicePage(page, all)
			}
			if err == nil {
				clients = setPageHeaders(w, page, clients)
			}
		} else {
			clients, err = s.lm.ListClients(r.Context())
		}
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		s.respondJSON(w, http.StatusOK, newClientResponses(clients))

	case http.MethodPost:
		var req createClientRequest
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		if strings.TrimSpace(req.Password) != "" {
			if err := auth.ValidatePassword(req.Password); err != nil {
				s.respondError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		var client *Client
		var err error
		if strings.TrimSpace(req.Password) != "" {
			client, err = s.lm.CreateClientWithPassword(r.Context(), req.Email, req.Password, req.Username, req.Name, req.CompanyName)
		} else {
			client, err = s.lm.CreateClientWithProfile(r.Context(), req.Email, req.Username, req.Name, req.CompanyName)
		}
		if err != nil {
			s.respondError(w, http.StatusBadRequest, "client could not be created")
			return
		}
		// Admin-provisioned accounts get a verification/password-set
		// token by email instead of relying on an admin-chosen password
		// alone; the account is unverified until the mailbox owner acts.
		client.Status = ClientStatusUnverified
		client.UpdatedAt = time.Now()
		_ = s.lm.Storage().UpdateClient(r.Context(), client)
		_ = s.sendVerificationEmail(r.Context(), client)
		s.respondJSON(w, http.StatusCreated, newClientResponse(client))
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleClientActions(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/clients/") {
		http.NotFound(w, r)
		return
	}
	tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/clients/"), "/")
	parts := strings.Split(tail, "/")

	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}

	clientID := parts[0]

	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	// Handle /api/clients/{id} - get single client
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		client, err := s.lm.GetClient(r.Context(), clientID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, "Client not found")
			return
		}
		s.respondJSON(w, http.StatusOK, newClientResponse(client))
		return
	}

	// Handle /api/clients/{id}/{action} or /api/clients/{id}/{action}/{sub}
	action := parts[1]
	// Support sub-actions like keys/{keyID}
	var subID string
	if len(parts) >= 3 {
		subID = parts[2]
	}

	switch action {
	case "licenses":
		if r.Method != http.MethodGet {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		allLicenses, err := s.lm.ListLicenses(r.Context())
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		// Filter licenses by client ID
		var licenses []*License
		for _, lic := range allLicenses {
			if lic.ClientID == clientID {
				licenses = append(licenses, lic)
			}
		}
		s.respondJSON(w, http.StatusOK, newLicenseListResponses(licenses))
	case "ban":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var req banClientRequest
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		client, err := s.lm.BanClient(r.Context(), clientID, req.Reason)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, "client could not be banned")
			return
		}
		// Ban immediately revokes sessions and API keys.
		s.revokeClientSessionsAndKeys(r.Context(), clientID)
		s.respondJSON(w, http.StatusOK, newClientResponse(client))
	case "unban":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		client, err := s.lm.UnbanClient(r.Context(), clientID)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, "client could not be unbanned")
			return
		}
		s.respondJSON(w, http.StatusOK, newClientResponse(client))
	case "keys":
		// Admin operations for client API keys
		if r.Method == http.MethodGet {
			keys, err := s.lm.ListAPIKeysByClient(r.Context(), clientID)
			if err != nil {
				s.respondInternalError(w, "request failed", err)
				return
			}
			resp := make([]apiKeyMetadata, 0, len(keys))
			for _, key := range keys {
				resp = append(resp, newAPIKeyMetadata(key))
			}
			s.respondJSON(w, http.StatusOK, resp)
			return
		}
		if r.Method == http.MethodPost {
			// Create a client API key (admin)
			token, record, err := s.lm.GenerateClientAPIKey(r.Context(), clientID)
			if err != nil {
				s.respondError(w, http.StatusBadRequest, "api key could not be created")
				return
			}
			s.respondJSON(w, http.StatusCreated, map[string]interface{}{"token": token, "metadata": newAPIKeyMetadata(record)})
			return
		}
		// Delete handled by /api/clients/{id}/keys/{keyID}
		if r.Method == http.MethodDelete {
			if strings.TrimSpace(subID) == "" {
				s.respondError(w, http.StatusBadRequest, "API key ID is required")
				return
			}
			if err := s.lm.DeleteAPIKey(r.Context(), subID); err != nil {
				if errors.Is(err, errAPIKeyMissing) {
					s.respondError(w, http.StatusNotFound, "API key not found")
				} else {
					s.respondInternalError(w, "request failed", err)
				}
				return
			}
			s.respondJSON(w, http.StatusOK, map[string]string{"message": "API key deleted"})
			return
		}
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	default:
		http.NotFound(w, r)
	}
}

// Admin-level key deletion for client-scoped keys
// Path: /api/clients/{id}/keys/{id}
// Called by the same handleClientActions since path parsing is above - handle keys/{key} explicitly

func (s *Server) handleLicenseActions(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/licenses/") {
		http.NotFound(w, r)
		return
	}
	tail := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/licenses/"), "/")
	parts := strings.Split(tail, "/")

	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}

	licenseID := parts[0]

	if !s.enforceRateLimit(w, r) {
		return
	}
	// Coupon redemption is the one license action a license owner may
	// perform without admin credentials, with full client + device-proof
	// authentication (see verifyCouponClientAuth). An admin actor, when
	// present, must still pass authorizeAdmin; insufficient admin
	// credentials never fall through to the client path. All other
	// actions (including listing redemptions) stay admin-only.
	if len(parts) == 2 && parts[1] == "coupons" && r.Method == http.MethodPost {
		var req redeemCouponRequest
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		if strings.TrimSpace(req.Code) == "" {
			s.respondError(w, http.StatusBadRequest, "code is required")
			return
		}
		redeemedBy := strings.TrimSpace(req.RedeemedBy)
		if s.actorFromRequest(r) != nil {
			if !s.authorizeAdmin(w, r) {
				return
			}
		} else {
			email, err := s.verifyCouponClientAuth(r, licenseID, &req)
			if err != nil {
				s.respondError(w, http.StatusUnauthorized, "coupon redemption authentication failed")
				return
			}
			redeemedBy = email
		}
		license, redemption, err := s.lm.RedeemCouponCode(r.Context(), licenseID, req.Code, redeemedBy)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.respondJSON(w, http.StatusOK, map[string]any{
			"license":    license,
			"redemption": redemption,
		})
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}

	// Handle /api/licenses/{id} - get single license
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		license, err := s.lm.storage.GetLicense(r.Context(), licenseID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, "License not found")
			return
		}
		s.respondJSON(w, http.StatusOK, license)
		return
	}

	// Handle /api/licenses/{id}/{action}
	action := parts[1]

	if action == "devices" && len(parts) >= 4 {
		fingerprint := strings.TrimSpace(parts[2])
		deviceAction := parts[3]
		if fingerprint == "" {
			s.respondError(w, http.StatusBadRequest, "fingerprint is required")
			return
		}
		switch deviceAction {
		case "revoke":
			if r.Method != http.MethodPost {
				s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			var req licenseMutationRequest
			if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
				return
			}
			license, err := s.lm.RevokeDevice(r.Context(), licenseID, fingerprint, req.Reason)
			if err != nil {
				s.respondError(w, http.StatusBadRequest, err.Error())
				return
			}
			s.respondJSON(w, http.StatusOK, license)
		case "reinstate":
			if r.Method != http.MethodPost {
				s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			license, err := s.lm.ReinstateDevice(r.Context(), licenseID, fingerprint)
			if err != nil {
				s.respondError(w, http.StatusBadRequest, err.Error())
				return
			}
			s.respondJSON(w, http.StatusOK, license)
		case "replacement-token":
			if r.Method != http.MethodPost {
				s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			var req struct {
				TTLHours  int    `json:"ttl_hours,omitempty"`
				CreatedBy string `json:"created_by,omitempty"`
			}
			if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
				return
			}
			ttl := 24 * time.Hour
			if req.TTLHours > 0 {
				ttl = time.Duration(req.TTLHours) * time.Hour
			}
			token, value, err := s.lm.IssueDeviceReplacementToken(r.Context(), licenseID, fingerprint, req.CreatedBy, ttl)
			if err != nil {
				s.respondError(w, http.StatusBadRequest, err.Error())
				return
			}
			s.respondJSON(w, http.StatusOK, map[string]interface{}{
				"token":        value,
				"token_record": token,
			})
		default:
			http.NotFound(w, r)
		}
		return
	}

	switch action {
	case "revoke":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var req licenseMutationRequest
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		license, err := s.lm.RevokeLicense(r.Context(), licenseID, req.Reason)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("License %s revoked", licenseID)
		s.respondJSON(w, http.StatusOK, license)
	case "reinstate":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		license, err := s.lm.ReinstateLicense(r.Context(), licenseID)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		log.Printf("License %s reinstated", licenseID)
		s.respondJSON(w, http.StatusOK, license)
	case "upgrade":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		result, err := s.decodeAndUpgradeLicense(w, r, licenseID)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		if result == nil {
			return
		}
		s.respondJSON(w, http.StatusOK, upgradeLicenseResponse(result))
	case "activations":
		if r.Method != http.MethodGet {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		activations, err := s.lm.ListActivations(r.Context(), licenseID)
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		if activations == nil {
			activations = []*ActivationRecord{}
		}
		s.respondJSON(w, http.StatusOK, activations)
	case "device-replacement-tokens":
		if r.Method != http.MethodGet {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		tokens, err := s.lm.ListDeviceReplacementTokens(r.Context(), licenseID)
		if err != nil {
			s.respondInternalError(w, "request failed", err)
			return
		}
		if tokens == nil {
			tokens = []*DeviceReplacementToken{}
		}
		s.respondJSON(w, http.StatusOK, tokens)
	case "delete-device":
		if r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var req struct {
			Fingerprint string `json:"fingerprint"`
		}
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		if strings.TrimSpace(req.Fingerprint) == "" {
			s.respondError(w, http.StatusBadRequest, "fingerprint is required")
			return
		}
		if err := s.lm.DeleteDevice(r.Context(), licenseID, req.Fingerprint); err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.respondJSON(w, http.StatusOK, map[string]string{"message": "Device deleted"})
	case "entitlements":
		if r.Method != http.MethodPut && r.Method != http.MethodPost {
			s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		var req struct {
			FeatureScopes []FeatureScopeSelection `json:"feature_scopes"`
		}
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		license, err := s.lm.UpdateLicenseEntitlements(r.Context(), licenseID, req.FeatureScopes)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.respondJSON(w, http.StatusOK, license)
	case "coupons":
		if r.Method == http.MethodGet {
			items, err := s.lm.storage.ListCouponRedemptionsByLicense(r.Context(), licenseID)
			if err != nil {
				s.respondInternalError(w, "request failed", err)
				return
			}
			if items == nil {
				items = []*CouponRedemption{}
			}
			s.respondJSON(w, http.StatusOK, items)
			return
		}
		// POST redemption is handled before authorizeAdmin above
		// (admin or device-proof client auth); reaching here is a bug.
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) Start() error {
	mux := http.NewServeMux()

	// API routes
	mux.HandleFunc("/api/device/challenge", s.handleDeviceChallenge)
	mux.HandleFunc("/api/activate", s.handleActivate)
	mux.HandleFunc("/api/appvault/bundle-key", s.handleAppVaultBundleKey)
	mux.HandleFunc("/api/licenses", s.handleLicenses)
	mux.HandleFunc("/api/verify", s.handleVerify)
	mux.HandleFunc("/api/trial", s.handleTrial)
	mux.HandleFunc("/api/trial/check", s.handleTrialCheck)
	mux.HandleFunc("/api/subscribe", s.withIdempotency("subscribe", s.handleSubscribe))
	mux.HandleFunc("/api/subscriptions", s.handleSubscriptions)
	mux.HandleFunc("/api/subscriptions/", s.handleSubscriptionActions)
	mux.HandleFunc("/api/billing/gateways", s.handleBillingGateways)
	mux.HandleFunc("/api/billing/gateways/", s.handleBillingGatewayActions)
	mux.HandleFunc("/api/billing/invoices", s.handleBillingInvoices)
	mux.HandleFunc("/api/billing/invoices/", s.handleBillingInvoiceActions)
	mux.HandleFunc("/api/billing/payment-methods", s.handleBillingPaymentMethods)
	mux.HandleFunc("/api/billing/payment-methods/", s.handleBillingPaymentMethodActions)
	mux.HandleFunc("/api/billing/approvals", s.handleBillingApprovals)
	mux.HandleFunc("/api/billing/approvals/", s.handleBillingApprovalActions)
	mux.HandleFunc("/api/billing/jobs", s.handleBillingJobs)
	mux.HandleFunc("/api/billing/webhooks/", s.handleBillingWebhooks)
	mux.HandleFunc("/api/coupons", s.handleCoupons)
	mux.HandleFunc("/api/coupons/", s.handleCouponActions)
	mux.HandleFunc("/api/licenses/", s.handleLicenseActions)
	mux.HandleFunc("/api/clients", s.handleClients)
	mux.HandleFunc("/api/clients/", s.handleClientActions)
	mux.HandleFunc("/api/admin/users", s.handleAdminUsers)
	mux.HandleFunc("/api/admin/api-keys", s.handleAdminAPIKeys)
	mux.HandleFunc("/api/admin/api-keys/", s.handleAdminAPIKeyActions)
	mux.HandleFunc("/api/admin/audit", s.handleAuditLogs)
	mux.HandleFunc("/api/admin/audit/compliance", s.handleAuditComplianceReport)
	mux.HandleFunc("/api/admin/audit/verify", s.handleAuditVerify)
	mux.HandleFunc("/api/admin/signing-keys", s.handleAdminSigningKeys)
	mux.HandleFunc("/api/admin/signing-keys/", s.handleAdminSigningKeyActions)
	mux.HandleFunc("/api/admin/licenses/provision", s.handleProvisionLicense)
	mux.HandleFunc("/api/products", s.handleProducts)
	mux.HandleFunc("/api/products/", s.handleProductActions)
	mux.HandleFunc("/api/entitlements", s.handleEntitlements)
	mux.HandleFunc("/health", s.handleHealth)
	if metricsEnabled() {
		mux.HandleFunc("/metrics", s.handleMetrics)
	}

	// Offline validation endpoints
	mux.HandleFunc("/api/licenses/offline-token", s.handleGenerateOfflineToken)
	mux.HandleFunc("/api/licenses/offline-validate", s.handleValidateOfflineToken)
	mux.HandleFunc("/api/licenses/offline-tokens", s.handleListOfflineTokens)
	// Revocation manifest for offline clients to fetch
	mux.HandleFunc("/api/licenses/offline-revocations", s.handleGetRevocationManifest)
	// Expose active signing public key for clients to verify offline bundles
	mux.HandleFunc("/api/keys/offline-signing-public", s.handleGetActiveSigningPublicKey)
	// allow fetching a specific public key by id
	mux.HandleFunc("/api/keys/offline-signing-public/", s.handleGetSigningPublicKeyByID)
	mux.HandleFunc("/api/licenses/offline-logs", s.handleListOfflineLogs)
	// Client auth endpoints
	mux.HandleFunc("/api/client/auth/register", s.handleClientRegister)
	mux.HandleFunc("/api/client/auth/verify-email", s.handleClientVerifyEmail)
	mux.HandleFunc("/api/client/auth/resend-verification", s.handleClientResendVerification)
	mux.HandleFunc("/api/client/auth/change-password", s.handleClientChangePassword)
	mux.HandleFunc("/api/client/auth/login", s.handleClientLogin)
	mux.HandleFunc("/api/client/auth/logout", s.handleClientLogout)
	mux.HandleFunc("/api/client/auth/refresh", s.handleClientRefresh)
	mux.HandleFunc("/api/client/profile", s.handleClientProfile)
	mux.HandleFunc("/api/client/billing", s.handleClientBilling)
	mux.HandleFunc("/api/client/billing/", s.withIdempotency("client-billing", s.handleClientBillingActions))
	// Client keys for managing API keys bound to their client account
	mux.HandleFunc("/api/client/keys", s.handleClientKeys)
	mux.HandleFunc("/api/client/keys/", s.handleClientKeys)

	// If web UI handler is set, use it for all other routes
	if s.webHandler != nil {
		mux.Handle("/", s.webHandler)
	} else {
		// If no web handler is set, try to serve static files from web/dist
		distPath := "web/dist"
		if _, err := os.Stat(distPath); err == nil {
			// web/dist directory exists, serve static files
			mux.Handle("/", http.FileServer(http.Dir(distPath)))
			log.Printf("🖥️  Serving static web UI from %s", distPath)
		}
	}

	server := &http.Server{
		Addr:              s.port,
		Handler:           s.withRecover(s.withMetrics(s.withAudit(s.withCORS(s.withSecurityHeaders(mux))))),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	addr := server.Addr
	if addr == "" {
		addr = ":http"
	}
	displayAddr := addr
	if strings.HasPrefix(addr, ":") {
		displayAddr = "0.0.0.0" + addr
	}
	useTLS := s.hasTLSConfig()
	scheme := "http"
	if useTLS {
		scheme = "https"
	} else if !s.allowInsecureHTTP {
		return fmt.Errorf("tls required: set LICENSE_SERVER_TLS_CERT/KEY or start with --allow-insecure-http for development")
	}
	s.httpMu.Lock()
	s.httpServer = server
	alreadyShuttingDown := s.shuttingDown
	s.httpMu.Unlock()
	if alreadyShuttingDown {
		log.Printf("server Start called after Shutdown; not serving")
		return nil
	}
	log.Printf("🌐 Listening on %s://%s", scheme, displayAddr)
	s.startEmailQueueWorker()
	defer s.stopEmailQueueWorker()
	var serveErr error
	if useTLS {
		tlsConfig, err := s.buildTLSConfig()
		if err != nil {
			return err
		}
		server.TLSConfig = tlsConfig
		serveErr = server.ListenAndServeTLS(s.tlsCertPath, s.tlsKeyPath)
	} else {
		if envBoolDefault("LICENSE_SERVER_TLS_TERMINATED_BY_PROXY", false) {
			log.Printf("🌐 Local TLS disabled because LICENSE_SERVER_TLS_TERMINATED_BY_PROXY=true; ensure NPM forwards only trusted HTTPS traffic")
		} else {
			log.Printf("WARNING: starting licensing server without TLS; traffic will be unencrypted")
		}
		serveErr = server.ListenAndServe()
	}
	if errors.Is(serveErr, http.ErrServerClosed) {
		return nil // graceful Shutdown
	}
	return serveErr
}

// --- admin list pagination ---
//
// limit/offset are opt-in: without them list endpoints keep returning
// the full array (response shape unchanged). With either parameter the
// storage Page methods are used (limit default 50, cap 200; offset
// default 0, cap 1_000_000) and X-Limit/X-Offset/X-Has-More headers are
// set. X-Total-Count is set only when the exact total is known (last
// page); storage exposes no count methods yet (integrator follow-up),
// so a fabricated total is never sent.
const (
	adminPageDefaultLimit = 50
	adminPageMaxLimit     = 200
	adminPageMaxOffset    = 1000000
)

func parseAdminPage(r *http.Request) (page Page, paginated bool, err error) {
	q := r.URL.Query()
	rawLimit, rawOffset := strings.TrimSpace(q.Get("limit")), strings.TrimSpace(q.Get("offset"))
	if rawLimit == "" && rawOffset == "" {
		return Page{}, false, nil
	}
	page = Page{Limit: adminPageDefaultLimit}
	if rawLimit != "" {
		parsed, convErr := strconv.Atoi(rawLimit)
		if convErr != nil || parsed <= 0 {
			return Page{}, false, fmt.Errorf("limit must be a positive integer")
		}
		page.Limit = parsed
		if page.Limit > adminPageMaxLimit {
			page.Limit = adminPageMaxLimit
		}
	}
	if rawOffset != "" {
		parsed, convErr := strconv.Atoi(rawOffset)
		if convErr != nil || parsed < 0 {
			return Page{}, false, fmt.Errorf("offset must be a non-negative integer")
		}
		page.Offset = parsed
		if page.Offset > adminPageMaxOffset {
			page.Offset = adminPageMaxOffset
		}
	}
	return page, true, nil
}

// setPageHeaders trims a limit+1 probe row and sets pagination headers.
func setPageHeaders[T any](w http.ResponseWriter, page Page, items []T) []T {
	hasMore := len(items) > page.Limit
	if hasMore {
		items = items[:page.Limit]
	}
	w.Header().Set("X-Limit", strconv.Itoa(page.Limit))
	w.Header().Set("X-Offset", strconv.Itoa(page.Offset))
	w.Header().Set("X-Has-More", strconv.FormatBool(hasMore))
	if !hasMore {
		w.Header().Set("X-Total-Count", strconv.Itoa(page.Offset+len(items)))
	}
	return items
}

func slicePage[T any](page Page, items []T) []T {
	if page.Offset >= len(items) {
		return []T{}
	}
	end := page.Offset + page.Limit + 1 // +1 probe row for X-Has-More
	if end > len(items) {
		end = len(items)
	}
	return items[page.Offset:end]
}
