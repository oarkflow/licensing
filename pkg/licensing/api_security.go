package licensing

// api_security.go — shared HTTP-layer security helpers (v0.2.0).
//
// Admin role, email-verification tokens, and idempotency records are
// persisted in storage (0.2.0: AdminUser.Role, storage_durable.go) and
// survive restarts. Client verification state rides on Client.Status
// ("unverified"), which storage round-trips.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/oarkflow/licensing/pkg/auth"
	"golang.org/x/crypto/bcrypt"
)

// ClientStatusUnverified marks a self-registered client whose email has
// not been verified. Unverified clients cannot log in or use billing.
const ClientStatusUnverified ClientStatus = "unverified"

// clientUsable reports whether a client may authenticate / transact.
func clientUsable(client *Client) bool {
	return client != nil && client.Status != ClientStatusBanned && client.Status != ClientStatusUnverified
}

// --- Admin actor / RBAC ------------------------------------------------------

type adminActor struct {
	UserID   string
	Username string
	Role     auth.Role
	Scopes   []string // effective scopes (role scopes or API-key scopes)
	Via      string   // "session", "api_key", "legacy_api_key"
	KeyID    string
}

// roleForAdmin resolves an admin account's role (see pkg/auth docs).
func (s *Server) roleForAdmin(ctx context.Context, userID, username string) auth.Role {
	users, err := s.lm.ListAdminUsers(ctx)
	if err != nil || len(users) == 0 {
		return ""
	}
	sort.Slice(users, func(i, j int) bool { return users[i].CreatedAt.Before(users[j].CreatedAt) })
	exists := false
	bootstrap := false
	for i, user := range users {
		if user.ID == userID || (username != "" && strings.EqualFold(user.Username, username)) {
			exists = true
			bootstrap = i == 0
			if role := auth.NormalizeRole(user.Role); role != "" {
				return role // persisted role is authoritative
			}
			if username == "" {
				username = user.Username
			}
			if userID == "" {
				userID = user.ID
			}
			break
		}
	}
	return auth.ResolveRole(userID, username, bootstrap, exists)
}

// sessionActor resolves a cookie session to an actor with role scopes.
func (s *Server) sessionActor(r *http.Request) *adminActor {
	if s.sessionValidator == nil {
		return nil
	}
	cookie, err := r.Cookie("session_id")
	if err != nil || cookie.Value == "" {
		return nil
	}
	userID, username, ok := s.sessionValidator.ValidateSession(cookie.Value)
	if !ok || userID == "" {
		return nil
	}
	role := s.roleForAdmin(r.Context(), userID, username)
	if role == "" {
		return nil
	}
	return &adminActor{UserID: userID, Username: username, Role: role, Scopes: auth.RoleScopes(role), Via: "session"}
}

// actorFromRequest resolves API-key or session credentials without
// writing a response. Returns nil when unauthenticated.
func (s *Server) actorFromRequest(r *http.Request) *adminActor {
	if key := presentedAPIKey(r); key != "" {
		if user, record, err := s.lm.ValidateAPIKeyRecord(r.Context(), key); err == nil {
			role := s.roleForAdmin(r.Context(), user.ID, user.Username)
			return &adminActor{
				UserID: user.ID, Username: user.Username, Role: role,
				Scopes: record.Scopes, Via: "api_key", KeyID: record.ID,
			}
		}
		// Legacy operator keys (LICENSE_SERVER_API_KEYS) are full-scope by
		// design: they are deployment secrets, not user credentials.
		// INTEGRATOR/cmd: prefer scoped keys; document rotation.
		if s.legacyAPIKeyMatches(key) {
			return &adminActor{UserID: "legacy-api-key", Role: auth.RoleSuperadmin, Scopes: []string{"admin:*"}, Via: "legacy_api_key"}
		}
		return nil
	}
	return s.sessionActor(r)
}

func presentedAPIKey(r *http.Request) string {
	if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
		return key
	}
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if parts := strings.SplitN(authHeader, " ", 2); len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		return strings.TrimSpace(parts[1])
	}
	return ""
}

func (s *Server) legacyAPIKeyMatches(key string) bool {
	if len(s.legacyAPIKeyHashes) == 0 {
		return false
	}
	providedHash := sha256.Sum256([]byte(key))
	matched := false
	for _, allowed := range s.legacyAPIKeyHashes {
		if subtleCompare(providedHash[:], allowed) {
			matched = true
		}
	}
	return matched
}

func subtleCompare(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// --- CSRF / Origin -----------------------------------------------------------

// allowedOrigins returns credentialed CORS origins. Localhost defaults are
// development-only: in production they are dropped unless explicitly
// configured via LICENSE_SERVER_ALLOWED_ORIGINS.
func allowedOrigins() []string {
	raw := strings.TrimSpace(os.Getenv("LICENSE_SERVER_ALLOWED_ORIGINS"))
	if raw != "" {
		var origins []string
		for _, origin := range strings.Split(raw, ",") {
			if origin = strings.TrimSpace(origin); origin != "" {
				origins = append(origins, origin)
			}
		}
		return origins
	}
	if auth.IsProduction() {
		return nil
	}
	return []string{
		"http://localhost:5173", "http://127.0.0.1:5173",
		"http://localhost:3000", "http://127.0.0.1:3000",
		"http://localhost:8080", "http://127.0.0.1:8080",
	}
}

func originAllowed(origin string) bool {
	for _, allowed := range allowedOrigins() {
		if allowed == origin {
			return true
		}
	}
	return false
}

// csrfCheck enforces strict Origin checking for cookie-authenticated
// mutations: when a session/client cookie is present and the method
// mutates, Origin (or Referer) must be same-host or an allowlisted
// origin. API-key requests are not cookie-ambient and are exempt.
// Combined with SameSite=Lax/Strict cookies this is the CSRF defense;
// no token endpoint is required for the SPA (same-origin fetch sends
// Origin on POST).
func csrfCheck(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	hasCookie := false
	for _, name := range []string{"session_id", "client_session"} {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			hasCookie = true
		}
	}
	if !hasCookie || presentedAPIKey(r) != "" {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
			if parsed, err := url.Parse(referer); err == nil {
				origin = parsed.Scheme + "://" + parsed.Host
			}
		}
	}
	if origin == "" {
		// Browsers always send Origin on cross-site POSTs and on
		// same-origin POSTs in modern engines; absence with a cookie
		// means a non-browser client that should use an API key.
		return false
	}
	if parsed, err := url.Parse(origin); err == nil && parsed.Host == r.Host {
		return true
	}
	return originAllowed(origin)
}

// --- Return URL validation ---------------------------------------------------

// validateReturnURL accepts relative paths and absolute URLs whose origin
// is allowlisted (LICENSE_RETURN_URL_ORIGINS, else CORS origins). This
// closes open-redirect / phishing checkout links.
func validateReturnURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.ContainsAny(raw, "\r\n") {
		return "", fmt.Errorf("invalid return url")
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
		return raw, nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return "", fmt.Errorf("return url must be a relative path or an allowlisted absolute URL")
	}
	if parsed.Scheme == "http" && auth.IsProduction() {
		return "", fmt.Errorf("return url must use https in production")
	}
	origin := parsed.Scheme + "://" + parsed.Host
	allow := allowedOrigins()
	if extra := strings.TrimSpace(os.Getenv("LICENSE_RETURN_URL_ORIGINS")); extra != "" {
		allow = nil
		for _, o := range strings.Split(extra, ",") {
			allow = append(allow, strings.TrimSpace(o))
		}
	}
	for _, candidate := range allow {
		if candidate == origin {
			return raw, nil
		}
	}
	return "", fmt.Errorf("return url origin is not allowlisted")
}

// --- Email verification / password-set tokens --------------------------------

// Verification tokens are persisted hashed, expiring, single-use in
// storage (storage_durable.go): they survive restarts and work across
// instances sharing the DB. Storage without durable support fails
// closed (no in-process fallback).
const emailVerificationPurpose = "email_verification"

func (s *Server) issueVerificationToken(ctx context.Context, client *Client) (string, error) {
	raw, _, err := IssueEmailVerificationToken(ctx, s.lm.Storage(), client.ID, client.Email, emailVerificationPurpose, 24*time.Hour)
	return raw, err
}

func (s *Server) consumeVerificationToken(ctx context.Context, token string) (string, bool) {
	record, err := ConsumeEmailVerificationTokenByRawToken(ctx, s.lm.Storage(), token)
	if err != nil || record == nil || record.Purpose != emailVerificationPurpose {
		return "", false
	}
	return record.ClientID, true
}

// sendVerificationEmail mails a verification / password-set link. The
// token is only ever sent to the account email — never returned by an API
// (except the explicit dev-only env below, refused in production).
func (s *Server) sendVerificationEmail(ctx context.Context, client *Client) error {
	token, err := s.issueVerificationToken(ctx, client)
	if err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("LICENSE_PUBLIC_BASE_URL")), "/")
	link := "/verify-email?token=" + url.QueryEscape(token)
	if base != "" {
		link = base + link
	}
	subject := "Verify your email"
	text := fmt.Sprintf("Hello,\n\nVerify your email and set your password using this link (valid 24 hours, single use):\n%s\n\nIf you did not create this account, ignore this message.", link)
	htmlBody := "<p>Hello,</p><p>Verify your email and set your password using this link (valid 24 hours, single use):</p><p><a href=\"" +
		html.EscapeString(link) + "\">" + html.EscapeString(link) + "</a></p><p>If you did not create this account, ignore this message.</p>"
	result := s.sendOrQueueEmail(ctx, client.Email, subject, htmlBody, text,
		map[string]string{"kind": "email_verification", "client_id": client.ID}, nil)
	if result.Error != "" && !result.Queued && !result.Sent {
		return fmt.Errorf("verification email could not be sent")
	}
	return nil
}

// devExposeVerificationToken is a local-development escape hatch so the
// flow can be tested without SMTP. Refused in production.
func devExposeVerificationToken() bool {
	return !auth.IsProduction() && envBoolDefault("LICENSE_DEV_EXPOSE_VERIFICATION_TOKEN", false)
}

// --- Idempotency -------------------------------------------------------------

// Idempotency records are persisted in storage (storage_durable.go)
// keyed by (actor scope, key) with the request hash and stored
// response: retries replay across restarts; reusing a key for a
// different request is a 409 conflict. Storage without durable
// support fails closed for keyed requests.
const maxIdempotencyBodyBytes = 1 << 20

func idempotencyKey(r *http.Request) string {
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if len(key) > 128 {
		return ""
	}
	return key
}

// captureResponseWriter records a JSON response for idempotent replay.
type captureResponseWriter struct {
	http.ResponseWriter
	status int
	body   []byte
}

func (c *captureResponseWriter) WriteHeader(status int) {
	c.status = status
	c.ResponseWriter.WriteHeader(status)
}

func (c *captureResponseWriter) Write(data []byte) (int, error) {
	c.body = append(c.body, data...)
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.ResponseWriter.Write(data)
}

// withIdempotency wraps a handler: a repeated Idempotency-Key in the same
// scope replays the first successful response instead of re-executing
// (no duplicate subscriptions/invoices on retry).
func (s *Server) withIdempotency(scope string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := idempotencyKey(r)
		if key == "" || r.Method != http.MethodPost {
			next(w, r)
			return
		}
		durable, ok := s.lm.Storage().(DurableStateStorage)
		if !ok {
			s.respondError(w, http.StatusServiceUnavailable, "idempotency storage unavailable")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxIdempotencyBodyBytes))
		if err != nil {
			s.respondError(w, http.StatusBadRequest, "request body too large or unreadable")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		requestHash := HashIdempotencyRequest(r.Method, r.URL.Path, body)
		actorScope := scope
		if actor := s.actorFromRequest(r); actor != nil {
			actorScope += "|" + actor.UserID
		} else if client, _, err := s.getClientFromRequest(r); err == nil && client != nil {
			actorScope += "|" + client.ID
		}
		if record, err := durable.GetIdempotencyRecord(r.Context(), actorScope, key, time.Now().UTC()); err == nil && record != nil {
			if record.RequestHash != requestHash {
				s.respondError(w, http.StatusConflict, "Idempotency-Key already used for a different request")
				return
			}
			ct := record.ContentType
			if ct == "" {
				ct = "application/json"
			}
			w.Header().Set("Content-Type", ct)
			w.Header().Set("Idempotency-Replayed", "true")
			w.WriteHeader(record.Status)
			_, _ = w.Write(record.ResponseBody)
			return
		}
		capture := &captureResponseWriter{ResponseWriter: w}
		next(capture, r)
		if capture.status >= 200 && capture.status < 300 {
			now := time.Now().UTC()
			_, err := durable.SaveIdempotencyRecord(r.Context(), &IdempotencyRecord{
				Scope: actorScope, Key: key, RequestHash: requestHash,
				Status: capture.status, ResponseBody: append([]byte(nil), capture.body...),
				ContentType: "application/json", CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour),
			})
			if err != nil {
				log.Printf("idempotency record save failed: %v", err)
			}
		}
	}
}

// --- Generic errors / DTOs ---------------------------------------------------

// respondInternalError logs the real error server-side and returns a
// generic message — raw SQL/driver errors never reach clients.
func (s *Server) respondInternalError(w http.ResponseWriter, context string, err error) {
	log.Printf("%s: %v", context, err)
	s.respondError(w, http.StatusInternalServerError, "internal server error")
}

type clientResponse struct {
	ID          string       `json:"id"`
	Username    string       `json:"username,omitempty"`
	Email       string       `json:"email"`
	Name        string       `json:"name,omitempty"`
	CompanyName string       `json:"company_name,omitempty"`
	Status      ClientStatus `json:"status"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

func newClientResponse(client *Client) clientResponse {
	if client == nil {
		return clientResponse{}
	}
	return clientResponse{
		ID: client.ID, Username: client.Username, Email: client.Email,
		Name: client.Name, CompanyName: client.CompanyName, Status: client.Status,
		CreatedAt: client.CreatedAt, UpdatedAt: client.UpdatedAt,
	}
}

func newClientResponses(clients []*Client) []clientResponse {
	out := make([]clientResponse, 0, len(clients))
	for _, client := range clients {
		out = append(out, newClientResponse(client))
	}
	return out
}

// maskLicenseKey hides all but a short prefix/suffix for list views.
func maskLicenseKey(key string) string {
	key = strings.TrimSpace(key)
	if len(key) <= 8 {
		return "********"
	}
	return key[:4] + "…" + key[len(key)-4:]
}

// licenseListResponse is the allowlist DTO for license lists: no full
// license key, no device inventory.
type licenseListResponse struct {
	ID             string    `json:"id"`
	ClientID       string    `json:"client_id"`
	Email          string    `json:"email"`
	ProductID      string    `json:"product_id,omitempty"`
	PlanSlug       string    `json:"plan_slug"`
	PlanID         string    `json:"plan_id,omitempty"`
	LicenseKeyMask string    `json:"license_key_masked"`
	IsRevoked      bool      `json:"is_revoked"`
	ExpiresAt      time.Time `json:"expires_at"`
	MaxDevices     int       `json:"max_devices"`
	IssuedAt       time.Time `json:"issued_at,omitempty"`
}

func newLicenseListResponses(licenses []*License) []licenseListResponse {
	out := make([]licenseListResponse, 0, len(licenses))
	for _, license := range licenses {
		if license == nil {
			continue
		}
		out = append(out, licenseListResponse{
			ID: license.ID, ClientID: license.ClientID, Email: license.Email,
			ProductID: license.ProductID, PlanSlug: license.PlanSlug, PlanID: license.PlanID,
			LicenseKeyMask: maskLicenseKey(license.LicenseKey),
			IsRevoked:      license.IsRevoked, ExpiresAt: license.ExpiresAt,
			MaxDevices: license.MaxDevices, IssuedAt: license.IssuedAt,
		})
	}
	return out
}

// hashedRevocationID is the public identifier for a revoked key/token in
// the offline revocation manifest: clients hash their own key to check
// membership; the manifest no longer enumerates usable keys.
func hashedRevocationID(value string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(value)))
	return hex.EncodeToString(sum[:])
}

// --- SMTP safety -------------------------------------------------------------

// sanitizeEmailHeader strips CR/LF (header injection) from a header value.
func sanitizeEmailHeader(value string) string {
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	return strings.TrimSpace(value)
}

// validateMailbox parses and returns a bare mailbox address.
func validateMailbox(raw string) (string, error) {
	raw = sanitizeEmailHeader(raw)
	address, err := mail.ParseAddress(raw)
	if err != nil || address.Address == "" {
		return "", fmt.Errorf("invalid email address")
	}
	return address.Address, nil
}

// smtpHostAllowed enforces the SMTP egress policy: by default the SMTP
// host must not resolve to a private/loopback/link-local address (SSRF
// into the internal network via a configured provider). Operators with
// an internal relay set LICENSE_SMTP_ALLOW_PRIVATE=1 (refused values are
// still logged). Resolution happens at dial time; TOCTOU rebinding is
// mitigated by dialing the validated IP in dialSMTP.
func smtpResolvedIPs(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		ips = append(ips, address.IP)
	}
	return ips, nil
}

func ipIsPrivateOrReserved(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// dialSMTP validates the host against the egress policy and dials a
// validated IP directly (TLS ServerName stays the configured host).
func dialSMTP(ctx context.Context, host string, port int, timeout time.Duration) (net.Conn, error) {
	ips, err := smtpResolvedIPs(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("SMTP host resolution failed: %w", err)
	}
	allowPrivate := envBoolDefault("LICENSE_SMTP_ALLOW_PRIVATE", false)
	var lastErr error
	for _, ip := range ips {
		if ipIsPrivateOrReserved(ip) && !allowPrivate {
			lastErr = fmt.Errorf("SMTP host %s resolves to a non-public address; set LICENSE_SMTP_ALLOW_PRIVATE=1 for an internal relay", host)
			continue
		}
		dialer := &net.Dialer{Timeout: timeout}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("SMTP host %s did not resolve", host)
	}
	return nil, lastErr
}

// smtpTLSConfig builds the TLS config for SMTP. skip_tls_verify is
// refused in production and otherwise requires the explicit dev env.
func smtpTLSConfig(host string, skipVerify bool) (*tls.Config, error) {
	if skipVerify {
		if auth.IsProduction() {
			return nil, fmt.Errorf("skip_tls_verify is refused in production")
		}
		if !envBoolDefault("LICENSE_SMTP_ALLOW_SKIP_TLS_VERIFY", false) {
			return nil, fmt.Errorf("skip_tls_verify requires LICENSE_SMTP_ALLOW_SKIP_TLS_VERIFY=1 outside production")
		}
		log.Printf("WARNING: SMTP TLS verification disabled for %s (dev only)", host)
	}
	return &tls.Config{ServerName: host, InsecureSkipVerify: skipVerify, MinVersion: tls.VersionTLS12}, nil //nolint:gosec // gated above
}

// --- Trial cap ---------------------------------------------------------------

// trialCapDays is the server-side maximum trial length, regardless of
// what the client requests. LICENSE_TRIAL_MAX_DAYS may lower it; the
// hard ceiling is 90 days.
func trialCapDays() int {
	capDays := 30
	if raw := strings.TrimSpace(os.Getenv("LICENSE_TRIAL_MAX_DAYS")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			capDays = parsed
		}
	}
	if capDays > 90 {
		capDays = 90
	}
	return capDays
}

// --- Session/key revocation --------------------------------------------------

// revokeClientSessionsAndKeys revokes every persisted client session
// (visible to other processes sharing the DB) and deletes the
// client's API keys (ban / password change).
func (s *Server) revokeClientSessionsAndKeys(ctx context.Context, clientID string) {
	if shared, err := s.sharedState(); err == nil {
		if _, err := shared.RevokeSharedSessionsForSubject(ctx, SharedSessionKindClient, clientID, time.Now().UTC()); err != nil {
			log.Printf("WARNING: failed to revoke client sessions for %s: %v", clientID, err)
		}
	} else {
		log.Printf("WARNING: cannot revoke client sessions for %s: %v", clientID, err)
	}
	if keys, err := s.lm.ListAPIKeysByClient(ctx, clientID); err == nil {
		for _, key := range keys {
			_ = s.lm.DeleteAPIKey(ctx, key.ID)
		}
	}
}

// hashClientPassword hashes with bcrypt at the manager's cost.
func hashClientPassword(password string) ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
}

// decodeStrictJSON decodes with unknown-field rejection (mass-assignment
// guard) and a body limit. Returns false after writing the error.
func (s *Server) decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst interface{}, limit int64) bool {
	body := http.MaxBytesReader(w, r.Body, limit)
	defer body.Close()
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		s.respondError(w, http.StatusBadRequest, "Invalid request body")
		return false
	}
	return true
}
