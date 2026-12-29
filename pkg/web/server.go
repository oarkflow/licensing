package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/licensing/pkg/auth"
	"github.com/oarkflow/licensing/pkg/licensing"
)

type Session struct {
	ID        string
	UserID    string
	Username  string
	Role      auth.Role
	CreatedAt time.Time
	ExpiresAt time.Time
}

// sessionLister is implemented by stores that can enumerate a user's
// sessions for revocation (integrator: add ListSessionsByUser to storage
// so revocation covers sessions not in this process's cache).
type sessionLister interface {
	ListSessionsByUser(ctx context.Context, userID string) ([]*licensing.AdminSession, error)
}

// SessionStore defines the interface for session persistence
type SessionStore interface {
	SaveSession(ctx context.Context, session *licensing.AdminSession) error
	GetSession(ctx context.Context, sessionID string) (*licensing.AdminSession, error)
	DeleteSession(ctx context.Context, sessionID string) error
	DeleteExpiredSessions(ctx context.Context) error
}

// WebServer handles the admin UI
type WebServer struct {
	lm            *licensing.LicenseManager
	server        *licensing.Server   // Reference to the main server for email functionality
	sessions      map[string]*Session // In-memory cache for fast lookups
	sessionsMu    sync.RWMutex
	setupMu       sync.Mutex // serializes first-admin setup (lock + recheck)
	sessionMaxAge time.Duration
	sessionStore  SessionStore // Persistent session storage
	distDir       string
}

// NewWebServer creates a new web server instance
func NewWebServer(lm *licensing.LicenseManager) (*WebServer, error) {
	ws := &WebServer{
		lm:            lm,
		sessions:      make(map[string]*Session),
		sessionMaxAge: 24 * time.Hour,
	}

	// Try to get session store from LicenseManager's storage
	if store, ok := lm.Storage().(SessionStore); ok {
		ws.sessionStore = store
		// Load existing sessions from storage
		ws.loadSessionsFromStorage()
	}

	distDir := strings.TrimSpace(os.Getenv("LICENSE_SERVER_WEB_DIST"))
	if distDir == "" {
		distDir = "dist"
	}
	absDist, err := filepath.Abs(distDir)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve dist directory: %w", err)
	}
	ws.distDir = absDist
	if _, err := os.Stat(ws.distDir); err != nil {
		log.Printf("Warning: React build directory %s not accessible (%v)", ws.distDir, err)
	} else {
		log.Printf("Serving React frontend from %s", ws.distDir)
	}

	// Start session cleanup goroutine
	go ws.cleanupSessions()

	return ws, nil
}

// SetServer sets the reference to the main licensing server for email functionality
func (ws *WebServer) SetServer(server *licensing.Server) {
	ws.server = server
	log.Printf("📧 WebServer: Server reference set for email functionality")
}

// loadSessionsFromStorage loads non-expired sessions from persistent storage
func (ws *WebServer) loadSessionsFromStorage() {
	if ws.sessionStore == nil {
		return
	}
	ctx := context.Background()
	// Clean up expired sessions first
	if err := ws.sessionStore.DeleteExpiredSessions(ctx); err != nil {
		log.Printf("Warning: failed to cleanup expired sessions: %v", err)
	}
}

func (ws *WebServer) cleanupSessions() {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		ws.sessionsMu.Lock()
		now := time.Now()
		for id, session := range ws.sessions {
			if session.ExpiresAt.Before(now) {
				delete(ws.sessions, id)
			}
		}
		ws.sessionsMu.Unlock()

		// Also cleanup from persistent storage
		if ws.sessionStore != nil {
			ctx := context.Background()
			if err := ws.sessionStore.DeleteExpiredSessions(ctx); err != nil {
				log.Printf("Warning: failed to cleanup expired sessions from storage: %v", err)
			}
		}

	}
}

// roleForUser resolves an admin's RBAC role (see pkg/auth: explicit
// assignment, LICENSE_ADMIN_ROLES, earliest admin = bootstrap superadmin,
// other existing admins = admin, unknown = deny).
func (ws *WebServer) roleForUser(userID, username string) auth.Role {
	users, err := ws.lm.ListAdminUsers(context.Background())
	if err != nil || len(users) == 0 {
		return auth.ResolveRole(userID, username, false, false)
	}
	bootstrap := users[0]
	for _, user := range users {
		if user.CreatedAt.Before(bootstrap.CreatedAt) {
			bootstrap = user
		}
	}
	exists := false
	for _, user := range users {
		if user.ID == userID {
			exists = true
			// Persisted role (0.2.0) is authoritative when present.
			if role := auth.NormalizeRole(user.Role); role != "" {
				return role
			}
			break
		}
	}
	return auth.ResolveRole(userID, username, bootstrap.ID == userID, exists)
}

// CreateSession creates a new session for a user
func (ws *WebServer) CreateSession(userID, username string) *Session {
	bytes := make([]byte, 32)
	rand.Read(bytes)
	sessionID := hex.EncodeToString(bytes)

	session := &Session{
		ID:        sessionID,
		UserID:    userID,
		Username:  username,
		Role:      ws.roleForUser(userID, username),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(ws.sessionMaxAge),
	}

	ws.sessionsMu.Lock()
	ws.sessions[sessionID] = session
	ws.sessionsMu.Unlock()

	// Persist to storage if available
	if ws.sessionStore != nil {
		ctx := context.Background()
		adminSession := &licensing.AdminSession{
			ID:        session.ID,
			UserID:    session.UserID,
			Username:  session.Username,
			CreatedAt: session.CreatedAt,
			ExpiresAt: session.ExpiresAt,
		}
		if err := ws.sessionStore.SaveSession(ctx, adminSession); err != nil {
			log.Printf("Warning: failed to persist session: %v", err)
		}
	}

	return session
}

// GetSession retrieves a session by ID
func (ws *WebServer) GetSession(sessionID string) *Session {
	// Try in-memory cache first
	ws.sessionsMu.RLock()
	session, ok := ws.sessions[sessionID]
	ws.sessionsMu.RUnlock()

	if ok {
		if session.ExpiresAt.Before(time.Now()) {
			// Session expired, remove it
			ws.DeleteSession(sessionID)
			return nil
		}
		return session
	}

	// Try persistent storage
	if ws.sessionStore != nil {
		ctx := context.Background()
		adminSession, err := ws.sessionStore.GetSession(ctx, sessionID)
		if err == nil && adminSession != nil {
			if adminSession.ExpiresAt.Before(time.Now()) {
				// Session expired, remove it
				ws.DeleteSession(sessionID)
				return nil
			}
			// Cache it in memory
			session = &Session{
				ID:        adminSession.ID,
				UserID:    adminSession.UserID,
				Username:  adminSession.Username,
				Role:      ws.roleForUser(adminSession.UserID, adminSession.Username),
				CreatedAt: adminSession.CreatedAt,
				ExpiresAt: adminSession.ExpiresAt,
			}
			ws.sessionsMu.Lock()
			ws.sessions[sessionID] = session
			ws.sessionsMu.Unlock()
			return session
		}
	}

	return nil
}

// ValidateSession implements the licensing.SessionValidator interface
func (ws *WebServer) ValidateSession(sessionID string) (userID string, username string, ok bool) {
	session := ws.GetSession(sessionID)
	if session == nil {
		return "", "", false
	}
	return session.UserID, session.Username, true
}

func (ws *WebServer) hasAdminUser(ctx context.Context) bool {
	users, err := ws.lm.ListAdminUsers(ctx)
	if err != nil {
		log.Printf("Failed to list admin users: %v", err)
		return true
	}
	return len(users) > 0
}

// DeleteSession removes a session
func (ws *WebServer) DeleteSession(sessionID string) {
	ws.sessionsMu.Lock()
	delete(ws.sessions, sessionID)
	ws.sessionsMu.Unlock()

	// Also delete from persistent storage
	if ws.sessionStore != nil {
		ctx := context.Background()
		_ = ws.sessionStore.DeleteSession(ctx, sessionID) // Ignore errors on delete
	}
}

// RevokeUserSessions deletes every session for a user except exceptID
// ("" revokes all). Used on password change and account disable/delete.
func (ws *WebServer) RevokeUserSessions(userID, exceptID string) {
	ws.sessionsMu.Lock()
	var doomed []string
	for id, session := range ws.sessions {
		if session.UserID == userID && id != exceptID {
			doomed = append(doomed, id)
			delete(ws.sessions, id)
		}
	}
	ws.sessionsMu.Unlock()
	if ws.sessionStore != nil {
		ctx := context.Background()
		if lister, ok := ws.sessionStore.(sessionLister); ok {
			if stored, err := lister.ListSessionsByUser(ctx, userID); err == nil {
				for _, storedSession := range stored {
					if storedSession.ID != exceptID {
						_ = ws.sessionStore.DeleteSession(ctx, storedSession.ID)
					}
				}
			}
		}
		for _, id := range doomed {
			_ = ws.sessionStore.DeleteSession(ctx, id)
		}
	}
}

// ValidateSessionWithRole returns the session's user and RBAC role.
func (ws *WebServer) ValidateSessionWithRole(sessionID string) (userID, username string, role auth.Role, ok bool) {
	session := ws.GetSession(sessionID)
	if session == nil || session.Role == "" {
		return "", "", "", false
	}
	return session.UserID, session.Username, session.Role, true
}

func retryAfterSeconds(d time.Duration) string {
	seconds := int(d.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	return strconv.Itoa(seconds)
}

// decodeJSON strictly decodes a bounded JSON body (unknown fields and
// trailing data rejected; parse errors never echoed).
func (ws *WebServer) decodeJSON(w http.ResponseWriter, r *http.Request, dst interface{}) bool {
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		ws.respondAPIError(w, http.StatusBadRequest, "Invalid request body")
		return false
	}
	if decoder.More() {
		ws.respondAPIError(w, http.StatusBadRequest, "Invalid request body")
		return false
	}
	return true
}

// csrfOK enforces a strict Origin/Referer check for cookie-authenticated
// mutations. Requests without Origin/Referer (non-browser clients) pass;
// a present-but-disallowed origin is rejected.
func (ws *WebServer) csrfOK(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		referer := strings.TrimSpace(r.Header.Get("Referer"))
		if referer == "" {
			return true
		}
		// Derive origin from referer: scheme://host
		if idx := strings.Index(referer, "://"); idx >= 0 {
			rest := referer[idx+3:]
			if slash := strings.Index(rest, "/"); slash >= 0 {
				rest = rest[:slash]
			}
			origin = referer[:idx+3] + rest
		}
	}
	if origin == "" {
		return true
	}
	// Same-origin (host matches) is always fine.
	if host := r.Host; host != "" {
		if strings.HasSuffix(origin, "://"+host) {
			return true
		}
	}
	return ws.isOriginAllowed(origin)
}

// Handler returns the HTTP handler for the web server
func (ws *WebServer) Handler() http.Handler {
	mux := http.NewServeMux()

	// JSON API Auth endpoints for React frontend
	mux.HandleFunc("/api/auth/login", ws.handleAPILogin)
	mux.HandleFunc("/api/auth/logout", ws.handleAPILogout)
	mux.HandleFunc("/api/auth/session", ws.handleAPISession)
	mux.HandleFunc("/api/auth/setup", ws.handleAPISetup)
	mux.HandleFunc("/api/auth/setup-required", ws.handleAPISetupRequired)

	// JSON API endpoints that use session auth + RBAC scope. Email
	// provider/template configuration and sending mail as the system
	// require admin:write (superadmin); reads require admin:read.
	mux.HandleFunc("/api/dashboard/stats", ws.requireScope("licenses:read", ws.handleAPIDashboardStats))
	mux.HandleFunc("/api/profile", ws.requireAPIAuth(ws.handleAPIProfile))
	mux.HandleFunc("/api/profile/password", ws.requireAPIAuth(ws.handleAPIProfilePassword))

	mux.HandleFunc("/api/email/providers", ws.requireMethodScope("admin:read", "admin:write", ws.handleAPIEmailProviders))
	mux.HandleFunc("/api/email/providers/", ws.requireMethodScope("admin:read", "admin:write", ws.handleAPIEmailProviderDetail))
	mux.HandleFunc("/api/email/providers/test", ws.requireScope("admin:write", ws.handleAPIEmailProviderTest))
	mux.HandleFunc("/api/email/providers/{id}/default", ws.requireScope("admin:write", ws.handleAPIEmailProviderDefault))
	mux.HandleFunc("/api/email/providers/{id}/toggle", ws.requireScope("admin:write", ws.handleAPIEmailProviderToggle))
	mux.HandleFunc("/api/email/templates", ws.requireMethodScope("admin:read", "admin:write", ws.handleAPIEmailTemplates))
	mux.HandleFunc("/api/email/templates/", ws.requireMethodScope("admin:read", "admin:write", ws.handleAPIEmailTemplateDetail))
	mux.HandleFunc("/api/email/compose/preview", ws.requireScope("admin:read", ws.handleAPIEmailComposePreview))
	mux.HandleFunc("/api/email/compose/send", ws.requireScope("admin:write", ws.handleAPIEmailComposeSend))

	// Serve React SPA for all other routes
	mux.HandleFunc("/", ws.handleSPA)

	return ws.withMiddleware(mux)
}

func (ws *WebServer) getAllowedOrigins() []string {
	// Get allowed origins from environment variable
	originsStr := strings.TrimSpace(os.Getenv("LICENSE_SERVER_ALLOWED_ORIGINS"))
	if originsStr == "" {
		if auth.IsProduction() {
			// No credentialed localhost origins in production.
			return nil
		}
		// Default to common development origins
		return []string{
			"http://localhost:5173", // Vite default port
			"http://127.0.0.1:5173", // Vite may be opened using its configured host
			"http://localhost:3000", // Common React port
			"http://localhost:8080", // Common development port
		}
	}

	// Parse comma-separated origins
	origins := strings.Split(originsStr, ",")
	for i, origin := range origins {
		origins[i] = strings.TrimSpace(origin)
	}
	return origins
}

func (ws *WebServer) isOriginAllowed(origin string) bool {
	if origin == "" {
		return true
	}

	allowedOrigins := ws.getAllowedOrigins()
	for _, allowedOrigin := range allowedOrigins {
		if allowedOrigin == origin {
			return true
		}
	}
	return false
}

// isSecureRequest honors X-Forwarded-Proto only from trusted proxies.
func isSecureRequest(r *http.Request) bool {
	return auth.SecureRequest(r)
}

func (ws *WebServer) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("panic recovered %s %s: %v", r.Method, r.URL.Path, recovered)
				ws.respondAPIError(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		// Bounded bodies on every API route.
		if r.Body != nil && strings.HasPrefix(r.URL.Path, "/api/") {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		}
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin != "" {
			w.Header().Add("Vary", "Origin")
			sameOrigin := false
			if parsed, err := url.Parse(origin); err == nil && parsed.Host == r.Host {
				sameOrigin = true
			}
			if !sameOrigin && !ws.isOriginAllowed(origin) {
				// Disallowed origin: handler is NOT executed.
				ws.respondAPIError(w, http.StatusForbidden, "origin not allowed")
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, X-CSRF-Token")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Max-Age", "86400")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		// CSP: no unsafe-eval and no CDN script sources. 'unsafe-inline'
		// for styles only, because the React UI uses inline styles;
		// scripts are same-origin bundles only.
		w.Header().Set("Content-Security-Policy", strings.Join([]string{
			"default-src 'self'",
			"script-src 'self'",
			"style-src 'self' 'unsafe-inline'",
			"img-src 'self' data:",
			"font-src 'self' data:",
			"connect-src 'self'",
			"frame-ancestors 'none'",
			"base-uri 'self'",
		}, "; "))
		next.ServeHTTP(w, r)
	})
}

func (ws *WebServer) handleSPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}

	if ws.distDir == "" {
		http.Error(w, "frontend bundle unavailable", http.StatusServiceUnavailable)
		return
	}

	relPath := strings.TrimPrefix(r.URL.Path, "/")
	if relPath == "" {
		relPath = "index.html"
	}
	cleanPath := filepath.Clean(relPath)
	if strings.HasPrefix(cleanPath, "..") {
		http.NotFound(w, r)
		return
	}
	fullPath := filepath.Join(ws.distDir, cleanPath)
	if !strings.HasPrefix(fullPath, ws.distDir) {
		http.NotFound(w, r)
		return
	}
	if info, err := os.Stat(fullPath); err == nil && !info.IsDir() {
		http.ServeFile(w, r, fullPath)
		return
	}
	indexPath := filepath.Join(ws.distDir, "index.html")
	if _, err := os.Stat(indexPath); err != nil {
		http.Error(w, "frontend index not found", http.StatusServiceUnavailable)
		return
	}
	http.ServeFile(w, r, indexPath)
}

func (ws *WebServer) getSessionFromContext(r *http.Request) *Session {
	session, _ := r.Context().Value("session").(*Session)
	return session
}

// ==================== JSON API Handlers for React Frontend ====================

// respondJSON writes a JSON response
func (ws *WebServer) respondJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		log.Printf("Failed to write JSON response: %v", err)
	}
}

// respondAPIError writes a JSON error response with detailed information
func (ws *WebServer) respondAPIError(w http.ResponseWriter, status int, message string, details ...map[string]interface{}) {
	// Create structured error response
	errorResponse := map[string]interface{}{
		"success": false,
		"error": map[string]interface{}{
			"message": message,
			"status":  status,
			"code":    getErrorCodeFromStatus(status),
		},
	}

	// Add additional details if provided
	if len(details) > 0 && details[0] != nil {
		errorResponse["error"].(map[string]interface{})["details"] = details[0]
	}

	ws.respondJSON(w, status, errorResponse)
}

// respondAPIErrorWithRequest provides enhanced error responses with request context
func (ws *WebServer) respondAPIErrorWithRequest(w http.ResponseWriter, r *http.Request, status int, message string, details ...map[string]interface{}) {
	// Create structured error response with request context
	errorResponse := map[string]interface{}{
		"success": false,
		"error": map[string]interface{}{
			"message": message,
			"status":  status,
			"code":    getErrorCodeFromStatus(status),
		},
	}

	// Add additional details if provided
	if len(details) > 0 && details[0] != nil {
		errorResponse["error"].(map[string]interface{})["details"] = details[0]
	}

	// Add request context for debugging
	if r != nil {
		errorResponse["request"] = map[string]interface{}{
			"method":    r.Method,
			"path":      r.URL.Path,
			"timestamp": time.Now().Format(time.RFC3339),
		}
	}

	ws.respondJSON(w, status, errorResponse)
}

// respondAPIErrorSimple maintains backward compatibility
func (ws *WebServer) respondAPIErrorSimple(w http.ResponseWriter, status int, message string) {
	ws.respondJSON(w, status, map[string]string{"error": message})
}

// getErrorCodeFromStatus maps HTTP status codes to error codes
func getErrorCodeFromStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "invalid_request"
	case http.StatusUnauthorized:
		return "unauthorized"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case http.StatusConflict:
		return "conflict"
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusInternalServerError:
		return "internal_error"
	default:
		return "api_error"
	}
}

// requireAPIAuth is middleware for JSON API endpoints requiring authentication
func (ws *WebServer) requireAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session_id")
		if err != nil || cookie.Value == "" {
			ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
			return
		}
		session := ws.GetSession(cookie.Value)
		if session == nil || session.Role == "" {
			http.SetCookie(w, &http.Cookie{
				Name: "session_id", Value: "", Path: "/", MaxAge: -1,
				HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isSecureRequest(r),
			})
			ws.respondAPIError(w, http.StatusUnauthorized, "Session expired")
			return
		}
		if !ws.csrfOK(r) {
			ws.respondAPIError(w, http.StatusForbidden, "Forbidden: origin check failed")
			return
		}
		ctx := context.WithValue(r.Context(), "session", session)
		next(w, r.WithContext(ctx))
	}
}

// requireScope additionally enforces an RBAC scope for the session role.
func (ws *WebServer) requireScope(scope string, next http.HandlerFunc) http.HandlerFunc {
	return ws.requireAPIAuth(func(w http.ResponseWriter, r *http.Request) {
		session := ws.getSessionFromContext(r)
		if session == nil || !auth.RoleAllows(session.Role, scope) {
			ws.respondAPIError(w, http.StatusForbidden, "Forbidden: insufficient role")
			return
		}
		next(w, r)
	})
}

// requireMethodScope enforces readScope for GET/HEAD and writeScope else.
func (ws *WebServer) requireMethodScope(readScope, writeScope string, next http.HandlerFunc) http.HandlerFunc {
	return ws.requireAPIAuth(func(w http.ResponseWriter, r *http.Request) {
		scope := writeScope
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			scope = readScope
		}
		session := ws.getSessionFromContext(r)
		if session == nil || !auth.RoleAllows(session.Role, scope) {
			ws.respondAPIError(w, http.StatusForbidden, "Forbidden: insufficient role")
			return
		}
		next(w, r)
	})
}

// handleAPILogin handles JSON login requests. Rate-limited with
// per-account + per-IP lockout (auth.LoginGuard), dummy bcrypt for
// unknown users, and a generic failure message (no enumeration).
func (ws *WebServer) handleAPILogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !ws.csrfOK(r) {
		ws.respondAPIError(w, http.StatusForbidden, "Forbidden: origin check failed")
		return
	}
	if !ws.hasAdminUser(r.Context()) {
		ws.respondAPIError(w, http.StatusBadRequest, "Require Setup before login")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !ws.decodeJSON(w, r, &req) {
		return
	}
	if req.Username == "" || req.Password == "" {
		ws.respondAPIError(w, http.StatusBadRequest, "Username and password are required")
		return
	}
	account := "admin:" + strings.ToLower(strings.TrimSpace(req.Username))
	ip := auth.ClientIP(r)
	if locked, retryAfter := auth.DefaultLoginGuard.Locked(account, ip); locked {
		w.Header().Set("Retry-After", retryAfterSeconds(retryAfter))
		ws.respondAPIError(w, http.StatusTooManyRequests, "Too many login attempts; account temporarily locked")
		return
	}
	user, err := ws.lm.AuthenticateAdmin(r.Context(), req.Username, req.Password)
	if err != nil {
		// Equalize timing for unknown usernames.
		if users, listErr := ws.lm.ListAdminUsers(r.Context()); listErr == nil {
			found := false
			for _, candidate := range users {
				if strings.EqualFold(candidate.Username, req.Username) {
					found = true
					break
				}
			}
			if !found {
				auth.DummyBcryptCompare(req.Password)
			}
		}
		auth.DefaultLoginGuard.RecordFailure(account, ip)
		ws.respondAPIError(w, http.StatusUnauthorized, "Invalid username or password")
		return
	}
	auth.DefaultLoginGuard.RecordSuccess(account, ip)
	session := ws.CreateSession(user.ID, user.Username)
	http.SetCookie(w, &http.Cookie{
		Name: "session_id", Value: session.ID, Path: "/",
		MaxAge: int(ws.sessionMaxAge.Seconds()), HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: isSecureRequest(r),
	})
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{
		"id": user.ID, "username": user.Username, "role": string(session.Role),
	})
}

// handleAPILogout handles JSON logout requests
func (ws *WebServer) handleAPILogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !ws.csrfOK(r) {
		ws.respondAPIError(w, http.StatusForbidden, "Forbidden: origin check failed")
		return
	}
	if cookie, err := r.Cookie("session_id"); err == nil && cookie.Value != "" {
		ws.DeleteSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name: "session_id", Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isSecureRequest(r),
	})
	ws.respondJSON(w, http.StatusOK, map[string]string{"message": "Logged out successfully"})
}

// handleAPISession returns the current session info
func (ws *WebServer) handleAPISession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	cookie, err := r.Cookie("session_id")
	if err != nil || cookie.Value == "" {
		ws.respondAPIError(w, http.StatusUnauthorized, "Not authenticated")
		return
	}
	session := ws.GetSession(cookie.Value)
	if session == nil {
		ws.respondAPIError(w, http.StatusUnauthorized, "Session expired")
		return
	}
	// Role is resolved fresh (assignments may change after login) and
	// an unresolvable role fails closed instead of returning role:""
	// for the frontend to guess at. NOTE: AdminUser storage has no
	// persisted role column yet; roleForUser derives it via pkg/auth
	// (explicit assignment, LICENSE_ADMIN_ROLES, bootstrap superadmin,
	// other existing admins = admin). Persisting role on AdminUser is
	// an integrator/storage change.
	role := ws.roleForUser(session.UserID, session.Username)
	if role == "" {
		ws.respondAPIError(w, http.StatusUnauthorized, "Session expired")
		return
	}
	session.Role = role
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{
		"id": session.UserID, "username": session.Username, "role": string(role),
	})
}

// handleAPISetupRequired checks if initial setup is required
func (ws *WebServer) handleAPISetupRequired(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	required := !ws.hasAdminUser(r.Context())
	ws.respondJSON(w, http.StatusOK, map[string]bool{"required": required})
}

// handleAPISetup creates the first admin. Creation is serialized (lock +
// recheck) so only the first request can succeed. No API key is minted.
// The first admin is assigned the superadmin role.
func (ws *WebServer) handleAPISetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !ws.csrfOK(r) {
		ws.respondAPIError(w, http.StatusForbidden, "Forbidden: origin check failed")
		return
	}
	if ws.hasAdminUser(r.Context()) {
		ws.respondAPIError(w, http.StatusConflict, "Setup already completed")
		return
	}
	var req struct {
		Username        string `json:"username"`
		Password        string `json:"password"`
		ConfirmPassword string `json:"confirm_password"`
	}
	if !ws.decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Username) == "" || req.Password == "" {
		ws.respondAPIError(w, http.StatusBadRequest, "Username and password are required")
		return
	}
	if req.ConfirmPassword != "" && req.Password != req.ConfirmPassword {
		ws.respondAPIError(w, http.StatusBadRequest, "Passwords do not match")
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		ws.respondAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	ws.setupMu.Lock()
	defer ws.setupMu.Unlock()
	ctx := r.Context()
	if ws.hasAdminUser(ctx) {
		ws.respondAPIError(w, http.StatusConflict, "Setup already completed")
		return
	}
	user, err := ws.lm.CreateAdminUserWithRole(ctx, strings.TrimSpace(req.Username), req.Password, string(auth.RoleSuperadmin))
	if err != nil {
		ws.respondAPIError(w, http.StatusBadRequest, "admin user could not be created")
		return
	}
	auth.AssignRole(user.ID, user.Username, auth.RoleSuperadmin)
	session := ws.CreateSession(user.ID, user.Username)
	http.SetCookie(w, &http.Cookie{
		Name: "session_id", Value: session.ID, Path: "/",
		MaxAge: int(ws.sessionMaxAge.Seconds()), HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: isSecureRequest(r),
	})
	ws.respondJSON(w, http.StatusCreated, map[string]interface{}{
		"id": user.ID, "username": user.Username, "role": string(auth.RoleSuperadmin),
	})
}

// handleAPIDashboardStats returns dashboard statistics as JSON
func (ws *WebServer) handleAPIDashboardStats(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}

	if r.Method != http.MethodGet {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	ctx := r.Context()

	licenses, _ := ws.lm.ListLicenses(ctx)
	clients, _ := ws.lm.ListClients(ctx)
	products, _ := ws.lm.Storage().ListProducts(ctx)
	users, _ := ws.lm.ListAdminUsers(ctx)

	activeLicenses := 0
	revokedLicenses := 0
	expiredLicenses := 0
	now := time.Now()

	for _, lic := range licenses {
		if lic.IsRevoked {
			revokedLicenses++
		} else if lic.ExpiresAt.Before(now) {
			expiredLicenses++
		} else {
			activeLicenses++
		}
	}

	activeClients := 0
	bannedClients := 0
	for _, client := range clients {
		if client.Status == licensing.ClientStatusBanned {
			bannedClients++
		} else {
			activeClients++
		}
	}

	recent := licenses
	if len(recent) > 5 {
		recent = recent[:5]
	}
	recentLicenses := make([]map[string]interface{}, 0, len(recent))
	for _, lic := range recent {
		recentLicenses = append(recentLicenses, map[string]interface{}{
			"id": lic.ID, "plan_slug": lic.PlanSlug,
			"expires_at": lic.ExpiresAt, "is_revoked": lic.IsRevoked,
			"client_id": lic.ClientID,
		})
	}

	ws.respondJSON(w, http.StatusOK, map[string]interface{}{
		"total_licenses":   len(licenses),
		"active_licenses":  activeLicenses,
		"revoked_licenses": revokedLicenses,
		"expired_licenses": expiredLicenses,
		"total_clients":    len(clients),
		"active_clients":   activeClients,
		"banned_clients":   bannedClients,
		"total_products":   len(products),
		"total_admins":     len(users),
		"recent_licenses":  recentLicenses,
	})
}
