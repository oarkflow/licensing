// Package middleware provides HTTP middleware built on pkg/auth's
// role/scope model. It is a library for embedders: the licensing server
// itself authorizes in pkg/licensing (authorizeAdmin) using the same
// auth.RoleAllows rules, so there is one authorization model, not two.
//
// Fail-closed contract: Authentication denies every request unless a real
// APIKeyValidator is injected with WithAPIKeyValidator. There is no
// built-in credential store here and no implicit allow.
package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/oarkflow/licensing/pkg/audit"
	"github.com/oarkflow/licensing/pkg/auth"
)

// SecurityContextKey is the context key type for security values.
type SecurityContextKey string

const (
	UserIDKey    SecurityContextKey = "user_id"
	UserRoleKey  SecurityContextKey = "user_role"
	RequestIDKey SecurityContextKey = "request_id"
	ClientIPKey  SecurityContextKey = "client_ip"
)

// APIKeyValidator validates a presented API key and returns the owning
// user ID and role. Implementations must check expiry and scopes against
// the real store (e.g. licensing.LicenseManager.ValidateAPIKeyRecord).
type APIKeyValidator func(ctx context.Context, apiKey string) (userID string, role auth.Role, err error)

// SecurityMiddleware holds middleware components.
type SecurityMiddleware struct {
	accessControl  *auth.AccessControl
	rateLimiter    *auth.RateLimiter
	passwordHasher *auth.PasswordHasher
	auditLogger    *audit.AuditLogger
	validateAPIKey APIKeyValidator
}

// NewSecurityMiddleware creates security middleware. Any component may be
// nil; nil components fail closed (deny) or no-op (audit) as documented
// per handler — never silently allow.
func NewSecurityMiddleware(
	accessControl *auth.AccessControl,
	rateLimiter *auth.RateLimiter,
	passwordHasher *auth.PasswordHasher,
	auditLogger *audit.AuditLogger,
) *SecurityMiddleware {
	return &SecurityMiddleware{
		accessControl:  accessControl,
		rateLimiter:    rateLimiter,
		passwordHasher: passwordHasher,
		auditLogger:    auditLogger,
	}
}

// WithAPIKeyValidator injects the real API-key validator and returns sm.
func (sm *SecurityMiddleware) WithAPIKeyValidator(v APIKeyValidator) *SecurityMiddleware {
	sm.validateAPIKey = v
	return sm
}

func (sm *SecurityMiddleware) audit(ctx context.Context, event *audit.Event) {
	if sm != nil && sm.auditLogger != nil && event != nil {
		_ = sm.auditLogger.Log(ctx, event)
	}
}

// Authentication validates an API key via the injected validator.
func (sm *SecurityMiddleware) Authentication(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiKey := strings.TrimSpace(r.Header.Get("X-API-Key"))
		if apiKey == "" {
			if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") {
				apiKey = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
			}
		}
		if apiKey == "" || sm.validateAPIKey == nil {
			sm.logUnauthorized(r, "missing API key or validator not configured")
			WriteJSONError(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		userID, role, err := sm.validateAPIKey(r.Context(), apiKey)
		if err != nil || userID == "" || auth.NormalizeRole(string(role)) == "" {
			sm.logUnauthorized(r, "invalid API key")
			WriteJSONError(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		ctx := r.Context()
		ctx = context.WithValue(ctx, UserIDKey, userID)
		ctx = context.WithValue(ctx, UserRoleKey, auth.NormalizeRole(string(role)))
		ctx = context.WithValue(ctx, ClientIPKey, auth.ClientIP(r))
		sm.audit(ctx, audit.NewEvent(audit.EventAuthLogin, audit.SeverityInfo,
			"api_authentication", "API authentication succeeded").
			WithActor(userID, "user", auth.ClientIP(r)).WithResult("success"))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequirePermission checks a legacy permission against the caller's role
// (via auth.RoleAllows) or the in-memory AccessControl when populated.
func (sm *SecurityMiddleware) RequirePermission(permission auth.Permission) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userID, _ := r.Context().Value(UserIDKey).(string)
			if userID == "" {
				WriteJSONError(w, http.StatusUnauthorized, "Unauthorized")
				return
			}
			allowed := false
			if role, ok := r.Context().Value(UserRoleKey).(auth.Role); ok {
				allowed = (&auth.User{Roles: []auth.Role{role}}).HasPermission(permission)
			}
			if !allowed && sm.accessControl != nil {
				allowed = sm.accessControl.CheckPermission(userID, permission) == nil
			}
			if !allowed {
				sm.audit(r.Context(), audit.NewEvent(audit.EventSecurityUnauthorized, audit.SeverityWarning,
					r.URL.Path, "Permission denied").
					WithActor(userID, "user", auth.ClientIP(r)).WithResult("failure").
					WithMetadata("required_permission", string(permission)))
				WriteJSONError(w, http.StatusForbidden, "Forbidden: insufficient permissions")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireScope checks an API scope (e.g. "billing:write") against the
// caller's role. This is the preferred check for new code.
func (sm *SecurityMiddleware) RequireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			role, ok := r.Context().Value(UserRoleKey).(auth.Role)
			if !ok || !auth.RoleAllows(role, scope) {
				userID, _ := r.Context().Value(UserIDKey).(string)
				sm.audit(r.Context(), audit.NewEvent(audit.EventSecurityUnauthorized, audit.SeverityWarning,
					r.URL.Path, "Scope denied").
					WithActor(userID, "user", auth.ClientIP(r)).WithResult("failure").
					WithMetadata("required_scope", scope))
				WriteJSONError(w, http.StatusForbidden, "Forbidden: insufficient scope")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RateLimit enforces per-account (preferred) or per-IP rate limiting.
// A nil limiter denies nothing but also protects nothing — callers that
// need protection must configure one; the licensing server always does.
func (sm *SecurityMiddleware) RateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sm.rateLimiter == nil {
			next.ServeHTTP(w, r)
			return
		}
		identifier := auth.ClientIP(r)
		if userID, ok := r.Context().Value(UserIDKey).(string); ok && userID != "" {
			identifier = "user:" + userID
		}
		if !sm.rateLimiter.Allow(identifier) {
			sm.audit(r.Context(), audit.NewEvent(audit.EventAPIRateLimited, audit.SeverityWarning,
				r.URL.Path, "Rate limit exceeded").
				WithActor(identifier, "client", auth.ClientIP(r)).WithResult("failure"))
			w.Header().Set("Retry-After", "60")
			WriteJSONError(w, http.StatusTooManyRequests, "Rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// AuditLog logs requests (method/path/status only — never bodies/headers
// that may carry credentials).
func (sm *SecurityMiddleware) AuditLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startTime := time.Now()
		wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(wrapped, r)
		userID, _ := r.Context().Value(UserIDKey).(string)
		if userID == "" {
			userID = "anonymous"
		}
		result := "success"
		severity := audit.SeverityInfo
		if wrapped.statusCode >= 400 {
			result = "failure"
			severity = audit.SeverityWarning
		}
		if wrapped.statusCode >= 500 {
			severity = audit.SeverityError
		}
		sm.audit(r.Context(), audit.NewEvent(audit.EventAPIRequest, severity,
			r.URL.Path, fmt.Sprintf("%s %s", r.Method, r.URL.Path)).
			WithActor(userID, "user", auth.ClientIP(r)).WithResult(result).
			WithMetadata("method", r.Method).
			WithMetadata("status_code", wrapped.statusCode).
			WithMetadata("duration_ms", time.Since(startTime).Milliseconds()))
	})
}

// RequireRole requires an exact role or a role whose scopes include all of
// the required role's scopes (superadmin satisfies everything).
func (sm *SecurityMiddleware) RequireRole(role auth.Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userRole, ok := r.Context().Value(UserRoleKey).(auth.Role)
			if !ok || userRole == "" {
				WriteJSONError(w, http.StatusUnauthorized, "Unauthorized")
				return
			}
			if !roleSatisfies(userRole, role) {
				userID, _ := r.Context().Value(UserIDKey).(string)
				sm.audit(r.Context(), audit.NewEvent(audit.EventSecurityUnauthorized, audit.SeverityWarning,
					r.URL.Path, "Insufficient role").
					WithActor(userID, "user", auth.ClientIP(r)).WithResult("failure").
					WithMetadata("required_role", string(role)).
					WithMetadata("user_role", string(userRole)))
				WriteJSONError(w, http.StatusForbidden, "Forbidden: insufficient role")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func roleSatisfies(userRole, requiredRole auth.Role) bool {
	userRole = auth.NormalizeRole(string(userRole))
	requiredRole = auth.NormalizeRole(string(requiredRole))
	if userRole == "" || requiredRole == "" {
		return false
	}
	if userRole == auth.RoleSuperadmin || userRole == requiredRole {
		return true
	}
	// Scope-subset check: e.g. admin satisfies support/readonly needs
	// only where its scopes actually cover them.
	for _, scope := range auth.RoleScopes(requiredRole) {
		// Expand wildcards to a representative write scope for the check.
		probe := scope
		if strings.HasSuffix(probe, ":*") {
			probe = strings.TrimSuffix(probe, "*") + "write"
		}
		if !auth.RoleAllows(userRole, probe) {
			return false
		}
	}
	return true
}

func (sm *SecurityMiddleware) logUnauthorized(r *http.Request, reason string) {
	sm.audit(r.Context(), audit.NewEvent(audit.EventSecurityUnauthorized, audit.SeverityWarning,
		r.URL.Path, "Unauthorized access: "+reason).
		WithActor("anonymous", "client", auth.ClientIP(r)).WithResult("failure").
		WithMetadata("method", r.Method))
}

// getClientIP is kept for internal callers; it delegates to the
// trusted-proxy-aware implementation (XFF ignored unless configured).
func getClientIP(r *http.Request) string { return auth.ClientIP(r) }

type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(statusCode int) {
	rw.statusCode = statusCode
	rw.ResponseWriter.WriteHeader(statusCode)
}

// SecureCORS allows only listed origins. A disallowed Origin is rejected
// with 403 and the handler is NOT executed (previously it ran without
// CORS headers, which still performed the mutation). Requests without an
// Origin (non-browser clients) pass through without CORS headers.
func SecureCORS(allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := map[string]bool{}
	for _, origin := range allowedOrigins {
		allowed[strings.TrimSpace(origin)] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			w.Header().Add("Vary", "Origin")
			if origin == "" {
				next.ServeHTTP(w, r)
				return
			}
			if !allowed[origin] {
				WriteJSONError(w, http.StatusForbidden, "Origin not allowed")
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key, Idempotency-Key, X-CSRF-Token")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Max-Age", "600")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequestID assigns a server-generated request ID. Client-supplied IDs
// are not trusted (log forging / correlation spoofing).
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf [16]byte
		requestID := fmt.Sprintf("req-%d", time.Now().UnixNano())
		if _, err := rand.Read(buf[:]); err == nil {
			requestID = hex.EncodeToString(buf[:])
		}
		ctx := context.WithValue(r.Context(), RequestIDKey, requestID)
		w.Header().Set("X-Request-ID", requestID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Recovery recovers panics into a generic 500. auditLogger may be nil.
func Recovery(auditLogger *audit.AuditLogger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if recovered := recover(); recovered != nil {
					if auditLogger != nil {
						_ = auditLogger.Log(r.Context(), audit.NewEvent(
							audit.EventSystemError, audit.SeverityCritical,
							r.URL.Path, "Panic recovered").
							WithActor("system", "system", auth.ClientIP(r)).
							WithResult("failure"))
					}
					WriteJSONError(w, http.StatusInternalServerError, "Internal Server Error")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// ErrorResponse is the JSON error shape.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	Code    int    `json:"code"`
}

// WriteJSONError writes a JSON error response.
func WriteJSONError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(ErrorResponse{
		Error:   http.StatusText(code),
		Message: message,
		Code:    code,
	})
}

// WriteJSON writes a JSON response.
func WriteJSON(w http.ResponseWriter, code int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}
