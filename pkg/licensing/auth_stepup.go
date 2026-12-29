package licensing

// Step-up MFA (v0.3.0): sensitive admin mutations from a browser
// session require MFA verified within the last 15 minutes (login MFA
// counts). Applies when the account has MFA enabled or its role is
// MFA-required by policy. API-key/legacy actors are non-interactive
// and remain scope-gated only — protect those keys accordingly.

import (
	"net/http"
	"strings"
	"time"
)

// SessionAuthInfo is what the web session layer reports about how a
// session authenticated. Implemented by pkg/web.
type SessionAuthInfo struct {
	UserID        string
	Username      string
	MFAVerified   bool
	AuthMethods   []string // e.g. ["password","totp"], ["oidc"]
	StepUpAt      time.Time
	MFAVerifiedAt time.Time
}

// sessionAuthValidator is the optional SessionValidator extension.
type sessionAuthValidator interface {
	ValidateSessionAuth(sessionID string) (SessionAuthInfo, bool)
}

const stepUpWindow = 15 * time.Minute

// stepUpRequiredForRequest identifies sensitive mutations:
// signing-key changes, billing gateway (secret) changes, admin
// creation, and API-key minting (including admin:* keys).
func stepUpRequiredForRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	method := strings.ToUpper(r.Method)
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return false
	}
	path := r.URL.Path
	switch {
	case strings.HasPrefix(path, "/api/admin/signing-keys"):
		return true
	case strings.HasPrefix(path, "/api/admin/online-signing-key"):
		return true
	case path == "/api/admin/sessions/revoke-all":
		return true
	case strings.HasPrefix(path, "/api/billing/invoices/") &&
		(strings.HasSuffix(path, "/manual-mark-paid") || strings.HasSuffix(path, "/pay")):
		return true
	case strings.HasPrefix(path, "/api/billing/gateways"):
		return true
	case path == "/api/admin/users" && method == http.MethodPost:
		return true
	case strings.HasPrefix(path, "/api/admin/api-keys") && method == http.MethodPost:
		return true
	}
	return false
}

// requireStepUp returns false (response written) when a session actor
// must re-verify MFA before this mutation.
func (s *Server) requireStepUp(w http.ResponseWriter, r *http.Request, actor *adminActor) bool {
	if actor == nil || actor.Via != "session" || !stepUpRequiredForRequest(r) {
		return true
	}
	ctx := r.Context()
	enabled, err := s.lm.Auth().MFAEnabled(ctx, actor.UserID)
	if err != nil {
		s.respondError(w, http.StatusInternalServerError, "internal server error")
		return false
	}
	if !enabled && !MFARequiredForRole(actor.Role) {
		return true
	}
	validator, ok := s.sessionValidator.(sessionAuthValidator)
	if !ok {
		// Session layer cannot prove MFA freshness: fail closed.
		s.respondError(w, http.StatusForbidden, "step-up MFA verification required")
		s.lm.Auth().AuditAuth(ctx, "mfa.stepup", &AdminUser{ID: actor.UserID, Username: actor.Username}, clientIP(r), "failure")
		return false
	}
	cookie, err := r.Cookie("session_id")
	if err != nil || cookie.Value == "" {
		s.respondError(w, http.StatusForbidden, "step-up MFA verification required")
		return false
	}
	info, ok := validator.ValidateSessionAuth(cookie.Value)
	fresh := ok && info.UserID == actor.UserID && info.MFAVerified &&
		(time.Since(info.StepUpAt) <= stepUpWindow || time.Since(info.MFAVerifiedAt) <= stepUpWindow)
	if !fresh {
		w.Header().Set("X-Step-Up-Required", "mfa")
		s.respondError(w, http.StatusForbidden, "step-up MFA verification required")
		s.lm.Auth().AuditAuth(ctx, "mfa.stepup", &AdminUser{ID: actor.UserID, Username: actor.Username}, clientIP(r), "failure")
		return false
	}
	return true
}

// requireSessionMFA blocks session actors who have not satisfied MFA
// policy: MFA-enabled accounts need an MFA-verified session, and
// MFA-required roles must enroll before using the admin API. This
// closes the bypass where a password-only/restored session calls
// /api/* directly instead of the web UI routes.
func (s *Server) requireSessionMFA(w http.ResponseWriter, r *http.Request, actor *adminActor) bool {
	if actor == nil || actor.Via != "session" {
		return true
	}
	ctx := r.Context()
	enabled, err := s.lm.Auth().MFAEnabled(ctx, actor.UserID)
	if err != nil {
		s.respondError(w, http.StatusInternalServerError, "internal server error")
		return false
	}
	if !enabled && !MFARequiredForRole(actor.Role) {
		return true
	}
	if !enabled {
		w.Header().Set("X-MFA-Enrollment-Required", "true")
		s.respondError(w, http.StatusForbidden, "MFA enrollment required for your role")
		return false
	}
	validator, ok := s.sessionValidator.(sessionAuthValidator)
	if !ok {
		s.respondError(w, http.StatusForbidden, "MFA verification required")
		return false
	}
	cookie, err := r.Cookie("session_id")
	if err != nil || cookie.Value == "" {
		s.respondError(w, http.StatusForbidden, "MFA verification required")
		return false
	}
	info, ok := validator.ValidateSessionAuth(cookie.Value)
	if !ok || info.UserID != actor.UserID || !info.MFAVerified {
		s.respondError(w, http.StatusForbidden, "MFA verification required")
		return false
	}
	return true
}
