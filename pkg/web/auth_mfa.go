package web

// MFA HTTP handlers (v0.3.0): enroll/confirm/disable/recovery,
// login-challenge verification, and step-up. Rate-limited via the
// persisted shared lockout (per-account + per-IP, login_guard.go).

import (
	"net/http"
	"strings"
	"time"

	"github.com/oarkflow/licensing/pkg/auth"
	"github.com/oarkflow/licensing/pkg/licensing"
)

// mfaGateOK enforces the enrollment gate for MFA-required roles and
// MFA verification for MFA-enabled accounts. Until enrollment is
// complete, only auth/profile/session routes are reachable (the
// enrollment UX lives on /profile + /api/auth/mfa/*); an MFA-enabled
// account with an unverified session is blocked everywhere except
// those routes and must log in again through the MFA challenge.
// Errors fail closed.
func (ws *WebServer) mfaGateOK(r *http.Request, session *Session) bool {
	if session == nil {
		return false
	}
	if session.MFAVerified {
		return true
	}
	path := r.URL.Path
	if strings.HasPrefix(path, "/api/auth/") || path == "/api/profile" {
		return true
	}
	enabled, err := ws.lm.Auth().MFAEnabled(r.Context(), session.UserID)
	if err != nil {
		return false
	}
	if enabled {
		// MFA is on but this session never verified it (restored
		// pre-v3 or password-only session): no access beyond the
		// auth/profile routes above.
		return false
	}
	// Not enrolled: only MFA-required roles are gated.
	return !licensing.MFARequiredForRole(session.Role)
}

func (ws *WebServer) sessionUser(r *http.Request) (*Session, *licensing.AdminUser, bool) {
	session := ws.getSessionFromContext(r)
	if session == nil {
		return nil, nil, false
	}
	users, err := ws.lm.ListAdminUsers(r.Context())
	if err != nil {
		return session, nil, false
	}
	for _, user := range users {
		if user.ID == session.UserID {
			return session, user, true
		}
	}
	return session, nil, false
}

func (ws *WebServer) handleMFAStatus(w http.ResponseWriter, r *http.Request) {
	session, user, ok := ws.sessionUser(r)
	if !ok {
		ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	status, err := ws.lm.Auth().Status(r.Context(), user.ID, session.Role)
	if err != nil {
		ws.respondAPIError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	ws.respondJSON(w, http.StatusOK, status)
}

// handleMFAEnroll starts (or, with password+code, restarts) enrollment.
// The secret is returned exactly once.
func (ws *WebServer) handleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	session, user, ok := ws.sessionUser(r)
	if !ok {
		ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	_ = ws.decodeJSONOptional(r, &req)
	enabled, err := ws.lm.Auth().MFAEnabled(r.Context(), user.ID)
	if err != nil {
		ws.respondAPIError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	force := false
	if enabled {
		// Re-enrollment replaces a live factor: password + current code.
		if _, err := ws.lm.AuthenticateAdmin(r.Context(), user.Username, req.Password); err != nil ||
			!ws.lm.Auth().VerifyCode(r.Context(), user.ID, req.Code) {
			ws.respondAPIError(w, http.StatusForbidden, "password and current MFA code required to re-enroll")
			return
		}
		force = true
	}
	_ = session
	secret, uri, err := ws.lm.Auth().BeginEnroll(r.Context(), user, force, auth.ClientIP(r))
	if err != nil {
		ws.respondAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{
		"secret": secret, "otpauth_uri": uri,
		"message": "store the secret in your authenticator now; it will not be shown again",
	})
}

func (ws *WebServer) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	session, user, ok := ws.sessionUser(r)
	if !ok {
		ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !ws.decodeJSON(w, r, &req) {
		return
	}
	codes, err := ws.lm.Auth().ConfirmEnroll(r.Context(), user, req.Code, auth.ClientIP(r))
	if err != nil {
		ws.respondAPIError(w, http.StatusBadRequest, "invalid MFA code")
		return
	}
	// Confirming enrollment MFA-verifies this session.
	session.MFAVerified = true
	session.MFAVerifiedAt = time.Now()
	session.StepUpAt = session.MFAVerifiedAt
	if !containsString(session.AuthMethods, "totp") {
		session.AuthMethods = append(session.AuthMethods, "totp")
	}
	ws.persistSession(session)
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{
		"enabled": true, "recovery_codes": codes,
		"message": "store recovery codes offline; they will not be shown again",
	})
}

func (ws *WebServer) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	session, user, ok := ws.sessionUser(r)
	if !ok {
		ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !ws.decodeJSON(w, r, &req) {
		return
	}
	if err := ws.lm.Auth().DisableMFA(r.Context(), user, req.Password, req.Code, auth.ClientIP(r)); err != nil {
		ws.respondAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	// Revoke other sessions; this session loses MFA verification and
	// (for required roles) falls back behind the enrollment gate.
	ws.RevokeUserSessions(user.ID, session.ID)
	session.MFAVerified = false
	session.MFAVerifiedAt = time.Time{}
	session.StepUpAt = time.Time{}
	ws.persistSession(session)
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{
		"enabled":                 false,
		"mfa_enrollment_required": licensing.MFARequiredForRole(session.Role),
	})
}

func (ws *WebServer) handleMFARecoveryCodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	_, user, ok := ws.sessionUser(r)
	if !ok {
		ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !ws.decodeJSON(w, r, &req) {
		return
	}
	if _, err := ws.lm.AuthenticateAdmin(r.Context(), user.Username, req.Password); err != nil ||
		!ws.lm.Auth().VerifyCode(r.Context(), user.ID, req.Code) {
		ws.respondAPIError(w, http.StatusForbidden, "password and current MFA code required")
		return
	}
	codes, err := ws.lm.Auth().RegenerateRecoveryCodes(r.Context(), user, auth.ClientIP(r))
	if err != nil {
		ws.respondAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{"recovery_codes": codes})
}

// handleMFAVerifyLogin completes password login with the MFA challenge.
func (ws *WebServer) handleMFAVerifyLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if !ws.csrfOK(r) {
		ws.respondAPIError(w, http.StatusForbidden, "Forbidden: origin check failed")
		return
	}
	var req struct {
		ChallengeToken string `json:"challenge_token"`
		Code           string `json:"code"`
	}
	if !ws.decodeJSON(w, r, &req) {
		return
	}
	if req.ChallengeToken == "" {
		// OIDC callback landing: the challenge token rides in an
		// HttpOnly cookie instead of a URL (see auth_oidc.go).
		if cookie, err := r.Cookie(mfaChallengeCookie); err == nil {
			req.ChallengeToken = cookie.Value
		}
	}
	ip := auth.ClientIP(r)
	account := "mfa:" + licensing.ChallengeBinding(ip, r.UserAgent())
	if ws.loginLocked(w, r, account, ip, "Too many MFA attempts; temporarily locked") {
		return
	}
	user, err := ws.lm.Auth().VerifyLoginChallenge(r.Context(), req.ChallengeToken,
		licensing.ChallengeBinding(ip, r.UserAgent()), req.Code, ip)
	if err != nil {
		ws.recordLoginFailure(r.Context(), account, ip)
		ws.respondAPIError(w, http.StatusUnauthorized, "invalid MFA code")
		return
	}
	ws.recordLoginSuccess(r.Context(), account, ip)
	http.SetCookie(w, &http.Cookie{
		Name: mfaChallengeCookie, Value: "", Path: "/api/auth",
		MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isSecureRequest(r),
	})
	session := ws.CreateSessionWithAuth(user.ID, user.Username, []string{"password", "totp"}, true)
	http.SetCookie(w, &http.Cookie{
		Name: "session_id", Value: session.ID, Path: "/",
		MaxAge: int(ws.sessionMaxAge.Seconds()), HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: isSecureRequest(r),
	})
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{
		"id": user.ID, "username": user.Username, "role": string(session.Role),
		"mfa_verified": true,
	})
}

// handleMFAStepUp re-verifies MFA for sensitive mutations.
func (ws *WebServer) handleMFAStepUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	session, user, ok := ws.sessionUser(r)
	if !ok {
		ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !ws.decodeJSON(w, r, &req) {
		return
	}
	ip := auth.ClientIP(r)
	account := "mfa-stepup:" + user.ID
	if ws.loginLocked(w, r, account, ip, "Too many MFA attempts; temporarily locked") {
		return
	}
	if !ws.lm.Auth().VerifyCode(r.Context(), user.ID, req.Code) {
		ws.recordLoginFailure(r.Context(), account, ip)
		ws.lm.Auth().AuditAuth(r.Context(), "mfa.stepup", user, ip, "failure")
		ws.respondAPIError(w, http.StatusUnauthorized, "invalid MFA code")
		return
	}
	ws.recordLoginSuccess(r.Context(), account, ip)
	now := time.Now()
	session.MFAVerified = true
	session.MFAVerifiedAt = now
	session.StepUpAt = now
	ws.persistSession(session)
	ws.lm.Auth().AuditAuth(r.Context(), "mfa.stepup", user, ip, "success")
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{"step_up_verified": true, "valid_for_seconds": 900})
}

func containsString(list []string, want string) bool {
	for _, entry := range list {
		if entry == want {
			return true
		}
	}
	return false
}

// decodeJSONOptional tolerates an empty body (enroll without force).
func (ws *WebServer) decodeJSONOptional(r *http.Request, dst interface{}) bool {
	if r.Body == nil || r.ContentLength == 0 {
		return true
	}
	rec := &discardResponseWriter{header: http.Header{}}
	return ws.decodeJSON(rec, r, dst)
}

type discardResponseWriter struct{ header http.Header }

func (d *discardResponseWriter) Header() http.Header         { return d.header }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardResponseWriter) WriteHeader(int)             {}
