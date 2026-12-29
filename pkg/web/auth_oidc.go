package web

// OIDC SSO handlers (v0.3.0). Flow state lives in a bound,
// single-use auth challenge; the browser carries only its token in
// an HttpOnly SameSite=Lax cookie (Lax so the IdP top-level redirect
// back to the callback still sends it) and as the OAuth state value.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/oarkflow/licensing/pkg/auth"
	"github.com/oarkflow/licensing/pkg/licensing"
)

const oidcFlowCookie = "oidc_flow"

// mfaChallengeCookie carries an MFA login challenge token across the
// OIDC callback browser redirect (HttpOnly; never in a URL, where it
// would leak into history/logs). POST /api/auth/mfa/verify accepts
// it when challenge_token is omitted from the body.
const mfaChallengeCookie = "mfa_challenge"

type oidcFlowData struct {
	Nonce      string `json:"nonce"`
	Verifier   string `json:"verifier"`
	LinkUserID string `json:"link_user_id,omitempty"`
	Next       string `json:"next,omitempty"` // validated local landing path
}

// validNextPath accepts only local absolute paths (open-redirect
// guard): "/dashboard" yes; "//evil.example", "https://…",
// "\\evil", and control characters no.
func validNextPath(next, fallback string) string {
	next = strings.TrimSpace(next)
	if next == "" || len(next) > 512 || !strings.HasPrefix(next, "/") ||
		strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		return fallback
	}
	parsed, err := url.Parse(next)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" {
		return fallback
	}
	for _, c := range next {
		if c < 0x20 || c == 0x7f {
			return fallback
		}
	}
	return next
}

// wantsHTML reports a browser top-level navigation (the IdP redirect
// back to the callback) versus an API client. Browsers get redirects
// to SPA landing routes; API clients keep the JSON contract.
func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

func appendQuery(path, query string) string {
	if strings.Contains(path, "?") {
		return path + "&" + query
	}
	return path + "?" + query
}

func (ws *WebServer) oidcClient(w http.ResponseWriter) *auth.OIDCClient {
	cfg, err := auth.LoadOIDCConfig()
	if err != nil {
		ws.respondAPIError(w, http.StatusServiceUnavailable, "SSO is misconfigured; contact the operator")
		return nil
	}
	client, err := auth.NewOIDCClient(cfg)
	if err != nil {
		ws.respondAPIError(w, http.StatusServiceUnavailable, "SSO is misconfigured; contact the operator")
		return nil
	}
	if client == nil {
		ws.respondAPIError(w, http.StatusNotFound, "SSO is not configured")
		return nil
	}
	return client
}

func (ws *WebServer) handleOIDCStatus(w http.ResponseWriter, r *http.Request) {
	cfg, err := auth.LoadOIDCConfig()
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{
		"enabled":  err == nil && cfg.Configured(),
		"issuer":   cfg.Issuer,
		"webauthn": false, // not implemented; do not claim
		"saml":     false, // not implemented; do not claim
		"mfa_totp": true,
	})
}

func (ws *WebServer) startOIDCFlow(w http.ResponseWriter, r *http.Request, linkUserID, next string) {
	client := ws.oidcClient(w)
	if client == nil {
		return
	}
	ip := auth.ClientIP(r)
	account := "oidc:" + ip
	redirectTo := ""
	if wantsHTML(r) {
		redirectTo = "/login?oidc_error=1"
	}
	if ws.loginLockedRedirect(w, r, account, ip, "Too many SSO attempts; temporarily locked", redirectTo) {
		return
	}
	_, nonce, verifier, challenge, err := auth.NewOIDCFlowSecrets()
	if err != nil {
		ws.respondAPIError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	data, _ := json.Marshal(oidcFlowData{Nonce: nonce, Verifier: verifier, LinkUserID: linkUserID, Next: next})
	// Bind to user-agent (IP may legitimately change behind NAT
	// between redirect legs; state+cookie+PKCE carry the security).
	binding := licensing.ChallengeBinding("", r.UserAgent())
	token, err := ws.lm.Auth().IssueChallenge(r.Context(), licensing.ChallengePurposeOIDCFlow,
		nil, binding, string(data), 10*time.Minute)
	if err != nil {
		ws.respondAPIError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	authURL, err := client.AuthorizationURL(r.Context(), token, nonce, challenge)
	if err != nil {
		ws.respondAPIError(w, http.StatusBadGateway, "identity provider unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcFlowCookie, Value: token, Path: "/api/auth/oidc",
		MaxAge: 600, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: isSecureRequest(r),
	})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (ws *WebServer) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	// Landing path after callback; validated local path only.
	ws.startOIDCFlow(w, r, "", validNextPath(r.URL.Query().Get("next"), "/"))
}

// handleOIDCLinkStart begins a link flow for the logged-in admin.
func (ws *WebServer) handleOIDCLinkStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	_, user, ok := ws.sessionUser(r)
	if !ok {
		ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	ws.startOIDCFlow(w, r, user.ID, "/profile")
}

func (ws *WebServer) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	client := ws.oidcClient(w)
	if client == nil {
		return
	}
	ip := auth.ClientIP(r)
	account := "oidc:" + ip
	fail := func(status int, message string) {
		ws.recordLoginFailure(r.Context(), account, ip)
		if wantsHTML(r) {
			// Browser landing: generic flag only, no error detail in URL.
			http.Redirect(w, r, "/login?oidc_error=1", http.StatusFound)
			return
		}
		ws.respondAPIError(w, status, message)
	}
	redirectTo := ""
	if wantsHTML(r) {
		redirectTo = "/login?oidc_error=1"
	}
	if ws.loginLockedRedirect(w, r, account, ip, "Too many SSO attempts; temporarily locked", redirectTo) {
		return
	}
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		fail(http.StatusUnauthorized, "SSO login was not completed")
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	cookie, err := r.Cookie(oidcFlowCookie)
	if code == "" || state == "" || err != nil || cookie.Value != state {
		fail(http.StatusBadRequest, "invalid SSO callback")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcFlowCookie, Value: "", Path: "/api/auth/oidc", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isSecureRequest(r),
	})
	binding := licensing.ChallengeBinding("", r.UserAgent())
	// Consume via login-challenge machinery's store directly.
	challenge, err := ws.consumeOIDCChallenge(r, state, binding)
	if err != nil {
		fail(http.StatusBadRequest, "invalid or expired SSO flow")
		return
	}
	var flow oidcFlowData
	if err := json.Unmarshal([]byte(challenge.Data), &flow); err != nil {
		fail(http.StatusBadRequest, "invalid SSO flow")
		return
	}
	claims, err := client.ExchangeCode(r.Context(), code, flow.Verifier, flow.Nonce)
	if err != nil {
		fail(http.StatusUnauthorized, "SSO token verification failed")
		return
	}

	// Link flow: must still hold the session that started it.
	if flow.LinkUserID != "" {
		sessionCookie, err := r.Cookie("session_id")
		if err != nil {
			fail(http.StatusUnauthorized, "Authentication required")
			return
		}
		session := ws.GetSession(sessionCookie.Value)
		if session == nil || session.UserID != flow.LinkUserID {
			fail(http.StatusForbidden, "SSO link session mismatch")
			return
		}
		_, user, ok := ws.sessionUserFor(session)
		if !ok {
			fail(http.StatusUnauthorized, "Authentication required")
			return
		}
		if err := ws.lm.Auth().LinkOIDCIdentity(r.Context(), user, claims, ip); err != nil {
			fail(http.StatusConflict, err.Error())
			return
		}
		ws.recordLoginSuccess(r.Context(), account, ip)
		if wantsHTML(r) {
			http.Redirect(w, r, appendQuery(validNextPath(flow.Next, "/profile"), "oidc=linked"), http.StatusFound)
			return
		}
		ws.respondJSON(w, http.StatusOK, map[string]interface{}{"linked": true, "issuer": claims.Issuer})
		return
	}

	result, err := ws.lm.Auth().ResolveOIDCLogin(r.Context(), client, claims, ip)
	if err != nil {
		fail(http.StatusForbidden, err.Error())
		return
	}
	ws.recordLoginSuccess(r.Context(), account, ip)
	user := result.User

	// Local MFA still applies unless the IdP asserts MFA (amr).
	idpMFA := claimsAssertMFA(claims)
	mfaEnabled, err := ws.lm.Auth().MFAEnabled(r.Context(), user.ID)
	if err != nil {
		ws.respondAPIError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if mfaEnabled && !idpMFA {
		token, err := ws.lm.Auth().IssueChallenge(r.Context(), licensing.ChallengePurposeMFALogin,
			user, licensing.ChallengeBinding(ip, r.UserAgent()), "", 5*time.Minute)
		if err != nil {
			ws.respondAPIError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		if wantsHTML(r) {
			http.SetCookie(w, &http.Cookie{
				Name: mfaChallengeCookie, Value: token, Path: "/api/auth",
				MaxAge: 300, HttpOnly: true, SameSite: http.SameSiteLaxMode,
				Secure: isSecureRequest(r),
			})
			http.Redirect(w, r, "/login?oidc=mfa_required", http.StatusFound)
			return
		}
		ws.respondJSON(w, http.StatusOK, map[string]interface{}{
			"mfa_required": true, "challenge_token": token, "expires_in": 300,
		})
		return
	}
	methods := []string{"oidc"}
	if idpMFA {
		methods = append(methods, "idp_mfa")
	}
	session := ws.CreateSessionWithAuth(user.ID, user.Username, methods, idpMFA)
	http.SetCookie(w, &http.Cookie{
		Name: "session_id", Value: session.ID, Path: "/",
		MaxAge: int(ws.sessionMaxAge.Seconds()), HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: isSecureRequest(r),
	})
	enrollmentRequired := licensing.MFARequiredForRole(result.Role) && !mfaEnabled
	if wantsHTML(r) {
		if enrollmentRequired {
			// Land where enrollment is reachable (MfaPanel on
			// /profile; the gate blocks other routes until enrolled).
			http.Redirect(w, r, "/profile?mfa_enrollment_required=1", http.StatusFound)
			return
		}
		http.Redirect(w, r, validNextPath(flow.Next, "/"), http.StatusFound)
		return
	}
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{
		"id": user.ID, "username": user.Username, "role": string(result.Role),
		"auth_methods": methods, "mfa_verified": idpMFA,
		"mfa_enrollment_required": enrollmentRequired,
	})
}

func (ws *WebServer) consumeOIDCChallenge(r *http.Request, token, binding string) (*licensing.AuthChallenge, error) {
	return ws.lm.Auth().ConsumeFlowChallenge(r.Context(), token, licensing.ChallengePurposeOIDCFlow, binding)
}

func (ws *WebServer) sessionUserFor(session *Session) (*Session, *licensing.AdminUser, bool) {
	users, err := ws.lm.ListAdminUsers(context.Background())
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

func claimsAssertMFA(claims *auth.OIDCClaims) bool {
	amr, ok := claims.Raw["amr"].([]any)
	if !ok {
		return false
	}
	for _, raw := range amr {
		entry, ok := raw.(string)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(entry)) {
		case "mfa", "otp", "hwk", "swk", "fpt", "face":
			return true
		case "pin":
			if len(amr) >= 2 {
				return true
			}
		}
	}
	return false
}

// handleOIDCIdentities lists/unlinks the session user's SSO identities.
func (ws *WebServer) handleOIDCIdentities(w http.ResponseWriter, r *http.Request) {
	_, user, ok := ws.sessionUser(r)
	if !ok {
		ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		identities, err := ws.lm.Auth().Store().ListOIDCIdentitiesForUser(r.Context(), user.ID)
		if err != nil {
			ws.respondAPIError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		out := []map[string]interface{}{}
		for _, identity := range identities {
			out = append(out, map[string]interface{}{
				"issuer": identity.Issuer, "subject": identity.Subject,
				"email": identity.Email, "created_at": identity.CreatedAt,
				"last_login": identity.LastLogin,
			})
		}
		ws.respondJSON(w, http.StatusOK, map[string]interface{}{"identities": out})
	case http.MethodDelete:
		var req struct {
			Issuer  string `json:"issuer"`
			Subject string `json:"subject"`
		}
		if !ws.decodeJSON(w, r, &req) {
			return
		}
		if err := ws.lm.Auth().UnlinkOIDCIdentity(r.Context(), user, req.Issuer, req.Subject, auth.ClientIP(r)); err != nil {
			ws.respondAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		ws.respondJSON(w, http.StatusOK, map[string]interface{}{"unlinked": true})
	default:
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

// handleOIDCLogout deletes the local session and returns the IdP
// end-session URL (when the provider supports it) for the frontend
// to redirect to. Local logout always happens, SSO or not.
func (ws *WebServer) handleOIDCLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if cookie, err := r.Cookie("session_id"); err == nil && cookie.Value != "" {
		ws.DeleteSession(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name: "session_id", Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isSecureRequest(r),
	})
	endSessionURL := ""
	if cfg, err := auth.LoadOIDCConfig(); err == nil && cfg.Configured() {
		if client, err := auth.NewOIDCClient(cfg); err == nil && client != nil {
			endSessionURL = client.EndSessionURL(r.Context(), "")
		}
	}
	ws.respondJSON(w, http.StatusOK, map[string]interface{}{
		"logged_out": true, "end_session_url": endSessionURL,
	})
}
