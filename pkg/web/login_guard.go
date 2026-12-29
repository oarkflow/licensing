package web

// Persisted login lockout (0.3.0): admin login, MFA verify/step-up,
// OIDC, and password change share the SharedStateStorage lockout
// counters (licensing.LoginLocked / RecordLoginFailure /
// RecordLoginSuccess) instead of the former in-process
// auth.DefaultLoginGuard, so lockouts survive restart and are
// visible to other processes sharing the SQLite file.

import (
	"context"
	"log"
	"net/http"

	"github.com/oarkflow/licensing/pkg/licensing"
)

// loginLocked writes the lockout (429) or fail-closed (500) response
// and returns true when the attempt must not proceed. A storage
// error fails closed: proceeding without a lockout check would allow
// unlimited credential guessing whenever storage hiccups.
func (ws *WebServer) loginLocked(w http.ResponseWriter, r *http.Request, account, ip, message string) bool {
	return ws.loginLockedRedirect(w, r, account, ip, message, "")
}

// loginLockedRedirect is loginLocked for browser navigations (OIDC
// start/callback): when redirectTo is non-empty, lockout and
// fail-closed errors land there instead of a JSON dead-end.
func (ws *WebServer) loginLockedRedirect(w http.ResponseWriter, r *http.Request, account, ip, message, redirectTo string) bool {
	locked, retryAfter, err := licensing.LoginLocked(r.Context(), ws.lm.Storage(), account, ip)
	if err != nil {
		log.Printf("WARNING: login lockout check failed: %v", err)
		if redirectTo != "" {
			http.Redirect(w, r, redirectTo, http.StatusFound)
			return true
		}
		ws.respondAPIError(w, http.StatusInternalServerError, "internal server error")
		return true
	}
	if locked {
		w.Header().Set("Retry-After", retryAfterSeconds(retryAfter))
		if redirectTo != "" {
			http.Redirect(w, r, redirectTo, http.StatusFound)
			return true
		}
		ws.respondAPIError(w, http.StatusTooManyRequests, message)
		return true
	}
	return false
}

// recordLoginFailure counts a failed attempt; the failure response
// already decided by the handler stands even if counting fails, but
// the error is logged, never silent.
func (ws *WebServer) recordLoginFailure(ctx context.Context, account, ip string) {
	if err := licensing.RecordLoginFailure(ctx, ws.lm.Storage(), account, ip); err != nil {
		log.Printf("WARNING: failed to record login failure for lockout: %v", err)
	}
}

func (ws *WebServer) recordLoginSuccess(ctx context.Context, account, ip string) {
	if err := licensing.RecordLoginSuccess(ctx, ws.lm.Storage(), account, ip); err != nil {
		log.Printf("WARNING: failed to clear login lockout counters: %v", err)
	}
}
