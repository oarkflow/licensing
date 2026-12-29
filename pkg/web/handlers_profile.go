package web

import (
	"net/http"
	"strings"
	"time"

	"github.com/oarkflow/licensing/pkg/auth"
	"github.com/oarkflow/licensing/pkg/licensing"
)

// Profile handlers are the only admin-account routes served by pkg/web;
// admin/license/client/product APIs live in pkg/licensing (the previous
// duplicate handlers here were unrouted dead code and were removed in
// v0.2.0 so no dead security code claims protection it does not provide).

type profileResponse struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

func (ws *WebServer) profileResponseFor(user *licensing.AdminUser) profileResponse {
	return profileResponse{
		ID:        user.ID,
		Username:  user.Username,
		Role:      string(ws.roleForUser(user.ID, user.Username)),
		CreatedAt: user.CreatedAt.Format(time.RFC3339),
		UpdatedAt: user.UpdatedAt.Format(time.RFC3339),
	}
}

func (ws *WebServer) handleAPIProfile(w http.ResponseWriter, r *http.Request) {
	session := ws.getSessionFromContext(r)
	if session == nil {
		ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		user, err := ws.lm.GetAdminUser(ctx, session.UserID)
		if err != nil {
			ws.respondAPIError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		ws.respondJSON(w, http.StatusOK, ws.profileResponseFor(user))
	case http.MethodPut:
		var req struct {
			Username string `json:"username"`
		}
		if !ws.decodeJSON(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.Username) == "" {
			ws.respondAPIError(w, http.StatusBadRequest, "Username is required")
			return
		}
		user, err := ws.lm.UpdateAdminUser(ctx, session.UserID, strings.TrimSpace(req.Username))
		if err != nil {
			ws.respondAPIError(w, http.StatusBadRequest, "profile could not be updated")
			return
		}
		session.Username = user.Username
		ws.respondJSON(w, http.StatusOK, ws.profileResponseFor(user))
	default:
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (ws *WebServer) handleAPIProfilePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		ws.respondAPIError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	session := ws.getSessionFromContext(r)
	if session == nil {
		ws.respondAPIError(w, http.StatusUnauthorized, "Authentication required")
		return
	}
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
		ConfirmPassword string `json:"confirmPassword"`
		// snake_case aliases accepted for API clients
		CurrentPasswordSnake string `json:"current_password"`
		NewPasswordSnake     string `json:"new_password"`
		ConfirmPasswordSnake string `json:"confirm_password"`
	}
	if !ws.decodeJSON(w, r, &req) {
		return
	}
	if req.CurrentPassword == "" {
		req.CurrentPassword = req.CurrentPasswordSnake
	}
	if req.NewPassword == "" {
		req.NewPassword = req.NewPasswordSnake
	}
	if req.ConfirmPassword == "" {
		req.ConfirmPassword = req.ConfirmPasswordSnake
	}
	if req.NewPassword == "" || req.CurrentPassword == "" {
		ws.respondAPIError(w, http.StatusBadRequest, "Current and new passwords are required")
		return
	}
	if req.ConfirmPassword != "" && req.NewPassword != req.ConfirmPassword {
		ws.respondAPIError(w, http.StatusBadRequest, "Passwords do not match")
		return
	}
	if err := auth.ValidatePassword(req.NewPassword); err != nil {
		ws.respondAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Lockout guard applies to password-change attempts too.
	account := "admin:" + strings.ToLower(session.Username)
	ip := auth.ClientIP(r)
	if locked, retryAfter := auth.DefaultLoginGuard.Locked(account, ip); locked {
		w.Header().Set("Retry-After", retryAfterSeconds(retryAfter))
		ws.respondAPIError(w, http.StatusTooManyRequests, "Too many attempts; try again later")
		return
	}
	if err := ws.lm.ChangeAdminPassword(r.Context(), session.UserID, req.CurrentPassword, req.NewPassword); err != nil {
		auth.DefaultLoginGuard.RecordFailure(account, ip)
		ws.respondAPIError(w, http.StatusBadRequest, "password could not be changed")
		return
	}
	auth.DefaultLoginGuard.RecordSuccess(account, ip)
	// Password change revokes every other session for this account.
	ws.RevokeUserSessions(session.UserID, session.ID)
	ws.respondJSON(w, http.StatusOK, map[string]string{"message": "Password updated"})
}
