package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthenticationFailsClosedWithoutValidator(t *testing.T) {
	called := false
	handler := NewSecurityMiddleware(nil, nil, nil, nil).Authentication(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-API-Key", "anything")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if called || rec.Code != http.StatusUnauthorized {
		t.Fatalf("no validator must fail closed, called=%v code=%d", called, rec.Code)
	}
}

func TestCORSRejectsDisallowedOriginWithoutExecuting(t *testing.T) {
	called := false
	handler := SecureCORS([]string{"https://app.example.com"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if called {
		t.Fatal("handler must not execute for disallowed origin")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if rec.Header().Get("Vary") != "Origin" {
		t.Fatal("Vary: Origin required")
	}
}
