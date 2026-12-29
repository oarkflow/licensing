package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRoleScopesFailClosed(t *testing.T) {
	if RoleAllows("", "licenses:read") {
		t.Fatal("empty role must deny")
	}
	if RoleAllows(RoleReadOnly, "licenses:write") {
		t.Fatal("readonly must not write licenses")
	}
	if RoleAllows(RoleAdmin, "admin:write") {
		t.Fatal("admin must not have admin:write (superadmin only)")
	}
	if RoleAllows(RoleAdmin, "billing:gateway") {
		t.Fatal("admin must not configure billing gateways")
	}
	if !RoleAllows(RoleBilling, "billing:approval") {
		t.Fatal("billing must approve billing")
	}
	if RoleAllows(RoleBilling, "billing:gateway") {
		t.Fatal("billing must not configure gateways")
	}
	if !RoleAllows(RoleSuperadmin, "anything:write") {
		t.Fatal("superadmin god-scope must allow")
	}
	if ScopesAllow(nil, "licenses:read") {
		t.Fatal("empty scopes must deny")
	}
	if ScopesAllow([]string{""}, "licenses:read") {
		t.Fatal("blank scope must deny")
	}
}

func TestPasswordPolicy(t *testing.T) {
	if err := ValidatePassword("short"); err == nil {
		t.Fatal("short password must be rejected")
	}
	if err := ValidatePassword("supersecure"); err == nil {
		t.Fatal("11-char password must be rejected (min 12)")
	}
	if err := ValidatePassword("correct horse battery"); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}
	long := make([]byte, 73)
	for i := range long {
		long[i] = 'a'
	}
	if err := ValidatePassword(string(long)); err == nil {
		t.Fatal(">72 byte password must be rejected for bcrypt")
	}
}

func TestLoginGuardLocksAcrossIPs(t *testing.T) {
	guard := NewLoginGuard(5, 15*time.Minute, 15*time.Minute)
	for i := 0; i < 5; i++ {
		guard.RecordFailure("admin:alice", "203.0.113.1")
	}
	if locked, _ := guard.Locked("admin:alice", "198.51.100.9"); !locked {
		t.Fatal("per-account lockout must apply from a different IP")
	}
	guard.RecordSuccess("admin:alice", "203.0.113.1")
	if locked, _ := guard.Locked("admin:alice", "203.0.113.1"); locked {
		t.Fatal("success must clear lockout")
	}
}

func TestClientIPIgnoresUntrustedXFF(t *testing.T) {
	t.Setenv("LICENSE_TRUSTED_PROXIES", "")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.7:1234"
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	if got := ClientIP(req); got != "203.0.113.7" {
		t.Fatalf("XFF spoof must be ignored without trusted proxy, got %s", got)
	}
}

func TestClientIPHonorsTrustedProxyChain(t *testing.T) {
	t.Setenv("LICENSE_TRUSTED_PROXIES", "10.0.0.0/8")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.2:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.5, 10.0.0.1")
	if got := ClientIP(req); got != "198.51.100.5" {
		t.Fatalf("trusted chain must yield real client, got %s", got)
	}
	// Spoofed prepended entry must not win over the first untrusted hop.
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.5, 10.0.0.1")
	if got := ClientIP(req); got != "198.51.100.5" {
		t.Fatalf("spoofed XFF prefix must be ignored, got %s", got)
	}
}
