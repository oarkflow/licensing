package licensing

// OIDC identity resolution (v0.3.0). Linking rules (fail closed):
//   - Known (issuer, subject) -> that admin account. Group role, when
//     mapped, is authoritative and persisted; unmapped groups keep
//     the account's existing role (never elevate, never lock out a
//     previously linked admin because IdP groups changed shape).
//   - Unknown subject + email/username colliding with an existing
//     password admin -> REJECTED. Email is not proof of ownership of
//     a local account; an admin must link explicitly while logged in
//     (LinkOIDCIdentity) or the user enrolls via SSO-first JIT.
//   - Unknown subject + JIT enabled + allowlisted domain/group ->
//     create account with unusable random password + mapped/default
//     non-privileged role, then link.
//   - Otherwise rejected: not provisioned.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/oarkflow/licensing/pkg/auth"
)

// OIDCLoginResult is a resolved SSO login.
type OIDCLoginResult struct {
	User    *AdminUser
	Role    auth.Role
	Created bool // JIT-provisioned in this login
}

// ResolveOIDCLogin maps verified claims to an admin account.
func (s *AuthService) ResolveOIDCLogin(ctx context.Context, client *auth.OIDCClient, claims *auth.OIDCClaims, ip string) (*OIDCLoginResult, error) {
	if client == nil || claims == nil {
		return nil, fmt.Errorf("OIDC is not configured")
	}
	cfg := client.Config()
	now := s.now().UTC()
	identity, err := s.store.GetOIDCIdentity(ctx, claims.Issuer, claims.Subject)
	if err != nil {
		return nil, err
	}
	if identity != nil {
		user, err := s.lm.storage.GetAdminUser(ctx, identity.UserID)
		if err != nil || user == nil {
			return nil, fmt.Errorf("linked admin account no longer exists")
		}
		role := auth.NormalizeRole(user.Role)
		if mapped := cfg.RoleForGroups(claims.Groups); mapped != "" && mapped != role {
			user.Role = string(mapped)
			user.UpdatedAt = now
			if err := s.lm.storage.UpdateAdminUser(ctx, user); err != nil {
				return nil, err
			}
			role = mapped
		}
		if role == "" {
			role = auth.RoleReadOnly
		}
		auth.AssignRole(user.ID, user.Username, role)
		identity.Email = claims.Email
		identity.LastLogin = now
		_ = s.store.SaveOIDCIdentity(ctx, identity)
		s.auditEvent(ctx, "oidc.login", user, ip, "success")
		return &OIDCLoginResult{User: user, Role: role}, nil
	}

	// Unknown subject: email/username collision must not impersonate.
	if claims.Email != "" {
		if existing, err := s.lm.storage.GetAdminUserByUsername(ctx, claims.Email); err == nil && existing != nil {
			s.auditEvent(ctx, "oidc.login", existing, ip, "failure")
			return nil, fmt.Errorf("an account with this email already exists; sign in with password and link SSO from your profile, or ask an admin to link it")
		}
	}
	mappedRole := cfg.RoleForGroups(claims.Groups)
	if !cfg.JITAllowed(claims.Email, claims.Groups) || (mappedRole == "" && len(cfg.GroupRoles) > 0 && len(cfg.JITDomains) == 0) {
		s.auditEvent(ctx, "oidc.login", nil, ip, "failure")
		return nil, fmt.Errorf("SSO account is not provisioned; ask an admin to link or provision it")
	}
	role := mappedRole
	if role == "" {
		role = cfg.JITDefaultRole
	}
	if role == "" {
		role = auth.RoleReadOnly
	}
	username := strings.ToLower(strings.TrimSpace(claims.Email))
	if username == "" {
		sum := sha256.Sum256([]byte(claims.Issuer + "\x00" + claims.Subject))
		username = "oidc-" + hex.EncodeToString(sum[:6])
	}
	rawPassword := make([]byte, 32)
	if _, err := rand.Read(rawPassword); err != nil {
		return nil, err
	}
	user, err := s.lm.CreateAdminUserWithRole(ctx, username,
		base64.RawURLEncoding.EncodeToString(rawPassword), string(role))
	if err != nil {
		return nil, fmt.Errorf("SSO provisioning failed")
	}
	if err := s.store.SaveOIDCIdentity(ctx, &OIDCIdentity{
		Issuer: claims.Issuer, Subject: claims.Subject, UserID: user.ID,
		Email: claims.Email, CreatedAt: now, LastLogin: now,
	}); err != nil {
		return nil, err
	}
	auth.AssignRole(user.ID, user.Username, role)
	s.auditEvent(ctx, "oidc.provision", user, ip, "success")
	s.auditEvent(ctx, "oidc.login", user, ip, "success")
	return &OIDCLoginResult{User: user, Role: role, Created: true}, nil
}

// LinkOIDCIdentity explicitly links verified claims to the currently
// authenticated admin (handler must require session + step-up when
// MFA is enabled). Refuses identities owned by another account.
func (s *AuthService) LinkOIDCIdentity(ctx context.Context, user *AdminUser, claims *auth.OIDCClaims, ip string) error {
	if user == nil || claims == nil {
		return fmt.Errorf("admin user and claims required")
	}
	existing, err := s.store.GetOIDCIdentity(ctx, claims.Issuer, claims.Subject)
	if err != nil {
		return err
	}
	if existing != nil && existing.UserID != user.ID {
		s.auditEvent(ctx, "oidc.link", user, ip, "failure")
		return fmt.Errorf("this SSO identity is already linked to another account")
	}
	now := s.now().UTC()
	created := now
	if existing != nil {
		created = existing.CreatedAt
	}
	if err := s.store.SaveOIDCIdentity(ctx, &OIDCIdentity{
		Issuer: claims.Issuer, Subject: claims.Subject, UserID: user.ID,
		Email: claims.Email, CreatedAt: created, LastLogin: now,
	}); err != nil {
		return err
	}
	s.auditEvent(ctx, "oidc.link", user, ip, "success")
	return nil
}

// UnlinkOIDCIdentity removes a link owned by user.
func (s *AuthService) UnlinkOIDCIdentity(ctx context.Context, user *AdminUser, issuer, subject, ip string) error {
	existing, err := s.store.GetOIDCIdentity(ctx, issuer, subject)
	if err != nil {
		return err
	}
	if existing == nil || existing.UserID != user.ID {
		return fmt.Errorf("SSO identity not linked to this account")
	}
	if err := s.store.DeleteOIDCIdentity(ctx, issuer, subject); err != nil {
		return err
	}
	s.auditEvent(ctx, "oidc.unlink", user, ip, "success")
	return nil
}
