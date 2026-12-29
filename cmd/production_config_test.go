package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateProductionConfigRejectsUnsafeDefaults(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("LICENSE_SERVER_AUDIT_ENABLED", "true")

	err := validateProductionConfig(productionConfig{
		StorageMode:       "sqlite",
		SQLitePath:        "licensing.db",
		TLSCert:           tempFile(t, "tls.crt"),
		TLSKey:            tempFile(t, "tls.key"),
		SigningProviderID: "file",
	})
	if err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("expected relative sqlite path rejection, got %v", err)
	}
}

func TestValidateProductionConfigRejectsMissingTLS(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("LICENSE_SERVER_AUDIT_ENABLED", "true")

	err := validateProductionConfig(productionConfig{
		StorageMode:       "sqlite",
		SQLitePath:        filepath.Join(t.TempDir(), "licensing.db"),
		SigningProviderID: "file",
	})
	if err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("expected TLS rejection, got %v", err)
	}
}

func TestValidateProductionConfigAllowsProxyTLSTermination(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("LICENSE_SERVER_AUDIT_ENABLED", "true")
	t.Setenv("LICENSE_SERVER_MASTER_PASSPHRASE", "test-master-passphrase-123")

	err := validateProductionConfig(productionConfig{
		StorageMode:        "sqlite",
		SQLitePath:         filepath.Join(t.TempDir(), "licensing.db"),
		AllowInsecure:      true,
		ProxyTLSTerminated: true,
		AuditPath:          filepath.Join(t.TempDir(), "audit.db"),
		BackupMarkerPath:   filepath.Join(t.TempDir(), "latest.json"),
		SigningProviderID:  "file",
	})
	if err != nil {
		t.Fatalf("expected reverse proxy TLS termination config to pass, got %v", err)
	}
}

func TestValidateProductionConfigRejectsProxyTLSWithoutInternalHTTP(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("LICENSE_SERVER_AUDIT_ENABLED", "true")

	err := validateProductionConfig(productionConfig{
		StorageMode:        "sqlite",
		SQLitePath:         filepath.Join(t.TempDir(), "licensing.db"),
		ProxyTLSTerminated: true,
		SigningProviderID:  "file",
	})
	if err == nil || !strings.Contains(err.Error(), "requires internal HTTP") {
		t.Fatalf("expected proxy TLS without internal HTTP rejection, got %v", err)
	}
}

func TestValidateProductionConfigRejectsLegacyEnvKeysByDefault(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("LICENSE_SERVER_AUDIT_ENABLED", "true")

	err := validateProductionConfig(productionConfig{
		StorageMode:       "sqlite",
		SQLitePath:        filepath.Join(t.TempDir(), "licensing.db"),
		TLSCert:           tempFile(t, "tls.crt"),
		TLSKey:            tempFile(t, "tls.key"),
		SigningProviderID: "file",
		LegacyAPIKeys:     []string{"legacy"},
	})
	if err == nil || !strings.Contains(err.Error(), "legacy env API keys") {
		t.Fatalf("expected legacy key rejection, got %v", err)
	}
}

func TestValidateProductionConfigAllowsHardenedSQLite(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("LICENSE_SERVER_AUDIT_ENABLED", "true")
	t.Setenv("LICENSE_SERVER_MASTER_PASSPHRASE", "test-master-passphrase-123")

	err := validateProductionConfig(productionConfig{
		StorageMode:       "sqlite",
		SQLitePath:        filepath.Join(t.TempDir(), "licensing.db"),
		TLSCert:           tempFile(t, "tls.crt"),
		TLSKey:            tempFile(t, "tls.key"),
		AuditPath:         filepath.Join(t.TempDir(), "audit.db"),
		BackupMarkerPath:  filepath.Join(t.TempDir(), "latest.json"),
		SigningProviderID: "file",
	})
	if err != nil {
		t.Fatalf("expected hardened sqlite config to pass, got %v", err)
	}
}

func TestValidateProductionConfigRejectsUnreadableTLSFiles(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("LICENSE_SERVER_AUDIT_ENABLED", "true")

	err := validateProductionConfig(productionConfig{
		StorageMode:       "sqlite",
		SQLitePath:        filepath.Join(t.TempDir(), "licensing.db"),
		TLSCert:           filepath.Join(t.TempDir(), "missing.crt"),
		TLSKey:            tempFile(t, "tls.key"),
		SigningProviderID: "file",
	})
	if err == nil || !strings.Contains(err.Error(), "TLS certificate path is not readable") {
		t.Fatalf("expected unreadable TLS cert rejection, got %v", err)
	}
}

func TestValidateProductionConfigRejectsMissingFileSigningKey(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("LICENSE_SERVER_AUDIT_ENABLED", "true")

	err := validateProductionConfig(productionConfig{
		StorageMode:       "sqlite",
		SQLitePath:        filepath.Join(t.TempDir(), "licensing.db"),
		TLSCert:           tempFile(t, "tls.crt"),
		TLSKey:            tempFile(t, "tls.key"),
		SigningProviderID: "file",
		KeyProvider:       "file",
		KeyFile:           filepath.Join(t.TempDir(), "missing.pem"),
	})
	if err == nil || !strings.Contains(err.Error(), "signing key path is not readable") {
		t.Fatalf("expected missing signing key rejection, got %v", err)
	}
}

func tempFile(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
		t.Fatalf("write temp file failed: %v", err)
	}
	return path
}

// Partial OIDC config fails startup in every environment (fail
// closed, not at first SSO login).
func TestValidateConfigRejectsPartialOIDC(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("LICENSE_OIDC_ISSUER", "https://issuer.example.com")
	t.Setenv("LICENSE_OIDC_CLIENT_ID", "")
	t.Setenv("LICENSE_OIDC_CLIENT_SECRET", "")
	t.Setenv("LICENSE_OIDC_REDIRECT_URL", "")
	err := validateProductionConfig(productionConfig{HTTPAddr: "127.0.0.1:6601"})
	if err == nil || !strings.Contains(err.Error(), "OIDC") {
		t.Fatalf("expected partial OIDC rejection, got %v", err)
	}
}

// Unknown MFA-required role names are rejected (a typo must not
// silently disable MFA for the intended role).
func TestValidateConfigRejectsUnknownMFARole(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("LICENSE_MFA_REQUIRED_ROLES", "superadmin,superadmni")
	err := validateProductionConfig(productionConfig{HTTPAddr: "127.0.0.1:6601"})
	if err == nil || !strings.Contains(err.Error(), "LICENSE_MFA_REQUIRED_ROLES") {
		t.Fatalf("expected unknown MFA role rejection, got %v", err)
	}
}

// Production + MFA-required roles (the default) + no master key =
// startup refusal with the documented escape hatch; explicitly
// disabling required MFA passes this check.
func TestValidateProductionConfigRequiresMasterKeyForMFA(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("LICENSE_SERVER_AUDIT_ENABLED", "true")
	t.Setenv("LICENSE_SERVER_MASTER_KEY", "")
	t.Setenv("LICENSE_SERVER_MASTER_PASSPHRASE", "")
	t.Setenv("LICENSE_MFA_REQUIRED_ROLES", "superadmin,billing")
	cfg := productionConfig{
		StorageMode:       "sqlite",
		SQLitePath:        filepath.Join(t.TempDir(), "licensing.db"),
		TLSCert:           tempFile(t, "tls.crt"),
		TLSKey:            tempFile(t, "tls.key"),
		AuditPath:         filepath.Join(t.TempDir(), "audit.db"),
		BackupMarkerPath:  filepath.Join(t.TempDir(), "latest.json"),
		SigningProviderID: "file",
	}
	err := validateProductionConfig(cfg)
	if err == nil || !strings.Contains(err.Error(), "LICENSE_SERVER_MASTER_KEY") ||
		!strings.Contains(err.Error(), "LICENSE_MFA_REQUIRED_ROLES=none") {
		t.Fatalf("expected master-key refusal with escape hatch, got %v", err)
	}
	t.Setenv("LICENSE_MFA_REQUIRED_ROLES", "none")
	if err := validateProductionConfig(cfg); err != nil {
		t.Fatalf("explicit LICENSE_MFA_REQUIRED_ROLES=none must pass, got %v", err)
	}
}
