package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"

	htmltmpl "html/template"

	"github.com/oarkflow/licensing/pkg/auth"
	email "github.com/oarkflow/licensing/pkg/email"
)

// Provider DTO (allowlist; secrets are write-only and never returned).

var providerConfigAllowlist = map[string]bool{
	"host": true, "port": true, "username": true, "password": true,
	"from_email": true, "from_name": true, "use_tls": true, "start_tls": true,
	"skip_tls_verify": true, "timeout_seconds": true,
	"api_key": true, "api_secret": true, "secret_key": true, "access_key": true,
	"region": true, "domain": true, "endpoint": true,
}

var providerPublicConfigKeys = map[string]bool{
	"host": true, "port": true, "username": true, "from_email": true,
	"from_name": true, "use_tls": true, "start_tls": true,
	"timeout_seconds": true, "region": true, "domain": true,
}

func isSecretConfigKey(key string) bool {
	key = strings.ToLower(key)
	for _, part := range []string{"password", "secret", "api_key", "access_key", "token"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}

type providerResponse struct {
	ID             string             `json:"id"`
	Name           string             `json:"name"`
	Slug           string             `json:"slug"`
	Type           email.ProviderType `json:"type"`
	Config         map[string]any     `json:"config,omitempty"`
	HasPassword    bool               `json:"has_password"`
	HasAPIKey      bool               `json:"has_api_key"`
	Priority       int                `json:"priority"`
	MaxRetries     int                `json:"max_retries"`
	RetryBaseMS    int                `json:"retry_base_ms"`
	RetryMaxMS     int                `json:"retry_max_ms"`
	RetryJitterPct float64            `json:"retry_jitter_pct"`
	IsDefault      bool               `json:"is_default"`
	Enabled        bool               `json:"enabled"`
	SuccessCount   int64              `json:"success_count"`
	FailureCount   int64              `json:"failure_count"`
	Metadata       map[string]string  `json:"metadata,omitempty"`
	CreatedAt      time.Time          `json:"created_at"`
	UpdatedAt      time.Time          `json:"updated_at"`
}

func newProviderResponse(provider *email.EmailProvider) providerResponse {
	resp := providerResponse{
		ID: provider.ID, Name: provider.Name, Slug: provider.Slug, Type: provider.Type,
		Priority: provider.Priority, MaxRetries: provider.MaxRetries,
		RetryBaseMS: provider.RetryBaseMS, RetryMaxMS: provider.RetryMaxMS,
		RetryJitterPct: provider.RetryJitterPct, IsDefault: provider.IsDefault,
		Enabled: provider.Enabled, SuccessCount: provider.SuccessCount,
		FailureCount: provider.FailureCount, Metadata: provider.Metadata,
		CreatedAt: provider.CreatedAt, UpdatedAt: provider.UpdatedAt,
	}
	for key, value := range provider.Config {
		lower := strings.ToLower(key)
		if lower == "password" && getString(provider.Config, key) != "" {
			resp.HasPassword = true
		}
		if (lower == "api_key" || lower == "api_secret" || lower == "secret_key") &&
			getString(provider.Config, key) != "" {
			resp.HasAPIKey = true
		}
		if providerPublicConfigKeys[lower] {
			if resp.Config == nil {
				resp.Config = map[string]any{}
			}
			resp.Config[key] = value
		}
	}
	return resp
}

func providerResponses(providers []*email.EmailProvider) []providerResponse {
	out := make([]providerResponse, 0, len(providers))
	for _, provider := range providers {
		out = append(out, newProviderResponse(provider))
	}
	return out
}

// sanitizeHeaderValue strips CR/LF (header injection) from a header value.
func sanitizeHeaderValue(value string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(value))
}

// renderHTMLBlock renders HTML mail with html/template (contextual
// escaping), unlike text/template used for subject/text bodies.
func renderHTMLBlock(name, content string, ctx any) (string, error) {
	if strings.TrimSpace(content) == "" {
		return "", nil
	}
	tmpl, err := htmltmpl.New(name).Funcs(htmltmpl.FuncMap(messagingTemplateFuncs)).Parse(content)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, ctx); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func smtpSkipVerify(config map[string]any) (bool, error) {
	if !getBool(config, "skip_tls_verify") {
		return false, nil
	}
	if auth.IsProduction() {
		return false, errors.New("skip_tls_verify is refused in production")
	}
	if os.Getenv("LICENSE_SMTP_ALLOW_SKIP_TLS_VERIFY") != "1" {
		return false, errors.New("skip_tls_verify requires LICENSE_SMTP_ALLOW_SKIP_TLS_VERIFY=1 outside production")
	}
	return true, nil
}

// dialSMTP connects with an egress policy (no private/reserved IPs unless
// LICENSE_SMTP_ALLOW_PRIVATE=1), dials the validated IP directly to
// avoid DNS-rebinding TOCTOU, verifies TLS against the configured
// hostname, fails closed on STARTTLS, and refuses plaintext credentials
// unless LICENSE_SMTP_ALLOW_PLAINTEXT_AUTH=1.
func dialSMTP(ctx context.Context, config map[string]any) (*smtp.Client, func(), error) {
	host := getString(config, "host")
	port := getInt(config, "port", 587)
	username := getString(config, "username")
	password := getString(config, "password")
	useTLS := getBool(config, "use_tls")
	startTLS := getBool(config, "start_tls")
	skipVerify, err := smtpSkipVerify(config)
	if err != nil {
		return nil, nil, err
	}
	timeout := time.Duration(getInt(config, "timeout_seconds", 10)) * time.Second
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 10 * time.Second
	}
	if host == "" {
		return nil, nil, fmt.Errorf("smtp host is required in config")
	}
	if port < 1 || port > 65535 {
		return nil, nil, fmt.Errorf("smtp port out of range")
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, nil, fmt.Errorf("smtp host could not be resolved")
	}
	allowPrivate := os.Getenv("LICENSE_SMTP_ALLOW_PRIVATE") == "1"
	var target net.IP
	for _, candidate := range ips {
		ip := candidate.IP
		if !allowPrivate && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()) {
			continue
		}
		target = ip
		break
	}
	if target == nil {
		return nil, nil, fmt.Errorf("smtp host resolves to a private/reserved address (set LICENSE_SMTP_ALLOW_PRIVATE=1 for an internal relay)")
	}
	dialer := &net.Dialer{Timeout: timeout}
	addr := net.JoinHostPort(target.String(), strconv.Itoa(port))
	var conn net.Conn
	if useTLS {
		tlsCfg := &tls.Config{ServerName: host, InsecureSkipVerify: skipVerify} //nolint:gosec // gated in smtpSkipVerify
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("smtp dial failed")
	}
	cleanup := func() { _ = conn.Close() }
	_ = conn.SetDeadline(time.Now().Add(timeout + 30*time.Second))
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("smtp client init failed")
	}
	encrypted := useTLS
	if !useTLS && startTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			cleanup()
			return nil, nil, fmt.Errorf("smtp server does not advertise STARTTLS but start_tls is configured")
		}
		tlsCfg := &tls.Config{ServerName: host, InsecureSkipVerify: skipVerify} //nolint:gosec // gated in smtpSkipVerify
		if err := client.StartTLS(tlsCfg); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("smtp STARTTLS failed")
		}
		encrypted = true
	}
	if username != "" {
		if !encrypted && os.Getenv("LICENSE_SMTP_ALLOW_PLAINTEXT_AUTH") != "1" {
			cleanup()
			return nil, nil, fmt.Errorf("refusing to send SMTP credentials over plaintext (enable TLS or set LICENSE_SMTP_ALLOW_PLAINTEXT_AUTH=1)")
		}
		if err := client.Auth(smtp.PlainAuth("", username, password, host)); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("smtp auth failed")
		}
	}
	return client, cleanup, nil
}
