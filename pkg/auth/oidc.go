package auth

// OIDC SSO (authorization code + PKCE), stdlib only. No SAML and no
// WebAuthn in this build — see SECURITY.md; do not claim either.
//
// Fail-closed rules:
//   - Disabled unless issuer+client_id+client_secret+redirect are all
//     configured (LICENSE_OIDC_*). Partial config = disabled + error
//     surfaced to operators, never a half-open flow.
//   - ID tokens verified against the issuer JWKS (RS256/384/512,
//     ES256/384, EdDSA), with iss/aud/exp/iat/nonce checks. Unknown
//     kid triggers one JWKS refresh (key rotation), then rejects.
//   - Group->role mapping is an explicit allowlist
//     (LICENSE_OIDC_GROUP_ROLES="group:role,..."). Unmapped groups
//     grant nothing; a login with no mapped role is rejected unless
//     the identity is already linked to an admin account.
//   - JIT provisioning is OFF by default
//     (LICENSE_OIDC_JIT_ENABLED=true to enable, plus domain/group
//     allowlists). Email alone never links to an existing password
//     admin: linking is by verified (issuer, subject) or explicit
//     admin action (enforced in the licensing auth service).

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// OIDCConfig is operator configuration (env-loaded by LoadOIDCConfig).
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	// GroupRoles maps IdP group name -> role (allowlist).
	GroupRoles map[string]Role
	// GroupsClaim is the ID-token claim carrying groups ("groups").
	GroupsClaim string
	// JIT provisioning (default off) + allowlists.
	JITEnabled     bool
	JITDomains     []string // email domains allowed for JIT
	JITDefaultRole Role     // used only when no group maps; must be non-privileged
	// HTTPClient allows tests to inject a client; nil = hardened default.
	HTTPClient *http.Client
	Now        func() time.Time
}

// Configured reports whether SSO may run at all.
func (c *OIDCConfig) Configured() bool {
	return c != nil && c.Issuer != "" && c.ClientID != "" &&
		c.ClientSecret != "" && c.RedirectURL != ""
}

// Validate returns a descriptive error for partial/invalid config.
func (c *OIDCConfig) Validate() error {
	if c == nil || (c.Issuer == "" && c.ClientID == "" && c.ClientSecret == "" && c.RedirectURL == "") {
		return nil // cleanly disabled
	}
	if !c.Configured() {
		return fmt.Errorf("OIDC partially configured: LICENSE_OIDC_ISSUER, LICENSE_OIDC_CLIENT_ID, LICENSE_OIDC_CLIENT_SECRET and LICENSE_OIDC_REDIRECT_URL are all required")
	}
	issuer, err := url.Parse(c.Issuer)
	if err != nil || issuer.Host == "" || (issuer.Scheme != "https" && !isLoopbackHost(issuer.Hostname())) {
		return fmt.Errorf("LICENSE_OIDC_ISSUER must be an https URL (http allowed only for loopback test issuers)")
	}
	redirect, err := url.Parse(c.RedirectURL)
	if err != nil || redirect.Host == "" || (redirect.Scheme != "https" && !isLoopbackHost(redirect.Hostname())) {
		return fmt.Errorf("LICENSE_OIDC_REDIRECT_URL must be an https URL (http allowed only on loopback)")
	}
	for group, role := range c.GroupRoles {
		if NormalizeRole(string(role)) == "" {
			return fmt.Errorf("LICENSE_OIDC_GROUP_ROLES: unknown role %q for group %q", role, group)
		}
	}
	if c.JITEnabled {
		if len(c.JITDomains) == 0 && len(c.GroupRoles) == 0 {
			return fmt.Errorf("OIDC JIT enabled without LICENSE_OIDC_JIT_DOMAINS or group-role allowlist; refusing open provisioning")
		}
		if r := NormalizeRole(string(c.JITDefaultRole)); r == RoleSuperadmin || r == RoleAdmin || r == RoleBilling {
			return fmt.Errorf("LICENSE_OIDC_JIT_DEFAULT_ROLE must not be a privileged role")
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// LoadOIDCConfig reads LICENSE_OIDC_* env. Unconfigured = disabled.
func LoadOIDCConfig() (*OIDCConfig, error) {
	cfg := &OIDCConfig{
		Issuer:       strings.TrimRight(strings.TrimSpace(os.Getenv("LICENSE_OIDC_ISSUER")), "/"),
		ClientID:     strings.TrimSpace(os.Getenv("LICENSE_OIDC_CLIENT_ID")),
		ClientSecret: os.Getenv("LICENSE_OIDC_CLIENT_SECRET"),
		RedirectURL:  strings.TrimSpace(os.Getenv("LICENSE_OIDC_REDIRECT_URL")),
		GroupsClaim:  strings.TrimSpace(os.Getenv("LICENSE_OIDC_GROUPS_CLAIM")),
		GroupRoles:   map[string]Role{},
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	if scopes := strings.TrimSpace(os.Getenv("LICENSE_OIDC_SCOPES")); scopes != "" {
		cfg.Scopes = strings.Fields(strings.ReplaceAll(scopes, ",", " "))
	} else {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	for _, pair := range strings.Split(os.Getenv("LICENSE_OIDC_GROUP_ROLES"), ",") {
		group, role, ok := strings.Cut(strings.TrimSpace(pair), ":")
		if !ok || strings.TrimSpace(group) == "" {
			continue
		}
		cfg.GroupRoles[strings.TrimSpace(group)] = NormalizeRole(role)
	}
	cfg.JITEnabled = envTruthy(os.Getenv("LICENSE_OIDC_JIT_ENABLED"))
	for _, d := range strings.Split(os.Getenv("LICENSE_OIDC_JIT_DOMAINS"), ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			cfg.JITDomains = append(cfg.JITDomains, d)
		}
	}
	cfg.JITDefaultRole = NormalizeRole(os.Getenv("LICENSE_OIDC_JIT_DEFAULT_ROLE"))
	if cfg.JITDefaultRole == "" {
		cfg.JITDefaultRole = RoleReadOnly
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// RoleForGroups returns the highest-privilege mapped role, or "" when
// no group is allowlisted. Privilege order is explicit; unmapped
// groups never contribute.
func (c *OIDCConfig) RoleForGroups(groups []string) Role {
	rank := map[Role]int{RoleReadOnly: 1, RoleSupport: 2, RoleBilling: 3, RoleAdmin: 4, RoleSuperadmin: 5}
	best := Role("")
	for _, group := range groups {
		if role, ok := c.GroupRoles[strings.TrimSpace(group)]; ok && rank[role] > rank[best] {
			best = role
		}
	}
	return best
}

// JITAllowed reports whether JIT provisioning may create an account
// for this identity (domain allowlist; group mapping checked by caller).
func (c *OIDCConfig) JITAllowed(email string, groups []string) bool {
	if !c.JITEnabled {
		return false
	}
	if len(c.JITDomains) > 0 {
		_, domain, ok := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
		if !ok {
			return false
		}
		allowed := false
		for _, d := range c.JITDomains {
			if domain == d {
				allowed = true
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

// --- PKCE + state/nonce ------------------------------------------------------

func randomToken(bytesLen int) (string, error) {
	raw := make([]byte, bytesLen)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// NewOIDCFlowSecrets returns state, nonce, PKCE verifier + S256 challenge.
func NewOIDCFlowSecrets() (state, nonce, verifier, challenge string, err error) {
	if state, err = randomToken(32); err != nil {
		return
	}
	if nonce, err = randomToken(32); err != nil {
		return
	}
	if verifier, err = randomToken(48); err != nil {
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return
}

// --- Discovery / JWKS --------------------------------------------------------

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
}

// OIDCClient performs discovery, code exchange and ID-token verification.
type OIDCClient struct {
	cfg *OIDCConfig

	mu        sync.Mutex
	discovery *oidcDiscovery
	keys      map[string]crypto.PublicKey
	keysAt    time.Time
}

// NewOIDCClient validates config; unconfigured returns (nil, nil) so
// callers can treat SSO as cleanly disabled.
func NewOIDCClient(cfg *OIDCConfig) (*OIDCClient, error) {
	if cfg == nil || !cfg.Configured() {
		if cfg != nil {
			if err := cfg.Validate(); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &OIDCClient{cfg: cfg, keys: map[string]crypto.PublicKey{}}, nil
}

// Config exposes the (secret-bearing) config to the owning service only.
func (c *OIDCClient) Config() *OIDCConfig { return c.cfg }

func (c *OIDCClient) now() time.Time {
	if c.cfg.Now != nil {
		return c.cfg.Now()
	}
	return time.Now()
}

func (c *OIDCClient) httpClient() *http.Client {
	if c.cfg.HTTPClient != nil {
		return c.cfg.HTTPClient
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // never follow redirects with secrets
		},
	}
}

func (c *OIDCClient) fetchJSON(ctx context.Context, rawURL string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OIDC fetch %s: status %d", rawURL, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(dst)
}

func (c *OIDCClient) discover(ctx context.Context) (*oidcDiscovery, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.discovery != nil {
		return c.discovery, nil
	}
	var doc oidcDiscovery
	wellKnown := strings.TrimRight(c.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	if err := c.fetchJSON(ctx, wellKnown, &doc); err != nil {
		return nil, err
	}
	if strings.TrimRight(doc.Issuer, "/") != strings.TrimRight(c.cfg.Issuer, "/") {
		return nil, fmt.Errorf("OIDC discovery issuer mismatch")
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return nil, fmt.Errorf("OIDC discovery document incomplete")
	}
	c.discovery = &doc
	return &doc, nil
}

// AuthorizationURL builds the redirect to the IdP.
func (c *OIDCClient) AuthorizationURL(ctx context.Context, state, nonce, challenge string) (string, error) {
	doc, err := c.discover(ctx)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURL)
	q.Set("scope", strings.Join(c.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	return doc.AuthorizationEndpoint + "?" + q.Encode(), nil
}

// EndSessionURL returns the IdP logout URL, or "" when unsupported.
func (c *OIDCClient) EndSessionURL(ctx context.Context, postLogoutRedirect string) string {
	doc, err := c.discover(ctx)
	if err != nil || doc.EndSessionEndpoint == "" {
		return ""
	}
	if postLogoutRedirect == "" {
		return doc.EndSessionEndpoint
	}
	return doc.EndSessionEndpoint + "?post_logout_redirect_uri=" + url.QueryEscape(postLogoutRedirect)
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (c *OIDCClient) refreshKeys(ctx context.Context) error {
	doc, err := c.discover(ctx)
	if err != nil {
		return err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := c.fetchJSON(ctx, doc.JWKSURI, &set); err != nil {
		return err
	}
	keys := map[string]crypto.PublicKey{}
	for _, key := range set.Keys {
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		pub, err := parseJWK(key)
		if err != nil {
			continue // one bad key must not DoS the rest; unknown kid still rejects
		}
		keys[key.Kid] = pub
	}
	if len(keys) == 0 {
		return fmt.Errorf("OIDC JWKS contained no usable signing keys")
	}
	c.mu.Lock()
	c.keys = keys
	c.keysAt = c.now()
	c.mu.Unlock()
	return nil
}

func parseJWK(key jwk) (crypto.PublicKey, error) {
	decode := func(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
	switch key.Kty {
	case "RSA":
		nBytes, err := decode(key.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := decode(key.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
			return nil, fmt.Errorf("invalid RSA exponent")
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 | int(b)
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < 2048 || e < 3 {
			return nil, fmt.Errorf("RSA key too small")
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	case "EC":
		var curve elliptic.Curve
		switch key.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, fmt.Errorf("unsupported EC curve %q", key.Crv)
		}
		xBytes, err := decode(key.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := decode(key.Y)
		if err != nil {
			return nil, err
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xBytes), Y: new(big.Int).SetBytes(yBytes)}
		if !curve.IsOnCurve(pub.X, pub.Y) {
			return nil, fmt.Errorf("EC point not on curve")
		}
		return pub, nil
	case "OKP":
		if key.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", key.Crv)
		}
		xBytes, err := decode(key.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 key")
		}
		return ed25519.PublicKey(xBytes), nil
	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", key.Kty)
	}
}

func (c *OIDCClient) keyFor(ctx context.Context, kid string) (crypto.PublicKey, error) {
	c.mu.Lock()
	key, ok := c.keys[kid]
	stale := c.now().Sub(c.keysAt) > time.Hour
	c.mu.Unlock()
	if ok && !stale {
		return key, nil
	}
	// Unknown kid or stale cache: one refresh (key rotation), then decide.
	if err := c.refreshKeys(ctx); err != nil {
		if ok {
			return key, nil
		}
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key, ok = c.keys[kid]
	if !ok {
		return nil, fmt.Errorf("OIDC signing key %q not found in JWKS", kid)
	}
	return key, nil
}

// --- ID token ----------------------------------------------------------------

// OIDCClaims are the verified ID-token claims we act on.
type OIDCClaims struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Groups        []string
	Nonce         string
	ExpiresAt     time.Time
	IssuedAt      time.Time
	Raw           map[string]any
}

// ExchangeCode swaps the authorization code (with PKCE verifier) for
// tokens and verifies the ID token against expectedNonce.
func (c *OIDCClient) ExchangeCode(ctx context.Context, code, verifier, expectedNonce string) (*OIDCClaims, error) {
	doc, err := c.discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.cfg.RedirectURL)
	form.Set("code_verifier", verifier)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.cfg.ClientSecret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC token exchange failed: status %d", resp.StatusCode)
	}
	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokenResp); err != nil {
		return nil, err
	}
	if tokenResp.IDToken == "" {
		return nil, fmt.Errorf("OIDC token response missing id_token")
	}
	return c.VerifyIDToken(ctx, tokenResp.IDToken, expectedNonce)
}

// VerifyIDToken verifies signature + iss/aud/exp/iat/nonce. Exported
// for tests and for integrators with alternate transports.
func (c *OIDCClient) VerifyIDToken(ctx context.Context, rawToken, expectedNonce string) (*OIDCClaims, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed ID token")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("malformed ID token header")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return nil, fmt.Errorf("malformed ID token header")
	}
	if header.Kid == "" {
		return nil, fmt.Errorf("ID token missing kid")
	}
	key, err := c.keyFor(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("malformed ID token signature")
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWSSignature(header.Alg, key, signingInput, signature); err != nil {
		return nil, err
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("malformed ID token payload")
	}
	var raw map[string]any
	if err := json.Unmarshal(payloadRaw, &raw); err != nil {
		return nil, fmt.Errorf("malformed ID token payload")
	}
	claims := &OIDCClaims{Raw: raw}
	claims.Issuer, _ = raw["iss"].(string)
	claims.Subject, _ = raw["sub"].(string)
	claims.Email, _ = raw["email"].(string)
	claims.EmailVerified, _ = raw["email_verified"].(bool)
	claims.Name, _ = raw["name"].(string)
	claims.Nonce, _ = raw["nonce"].(string)
	if claims.Issuer == "" || strings.TrimRight(claims.Issuer, "/") != strings.TrimRight(c.cfg.Issuer, "/") {
		return nil, fmt.Errorf("ID token issuer mismatch")
	}
	if claims.Subject == "" {
		return nil, fmt.Errorf("ID token missing subject")
	}
	if !audienceMatches(raw["aud"], c.cfg.ClientID) {
		return nil, fmt.Errorf("ID token audience mismatch")
	}
	now := c.now()
	exp, ok := numericClaim(raw["exp"])
	if !ok {
		return nil, fmt.Errorf("ID token missing exp")
	}
	claims.ExpiresAt = time.Unix(exp, 0)
	if now.After(claims.ExpiresAt.Add(60 * time.Second)) {
		return nil, fmt.Errorf("ID token expired")
	}
	if iat, ok := numericClaim(raw["iat"]); ok {
		claims.IssuedAt = time.Unix(iat, 0)
		if claims.IssuedAt.After(now.Add(60 * time.Second)) {
			return nil, fmt.Errorf("ID token issued in the future")
		}
	}
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return nil, fmt.Errorf("ID token nonce mismatch")
	}
	claims.Groups = stringListClaim(raw[c.cfg.GroupsClaim])
	return claims, nil
}

func audienceMatches(aud any, clientID string) bool {
	switch v := aud.(type) {
	case string:
		return v == clientID
	case []any:
		for _, entry := range v {
			if s, ok := entry.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

func numericClaim(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case json.Number:
		parsed, err := n.Int64()
		return parsed, err == nil
	case string:
		parsed, err := strconv.ParseInt(n, 10, 64)
		return parsed, err == nil
	}
	return 0, false
}

func stringListClaim(v any) []string {
	switch list := v.(type) {
	case string:
		return strings.Fields(strings.ReplaceAll(list, ",", " "))
	case []any:
		out := []string{}
		for _, entry := range list {
			if s, ok := entry.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func verifyJWSSignature(alg string, key crypto.PublicKey, signingInput, signature []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("ID token alg %s requires RSA key", alg)
		}
		hashAlg, digest := jwsDigest(alg, signingInput)
		return rsa.VerifyPKCS1v15(pub, hashAlg, digest, signature)
	case "ES256", "ES384":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("ID token alg %s requires EC key", alg)
		}
		_, digest := jwsDigest(alg, signingInput)
		size := (pub.Curve.Params().BitSize + 7) / 8
		if len(signature) != 2*size {
			return fmt.Errorf("invalid ECDSA signature length")
		}
		r := new(big.Int).SetBytes(signature[:size])
		s := new(big.Int).SetBytes(signature[size:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return fmt.Errorf("ID token signature invalid")
		}
		return nil
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("ID token alg EdDSA requires Ed25519 key")
		}
		if !ed25519.Verify(pub, signingInput, signature) {
			return fmt.Errorf("ID token signature invalid")
		}
		return nil
	default:
		// Includes "none" and HMAC algs: never accepted for ID tokens.
		return fmt.Errorf("unsupported ID token alg %q", alg)
	}
}

func jwsDigest(alg string, input []byte) (crypto.Hash, []byte) {
	switch alg {
	case "RS384", "ES384":
		sum := sha512.Sum384(input)
		return crypto.SHA384, sum[:]
	case "RS512":
		sum := sha512.Sum512(input)
		return crypto.SHA512, sum[:]
	default:
		sum := sha256.Sum256(input)
		return crypto.SHA256, sum[:]
	}
}
