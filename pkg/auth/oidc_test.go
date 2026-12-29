package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testIdP is a local OIDC provider: discovery + JWKS + token endpoint.
type testIdP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	claims map[string]any
}

func newTestIdP(t *testing.T) *testIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &testIdP{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 idp.server.URL,
			"authorization_endpoint": idp.server.URL + "/authorize",
			"token_endpoint":         idp.server.URL + "/token",
			"jwks_uri":               idp.server.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := key.Public().(*rsa.PublicKey)
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "kid": "test-key-1", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token":     idp.sign(t, idp.claims, key),
			"access_token": "unused",
			"token_type":   "Bearer",
		})
	})
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	idp.claims = idp.defaultClaims()
	return idp
}

func (idp *testIdP) defaultClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": idp.server.URL, "sub": "user-123", "aud": "licensing-client",
		"email": "admin@example.com", "email_verified": true,
		"nonce": "test-nonce", "groups": []string{"licensing-admins"},
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
	}
}

func (idp *testIdP) sign(t *testing.T, claims map[string]any, key *rsa.PrivateKey) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "test-key-1", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func (idp *testIdP) client(t *testing.T) *OIDCClient {
	t.Helper()
	client, err := NewOIDCClient(&OIDCConfig{
		Issuer: idp.server.URL, ClientID: "licensing-client",
		ClientSecret: "secret", RedirectURL: "http://localhost:6601/api/auth/oidc/callback",
		Scopes: []string{"openid", "email"}, GroupsClaim: "groups",
		GroupRoles: map[string]Role{"licensing-admins": RoleAdmin, "licensing-super": RoleSuperadmin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestOIDCExchangeAndVerify(t *testing.T) {
	idp := newTestIdP(t)
	client := idp.client(t)
	claims, err := client.ExchangeCode(context.Background(), "code-1", "verifier-1", "test-nonce")
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-123" || claims.Email != "admin@example.com" {
		t.Fatalf("claims: %+v", claims)
	}
	if role := client.Config().RoleForGroups(claims.Groups); role != RoleAdmin {
		t.Fatalf("group role: %s", role)
	}
	if role := client.Config().RoleForGroups([]string{"unmapped", "licensing-super"}); role != RoleSuperadmin {
		t.Fatalf("highest mapped role: %s", role)
	}
	if role := client.Config().RoleForGroups([]string{"unmapped"}); role != "" {
		t.Fatalf("unmapped groups must grant nothing, got %s", role)
	}
}

func TestOIDCForgedAndInvalidTokensRejected(t *testing.T) {
	idp := newTestIdP(t)
	client := idp.client(t)
	ctx := context.Background()

	// Forged: signed by a different key under the same kid.
	attackerKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged := idp.sign(t, idp.defaultClaims(), attackerKey)
	if _, err := client.VerifyIDToken(ctx, forged, "test-nonce"); err == nil {
		t.Fatal("forged token must be rejected")
	}
	cases := map[string]func(map[string]any){
		"wrong aud":   func(c map[string]any) { c["aud"] = "other-client" },
		"wrong iss":   func(c map[string]any) { c["iss"] = "https://evil.example.com" },
		"wrong nonce": func(c map[string]any) { c["nonce"] = "attacker-nonce" },
		"expired":     func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"missing sub": func(c map[string]any) { delete(c, "sub") },
	}
	for name, mutate := range cases {
		claims := idp.defaultClaims()
		mutate(claims)
		token := idp.sign(t, claims, idp.key)
		if _, err := client.VerifyIDToken(ctx, token, "test-nonce"); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
	// alg=none style token.
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"test-key-1"}`))
	payload, _ := json.Marshal(idp.defaultClaims())
	noneToken := noneHeader + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
	if _, err := client.VerifyIDToken(ctx, noneToken, "test-nonce"); err == nil {
		t.Fatal("alg none must be rejected")
	}
}

func TestOIDCConfigFailClosed(t *testing.T) {
	if client, err := NewOIDCClient(&OIDCConfig{}); client != nil || err != nil {
		t.Fatalf("unconfigured must disable cleanly: %v %v", client, err)
	}
	partial := &OIDCConfig{Issuer: "https://idp.example.com", ClientID: "x"}
	if _, err := NewOIDCClient(partial); err == nil {
		t.Fatal("partial config must error")
	}
	jitOpen := &OIDCConfig{
		Issuer: "https://idp.example.com", ClientID: "x", ClientSecret: "y",
		RedirectURL: "https://app.example.com/cb", JITEnabled: true,
	}
	if err := jitOpen.Validate(); err == nil || !strings.Contains(err.Error(), "JIT") {
		t.Fatalf("open JIT must be refused: %v", err)
	}
}
