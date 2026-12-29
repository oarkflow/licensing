package licensing

// Offline Ed25519 signing providers (0.2.0).
//
// Key material is validated at load: a 32-byte seed is expanded to the
// full private key, a 64-byte key must have a public half matching its
// seed, and anything else is an error. Previously seed-only keys
// reached ed25519.Sign and panicked mid-request.
//
// Storage-held private keys may be envelope-encrypted under the
// operator master key (see WrapOfflineSigningPrivateKey); providers
// unwrap transparently. Plaintext stored keys still work for migration
// but should be re-wrapped. Keys listed in
// LICENSE_SERVER_REVOKED_OFFLINE_KEY_IDS are refused for signing.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

// OfflineSigningProvider signs offline bundles/manifests and exposes
// public keys.
type OfflineSigningProvider interface {
	ActiveKeyID() (string, error)
	PublicKey(keyID string) ([]byte, error)
	Sign(keyID string, payload []byte) ([]byte, error)
	ListKeyIDs() ([]string, error)
	Close() error
}

// normalizeEd25519PrivateKey validates key material and returns the
// full 64-byte private key. Seed-only (32-byte) keys are expanded.
func normalizeEd25519PrivateKey(key []byte) ([]byte, error) {
	switch len(key) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(key), nil
	case ed25519.PrivateKeySize:
		derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
		if !bytes.Equal(derived[ed25519.SeedSize:], key[ed25519.SeedSize:]) {
			return nil, fmt.Errorf("ed25519 private key public half does not match seed")
		}
		return append([]byte(nil), key...), nil
	default:
		return nil, fmt.Errorf("invalid ed25519 private key length %d (want %d-byte seed or %d-byte key)",
			len(key), ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}

func offlineKeyRevoked(keyID string) bool {
	for _, id := range strings.Split(os.Getenv(RevokedSigningKeyIDsEnv), ",") {
		if strings.TrimSpace(id) == keyID && keyID != "" {
			return true
		}
	}
	return false
}

// BuildOfflineSigningProviderFromEnv configures the provider based on
// environment variables. Modes: "storage" (default; keys in storage,
// envelope-encrypted when wrapped) and "env" (base64 keys in
// LICENSE_SERVER_OFFLINE_KEY_<KEYID> variables; suitable for secret
// managers injecting env, weaker than HSM/KMS).
func BuildOfflineSigningProviderFromEnv(storage Storage) (OfflineSigningProvider, error) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("LICENSE_SERVER_OFFLINE_KEY_PROVIDER")))
	switch mode {
	case "", "storage":
		if storage == nil {
			return nil, fmt.Errorf("storage required for storage-based offline provider")
		}
		return &storageOfflineProvider{storage: storage}, nil
	case "env":
		keys := map[string][]byte{}
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "LICENSE_SERVER_OFFLINE_KEY_") {
				continue
			}
			parts := strings.SplitN(kv, "=", 2)
			if len(parts) != 2 {
				continue
			}
			name := strings.TrimPrefix(parts[0], "LICENSE_SERVER_OFFLINE_KEY_")
			raw := strings.TrimSpace(parts[1])
			if raw == "" || name == "" || name == "PROVIDER" {
				continue
			}
			decoded, err := base64.StdEncoding.DecodeString(raw)
			if err != nil {
				return nil, fmt.Errorf("failed to decode env private key for %s: %w", name, err)
			}
			normalized, err := normalizeEd25519PrivateKey(decoded)
			if err != nil {
				return nil, fmt.Errorf("invalid env private key for %s: %w", name, err)
			}
			keys[name] = normalized
		}
		active := strings.TrimSpace(os.Getenv("LICENSE_SERVER_OFFLINE_ACTIVE_KEY_ID"))
		if len(keys) == 0 {
			return nil, fmt.Errorf("no offline private keys found in environment")
		}
		return newEnvOfflineProvider(keys, active)
	default:
		return nil, fmt.Errorf("unsupported offline key provider %q", mode)
	}
}

// storageOfflineProvider reads keys from Storage. Private keys may be
// envelope-encrypted (WrapOfflineSigningPrivateKey).
type storageOfflineProvider struct {
	storage Storage
}

func (s *storageOfflineProvider) ActiveKeyID() (string, error) {
	key, err := s.storage.GetActiveSigningKey(context.Background())
	if err != nil {
		return "", err
	}
	if key == nil || key.ID == "" {
		return "", fmt.Errorf("no active offline signing key")
	}
	if offlineKeyRevoked(key.ID) {
		return "", fmt.Errorf("active offline signing key %q is revoked", key.ID)
	}
	return key.ID, nil
}

func (s *storageOfflineProvider) PublicKey(keyID string) ([]byte, error) {
	key, err := s.storage.GetSigningKey(context.Background(), keyID)
	if err != nil {
		return nil, err
	}
	if key == nil || len(key.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("signing key %q has no valid public key", keyID)
	}
	return append([]byte(nil), key.PublicKey...), nil
}

func (s *storageOfflineProvider) Sign(keyID string, payload []byte) ([]byte, error) {
	if offlineKeyRevoked(keyID) {
		return nil, fmt.Errorf("offline signing key %q is revoked", keyID)
	}
	key, err := s.storage.GetSigningKey(context.Background(), keyID)
	if err != nil {
		return nil, err
	}
	if key == nil || len(key.PrivateKey) == 0 {
		return nil, fmt.Errorf("private key not present in storage for key %s", keyID)
	}
	privateKey, err := unwrapOfflineSigningPrivateKey(keyID, key.PrivateKey)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(ed25519.PrivateKey(privateKey), payload), nil
}

func (s *storageOfflineProvider) ListKeyIDs() ([]string, error) {
	keys, err := s.storage.ListSigningKeys(context.Background())
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, k.ID)
	}
	sort.Strings(ids)
	return ids, nil
}

func (s *storageOfflineProvider) Close() error { return nil }

// envOfflineProvider holds validated keys from the environment.
type envOfflineProvider struct {
	mu      sync.RWMutex
	keys    map[string][]byte // id -> full ed25519 private key
	publics map[string][]byte
	active  string
}

func newEnvOfflineProvider(keys map[string][]byte, active string) (*envOfflineProvider, error) {
	p := &envOfflineProvider{
		keys:    make(map[string][]byte, len(keys)),
		publics: make(map[string][]byte, len(keys)),
		active:  strings.TrimSpace(active),
	}
	for id, priv := range keys {
		normalized, err := normalizeEd25519PrivateKey(priv)
		if err != nil {
			return nil, fmt.Errorf("invalid offline private key for %s: %w", id, err)
		}
		p.keys[id] = normalized
		p.publics[id] = append([]byte(nil), normalized[ed25519.SeedSize:]...)
	}
	if p.active == "" {
		// Deterministic choice instead of map-iteration randomness.
		ids := make([]string, 0, len(p.keys))
		for id := range p.keys {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		if len(ids) > 0 {
			p.active = ids[0]
		}
	}
	if p.active != "" {
		if _, ok := p.keys[p.active]; !ok {
			return nil, fmt.Errorf("active offline key %q not found in environment keys", p.active)
		}
	}
	return p, nil
}

func (p *envOfflineProvider) ActiveKeyID() (string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.active == "" {
		return "", errors.New("no active offline key")
	}
	if offlineKeyRevoked(p.active) {
		return "", fmt.Errorf("active offline signing key %q is revoked", p.active)
	}
	return p.active, nil
}

func (p *envOfflineProvider) PublicKey(keyID string) ([]byte, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	pub, ok := p.publics[keyID]
	if !ok {
		return nil, fmt.Errorf("public key not found: %s", keyID)
	}
	return append([]byte(nil), pub...), nil
}

func (p *envOfflineProvider) Sign(keyID string, payload []byte) ([]byte, error) {
	if offlineKeyRevoked(keyID) {
		return nil, fmt.Errorf("offline signing key %q is revoked", keyID)
	}
	p.mu.RLock()
	priv, ok := p.keys[keyID]
	p.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("private key not found: %s", keyID)
	}
	normalized, err := normalizeEd25519PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(ed25519.PrivateKey(normalized), payload), nil
}

func (p *envOfflineProvider) ListKeyIDs() ([]string, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ids := make([]string, 0, len(p.keys))
	for id := range p.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func (p *envOfflineProvider) Close() error { return nil }
