package client

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
	"github.com/oarkflow/licensing/pkg/utils"
)

type licenseResponseFactory struct {
	priv   *rsa.PrivateKey
	pub    *rsa.PublicKey
	serial uint64
}

func newLicenseResponseFactory(t *testing.T) *licenseResponseFactory {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate test key: %v", err)
	}
	return &licenseResponseFactory{priv: priv, pub: &priv.PublicKey, serial: uint64(time.Now().UnixNano())}
}

// buildArtifacts seals a v2 device envelope to the client's enrolled
// device key and signs it like the 0.2.0 server.
func (f *licenseResponseFactory) buildArtifacts(t *testing.T, cli *Client, licenseData *LicenseData) (*StoredLicense, *ActivationResponse, []byte) {
	t.Helper()
	provider, err := newDeviceKeyProvider(cli.config)
	if err != nil {
		t.Fatalf("device provider: %v", err)
	}
	defer closeDeviceKeyProvider(provider)
	fingerprint := deviceFingerprintFromProvider(provider)
	f.serial++
	serial := f.serial
	pubDER, err := x509.MarshalPKIXPublicKey(f.pub)
	if err != nil {
		t.Fatalf("failed to marshal pub: %v", err)
	}
	keyID := licensingcrypto.SigningKeyIDFromDER(pubDER)
	payloadData := *licenseData
	payloadData.EnvelopeSerial = serial
	payloadData.SigningKeyID = keyID
	payloadData.PayloadIssuedAt = time.Now().UTC()
	licenseJSON, err := json.Marshal(&payloadData)
	if err != nil {
		t.Fatalf("failed to marshal license data: %v", err)
	}
	sessionKey := make([]byte, 32)
	if _, err := rand.Read(sessionKey); err != nil {
		t.Fatalf("failed to read session key: %v", err)
	}
	plaintext := append(append([]byte(nil), sessionKey...), licenseJSON...)
	envelope, envelopeRaw, err := licensingcrypto.SealToDevice(provider.PublicKeyAlgorithm(), provider.PublicKeyBytes(), keyID, fingerprint, serial, plaintext)
	if err != nil {
		t.Fatalf("seal envelope: %v", err)
	}
	digest := licensingcrypto.LicenseEnvelopeDigest(envelopeRaw, fingerprint)
	signature, err := rsa.SignPSS(rand.Reader, f.priv, crypto.SHA256, digest, nil)
	if err != nil {
		t.Fatalf("failed to sign: %v", err)
	}
	stored := &StoredLicense{
		Version:           2,
		Envelope:          envelopeRaw,
		SigningKeyID:      keyID,
		Serial:            serial,
		Signature:         signature,
		PublicKey:         pubDER,
		DeviceFingerprint: fingerprint,
		ExpiresAt:         licenseData.ExpiresAt,
	}
	resp := &ActivationResponse{
		Success:          true,
		Message:          "verified",
		EncryptedLicense: hex.EncodeToString(envelopeRaw),
		Nonce:            envelope.Nonce,
		Signature:        hex.EncodeToString(signature),
		PublicKey:        string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
		ExpiresAt:        licenseData.ExpiresAt,
	}
	return stored, resp, sessionKey
}

func TestVerifyRecoversMissingChecksumViaServer(t *testing.T) {
	t.Parallel()

	factory := newLicenseResponseFactory(t)
	pubDER, err := x509.MarshalPKIXPublicKey(factory.pub)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{ConfigDir: t.TempDir(), LicenseFile: "license.dat", TrustedSigningPublicKeysPEM: []string{string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))}}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}
	licenseData := &LicenseData{
		ID:                "lic-123",
		ClientID:          "client-123",
		SubjectClientID:   "client-123",
		Email:             "user@example.com",
		Relationship:      "direct",
		LicenseKey:        "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ12-3456",
		IssuedAt:          time.Now().Add(-time.Hour),
		ExpiresAt:         time.Now().Add(12 * time.Hour),
		CheckMode:         "custom",
		CheckIntervalSecs: 86400,
		LastCheckAt:       time.Now(),
		NextCheckAt:       time.Now().Add(24 * time.Hour),
	}
	stored, serverResp, sessionKey := factory.buildArtifacts(t, client, licenseData)
	licenseJSON, err := json.Marshal(stored)
	if err != nil {
		t.Fatalf("failed to marshal stored license: %v", err)
	}
	if err := os.WriteFile(client.licensePath, licenseJSON, 0o600); err != nil {
		t.Fatalf("failed to seed license file: %v", err)
	}
	_ = os.Remove(client.checksumPath)

	secureResponse := func() []byte {
		payload, err := json.Marshal(serverResp)
		if err != nil {
			t.Fatalf("failed to marshal server resp: %v", err)
		}
		envelope, err := utils.EncryptEnvelope(sessionKey, payload)
		if err != nil {
			t.Fatalf("failed to encrypt server resp: %v", err)
		}
		buf, err := json.Marshal(envelope)
		if err != nil {
			t.Fatalf("failed to marshal envelope: %v", err)
		}
		return buf
	}()

	verifyCalled := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/device/challenge" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(DeviceChallengeResponse{
				ChallengeID: "test-challenge",
				Nonce:       "test-nonce",
				Purpose:     "verify",
				ExpiresAt:   time.Now().Add(5 * time.Minute),
			})
			return
		}
		if r.URL.Path != "/api/verify" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("failed to read request: %v", err)
		}
		var env utils.SecureEnvelope
		if err := json.Unmarshal(body, &env); err != nil {
			t.Fatalf("failed to parse secure request: %v", err)
		}
		if _, err := utils.DecryptEnvelope(sessionKey, &env); err != nil {
			t.Fatalf("failed to decrypt request: %v", err)
		}
		select {
		case verifyCalled <- struct{}{}:
		default:
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(headerSecureFlag, "1")
		_, _ = w.Write(secureResponse)
	}))
	defer server.Close()

	client.config.ServerURL = server.URL
	client.httpClient = server.Client()

	license, err := client.Verify()
	if err != nil {
		t.Fatalf("verify returned error: %v", err)
	}
	if license.ID != licenseData.ID {
		t.Fatalf("unexpected license id: %s", license.ID)
	}
	if _, err := os.Stat(client.checksumPath); err != nil {
		t.Fatalf("checksum file missing after recovery: %v", err)
	}
	select {
	case <-verifyCalled:
	default:
		t.Fatal("verify endpoint was not called")
	}
}
