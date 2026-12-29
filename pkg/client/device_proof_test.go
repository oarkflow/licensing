package client

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	licensingcore "github.com/oarkflow/licensing/pkg/licensing"
	"github.com/zalando/go-keyring"
)

func proofTestClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg.TrustedSigningPublicKeysPEM = []string{string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	if cfg.ConfigDir == "" {
		cfg.ConfigDir = t.TempDir()
	}
	lc, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return lc
}

// The exported builder must sign coupon-purpose proofs for every
// provider, not just software files (licensing-go previously read the
// software key directly and failed closed for TPM/keyring identities).
func TestBuildDeviceProofExportedSoftwareAndKeyring(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"software", Config{DeviceKeyProvider: "software"}},
		{"os-keyring", Config{DeviceKeyProvider: "os", AppName: "ProofTest", ProductID: "prod-1", DeviceKeyName: "proof-test-key"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "os-keyring" {
				keyring.MockInit()
			}
			lc := proofTestClient(t, tc.cfg)
			fingerprint, err := lc.GetDeviceFingerprint()
			if err != nil {
				t.Fatalf("fingerprint: %v", err)
			}
			proof, err := lc.BuildDeviceProof(context.Background(), DeviceProofRequest{
				Purpose: "coupon", ChallengeID: "ch-1", Nonce: "nonce-1",
				LicenseKey: "ABCD-EFGH", ClientID: "client-1",
				Email: "a@example.com", ProductID: "prod-1",
				Fingerprint: fingerprint,
			})
			if err != nil {
				t.Fatalf("BuildDeviceProof: %v", err)
			}
			if proof.Purpose != "coupon" || proof.Fingerprint != fingerprint {
				t.Fatalf("unexpected proof %+v", proof)
			}
			pub, err := licensingcore.DecodeDeviceProofBytes(proof.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := licensingcore.VerifyDeviceProofSignature(proof, licensingcore.DeviceProofPayload{
				Purpose: "coupon", ChallengeID: "ch-1", Nonce: "nonce-1",
				LicenseKey: "ABCD-EFGH", ClientID: "client-1",
				Email: "a@example.com", ProductID: "prod-1",
				Fingerprint: fingerprint, PublicKey: pub,
			}); err != nil {
				t.Fatalf("proof does not verify: %v", err)
			}
			// Fingerprint mismatch must fail closed, never sign for
			// a different device.
			if _, err := lc.BuildDeviceProof(context.Background(), DeviceProofRequest{
				Purpose: "coupon", ChallengeID: "ch-2", Nonce: "nonce-2",
				Fingerprint: "fp:v2:ed25519:" + strings.Repeat("ab", 32),
			}); err == nil {
				t.Fatal("fingerprint mismatch proof must be refused")
			}
			if _, err := lc.BuildDeviceProof(context.Background(), DeviceProofRequest{Purpose: "coupon"}); err == nil {
				t.Fatal("missing challenge must be refused")
			}
		})
	}
}
