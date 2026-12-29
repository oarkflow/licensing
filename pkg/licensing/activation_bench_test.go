package licensing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"testing"
	"time"
)

// BenchmarkActivateVerifyExistingDevice measures manager-level
// activate (existing device, seat touch) + verify with full Ed25519
// device proof, in-memory storage. Shared-VM numbers: relative only.
//
//	go test ./pkg/licensing/ -run XXX -bench BenchmarkActivateVerify -benchmem
func BenchmarkActivateVerifyExistingDevice(b *testing.B) {
	b.Setenv("HOME", b.TempDir())
	lm, err := NewLicenseManager(NewInMemoryStorage())
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	client, err := lm.CreateClient(ctx, "bench@example.com")
	if err != nil {
		b.Fatal(err)
	}
	license, err := lm.GenerateLicense(ctx, client.ID, 24*time.Hour, 5, "pro", LicenseCheckModeEachRun, 0)
	if err != nil {
		b.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	fp := testEd25519Fingerprint(priv)
	mkReq := func(purpose string, i int) *ActivationRequest {
		req := &ActivationRequest{
			Email: client.Email, ClientID: client.ID,
			LicenseKey: license.LicenseKey, DeviceFingerprint: fp,
		}
		pub := priv.Public().(ed25519.PublicKey)
		challenge := &DeviceChallenge{ID: fmt.Sprintf("ch-%d", i), Nonce: fmt.Sprintf("nonce-%d", i)}
		payload := DeviceProofPayload{
			Purpose: purpose, ChallengeID: challenge.ID, Nonce: challenge.Nonce,
			LicenseKey: req.LicenseKey, ClientID: req.ClientID, Email: req.Email,
			Fingerprint: fp, PublicKey: pub,
		}
		sig := ed25519.Sign(priv, CanonicalDeviceProofPayload(payload))
		req.DeviceProof = &DeviceProof{
			Version: DeviceProofVersionV2, Purpose: purpose,
			ChallengeID: challenge.ID, Nonce: challenge.Nonce, Fingerprint: fp,
			KeyID: DeviceProofPublicKeyID(pub), KeyProvider: "software-test",
			PublicKeyAlgorithm: DeviceProofAlgorithmEd25519,
			PublicKey:          EncodeDeviceProofBytes(pub),
			Signature:          EncodeDeviceProofBytes(sig),
			Attestation:        map[string]string{"type": "software", "status": "test"},
		}
		return req
	}
	if resp, err := lm.ActivateLicense(ctx, mkReq(DeviceProofPurposeActivate, -1)); err != nil || !resp.Success {
		b.Fatalf("seed activation: resp=%+v err=%v", resp, err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := lm.VerifyLicense(ctx, mkReq(DeviceProofPurposeVerify, i))
		if err != nil || !resp.Success {
			b.Fatalf("verify: resp=%+v err=%v", resp, err)
		}
	}
}
