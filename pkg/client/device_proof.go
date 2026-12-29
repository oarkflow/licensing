package client

import (
	"context"
	"fmt"
	"strings"

	licensingcore "github.com/oarkflow/licensing/pkg/licensing"
)

// DeviceProofRequest identifies the operation a device proof authorizes.
// ChallengeID/Nonce come from a fresh single-use server challenge
// (RequestDeviceChallenge); the remaining fields are bound into the
// signed canonical payload and must match the enclosing request exactly
// as the server reconstructs it.
type DeviceProofRequest struct {
	Purpose     string // e.g. "activate", "verify", "trial", "coupon", "appvault"
	ChallengeID string
	Nonce       string
	LicenseKey  string
	ClientID    string
	Email       string
	ProductID   string
	// Fingerprint, when set, must equal the enrolled device key's
	// fingerprint or the build fails closed. When empty it is derived
	// from the device key.
	Fingerprint string
}

// RequestDeviceChallenge fetches a fresh single-use challenge for a
// purpose. Exported so SDK wrappers (licensing-go coupon/AppVault
// flows) share the core client's transport instead of reimplementing it.
func (lc *Client) RequestDeviceChallenge(ctx context.Context, purpose string) (*DeviceChallengeResponse, error) {
	if strings.TrimSpace(purpose) == "" {
		return nil, fmt.Errorf("device proof purpose is required")
	}
	return lc.requestDeviceChallenge(ctx, purpose)
}

// BuildDeviceProof signs a device proof with the enrolled device key —
// TPM, OS keyring, or software file, whichever provider is configured.
// This is the exported builder SDK wrappers must use for purposes the
// core client does not drive itself (coupon, AppVault): the private
// key never leaves its provider, so TPM/keyring identities work here
// exactly as they do for activation.
//
// Hardware note: the TPM path is implemented against the same signing
// interface as activation but has not been hardware-tested in CI; if
// the provider cannot sign, this fails closed with its error rather
// than emitting an unsigned or software-substituted proof.
func (lc *Client) BuildDeviceProof(ctx context.Context, req DeviceProofRequest) (*licensingcore.DeviceProof, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(req.Purpose) == "" || strings.TrimSpace(req.ChallengeID) == "" || strings.TrimSpace(req.Nonce) == "" {
		return nil, fmt.Errorf("device proof purpose, challenge_id and nonce are required")
	}
	provider, err := newDeviceKeyProvider(lc.config)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare device key: %w", err)
	}
	defer closeDeviceKeyProvider(provider)
	fingerprint := deviceFingerprintFromProvider(provider)
	if want := strings.TrimSpace(req.Fingerprint); want != "" && want != fingerprint {
		return nil, fmt.Errorf("device key fingerprint %s does not match requested fingerprint %s; refusing to sign for a different device", fingerprint, want)
	}
	challenge := &DeviceChallengeResponse{
		ChallengeID: req.ChallengeID,
		Nonce:       req.Nonce,
		Purpose:     req.Purpose,
	}
	return buildDeviceProof(ctx, provider, challenge, req.Purpose, ActivationRequest{
		Email:             req.Email,
		ClientID:          req.ClientID,
		LicenseKey:        req.LicenseKey,
		DeviceFingerprint: fingerprint,
		ProductID:         req.ProductID,
	})
}

// FetchAndBuildDeviceProof requests a fresh challenge for the purpose
// and immediately signs it. Convenience wrapper for one-shot flows.
func (lc *Client) FetchAndBuildDeviceProof(ctx context.Context, req DeviceProofRequest) (*licensingcore.DeviceProof, error) {
	challenge, err := lc.RequestDeviceChallenge(ctx, req.Purpose)
	if err != nil {
		return nil, err
	}
	req.ChallengeID = challenge.ChallengeID
	req.Nonce = challenge.Nonce
	return lc.BuildDeviceProof(ctx, req)
}
