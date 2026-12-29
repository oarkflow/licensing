package licensing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

// resolveLicenseIdentity binds a request to the license owner or a
// pre-authorized identity. It never creates clients and never attaches
// new identities: before 0.2.0 activation auto-attached any email the
// caller supplied, letting a leaked license key enroll arbitrary
// identities. Delegated users must be authorized by an admin first
// (attachAuthorizedIdentity). needsAttach is retained for signature
// compatibility and is always false. allowCreate is ignored.
func (lm *LicenseManager) resolveLicenseIdentity(license *License, req *ActivationRequest, allowCreate bool) (*LicenseIdentity, bool, error) {
	_ = allowCreate
	if license == nil || req == nil {
		return nil, false, fmt.Errorf("license and request are required")
	}
	email := normalizeEmail(req.Email)
	clientID := strings.TrimSpace(req.ClientID)
	if clientID == "" {
		return nil, false, fmt.Errorf("client_id is required")
	}
	ownerEmail := normalizeEmail(license.Email)
	if email == "" || email == ownerEmail {
		if clientID != license.ClientID {
			return nil, false, fmt.Errorf("client_id does not match license owner")
		}
		return &LicenseIdentity{Email: license.Email, ClientID: license.ClientID, ProviderClientID: license.ClientID}, false, nil
	}
	for _, user := range license.AuthorizedUsers {
		if user == nil || normalizeEmail(user.Email) != email {
			continue
		}
		if user.ClientID != "" && clientID != user.ClientID && clientID != license.ClientID {
			return nil, false, fmt.Errorf("client_id does not match authorized identity")
		}
		identity := *user
		if identity.ClientID == "" {
			identity.ClientID = license.ClientID
		}
		if identity.ProviderClientID == "" {
			identity.ProviderClientID = license.ClientID
		}
		return &identity, false, nil
	}
	return nil, false, fmt.Errorf("identity is not authorized for this license")
}

// attachAuthorizedIdentity records a pre-authorized delegated identity
// (admin path). Activation itself never calls this.
func attachAuthorizedIdentity(license *License, identity *LicenseIdentity) {
	if license == nil || identity == nil || normalizeEmail(identity.Email) == "" {
		return
	}
	if license.AuthorizedUsers == nil {
		license.AuthorizedUsers = make(map[string]*LicenseIdentity)
	}
	copyIdentity := *identity
	if copyIdentity.GrantedAt.IsZero() {
		copyIdentity.GrantedAt = time.Now()
	}
	license.AuthorizedUsers[licenseIdentityKey(identity.Email)] = &copyIdentity
}

func (lm *LicenseManager) checkClientBanned(ctx context.Context, clientID string) error {
	if strings.TrimSpace(clientID) == "" {
		return fmt.Errorf("license has no client")
	}
	client, err := lm.storage.GetClient(ctx, clientID)
	if err != nil {
		return fmt.Errorf("license client not found")
	}
	if client.Status == ClientStatusBanned {
		return fmt.Errorf("client is banned")
	}
	return nil
}

// issueEncryptedLicenseResponse seals the license payload to the
// device's enrolled proof key (ephemeral X25519 for Ed25519 devices,
// RSA-OAEP key wrap for RSA devices) and signs the exact envelope
// bytes with the server signing key. Nothing in the response is
// decryptable from the public fingerprint/nonce, unlike the pre-0.2.0
// format. The plaintext is sessionKey(32) || licenseJSON; the session
// key is freshly rotated per activation/verification and is the
// secure-transport key until the next rotation.
func (lm *LicenseManager) issueEncryptedLicenseResponse(license *License, identity *LicenseIdentity, device *LicenseDevice, sessionKey []byte) (*ActivationResponse, error) {
	if lm.signer == nil {
		return nil, fmt.Errorf("signing provider not configured")
	}
	if device == nil || len(device.DevicePublicKey) == 0 {
		return nil, fmt.Errorf("device proof public key required to seal license")
	}
	if len(sessionKey) != 32 {
		return nil, fmt.Errorf("session key must be 32 bytes")
	}
	keyID, err := lm.SigningKeyID()
	if err != nil || keyID == "" {
		return nil, fmt.Errorf("signing key id unavailable: %v", err)
	}
	if IsSigningKeyRevoked(keyID) {
		return nil, fmt.Errorf("signing key %s is revoked; rotate the signing key", keyID)
	}
	serial := lm.nextEnvelopeSerial()
	payload := lm.buildLicensePayload(license, identity, device, serial, keyID)
	licenseJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	plaintext := append(append([]byte(nil), sessionKey...), licenseJSON...)
	envelope, envelopeRaw, err := licensingcrypto.SealToDevice(device.PublicKeyAlgorithm, device.DevicePublicKey, keyID, device.Fingerprint, serial, plaintext)
	if err != nil {
		return nil, fmt.Errorf("failed to seal license to device: %w", err)
	}
	digest := licensingcrypto.LicenseEnvelopeDigest(envelopeRaw, device.Fingerprint)
	signature, err := lm.signer.Sign(digest[:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign license envelope: %w", err)
	}
	publicKeyPEM, err := lm.SigningPublicKeyPEM()
	if err != nil {
		return nil, err
	}
	return &ActivationResponse{
		Success:          true,
		Message:          "License activated successfully",
		EncryptedLicense: hex.EncodeToString(envelopeRaw),
		// Nonce is retained for wire shape only; the v2 envelope carries
		// its own nonce inside the signed bytes and clients must not
		// derive keys from this field.
		Nonce:     envelope.Nonce,
		Signature: hex.EncodeToString(signature),
		PublicKey: publicKeyPEM,
		ExpiresAt: license.ExpiresAt,
	}, nil
}

// buildLicensePayload builds the signed license document for one
// device. It deliberately contains only the requesting device — no
// other devices, IPs, user agents, or public keys — so one device
// cannot enumerate the license's other seats.
func (lm *LicenseManager) buildLicensePayload(license *License, identity *LicenseIdentity, device *LicenseDevice, serial uint64, signingKeyID string) map[string]interface{} {
	subjectClientID := license.ClientID
	email := license.Email
	if identity != nil {
		if identity.ClientID != "" {
			subjectClientID = identity.ClientID
		}
		if identity.Email != "" {
			email = identity.Email
		}
	}
	devices := map[string]interface{}{}
	if device != nil {
		devices[device.Fingerprint] = map[string]interface{}{
			"fingerprint":  device.Fingerprint,
			"status":       deviceStatusExact(device),
			"activated_at": device.ActivatedAt,
			"last_seen_at": device.LastSeenAt,
			"label":        device.Label,
		}
	}
	payload := map[string]interface{}{
		"id":                  license.ID,
		"client_id":           license.ClientID,
		"subject_client_id":   subjectClientID,
		"email":               email,
		"license_key":         license.LicenseKey,
		"product_id":          license.ProductID,
		"plan_id":             license.PlanID,
		"plan_slug":           license.PlanSlug,
		"is_trial":            license.IsTrial,
		"is_revoked":          license.IsRevoked,
		"issued_at":           license.IssuedAt,
		"payload_issued_at":   time.Now().UTC(),
		"expires_at":          license.ExpiresAt,
		"last_activated_at":   license.LastActivatedAt,
		"max_devices":         effectiveMaxDevices(license.MaxDevices),
		"device_count":        license.DeviceCount,
		"current_activations": license.CurrentActivations,
		"devices":             devices,
		"check_mode":          string(normalizeCheckMode(license.CheckMode)),
		"check_interval_secs": license.CheckIntervalSecs,
		"next_check_at":       license.NextCheckAt,
		"last_check_at":       license.LastCheckAt,
		"envelope_serial":     serial,
		"signing_key_id":      signingKeyID,
	}
	if license.Entitlements != nil {
		payload["entitlements"] = license.Entitlements
	}
	if license.IsTrial {
		payload["trial_started_at"] = license.TrialStartedAt
		payload["trial_device_fingerprint"] = license.TrialDeviceFingerprint
	}
	return payload
}

// getDeviceTransportKey returns only the current transport key.
// Server handlers must NOT use it for decrypting client envelopes:
// use getDeviceTransportKeys and try current, then previous.
func (lm *LicenseManager) getDeviceTransportKey(ctx context.Context, licenseKey, fingerprint string) ([]byte, error) {
	keys, err := lm.getDeviceTransportKeys(ctx, licenseKey, fingerprint)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("device transport key not available")
	}
	return keys[0], nil
}

// getDeviceTransportKeys returns [current, previous?] transport keys.
// Callers decrypting a secure-transport envelope MUST try every key
// (current first): if the client never received the verify response
// that rotated the key, it still encrypts with the previous key, and
// trying only the current key permanently desyncs it. The response
// must be encrypted with whichever key succeeded. A revoked/expired
// license or banned client yields no keys (no plaintext downgrade:
// callers must reject the secure request, not fall back to plaintext).
func (lm *LicenseManager) getDeviceTransportKeys(ctx context.Context, licenseKey, fingerprint string) ([][]byte, error) {
	license, err := lm.storage.GetLicenseByKey(ctx, normalizeLicenseKey(licenseKey))
	if err != nil {
		return nil, err
	}
	if license.IsRevoked {
		return nil, fmt.Errorf("license has been revoked")
	}
	if time.Now().After(license.ExpiresAt) {
		return nil, fmt.Errorf("license has expired")
	}
	if err := lm.checkClientBanned(ctx, license.ClientID); err != nil {
		return nil, err
	}
	device := license.Devices[normalizeDeviceFingerprint(fingerprint)]
	if device == nil {
		return nil, fmt.Errorf("device not activated")
	}
	if !deviceCanVerify(device) {
		return nil, fmt.Errorf("device is %s", deviceStatusExact(device))
	}
	current, previous, err := decodeTransportKeyBlob(device.TransportKey, license.ID, device.Fingerprint)
	if err != nil {
		return nil, err
	}
	keys := [][]byte{}
	if len(current) == 32 {
		keys = append(keys, current)
	}
	if len(previous) == 32 {
		keys = append(keys, previous)
	}
	return keys, nil
}
