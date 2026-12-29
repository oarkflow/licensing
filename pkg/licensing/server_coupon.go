package licensing

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// couponProofPurpose is the device-proof challenge purpose for
// client-authenticated coupon redemption.
const couponProofPurpose = "coupon"

type saveCouponRequest struct {
	Code                    string               `json:"code"`
	Name                    string               `json:"name"`
	Description             string               `json:"description,omitempty"`
	ProductID               string               `json:"product_id,omitempty"`
	AllowedClientIDs        []string             `json:"allowed_client_ids,omitempty"`
	MaxRedemptions          int                  `json:"max_redemptions,omitempty"`
	MaxRedemptionsPerClient int                  `json:"max_redemptions_per_client,omitempty"`
	IsActive                *bool                `json:"is_active,omitempty"`
	StartsAt                string               `json:"starts_at,omitempty"`
	ExpiresAt               string               `json:"expires_at,omitempty"`
	Metadata                map[string]string    `json:"metadata,omitempty"`
	Features                []CouponFeaturePatch `json:"features,omitempty"`
}

type redeemCouponRequest struct {
	Code       string            `json:"code"`
	RedeemedBy string            `json:"redeemed_by,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	// Client-authentication material (required on the non-admin path;
	// licensing-go sends these in body and headers). DeviceProof must
	// be a fresh proof for purpose "coupon" from the activated device.
	LicenseKey        string       `json:"license_key,omitempty"`
	ClientID          string       `json:"client_id,omitempty"`
	Email             string       `json:"email,omitempty"`
	DeviceFingerprint string       `json:"device_fingerprint,omitempty"`
	DeviceProof       *DeviceProof `json:"device_proof,omitempty"`
}

// verifyCouponClientAuth authenticates a non-admin coupon redemption
// BEFORE anything is applied: license key (constant-time), client,
// email/identity, an activated trusted device, and a consumed-challenge
// device proof verified against the device's pinned key. Returns the
// authenticated email to record as redeemed_by (never caller-supplied).
func (s *Server) verifyCouponClientAuth(r *http.Request, licenseID string, req *redeemCouponRequest) (string, error) {
	if req.LicenseKey == "" {
		req.LicenseKey = strings.TrimSpace(r.Header.Get("X-License-Key"))
	}
	if req.ClientID == "" {
		req.ClientID = strings.TrimSpace(r.Header.Get("X-Client-ID"))
	}
	if req.DeviceFingerprint == "" {
		req.DeviceFingerprint = strings.TrimSpace(r.Header.Get("X-Device-Fingerprint"))
	}
	licenseKey := normalizeLicenseKey(req.LicenseKey)
	clientID := strings.TrimSpace(req.ClientID)
	email := normalizeEmail(req.Email)
	fingerprint := strings.TrimSpace(req.DeviceFingerprint)
	if licenseKey == "" || clientID == "" || email == "" || fingerprint == "" {
		return "", fmt.Errorf("license_key, client_id, email and device_fingerprint are required")
	}
	if req.DeviceProof == nil {
		return "", fmt.Errorf("device proof is required")
	}
	license, err := s.lm.storage.GetLicense(r.Context(), licenseID)
	if err != nil || license == nil {
		return "", fmt.Errorf("license not found")
	}
	if subtle.ConstantTimeCompare([]byte(licenseKey), []byte(normalizeLicenseKey(license.LicenseKey))) != 1 {
		return "", fmt.Errorf("license key mismatch")
	}
	if license.IsRevoked {
		return "", fmt.Errorf("license has been revoked")
	}
	if !license.ExpiresAt.IsZero() && time.Now().After(license.ExpiresAt) {
		return "", fmt.Errorf("license has expired")
	}
	if _, _, err := s.lm.resolveLicenseIdentity(license, &ActivationRequest{Email: email, ClientID: clientID}, false); err != nil {
		return "", err
	}
	device := license.Devices[fingerprint]
	if device == nil || !deviceCanVerify(device) {
		return "", fmt.Errorf("device is not activated for this license")
	}
	if err := s.consumeDeviceChallenge(r.Context(), req.DeviceProof, couponProofPurpose); err != nil {
		return "", err
	}
	proofReq := &ActivationRequest{
		LicenseKey: licenseKey, ClientID: clientID, Email: email,
		ProductID: license.ProductID, DeviceFingerprint: fingerprint,
		DeviceProof: req.DeviceProof,
	}
	if _, err := verifyRequestDeviceProof(proofReq, couponProofPurpose, device); err != nil {
		return "", err
	}
	return email, nil
}

func (s *Server) handleCoupons(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := s.lm.ListCouponCodes(r.Context())
		if err != nil {
			s.respondError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if items == nil {
			items = []*CouponCode{}
		}
		s.respondJSON(w, http.StatusOK, items)
	case http.MethodPost:
		var req saveCouponRequest
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		coupon, err := buildCouponFromRequest(req)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		created, err := s.lm.CreateCouponCode(r.Context(), coupon)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.respondJSON(w, http.StatusCreated, created)
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleCouponActions(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	couponID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/coupons/"), "/")
	if couponID == "" {
		s.respondError(w, http.StatusBadRequest, "coupon id is required")
		return
	}
	switch r.Method {
	case http.MethodGet:
		coupon, err := s.lm.storage.GetCouponCode(r.Context(), couponID)
		if err != nil {
			s.respondError(w, http.StatusNotFound, "coupon not found")
			return
		}
		s.respondJSON(w, http.StatusOK, coupon)
	case http.MethodPut:
		var req saveCouponRequest
		if !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
			return
		}
		coupon, err := buildCouponFromRequest(req)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		coupon.ID = couponID
		updated, err := s.lm.UpdateCouponCode(r.Context(), coupon)
		if err != nil {
			s.respondError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.respondJSON(w, http.StatusOK, updated)
	default:
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func buildCouponFromRequest(req saveCouponRequest) (*CouponCode, error) {
	var startsAt, expiresAt time.Time
	var err error
	if strings.TrimSpace(req.StartsAt) != "" {
		startsAt, err = time.Parse(time.RFC3339, strings.TrimSpace(req.StartsAt))
		if err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(req.ExpiresAt) != "" {
		expiresAt, err = time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt))
		if err != nil {
			return nil, err
		}
	}
	isActive := true
	if req.IsActive != nil {
		isActive = *req.IsActive
	}
	return &CouponCode{
		Code:                    req.Code,
		Name:                    req.Name,
		Description:             req.Description,
		ProductID:               req.ProductID,
		AllowedClientIDs:        req.AllowedClientIDs,
		MaxRedemptions:          req.MaxRedemptions,
		MaxRedemptionsPerClient: req.MaxRedemptionsPerClient,
		IsActive:                isActive,
		StartsAt:                startsAt,
		ExpiresAt:               expiresAt,
		Metadata:                req.Metadata,
		Features:                req.Features,
	}, nil
}
