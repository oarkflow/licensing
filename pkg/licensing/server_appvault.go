package licensing

import "net/http"

// handleAppVaultBundleKey releases a wrapped bundle key only after a
// fresh device-proof challenge (purpose "appvault") is consumed here
// and the proof signature is verified against the pinned device key in
// ReleaseAppVaultBundleKey. There is no license-key-only path.
func (s *Server) handleAppVaultBundleKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondClientError(w, http.StatusMethodNotAllowed, "Method not allowed", nil)
		return
	}
	if !s.enforceClientRateLimit(w, r) {
		return
	}
	var req AppVaultKeyReleaseRequest
	if !s.decodeJSONBody(w, r, &req, maxActivationPayloadBytes) {
		return
	}
	if req.DeviceProof == nil {
		s.respondError(w, http.StatusUnauthorized, "device proof is required")
		return
	}
	if err := s.consumeDeviceChallenge(r.Context(), req.DeviceProof, appVaultProofPurpose); err != nil {
		s.respondError(w, http.StatusUnauthorized, "device proof challenge verification failed")
		return
	}
	resp, err := s.lm.ReleaseAppVaultBundleKey(r.Context(), req)
	if err != nil {
		s.respondError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.respondJSON(w, http.StatusOK, resp)
}
