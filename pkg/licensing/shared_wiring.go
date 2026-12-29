package licensing

// Shared-state HTTP wiring (0.3.0): client sessions, device
// challenges, and login lockout live in SharedStateStorage
// (store_shared.go), not in process memory. A restart no longer logs
// clients out or resets lockouts, and a second process sharing the
// same SQLite file sees sessions/challenges/lockouts created or
// revoked by the first (multi-process-on-one-host; not multi-host
// HA). Raw session/refresh tokens and challenge nonces are never
// stored — only SHA-256 hashes (see IssueSharedSession /
// CreateDeviceChallengeRecord).
//
// Fail-closed: when storage does not implement SharedStateStorage
// these helpers return an error and callers must refuse the
// operation rather than fall back to in-process maps (a silent
// fallback would quietly break revocation/lockout across processes).

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

// Login lockout policy, shared by client login, admin login, MFA
// verify/step-up, OIDC, and password change. Matches the former
// auth.DefaultLoginGuard parameters (5 failures / 15m window / 15m
// lock) so behavior is unchanged apart from persistence.
const (
	LoginGuardMaxFailures = 5
	LoginGuardWindow      = 15 * time.Minute
	LoginGuardLockFor     = 15 * time.Minute
)

// Client session lifetime (session token and refresh token alike;
// refresh rotation mints a fresh pair).
const clientSessionTTL = 7 * 24 * time.Hour

func sharedStateOf(storage Storage) (SharedStateStorage, error) {
	if storage == nil {
		return nil, fmt.Errorf("storage unavailable")
	}
	shared, ok := storage.(SharedStateStorage)
	if !ok {
		return nil, fmt.Errorf("storage does not support shared sessions/challenges/lockout; refusing to fall back to in-process state")
	}
	return shared, nil
}

func (s *Server) sharedState() (SharedStateStorage, error) {
	if s == nil || s.lm == nil {
		return nil, fmt.Errorf("storage unavailable")
	}
	return sharedStateOf(s.lm.Storage())
}

// LoginLocked reports persisted lockout for account (overall or from
// ip). Callers must fail closed (500) on error: proceeding without a
// lockout check would allow unlimited credential guessing whenever
// storage hiccups.
func LoginLocked(ctx context.Context, storage Storage, account, ip string) (bool, time.Duration, error) {
	shared, err := sharedStateOf(storage)
	if err != nil {
		return false, 0, err
	}
	return shared.LoginLocked(ctx, account, ip, time.Now().UTC())
}

// RecordLoginFailure counts one failed attempt on the persisted
// per-account and per-account+IP counters.
func RecordLoginFailure(ctx context.Context, storage Storage, account, ip string) error {
	shared, err := sharedStateOf(storage)
	if err != nil {
		return err
	}
	_, _, err = shared.RecordLoginFailure(ctx, account, ip,
		LoginGuardMaxFailures, LoginGuardWindow, LoginGuardLockFor, time.Now().UTC())
	return err
}

// RecordLoginSuccess clears the persisted lockout counters.
func RecordLoginSuccess(ctx context.Context, storage Storage, account, ip string) error {
	shared, err := sharedStateOf(storage)
	if err != nil {
		return err
	}
	return shared.RecordLoginSuccess(ctx, account, ip)
}

// recordLoginFailureBestEffort is for handlers that have already
// decided the attempt failed: the failure response stands even if
// counting it fails, but the error is logged, never silent.
func recordLoginFailureBestEffort(ctx context.Context, storage Storage, account, ip string) {
	if err := RecordLoginFailure(ctx, storage, account, ip); err != nil {
		log.Printf("WARNING: failed to record login failure for lockout: %v", err)
	}
}

func recordLoginSuccessBestEffort(ctx context.Context, storage Storage, account, ip string) {
	if err := RecordLoginSuccess(ctx, storage, account, ip); err != nil {
		log.Printf("WARNING: failed to clear login lockout counters: %v", err)
	}
}

// --- Client sessions ---------------------------------------------------------

func clientSessionFromShared(rawToken, rawRefresh string, shared *SharedSession) *ClientSession {
	return &ClientSession{
		ID:           rawToken,
		ClientID:     shared.SubjectID,
		RefreshToken: rawRefresh,
		CreatedAt:    shared.CreatedAt,
		ExpiresAt:    shared.ExpiresAt,
		IPAddress:    shared.IPAddress,
		UserAgent:    shared.UserAgent,
	}
}

// createClientSession mints a persisted client session. The returned
// ID/RefreshToken are the raw tokens (shown to the client once);
// storage holds only their hashes.
func (s *Server) createClientSession(ctx context.Context, clientID, ip, ua string) (*ClientSession, error) {
	rawToken, rawRefresh, shared, err := IssueSharedSession(ctx, s.lm.Storage(),
		SharedSessionKindClient, clientID, "", clientSessionTTL, clientSessionTTL, ip, ua)
	if err != nil {
		return nil, err
	}
	return clientSessionFromShared(rawToken, rawRefresh, shared), nil
}

// getClientSessionByID validates a presented raw session token
// against storage on every call (no cache), so revocation by
// another process is visible immediately.
func (s *Server) getClientSessionByID(ctx context.Context, rawToken string) (*ClientSession, bool) {
	shared, err := LookupSharedSessionByRawToken(ctx, s.lm.Storage(), rawToken)
	if err != nil || shared == nil || shared.Kind != SharedSessionKindClient {
		return nil, false
	}
	// RefreshToken raw value is unknown here (only its hash is
	// stored); callers needing rotation use the refresh endpoint.
	return clientSessionFromShared(strings.TrimSpace(rawToken), "", shared), true
}

// revokeClientSession revokes by raw token. Idempotent.
func (s *Server) revokeClientSession(ctx context.Context, rawToken string) {
	if strings.TrimSpace(rawToken) == "" {
		return
	}
	shared, err := s.sharedState()
	if err != nil {
		log.Printf("WARNING: cannot revoke client session: %v", err)
		return
	}
	if _, err := shared.RevokeSharedSession(ctx, HashSharedToken(rawToken), time.Now().UTC()); err != nil {
		log.Printf("WARNING: failed to revoke client session: %v", err)
	}
}

// rotateClientSessionForSubject atomically rotates a refresh token
// for a pre-validated subject: exactly one concurrent caller wins,
// replay of the old refresh token (even from another process) fails.
func (s *Server) rotateClientSessionForSubject(ctx context.Context, rawRefresh, clientID, ip, ua string) (*ClientSession, string, error) {
	shared, err := s.sharedState()
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC()
	rawToken, err := mintRawToken()
	if err != nil {
		return nil, "", err
	}
	newRawRefresh, err := mintRawToken()
	if err != nil {
		return nil, "", err
	}
	next := &SharedSession{
		TokenHash:        HashSharedToken(rawToken),
		Kind:             SharedSessionKindClient,
		SubjectID:        clientID,
		RefreshTokenHash: HashSharedToken(newRawRefresh),
		CreatedAt:        now,
		ExpiresAt:        now.Add(clientSessionTTL),
		RefreshExpiresAt: now.Add(clientSessionTTL),
		IPAddress:        ip,
		UserAgent:        ua,
	}
	old, err := shared.RotateSharedSession(ctx, HashSharedToken(rawRefresh), next, now)
	if err != nil {
		return nil, "", err
	}
	if old.Kind != SharedSessionKindClient || old.SubjectID != clientID {
		// Rotated a session that was not this client's (cannot happen
		// when the caller pre-checked the subject; fail closed and
		// revoke the just-minted session rather than hand it out).
		_, _ = shared.RevokeSharedSession(ctx, next.TokenHash, now)
		return nil, "", ErrSharedSessionInvalid
	}
	return clientSessionFromShared(rawToken, newRawRefresh, next), old.SubjectID, nil
}

// lookupClientSessionByRefresh resolves a refresh token to its
// subject without consuming it (pre-rotation usability check).
func (s *Server) lookupClientSessionByRefresh(ctx context.Context, rawRefresh string) (clientID string, ok bool) {
	shared, err := s.sharedState()
	if err != nil {
		return "", false
	}
	old, err := shared.GetSharedSessionByRefreshHash(ctx, HashSharedToken(rawRefresh), time.Now().UTC())
	if err != nil || old == nil || old.Kind != SharedSessionKindClient {
		return "", false
	}
	return old.SubjectID, true
}

// --- Device challenges -------------------------------------------------------

// issueDeviceChallenge mints a persisted single-use challenge
// (5-minute TTL, outstanding cap enforced by storage).
func (s *Server) issueDeviceChallenge(ctx context.Context, purpose string) (*DeviceChallenge, error) {
	return CreateDeviceChallengeRecord(ctx, s.lm.Storage(), purpose, 5*time.Minute)
}

// consumeDeviceChallenge atomically consumes a challenge in storage:
// exactly one caller (across processes) wins, and a presented
// challenge is burned even on nonce/purpose mismatch or expiry, so
// probing cannot retry against the same ID. The proof signature
// itself is verified separately by the caller against the pinned
// device key.
func (s *Server) consumeDeviceChallenge(ctx context.Context, proof *DeviceProof, purpose string) error {
	if proof == nil {
		return fmt.Errorf("device proof required")
	}
	purpose = normalizeDeviceProofPurpose(purpose)
	if purpose == "" {
		return fmt.Errorf("invalid device proof purpose")
	}
	if normalizeDeviceProofPurpose(proof.Purpose) != purpose {
		return fmt.Errorf("device proof purpose mismatch")
	}
	shared, err := s.sharedState()
	if err != nil {
		return err
	}
	if _, err := shared.ConsumeDeviceChallenge(ctx, strings.TrimSpace(proof.ChallengeID),
		purpose, strings.TrimSpace(proof.Nonce), time.Now().UTC()); err != nil {
		if errors.Is(err, ErrDeviceChallengeInvalid) {
			// Indistinguishable on purpose: unknown / used / expired /
			// mismatched must not be an oracle.
			return fmt.Errorf("device challenge is invalid, expired, or already used")
		}
		return err
	}
	return nil
}
