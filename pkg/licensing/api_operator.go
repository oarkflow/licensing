package licensing

// Operator surface (v0.3.0): manual mark-paid, online RSA signing-key
// rotation/revocation, revoke-all-admin-sessions, and gateway config
// value validation. Fail-closed throughout:
//
//   - Manual mark-paid records manual_status=paid with the approver
//     taken from the authenticated actor, never from the request body,
//     then settles through MarkInvoicePaidAtomic (state machine:
//     void/draft refused, already-paid idempotent, revoked licenses
//     never un-revoked, cancelled subscriptions never resurrected).
//     Requires billing:approval scope + step-up MFA for sessions.
//   - Online-key rotate/revoke require the superadmin scope (admin:*)
//     + step-up MFA for sessions, and write a pre-mutation audit event
//     that must succeed before anything changes. Rotation is only
//     supported for the persistent file provider: an ephemeral key
//     cannot be rotated into persistence, and a TPM key must be
//     rotated through the hardware procedure, so both are refused
//     rather than faked. The new key is staged next to the active key
//     file with a signed transition statement; activation requires
//     that statement to still verify against the outgoing key
//     (overlap), backs the old key up, swaps atomically, reloads, and
//     rolls back if the reloaded key is not the staged one.
//   - Revoked online key IDs persist in a JSON file beside the key
//     file (0600) and are merged into the signed revocation manifest
//     and IsSigningKeyRevoked. A corrupt revocation file fails closed
//     (signing refused, manifest refused) instead of silently
//     un-revoking keys.
//   - Gateway config: api_base_url/api_version/mock_capture are
//     allowlisted, but mock_capture is refused for live/production
//     gateways and whenever the server itself runs in production, and
//     a live gateway's api_base_url must be Stripe's own host so the
//     secret key is never sent to an operator-supplied endpoint.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oarkflow/licensing/pkg/audit"
	"github.com/oarkflow/licensing/pkg/auth"
	licensingcrypto "github.com/oarkflow/licensing/pkg/crypto"
)

var (
	// ErrManualMarkPaidGateway: invoice belongs to a non-manual gateway.
	ErrManualMarkPaidGateway = errors.New("invoice is collected through a non-manual gateway; manual mark-paid refused")
	// ErrInvoiceAlreadyPaidOther: invoice already paid, but not via the
	// manual flow, so this endpoint must not claim/overwrite it.
	ErrInvoiceAlreadyPaidOther = errors.New("invoice is already paid through another method")
	// ErrOnlineKeyRotationUnsupported: provider cannot be rotated here.
	ErrOnlineKeyRotationUnsupported = errors.New("online signing-key rotation requires the persistent file provider")
	// ErrOnlineKeySelfRevoke: the active key cannot revoke itself.
	ErrOnlineKeySelfRevoke = errors.New("the active signing key cannot revoke itself; rotate to a new key first, then revoke the old key id")
)

// ---------------------------------------------------------------------
// Manual mark-paid
// ---------------------------------------------------------------------

// MarkInvoiceManualPaid settles an invoice collected manually (bank
// transfer, PO, cash): it stamps manual_status=paid and the approver
// identity onto the invoice and transitions it to paid through
// MarkInvoicePaidAtomic, in one transaction where storage supports
// it. approverID must come from the authenticated actor; there is
// deliberately no way for a request body to supply it. Already-paid
// via this flow is an idempotent no-op (first approver stands);
// already-paid any other way, void, and draft invoices are refused.
func (lm *LicenseManager) MarkInvoiceManualPaid(ctx context.Context, invoiceID, approverID, approverUsername, note, reference string) (invoice *BillingInvoice, alreadyPaid bool, err error) {
	invoiceID = strings.TrimSpace(invoiceID)
	approverID = strings.TrimSpace(approverID)
	if invoiceID == "" {
		return nil, false, fmt.Errorf("invoice id is required")
	}
	if approverID == "" {
		return nil, false, fmt.Errorf("approver identity is required")
	}
	note = strings.TrimSpace(note)
	reference = strings.TrimSpace(reference)
	if len(note) > 500 || len(reference) > 200 {
		return nil, false, fmt.Errorf("note/reference too long")
	}
	now := time.Now().UTC()

	settle := func(txCtx context.Context) error {
		current, getErr := lm.storage.GetBillingInvoice(txCtx, invoiceID)
		if getErr != nil {
			return getErr
		}
		if current.Status == InvoiceStatusPaid {
			if strings.EqualFold(strings.TrimSpace(current.Metadata["manual_status"]), "paid") &&
				strings.TrimSpace(current.Metadata["manual_approved_by"]) != "" {
				invoice = current
				alreadyPaid = true
				return nil
			}
			return ErrInvoiceAlreadyPaidOther
		}
		switch current.Status {
		case InvoiceStatusOpen, InvoiceStatusPendingPayment, InvoiceStatusPaymentFailed:
		default:
			return fmt.Errorf("%w: status %q", ErrInvoiceNotPayable, current.Status)
		}
		// Manual settlement only: an invoice bound to a Stripe/PayPal
		// gateway must settle through that gateway (capture/webhook),
		// never by an operator assertion here.
		gatewayID := strings.TrimSpace(current.GatewayID)
		if gatewayID == "" {
			if sub, subErr := lm.storage.GetSubscription(txCtx, current.SubscriptionID); subErr == nil && sub != nil {
				gatewayID = strings.TrimSpace(sub.GatewayID)
			}
		}
		if gatewayID != "" {
			gateway, gwErr := lm.storage.GetPaymentGateway(txCtx, gatewayID)
			if gwErr != nil || gateway == nil {
				return fmt.Errorf("%w: gateway %q not found", ErrManualMarkPaidGateway, gatewayID)
			}
			if gateway.Provider != BillingGatewayManual {
				return fmt.Errorf("%w: gateway provider is %q", ErrManualMarkPaidGateway, gateway.Provider)
			}
		}
		if current.Metadata == nil {
			current.Metadata = map[string]string{}
		}
		current.Metadata["manual_status"] = "paid"
		current.Metadata["manual_approved_by"] = approverID
		if approverUsername = strings.TrimSpace(approverUsername); approverUsername != "" {
			current.Metadata["manual_approved_by_username"] = approverUsername
		}
		current.Metadata["manual_paid_at"] = now.Format(time.RFC3339)
		if reference != "" {
			current.Metadata["manual_reference"] = reference
		}
		if note != "" {
			current.Metadata["manual_note"] = note
		}
		if updateErr := lm.storage.UpdateBillingInvoice(txCtx, current); updateErr != nil {
			return updateErr
		}
		if atomic, ok := lm.storage.(AtomicStorage); ok {
			if _, atomicErr := atomic.MarkInvoicePaidAtomic(txCtx, invoiceID, "manual_"+invoiceID, now); atomicErr != nil {
				return atomicErr
			}
		} else if paidErr := NewBillingManager(lm.storage, nil).MarkInvoicePaid(txCtx, invoiceID, "manual_"+invoiceID); paidErr != nil {
			return paidErr
		}
		settled, getErr := lm.storage.GetBillingInvoice(txCtx, invoiceID)
		if getErr != nil {
			return getErr
		}
		invoice = settled
		return nil
	}

	if atomic, ok := lm.storage.(AtomicStorage); ok {
		err = atomic.WithTx(ctx, settle)
	} else {
		err = settle(ctx)
	}
	if err != nil {
		return nil, false, err
	}
	return invoice, alreadyPaid, nil
}

// handleManualMarkInvoicePaid serves
// POST /api/billing/invoices/{id}/manual-mark-paid and the legacy
// .../pay alias (which previously marked paid with a body-supplied
// gateway_payment_intent_id and no approver; it now goes through the
// same approver-from-actor flow and ignores no fields silently —
// unknown body fields are rejected). Authorization (billing:approval
// + step-up MFA) is enforced by authorizeAdmin via requiredAdminScope
// and stepUpRequiredForRequest.
func (s *Server) handleManualMarkInvoicePaid(w http.ResponseWriter, r *http.Request, invoiceID string) {
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		Note      string `json:"note,omitempty"`
		Reference string `json:"reference,omitempty"`
	}
	if r.ContentLength != 0 && !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return
	}
	actor := s.actorFromRequest(r)
	if actor == nil || strings.TrimSpace(actor.UserID) == "" {
		s.respondError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	ctx := r.Context()
	// Pre-mutation audit must succeed (fail closed), then a success
	// event after settlement.
	if err := s.auditLogErr(ctx, audit.NewEvent(audit.EventBillingPaymentChanged, audit.SeverityWarning,
		"billing_invoice_manual_mark_paid", "manual mark-paid requested").
		WithActor(actor.UserID, "admin", clientIP(r)).
		WithResource(invoiceID, "billing_invoice").WithResult("attempt").
		WithMetadata("via", actor.Via)); err != nil {
		s.respondInternalError(w, "audit manual mark-paid", err)
		return
	}
	invoice, alreadyPaid, err := s.lm.MarkInvoiceManualPaid(ctx, invoiceID, actor.UserID, actor.Username, req.Note, req.Reference)
	if err != nil {
		s.auditLog(ctx, audit.NewEvent(audit.EventBillingPaymentChanged, audit.SeverityWarning,
			"billing_invoice_manual_mark_paid", "manual mark-paid refused").
			WithActor(actor.UserID, "admin", clientIP(r)).
			WithResource(invoiceID, "billing_invoice").WithResult("failure").
			WithMetadata("error", err.Error()))
		switch {
		case errors.Is(err, ErrInvoiceNotPayable), errors.Is(err, ErrInvoiceAlreadyPaidOther), errors.Is(err, ErrManualMarkPaidGateway):
			s.respondError(w, http.StatusConflict, err.Error())
		case strings.Contains(err.Error(), "not found"):
			s.respondError(w, http.StatusNotFound, "billing invoice not found")
		default:
			s.respondError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	result := "success"
	if alreadyPaid {
		result = "already_paid"
		w.Header().Set("X-Already-Paid", "true")
	}
	if err := s.auditLogErr(ctx, audit.NewEvent(audit.EventBillingPaymentChanged, audit.SeverityInfo,
		"billing_invoice_manual_mark_paid", "billing invoice manually marked paid").
		WithActor(actor.UserID, "admin", clientIP(r)).
		WithResource(invoiceID, "billing_invoice").WithResult(result).
		WithMetadata("manual_approved_by", actor.UserID)); err != nil {
		// Settlement already committed; surface the audit failure
		// loudly instead of pretending everything is recorded.
		s.respondInternalError(w, "invoice settled but audit write failed", err)
		return
	}
	s.respondJSON(w, http.StatusOK, invoice)
}

// ---------------------------------------------------------------------
// Gateway config values
// ---------------------------------------------------------------------

var gatewayAPIVersionPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}([._-][a-z0-9]+)*$`)

// validateGatewayConfigValues checks the values of allowlisted gateway
// config keys for a gateway in the given environment. Called at DTO
// validation time and again on the merged record at create/update, so
// switching a test gateway (with mock_capture) to live is refused too.
func validateGatewayConfigValues(config map[string]string, environment string) error {
	if len(config) == 0 {
		return nil
	}
	env := strings.ToLower(strings.TrimSpace(environment))
	live := env == "live" || env == "production"
	for rawKey, rawValue := range config {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		value := strings.TrimSpace(rawValue)
		switch key {
		case "mock_capture":
			if value == "" {
				continue
			}
			if !strings.EqualFold(value, "succeeded") {
				return fmt.Errorf("mock_capture must be \"succeeded\" or empty")
			}
			if live || auth.IsProduction() {
				return fmt.Errorf("mock_capture is refused for live gateways and in production")
			}
		case "api_base_url":
			if value == "" {
				continue
			}
			parsed, err := url.Parse(value)
			if err != nil || parsed.Host == "" || parsed.User != nil {
				return fmt.Errorf("api_base_url is invalid")
			}
			host := strings.ToLower(parsed.Hostname())
			loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
			if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
				loopback = true
			}
			switch {
			case parsed.Scheme == "https":
			case parsed.Scheme == "http" && loopback:
			default:
				return fmt.Errorf("api_base_url must be https (loopback http allowed for tests only)")
			}
			// The gateway secret key is sent as a bearer token to this
			// base URL; a live gateway may only talk to Stripe itself.
			if live && host != "api.stripe.com" {
				return fmt.Errorf("api_base_url for a live gateway must be https://api.stripe.com")
			}
		case "api_version":
			if value == "" {
				continue
			}
			if !gatewayAPIVersionPattern.MatchString(value) {
				return fmt.Errorf("api_version must look like 2024-06-20")
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// Revoked online signing keys (persisted beside the key file)
// ---------------------------------------------------------------------

// RevokedOnlineKeysFileEnv overrides the revoked-keys file location.
const RevokedOnlineKeysFileEnv = "LICENSE_SERVER_REVOKED_KEYS_FILE"

type revokedOnlineKeyRecord struct {
	KeyID       string                                  `json:"key_id"`
	RevokedAt   time.Time                               `json:"revoked_at"`
	SignerKeyID string                                  `json:"signer_key_id"`
	Statement   *licensingcrypto.KeyRevocationStatement `json:"statement,omitempty"`
}

type revokedOnlineKeysFile struct {
	Revoked []revokedOnlineKeyRecord `json:"revoked"`
}

// OnlineSigningKeyFilePath resolves the configured online key file
// (LICENSE_SERVER_KEY_FILE or ~/.licensing/server_signing_key.pem),
// matching BuildSigningProviderFromEnv.
func OnlineSigningKeyFilePath() (string, error) {
	if path := strings.TrimSpace(os.Getenv("LICENSE_SERVER_KEY_FILE")); path != "" {
		return filepath.Clean(path), nil
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory for signing key: %w", err)
	}
	return filepath.Join(homeDir, ".licensing", "server_signing_key.pem"), nil
}

// revokedOnlineKeysPaths lists every location revocation records may
// live, so a record written by the CLI (key-file-derived) is seen by
// the server and vice versa even if env differs slightly.
func revokedOnlineKeysPaths() []string {
	seen := map[string]bool{}
	var paths []string
	add := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if path != "" && path != "." && !seen[path] {
			seen[path] = true
			paths = append(paths, path)
		}
	}
	add(os.Getenv(RevokedOnlineKeysFileEnv))
	if keyPath, err := OnlineSigningKeyFilePath(); err == nil {
		add(keyPath + ".revoked.json")
	}
	if homeDir, err := os.UserHomeDir(); err == nil {
		add(filepath.Join(homeDir, ".licensing", "server_signing_key.pem.revoked.json"))
	}
	return paths
}

func revokedOnlineKeysWritePath() (string, error) {
	if path := strings.TrimSpace(os.Getenv(RevokedOnlineKeysFileEnv)); path != "" {
		return filepath.Clean(path), nil
	}
	keyPath, err := OnlineSigningKeyFilePath()
	if err != nil {
		return "", err
	}
	return keyPath + ".revoked.json", nil
}

var revokedKeysCache struct {
	sync.Mutex
	signature string
	records   []revokedOnlineKeyRecord
	err       error
}

// loadRevokedOnlineKeys reads all revocation records. A missing file
// is fine; a corrupt/unreadable one is an error (fail closed: never
// silently un-revoke). Results are cached on file mtime+size so the
// envelope-signing hot path does not re-read disk every time.
func loadRevokedOnlineKeys() ([]revokedOnlineKeyRecord, error) {
	paths := revokedOnlineKeysPaths()
	var signature strings.Builder
	for _, path := range paths {
		if info, err := os.Stat(path); err == nil {
			fmt.Fprintf(&signature, "%s|%d|%d;", path, info.Size(), info.ModTime().UnixNano())
		} else {
			fmt.Fprintf(&signature, "%s|missing;", path)
		}
	}
	revokedKeysCache.Lock()
	defer revokedKeysCache.Unlock()
	if revokedKeysCache.signature == signature.String() {
		return revokedKeysCache.records, revokedKeysCache.err
	}
	byID := map[string]revokedOnlineKeyRecord{}
	var loadErr error
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			loadErr = fmt.Errorf("read revoked signing keys file %s: %w", path, err)
			break
		}
		var file revokedOnlineKeysFile
		if err := json.Unmarshal(data, &file); err != nil {
			loadErr = fmt.Errorf("revoked signing keys file %s is corrupt; refusing to guess revocation state: %w", path, err)
			break
		}
		for _, record := range file.Revoked {
			record.KeyID = strings.ToLower(strings.TrimSpace(record.KeyID))
			if record.KeyID != "" {
				byID[record.KeyID] = record
			}
		}
	}
	records := make([]revokedOnlineKeyRecord, 0, len(byID))
	for _, record := range byID {
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].KeyID < records[j].KeyID })
	revokedKeysCache.signature = signature.String()
	revokedKeysCache.records = records
	revokedKeysCache.err = loadErr
	return records, loadErr
}

// RevokedOnlineSigningKeyIDs returns every revoked online key ID from
// the environment and the persisted revocation file.
func RevokedOnlineSigningKeyIDs() ([]string, error) {
	seen := map[string]bool{}
	var ids []string
	for _, id := range strings.Split(os.Getenv(RevokedOnlineSigningKeyIDsEnv), ",") {
		if id = strings.ToLower(strings.TrimSpace(id)); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	records, err := loadRevokedOnlineKeys()
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if !seen[record.KeyID] {
			seen[record.KeyID] = true
			ids = append(ids, record.KeyID)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

func recordRevokedOnlineKey(record revokedOnlineKeyRecord) (string, error) {
	path, err := revokedOnlineKeysWritePath()
	if err != nil {
		return "", err
	}
	// Merge with whatever is already at the write path (not the union
	// of read paths, to avoid copying records between locations).
	var file revokedOnlineKeysFile
	if data, readErr := os.ReadFile(path); readErr == nil {
		if err := json.Unmarshal(data, &file); err != nil {
			return "", fmt.Errorf("revoked signing keys file %s is corrupt; fix it before revoking more keys: %w", path, err)
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return "", readErr
	}
	replaced := false
	for i := range file.Revoked {
		if strings.EqualFold(file.Revoked[i].KeyID, record.KeyID) {
			file.Revoked[i] = record
			replaced = true
		}
	}
	if !replaced {
		file.Revoked = append(file.Revoked, record)
	}
	sort.Slice(file.Revoked, func(i, j int) bool { return file.Revoked[i].KeyID < file.Revoked[j].KeyID })
	raw, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	tmp := path + ".tmp"
	if err := writeFileExclusiveSync(tmp, append(raw, '\n'), 0o600); err != nil {
		// A stale tmp from a crashed writer must not block revocation
		// forever, but never clobber blindly: remove only our own tmp.
		_ = os.Remove(tmp)
		if err := writeFileExclusiveSync(tmp, append(raw, '\n'), 0o600); err != nil {
			return "", err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	revokedKeysCache.Lock()
	revokedKeysCache.signature = ""
	revokedKeysCache.Unlock()
	return path, nil
}

func writeFileExclusiveSync(path string, data []byte, perm os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	return file.Close()
}

// ---------------------------------------------------------------------
// Online RSA signing-key rotation / revocation
// ---------------------------------------------------------------------

const (
	defaultKeyStatementLifetime = 30 * 24 * time.Hour
	stagedKeySuffix             = ".next-"
)

// OnlineKeyRotationResult reports a staged (and optionally activated)
// rotation. Transition is the signed statement clients verify to
// trust the new key during the overlap window.
type OnlineKeyRotationResult struct {
	OldKeyID            string                                  `json:"old_key_id"`
	NewKeyID            string                                  `json:"new_key_id"`
	NewPublicKeyPEM     string                                  `json:"new_public_key_pem"`
	Transition          *licensingcrypto.KeyTransitionStatement `json:"transition"`
	StagedKeyPath       string                                  `json:"staged_key_path,omitempty"`
	TransitionPath      string                                  `json:"transition_path,omitempty"`
	BackupKeyPath       string                                  `json:"backup_key_path,omitempty"`
	Activated           bool                                    `json:"activated"`
	TransitionVerified  bool                                    `json:"transition_verified"`
	NewKeySignsVerified bool                                    `json:"new_key_signs_verified"`
	OldKeyRevoked       bool                                    `json:"old_key_revoked"`
}

// OnlineSigningKeyStatus is the operator view of the online key.
type OnlineSigningKeyStatus struct {
	KeyID           string   `json:"key_id"`
	PublicKeyPEM    string   `json:"public_key_pem"`
	ProviderID      string   `json:"provider_id"`
	ProviderKind    string   `json:"provider_kind"` // file | software | other
	KeyFile         string   `json:"key_file,omitempty"`
	RevokedKeyIDs   []string `json:"revoked_key_ids"`
	StagedKeyIDs    []string `json:"staged_key_ids,omitempty"`
	RotationSupport bool     `json:"rotation_supported"`
}

func providerKind(provider SigningProvider) string {
	switch provider.(type) {
	case *fileKeyProvider:
		return "file"
	case *softwareKeyProvider:
		return "software"
	default:
		return "other"
	}
}

func publicKeyPEM(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// OnlineSigningKeyStatusFor reports status for any provider.
func OnlineSigningKeyStatusFor(provider SigningProvider) (*OnlineSigningKeyStatus, error) {
	if provider == nil || provider.PublicKey() == nil {
		return nil, fmt.Errorf("signing provider is not configured")
	}
	keyID, err := licensingcrypto.SigningKeyID(provider.PublicKey())
	if err != nil {
		return nil, err
	}
	pubPEM, err := publicKeyPEM(provider.PublicKey())
	if err != nil {
		return nil, err
	}
	revoked, err := RevokedOnlineSigningKeyIDs()
	if err != nil {
		return nil, err
	}
	status := &OnlineSigningKeyStatus{
		KeyID: keyID, PublicKeyPEM: pubPEM, ProviderID: provider.ID(),
		ProviderKind: providerKind(provider), RevokedKeyIDs: revoked,
	}
	if fp, ok := provider.(*fileKeyProvider); ok {
		status.KeyFile = fp.path
		status.RotationSupport = true
		if staged, stagedErr := listStagedOnlineKeys(fp); stagedErr == nil {
			for _, entry := range staged {
				status.StagedKeyIDs = append(status.StagedKeyIDs, entry.keyID)
			}
		}
	}
	if status.RevokedKeyIDs == nil {
		status.RevokedKeyIDs = []string{}
	}
	return status, nil
}

type stagedOnlineKey struct {
	keyID string
	path  string
	priv  *rsa.PrivateKey
}

func listStagedOnlineKeys(fp *fileKeyProvider) ([]stagedOnlineKey, error) {
	dir := filepath.Dir(fp.path)
	base := filepath.Base(fp.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var staged []stagedOnlineKey
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, base+stagedKeySuffix) || !strings.HasSuffix(name, ".pem") {
			continue
		}
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		priv, err := parseRSAPrivateKeyPEM(data, fp.passphrase)
		if err != nil {
			continue
		}
		keyID, err := licensingcrypto.SigningKeyID(&priv.PublicKey)
		if err != nil {
			continue
		}
		staged = append(staged, stagedOnlineKey{keyID: keyID, path: path, priv: priv})
	}
	sort.Slice(staged, func(i, j int) bool { return staged[i].keyID < staged[j].keyID })
	return staged, nil
}

// lockOnlineKeyRotation takes an exclusive lock file beside the key
// so two processes cannot rotate concurrently. A stale lock (crashed
// rotation) blocks with instructions instead of being stolen.
func lockOnlineKeyRotation(keyPath string) (func(), error) {
	lockPath := keyPath + ".rotate.lock"
	file, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("another signing-key rotation appears to be in progress (lock %s); if no rotation is running, remove the lock file and retry", lockPath)
		}
		return nil, err
	}
	_, _ = fmt.Fprintf(file, "pid=%d at=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))
	_ = file.Close()
	return func() { _ = os.Remove(lockPath) }, nil
}

func normalizeStatementLifetime(lifetime time.Duration) (time.Duration, error) {
	if lifetime == 0 {
		return defaultKeyStatementLifetime, nil
	}
	if lifetime < 0 || lifetime > licensingcrypto.MaxKeyStatementLifetime {
		return 0, fmt.Errorf("statement lifetime must be within (0, %s]", licensingcrypto.MaxKeyStatementLifetime)
	}
	return lifetime, nil
}

// RotateOnlineSigningKey generates a new persistent RSA key beside
// the active key file, signs a transition statement with the outgoing
// key, verifies the statement and that the new key actually signs,
// and (only when activate is true) swaps it in. Staging without
// activation is the overlap window: distribute the transition, let
// clients accept it, then ActivateStagedOnlineSigningKey.
func RotateOnlineSigningKey(provider SigningProvider, lifetime time.Duration, activate bool) (*OnlineKeyRotationResult, error) {
	fp, ok := provider.(*fileKeyProvider)
	if !ok {
		return nil, fmt.Errorf("%w (provider is %s); ephemeral keys must not become trust anchors and TPM keys rotate via the hardware procedure", ErrOnlineKeyRotationUnsupported, providerKind(provider))
	}
	lifetime, err := normalizeStatementLifetime(lifetime)
	if err != nil {
		return nil, err
	}
	unlock, err := lockOnlineKeyRotation(fp.path)
	if err != nil {
		return nil, err
	}
	defer unlock()

	oldPub := provider.PublicKey()
	if oldPub == nil {
		return nil, fmt.Errorf("signing provider returned nil public key")
	}
	oldKeyID, err := licensingcrypto.SigningKeyID(oldPub)
	if err != nil {
		return nil, err
	}
	bits, err := signingKeyBitsFromEnv()
	if err != nil {
		return nil, err
	}
	newPriv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("generate new signing key: %w", err)
	}
	newKeyID, err := licensingcrypto.SigningKeyID(&newPriv.PublicKey)
	if err != nil {
		return nil, err
	}
	newPubPEM, err := publicKeyPEM(&newPriv.PublicKey)
	if err != nil {
		return nil, err
	}
	transition, err := licensingcrypto.SignKeyTransition(oldKeyID, newPubPEM, lifetime, provider.Sign)
	if err != nil {
		return nil, err
	}
	// Overlap verification, before anything is persisted as staged:
	// the transition must verify against the outgoing (trusted) key,
	// and the new key must produce verifiable signatures.
	if _, err := transition.Verify(oldPub, time.Now().UTC()); err != nil {
		return nil, fmt.Errorf("generated transition does not verify against outgoing key: %w", err)
	}
	probe := sha256.Sum256([]byte("licensing/online-key-rotation-probe/v1:" + newKeyID))
	probeSig, err := licensingcrypto.SignDigestPSS(newPriv, probe[:])
	if err != nil {
		return nil, err
	}
	if err := rsa.VerifyPSS(&newPriv.PublicKey, crypto.SHA256, probe[:], probeSig, nil); err != nil {
		return nil, fmt.Errorf("new signing key failed sign/verify probe: %w", err)
	}

	stagedPath := fp.path + stagedKeySuffix + newKeyID[:12] + ".pem"
	keyPEM, err := marshalRSAPrivateKeyPEM(newPriv, fp.passphrase)
	if err != nil {
		return nil, err
	}
	if err := writeFileExclusiveSync(stagedPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("stage new signing key: %w", err)
	}
	transitionPath := fp.path + ".transition-" + newKeyID[:12] + ".json"
	transitionRaw, err := json.MarshalIndent(transition, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeFileExclusiveSync(transitionPath, append(transitionRaw, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("persist transition statement (staged key kept at %s): %w", stagedPath, err)
	}
	result := &OnlineKeyRotationResult{
		OldKeyID: oldKeyID, NewKeyID: newKeyID, NewPublicKeyPEM: newPubPEM,
		Transition: transition, StagedKeyPath: stagedPath, TransitionPath: transitionPath,
		TransitionVerified: true, NewKeySignsVerified: true,
		OldKeyRevoked: IsSigningKeyRevoked(oldKeyID),
	}
	if activate {
		backupPath, err := activateStagedOnlineKeyLocked(fp, stagedPath, newKeyID)
		if err != nil {
			return result, err
		}
		result.Activated = true
		result.BackupKeyPath = backupPath
		result.StagedKeyPath = ""
	}
	return result, nil
}

// ActivateStagedOnlineSigningKey swaps a previously staged key in.
// The persisted transition statement must exist, name this key, and
// still verify against the outgoing key — no transition, no
// activation (clients would have no overlap path to the new key).
func ActivateStagedOnlineSigningKey(provider SigningProvider, newKeyID string) (*OnlineKeyRotationResult, error) {
	fp, ok := provider.(*fileKeyProvider)
	if !ok {
		return nil, fmt.Errorf("%w (provider is %s)", ErrOnlineKeyRotationUnsupported, providerKind(provider))
	}
	newKeyID = strings.ToLower(strings.TrimSpace(newKeyID))
	if len(newKeyID) != 64 {
		return nil, fmt.Errorf("new_key_id must be a 64-character hex key id")
	}
	if _, err := hex.DecodeString(newKeyID); err != nil {
		return nil, fmt.Errorf("new_key_id must be hex")
	}
	unlock, err := lockOnlineKeyRotation(fp.path)
	if err != nil {
		return nil, err
	}
	defer unlock()

	oldPub := provider.PublicKey()
	oldKeyID, err := licensingcrypto.SigningKeyID(oldPub)
	if err != nil {
		return nil, err
	}
	if newKeyID == oldKeyID {
		return nil, fmt.Errorf("staged key is already the active key")
	}
	staged, err := listStagedOnlineKeys(fp)
	if err != nil {
		return nil, err
	}
	var match *stagedOnlineKey
	for i := range staged {
		if staged[i].keyID == newKeyID {
			match = &staged[i]
			break
		}
	}
	if match == nil {
		return nil, fmt.Errorf("no staged signing key with id %s beside %s; run rotate first", newKeyID, fp.path)
	}
	transitionPath := fp.path + ".transition-" + newKeyID[:12] + ".json"
	raw, err := os.ReadFile(transitionPath)
	if err != nil {
		return nil, fmt.Errorf("transition statement %s is required before activation: %w", transitionPath, err)
	}
	var transition licensingcrypto.KeyTransitionStatement
	if err := json.Unmarshal(raw, &transition); err != nil {
		return nil, fmt.Errorf("transition statement %s is corrupt: %w", transitionPath, err)
	}
	if transition.NewKeyID != newKeyID || transition.OldKeyID != oldKeyID {
		return nil, fmt.Errorf("transition statement does not introduce %s from current key %s; re-run rotate", newKeyID, oldKeyID)
	}
	if _, err := transition.Verify(oldPub, time.Now().UTC()); err != nil {
		return nil, fmt.Errorf("transition statement does not verify (expired?): %w; re-run rotate to stage a fresh key", err)
	}
	newPubPEM, err := publicKeyPEM(&match.priv.PublicKey)
	if err != nil {
		return nil, err
	}
	backupPath, err := activateStagedOnlineKeyLocked(fp, match.path, newKeyID)
	if err != nil {
		return nil, err
	}
	return &OnlineKeyRotationResult{
		OldKeyID: oldKeyID, NewKeyID: newKeyID, NewPublicKeyPEM: newPubPEM,
		Transition: &transition, TransitionPath: transitionPath,
		BackupKeyPath: backupPath, Activated: true,
		TransitionVerified: true, NewKeySignsVerified: true,
		OldKeyRevoked: IsSigningKeyRevoked(oldKeyID),
	}, nil
}

// activateStagedOnlineKeyLocked backs up the active key file, renames
// the staged file over it, reloads the provider, and verifies the
// reloaded key ID. Any failure rolls the backup back into place.
func activateStagedOnlineKeyLocked(fp *fileKeyProvider, stagedPath, newKeyID string) (string, error) {
	current, err := os.ReadFile(fp.path)
	if err != nil {
		return "", fmt.Errorf("read active signing key for backup: %w", err)
	}
	oldPriv, err := parseRSAPrivateKeyPEM(current, fp.passphrase)
	if err != nil {
		return "", fmt.Errorf("active signing key does not parse; refusing to rotate over it: %w", err)
	}
	oldKeyID, err := licensingcrypto.SigningKeyID(&oldPriv.PublicKey)
	if err != nil {
		return "", err
	}
	backupPath := fp.path + ".prev-" + oldKeyID[:12] + ".pem"
	if err := writeFileExclusiveSync(backupPath, current, 0o600); err != nil {
		if errors.Is(err, os.ErrExist) {
			backupPath = fmt.Sprintf("%s.prev-%s-%d.pem", fp.path, oldKeyID[:12], time.Now().UnixNano())
			if err := writeFileExclusiveSync(backupPath, current, 0o600); err != nil {
				return "", fmt.Errorf("back up active signing key: %w", err)
			}
		} else {
			return "", fmt.Errorf("back up active signing key: %w", err)
		}
	}
	rollback := func(cause error) (string, error) {
		backup, readErr := os.ReadFile(backupPath)
		if readErr != nil {
			return backupPath, fmt.Errorf("%v; ROLLBACK FAILED reading backup %s: %w — restore it manually before restarting", cause, backupPath, readErr)
		}
		tmp := fp.path + ".rollback.tmp"
		_ = os.Remove(tmp)
		if err := writeFileExclusiveSync(tmp, backup, 0o600); err != nil {
			return backupPath, fmt.Errorf("%v; ROLLBACK FAILED writing %s: %w — restore %s manually", cause, tmp, err, backupPath)
		}
		if err := os.Rename(tmp, fp.path); err != nil {
			return backupPath, fmt.Errorf("%v; ROLLBACK FAILED renaming over %s: %w — restore %s manually", cause, fp.path, err, backupPath)
		}
		if err := fp.Reload(); err != nil {
			return backupPath, fmt.Errorf("%v; rollback restored the key file but reload failed: %w — restart the server", cause, err)
		}
		return backupPath, cause
	}
	if err := os.Rename(stagedPath, fp.path); err != nil {
		return "", fmt.Errorf("activate staged signing key: %w", err)
	}
	if err := fp.Reload(); err != nil {
		return rollback(fmt.Errorf("reload after activation failed: %w", err))
	}
	activeID, err := licensingcrypto.SigningKeyID(fp.PublicKey())
	if err != nil || activeID != newKeyID {
		return rollback(fmt.Errorf("activated key id %q does not match staged key %q", activeID, newKeyID))
	}
	return backupPath, nil
}

// RevokeOnlineSigningKey issues a signed revocation statement for
// keyID (signed by the current key) and persists the revocation so
// the revocation manifest and IsSigningKeyRevoked include it. The
// active key cannot revoke itself.
func RevokeOnlineSigningKey(provider SigningProvider, keyID string, lifetime time.Duration) (*licensingcrypto.KeyRevocationStatement, string, error) {
	if provider == nil || provider.PublicKey() == nil {
		return nil, "", fmt.Errorf("signing provider is not configured")
	}
	keyID = strings.ToLower(strings.TrimSpace(keyID))
	if len(keyID) != 64 {
		return nil, "", fmt.Errorf("key_id must be a 64-character hex key id")
	}
	if _, err := hex.DecodeString(keyID); err != nil {
		return nil, "", fmt.Errorf("key_id must be hex")
	}
	lifetime, err := normalizeStatementLifetime(lifetime)
	if err != nil {
		return nil, "", err
	}
	currentID, err := licensingcrypto.SigningKeyID(provider.PublicKey())
	if err != nil {
		return nil, "", err
	}
	if keyID == currentID {
		return nil, "", ErrOnlineKeySelfRevoke
	}
	statement, err := licensingcrypto.SignKeyRevocation(currentID, []string{keyID}, lifetime, provider.Sign)
	if err != nil {
		return nil, "", err
	}
	if err := statement.Verify(provider.PublicKey(), time.Now().UTC()); err != nil {
		return nil, "", fmt.Errorf("generated revocation does not verify: %w", err)
	}
	path, err := recordRevokedOnlineKey(revokedOnlineKeyRecord{
		KeyID: keyID, RevokedAt: time.Now().UTC(), SignerKeyID: currentID, Statement: statement,
	})
	if err != nil {
		return nil, "", fmt.Errorf("persist revocation: %w", err)
	}
	return statement, path, nil
}

// ---------------------------------------------------------------------
// HTTP operator handlers
// ---------------------------------------------------------------------

// requireSuperadminScope enforces the superadmin scope (admin:*) for
// operator mutations. Session superadmins carry it via their role;
// API keys must literally hold admin:* (signing:write is not enough
// to rotate or revoke the trust anchor).
func (s *Server) requireSuperadminScope(w http.ResponseWriter, r *http.Request) (*adminActor, bool) {
	actor := s.actorFromRequest(r)
	if actor == nil {
		s.respondError(w, http.StatusUnauthorized, "Unauthorized")
		return nil, false
	}
	if !auth.ScopesAllow(actor.Scopes, "admin:*") {
		s.respondError(w, http.StatusForbidden, "Forbidden: superadmin scope required")
		s.auditUnauthorized(r, "admin:*")
		return nil, false
	}
	return actor, true
}

func (s *Server) operatorAudit(ctx context.Context, r *http.Request, actor *adminActor, action, resourceID, result string, metadata map[string]string) error {
	event := audit.NewEvent(audit.EventAdminAction, audit.SeverityWarning, action, "operator action: "+action).
		WithActor(actor.UserID, "admin", clientIP(r)).
		WithResource(resourceID, "online_signing_key").WithResult(result).
		WithMetadata("via", actor.Via)
	for key, value := range metadata {
		event = event.WithMetadata(key, value)
	}
	return s.auditLogErr(ctx, event)
}

// handleOnlineSigningKey serves GET /api/admin/online-signing-key.
func (s *Server) handleOnlineSigningKey(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	status, err := OnlineSigningKeyStatusFor(s.lm.signer)
	if err != nil {
		s.respondInternalError(w, "online signing key status", err)
		return
	}
	s.respondJSON(w, http.StatusOK, status)
}

// handleOnlineSigningKeyActions serves
// POST /api/admin/online-signing-key/{rotate,activate,revoke}.
// Superadmin scope + step-up MFA (session) + pre-mutation audit.
func (s *Server) handleOnlineSigningKeyActions(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	actor, ok := s.requireSuperadminScope(w, r)
	if !ok {
		return
	}
	action := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/admin/online-signing-key/"), "/")
	ctx := r.Context()
	var req struct {
		Activate     bool   `json:"activate,omitempty"`
		NewKeyID     string `json:"new_key_id,omitempty"`
		KeyID        string `json:"key_id,omitempty"`
		LifetimeDays int    `json:"lifetime_days,omitempty"`
	}
	if r.ContentLength != 0 && !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return
	}
	if req.LifetimeDays < 0 || req.LifetimeDays > 90 {
		s.respondError(w, http.StatusBadRequest, "lifetime_days must be within [0, 90]")
		return
	}
	lifetime := time.Duration(req.LifetimeDays) * 24 * time.Hour
	resourceID := strings.TrimSpace(req.KeyID)
	if resourceID == "" {
		resourceID = strings.TrimSpace(req.NewKeyID)
	}
	auditAction := "online_signing_key_" + action
	switch action {
	case "rotate", "activate", "revoke":
	default:
		http.NotFound(w, r)
		return
	}
	if err := s.operatorAudit(ctx, r, actor, auditAction, resourceID, "attempt", nil); err != nil {
		s.respondInternalError(w, "audit "+auditAction, err)
		return
	}
	fail := func(status int, err error) {
		_ = s.operatorAudit(ctx, r, actor, auditAction, resourceID, "failure", map[string]string{"error": err.Error()})
		s.respondError(w, status, err.Error())
	}
	switch action {
	case "rotate":
		result, err := RotateOnlineSigningKey(s.lm.signer, lifetime, req.Activate)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, ErrOnlineKeyRotationUnsupported) {
				status = http.StatusConflict
			}
			fail(status, err)
			return
		}
		if result.Activated {
			s.refreshPublicKeyFile()
		}
		_ = s.operatorAudit(ctx, r, actor, auditAction, result.NewKeyID, "success", map[string]string{
			"old_key_id": result.OldKeyID, "activated": fmt.Sprintf("%t", result.Activated),
		})
		s.respondJSON(w, http.StatusOK, result)
	case "activate":
		result, err := ActivateStagedOnlineSigningKey(s.lm.signer, req.NewKeyID)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, ErrOnlineKeyRotationUnsupported) {
				status = http.StatusConflict
			}
			fail(status, err)
			return
		}
		s.refreshPublicKeyFile()
		_ = s.operatorAudit(ctx, r, actor, auditAction, result.NewKeyID, "success", map[string]string{
			"old_key_id": result.OldKeyID,
		})
		s.respondJSON(w, http.StatusOK, result)
	case "revoke":
		statement, path, err := RevokeOnlineSigningKey(s.lm.signer, req.KeyID, lifetime)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, ErrOnlineKeySelfRevoke) {
				status = http.StatusConflict
			}
			fail(status, err)
			return
		}
		_ = s.operatorAudit(ctx, r, actor, auditAction, strings.ToLower(strings.TrimSpace(req.KeyID)), "success", map[string]string{
			"signer_key_id": statement.SignerKeyID, "revoked_keys_file": path,
		})
		s.respondJSON(w, http.StatusOK, map[string]any{
			"revocation":        statement,
			"revoked_keys_file": path,
			"manifest_includes": true,
		})
	}
}

// refreshPublicKeyFile rewrites the provisioned public-key file after
// activation so out-of-band provisioning sees the new key. Best
// effort: the transition statement is the authoritative overlap path.
func (s *Server) refreshPublicKeyFile() {
	if s.lm == nil {
		return
	}
	if path, err := s.lm.savePublicKey(); err == nil {
		s.lm.mu.Lock()
		s.lm.publicKeyPath = path
		s.lm.mu.Unlock()
	}
}

// webSessionRevoker is implemented by the web session layer.
type webSessionRevoker interface {
	RevokeUserSessions(userID, exceptID string)
}

// handleRevokeAllAdminSessions serves
// POST /api/admin/sessions/revoke-all {user_id?}: revokes every admin
// session for one admin, or for every admin when user_id is omitted.
// Covers shared-state sessions (SharedSessionKindAdmin) and the web
// layer's sessions. Superadmin scope + step-up MFA + audit.
func (s *Server) handleRevokeAllAdminSessions(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r) {
		return
	}
	if !s.authorizeAdmin(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		s.respondError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	actor, ok := s.requireSuperadminScope(w, r)
	if !ok {
		return
	}
	var req struct {
		UserID string `json:"user_id,omitempty"`
	}
	if r.ContentLength != 0 && !s.decodeJSONBody(w, r, &req, maxAdminPayloadBytes) {
		return
	}
	ctx := r.Context()
	targets := []string{}
	if userID := strings.TrimSpace(req.UserID); userID != "" {
		targets = append(targets, userID)
	} else {
		users, err := s.lm.ListAdminUsers(ctx)
		if err != nil {
			s.respondInternalError(w, "list admin users", err)
			return
		}
		for _, user := range users {
			targets = append(targets, user.ID)
		}
	}
	if err := s.operatorAudit(ctx, r, actor, "admin_sessions_revoke_all", strings.TrimSpace(req.UserID), "attempt",
		map[string]string{"targets": fmt.Sprintf("%d", len(targets))}); err != nil {
		s.respondInternalError(w, "audit revoke-all admin sessions", err)
		return
	}
	shared, hasShared := s.lm.Storage().(SharedStateStorage)
	revoker, hasWebRevoker := s.sessionValidator.(webSessionRevoker)
	if !hasShared && !hasWebRevoker {
		s.respondError(w, http.StatusServiceUnavailable, "no session store available to revoke")
		return
	}
	now := time.Now().UTC()
	var sharedRevoked int64
	for _, userID := range targets {
		if hasShared {
			count, err := shared.RevokeSharedSessionsForSubject(ctx, SharedSessionKindAdmin, userID, now)
			if err != nil {
				_ = s.operatorAudit(ctx, r, actor, "admin_sessions_revoke_all", userID, "failure",
					map[string]string{"error": err.Error()})
				s.respondInternalError(w, "revoke shared admin sessions", err)
				return
			}
			sharedRevoked += count
		}
		if hasWebRevoker {
			revoker.RevokeUserSessions(userID, "")
		}
	}
	_ = s.operatorAudit(ctx, r, actor, "admin_sessions_revoke_all", strings.TrimSpace(req.UserID), "success",
		map[string]string{"targets": fmt.Sprintf("%d", len(targets)), "shared_sessions_revoked": fmt.Sprintf("%d", sharedRevoked)})
	s.respondJSON(w, http.StatusOK, map[string]any{
		"users_affected":          len(targets),
		"shared_sessions_revoked": sharedRevoked,
		"web_sessions_revoked":    hasWebRevoker,
		"shared_store_available":  hasShared,
	})
}
