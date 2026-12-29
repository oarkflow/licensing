package licensing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	email "github.com/oarkflow/licensing/pkg/email"
	"github.com/oarkflow/squealx"
)

// Atomicity primitives (0.2.0). Other workers should type-assert Storage to
// AtomicStorage and use these instead of read-modify-write through the
// legacy full-row Update* methods on hot/contended paths:
//
//   - ActivateDeviceSeat: seat check + device insert in one transaction.
//   - TouchDevice: targeted last-seen update (no delete/reinsert-all).
//   - MarkInvoicePaidAtomic: invoice->paid + subscription + license expiry
//     in one transaction; idempotent; never un-revokes a license.
//   - ClaimInvoiceForCapture: lease so two billing runs cannot double-capture.
//   - SpendReplacementToken / ConsumeOfflineTokenUse: single conditional UPDATE.
//   - RedeemCouponAtomic: limit checks + redemption insert in one transaction.
//   - ClaimBillingWebhookEvent: failed events are re-claimable, processed are not.
//   - SaveTrialLicenseAtomic: license + trial registry in one transaction.
//   - WithTx: spanning transaction; storage methods called with the ctx
//     passed to fn join the transaction (SQLite: BEGIN IMMEDIATE).
//
// Update* methods are CAS when the struct's Version > 0 (reads populate it)
// and fail with ErrVersionConflict on a lost update.
var (
	ErrVersionConflict       = errors.New("version conflict: row was modified concurrently")
	ErrSeatLimitReached      = errors.New("seat limit reached")
	ErrProductInUse          = errors.New("product/plan/subscription is in use and cannot be deleted")
	ErrCouponAlreadyRedeemed = errors.New("coupon already redeemed for this license")
	ErrCouponLimitReached    = errors.New("coupon redemption limit reached")
	ErrTokenAlreadySpent     = errors.New("token already spent, revoked, or expired")
	ErrOfflineTokenExhausted = errors.New("offline token exhausted, revoked, or expired")
	ErrInvoiceNotPayable     = errors.New("invoice is not in a payable state")
)

// Page bounds list queries. Limit is clamped to [1,500], default 100.
type Page struct {
	Limit  int
	Offset int
}

func (p Page) normalized() (limit, offset int) {
	limit = p.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	offset = p.Offset
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// MarkInvoicePaidResult reports the outcome of MarkInvoicePaidAtomic.
type MarkInvoicePaidResult struct {
	AlreadyPaid    bool
	InvoiceID      string
	SubscriptionID string
	LicenseID      string
	PeriodEnd      time.Time
}

// AtomicStorage is implemented by SQLiteStorage, InMemoryStorage, and
// PersistentStorage.
type AtomicStorage interface {
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
	ActivateDeviceSeat(ctx context.Context, licenseID string, device *LicenseDevice) (created bool, err error)
	TouchDevice(ctx context.Context, licenseID string, device *LicenseDevice) error
	RevokeLicenseAtomic(ctx context.Context, licenseID, reason string, at time.Time) (changed bool, err error)
	MarkInvoicePaidAtomic(ctx context.Context, invoiceID, gatewayPaymentIntentID string, now time.Time) (*MarkInvoicePaidResult, error)
	ClaimInvoiceForCapture(ctx context.Context, invoiceID, claimToken string, now time.Time, lease time.Duration) (claimed bool, err error)
	ReleaseInvoiceClaim(ctx context.Context, invoiceID, claimToken string) error
	SpendReplacementToken(ctx context.Context, tokenHash, replacementFingerprint string, now time.Time) (*DeviceReplacementToken, error)
	ConsumeOfflineTokenUse(ctx context.Context, token string, now time.Time) (remaining int, err error)
	RedeemCouponAtomic(ctx context.Context, redemption *CouponRedemption, maxRedemptions, maxPerClient int) error
	ClaimBillingWebhookEvent(ctx context.Context, event *BillingWebhookEvent, now time.Time) (claimed bool, existing *BillingWebhookEvent, err error)
	SaveTrialLicenseAtomic(ctx context.Context, license *License, trial *DeviceTrial) error
	AcquireSchedulerLease(ctx context.Context, name, owner string, ttl time.Duration, now time.Time) (acquired bool, err error)
	ReleaseSchedulerLease(ctx context.Context, name, owner string) error
	RequeueStuckEmails(ctx context.Context, stuckBefore time.Time) (requeued int64, err error)
	TouchAPIKeyLastUsed(ctx context.Context, keyID string, now time.Time) (written bool, err error)
	ListLicensesPage(ctx context.Context, page Page) ([]*License, error)
	ListClientsPage(ctx context.Context, page Page) ([]*Client, error)
	ListSubscriptionsPage(ctx context.Context, page Page) ([]*Subscription, error)
	ListProductsPage(ctx context.Context, page Page) ([]*Product, error)
}

var (
	_ AtomicStorage = (*SQLiteStorage)(nil)
	_ AtomicStorage = (*InMemoryStorage)(nil)
	_ AtomicStorage = (*PersistentStorage)(nil)
)

// LicenseActivationStateStorage is the targeted license-row update the
// activation/verify paths use after ActivateDeviceSeat/TouchDevice, so
// they no longer rewrite the whole license (delete/reinsert of every
// device and authorized user) on each check-in. It persists only
// activation/check-policy/entitlement fields, refuses to touch a
// revoked license, and never modifies devices, expiry, or revocation.
type LicenseActivationStateStorage interface {
	UpdateLicenseActivationState(ctx context.Context, license *License) error
	// MarkDeviceReplaced flips one device to replaced (replacement-token
	// flow) so its seat frees before ActivateDeviceSeat registers the
	// new device, all inside the caller's transaction.
	MarkDeviceReplaced(ctx context.Context, licenseID, oldFingerprint, newFingerprint, replacementTokenID string) error
}

var (
	_ LicenseActivationStateStorage = (*SQLiteStorage)(nil)
	_ LicenseActivationStateStorage = (*InMemoryStorage)(nil)
	_ LicenseActivationStateStorage = (*PersistentStorage)(nil)
)

func validateLicenseForWrite(license *License) error {
	if license == nil {
		return fmt.Errorf("license is nil")
	}
	if strings.TrimSpace(license.ID) == "" || strings.TrimSpace(license.ClientID) == "" || strings.TrimSpace(license.LicenseKey) == "" {
		// Refuse partial-row writes (e.g. License{ID:..., IsRevoked:true}):
		// they wipe client/key/expiry on backends without FK protection.
		return fmt.Errorf("license id, client_id and license_key are required for write")
	}
	return nil
}

// ---- transaction plumbing (SQLite) ----

type sqlQuerier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (squealx.SQLRows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) squealx.SQLRow
	PrepareContext(ctx context.Context, query string) (squealx.SQLStmt, error)
}

type txContextKey struct{}

// q returns the transaction bound to ctx, or the pool.
func (s *SQLiteStorage) q(ctx context.Context) sqlQuerier {
	if tx, ok := ctx.Value(txContextKey{}).(squealx.SQLTx); ok && tx != nil {
		return tx
	}
	return s.db
}

// WithTx runs fn in a BEGIN IMMEDIATE transaction. Storage methods called
// with the ctx passed to fn join the transaction. Nested WithTx joins the
// outer transaction (only the outermost commits/rolls back).
func (s *SQLiteStorage) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if _, ok := ctx.Value(txContextKey{}).(squealx.SQLTx); ok {
		return fn(ctx)
	}
	// BEGIN IMMEDIATE can surface SQLITE_BUSY under multi-process
	// writer contention despite busy_timeout; retrying the begin is
	// safe because fn has not run yet.
	var tx squealx.SQLTx
	err := withSQLiteBusyRetry(ctx, func() error {
		var err error
		tx, err = s.db.BeginTx(ctx, nil)
		return err
	})
	if err != nil {
		return err
	}
	if err := fn(context.WithValue(ctx, txContextKey{}, tx)); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStorage) getLicenseVersionTx(ctx context.Context, tx squealx.SQLTx, licenseID string) (int64, error) {
	var v int64
	err := tx.QueryRowContext(ctx, `SELECT version FROM licenses WHERE id = ?`, licenseID).Scan(&v)
	return v, err
}

// ---- entitlement cache (SQLite) ----

func (s *SQLiteStorage) cachedEntitlements(productID, planID string) *LicenseEntitlements {
	s.entMu.RLock()
	entry, ok := s.entCache[productID+"|"+planID]
	s.entMu.RUnlock()
	if !ok || time.Now().After(entry.expires) {
		return nil
	}
	return cloneEntitlements(entry.value)
}

func (s *SQLiteStorage) storeEntitlements(productID, planID string, ent *LicenseEntitlements) {
	s.entMu.Lock()
	defer s.entMu.Unlock()
	if s.entCache == nil {
		s.entCache = make(map[string]entitlementCacheEntry)
	}
	s.entCache[productID+"|"+planID] = entitlementCacheEntry{value: cloneEntitlements(ent), expires: time.Now().Add(60 * time.Second)}
}

func (s *SQLiteStorage) invalidateEntitlements() {
	s.entMu.Lock()
	defer s.entMu.Unlock()
	s.entCache = make(map[string]entitlementCacheEntry)
}

func cloneEntitlements(ent *LicenseEntitlements) *LicenseEntitlements {
	if ent == nil {
		return nil
	}
	data, err := json.Marshal(ent)
	if err != nil {
		return nil
	}
	var out LicenseEntitlements
	if err := json.Unmarshal(data, &out); err != nil {
		return nil
	}
	return &out
}

var _ = email.MessageStatusQueued
