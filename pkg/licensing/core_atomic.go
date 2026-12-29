package licensing

// Concurrency control for license-core mutations (0.2.0).
//
// Lock ordering (never take these in a different order):
//   coupon -> trial -> license -> offline token -> storage transaction
// Every license mutation serializes on the normalized license-key lock,
// including ID-addressed paths (which first load unlocked to learn the
// key, then lock, then re-read). This makes activate-by-key and
// revoke-by-ID serialize within the process.
//
import (
	"context"
	"errors"
	"hash/fnv"
	"sync"
)

// The storage layer provides AtomicStorage (store_atomic.go): WithTx
// (SQLite BEGIN IMMEDIATE; storage calls with the tx ctx join the
// transaction), conditional-update primitives (SpendReplacementToken,
// ConsumeOfflineTokenUse, RedeemCouponAtomic, SaveTrialLicenseAtomic,
// RevokeLicenseAtomic), and Version-CAS on Update* (ErrVersionConflict).
// Manager mutation paths use those primitives when the storage
// implements them, inside WithTx, re-reading and re-verifying state
// (revoked/expired/seat count/token unused) inside the transaction
// before writing. That makes check+write atomic across processes
// sharing one SQLite database.
//
// When storage does not implement AtomicStorage, paths fall back to
// the process-local striped locks below plus CAS retry on
// ErrVersionConflict. That fallback is NOT multi-instance safe; run a
// single server instance per database in that case. In-memory storage
// WithTx also does not isolate concurrent writers, so the striped
// locks remain the in-process serializer there.

// coreLocks is a striped mutex set; the zero value is usable so
// LicenseManager values constructed directly in tests still lock.
type coreLocks struct {
	stripes [256]sync.Mutex
}

func (l *coreLocks) lock(key string) func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	mu := &l.stripes[h.Sum32()%256]
	mu.Lock()
	return mu.Unlock
}

func (lm *LicenseManager) lockLicenseKey(licenseKey string) func() {
	return lm.locks.lock("license:" + normalizeLicenseKey(licenseKey))
}

func (lm *LicenseManager) lockCoupon(codeHash string) func() {
	return lm.locks.lock("coupon:" + codeHash)
}

func (lm *LicenseManager) lockTrial(identity string) func() {
	return lm.locks.lock("trial:" + identity)
}

func (lm *LicenseManager) lockOfflineToken(storedToken string) func() {
	return lm.locks.lock("offline-token:" + storedToken)
}

// atomicStorage returns the storage's atomic primitives, if implemented.
func (lm *LicenseManager) atomicStorage() (AtomicStorage, bool) {
	atomic, ok := lm.storage.(AtomicStorage)
	return atomic, ok
}

// withTx runs fn inside the storage transaction when available;
// otherwise fn runs directly (callers hold the striped lock).
func (lm *LicenseManager) withTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if atomic, ok := lm.atomicStorage(); ok {
		return atomic.WithTx(ctx, fn)
	}
	return fn(ctx)
}

func isVersionConflict(err error) bool {
	return errors.Is(err, ErrVersionConflict)
}

// retryOnVersionConflict re-runs attempt when it fails with a CAS
// version conflict, up to maxAttempts. Each attempt must re-read and
// re-verify state; it must not reuse a stale record.
func retryOnVersionConflict(maxAttempts int, attempt func() error) error {
	var err error
	for i := 0; i < maxAttempts; i++ {
		err = attempt()
		if err == nil || !isVersionConflict(err) {
			return err
		}
	}
	return err
}

// mutateLicenseByID runs fn against a freshly loaded license under the
// per-license lock, inside a storage transaction when available, with
// CAS-conflict retry, and persists the result. fn must re-check all
// state it depends on; it may run more than once on conflict retry.
func (lm *LicenseManager) mutateLicenseByID(ctx context.Context, licenseID string, fn func(ctx context.Context, license *License) error) (*License, error) {
	preliminary, err := lm.storage.GetLicense(ctx, licenseID)
	if err != nil {
		return nil, err
	}
	unlock := lm.lockLicenseKey(preliminary.LicenseKey)
	defer unlock()
	return lm.mutateLicenseByIDLocked(ctx, licenseID, fn)
}

// mutateLicenseByIDLocked is mutateLicenseByID for callers already
// holding the per-license lock.
func (lm *LicenseManager) mutateLicenseByIDLocked(ctx context.Context, licenseID string, fn func(ctx context.Context, license *License) error) (*License, error) {
	var result *License
	err := retryOnVersionConflict(5, func() error {
		return lm.withTx(ctx, func(ctx context.Context) error {
			license, err := lm.storage.GetLicense(ctx, licenseID)
			if err != nil {
				return err
			}
			if err := fn(ctx, license); err != nil {
				return err
			}
			refreshLicenseDeviceStats(license)
			if err := lm.storage.UpdateLicense(ctx, license); err != nil {
				return err
			}
			result = license
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
