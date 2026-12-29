package licensing

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	email "github.com/oarkflow/licensing/pkg/email"
)

// In-memory AtomicStorage implementation. Each primitive holds the storage
// mutex for its whole check-and-write, giving the same atomicity contract
// as SQLite within one process.

// WithTx snapshots state and rolls back on error. It does not isolate
// against concurrent writers (development backend); use SQLite in prod.
func (s *InMemoryStorage) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	before := s.snapshot()
	if err := fn(ctx); err != nil {
		s.loadSnapshot(before)
		return err
	}
	return nil
}

// applyDeviceTouch copies mutable device fields onto the stored row
// (mirror of touchDeviceSQL): only non-empty incoming values overwrite,
// so a bare last-seen touch cannot wipe enrollment or transport keys.
func applyDeviceTouch(existing, device *LicenseDevice, now time.Time) {
	existing.LastSeenAt = now
	if device.LastIP != "" {
		existing.LastIP = device.LastIP
	}
	if device.LastUserAgent != "" {
		existing.LastUserAgent = device.LastUserAgent
	}
	if device.AppVersion != "" {
		existing.AppVersion = device.AppVersion
	}
	if device.HardwareFingerprint != "" {
		existing.HardwareFingerprint = device.HardwareFingerprint
	}
	if device.HardwareConfidence != "" {
		existing.HardwareConfidence = device.HardwareConfidence
	}
	if device.Label != "" {
		existing.Label = device.Label
	}
	if len(device.TransportKey) > 0 {
		existing.TransportKey = append([]byte(nil), device.TransportKey...)
	}
	if device.ProofVersion > 0 {
		existing.ProofVersion = device.ProofVersion
	}
	if device.DeviceKeyID != "" {
		existing.DeviceKeyID = device.DeviceKeyID
	}
	if len(device.DevicePublicKey) > 0 {
		existing.DevicePublicKey = append([]byte(nil), device.DevicePublicKey...)
	}
	if device.PublicKeyAlgorithm != "" {
		existing.PublicKeyAlgorithm = device.PublicKeyAlgorithm
	}
	if device.KeyProvider != "" {
		existing.KeyProvider = device.KeyProvider
	}
	if device.AttestationType != "" {
		existing.AttestationType = device.AttestationType
	}
	if device.AttestationStatus != "" {
		existing.AttestationStatus = device.AttestationStatus
	}
	if !device.LastProofAt.IsZero() {
		existing.LastProofAt = device.LastProofAt
	}
}

func (s *InMemoryStorage) ActivateDeviceSeat(_ context.Context, licenseID string, device *LicenseDevice) (bool, error) {
	if device == nil || strings.TrimSpace(device.Fingerprint) == "" {
		return false, fmt.Errorf("device fingerprint is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	license, ok := s.licenses[licenseID]
	if !ok {
		return false, errLicenseMissing
	}
	if license.IsRevoked {
		return false, fmt.Errorf("license is revoked")
	}
	now := device.LastSeenAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !license.ExpiresAt.IsZero() && now.After(license.ExpiresAt) {
		return false, fmt.Errorf("license is expired")
	}
	if license.Devices == nil {
		license.Devices = make(map[string]*LicenseDevice)
	}
	if existing, ok := license.Devices[device.Fingerprint]; ok && existing != nil {
		if normalizeDeviceStatus(existing.Status) != DeviceStatusTrusted {
			return false, fmt.Errorf("device is %s", normalizeDeviceStatus(existing.Status))
		}
		applyDeviceTouch(existing, device, now)
		return false, nil
	}
	if normalizeDeviceStatus(device.Status) != DeviceStatusTrusted {
		return false, fmt.Errorf("device status %q cannot take a seat", device.Status)
	}
	maxDevices := effectiveMaxDevices(license.MaxDevices)
	used := 0
	for _, d := range license.Devices {
		if d != nil && (normalizeDeviceStatus(d.Status) == DeviceStatusTrusted || normalizeDeviceStatus(d.Status) == DeviceStatusReplacementPending) {
			used++
		}
	}
	if used >= maxDevices {
		return false, ErrSeatLimitReached
	}
	clone := *device
	clone.TransportKey = append([]byte(nil), device.TransportKey...)
	clone.DevicePublicKey = append([]byte(nil), device.DevicePublicKey...)
	if clone.ActivatedAt.IsZero() {
		clone.ActivatedAt = now
	}
	clone.LastSeenAt = now
	clone.Status = normalizeDeviceStatus(clone.Status)
	license.Devices[device.Fingerprint] = &clone
	license.IsActivated = true
	license.LastActivatedAt = now
	license.Version++
	refreshLicenseDeviceStats(license)
	return true, nil
}

func (s *InMemoryStorage) TouchDevice(_ context.Context, licenseID string, device *LicenseDevice) error {
	if device == nil || strings.TrimSpace(device.Fingerprint) == "" {
		return fmt.Errorf("device fingerprint is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	license, ok := s.licenses[licenseID]
	if !ok {
		return errLicenseMissing
	}
	existing, ok := license.Devices[device.Fingerprint]
	if !ok || existing == nil {
		return fmt.Errorf("device not found for license")
	}
	if normalizeDeviceStatus(existing.Status) != DeviceStatusTrusted {
		return fmt.Errorf("device is %s", normalizeDeviceStatus(existing.Status))
	}
	now := device.LastSeenAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	applyDeviceTouch(existing, device, now)
	return nil
}

func (s *InMemoryStorage) UpdateLicenseActivationState(_ context.Context, license *License) error {
	if license == nil || strings.TrimSpace(license.ID) == "" {
		return fmt.Errorf("license id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.licenses[license.ID]
	if !ok || stored.IsRevoked {
		return fmt.Errorf("license not found or revoked")
	}
	stored.IsActivated = true
	stored.LastActivatedAt = license.LastActivatedAt
	if license.ProductID != "" {
		stored.ProductID = license.ProductID
	}
	if license.PlanID != "" {
		stored.PlanID = license.PlanID
	}
	stored.MaxDevices = effectiveMaxDevices(license.MaxDevices)
	stored.CheckMode = normalizeCheckMode(license.CheckMode)
	stored.CheckIntervalSecs = license.CheckIntervalSecs
	stored.NextCheckAt = license.NextCheckAt
	stored.LastCheckAt = license.LastCheckAt
	if license.Entitlements != nil {
		stored.Entitlements = cloneEntitlements(license.Entitlements)
	}
	stored.Version++
	refreshLicenseDeviceStats(stored)
	return nil
}

func (s *InMemoryStorage) MarkDeviceReplaced(_ context.Context, licenseID, oldFingerprint, newFingerprint, replacementTokenID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	license, ok := s.licenses[licenseID]
	if !ok {
		return errLicenseMissing
	}
	device, ok := license.Devices[oldFingerprint]
	if !ok || device == nil {
		return fmt.Errorf("replacement source device not found")
	}
	if status := normalizeDeviceStatus(device.Status); status != DeviceStatusTrusted && status != DeviceStatusReplacementPending {
		return fmt.Errorf("device is %s and cannot be replaced", status)
	}
	device.Status = DeviceStatusReplaced
	device.ReplacedByFingerprint = newFingerprint
	device.ReplacementTokenID = replacementTokenID
	refreshLicenseDeviceStats(license)
	return nil
}

func (s *InMemoryStorage) RevokeLicenseAtomic(_ context.Context, licenseID, reason string, at time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	license, ok := s.licenses[licenseID]
	if !ok {
		return false, errLicenseMissing
	}
	if license.IsRevoked {
		return false, nil
	}
	license.IsRevoked = true
	license.RevokedAt = at
	license.RevokeReason = reason
	license.Version++
	return true, nil
}

func (s *InMemoryStorage) MarkInvoicePaidAtomic(_ context.Context, invoiceID, gatewayPaymentIntentID string, now time.Time) (*MarkInvoicePaidResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	invoice, ok := s.billingInvoices[invoiceID]
	if !ok {
		return nil, errBillingInvoiceMissing
	}
	alreadyPaid := invoice.Status == InvoiceStatusPaid
	if !alreadyPaid {
		switch invoice.Status {
		case InvoiceStatusOpen, InvoiceStatusPendingPayment, InvoiceStatusPaymentFailed:
		default:
			return nil, fmt.Errorf("%w: status %q", ErrInvoiceNotPayable, invoice.Status)
		}
		invoice.Status = InvoiceStatusPaid
		invoice.PaidAt = now
		if gatewayPaymentIntentID != "" {
			invoice.GatewayInvoiceID = gatewayPaymentIntentID
		}
		invoice.NextPaymentAttemptAt = time.Time{}
		invoice.UpdatedAt = now
		delete(s.invoiceClaims, invoiceID)
	}
	sub, ok := s.subscriptions[invoice.SubscriptionID]
	if !ok {
		return nil, errSubscriptionMissing
	}
	if sub.Status != SubscriptionStatusCancelled {
		sub.Status = SubscriptionStatusActive
	}
	sub.FailureCount = 0
	if invoice.PeriodEnd.After(sub.EndDate) {
		sub.EndDate = invoice.PeriodEnd
	}
	if invoice.PeriodEnd.After(sub.NextBillingDate) {
		sub.NextBillingDate = invoice.PeriodEnd
	}
	if sub.ApprovalStatus == ApprovalStatusPending {
		sub.ApprovalStatus = ApprovalStatusApproved
	}
	sub.LastReminderAt = time.Time{}
	sub.NextReminderAt = time.Time{}
	sub.UpdatedAt = now
	sub.Version++
	result := &MarkInvoicePaidResult{AlreadyPaid: alreadyPaid, InvoiceID: invoiceID, SubscriptionID: sub.ID, LicenseID: sub.LicenseID, PeriodEnd: invoice.PeriodEnd}
	if sub.LicenseID != "" && sub.Status != SubscriptionStatusCancelled {
		license, ok := s.licenses[sub.LicenseID]
		if !ok {
			return nil, errLicenseMissing
		}
		if invoice.PeriodEnd.After(license.ExpiresAt) {
			license.ExpiresAt = invoice.PeriodEnd // never un-revoke
			license.Version++
		}
	}
	return result, nil
}

func (s *InMemoryStorage) ClaimInvoiceForCapture(_ context.Context, invoiceID, claimToken string, now time.Time, lease time.Duration) (bool, error) {
	if strings.TrimSpace(claimToken) == "" {
		return false, fmt.Errorf("claim token is required")
	}
	if lease <= 0 {
		lease = 10 * time.Minute
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	invoice, ok := s.billingInvoices[invoiceID]
	if !ok {
		return false, errBillingInvoiceMissing
	}
	switch invoice.Status {
	case InvoiceStatusOpen, InvoiceStatusPaymentFailed, InvoiceStatusPendingPayment:
	default:
		return false, nil
	}
	if !invoice.NextPaymentAttemptAt.IsZero() && invoice.NextPaymentAttemptAt.After(now) {
		return false, nil
	}
	if claim, ok := s.invoiceClaims[invoiceID]; ok && claim.expiresAt.After(now) && claim.token != claimToken {
		return false, nil
	}
	if s.invoiceClaims == nil {
		s.invoiceClaims = make(map[string]invoiceClaim)
	}
	s.invoiceClaims[invoiceID] = invoiceClaim{token: claimToken, expiresAt: now.Add(lease)}
	return true, nil
}

func (s *InMemoryStorage) ReleaseInvoiceClaim(_ context.Context, invoiceID, claimToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if claim, ok := s.invoiceClaims[invoiceID]; ok && claim.token == claimToken {
		delete(s.invoiceClaims, invoiceID)
	}
	return nil
}

func (s *InMemoryStorage) SpendReplacementToken(_ context.Context, tokenHash, replacementFingerprint string, now time.Time) (*DeviceReplacementToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.deviceReplacementTokensByHash[tokenHash]
	if !ok {
		return nil, ErrTokenAlreadySpent
	}
	token := s.deviceReplacementTokens[id]
	if token == nil || !token.UsedAt.IsZero() || !token.RevokedAt.IsZero() || !token.ExpiresAt.After(now) {
		return nil, ErrTokenAlreadySpent
	}
	token.UsedAt = now
	token.ReplacementFingerprint = replacementFingerprint
	return cloneDeviceReplacementToken(token), nil
}

func (s *InMemoryStorage) ConsumeOfflineTokenUse(_ context.Context, token string, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.offlineValidationTokens[token]
	if !ok || t.IsRevoked || !t.ValidUntil.After(now) || (t.MaxUses > 0 && t.UsageCount >= t.MaxUses) {
		return 0, ErrOfflineTokenExhausted
	}
	t.UsageCount++
	if t.MaxUses > 0 {
		return t.MaxUses - t.UsageCount, nil
	}
	return -1, nil
}

func (s *InMemoryStorage) RedeemCouponAtomic(_ context.Context, redemption *CouponRedemption, maxRedemptions, maxPerClient int) error {
	if redemption == nil {
		return fmt.Errorf("coupon redemption is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	total, perClient := 0, 0
	for _, existing := range s.couponRedemptions {
		if existing.CouponID == redemption.CouponID {
			total++
			if existing.ClientID == redemption.ClientID {
				perClient++
			}
			if existing.LicenseID == redemption.LicenseID {
				return ErrCouponAlreadyRedeemed
			}
		}
	}
	if maxRedemptions > 0 && total >= maxRedemptions {
		return ErrCouponLimitReached
	}
	if maxPerClient > 0 && perClient >= maxPerClient {
		return ErrCouponLimitReached
	}
	if _, exists := s.couponRedemptions[redemption.ID]; exists {
		return errCouponRedemptionExists
	}
	clone := cloneCouponRedemption(redemption)
	s.couponRedemptions[clone.ID] = clone
	s.couponRedemptionsByCoupon[clone.CouponID] = append(s.couponRedemptionsByCoupon[clone.CouponID], clone.ID)
	s.couponRedemptionsByLicense[clone.LicenseID] = append(s.couponRedemptionsByLicense[clone.LicenseID], clone.ID)
	s.couponRedemptionsByClient[clone.ClientID] = append(s.couponRedemptionsByClient[clone.ClientID], clone.ID)
	return nil
}

func (s *InMemoryStorage) ClaimBillingWebhookEvent(_ context.Context, event *BillingWebhookEvent, now time.Time) (bool, *BillingWebhookEvent, error) {
	if event == nil {
		return false, nil, fmt.Errorf("billing webhook event is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := billingWebhookProviderKey(event.GatewayID, event.EventID)
	if id, ok := s.billingWebhooksByProvider[key]; ok {
		existing := s.billingWebhooks[id]
		stale := existing.Status == WebhookStatusReceived && existing.UpdatedAt.Before(now.Add(-5*time.Minute))
		if existing.Status != WebhookStatusFailed && !stale {
			return false, cloneBillingWebhookEvent(existing), nil
		}
		existing.Status = WebhookStatusReceived
		existing.ErrorMessage = ""
		existing.UpdatedAt = now
		return true, cloneBillingWebhookEvent(existing), nil
	}
	clone := cloneBillingWebhookEvent(event)
	if clone.CreatedAt.IsZero() {
		clone.CreatedAt = now
	}
	if clone.ReceivedAt.IsZero() {
		clone.ReceivedAt = now
	}
	clone.UpdatedAt = now
	if clone.Status == "" {
		clone.Status = WebhookStatusReceived
	}
	s.billingWebhooks[clone.ID] = clone
	s.billingWebhooksByProvider[key] = clone.ID
	return true, cloneBillingWebhookEvent(clone), nil
}

func (s *InMemoryStorage) SaveTrialLicenseAtomic(ctx context.Context, license *License, trial *DeviceTrial) error {
	if trial == nil {
		return fmt.Errorf("device trial is nil")
	}
	return s.WithTx(ctx, func(ctx context.Context) error {
		if err := s.SaveLicense(ctx, license); err != nil {
			return err
		}
		return s.SaveDeviceTrial(ctx, trial)
	})
}

func (s *InMemoryStorage) AcquireSchedulerLease(_ context.Context, name, owner string, ttl time.Duration, now time.Time) (bool, error) {
	if ttl <= 0 {
		ttl = time.Minute
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.schedulerLeases == nil {
		s.schedulerLeases = make(map[string]schedulerLease)
	}
	if lease, ok := s.schedulerLeases[name]; ok && lease.expiresAt.After(now) && lease.owner != owner {
		return false, nil
	}
	s.schedulerLeases[name] = schedulerLease{owner: owner, expiresAt: now.Add(ttl)}
	return true, nil
}

func (s *InMemoryStorage) ReleaseSchedulerLease(_ context.Context, name, owner string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if lease, ok := s.schedulerLeases[name]; ok && lease.owner == owner {
		delete(s.schedulerLeases, name)
	}
	return nil
}

func (s *InMemoryStorage) RequeueStuckEmails(_ context.Context, stuckBefore time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	now := time.Now().UTC()
	for _, msg := range s.emailMessages {
		if msg.Status != email.MessageStatusSending || msg.LastAttemptAt.IsZero() || !msg.LastAttemptAt.Before(stuckBefore) {
			continue
		}
		msg.RetryCount++
		if msg.MaxRetries > 0 && msg.RetryCount >= msg.MaxRetries {
			msg.Status = email.MessageStatusFailed
		} else {
			msg.Status = email.MessageStatusQueued
			msg.NextAttemptAt = now
		}
		msg.LastError = "recovered from stuck sending state"
		msg.UpdatedAt = now
		n++
	}
	return n, nil
}

func (s *InMemoryStorage) TouchAPIKeyLastUsed(_ context.Context, keyID string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.apiKeys[keyID]
	if !ok {
		return false, errAPIKeyMissing
	}
	if !key.LastUsed.IsZero() && key.LastUsed.After(now.Add(-time.Minute)) {
		return false, nil
	}
	key.LastUsed = now
	return true, nil
}

func pageSlice[T any](items []T, page Page) []T {
	limit, offset := page.normalized()
	if offset >= len(items) {
		return nil
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}

func (s *InMemoryStorage) ListLicensesPage(_ context.Context, page Page) ([]*License, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]*License, 0, len(s.licenses))
	for _, v := range s.licenses {
		items = append(items, cloneLicense(v))
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].IssuedAt.Equal(items[j].IssuedAt) {
			return items[i].IssuedAt.After(items[j].IssuedAt)
		}
		return items[i].ID < items[j].ID
	})
	return pageSlice(items, page), nil
}

func (s *InMemoryStorage) ListClientsPage(_ context.Context, page Page) ([]*Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]*Client, 0, len(s.clients))
	for _, v := range s.clients {
		items = append(items, cloneClient(v))
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].CreatedAt.Before(items[j].CreatedAt)
		}
		return items[i].ID < items[j].ID
	})
	return pageSlice(items, page), nil
}

func (s *InMemoryStorage) ListSubscriptionsPage(_ context.Context, page Page) ([]*Subscription, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]*Subscription, 0, len(s.subscriptions))
	for _, v := range s.subscriptions {
		items = append(items, cloneSubscription(v))
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].CreatedAt.After(items[j].CreatedAt)
		}
		return items[i].ID < items[j].ID
	})
	return pageSlice(items, page), nil
}

func (s *InMemoryStorage) ListProductsPage(_ context.Context, page Page) ([]*Product, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]*Product, 0, len(s.products))
	for _, v := range s.products {
		if v.DeletedAt.IsZero() {
			items = append(items, cloneProduct(v))
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Name != items[j].Name {
			return items[i].Name < items[j].Name
		}
		return items[i].ID < items[j].ID
	})
	return pageSlice(items, page), nil
}

// ---- PersistentStorage wrappers (mutate + persist atomically) ----

func (ps *PersistentStorage) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	// Run fn against the backend, then persist once; roll back on any
	// error. The marker lets storage writes inside fn join this
	// transaction (applyCtx) instead of re-locking ps.mu and deadlocking.
	if owner, ok := ctx.Value(persistentTxContextKey{}).(*PersistentStorage); ok && owner == ps {
		return fn(ctx)
	}
	marked := context.WithValue(ctx, persistentTxContextKey{}, ps)
	return ps.applyCtx(ctx, func() error { return fn(marked) })
}

func (ps *PersistentStorage) UpdateLicenseActivationState(ctx context.Context, license *License) error {
	return ps.applyCtx(ctx, func() error { return ps.backend.UpdateLicenseActivationState(ctx, license) })
}

func (ps *PersistentStorage) MarkDeviceReplaced(ctx context.Context, licenseID, oldFingerprint, newFingerprint, replacementTokenID string) error {
	return ps.applyCtx(ctx, func() error {
		return ps.backend.MarkDeviceReplaced(ctx, licenseID, oldFingerprint, newFingerprint, replacementTokenID)
	})
}

func (ps *PersistentStorage) ActivateDeviceSeat(ctx context.Context, licenseID string, device *LicenseDevice) (bool, error) {
	var created bool
	err := ps.applyCtx(ctx, func() error {
		var err error
		created, err = ps.backend.ActivateDeviceSeat(ctx, licenseID, device)
		return err
	})
	return created, err
}

func (ps *PersistentStorage) TouchDevice(ctx context.Context, licenseID string, device *LicenseDevice) error {
	return ps.applyCtx(ctx, func() error { return ps.backend.TouchDevice(ctx, licenseID, device) })
}

func (ps *PersistentStorage) RevokeLicenseAtomic(ctx context.Context, licenseID, reason string, at time.Time) (bool, error) {
	var changed bool
	err := ps.applyCtx(ctx, func() error {
		var err error
		changed, err = ps.backend.RevokeLicenseAtomic(ctx, licenseID, reason, at)
		return err
	})
	return changed, err
}

func (ps *PersistentStorage) MarkInvoicePaidAtomic(ctx context.Context, invoiceID, gatewayPaymentIntentID string, now time.Time) (*MarkInvoicePaidResult, error) {
	var result *MarkInvoicePaidResult
	err := ps.applyCtx(ctx, func() error {
		var err error
		result, err = ps.backend.MarkInvoicePaidAtomic(ctx, invoiceID, gatewayPaymentIntentID, now)
		return err
	})
	return result, err
}

func (ps *PersistentStorage) ClaimInvoiceForCapture(ctx context.Context, invoiceID, claimToken string, now time.Time, lease time.Duration) (bool, error) {
	var claimed bool
	err := ps.applyCtx(ctx, func() error {
		var err error
		claimed, err = ps.backend.ClaimInvoiceForCapture(ctx, invoiceID, claimToken, now, lease)
		return err
	})
	return claimed, err
}

func (ps *PersistentStorage) ReleaseInvoiceClaim(ctx context.Context, invoiceID, claimToken string) error {
	return ps.applyCtx(ctx, func() error { return ps.backend.ReleaseInvoiceClaim(ctx, invoiceID, claimToken) })
}

func (ps *PersistentStorage) SpendReplacementToken(ctx context.Context, tokenHash, replacementFingerprint string, now time.Time) (*DeviceReplacementToken, error) {
	var token *DeviceReplacementToken
	err := ps.applyCtx(ctx, func() error {
		var err error
		token, err = ps.backend.SpendReplacementToken(ctx, tokenHash, replacementFingerprint, now)
		return err
	})
	return token, err
}

func (ps *PersistentStorage) ConsumeOfflineTokenUse(ctx context.Context, token string, now time.Time) (int, error) {
	var remaining int
	err := ps.applyCtx(ctx, func() error {
		var err error
		remaining, err = ps.backend.ConsumeOfflineTokenUse(ctx, token, now)
		return err
	})
	return remaining, err
}

func (ps *PersistentStorage) RedeemCouponAtomic(ctx context.Context, redemption *CouponRedemption, maxRedemptions, maxPerClient int) error {
	return ps.applyCtx(ctx, func() error { return ps.backend.RedeemCouponAtomic(ctx, redemption, maxRedemptions, maxPerClient) })
}

func (ps *PersistentStorage) ClaimBillingWebhookEvent(ctx context.Context, event *BillingWebhookEvent, now time.Time) (bool, *BillingWebhookEvent, error) {
	var claimed bool
	var existing *BillingWebhookEvent
	err := ps.applyCtx(ctx, func() error {
		var err error
		claimed, existing, err = ps.backend.ClaimBillingWebhookEvent(ctx, event, now)
		return err
	})
	return claimed, existing, err
}

func (ps *PersistentStorage) SaveTrialLicenseAtomic(ctx context.Context, license *License, trial *DeviceTrial) error {
	return ps.applyCtx(ctx, func() error { return ps.backend.SaveTrialLicenseAtomic(ctx, license, trial) })
}

func (ps *PersistentStorage) AcquireSchedulerLease(ctx context.Context, name, owner string, ttl time.Duration, now time.Time) (bool, error) {
	// Leases are runtime state, not persisted.
	return ps.backend.AcquireSchedulerLease(ctx, name, owner, ttl, now)
}

func (ps *PersistentStorage) ReleaseSchedulerLease(ctx context.Context, name, owner string) error {
	return ps.backend.ReleaseSchedulerLease(ctx, name, owner)
}

func (ps *PersistentStorage) RequeueStuckEmails(ctx context.Context, stuckBefore time.Time) (int64, error) {
	var n int64
	err := ps.applyCtx(ctx, func() error {
		var err error
		n, err = ps.backend.RequeueStuckEmails(ctx, stuckBefore)
		return err
	})
	return n, err
}

func (ps *PersistentStorage) TouchAPIKeyLastUsed(ctx context.Context, keyID string, now time.Time) (bool, error) {
	var written bool
	err := ps.applyCtx(ctx, func() error {
		var err error
		written, err = ps.backend.TouchAPIKeyLastUsed(ctx, keyID, now)
		return err
	})
	if !written {
		// Avoid rewriting the whole snapshot for a throttled no-op is not
		// possible through apply(); the write above already happened only
		// when the backend changed state is not guaranteed. Acceptable for
		// the dev file backend.
		_ = err
	}
	return written, err
}

func (ps *PersistentStorage) ListLicensesPage(ctx context.Context, page Page) ([]*License, error) {
	return ps.backend.ListLicensesPage(ctx, page)
}

func (ps *PersistentStorage) ListClientsPage(ctx context.Context, page Page) ([]*Client, error) {
	return ps.backend.ListClientsPage(ctx, page)
}

func (ps *PersistentStorage) ListSubscriptionsPage(ctx context.Context, page Page) ([]*Subscription, error) {
	return ps.backend.ListSubscriptionsPage(ctx, page)
}

func (ps *PersistentStorage) ListProductsPage(ctx context.Context, page Page) ([]*Product, error) {
	return ps.backend.ListProductsPage(ctx, page)
}

func (s *InMemoryStorage) ListFailedBillingWebhookEvents(_ context.Context, limit int) ([]*BillingWebhookEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*BillingWebhookEvent
	for _, event := range s.billingWebhooks {
		if event.Status == WebhookStatusFailed {
			out = append(out, cloneBillingWebhookEvent(event))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.Before(out[j].UpdatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (ps *PersistentStorage) ListFailedBillingWebhookEvents(ctx context.Context, limit int) ([]*BillingWebhookEvent, error) {
	return ps.backend.ListFailedBillingWebhookEvents(ctx, limit)
}
