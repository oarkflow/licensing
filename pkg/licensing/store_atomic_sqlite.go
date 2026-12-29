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

// ActivateDeviceSeat atomically registers device on the license if a seat is
// free, or refreshes last-seen if the device already holds a seat. Seat
// counting and insertion happen in one BEGIN IMMEDIATE transaction, so
// concurrent activations cannot both pass the seat check. Policy checks
// (revocation, expiry, proof) remain the caller's job; this enforces seats.
func (s *SQLiteStorage) ActivateDeviceSeat(ctx context.Context, licenseID string, device *LicenseDevice) (bool, error) {
	if device == nil || strings.TrimSpace(device.Fingerprint) == "" {
		return false, fmt.Errorf("device fingerprint is required")
	}
	created := false
	err := s.withTx(ctx, func(tx squealx.SQLTx) error {
		var maxDevices, isRevoked int
		var expiresAt sqliteTimeValue
		err := tx.QueryRowContext(ctx, `SELECT max_devices, is_revoked, expires_at FROM licenses WHERE id = ?`, licenseID).
			Scan(&maxDevices, &isRevoked, &expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return errLicenseMissing
		}
		if err != nil {
			return err
		}
		if isRevoked != 0 {
			return fmt.Errorf("license is revoked")
		}
		now := device.LastSeenAt
		if now.IsZero() {
			now = time.Now().UTC()
		}
		if !expiresAt.Time.IsZero() && now.After(expiresAt.Time) {
			return fmt.Errorf("license is expired")
		}
		maxDevices = effectiveMaxDevices(maxDevices)
		var existingStatus string
		err = tx.QueryRowContext(ctx, `SELECT status FROM license_devices WHERE license_id = ? AND fingerprint = ?`,
			licenseID, device.Fingerprint).Scan(&existingStatus)
		if err == nil {
			if normalizeDeviceStatus(existingStatus) != DeviceStatusTrusted {
				return fmt.Errorf("device is %s", normalizeDeviceStatus(existingStatus))
			}
			return s.touchDeviceTx(ctx, tx, licenseID, device, now)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if normalizeDeviceStatus(device.Status) != DeviceStatusTrusted {
			return fmt.Errorf("device status %q cannot take a seat", device.Status)
		}
		var used int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM license_devices WHERE license_id = ? AND status IN (?, ?)`,
			licenseID, DeviceStatusTrusted, DeviceStatusReplacementPending).Scan(&used); err != nil {
			return err
		}
		if used >= maxDevices {
			return ErrSeatLimitReached
		}
		activatedAt := device.ActivatedAt
		if activatedAt.IsZero() {
			activatedAt = now
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO license_devices (
			license_id, fingerprint, activated_at, last_seen_at, transport_key,
			status, label, hardware_fingerprint, hardware_confidence, last_ip, last_user_agent, app_version,
			proof_version, device_key_id, device_public_key, public_key_algorithm, key_provider,
			attestation_type, attestation_status, last_proof_at,
			revoked_at, revoked_reason, replaced_by_fingerprint, replacement_token_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			licenseID, device.Fingerprint, activatedAt, now, append([]byte(nil), device.TransportKey...),
			normalizeDeviceStatus(device.Status), nullString(device.Label), nullString(device.HardwareFingerprint),
			nullString(device.HardwareConfidence), nullString(device.LastIP), nullString(device.LastUserAgent),
			nullString(device.AppVersion), device.ProofVersion, nullString(device.DeviceKeyID),
			append([]byte(nil), device.DevicePublicKey...), nullString(device.PublicKeyAlgorithm),
			nullString(device.KeyProvider), nullString(device.AttestationType), nullString(device.AttestationStatus),
			nullTime(device.LastProofAt), nullTime(device.RevokedAt), nullString(device.RevokedReason),
			nullString(device.ReplacedByFingerprint), nullString(device.ReplacementTokenID)); err != nil {
			if isSQLiteUniqueErr(err) {
				return ErrSeatLimitReached
			}
			return err
		}
		created = true
		_, err = tx.ExecContext(ctx, `UPDATE licenses SET is_activated = 1, last_activated_at = ?,
			current_activations = (SELECT COUNT(*) FROM license_devices WHERE license_id = ? AND status IN (?, ?)),
			version = version + 1 WHERE id = ?`,
			now, licenseID, DeviceStatusTrusted, DeviceStatusReplacementPending, licenseID)
		return err
	})
	return created, err
}

// touchDeviceSQL updates one trusted device row in place: last-seen,
// network/app metadata, and — when the caller supplies them — the
// rotated transport-key blob and device-proof enrollment. Before
// 0.2.0 integration TouchDevice dropped the rotated transport key, so
// adopting it on the verify path would have desynced secure transport
// (client holds the new session key, server kept the old one).
// Non-trusted devices match no row: a touch can never resurrect a
// revoked/replaced/suspicious device.
const touchDeviceSQL = `UPDATE license_devices SET last_seen_at = ?,
	last_ip = COALESCE(NULLIF(?, ''), last_ip),
	last_user_agent = COALESCE(NULLIF(?, ''), last_user_agent),
	app_version = COALESCE(NULLIF(?, ''), app_version),
	hardware_fingerprint = COALESCE(NULLIF(?, ''), hardware_fingerprint),
	hardware_confidence = COALESCE(NULLIF(?, ''), hardware_confidence),
	label = COALESCE(NULLIF(?, ''), label),
	transport_key = CASE WHEN length(?) > 0 THEN ? ELSE transport_key END,
	proof_version = CASE WHEN ? > 0 THEN ? ELSE proof_version END,
	device_key_id = COALESCE(NULLIF(?, ''), device_key_id),
	device_public_key = CASE WHEN length(?) > 0 THEN ? ELSE device_public_key END,
	public_key_algorithm = COALESCE(NULLIF(?, ''), public_key_algorithm),
	key_provider = COALESCE(NULLIF(?, ''), key_provider),
	attestation_type = COALESCE(NULLIF(?, ''), attestation_type),
	attestation_status = COALESCE(NULLIF(?, ''), attestation_status),
	last_proof_at = COALESCE(?, last_proof_at)
	WHERE license_id = ? AND fingerprint = ? AND status IN (?, '')`

func touchDeviceArgs(licenseID string, device *LicenseDevice, now time.Time) []any {
	return []any{
		now, device.LastIP, device.LastUserAgent, device.AppVersion,
		device.HardwareFingerprint, device.HardwareConfidence, device.Label,
		device.TransportKey, device.TransportKey,
		device.ProofVersion, device.ProofVersion,
		device.DeviceKeyID,
		device.DevicePublicKey, device.DevicePublicKey,
		device.PublicKeyAlgorithm, device.KeyProvider,
		device.AttestationType, device.AttestationStatus,
		nullTime(device.LastProofAt),
		licenseID, device.Fingerprint, DeviceStatusTrusted,
	}
}

func (s *SQLiteStorage) touchDeviceTx(ctx context.Context, tx squealx.SQLTx, licenseID string, device *LicenseDevice, now time.Time) error {
	res, err := tx.ExecContext(ctx, touchDeviceSQL, touchDeviceArgs(licenseID, device, now)...)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return fmt.Errorf("device is not trusted")
	}
	return nil
}

// TouchDevice is the verify-path targeted update: one row, no
// delete-and-reinsert of all devices/users.
func (s *SQLiteStorage) TouchDevice(ctx context.Context, licenseID string, device *LicenseDevice) error {
	if device == nil || strings.TrimSpace(device.Fingerprint) == "" {
		return fmt.Errorf("device fingerprint is required")
	}
	now := device.LastSeenAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res, err := s.q(ctx).ExecContext(ctx, touchDeviceSQL, touchDeviceArgs(licenseID, device, now)...)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return fmt.Errorf("device not found for license or not trusted")
	}
	return nil
}

// UpdateLicenseActivationState persists activation/check fields only.
func (s *SQLiteStorage) UpdateLicenseActivationState(ctx context.Context, license *License) error {
	if license == nil || strings.TrimSpace(license.ID) == "" {
		return fmt.Errorf("license id is required")
	}
	var entitlementsJSON sql.NullString
	if license.Entitlements != nil {
		data, err := json.Marshal(license.Entitlements)
		if err != nil {
			return fmt.Errorf("failed to marshal entitlements: %w", err)
		}
		entitlementsJSON = sql.NullString{String: string(data), Valid: true}
	}
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE licenses SET
		is_activated = 1, last_activated_at = ?,
		product_id = COALESCE(NULLIF(?, ''), product_id),
		plan_id = COALESCE(NULLIF(?, ''), plan_id),
		max_devices = ?,
		current_activations = (SELECT COUNT(*) FROM license_devices
			WHERE license_id = ? AND status IN (?, ?)),
		check_mode = ?, check_interval_seconds = ?,
		next_check_at = ?, last_check_at = ?,
		entitlements = COALESCE(?, entitlements),
		version = version + 1
		WHERE id = ? AND is_revoked = 0`,
		nullTime(license.LastActivatedAt),
		license.ProductID, license.PlanID,
		effectiveMaxDevices(license.MaxDevices),
		license.ID, DeviceStatusTrusted, DeviceStatusReplacementPending,
		string(normalizeCheckMode(license.CheckMode)), license.CheckIntervalSecs,
		nullTime(license.NextCheckAt), nullTime(license.LastCheckAt),
		entitlementsJSON,
		license.ID)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return fmt.Errorf("license not found or revoked")
	}
	return nil
}

func (s *SQLiteStorage) MarkDeviceReplaced(ctx context.Context, licenseID, oldFingerprint, newFingerprint, replacementTokenID string) error {
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE license_devices
		SET status = ?, replaced_by_fingerprint = ?, replacement_token_id = ?
		WHERE license_id = ? AND fingerprint = ? AND status IN (?, ?)`,
		DeviceStatusReplaced, newFingerprint, nullString(replacementTokenID),
		licenseID, oldFingerprint, DeviceStatusTrusted, DeviceStatusReplacementPending)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return fmt.Errorf("replacement source device not found or not replaceable")
	}
	return nil
}

func (s *SQLiteStorage) RevokeLicenseAtomic(ctx context.Context, licenseID, reason string, at time.Time) (bool, error) {
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE licenses SET is_revoked = 1, revoked_at = ?, revoke_reason = ?, version = version + 1
		WHERE id = ? AND is_revoked = 0`, at.UTC(), reason, licenseID)
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		var n int
		if err := s.q(ctx).QueryRowContext(ctx, `SELECT COUNT(*) FROM licenses WHERE id = ?`, licenseID).Scan(&n); err != nil {
			return false, err
		}
		if n == 0 {
			return false, errLicenseMissing
		}
		return false, nil // already revoked
	}
	return true, nil
}

// MarkInvoicePaidAtomic transitions the invoice to paid and extends the
// subscription and license in ONE transaction. Idempotent: an already-paid
// invoice still has subscription/license extension (re)applied, repairing
// the old paid-but-not-extended state. It never un-revokes a license.
func (s *SQLiteStorage) MarkInvoicePaidAtomic(ctx context.Context, invoiceID, gatewayPaymentIntentID string, now time.Time) (*MarkInvoicePaidResult, error) {
	now = now.UTC()
	var result *MarkInvoicePaidResult
	err := s.withTx(ctx, func(tx squealx.SQLTx) error {
		var subID, status string
		var periodEnd sqliteTimeValue
		err := tx.QueryRowContext(ctx, `SELECT subscription_id, status, period_end FROM billing_invoices WHERE id = ?`, invoiceID).
			Scan(&subID, &status, &periodEnd)
		if errors.Is(err, sql.ErrNoRows) {
			return errBillingInvoiceMissing
		}
		if err != nil {
			return err
		}
		alreadyPaid := status == InvoiceStatusPaid
		if !alreadyPaid {
			switch status {
			case InvoiceStatusOpen, InvoiceStatusPendingPayment, InvoiceStatusPaymentFailed:
			default:
				return fmt.Errorf("%w: status %q", ErrInvoiceNotPayable, status)
			}
			res, err := tx.ExecContext(ctx, `UPDATE billing_invoices SET status = ?, paid_at = ?,
				gateway_invoice_id = COALESCE(NULLIF(?, ''), gateway_invoice_id),
				next_payment_attempt_at = NULL, claim_token = NULL, claim_expires_at = NULL,
				updated_at = ?, version = version + 1
				WHERE id = ? AND status = ?`,
				InvoiceStatusPaid, now, gatewayPaymentIntentID, now, invoiceID, status)
			if err != nil {
				return err
			}
			if rows, _ := res.RowsAffected(); rows == 0 {
				return ErrVersionConflict
			}
		}
		var licenseID sql.NullString
		var subEnd, subNextBilling sqliteTimeValue
		var subStatus, approvalStatus sql.NullString
		err = tx.QueryRowContext(ctx, `SELECT license_id, end_date, next_billing_date, status, approval_status
			FROM subscriptions WHERE id = ?`, subID).
			Scan(&licenseID, &subEnd, &subNextBilling, &subStatus, &approvalStatus)
		if errors.Is(err, sql.ErrNoRows) {
			return errSubscriptionMissing
		}
		if err != nil {
			return err
		}
		newEnd := subEnd.Time
		if periodEnd.Time.After(newEnd) {
			newEnd = periodEnd.Time
		}
		newNextBilling := subNextBilling.Time
		if periodEnd.Time.After(newNextBilling) {
			newNextBilling = periodEnd.Time
		}
		// A cancelled subscription is never resurrected by payment, and
		// an explicit approval rejection is never overridden; payment
		// only satisfies a pending approval gate.
		newSubStatus := SubscriptionStatusActive
		if subStatus.String == SubscriptionStatusCancelled {
			newSubStatus = SubscriptionStatusCancelled
		}
		newApproval := approvalStatus.String
		if newApproval == ApprovalStatusPending {
			newApproval = ApprovalStatusApproved
		}
		if _, err := tx.ExecContext(ctx, `UPDATE subscriptions SET status = ?, failure_count = 0,
			end_date = ?, next_billing_date = ?, approval_status = ?,
			last_reminder_at = NULL, next_reminder_at = NULL, updated_at = ?, version = version + 1
			WHERE id = ?`,
			newSubStatus, newEnd, newNextBilling, nullString(newApproval), now, subID); err != nil {
			return err
		}
		result = &MarkInvoicePaidResult{AlreadyPaid: alreadyPaid, InvoiceID: invoiceID, SubscriptionID: subID, PeriodEnd: periodEnd.Time}
		if licenseID.Valid && licenseID.String != "" && subStatus.String != SubscriptionStatusCancelled {
			result.LicenseID = licenseID.String
			// Extend expiry only; revocation state is untouched.
			var expires sqliteTimeValue
			if err := tx.QueryRowContext(ctx, `SELECT expires_at FROM licenses WHERE id = ?`, licenseID.String).Scan(&expires); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return errLicenseMissing
				}
				return err
			}
			if periodEnd.Time.After(expires.Time) {
				if _, err := tx.ExecContext(ctx, `UPDATE licenses SET expires_at = ?, version = version + 1 WHERE id = ?`,
					periodEnd.Time, licenseID.String); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return result, err
}

// ClaimInvoiceForCapture leases an invoice to one billing run. The claim
// succeeds only for a payable invoice whose retry time has arrived and
// which is not already claimed (or whose claim expired). Record the payment
// attempt and capture only after claiming; release on completion/failure.
func (s *SQLiteStorage) ClaimInvoiceForCapture(ctx context.Context, invoiceID, claimToken string, now time.Time, lease time.Duration) (bool, error) {
	if strings.TrimSpace(claimToken) == "" {
		return false, fmt.Errorf("claim token is required")
	}
	if lease <= 0 {
		lease = 10 * time.Minute
	}
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE billing_invoices SET claim_token = ?, claim_expires_at = ?, version = version + 1
		WHERE id = ? AND status IN (?, ?, ?)
		AND (next_payment_attempt_at IS NULL OR next_payment_attempt_at <= ?)
		AND (claim_token IS NULL OR claim_expires_at IS NULL OR claim_expires_at <= ?)`,
		claimToken, now.Add(lease).UTC(), invoiceID,
		InvoiceStatusOpen, InvoiceStatusPaymentFailed, InvoiceStatusPendingPayment,
		now.UTC(), now.UTC())
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	return rows == 1, nil
}

func (s *SQLiteStorage) ReleaseInvoiceClaim(ctx context.Context, invoiceID, claimToken string) error {
	_, err := s.q(ctx).ExecContext(ctx, `UPDATE billing_invoices SET claim_token = NULL, claim_expires_at = NULL
		WHERE id = ? AND claim_token = ?`, invoiceID, claimToken)
	return err
}

// SpendReplacementToken atomically spends a device-replacement token:
// exactly one concurrent caller wins.
func (s *SQLiteStorage) SpendReplacementToken(ctx context.Context, tokenHash, replacementFingerprint string, now time.Time) (*DeviceReplacementToken, error) {
	var token *DeviceReplacementToken
	err := s.withTx(ctx, func(tx squealx.SQLTx) error {
		res, err := tx.ExecContext(ctx, `UPDATE device_replacement_tokens SET used_at = ?, replacement_fingerprint = ?
			WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
			now.UTC(), nullString(replacementFingerprint), tokenHash, now.UTC())
		if err != nil {
			return err
		}
		if rows, _ := res.RowsAffected(); rows == 0 {
			return ErrTokenAlreadySpent
		}
		row := tx.QueryRowContext(ctx, `SELECT id, token_hash, license_id, old_fingerprint, replacement_fingerprint,
			created_at, expires_at, used_at, created_by, revoked_at
			FROM device_replacement_tokens WHERE token_hash = ?`, tokenHash)
		token, err = scanDeviceReplacementToken(row)
		return err
	})
	return token, err
}

// ConsumeOfflineTokenUse atomically increments usage if the token is live
// and has uses left (max_uses <= 0 means unlimited). Returns remaining uses
// (-1 when unlimited).
func (s *SQLiteStorage) ConsumeOfflineTokenUse(ctx context.Context, token string, now time.Time) (int, error) {
	remaining := -1
	err := s.withTx(ctx, func(tx squealx.SQLTx) error {
		res, err := tx.ExecContext(ctx, `UPDATE offline_validation_tokens SET usage_count = usage_count + 1
			WHERE token = ? AND is_revoked = 0 AND valid_until > ? AND (max_uses <= 0 OR usage_count < max_uses)`,
			token, now.UTC())
		if err != nil {
			return err
		}
		if rows, _ := res.RowsAffected(); rows == 0 {
			return ErrOfflineTokenExhausted
		}
		var usage, maxUses int
		if err := tx.QueryRowContext(ctx, `SELECT usage_count, max_uses FROM offline_validation_tokens WHERE token = ?`, token).
			Scan(&usage, &maxUses); err != nil {
			return err
		}
		if maxUses > 0 {
			remaining = maxUses - usage
		}
		return nil
	})
	return remaining, err
}

// RedeemCouponAtomic checks redemption limits and inserts the redemption in
// one transaction; the (coupon_id, license_id) unique index is the backstop.
func (s *SQLiteStorage) RedeemCouponAtomic(ctx context.Context, redemption *CouponRedemption, maxRedemptions, maxPerClient int) error {
	if redemption == nil {
		return fmt.Errorf("coupon redemption is nil")
	}
	return s.withTx(ctx, func(tx squealx.SQLTx) error {
		var total, perClient int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM coupon_redemptions WHERE coupon_id = ?`, redemption.CouponID).Scan(&total); err != nil {
			return err
		}
		if maxRedemptions > 0 && total >= maxRedemptions {
			return ErrCouponLimitReached
		}
		if maxPerClient > 0 {
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM coupon_redemptions WHERE coupon_id = ? AND client_id = ?`,
				redemption.CouponID, redemption.ClientID).Scan(&perClient); err != nil {
				return err
			}
			if perClient >= maxPerClient {
				return ErrCouponLimitReached
			}
		}
		metadataJSON, _ := json.Marshal(redemption.Metadata)
		_, err := tx.ExecContext(ctx, `INSERT INTO coupon_redemptions
			(id, coupon_id, coupon_code, license_id, client_id, redeemed_by, redeemed_at, metadata)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			redemption.ID, redemption.CouponID, normalizeCouponCode(redemption.CouponCode), redemption.LicenseID,
			redemption.ClientID, nullableCouponString(redemption.RedeemedBy), redemption.RedeemedAt, string(metadataJSON))
		if err != nil && isSQLiteUniqueErr(err) {
			return ErrCouponAlreadyRedeemed
		}
		return err
	})
}

// ClaimBillingWebhookEvent inserts the event, or re-claims it for processing
// when a previous attempt failed (or stalled in 'received' for >5 minutes).
// Processed events are never re-claimed: claimed=false with existing set.
func (s *SQLiteStorage) ClaimBillingWebhookEvent(ctx context.Context, event *BillingWebhookEvent, now time.Time) (bool, *BillingWebhookEvent, error) {
	if event == nil {
		return false, nil, fmt.Errorf("billing webhook event is nil")
	}
	claimed := false
	var existing *BillingWebhookEvent
	err := s.withTx(ctx, func(tx squealx.SQLTx) error {
		row := tx.QueryRowContext(ctx, billingWebhookSelectSQL()+` WHERE gateway_id=? AND event_id=?`, event.GatewayID, event.EventID)
		found, err := s.scanBillingWebhookEvent(row)
		if err != nil && !errors.Is(err, errBillingWebhookMissing) {
			return err
		}
		if err == nil {
			existing = found
			stale := found.Status == WebhookStatusReceived && found.UpdatedAt.Before(now.Add(-5*time.Minute))
			if found.Status != WebhookStatusFailed && !stale {
				return nil
			}
			res, err := tx.ExecContext(ctx, `UPDATE billing_webhook_events SET status = ?, error_message = NULL, updated_at = ?
				WHERE id = ? AND status = ?`, WebhookStatusReceived, now.UTC(), found.ID, found.Status)
			if err != nil {
				return err
			}
			rows, _ := res.RowsAffected()
			claimed = rows == 1
			if claimed {
				existing.Status = WebhookStatusReceived
			}
			return nil
		}
		clone := *event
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
		metadataJSON, err := billingMapJSON(clone.Metadata)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO billing_webhook_events
			(id, gateway_id, provider, event_id, event_type, status, payload, signature, processed_at, error_message, correlation_id, metadata, received_at, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			clone.ID, clone.GatewayID, clone.Provider, clone.EventID, clone.EventType, clone.Status,
			nullString(clone.Payload), nullString(clone.Signature), nullTime(clone.ProcessedAt),
			nullString(clone.ErrorMessage), nullString(clone.CorrelationID), nullString(metadataJSON),
			clone.ReceivedAt, clone.CreatedAt, clone.UpdatedAt); err != nil {
			if isSQLiteUniqueErr(err) {
				return errBillingWebhookExists
			}
			return err
		}
		claimed = true
		existing = &clone
		return nil
	})
	return claimed, existing, err
}

// SaveTrialLicenseAtomic inserts the trial license and its registry row in
// one transaction: no compensation path, no usable unregistered trial.
func (s *SQLiteStorage) SaveTrialLicenseAtomic(ctx context.Context, license *License, trial *DeviceTrial) error {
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

func (s *SQLiteStorage) AcquireSchedulerLease(ctx context.Context, name, owner string, ttl time.Duration, now time.Time) (bool, error) {
	if ttl <= 0 {
		ttl = time.Minute
	}
	res, err := s.q(ctx).ExecContext(ctx, `INSERT INTO scheduler_leases (name, owner, expires_at, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET owner = excluded.owner, expires_at = excluded.expires_at, updated_at = excluded.updated_at
		WHERE scheduler_leases.expires_at <= ? OR scheduler_leases.owner = excluded.owner`,
		name, owner, now.Add(ttl).UTC(), now.UTC(), now.UTC())
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	return rows == 1, nil
}

func (s *SQLiteStorage) ReleaseSchedulerLease(ctx context.Context, name, owner string) error {
	_, err := s.q(ctx).ExecContext(ctx, `DELETE FROM scheduler_leases WHERE name = ? AND owner = ?`, name, owner)
	return err
}

// RequeueStuckEmails recovers messages stuck in 'sending' (worker crashed
// after leasing): back to queued with retry_count+1, or failed when the
// retry budget is exhausted.
func (s *SQLiteStorage) RequeueStuckEmails(ctx context.Context, stuckBefore time.Time) (int64, error) {
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE email_messages SET
		status = CASE WHEN max_retries > 0 AND retry_count + 1 >= max_retries THEN ? ELSE ? END,
		retry_count = retry_count + 1,
		next_attempt_at = ?,
		last_error = 'recovered from stuck sending state',
		updated_at = ?
		WHERE status = ? AND last_attempt_at IS NOT NULL AND last_attempt_at < ?`,
		string(email.MessageStatusFailed), string(email.MessageStatusQueued),
		time.Now().UTC(), time.Now().UTC(), string(email.MessageStatusSending), stuckBefore.UTC())
	if err != nil {
		return 0, err
	}
	rows, _ := res.RowsAffected()
	return rows, nil
}

// TouchAPIKeyLastUsed writes last_used_at at most once per minute per key.
func (s *SQLiteStorage) TouchAPIKeyLastUsed(ctx context.Context, keyID string, now time.Time) (bool, error) {
	res, err := s.q(ctx).ExecContext(ctx, `UPDATE api_keys SET last_used_at = ?
		WHERE id = ? AND (last_used_at IS NULL OR last_used_at <= ?)`,
		now.UTC(), keyID, now.Add(-time.Minute).UTC())
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	return rows == 1, nil
}

func (s *SQLiteStorage) ListLicensesPage(ctx context.Context, page Page) ([]*License, error) {
	limit, offset := page.normalized()
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT id, client_id, email, product_id, plan_id, plan_slug, license_key, is_revoked, revoked_at,
		revoke_reason, is_activated, issued_at, last_activated_at, expires_at,
		current_activations, max_devices, check_mode, check_interval_seconds, next_check_at, last_check_at, entitlements,
		is_trial, trial_started_at, trial_device_fingerprint, version
		FROM licenses ORDER BY issued_at DESC, id LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*License
	for rows.Next() {
		license, err := scanLicenseRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, license)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Batch-load devices for the page in one query instead of 2N queries.
	if len(out) > 0 {
		byID := make(map[string]*License, len(out))
		placeholders := make([]string, len(out))
		args := make([]any, len(out))
		for i, license := range out {
			byID[license.ID] = license
			placeholders[i] = "?"
			args[i] = license.ID
		}
		drows, err := s.q(ctx).QueryContext(ctx, `SELECT license_id, fingerprint, status FROM license_devices WHERE license_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
		if err != nil {
			return nil, err
		}
		defer drows.Close()
		for drows.Next() {
			var licenseID, fingerprint, status string
			if err := drows.Scan(&licenseID, &fingerprint, &status); err != nil {
				return nil, err
			}
			if license := byID[licenseID]; license != nil {
				if license.Devices == nil {
					license.Devices = make(map[string]*LicenseDevice)
				}
				license.Devices[fingerprint] = &LicenseDevice{Fingerprint: fingerprint, Status: normalizeDeviceStatus(status)}
			}
		}
		if err := drows.Err(); err != nil {
			return nil, err
		}
		for _, license := range out {
			refreshLicenseDeviceStats(license)
		}
	}
	return out, nil
}

func (s *SQLiteStorage) ListClientsPage(ctx context.Context, page Page) ([]*Client, error) {
	limit, offset := page.normalized()
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT `+clientSelectColumns+` FROM clients ORDER BY created_at ASC, id LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Client
	for rows.Next() {
		client, err := scanClientRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, cloneClient(client))
	}
	return out, rows.Err()
}

func (s *SQLiteStorage) ListSubscriptionsPage(ctx context.Context, page Page) ([]*Subscription, error) {
	limit, offset := page.normalized()
	rows, err := s.q(ctx).QueryContext(ctx, subscriptionSelectSQL()+` ORDER BY created_at DESC, id LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Subscription
	for rows.Next() {
		sub, err := s.scanSubscriptionRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

func (s *SQLiteStorage) ListProductsPage(ctx context.Context, page Page) ([]*Product, error) {
	limit, offset := page.normalized()
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT id, name, slug, description, logo_url, created_at, updated_at, version
		FROM products WHERE deleted_at IS NULL ORDER BY name, id LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Product
	for rows.Next() {
		product := &Product{}
		var description, logoURL sql.NullString
		var createdAt, updatedAt sqliteTimeValue
		if err := rows.Scan(&product.ID, &product.Name, &product.Slug, &description, &logoURL, &createdAt, &updatedAt, &product.Version); err != nil {
			return nil, err
		}
		product.Description = description.String
		product.LogoURL = logoURL.String
		product.CreatedAt = createdAt.Time
		product.UpdatedAt = updatedAt.Time
		out = append(out, product)
	}
	return out, rows.Err()
}

// ListFailedBillingWebhookEvents returns failed webhook events oldest-first
// for the scheduler's retry job.
func (s *SQLiteStorage) ListFailedBillingWebhookEvents(ctx context.Context, limit int) ([]*BillingWebhookEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.q(ctx).QueryContext(ctx, billingWebhookSelectSQL()+` WHERE status = ? ORDER BY updated_at ASC LIMIT ?`, WebhookStatusFailed, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*BillingWebhookEvent
	for rows.Next() {
		event, err := s.scanBillingWebhookEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, event)
	}
	return out, rows.Err()
}
