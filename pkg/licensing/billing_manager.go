package licensing

import (
	"context"
	"fmt"
	"html"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	email "github.com/oarkflow/licensing/pkg/email"
)

type BillingManager struct {
	storage  Storage
	adapters map[string]PaymentGatewayAdapter
	now      func() time.Time
}

type BillingRunResult struct {
	InvoicesCreated int      `json:"invoices_created"`
	InvoicesPaid    int      `json:"invoices_paid"`
	InvoicesPending int      `json:"invoices_pending"`
	InvoicesFailed  int      `json:"invoices_failed"`
	RemindersQueued int      `json:"reminders_queued"`
	Subscriptions   []string `json:"subscriptions,omitempty"`
	Errors          []string `json:"errors,omitempty"`
}

func NewBillingManager(storage Storage, adapters map[string]PaymentGatewayAdapter) *BillingManager {
	if adapters == nil {
		adapters = DefaultBillingAdapters()
	}
	return &BillingManager{storage: storage, adapters: adapters, now: time.Now}
}

func (bm *BillingManager) GenerateRenewalInvoices(ctx context.Context, dueBefore time.Time) (*BillingRunResult, error) {
	result := &BillingRunResult{}
	subs, err := bm.storage.ListSubscriptions(ctx)
	if err != nil {
		return nil, err
	}
	for _, sub := range subs {
		if !bm.subscriptionNeedsInvoice(sub, dueBefore) {
			continue
		}
		existing, err := bm.storage.ListBillingInvoicesBySubscription(ctx, sub.ID)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", sub.ID, err))
			continue
		}
		if hasOpenInvoiceForPeriod(existing, sub.NextBillingDate) {
			continue
		}
		invoice, err := bm.NewInvoiceFromSubscription(ctx, sub)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", sub.ID, err))
			continue
		}
		if err := bm.storage.SaveBillingInvoice(ctx, invoice); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", sub.ID, err))
			continue
		}
		result.InvoicesCreated++
		result.Subscriptions = append(result.Subscriptions, sub.ID)
	}
	return result, nil
}

func (bm *BillingManager) ProcessDueInvoices(ctx context.Context, dueBefore time.Time) (*BillingRunResult, error) {
	result := &BillingRunResult{}
	invoices, err := bm.storage.ListDueBillingInvoices(ctx, dueBefore)
	if err != nil {
		return nil, err
	}
	for _, invoice := range invoices {
		if invoice.Status == InvoiceStatusPaid || invoice.Status == InvoiceStatusVoid {
			continue
		}
		bm.processDueInvoice(ctx, invoice, dueBefore, result)
	}
	return result, nil
}

// processDueInvoice claims the invoice (so two billing runs cannot
// double-capture), captures, records the attempt, and advances the
// invoice/subscription state. The claim is always released; a paid
// invoice's claim is cleared by MarkInvoicePaidAtomic itself.
func (bm *BillingManager) processDueInvoice(ctx context.Context, invoice *BillingInvoice, dueBefore time.Time, result *BillingRunResult) {
	atomic, hasAtomic := bm.storage.(AtomicStorage)
	claimToken := ""
	if hasAtomic {
		claimToken = uuid.New().String()
		claimed, err := atomic.ClaimInvoiceForCapture(ctx, invoice.ID, claimToken, dueBefore, 10*time.Minute)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: claim invoice: %v", invoice.ID, err))
			return
		}
		if !claimed {
			// Another run holds the lease (or retry time has not
			// arrived); that run owns the outcome. Not an error.
			return
		}
		defer func() {
			_ = atomic.ReleaseInvoiceClaim(ctx, invoice.ID, claimToken)
		}()
	}
	attempt, err := bm.captureInvoice(ctx, invoice)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", invoice.ID, err))
		return
	}
	if err := bm.storage.SavePaymentAttempt(ctx, attempt); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", invoice.ID, err))
		return
	}
	switch attempt.Status {
	case PaymentAttemptStatusSucceeded:
		if err := bm.MarkInvoicePaid(ctx, invoice.ID, attempt.GatewayPaymentIntentID); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", invoice.ID, err))
			return
		}
		result.InvoicesPaid++
	case PaymentAttemptStatusPending:
		invoice.Status = InvoiceStatusPendingPayment
		invoice.AttemptCount++
		if attempt.NextRetryAt.IsZero() {
			invoice.NextPaymentAttemptAt = bm.now().Add(24 * time.Hour)
		} else {
			invoice.NextPaymentAttemptAt = attempt.NextRetryAt
		}
		if err := bm.storage.UpdateBillingInvoice(ctx, invoice); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", invoice.ID, err))
			return
		}
		result.InvoicesPending++
	default:
		invoice.Status = InvoiceStatusPaymentFailed
		invoice.AttemptCount++
		invoice.NextPaymentAttemptAt = bm.nextRetryAt(invoice.AttemptCount)
		if err := bm.storage.UpdateBillingInvoice(ctx, invoice); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", invoice.ID, err))
			return
		}
		if err := bm.markSubscriptionPastDue(ctx, invoice.SubscriptionID); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", invoice.ID, err))
			return
		}
		result.InvoicesFailed++
	}
}

func (bm *BillingManager) QueueBillingReminders(ctx context.Context, dueBefore time.Time) (*BillingRunResult, error) {
	result := &BillingRunResult{}
	now := bm.now()
	subs, err := bm.storage.ListSubscriptions(ctx)
	if err != nil {
		return nil, err
	}
	for _, sub := range subs {
		if sub.Status != SubscriptionStatusActive && sub.Status != SubscriptionStatusPastDue {
			continue
		}
		reminderAt := sub.NextReminderAt
		if reminderAt.IsZero() {
			reminderAt = sub.NextBillingDate.AddDate(0, 0, -3)
		}
		if reminderAt.IsZero() || reminderAt.After(dueBefore) || (!sub.LastReminderAt.IsZero() && sub.LastReminderAt.After(now.Add(-20*time.Hour))) {
			continue
		}
		client, err := bm.storage.GetClient(ctx, sub.ClientID)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", sub.ID, err))
			continue
		}
		subject := "Subscription renewal reminder"
		body := fmt.Sprintf("Your subscription renews on %s.", sub.NextBillingDate.Format("2006-01-02"))
		if sub.Status == SubscriptionStatusPastDue {
			subject = "Payment retry reminder"
			body = fmt.Sprintf("Your subscription payment is past due. Please update payment before %s.", sub.EndDate.AddDate(0, 0, sub.GracePeriodDays).Format("2006-01-02"))
		}
		msg := &email.EmailMessage{
			ID:           uuid.New().String(),
			To:           client.Email,
			Subject:      subject,
			RenderedText: body,
			RenderedHTML: "<p>" + html.EscapeString(body) + "</p>",
			Variables: map[string]any{
				"subscription_id":   sub.ID,
				"next_billing_date": sub.NextBillingDate,
				"status":            sub.Status,
			},
			Metadata: map[string]string{
				"category":        "billing",
				"subscription_id": sub.ID,
				"client_id":       sub.ClientID,
			},
			Status:        email.MessageStatusQueued,
			MaxRetries:    3,
			NextAttemptAt: now,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if err := bm.storage.EnqueueEmail(ctx, msg); err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", sub.ID, err))
			continue
		}
		sub.LastReminderAt = now
		sub.NextReminderAt = now.Add(24 * time.Hour)
		_ = bm.storage.UpdateSubscription(ctx, sub)
		result.RemindersQueued++
		result.Subscriptions = append(result.Subscriptions, sub.ID)
	}
	return result, nil
}

func (bm *BillingManager) NewInvoiceFromSubscription(ctx context.Context, sub *Subscription) (*BillingInvoice, error) {
	if sub == nil {
		return nil, fmt.Errorf("subscription is nil")
	}
	plan, err := bm.storage.GetPlan(ctx, sub.PlanID)
	if err != nil {
		return nil, err
	}
	quantity := sub.Quantity
	if quantity < 1 {
		quantity = 1
	}
	unit := plan.PricePerDevice
	if unit <= 0 {
		unit = plan.Price
	}
	subtotal := unit * int64(quantity)
	discount, discountLabel := calculateBillingAdjustment(subtotal, plan.Metadata, sub.CollectionMethod, "discount")
	taxBase := subtotal - discount
	if taxBase < 0 {
		taxBase = 0
	}
	tax, taxLabel := calculateBillingAdjustment(taxBase, plan.Metadata, sub.CollectionMethod, "tax")
	total := taxBase + tax
	start := sub.NextBillingDate
	if start.IsZero() {
		start = sub.EndDate
	}
	if start.IsZero() {
		start = bm.now()
	}
	end := addBillingCycle(start, sub.BillingCycle)
	now := bm.now()
	status := InvoiceStatusOpen
	if sub.CollectionMethod == CollectionMethodManual || sub.ApprovalStatus == ApprovalStatusPending {
		status = InvoiceStatusPendingPayment
	}
	metadata := map[string]string{
		"billing_cycle":       sub.BillingCycle,
		"collection_method":   sub.CollectionMethod,
		"quantity":            fmt.Sprintf("%d", quantity),
		"unit_amount":         fmt.Sprintf("%d", unit),
		"tax_hook":            firstNonEmpty(plan.Metadata["tax_hook"], plan.Metadata["tax_provider"], "metadata"),
		"discount_source":     firstNonEmpty(discountLabel, "none"),
		"tax_source":          firstNonEmpty(taxLabel, "none"),
		"price_source":        "plan",
		"gateway_customer_id": sub.GatewayCustomerID,
	}
	if coupon := strings.TrimSpace(plan.Metadata["coupon_code"]); coupon != "" {
		metadata["coupon_code"] = coupon
	}
	return &BillingInvoice{
		ID:             uuid.New().String(),
		SubscriptionID: sub.ID,
		ClientID:       sub.ClientID,
		ProductID:      sub.ProductID,
		PlanID:         sub.PlanID,
		Status:         status,
		Currency:       plan.Currency,
		SubtotalAmount: subtotal,
		DiscountAmount: discount,
		TaxAmount:      tax,
		TotalAmount:    total,
		PeriodStart:    start,
		PeriodEnd:      end,
		DueAt:          start,
		GatewayID:      sub.GatewayID,
		Metadata:       metadata,
		CreatedAt:      now,
		UpdatedAt:      now,
	}, nil
}

// MarkInvoicePaid transitions an open invoice to paid and extends the
// subscription/license. State machine (v0.2.0, fail-closed):
//   - already paid: idempotent no-op success (webhook redelivery safe);
//   - void/draft: rejected — a voided invoice can never be paid back to life;
//   - a revoked license is NEVER un-revoked by payment; expiry may extend
//     but reinstatement stays an explicit admin action;
//   - a cancelled subscription is not resurrected to active by payment.
func (bm *BillingManager) MarkInvoicePaid(ctx context.Context, invoiceID, gatewayPaymentIntentID string) error {
	if atomic, ok := bm.storage.(AtomicStorage); ok {
		// One transaction: invoice -> paid, subscription extension,
		// license expiry. Same state machine as the fallback below
		// (draft/void rejected, cancelled never resurrected, revoked
		// license never un-revoked, already-paid idempotent).
		_, err := atomic.MarkInvoicePaidAtomic(ctx, invoiceID, gatewayPaymentIntentID, bm.now())
		return err
	}
	invoice, err := bm.storage.GetBillingInvoice(ctx, invoiceID)
	if err != nil {
		return err
	}
	if invoice.Status == InvoiceStatusPaid {
		return nil
	}
	switch invoice.Status {
	case InvoiceStatusOpen, InvoiceStatusPendingPayment, InvoiceStatusPaymentFailed:
	default:
		return fmt.Errorf("invoice %s in status %q cannot be marked paid", invoice.ID, invoice.Status)
	}
	now := bm.now()
	invoice.Status = InvoiceStatusPaid
	invoice.PaidAt = now
	if gatewayPaymentIntentID != "" {
		invoice.GatewayInvoiceID = gatewayPaymentIntentID
	}
	invoice.NextPaymentAttemptAt = time.Time{}
	invoice.UpdatedAt = now
	if err := bm.storage.UpdateBillingInvoice(ctx, invoice); err != nil {
		return err
	}
	sub, err := bm.storage.GetSubscription(ctx, invoice.SubscriptionID)
	if err != nil {
		return err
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
	// Payment satisfies a pending approval for this subscription only when
	// approval was the payment gate; explicit rejection is never overridden.
	if sub.ApprovalStatus == ApprovalStatusPending {
		sub.ApprovalStatus = ApprovalStatusApproved
	}
	sub.LastReminderAt = time.Time{}
	sub.NextReminderAt = time.Time{}
	sub.UpdatedAt = now
	if err := bm.storage.UpdateSubscription(ctx, sub); err != nil {
		return err
	}
	if sub.LicenseID == "" || sub.Status == SubscriptionStatusCancelled {
		return nil
	}
	license, err := bm.storage.GetLicense(ctx, sub.LicenseID)
	if err != nil {
		return nil
	}
	if license.IsRevoked {
		// Never un-revoke via billing. Admin reinstatement is explicit.
		return nil
	}
	if license.ExpiresAt.Before(invoice.PeriodEnd) {
		license.ExpiresAt = invoice.PeriodEnd
		return bm.storage.UpdateLicense(ctx, license)
	}
	return nil
}

func (bm *BillingManager) CancelSubscription(ctx context.Context, subscriptionID, reason string, atPeriodEnd bool) (*Subscription, error) {
	sub, err := bm.storage.GetSubscription(ctx, subscriptionID)
	if err != nil {
		return nil, err
	}
	if sub.GatewayID != "" {
		gateway, err := bm.storage.GetPaymentGateway(ctx, sub.GatewayID)
		if err == nil && gateway.Enabled {
			if adapter := bm.adapters[gateway.Provider]; adapter != nil {
				// Fail closed: do not mark locally cancelled while the
				// gateway may still charge the customer.
				if err := adapter.CancelSubscription(ctx, gateway, sub); err != nil {
					return nil, fmt.Errorf("gateway subscription cancel failed: %w", err)
				}
			}
		}
	}
	sub.AutoRenew = false
	sub.CancelReason = reason
	sub.CancelledAt = bm.now()
	if !atPeriodEnd {
		sub.Status = SubscriptionStatusCancelled
	}
	if err := bm.storage.UpdateSubscription(ctx, sub); err != nil {
		return nil, err
	}
	return sub, nil
}

// ResumeSubscription reactivates a paused subscription. A cancelled
// subscription cannot be resumed for free: it needs a paid invoice
// covering the current period (or an admin creating a new subscription).
// The HTTP layer additionally requires payment/admin for client resume;
// this guard holds for every caller.
func (bm *BillingManager) ResumeSubscription(ctx context.Context, subscriptionID string) (*Subscription, error) {
	sub, err := bm.storage.GetSubscription(ctx, subscriptionID)
	if err != nil {
		return nil, err
	}
	switch sub.Status {
	case SubscriptionStatusActive:
		return sub, nil
	case SubscriptionStatusPaused:
		// Paused (not cancelled) may resume if not past its paid period.
		if bm.now().After(sub.EndDate) && sub.BillingCycle != "lifetime" {
			return nil, fmt.Errorf("subscription period has ended; payment is required to resume")
		}
	case SubscriptionStatusCancelled, SubscriptionStatusExpired:
		invoices, err := bm.storage.ListBillingInvoicesBySubscription(ctx, sub.ID)
		if err != nil {
			return nil, err
		}
		paidCurrent := false
		for _, invoice := range invoices {
			if invoice.Status == InvoiceStatusPaid && invoice.PeriodEnd.After(bm.now()) {
				paidCurrent = true
				break
			}
		}
		if !paidCurrent {
			return nil, fmt.Errorf("cancelled subscription requires a paid invoice for the current period to resume")
		}
	default:
		return nil, fmt.Errorf("subscription in status %q cannot be resumed", sub.Status)
	}
	if sub.ApprovalStatus == ApprovalStatusRejected {
		return nil, fmt.Errorf("subscription approval was rejected")
	}
	sub.Status = SubscriptionStatusActive
	sub.AutoRenew = true
	sub.CancelledAt = time.Time{}
	sub.CancelReason = ""
	sub.UpdatedAt = bm.now()
	if err := bm.storage.UpdateSubscription(ctx, sub); err != nil {
		return nil, err
	}
	return sub, nil
}

func (bm *BillingManager) subscriptionNeedsInvoice(sub *Subscription, dueBefore time.Time) bool {
	if sub == nil || !sub.AutoRenew || sub.Status == SubscriptionStatusCancelled || sub.Status == SubscriptionStatusExpired || sub.Status == SubscriptionStatusPending || sub.BillingCycle == "lifetime" {
		return false
	}
	if sub.ApprovalStatus == ApprovalStatusPending || sub.ApprovalStatus == ApprovalStatusRejected {
		return false
	}
	due := sub.NextBillingDate
	if due.IsZero() {
		due = sub.EndDate
	}
	return !due.IsZero() && !due.After(dueBefore)
}

func hasOpenInvoiceForPeriod(invoices []*BillingInvoice, periodStart time.Time) bool {
	for _, invoice := range invoices {
		if invoice.Status == InvoiceStatusPaid || invoice.Status == InvoiceStatusVoid {
			continue
		}
		if invoice.PeriodStart.Equal(periodStart) {
			return true
		}
	}
	return false
}

// captureInvoice attempts one capture. A due invoice that cannot be
// captured — no gateway configured, gateway missing/disabled, no
// adapter, or the adapter itself erroring — is a FAILED payment
// attempt, not an error-only skip: the subscription is past due
// either way, and dunning (past-due marking, retry schedule, grace
// expiry) must progress instead of silently leaving the subscription
// active forever because billing was misconfigured. Nothing is faked
// as paid; the attempt records the exact failure code. Only a missing
// subscription (data corruption; there is nothing to mark past due)
// is returned as an error.
func (bm *BillingManager) captureInvoice(ctx context.Context, invoice *BillingInvoice) (*PaymentAttempt, error) {
	now := bm.now()
	if invoice == nil {
		return nil, fmt.Errorf("invoice is nil")
	}
	sub, err := bm.storage.GetSubscription(ctx, invoice.SubscriptionID)
	if err != nil {
		return nil, err
	}
	failed := func(gatewayID, code, message string) *PaymentAttempt {
		return &PaymentAttempt{
			ID:             uuid.New().String(),
			InvoiceID:      invoice.ID,
			SubscriptionID: invoice.SubscriptionID,
			GatewayID:      gatewayID,
			Status:         PaymentAttemptStatusFailed,
			Amount:         invoice.TotalAmount,
			Currency:       invoice.Currency,
			ErrorCode:      code,
			ErrorMessage:   message,
			AttemptedAt:    now,
			NextRetryAt:    bm.nextRetryAt(invoice.AttemptCount + 1),
			CreatedAt:      now,
			UpdatedAt:      now,
		}
	}
	gatewayID := invoice.GatewayID
	if gatewayID == "" {
		gatewayID = sub.GatewayID
	}
	if gatewayID == "" {
		// Manual-collection subscriptions reach here when the customer
		// has not paid by the due date and no gateway is configured.
		return failed("", "no_payment_gateway",
			fmt.Sprintf("invoice %s has no payment gateway configured", invoice.ID)), nil
	}
	gateway, err := bm.storage.GetPaymentGateway(ctx, gatewayID)
	if err != nil {
		return failed(gatewayID, "payment_gateway_not_found",
			fmt.Sprintf("payment gateway %s not found", gatewayID)), nil
	}
	if !gateway.Enabled {
		return failed(gateway.ID, "payment_gateway_disabled",
			fmt.Sprintf("payment gateway %s is disabled", gateway.ID)), nil
	}
	adapter := bm.adapters[gateway.Provider]
	if adapter == nil {
		return failed(gateway.ID, "no_billing_adapter",
			fmt.Sprintf("no billing adapter registered for %s", gateway.Provider)), nil
	}
	// Manual settlement: an invoice marked paid settles only with an
	// approver identity. If the metadata lacks one, an approved
	// billing approval for this subscription/invoice supplies it
	// (decided_by recorded at approval time) — approval alone never
	// marks anything paid.
	if gateway.Provider == BillingGatewayManual && invoice.Metadata["manual_status"] == "paid" &&
		invoice.Metadata["manual_approved_by"] == "" && invoice.Metadata["manual_paid_by"] == "" &&
		invoice.Metadata["approval_id"] == "" {
		if approvals, err := bm.storage.ListBillingApprovalRequests(ctx, ApprovalStatusApproved); err == nil {
			for _, approval := range approvals {
				if approval.SubjectID == invoice.ID || approval.SubjectID == invoice.SubscriptionID {
					if invoice.Metadata == nil {
						invoice.Metadata = map[string]string{}
					}
					invoice.Metadata["approval_id"] = approval.ID
					invoice.Metadata["manual_approved_by"] = approval.DecidedBy
					break
				}
			}
		}
	}
	var method *PaymentMethod
	if sub.PaymentMethodID != "" {
		method, _ = bm.storage.GetPaymentMethod(ctx, sub.PaymentMethodID)
	}
	result, err := adapter.CapturePayment(ctx, gateway, invoice, method)
	if err != nil {
		return failed(gateway.ID, "capture_error", err.Error()), nil
	}
	if result == nil {
		return failed(gateway.ID, "capture_error", "billing adapter returned no result"), nil
	}
	attempt := &PaymentAttempt{
		ID:                     uuid.New().String(),
		InvoiceID:              invoice.ID,
		SubscriptionID:         invoice.SubscriptionID,
		GatewayID:              gateway.ID,
		Status:                 result.Status,
		Amount:                 invoice.TotalAmount,
		Currency:               invoice.Currency,
		GatewayPaymentIntentID: result.GatewayPaymentIntentID,
		ErrorCode:              result.ErrorCode,
		ErrorMessage:           result.ErrorMessage,
		AttemptedAt:            now,
		Metadata:               result.Metadata,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	if method != nil {
		attempt.PaymentMethodID = method.ID
	}
	if result.Status == PaymentAttemptStatusFailed || result.Status == PaymentAttemptStatusPending {
		attempt.NextRetryAt = bm.nextRetryAt(invoice.AttemptCount + 1)
	}
	if result.HostedInvoiceURL != "" {
		invoice.HostedInvoiceURL = result.HostedInvoiceURL
	}
	return attempt, nil
}

func (bm *BillingManager) nextRetryAt(attemptCount int) time.Time {
	if attemptCount < 1 {
		attemptCount = 1
	}
	hours := []time.Duration{24, 72, 168}
	idx := attemptCount - 1
	if idx >= len(hours) {
		idx = len(hours) - 1
	}
	return bm.now().Add(hours[idx] * time.Hour)
}

func (bm *BillingManager) markSubscriptionPastDue(ctx context.Context, subscriptionID string) error {
	sub, err := bm.storage.GetSubscription(ctx, subscriptionID)
	if err != nil {
		return err
	}
	sub.Status = SubscriptionStatusPastDue
	sub.FailureCount++
	if sub.GracePeriodDays >= 0 && bm.now().After(sub.EndDate.AddDate(0, 0, sub.GracePeriodDays)) {
		sub.Status = SubscriptionStatusExpired
		if sub.LicenseID != "" {
			if license, err := bm.storage.GetLicense(ctx, sub.LicenseID); err == nil {
				license.IsRevoked = true
				license.RevokedAt = bm.now()
				license.RevokeReason = "subscription grace period expired"
				_ = bm.storage.UpdateLicense(ctx, license)
			}
		}
	}
	return bm.storage.UpdateSubscription(ctx, sub)
}

func addBillingCycle(start time.Time, cycle string) time.Time {
	switch cycle {
	case "monthly":
		return start.AddDate(0, 1, 0)
	case "yearly", "annual":
		return start.AddDate(1, 0, 0)
	case "weekly":
		return start.AddDate(0, 0, 7)
	case "daily":
		return start.AddDate(0, 0, 1)
	default:
		return start.AddDate(0, 1, 0)
	}
}

func calculateBillingAdjustment(base int64, metadata map[string]string, collectionMethod, kind string) (int64, string) {
	if base <= 0 || metadata == nil {
		return 0, ""
	}
	keys := []string{kind + "_amount", kind + "_amount_cents"}
	if collectionMethod != "" {
		keys = append([]string{collectionMethod + "_" + kind + "_amount", collectionMethod + "_" + kind + "_amount_cents"}, keys...)
	}
	for _, key := range keys {
		if value, ok := parseIntMetadata(metadata[key]); ok {
			if value < 0 {
				value = 0
			}
			if kind == "discount" && value > base {
				value = base
			}
			return value, key
		}
	}
	percentKeys := []string{kind + "_percent", kind + "_rate"}
	if collectionMethod != "" {
		percentKeys = append([]string{collectionMethod + "_" + kind + "_percent", collectionMethod + "_" + kind + "_rate"}, percentKeys...)
	}
	for _, key := range percentKeys {
		if percent, ok := parsePercentMetadata(metadata[key]); ok {
			amount := int64(math.Round(float64(base) * percent / 100))
			if kind == "discount" && amount > base {
				amount = base
			}
			return amount, key
		}
	}
	return 0, ""
}

func parseIntMetadata(value string) (int64, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	return parsed, err == nil
}

func parsePercentMetadata(value string) (float64, bool) {
	value = strings.TrimSuffix(strings.TrimSpace(value), "%")
	if value == "" {
		return 0, false
	}
	parsed, err := strconv.ParseFloat(value, 64)
	return parsed, err == nil && parsed > 0
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
