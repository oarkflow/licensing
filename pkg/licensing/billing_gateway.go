package licensing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/oarkflow/licensing/pkg/auth"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Webhook verification is fail-closed (v0.2.0): a gateway without a
// configured webhook secret, or a payload whose signature does not
// verify, is rejected. There is no unsigned/manual-trust mode.
//
// Manual gateway scheme: header X-Webhook-Signature carries
// "t=<unix>,v1=<hex hmac-sha256(secret, t + \"." + payload)>" — the same
// construction as Stripe, so one verifier serves both. A bare hex HMAC
// of the payload is also accepted for manual senders that cannot send a
// timestamp, but only with a configured secret.
const webhookTimestampTolerance = 5 * time.Minute

func gatewayWebhookSecret(gateway *PaymentGatewayConfig) string {
	if gateway == nil || gateway.Config == nil {
		return ""
	}
	for _, key := range []string{"webhook_secret", "webhook_signing_secret", "signing_secret"} {
		if value := strings.TrimSpace(gateway.Config[key]); value != "" {
			return value
		}
	}
	return ""
}

// verifyTimestampedHMAC checks a "t=...,v1=..." signature header against
// HMAC-SHA256(secret, t + "." + payload) with replay tolerance.
func verifyTimestampedHMAC(secret string, payload []byte, signature string, now time.Time) error {
	if secret == "" {
		return fmt.Errorf("webhook secret is not configured")
	}
	var timestamp string
	var signatures []string
	for _, part := range strings.Split(signature, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch key {
		case "t":
			timestamp = strings.TrimSpace(value)
		case "v1":
			signatures = append(signatures, strings.TrimSpace(value))
		}
	}
	if timestamp == "" || len(signatures) == 0 {
		return fmt.Errorf("invalid webhook signature format")
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid webhook signature timestamp")
	}
	if diff := now.Unix() - ts; diff > int64(webhookTimestampTolerance/time.Second) || diff < -int64(webhookTimestampTolerance/time.Second) {
		return fmt.Errorf("webhook signature timestamp outside tolerance")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(payload)
	expected := mac.Sum(nil)
	for _, candidate := range signatures {
		decoded, err := hex.DecodeString(candidate)
		if err == nil && hmac.Equal(expected, decoded) {
			return nil
		}
	}
	return fmt.Errorf("invalid webhook signature")
}

type ManualGatewayAdapter struct{}

func (ManualGatewayAdapter) Provider() string { return BillingGatewayManual }

func (ManualGatewayAdapter) CreateCheckoutSession(_ context.Context, gateway *PaymentGatewayConfig, req CheckoutSessionRequest) (*CheckoutSession, error) {
	if req.Invoice == nil {
		return nil, fmt.Errorf("invoice is required")
	}
	url := ""
	if gateway != nil && gateway.Config != nil {
		url = gateway.Config["payment_instructions_url"]
	}
	return &CheckoutSession{
		ID:        "manual_" + req.Invoice.ID,
		URL:       url,
		ExpiresAt: req.Invoice.DueAt,
		Metadata:  map[string]string{"collection_method": CollectionMethodManual},
	}, nil
}

func (ManualGatewayAdapter) CreatePaymentMethodSetup(_ context.Context, _ *PaymentGatewayConfig, req PaymentMethodSetupRequest) (*PaymentMethodSetupSession, error) {
	return &PaymentMethodSetupSession{
		ID:       "manual_setup_" + req.ClientID,
		Metadata: map[string]string{"requires_approval": "true"},
	}, nil
}

func (ManualGatewayAdapter) SyncSubscription(_ context.Context, _ *PaymentGatewayConfig, sub *Subscription) (*Subscription, error) {
	clone := cloneSubscription(sub)
	if clone == nil {
		return nil, fmt.Errorf("subscription is nil")
	}
	clone.CollectionMethod = CollectionMethodManual
	return clone, nil
}

func (ManualGatewayAdapter) CapturePayment(_ context.Context, _ *PaymentGatewayConfig, invoice *BillingInvoice, _ *PaymentMethod) (*PaymentCaptureResult, error) {
	if invoice == nil {
		return nil, fmt.Errorf("invoice is nil")
	}
	// Manual flow states: pending -> approved -> paid. "approved"
	// (PO/bank transfer approved) is NOT paid; only an explicit paid
	// state recorded with an approver identity settles the invoice.
	// Anything else stays pending — no fake success.
	status := strings.ToLower(strings.TrimSpace(invoice.Metadata["manual_status"]))
	switch status {
	case "paid":
		approver := strings.TrimSpace(invoice.Metadata["manual_approved_by"])
		if approver == "" {
			approver = strings.TrimSpace(invoice.Metadata["manual_paid_by"])
		}
		if approver == "" && strings.TrimSpace(invoice.Metadata["approval_id"]) == "" {
			return &PaymentCaptureResult{
				Status:       PaymentAttemptStatusPending,
				ErrorCode:    "manual_payment_unapproved",
				ErrorMessage: "manual payment marked paid without an approver; refusing to settle",
				Metadata:     map[string]string{"manual_status": status},
			}, nil
		}
		return &PaymentCaptureResult{
			Status:                 PaymentAttemptStatusSucceeded,
			GatewayPaymentIntentID: "manual_" + invoice.ID,
			Metadata:               map[string]string{"manual_status": status, "manual_approved_by": approver},
		}, nil
	case "approved":
		return &PaymentCaptureResult{
			Status:       PaymentAttemptStatusPending,
			ErrorCode:    "manual_payment_approved_pending_settlement",
			ErrorMessage: "manual payment approved but not yet settled/paid",
			Metadata:     map[string]string{"manual_status": status},
		}, nil
	case "rejected", "failed":
		return &PaymentCaptureResult{
			Status:       PaymentAttemptStatusFailed,
			ErrorCode:    "manual_payment_rejected",
			ErrorMessage: "manual payment was rejected",
			Metadata:     map[string]string{"manual_status": status},
		}, nil
	default:
		return &PaymentCaptureResult{
			Status:       PaymentAttemptStatusPending,
			ErrorCode:    "manual_payment_pending",
			ErrorMessage: "manual payment is pending approval or settlement",
			Metadata:     map[string]string{"manual_status": "pending"},
		}, nil
	}
}

func (ManualGatewayAdapter) CancelSubscription(_ context.Context, _ *PaymentGatewayConfig, _ *Subscription) error {
	return nil
}

func (ManualGatewayAdapter) VerifyWebhook(_ context.Context, gateway *PaymentGatewayConfig, payload []byte, signature string) (*WebhookVerificationResult, error) {
	if gateway == nil {
		return nil, fmt.Errorf("payment gateway is nil")
	}
	secret := gatewayWebhookSecret(gateway)
	if secret == "" {
		return nil, fmt.Errorf("manual gateway webhook secret is not configured")
	}
	signature = strings.TrimSpace(signature)
	if signature == "" {
		return nil, fmt.Errorf("webhook signature is required")
	}
	if strings.Contains(signature, "v1=") {
		if err := verifyTimestampedHMAC(secret, payload, signature, time.Now()); err != nil {
			return nil, err
		}
	} else {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(payload)
		decoded, err := hex.DecodeString(signature)
		if err != nil || !hmac.Equal(mac.Sum(nil), decoded) {
			return nil, fmt.Errorf("invalid webhook signature")
		}
	}
	var evt struct {
		ID            string            `json:"id"`
		Type          string            `json:"type"`
		CorrelationID string            `json:"correlation_id"`
		Metadata      map[string]string `json:"metadata"`
		Amount        *int64            `json:"amount,omitempty"`
		Currency      string            `json:"currency,omitempty"`
		CustomerID    string            `json:"customer_id,omitempty"`
	}
	if err := json.Unmarshal(payload, &evt); err != nil {
		return nil, fmt.Errorf("invalid webhook payload")
	}
	if evt.ID == "" || evt.Type == "" {
		return nil, fmt.Errorf("webhook event id and type are required")
	}
	metadata := evt.Metadata
	if metadata == nil {
		metadata = map[string]string{}
	}
	if evt.Amount != nil {
		metadata["amount"] = strconv.FormatInt(*evt.Amount, 10)
	}
	if evt.Currency != "" {
		metadata["currency"] = strings.ToLower(evt.Currency)
	}
	if evt.CustomerID != "" {
		metadata["gateway_customer_id"] = evt.CustomerID
	}
	return &WebhookVerificationResult{EventID: evt.ID, EventType: evt.Type, CorrelationID: evt.CorrelationID, Metadata: metadata}, nil
}

// StripeGatewayAdapter calls the real Stripe API (billing_stripe.go).
// Zero value is production-ready; fields exist for tests (fake Stripe
// base URL, injected transport/sleep) and tuning.
type StripeGatewayAdapter struct {
	BaseURL    string
	HTTPClient *http.Client
	Timeout    time.Duration
	MaxRetries int // additional attempts; 0 = default, negative = none
	Sleep      func(ctx context.Context, d time.Duration) error
}

func (StripeGatewayAdapter) Provider() string { return BillingGatewayStripe }

func (a StripeGatewayAdapter) CreateCheckoutSession(ctx context.Context, gateway *PaymentGatewayConfig, req CheckoutSessionRequest) (*CheckoutSession, error) {
	if req.Invoice == nil {
		return nil, fmt.Errorf("invoice is required")
	}
	client, err := a.newStripeClient(gateway)
	if err != nil {
		return nil, err
	}
	if req.Invoice.TotalAmount <= 0 || strings.TrimSpace(req.Invoice.Currency) == "" {
		return nil, fmt.Errorf("invoice amount and currency are required for stripe checkout")
	}
	successURL := strings.TrimSpace(req.SuccessURL)
	cancelURL := strings.TrimSpace(req.CancelURL)
	if successURL == "" && gateway.Config != nil {
		successURL = strings.TrimSpace(gateway.Config["checkout_url"])
	}
	if cancelURL == "" {
		cancelURL = successURL
	}
	if successURL == "" {
		return nil, fmt.Errorf("stripe checkout requires a success_url (request or gateway checkout_url config)")
	}
	form := url.Values{}
	form.Set("mode", "payment")
	form.Set("success_url", successURL)
	form.Set("cancel_url", cancelURL)
	form.Set("client_reference_id", req.Invoice.ID)
	form.Set("line_items[0][quantity]", "1")
	form.Set("line_items[0][price_data][currency]", strings.ToLower(req.Invoice.Currency))
	form.Set("line_items[0][price_data][unit_amount]", strconv.FormatInt(req.Invoice.TotalAmount, 10))
	form.Set("line_items[0][price_data][product_data][name]", "Licensing invoice "+req.Invoice.ID)
	metadata := map[string]string{
		"invoice_id":      req.Invoice.ID,
		"subscription_id": req.Invoice.SubscriptionID,
		"client_id":       req.Invoice.ClientID,
	}
	for k, v := range req.Metadata {
		metadata[k] = v
	}
	for k, v := range metadata {
		if v != "" {
			form.Set("metadata["+k+"]", v)
			form.Set("payment_intent_data[metadata]["+k+"]", v)
		}
	}
	if req.Subscription != nil && req.Subscription.GatewayCustomerID != "" {
		form.Set("customer", req.Subscription.GatewayCustomerID)
	} else if customer := req.Invoice.Metadata["gateway_customer_id"]; customer != "" {
		form.Set("customer", customer)
	}
	session, err := client.createCheckoutSession(ctx, form, "licensing-checkout-"+req.Invoice.ID)
	if err != nil {
		return nil, err
	}
	expires := time.Now().Add(24 * time.Hour)
	if session.ExpiresAt > 0 {
		expires = time.Unix(session.ExpiresAt, 0)
	}
	return &CheckoutSession{
		ID:         session.ID,
		URL:        session.URL,
		ExpiresAt:  expires,
		ProviderID: gateway.Config["account_id"],
		Metadata:   map[string]string{"gateway": BillingGatewayStripe, "stripe_customer_id": session.Customer},
	}, nil
}

func (a StripeGatewayAdapter) CreatePaymentMethodSetup(ctx context.Context, gateway *PaymentGatewayConfig, req PaymentMethodSetupRequest) (*PaymentMethodSetupSession, error) {
	client, err := a.newStripeClient(gateway)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.ClientID) == "" {
		return nil, fmt.Errorf("client_id is required for stripe payment method setup")
	}
	customerID := strings.TrimSpace(req.Metadata["gateway_customer_id"])
	if customerID == "" {
		customerID = strings.TrimSpace(req.Metadata["customer_id"])
	}
	if customerID == "" {
		customer, err := client.createCustomer(ctx, req.Metadata["email"], req.Metadata["name"],
			map[string]string{"client_id": req.ClientID}, "licensing-customer-"+req.ClientID)
		if err != nil {
			return nil, err
		}
		customerID = customer.ID
	}
	returnURL := strings.TrimSpace(req.ReturnURL)
	if returnURL == "" && gateway.Config != nil {
		returnURL = strings.TrimSpace(gateway.Config["setup_url"])
	}
	if returnURL == "" {
		return nil, fmt.Errorf("stripe payment method setup requires a return_url (request or gateway setup_url config)")
	}
	form := url.Values{}
	form.Set("mode", "setup")
	form.Set("customer", customerID)
	form.Set("success_url", returnURL)
	form.Set("cancel_url", returnURL)
	form.Set("client_reference_id", req.ClientID)
	form.Set("metadata[client_id]", req.ClientID)
	session, err := client.createCheckoutSession(ctx, form, "licensing-setup-"+req.ClientID+"-"+customerID)
	if err != nil {
		return nil, err
	}
	return &PaymentMethodSetupSession{
		ID:         session.ID,
		URL:        session.URL,
		ProviderID: gateway.Config["account_id"],
		Metadata:   map[string]string{"gateway": BillingGatewayStripe, "stripe_customer_id": customerID},
	}, nil
}

func (a StripeGatewayAdapter) SyncSubscription(ctx context.Context, gateway *PaymentGatewayConfig, sub *Subscription) (*Subscription, error) {
	client, err := a.newStripeClient(gateway)
	if err != nil {
		return nil, err
	}
	clone := cloneSubscription(sub)
	if clone == nil {
		return nil, fmt.Errorf("subscription is nil")
	}
	if clone.GatewaySubscriptionID == "" {
		// Local-billing subscription: nothing exists at Stripe to sync.
		// Never fabricate a Stripe subscription id.
		return clone, nil
	}
	if !strings.HasPrefix(clone.GatewaySubscriptionID, "sub_") {
		return nil, fmt.Errorf("gateway subscription id %q is not a Stripe subscription id", clone.GatewaySubscriptionID)
	}
	remote, err := client.retrieveSubscription(ctx, clone.GatewaySubscriptionID)
	if err != nil {
		return nil, err
	}
	if remote.Customer != "" {
		clone.GatewayCustomerID = remote.Customer
	}
	switch remote.Status {
	case "active", "trialing":
		clone.Status = SubscriptionStatusActive
	case "past_due", "unpaid":
		clone.Status = SubscriptionStatusPastDue
	case "canceled":
		clone.Status = SubscriptionStatusCancelled
	case "incomplete", "incomplete_expired", "paused":
		clone.Status = SubscriptionStatusPending
	default:
		return nil, fmt.Errorf("unknown stripe subscription status %q", remote.Status)
	}
	return clone, nil
}

// CapturePayment collects an invoice at Stripe:
//   - invoice.GatewayInvoiceID is a Stripe invoice (in_...): retrieve it;
//     already paid = succeeded, otherwise pay it (idempotent per attempt);
//   - otherwise create+confirm an off-session PaymentIntent against the
//     stored payment method, capturing if Stripe leaves it capturable.
//
// Declines map to a failed result (never retried blindly, never faked
// as paid). mock_capture remains dev/test-only and is refused for live
// gateways and in production.
func (a StripeGatewayAdapter) CapturePayment(ctx context.Context, gateway *PaymentGatewayConfig, invoice *BillingInvoice, method *PaymentMethod) (*PaymentCaptureResult, error) {
	if invoice == nil {
		return nil, fmt.Errorf("invoice is nil")
	}
	if gateway != nil && gateway.Config != nil && strings.EqualFold(gateway.Config["mock_capture"], "succeeded") {
		if strings.EqualFold(gateway.Environment, "live") || strings.EqualFold(gateway.Environment, "production") || auth.IsProduction() {
			return nil, fmt.Errorf("mock_capture is refused for live gateways and in production")
		}
		return &PaymentCaptureResult{
			Status:                 PaymentAttemptStatusSucceeded,
			GatewayPaymentIntentID: "pi_mock_" + invoice.ID,
			Metadata:               map[string]string{"stripe_mode": "mock"},
		}, nil
	}
	client, err := a.newStripeClient(gateway)
	if err != nil {
		return nil, err
	}
	if invoice.TotalAmount <= 0 {
		return &PaymentCaptureResult{
			Status:       PaymentAttemptStatusFailed,
			ErrorCode:    "invalid_amount",
			ErrorMessage: "invoice total must be positive to capture",
		}, nil
	}
	attemptKey := "licensing-capture-" + invoice.ID + "-" + strconv.Itoa(invoice.AttemptCount)

	if strings.HasPrefix(invoice.GatewayInvoiceID, "in_") {
		remote, err := client.retrieveInvoice(ctx, invoice.GatewayInvoiceID)
		if err != nil {
			return nil, err
		}
		if remote.Status == "paid" {
			return stripeInvoicePaidResult(remote), nil
		}
		if remote.Status == "void" || remote.Status == "uncollectible" {
			return &PaymentCaptureResult{
				Status:       PaymentAttemptStatusFailed,
				ErrorCode:    "stripe_invoice_" + remote.Status,
				ErrorMessage: "stripe invoice is " + remote.Status,
				Metadata:     map[string]string{"stripe_invoice_id": remote.ID},
			}, nil
		}
		paid, err := client.payInvoice(ctx, invoice.GatewayInvoiceID, attemptKey)
		if err != nil {
			return stripeCaptureErrorResult(err), nil
		}
		if paid.Status == "paid" {
			return stripeInvoicePaidResult(paid), nil
		}
		return &PaymentCaptureResult{
			Status:           PaymentAttemptStatusPending,
			HostedInvoiceURL: paid.HostedInvoiceURL,
			ErrorCode:        "stripe_invoice_" + paid.Status,
			ErrorMessage:     "stripe invoice payment is " + paid.Status,
			Metadata:         map[string]string{"stripe_invoice_id": paid.ID},
		}, nil
	}

	customerID := ""
	paymentMethodID := ""
	if method != nil {
		customerID = method.GatewayCustomerID
		paymentMethodID = method.GatewayPaymentMethodID
	}
	if customerID == "" {
		customerID = invoice.Metadata["gateway_customer_id"]
	}
	if paymentMethodID == "" || !strings.HasPrefix(paymentMethodID, "pm_") {
		return &PaymentCaptureResult{
			Status:       PaymentAttemptStatusFailed,
			ErrorCode:    "no_stripe_payment_method",
			ErrorMessage: "no stored Stripe payment method (pm_...) for off-session capture; use checkout",
		}, nil
	}
	form := url.Values{}
	form.Set("amount", strconv.FormatInt(invoice.TotalAmount, 10))
	form.Set("currency", strings.ToLower(invoice.Currency))
	form.Set("payment_method", paymentMethodID)
	form.Set("confirm", "true")
	form.Set("off_session", "true")
	form.Set("description", "Licensing invoice "+invoice.ID)
	if customerID != "" {
		form.Set("customer", customerID)
	}
	form.Set("metadata[invoice_id]", invoice.ID)
	form.Set("metadata[subscription_id]", invoice.SubscriptionID)
	form.Set("metadata[client_id]", invoice.ClientID)
	intent, err := client.createAndConfirmPaymentIntent(ctx, form, attemptKey)
	if err != nil {
		return stripeCaptureErrorResult(err), nil
	}
	if intent.Status == "requires_capture" {
		intent, err = client.capturePaymentIntent(ctx, intent.ID, attemptKey+"-capture")
		if err != nil {
			return stripeCaptureErrorResult(err), nil
		}
	}
	return stripeIntentResult(intent), nil
}

func stripeInvoicePaidResult(remote *stripeInvoice) *PaymentCaptureResult {
	return &PaymentCaptureResult{
		Status:                 PaymentAttemptStatusSucceeded,
		GatewayPaymentIntentID: remote.PaymentIntent,
		HostedInvoiceURL:       remote.HostedInvoiceURL,
		Metadata:               map[string]string{"stripe_invoice_id": remote.ID, "stripe_customer_id": remote.Customer},
	}
}

func stripeIntentResult(intent *stripePaymentIntent) *PaymentCaptureResult {
	result := &PaymentCaptureResult{GatewayPaymentIntentID: intent.ID}
	switch intent.Status {
	case "succeeded":
		result.Status = PaymentAttemptStatusSucceeded
	case "processing", "requires_action", "requires_confirmation", "requires_payment_method":
		// requires_action = customer authentication (3DS) outstanding;
		// pending, never paid. Webhook/checkout completes it.
		result.Status = PaymentAttemptStatusPending
		result.ErrorCode = "stripe_payment_intent_" + intent.Status
		result.ErrorMessage = "stripe payment intent is " + intent.Status
	default:
		result.Status = PaymentAttemptStatusFailed
		result.ErrorCode = "stripe_payment_intent_" + intent.Status
		result.ErrorMessage = "stripe payment intent is " + intent.Status
	}
	return result
}

// stripeCaptureErrorResult maps a Stripe API error to a capture result:
// card declines are a failed attempt with the decline code preserved;
// anything else (auth, invalid request, exhausted retries) is also a
// failed attempt — capture errors must never look like success, and
// the billing manager's dunning decides whether to retry later with a
// new attempt key.
func stripeCaptureErrorResult(err error) *PaymentCaptureResult {
	if serr, ok := err.(*StripeError); ok {
		code := serr.Code
		if serr.DeclineCode != "" {
			code = serr.DeclineCode
		}
		if code == "" {
			code = "stripe_error"
		}
		return &PaymentCaptureResult{
			Status:                 PaymentAttemptStatusFailed,
			GatewayPaymentIntentID: serr.PaymentIntentID,
			ErrorCode:              code,
			ErrorMessage:           serr.Message,
			Metadata:               map[string]string{"stripe_error_type": serr.Type, "stripe_request_id": serr.RequestID},
		}
	}
	return &PaymentCaptureResult{
		Status:       PaymentAttemptStatusFailed,
		ErrorCode:    "stripe_unavailable",
		ErrorMessage: err.Error(),
	}
}

func (a StripeGatewayAdapter) CancelSubscription(ctx context.Context, gateway *PaymentGatewayConfig, sub *Subscription) error {
	client, err := a.newStripeClient(gateway)
	if err != nil {
		return err
	}
	if sub == nil || sub.GatewaySubscriptionID == "" {
		return nil // nothing exists at Stripe to cancel
	}
	if !strings.HasPrefix(sub.GatewaySubscriptionID, "sub_") {
		return fmt.Errorf("gateway subscription id %q is not a Stripe subscription id", sub.GatewaySubscriptionID)
	}
	_, err = client.cancelSubscription(ctx, sub.GatewaySubscriptionID, "licensing-cancel-"+sub.ID)
	if serr, ok := err.(*StripeError); ok && serr.Status == http.StatusNotFound {
		return nil // already gone at Stripe
	}
	return err
}

func (StripeGatewayAdapter) VerifyWebhook(_ context.Context, gateway *PaymentGatewayConfig, payload []byte, signature string) (*WebhookVerificationResult, error) {
	if gateway == nil {
		return nil, fmt.Errorf("payment gateway is nil")
	}
	secret := gatewayWebhookSecret(gateway)
	if secret == "" {
		return nil, fmt.Errorf("stripe webhook secret is not configured")
	}
	if err := verifyTimestampedHMAC(secret, payload, strings.TrimSpace(signature), time.Now()); err != nil {
		return nil, err
	}
	var evt struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Data struct {
			Object map[string]any `json:"object"`
		} `json:"data"`
	}
	if err := json.Unmarshal(payload, &evt); err != nil {
		return nil, fmt.Errorf("invalid webhook payload")
	}
	if evt.ID == "" || evt.Type == "" {
		return nil, fmt.Errorf("webhook event id and type are required")
	}
	metadata := map[string]string{}
	if obj := evt.Data.Object; obj != nil {
		if rawMetadata, ok := obj["metadata"].(map[string]any); ok {
			for key, value := range rawMetadata {
				if str, ok := value.(string); ok {
					metadata[key] = str
				}
			}
		}
		// Amount/currency/customer binding fields for reconciliation.
		for _, field := range []string{"amount_total", "amount_paid", "amount_received", "amount"} {
			if value, ok := obj[field].(float64); ok {
				metadata["amount"] = strconv.FormatInt(int64(value), 10)
				break
			}
		}
		if currency, ok := obj["currency"].(string); ok && currency != "" {
			metadata["currency"] = strings.ToLower(currency)
		}
		if customer, ok := obj["customer"].(string); ok && customer != "" {
			metadata["gateway_customer_id"] = customer
		}
		if sub, ok := obj["subscription"].(string); ok && sub != "" {
			metadata["gateway_subscription_id"] = sub
		}
		if pi, ok := obj["payment_intent"].(string); ok && pi != "" {
			metadata["payment_intent_id"] = pi
		}
		if ref, ok := obj["client_reference_id"].(string); ok && ref != "" && metadata["invoice_id"] == "" {
			metadata["invoice_id"] = ref
		}
	}
	return &WebhookVerificationResult{EventID: evt.ID, EventType: evt.Type, Metadata: metadata}, nil
}

func requireStripeConfig(gateway *PaymentGatewayConfig) error {
	if gateway == nil {
		return fmt.Errorf("payment gateway is nil")
	}
	if gateway.Provider != BillingGatewayStripe {
		return fmt.Errorf("gateway is not stripe")
	}
	if stripeSecretKey(gateway) == "" {
		return fmt.Errorf("stripe gateway requires api_key (secret key) config")
	}
	return nil
}

func DefaultBillingAdapters() map[string]PaymentGatewayAdapter {
	return map[string]PaymentGatewayAdapter{
		BillingGatewayManual: ManualGatewayAdapter{},
		BillingGatewayStripe: StripeGatewayAdapter{},
	}
}
