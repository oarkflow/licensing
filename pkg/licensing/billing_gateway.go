package licensing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/oarkflow/licensing/pkg/auth"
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
	status := strings.ToLower(strings.TrimSpace(invoice.Metadata["manual_status"]))
	switch status {
	case "paid", "approved":
		return &PaymentCaptureResult{
			Status:                 PaymentAttemptStatusSucceeded,
			GatewayPaymentIntentID: "manual_" + invoice.ID,
			Metadata:               map[string]string{"manual_status": status},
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

type StripeGatewayAdapter struct{}

func (StripeGatewayAdapter) Provider() string { return BillingGatewayStripe }

func (StripeGatewayAdapter) CreateCheckoutSession(_ context.Context, gateway *PaymentGatewayConfig, req CheckoutSessionRequest) (*CheckoutSession, error) {
	if req.Invoice == nil {
		return nil, fmt.Errorf("invoice is required")
	}
	if err := requireStripeConfig(gateway); err != nil {
		return nil, err
	}
	return &CheckoutSession{
		ID:         "stripe_checkout_" + req.Invoice.ID,
		URL:        gateway.Config["checkout_url"],
		ExpiresAt:  time.Now().Add(24 * time.Hour),
		ProviderID: gateway.Config["account_id"],
		Metadata:   map[string]string{"gateway": BillingGatewayStripe},
	}, nil
}

func (StripeGatewayAdapter) CreatePaymentMethodSetup(_ context.Context, gateway *PaymentGatewayConfig, req PaymentMethodSetupRequest) (*PaymentMethodSetupSession, error) {
	if err := requireStripeConfig(gateway); err != nil {
		return nil, err
	}
	return &PaymentMethodSetupSession{
		ID:         "stripe_setup_" + req.ClientID,
		URL:        gateway.Config["setup_url"],
		ProviderID: gateway.Config["account_id"],
		Metadata:   map[string]string{"gateway": BillingGatewayStripe},
	}, nil
}

func (StripeGatewayAdapter) SyncSubscription(_ context.Context, gateway *PaymentGatewayConfig, sub *Subscription) (*Subscription, error) {
	if err := requireStripeConfig(gateway); err != nil {
		return nil, err
	}
	clone := cloneSubscription(sub)
	if clone == nil {
		return nil, fmt.Errorf("subscription is nil")
	}
	if clone.GatewaySubscriptionID == "" {
		clone.GatewaySubscriptionID = "stripe_sub_" + clone.ID
	}
	return clone, nil
}

func (StripeGatewayAdapter) CapturePayment(_ context.Context, gateway *PaymentGatewayConfig, invoice *BillingInvoice, _ *PaymentMethod) (*PaymentCaptureResult, error) {
	if err := requireStripeConfig(gateway); err != nil {
		return nil, err
	}
	if invoice == nil {
		return nil, fmt.Errorf("invoice is nil")
	}
	if strings.EqualFold(gateway.Config["mock_capture"], "succeeded") {
		if strings.EqualFold(gateway.Environment, "live") || strings.EqualFold(gateway.Environment, "production") || auth.IsProduction() {
			return nil, fmt.Errorf("mock_capture is refused for live gateways and in production")
		}
		return &PaymentCaptureResult{
			Status:                 PaymentAttemptStatusSucceeded,
			GatewayPaymentIntentID: "pi_" + invoice.ID,
			HostedInvoiceURL:       gateway.Config["invoice_url"],
			Metadata:               map[string]string{"stripe_mode": "mock"},
		}, nil
	}
	return &PaymentCaptureResult{
		Status:       PaymentAttemptStatusPending,
		ErrorCode:    "stripe_capture_external",
		ErrorMessage: "stripe capture requires external Stripe API integration or webhook confirmation",
		Metadata:     map[string]string{"stripe_mode": "external"},
	}, nil
}

func (StripeGatewayAdapter) CancelSubscription(_ context.Context, gateway *PaymentGatewayConfig, _ *Subscription) error {
	return requireStripeConfig(gateway)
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
	if gateway.Config == nil || gateway.Config["account_id"] == "" {
		return fmt.Errorf("stripe gateway requires account_id config")
	}
	return nil
}

func DefaultBillingAdapters() map[string]PaymentGatewayAdapter {
	return map[string]PaymentGatewayAdapter{
		BillingGatewayManual: ManualGatewayAdapter{},
		BillingGatewayStripe: StripeGatewayAdapter{},
	}
}
