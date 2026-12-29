package licensing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeStripe records requests and serves scripted responses by path.
// Live Stripe is NOT exercised (no keys); this verifies our client
// against the documented Stripe API shapes.
type fakeStripe struct {
	mu       sync.Mutex
	requests []fakeStripeRequest
	handlers map[string]func(call int, form url.Values) (int, string)
	calls    map[string]int
}

type fakeStripeRequest struct {
	Method         string
	Path           string
	IdempotencyKey string
	Authorization  string
	Version        string
	Form           url.Values
}

func newFakeStripe(t *testing.T) (*fakeStripe, *httptest.Server) {
	t.Helper()
	f := &fakeStripe{handlers: map[string]func(int, url.Values) (int, string){}, calls: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		f.mu.Lock()
		f.requests = append(f.requests, fakeStripeRequest{
			Method: r.Method, Path: r.URL.Path,
			IdempotencyKey: r.Header.Get("Idempotency-Key"),
			Authorization:  r.Header.Get("Authorization"),
			Version:        r.Header.Get("Stripe-Version"),
			Form:           form,
		})
		f.calls[r.URL.Path]++
		call := f.calls[r.URL.Path]
		handler := f.handlers[r.URL.Path]
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Request-Id", "req_test_123")
		if handler == nil {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":{"type":"invalid_request_error","code":"resource_missing","message":"no such resource"}}`)
			return
		}
		status, payload := handler(call, form)
		w.WriteHeader(status)
		fmt.Fprint(w, payload)
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func stripeTestGateway(baseURL string) *PaymentGatewayConfig {
	return &PaymentGatewayConfig{
		ID: "gw-stripe", Name: "Stripe", Provider: BillingGatewayStripe,
		Environment: "test", Enabled: true,
		Config: map[string]string{
			"api_key":        "sk_test_fake_secret",
			"api_base_url":   baseURL,
			"webhook_secret": "whsec_test",
			"account_id":     "acct_test",
		},
	}
}

func stripeTestAdapter() StripeGatewayAdapter {
	return StripeGatewayAdapter{
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
}

func TestStripeCheckoutCreatesRealSession(t *testing.T) {
	fake, srv := newFakeStripe(t)
	fake.handlers["/v1/checkout/sessions"] = func(call int, form url.Values) (int, string) {
		return 200, `{"id":"cs_test_123","url":"https://checkout.stripe.com/c/pay/cs_test_123","status":"open","expires_at":1893456000,"customer":"cus_123"}`
	}
	invoice := &BillingInvoice{ID: "inv-1", SubscriptionID: "sub-1", ClientID: "client-1", TotalAmount: 4900, Currency: "USD"}
	session, err := stripeTestAdapter().CreateCheckoutSession(context.Background(), stripeTestGateway(srv.URL), CheckoutSessionRequest{
		Invoice: invoice, SuccessURL: "https://app.example/ok", CancelURL: "https://app.example/cancel",
	})
	if err != nil {
		t.Fatalf("checkout: %v", err)
	}
	if session.ID != "cs_test_123" || !strings.Contains(session.URL, "checkout.stripe.com") {
		t.Fatalf("unexpected session %+v", session)
	}
	if len(fake.requests) != 1 {
		t.Fatalf("expected 1 request, got %d", len(fake.requests))
	}
	req := fake.requests[0]
	if req.IdempotencyKey != "licensing-checkout-inv-1" {
		t.Fatalf("idempotency key = %q", req.IdempotencyKey)
	}
	if req.Authorization != "Bearer sk_test_fake_secret" || req.Version != stripePinnedAPIVersion {
		t.Fatalf("auth/version headers wrong: %q %q", req.Authorization, req.Version)
	}
	if req.Form.Get("line_items[0][price_data][unit_amount]") != "4900" ||
		req.Form.Get("line_items[0][price_data][currency]") != "usd" ||
		req.Form.Get("client_reference_id") != "inv-1" ||
		req.Form.Get("metadata[invoice_id]") != "inv-1" {
		t.Fatalf("checkout form wrong: %v", req.Form)
	}
}

func TestStripeCaptureSuccessAndDecline(t *testing.T) {
	invoice := &BillingInvoice{ID: "inv-2", SubscriptionID: "sub-1", ClientID: "client-1", TotalAmount: 4900, Currency: "usd", AttemptCount: 1}
	method := &PaymentMethod{GatewayCustomerID: "cus_123", GatewayPaymentMethodID: "pm_card_visa"}

	fake, srv := newFakeStripe(t)
	fake.handlers["/v1/payment_intents"] = func(call int, form url.Values) (int, string) {
		return 200, `{"id":"pi_123","status":"succeeded","amount":4900,"currency":"usd"}`
	}
	result, err := stripeTestAdapter().CapturePayment(context.Background(), stripeTestGateway(srv.URL), invoice, method)
	if err != nil || result.Status != PaymentAttemptStatusSucceeded || result.GatewayPaymentIntentID != "pi_123" {
		t.Fatalf("capture success: %+v err=%v", result, err)
	}
	if fake.requests[0].IdempotencyKey != "licensing-capture-inv-2-1" {
		t.Fatalf("capture idempotency key = %q", fake.requests[0].IdempotencyKey)
	}
	if fake.requests[0].Form.Get("confirm") != "true" || fake.requests[0].Form.Get("off_session") != "true" {
		t.Fatalf("capture form wrong: %v", fake.requests[0].Form)
	}

	// Decline: 402 card_error, mapped to failed, NOT retried.
	fake2, srv2 := newFakeStripe(t)
	fake2.handlers["/v1/payment_intents"] = func(call int, form url.Values) (int, string) {
		return 402, `{"error":{"type":"card_error","code":"card_declined","decline_code":"insufficient_funds","message":"Your card has insufficient funds.","payment_intent":{"id":"pi_declined","status":"requires_payment_method"}}}`
	}
	result, err = stripeTestAdapter().CapturePayment(context.Background(), stripeTestGateway(srv2.URL), invoice, method)
	if err != nil {
		t.Fatalf("decline should map to result, not error: %v", err)
	}
	if result.Status != PaymentAttemptStatusFailed || result.ErrorCode != "insufficient_funds" || result.GatewayPaymentIntentID != "pi_declined" {
		t.Fatalf("decline result wrong: %+v", result)
	}
	if len(fake2.requests) != 1 {
		t.Fatalf("decline must not be retried, got %d requests", len(fake2.requests))
	}
}

func TestStripeRetry429And5xxSameIdempotencyKey(t *testing.T) {
	fake, srv := newFakeStripe(t)
	fake.handlers["/v1/payment_intents"] = func(call int, form url.Values) (int, string) {
		switch call {
		case 1:
			return 429, `{"error":{"type":"rate_limit_error","code":"rate_limit","message":"slow down"}}`
		case 2:
			return 500, `{"error":{"type":"api_error","message":"boom"}}`
		default:
			return 200, `{"id":"pi_retry","status":"succeeded"}`
		}
	}
	invoice := &BillingInvoice{ID: "inv-3", TotalAmount: 100, Currency: "usd", AttemptCount: 2}
	method := &PaymentMethod{GatewayCustomerID: "cus_1", GatewayPaymentMethodID: "pm_1"}
	result, err := stripeTestAdapter().CapturePayment(context.Background(), stripeTestGateway(srv.URL), invoice, method)
	if err != nil || result.Status != PaymentAttemptStatusSucceeded {
		t.Fatalf("retry capture: %+v err=%v", result, err)
	}
	if len(fake.requests) != 3 {
		t.Fatalf("expected 3 attempts, got %d", len(fake.requests))
	}
	for _, req := range fake.requests {
		if req.IdempotencyKey != "licensing-capture-inv-3-2" {
			t.Fatalf("retry changed idempotency key: %q", req.IdempotencyKey)
		}
	}
}

func TestStripeTimeoutRetriesThenFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		fmt.Fprint(w, `{"id":"pi_late","status":"succeeded"}`)
	}))
	defer srv.Close()
	adapter := StripeGatewayAdapter{
		HTTPClient: &http.Client{Timeout: 50 * time.Millisecond},
		MaxRetries: 1,
		Sleep:      func(context.Context, time.Duration) error { return nil },
	}
	invoice := &BillingInvoice{ID: "inv-4", TotalAmount: 100, Currency: "usd"}
	method := &PaymentMethod{GatewayCustomerID: "cus_1", GatewayPaymentMethodID: "pm_1"}
	result, err := adapter.CapturePayment(context.Background(), stripeTestGateway(srv.URL), invoice, method)
	if err != nil {
		t.Fatalf("timeout should map to failed result: %v", err)
	}
	if result.Status != PaymentAttemptStatusFailed || result.ErrorCode != "stripe_unavailable" {
		t.Fatalf("timeout result must fail closed, got %+v", result)
	}
	if strings.Contains(result.ErrorMessage, "sk_test") {
		t.Fatalf("secret leaked in error: %s", result.ErrorMessage)
	}
}

func TestStripeInvoicePayAndSubscriptionLifecycle(t *testing.T) {
	fake, srv := newFakeStripe(t)
	fake.handlers["/v1/invoices/in_123"] = func(call int, form url.Values) (int, string) {
		return 200, `{"id":"in_123","status":"open","amount_due":4900,"currency":"usd","hosted_invoice_url":"https://invoice.stripe.com/i/in_123","customer":"cus_1"}`
	}
	fake.handlers["/v1/invoices/in_123/pay"] = func(call int, form url.Values) (int, string) {
		return 200, `{"id":"in_123","status":"paid","amount_paid":4900,"currency":"usd","payment_intent":"pi_inv","customer":"cus_1"}`
	}
	fake.handlers["/v1/subscriptions/sub_123"] = func(call int, form url.Values) (int, string) {
		return 200, `{"id":"sub_123","status":"past_due","customer":"cus_1"}`
	}
	fake.handlers["/v1/customers"] = func(call int, form url.Values) (int, string) {
		return 200, `{"id":"cus_new","email":"a@example.com"}`
	}
	gateway := stripeTestGateway(srv.URL)
	adapter := stripeTestAdapter()

	invoice := &BillingInvoice{ID: "inv-5", TotalAmount: 4900, Currency: "usd", GatewayInvoiceID: "in_123", AttemptCount: 0}
	result, err := adapter.CapturePayment(context.Background(), gateway, invoice, nil)
	if err != nil || result.Status != PaymentAttemptStatusSucceeded || result.GatewayPaymentIntentID != "pi_inv" {
		t.Fatalf("invoice pay: %+v err=%v", result, err)
	}

	sub := &Subscription{ID: "local-1", Status: SubscriptionStatusActive, GatewaySubscriptionID: "sub_123"}
	synced, err := adapter.SyncSubscription(context.Background(), gateway, sub)
	if err != nil || synced.Status != SubscriptionStatusPastDue || synced.GatewayCustomerID != "cus_1" {
		t.Fatalf("sync: %+v err=%v", synced, err)
	}
	if err := adapter.CancelSubscription(context.Background(), gateway, sub); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	// Local-only subscription: sync/cancel must not fabricate Stripe ids.
	local := &Subscription{ID: "local-2", Status: SubscriptionStatusActive}
	synced, err = adapter.SyncSubscription(context.Background(), gateway, local)
	if err != nil || synced.GatewaySubscriptionID != "" {
		t.Fatalf("local sync fabricated id: %+v err=%v", synced, err)
	}
	// Setup creates a customer then a setup-mode checkout session.
	fake.handlers["/v1/checkout/sessions"] = func(call int, form url.Values) (int, string) {
		if form.Get("mode") != "setup" || form.Get("customer") != "cus_new" {
			return 400, `{"error":{"type":"invalid_request_error","message":"bad setup form"}}`
		}
		return 200, `{"id":"cs_setup","url":"https://checkout.stripe.com/setup/cs_setup","status":"open"}`
	}
	setup, err := adapter.CreatePaymentMethodSetup(context.Background(), gateway, PaymentMethodSetupRequest{
		ClientID: "client-9", ReturnURL: "https://app.example/billing",
		Metadata: map[string]string{"email": "a@example.com"},
	})
	if err != nil || setup.ID != "cs_setup" || setup.Metadata["stripe_customer_id"] != "cus_new" {
		t.Fatalf("setup: %+v err=%v", setup, err)
	}
	for _, req := range fake.requests {
		if req.Method != http.MethodGet && req.IdempotencyKey == "" {
			t.Fatalf("mutating %s %s missing idempotency key", req.Method, req.Path)
		}
	}
}

func TestStripeConfigFailClosed(t *testing.T) {
	adapter := stripeTestAdapter()
	invoice := &BillingInvoice{ID: "inv-6", TotalAmount: 100, Currency: "usd"}
	method := &PaymentMethod{GatewayPaymentMethodID: "pm_1"}
	cases := map[string]*PaymentGatewayConfig{
		"no secret":      {Provider: BillingGatewayStripe, Environment: "test", Config: map[string]string{"account_id": "acct_1"}},
		"publishable":    {Provider: BillingGatewayStripe, Environment: "test", Config: map[string]string{"api_key": "pk_test_123"}},
		"live with test": {Provider: BillingGatewayStripe, Environment: "live", Config: map[string]string{"api_key": "sk_test_123"}},
		"http base":      {Provider: BillingGatewayStripe, Environment: "test", Config: map[string]string{"api_key": "sk_test_123", "api_base_url": "http://api.example.com"}},
	}
	for name, gateway := range cases {
		if _, err := adapter.CapturePayment(context.Background(), gateway, invoice, method); err == nil {
			t.Fatalf("%s: expected fail-closed error", name)
		}
	}
	// mock_capture refused live/prod, allowed only dev/test.
	mock := stripeTestGateway("")
	mock.Config["mock_capture"] = "succeeded"
	mock.Environment = "live"
	if _, err := adapter.CapturePayment(context.Background(), mock, invoice, method); err == nil {
		t.Fatal("mock_capture live must be refused")
	}
	mock.Environment = "test"
	result, err := adapter.CapturePayment(context.Background(), mock, invoice, method)
	if err != nil || result.Status != PaymentAttemptStatusSucceeded || result.Metadata["stripe_mode"] != "mock" {
		t.Fatalf("mock_capture test: %+v err=%v", result, err)
	}
	// No stored payment method: failed, never pending-as-paid.
	_, srv := newFakeStripe(t)
	result, err = adapter.CapturePayment(context.Background(), stripeTestGateway(srv.URL), invoice, nil)
	if err != nil || result.Status != PaymentAttemptStatusFailed || result.ErrorCode != "no_stripe_payment_method" {
		t.Fatalf("no payment method: %+v err=%v", result, err)
	}
}

func TestManualGatewayStatesNoFakeSuccess(t *testing.T) {
	adapter := ManualGatewayAdapter{}
	gateway := &PaymentGatewayConfig{Provider: BillingGatewayManual, Enabled: true}
	cases := []struct {
		metadata map[string]string
		want     string
	}{
		{map[string]string{}, PaymentAttemptStatusPending},
		{map[string]string{"manual_status": "pending"}, PaymentAttemptStatusPending},
		{map[string]string{"manual_status": "approved"}, PaymentAttemptStatusPending}, // approved != paid
		{map[string]string{"manual_status": "paid"}, PaymentAttemptStatusPending},     // no approver recorded
		{map[string]string{"manual_status": "paid", "manual_approved_by": "admin-1"}, PaymentAttemptStatusSucceeded},
		{map[string]string{"manual_status": "paid", "approval_id": "appr-1"}, PaymentAttemptStatusSucceeded},
		{map[string]string{"manual_status": "rejected"}, PaymentAttemptStatusFailed},
	}
	for i, tc := range cases {
		invoice := &BillingInvoice{ID: fmt.Sprintf("inv-m-%d", i), TotalAmount: 100, Currency: "usd", Metadata: tc.metadata}
		result, err := adapter.CapturePayment(context.Background(), gateway, invoice, nil)
		if err != nil || result.Status != tc.want {
			t.Fatalf("case %d metadata=%v: got %+v err=%v want %s", i, tc.metadata, result, err, tc.want)
		}
	}
}

func TestStripeWebhookVerificationUnchanged(t *testing.T) {
	gateway := stripeTestGateway("")
	payload, _ := json.Marshal(map[string]any{
		"id": "evt_123", "type": "checkout.session.completed",
		"data": map[string]any{"object": map[string]any{
			"amount_total": 4900, "currency": "usd", "customer": "cus_1",
			"client_reference_id": "inv-1",
			"metadata":            map[string]any{"invoice_id": "inv-1"},
		}},
	})
	ts := time.Now().Unix()
	signature := signWebhookForTest("whsec_test", ts, payload)
	result, err := StripeGatewayAdapter{}.VerifyWebhook(context.Background(), gateway, payload, signature)
	if err != nil {
		t.Fatalf("valid webhook rejected: %v", err)
	}
	if result.EventID != "evt_123" || result.Metadata["amount"] != "4900" || result.Metadata["invoice_id"] != "inv-1" {
		t.Fatalf("webhook metadata wrong: %+v", result)
	}
	if _, err := (StripeGatewayAdapter{}).VerifyWebhook(context.Background(), gateway, payload, "t=1,v1=deadbeef"); err == nil {
		t.Fatal("forged webhook signature accepted")
	}
	noSecret := stripeTestGateway("")
	delete(noSecret.Config, "webhook_secret")
	if _, err := (StripeGatewayAdapter{}).VerifyWebhook(context.Background(), noSecret, payload, signature); err == nil {
		t.Fatal("webhook without configured secret accepted")
	}
}

func signWebhookForTest(secret string, ts int64, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("%d.", ts)))
	mac.Write(payload)
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}
