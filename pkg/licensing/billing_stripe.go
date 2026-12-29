package licensing

// Real Stripe API client (v0.3.0), standard library only.
//
// Every mutating call carries a deterministic Idempotency-Key (per
// invoice/attempt/subscription), so the bounded retry below — network
// errors, 429 and 5xx only, exponential backoff, same key — can never
// double-charge. Card declines and other 4xx are never retried blindly;
// they are mapped to a failed PaymentCaptureResult by the adapter.
//
// The secret key comes from gateway config ("api_key", also accepted:
// "secret_key"/"stripe_secret_key") and is never logged or returned in
// errors. The API version is pinned; the base URL is overridable for
// tests (adapter field or config "api_base_url") but must be HTTPS
// unless it is loopback (local fake Stripe in tests).
//
// Live Stripe has NOT been tested against a real account in this
// codebase's CI (no keys); behavior is verified against an httptest
// fake implementing the documented request/response shapes.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	stripeDefaultBaseURL    = "https://api.stripe.com"
	stripePinnedAPIVersion  = "2024-06-20"
	stripeDefaultTimeout    = 30 * time.Second
	stripeDefaultMaxRetries = 3 // additional attempts after the first
)

// StripeError is a mapped Stripe API error. It never contains the
// secret key or the request body.
type StripeError struct {
	Status      int
	Type        string
	Code        string
	DeclineCode string
	Message     string
	Param       string
	RequestID   string
	// PaymentIntentID/Status are set when Stripe returns the intent
	// inside a card_error (declined confirm).
	PaymentIntentID     string
	PaymentIntentStatus string
}

func (e *StripeError) Error() string {
	parts := []string{fmt.Sprintf("stripe API error (HTTP %d)", e.Status)}
	if e.Code != "" {
		parts = append(parts, "code="+e.Code)
	}
	if e.DeclineCode != "" {
		parts = append(parts, "decline_code="+e.DeclineCode)
	}
	if e.Message != "" {
		parts = append(parts, e.Message)
	}
	return strings.Join(parts, ": ")
}

// Retryable reports whether the bounded retry may re-send the request
// (with the same Idempotency-Key): rate limits and server errors only.
func (e *StripeError) Retryable() bool {
	return e.Status == http.StatusTooManyRequests || e.Status >= 500
}

type stripeClient struct {
	baseURL    string
	secretKey  string
	apiVersion string
	httpClient *http.Client
	maxRetries int
	sleep      func(ctx context.Context, d time.Duration) error
}

func stripeSecretKey(gateway *PaymentGatewayConfig) string {
	if gateway == nil || gateway.Config == nil {
		return ""
	}
	for _, key := range []string{"api_key", "secret_key", "stripe_secret_key"} {
		if value := strings.TrimSpace(gateway.Config[key]); value != "" {
			return value
		}
	}
	return ""
}

// newStripeClient validates gateway config fail-closed: a publishable
// key, a test/live key-environment mismatch, or a non-HTTPS non-loopback
// base URL are all refused before any request is made.
func (a StripeGatewayAdapter) newStripeClient(gateway *PaymentGatewayConfig) (*stripeClient, error) {
	if gateway == nil {
		return nil, fmt.Errorf("payment gateway is nil")
	}
	if gateway.Provider != BillingGatewayStripe {
		return nil, fmt.Errorf("gateway is not stripe")
	}
	secret := stripeSecretKey(gateway)
	if secret == "" {
		return nil, fmt.Errorf("stripe gateway requires api_key (secret key) config")
	}
	if strings.HasPrefix(secret, "pk_") {
		return nil, fmt.Errorf("stripe gateway api_key is a publishable key; a secret/restricted key is required")
	}
	if !strings.HasPrefix(secret, "sk_") && !strings.HasPrefix(secret, "rk_") {
		return nil, fmt.Errorf("stripe gateway api_key does not look like a secret/restricted key")
	}
	base := strings.TrimSpace(a.BaseURL)
	if base == "" && gateway.Config != nil {
		base = strings.TrimSpace(gateway.Config["api_base_url"])
	}
	if base == "" {
		base = stripeDefaultBaseURL
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("stripe api_base_url is invalid")
	}
	if parsed.Scheme != "https" && !isLoopbackHost(parsed.Hostname()) {
		return nil, fmt.Errorf("stripe api_base_url must be https (loopback http allowed for tests only)")
	}
	// Key/environment mismatch is a classic live-money accident; refuse
	// it unless a non-default base URL (test fake) is in use.
	if base == stripeDefaultBaseURL {
		env := strings.ToLower(strings.TrimSpace(gateway.Environment))
		liveKey := strings.Contains(secret, "_live_")
		testKey := strings.Contains(secret, "_test_")
		if (env == "live" || env == "production") && testKey {
			return nil, fmt.Errorf("stripe live gateway configured with a test key")
		}
		if (env == "test" || env == "sandbox") && liveKey {
			return nil, fmt.Errorf("stripe test gateway configured with a live key")
		}
	}
	version := stripePinnedAPIVersion
	if gateway.Config != nil && strings.TrimSpace(gateway.Config["api_version"]) != "" {
		version = strings.TrimSpace(gateway.Config["api_version"])
	}
	hc := a.HTTPClient
	if hc == nil {
		timeout := a.Timeout
		if timeout <= 0 {
			timeout = stripeDefaultTimeout
		}
		hc = &http.Client{Timeout: timeout}
	}
	retries := a.MaxRetries
	if retries == 0 {
		retries = stripeDefaultMaxRetries
	}
	if retries < 0 {
		retries = 0
	}
	sleep := a.Sleep
	if sleep == nil {
		sleep = func(ctx context.Context, d time.Duration) error {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		}
	}
	return &stripeClient{
		baseURL:    strings.TrimSuffix(base, "/"),
		secretKey:  secret,
		apiVersion: version,
		httpClient: hc,
		maxRetries: retries,
		sleep:      sleep,
	}, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// do sends one form-encoded Stripe request. Mutating calls (POST/DELETE)
// must pass a deterministic idempotencyKey; retries reuse it verbatim.
func (c *stripeClient) do(ctx context.Context, method, path string, form url.Values, idempotencyKey string, out any) error {
	if method != http.MethodGet && idempotencyKey == "" {
		return fmt.Errorf("stripe %s %s requires an idempotency key", method, path)
	}
	var body string
	if form != nil {
		body = form.Encode()
	}
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			delay := time.Duration(200<<uint(attempt-1)) * time.Millisecond
			if delay > 2*time.Second {
				delay = 2 * time.Second
			}
			if serr, ok := lastErr.(*stripeRetryAfterError); ok && serr.delay > 0 {
				delay = serr.delay
				if delay > 10*time.Second {
					delay = 10 * time.Second
				}
			}
			if err := c.sleep(ctx, delay); err != nil {
				return err
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, strings.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.secretKey)
		req.Header.Set("Stripe-Version", c.apiVersion)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if idempotencyKey != "" {
			req.Header.Set("Idempotency-Key", idempotencyKey)
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			// Network/timeout: the request may or may not have landed;
			// the idempotency key makes a retry safe.
			lastErr = fmt.Errorf("stripe request failed: %w", err)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("stripe response read failed: %w", readErr)
			continue
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(raw) > 0 {
				if err := json.Unmarshal(raw, out); err != nil {
					return fmt.Errorf("stripe response decode failed: %w", err)
				}
			}
			return nil
		}
		serr := parseStripeError(resp, raw)
		if serr.Retryable() && attempt < c.maxRetries {
			lastErr = &stripeRetryAfterError{err: serr, delay: parseRetryAfter(resp.Header.Get("Retry-After"))}
			continue
		}
		return serr
	}
	if rerr, ok := lastErr.(*stripeRetryAfterError); ok {
		return rerr.err
	}
	return lastErr
}

type stripeRetryAfterError struct {
	err   *StripeError
	delay time.Duration
}

func (e *stripeRetryAfterError) Error() string { return e.err.Error() }

func parseRetryAfter(value string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

func parseStripeError(resp *http.Response, raw []byte) *StripeError {
	serr := &StripeError{Status: resp.StatusCode, RequestID: resp.Header.Get("Request-Id")}
	var payload struct {
		Error struct {
			Type          string `json:"type"`
			Code          string `json:"code"`
			DeclineCode   string `json:"decline_code"`
			Message       string `json:"message"`
			Param         string `json:"param"`
			PaymentIntent *struct {
				ID     string `json:"id"`
				Status string `json:"status"`
			} `json:"payment_intent"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &payload); err == nil {
		serr.Type = payload.Error.Type
		serr.Code = payload.Error.Code
		serr.DeclineCode = payload.Error.DeclineCode
		serr.Message = payload.Error.Message
		serr.Param = payload.Error.Param
		if payload.Error.PaymentIntent != nil {
			serr.PaymentIntentID = payload.Error.PaymentIntent.ID
			serr.PaymentIntentStatus = payload.Error.PaymentIntent.Status
		}
	}
	if serr.Message == "" {
		serr.Message = http.StatusText(resp.StatusCode)
	}
	return serr
}

type stripeCheckoutSession struct {
	ID         string `json:"id"`
	URL        string `json:"url"`
	Status     string `json:"status"`
	ExpiresAt  int64  `json:"expires_at"`
	Customer   string `json:"customer"`
	PaymentInt string `json:"payment_intent"`
}

type stripePaymentIntent struct {
	ID            string `json:"id"`
	Status        string `json:"status"`
	Amount        int64  `json:"amount"`
	Currency      string `json:"currency"`
	LastErrorCode string `json:"-"`
}

type stripeInvoice struct {
	ID               string `json:"id"`
	Status           string `json:"status"`
	AmountDue        int64  `json:"amount_due"`
	AmountPaid       int64  `json:"amount_paid"`
	Currency         string `json:"currency"`
	HostedInvoiceURL string `json:"hosted_invoice_url"`
	PaymentIntent    string `json:"payment_intent"`
	Customer         string `json:"customer"`
}

type stripeSubscription struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Customer string `json:"customer"`
}

type stripeCustomer struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}

func (c *stripeClient) createCustomer(ctx context.Context, email, name string, metadata map[string]string, idempotencyKey string) (*stripeCustomer, error) {
	form := url.Values{}
	if email != "" {
		form.Set("email", email)
	}
	if name != "" {
		form.Set("name", name)
	}
	for k, v := range metadata {
		form.Set("metadata["+k+"]", v)
	}
	var out stripeCustomer
	if err := c.do(ctx, http.MethodPost, "/v1/customers", form, idempotencyKey, &out); err != nil {
		return nil, err
	}
	if out.ID == "" {
		return nil, fmt.Errorf("stripe customer create returned no id")
	}
	return &out, nil
}

func (c *stripeClient) createCheckoutSession(ctx context.Context, form url.Values, idempotencyKey string) (*stripeCheckoutSession, error) {
	var out stripeCheckoutSession
	if err := c.do(ctx, http.MethodPost, "/v1/checkout/sessions", form, idempotencyKey, &out); err != nil {
		return nil, err
	}
	if out.ID == "" || out.URL == "" {
		return nil, fmt.Errorf("stripe checkout session returned no id/url")
	}
	return &out, nil
}

func (c *stripeClient) createAndConfirmPaymentIntent(ctx context.Context, form url.Values, idempotencyKey string) (*stripePaymentIntent, error) {
	var out stripePaymentIntent
	if err := c.do(ctx, http.MethodPost, "/v1/payment_intents", form, idempotencyKey, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *stripeClient) capturePaymentIntent(ctx context.Context, paymentIntentID, idempotencyKey string) (*stripePaymentIntent, error) {
	var out stripePaymentIntent
	path := "/v1/payment_intents/" + url.PathEscape(paymentIntentID) + "/capture"
	if err := c.do(ctx, http.MethodPost, path, url.Values{}, idempotencyKey, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *stripeClient) confirmPaymentIntent(ctx context.Context, paymentIntentID string, form url.Values, idempotencyKey string) (*stripePaymentIntent, error) {
	var out stripePaymentIntent
	path := "/v1/payment_intents/" + url.PathEscape(paymentIntentID) + "/confirm"
	if err := c.do(ctx, http.MethodPost, path, form, idempotencyKey, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *stripeClient) retrieveInvoice(ctx context.Context, invoiceID string) (*stripeInvoice, error) {
	var out stripeInvoice
	if err := c.do(ctx, http.MethodGet, "/v1/invoices/"+url.PathEscape(invoiceID), nil, "", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *stripeClient) payInvoice(ctx context.Context, invoiceID, idempotencyKey string) (*stripeInvoice, error) {
	var out stripeInvoice
	path := "/v1/invoices/" + url.PathEscape(invoiceID) + "/pay"
	if err := c.do(ctx, http.MethodPost, path, url.Values{}, idempotencyKey, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *stripeClient) retrieveSubscription(ctx context.Context, subscriptionID string) (*stripeSubscription, error) {
	var out stripeSubscription
	if err := c.do(ctx, http.MethodGet, "/v1/subscriptions/"+url.PathEscape(subscriptionID), nil, "", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *stripeClient) cancelSubscription(ctx context.Context, subscriptionID, idempotencyKey string) (*stripeSubscription, error) {
	var out stripeSubscription
	path := "/v1/subscriptions/" + url.PathEscape(subscriptionID)
	if err := c.do(ctx, http.MethodDelete, path, nil, idempotencyKey, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
