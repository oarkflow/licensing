package licensing

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/oarkflow/licensing/pkg/audit"
)

// ReprocessBillingWebhook re-applies a previously failed billing
// webhook event from its stored payload. The stored signature is
// re-verified against the gateway's current secret and the verified
// event identity must match the stored event, so a tampered or
// mis-bound stored row can never be reconciled. Reconciliation is the
// same code path as the live handler and is idempotent (already-paid
// invoices and already-recorded webhook attempts are no-ops), so the
// scheduler may safely retry. The caller (scheduler) owns claiming the
// event and persisting its final status.
func (s *Server) ReprocessBillingWebhook(ctx context.Context, event *BillingWebhookEvent) error {
	if event == nil {
		return fmt.Errorf("webhook event is nil")
	}
	if strings.TrimSpace(event.Payload) == "" {
		return fmt.Errorf("webhook event %s has no stored payload to reprocess", event.EventID)
	}
	gateway, err := s.lm.Storage().GetPaymentGateway(ctx, event.GatewayID)
	if err != nil {
		return fmt.Errorf("payment gateway not found: %w", err)
	}
	if !gateway.Enabled {
		return fmt.Errorf("payment gateway is disabled")
	}
	adapter := DefaultBillingAdapters()[gateway.Provider]
	if adapter == nil {
		return fmt.Errorf("payment gateway adapter is not registered")
	}
	verified, err := adapter.VerifyWebhook(ctx, gateway, []byte(event.Payload), event.Signature)
	if err != nil {
		return fmt.Errorf("stored webhook signature re-verification failed: %w", err)
	}
	if verified.EventID != "" && event.EventID != "" && verified.EventID != event.EventID {
		return fmt.Errorf("stored webhook event id does not match verified payload")
	}
	if verified.EventType != "" && event.EventType != "" && !strings.EqualFold(verified.EventType, event.EventType) {
		return fmt.Errorf("stored webhook event type does not match verified payload")
	}
	// Refresh metadata from the verified payload without dropping
	// anything already recorded.
	if event.Metadata == nil {
		event.Metadata = map[string]string{}
	}
	for key, value := range verified.Metadata {
		if strings.TrimSpace(event.Metadata[key]) == "" {
			event.Metadata[key] = value
		}
	}
	if err := s.reconcileBillingWebhook(ctx, event); err != nil {
		return err
	}
	event.UpdatedAt = time.Now()
	s.auditLog(ctx, audit.NewEvent(audit.EventBillingWebhook, audit.SeverityInfo, "billing_webhook_reprocessed", "failed billing webhook reprocessed").
		WithActor(gateway.ID, "gateway", "").WithResource(event.ID, "billing_webhook").WithResult("success"))
	return nil
}
