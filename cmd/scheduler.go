package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/oarkflow/licensing/pkg/licensing"
	"github.com/oarkflow/licensing/pkg/monitoring"
	"github.com/oarkflow/licensing/pkg/runner"
)

// Background scheduler (0.2.0): renewals, payment retries (honoring
// next_payment_attempt_at via storage), reminders, grace-period expiry,
// failed-webhook retry, and stuck-email recovery run automatically instead
// of only via POST /api/billing/jobs (which remains available). A DB lease
// (scheduler_leases) prevents double-runs across processes.
//
// Env: LICENSE_SERVER_SCHEDULER_ENABLED=false disables;
// LICENSE_SERVER_SCHEDULER_INTERVAL=5m sets the cycle interval.
func startScheduler(ctx context.Context, storage licensing.Storage, reprocessor webhookReprocessor) {
	if !envBoolDefault("LICENSE_SERVER_SCHEDULER_ENABLED", true) {
		log.Printf("scheduler: disabled by LICENSE_SERVER_SCHEDULER_ENABLED=false; billing jobs only run via POST /api/billing/jobs")
		return
	}
	interval := 5 * time.Minute
	if raw := strings.TrimSpace(os.Getenv("LICENSE_SERVER_SCHEDULER_INTERVAL")); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed >= 10*time.Second {
			interval = parsed
		} else {
			log.Printf("scheduler: invalid LICENSE_SERVER_SCHEDULER_INTERVAL %q, using %s", raw, interval)
		}
	}
	atomic, _ := storage.(licensing.AtomicStorage)
	health := monitoring.NewHealthMonitor()
	owner := schedulerOwner()
	billing := licensing.NewBillingManager(storage, nil)

	sched := &runner.Scheduler{
		Owner: owner,
		Jobs: []runner.Job{{
			Name:       "billing-cycle",
			Interval:   interval,
			RunOnStart: true,
			Run: func(ctx context.Context) error {
				return runBillingCycle(ctx, storage, atomic, billing, reprocessor)
			},
		}},
		OnJobResult: func(name string, err error, duration time.Duration) {
			status := monitoring.HealthStatusHealthy
			if err != nil {
				status = monitoring.HealthStatusUnhealthy
			}
			health.UpdateCheck("scheduler:"+name, status, err)
			log.Printf("scheduler: %s finished in %s (health=%s)", name, duration.Round(time.Millisecond), health.GetOverallHealth())
		},
	}
	if atomic != nil {
		sched.Acquire = atomic.AcquireSchedulerLease
		sched.Release = atomic.ReleaseSchedulerLease
	} else {
		log.Printf("scheduler: WARNING storage has no lease support; multi-process double-runs are possible")
	}
	go sched.Run(ctx)
	log.Printf("scheduler: billing-cycle every %s (owner %s)", interval, owner)
}

func schedulerOwner() string {
	host, _ := os.Hostname()
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%d-%s", host, os.Getpid(), hex.EncodeToString(b[:]))
}

func runBillingCycle(ctx context.Context, storage licensing.Storage, atomic licensing.AtomicStorage, billing *licensing.BillingManager, reprocessor webhookReprocessor) error {
	now := time.Now().UTC()
	var errs []string
	step := func(name string, fn func() error) {
		if err := fn(); err != nil {
			errs = append(errs, name+": "+err.Error())
		}
	}
	step("renewals", func() error {
		result, err := billing.GenerateRenewalInvoices(ctx, now)
		if err == nil && result != nil && (result.InvoicesCreated > 0 || len(result.Errors) > 0) {
			log.Printf("scheduler: renewal invoices created=%d errors=%v", result.InvoicesCreated, result.Errors)
		}
		return err
	})
	step("payment-retries", func() error {
		result, err := billing.ProcessDueInvoices(ctx, now)
		if err == nil && result != nil && (result.InvoicesPaid+result.InvoicesFailed+result.InvoicesPending > 0 || len(result.Errors) > 0) {
			log.Printf("scheduler: invoices paid=%d pending=%d failed=%d errors=%v",
				result.InvoicesPaid, result.InvoicesPending, result.InvoicesFailed, result.Errors)
		}
		return err
	})
	step("reminders", func() error {
		result, err := billing.QueueBillingReminders(ctx, now)
		if err == nil && result != nil && result.RemindersQueued > 0 {
			log.Printf("scheduler: reminders queued=%d", result.RemindersQueued)
		}
		return err
	})
	step("grace-expiry", func() error { return expireGracePeriods(ctx, storage, atomic, now) })
	step("webhook-retry", func() error { return retryFailedWebhooks(ctx, storage, atomic, reprocessor, now) })
	if shared, ok := storage.(licensing.SharedStateStorage); ok {
		step("shared-state-cleanup", func() error {
			n, err := shared.CleanupSharedState(ctx, now)
			if err == nil && n > 0 {
				log.Printf("scheduler: cleaned %d expired shared-state row(s)", n)
			}
			return err
		})
	}
	if atomic != nil {
		step("email-recovery", func() error {
			n, err := atomic.RequeueStuckEmails(ctx, now.Add(-15*time.Minute))
			if err == nil && n > 0 {
				log.Printf("scheduler: requeued %d stuck email(s)", n)
			}
			return err
		})
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// expireGracePeriods expires subscriptions past EndDate+grace and revokes
// their licenses atomically. Paginated; never loads all subscriptions.
func expireGracePeriods(ctx context.Context, storage licensing.Storage, atomic licensing.AtomicStorage, now time.Time) error {
	if atomic == nil {
		return nil
	}
	for offset := 0; ; offset += 200 {
		subs, err := atomic.ListSubscriptionsPage(ctx, licensing.Page{Limit: 200, Offset: offset})
		if err != nil {
			return err
		}
		if len(subs) == 0 {
			return nil
		}
		for _, sub := range subs {
			if sub.Status != licensing.SubscriptionStatusPastDue && sub.Status != licensing.SubscriptionStatusActive {
				continue
			}
			if sub.AutoRenew && sub.Status == licensing.SubscriptionStatusActive {
				continue // renewal invoice flow owns active auto-renew subs
			}
			deadline := sub.EndDate.AddDate(0, 0, sub.GracePeriodDays)
			if sub.EndDate.IsZero() || now.Before(deadline) {
				continue
			}
			sub.Status = licensing.SubscriptionStatusExpired
			if err := storage.UpdateSubscription(ctx, sub); err != nil {
				if err == licensing.ErrVersionConflict {
					continue
				}
				return err
			}
			if sub.LicenseID != "" {
				if _, err := atomic.RevokeLicenseAtomic(ctx, sub.LicenseID, "subscription grace period expired", now); err != nil {
					return err
				}
			}
			log.Printf("scheduler: subscription %s expired after grace period", sub.ID)
		}
		if len(subs) < 200 {
			return nil
		}
	}
}

// webhookReprocessor reconciles a claimed failed event from its stored
// payload (implemented by licensing.Server.ReprocessBillingWebhook and
// wired in main). Without it, failed events are claimed, logged, and
// returned to 'failed' so they stay visible — never silently
// acknowledged as duplicates.
type webhookReprocessor interface {
	ReprocessBillingWebhook(ctx context.Context, event *licensing.BillingWebhookEvent) error
}

func retryFailedWebhooks(ctx context.Context, storage licensing.Storage, atomic licensing.AtomicStorage, reprocessor webhookReprocessor, now time.Time) error {
	lister, ok := storage.(interface {
		ListFailedBillingWebhookEvents(ctx context.Context, limit int) ([]*licensing.BillingWebhookEvent, error)
	})
	if !ok || atomic == nil {
		return nil
	}
	events, err := lister.ListFailedBillingWebhookEvents(ctx, 100)
	if err != nil {
		return err
	}
	if len(events) == 0 {
		return nil
	}
	hasReprocessor := reprocessor != nil
	for _, event := range events {
		claimed, existing, err := atomic.ClaimBillingWebhookEvent(ctx, event, now)
		if err != nil {
			return err
		}
		if !claimed {
			continue
		}
		if !hasReprocessor {
			// No reconcile hook wired yet: put it back to failed (visible,
			// retryable) instead of pretending it was processed.
			existing.Status = licensing.WebhookStatusFailed
			existing.ErrorMessage = "awaiting webhook reprocessor wiring"
			if err := storage.UpdateBillingWebhookEvent(ctx, existing); err != nil {
				return err
			}
			log.Printf("scheduler: %d failed webhook event(s) awaiting reprocessor wiring (first: gateway=%s event=%s)", len(events), event.GatewayID, event.EventID)
			return nil
		}
		if err := reprocessor.ReprocessBillingWebhook(ctx, existing); err != nil {
			existing.Status = licensing.WebhookStatusFailed
			existing.ErrorMessage = err.Error()
			_ = storage.UpdateBillingWebhookEvent(ctx, existing)
			continue
		}
		existing.Status = licensing.WebhookStatusProcessed
		existing.ProcessedAt = now
		existing.ErrorMessage = ""
		if err := storage.UpdateBillingWebhookEvent(ctx, existing); err != nil {
			return err
		}
	}
	return nil
}
