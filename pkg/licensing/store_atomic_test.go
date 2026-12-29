package licensing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func newTestSQLite(t *testing.T) *SQLiteStorage {
	t.Helper()
	s, err := NewSQLiteStorage(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("NewSQLiteStorage: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func seedClient(t *testing.T, s Storage, id string) {
	t.Helper()
	if _, err := s.GetClient(context.Background(), id); err == nil {
		return
	}
	now := time.Now().UTC()
	if err := s.SaveClient(context.Background(), &Client{ID: id, Email: id + "@example.com", Status: ClientStatusActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("SaveClient %s: %v", id, err)
	}
}

func seedProductPlan(t *testing.T, s Storage, productID, planID string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := s.GetProduct(ctx, productID); err != nil {
		if err := s.SaveProduct(ctx, &Product{ID: productID, Name: "P", Slug: productID, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatalf("SaveProduct: %v", err)
		}
	}
	if planID != "" {
		if _, err := s.GetPlan(ctx, planID); err != nil {
			if err := s.SavePlan(ctx, &Plan{ID: planID, ProductID: productID, Name: "Plan", Slug: planID, BillingCycle: "monthly", DurationDays: 30, MaxDevices: 5, IsActive: true, CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatalf("SavePlan: %v", err)
			}
		}
	}
}

func seedLicense(t *testing.T, s Storage, id string, maxDevices int) *License {
	t.Helper()
	seedClient(t, s, "client-1")
	now := time.Now().UTC()
	lic := &License{
		ID: id, ClientID: "client-1", Email: "a@example.com",
		LicenseKey: "KEY-" + id, PlanSlug: "pro",
		IssuedAt: now, ExpiresAt: now.AddDate(1, 0, 0),
		MaxDevices: maxDevices, Devices: map[string]*LicenseDevice{},
	}
	if err := s.SaveLicense(context.Background(), lic); err != nil {
		t.Fatalf("SaveLicense: %v", err)
	}
	return lic
}

// Concurrent seat activation: exactly one of N wins the single seat.
func TestActivateDeviceSeatConcurrent(t *testing.T) {
	for _, backend := range []string{"sqlite", "memory"} {
		t.Run(backend, func(t *testing.T) {
			var s AtomicStorage
			var store Storage
			if backend == "sqlite" {
				sqlite := newTestSQLite(t)
				s, store = sqlite, sqlite
			} else {
				mem := NewInMemoryStorage()
				s, store = mem, mem
			}
			seedLicense(t, store, "lic-1", 1)
			const n = 16
			var wg sync.WaitGroup
			results := make(chan error, n)
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					_, err := s.ActivateDeviceSeat(context.Background(), "lic-1", &LicenseDevice{
						Fingerprint: fmt.Sprintf("fp-%d", i),
						ActivatedAt: time.Now().UTC(), LastSeenAt: time.Now().UTC(),
						TransportKey: make([]byte, 32),
					})
					results <- err
				}(i)
			}
			wg.Wait()
			close(results)
			wins, seatFull := 0, 0
			for err := range results {
				switch {
				case err == nil:
					wins++
				case errors.Is(err, ErrSeatLimitReached):
					seatFull++
				default:
					t.Errorf("unexpected error: %v", err)
				}
			}
			if wins != 1 || seatFull != n-1 {
				t.Fatalf("wins=%d seatFull=%d, want 1/%d", wins, seatFull, n-1)
			}
			// Re-activating the winning device is a touch, not a new seat.
			lic, err := store.GetLicense(context.Background(), "lic-1")
			if err != nil {
				t.Fatal(err)
			}
			if len(lic.Devices) != 1 {
				t.Fatalf("devices=%d want 1", len(lic.Devices))
			}
			for fp := range lic.Devices {
				created, err := s.ActivateDeviceSeat(context.Background(), "lic-1", &LicenseDevice{Fingerprint: fp, LastSeenAt: time.Now().UTC(), TransportKey: make([]byte, 32)})
				if err != nil || created {
					t.Fatalf("re-activate: created=%v err=%v", created, err)
				}
			}
		})
	}
}

func TestLicenseCASConflict(t *testing.T) {
	s := newTestSQLite(t)
	ctx := context.Background()
	seedLicense(t, s, "lic-cas", 5)
	a, err := s.GetLicense(ctx, "lic-cas")
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.GetLicense(ctx, "lic-cas")
	if err != nil {
		t.Fatal(err)
	}
	a.MaxDevices = 6
	if err := s.UpdateLicense(ctx, a); err != nil {
		t.Fatalf("first update: %v", err)
	}
	b.MaxDevices = 7
	if err := s.UpdateLicense(ctx, b); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale update err=%v want ErrVersionConflict", err)
	}
	got, _ := s.GetLicense(ctx, "lic-cas")
	if got.MaxDevices != 6 {
		t.Fatalf("maxDevices=%d want 6 (first writer wins)", got.MaxDevices)
	}
}

func TestCouponRedeemAtomicUniqueAndLimit(t *testing.T) {
	s := newTestSQLite(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.SaveCouponCode(ctx, &CouponCode{ID: "c1", Code: "SAVE", IsActive: true, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	seedLicense(t, s, "lic-1", 1)
	seedLicense(t, s, "lic-2", 1)
	seedLicense(t, s, "lic-3", 1)
	mk := func(id, lic string) *CouponRedemption {
		return &CouponRedemption{ID: id, CouponID: "c1", CouponCode: "SAVE", LicenseID: lic, ClientID: "client-1", RedeemedAt: now}
	}
	if err := s.RedeemCouponAtomic(ctx, mk("r1", "lic-1"), 2, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.RedeemCouponAtomic(ctx, mk("r2", "lic-1"), 2, 0); !errors.Is(err, ErrCouponAlreadyRedeemed) {
		t.Fatalf("duplicate err=%v want ErrCouponAlreadyRedeemed", err)
	}
	if err := s.RedeemCouponAtomic(ctx, mk("r3", "lic-2"), 2, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.RedeemCouponAtomic(ctx, mk("r4", "lic-3"), 2, 0); !errors.Is(err, ErrCouponLimitReached) {
		t.Fatalf("over-limit err=%v want ErrCouponLimitReached", err)
	}
}

func TestWebhookClaimUniqueAndReclaim(t *testing.T) {
	s := newTestSQLite(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.SavePaymentGateway(ctx, &PaymentGatewayConfig{ID: "stripe", Provider: "stripe", Name: "Stripe", Enabled: true, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	event := &BillingWebhookEvent{ID: "w1", GatewayID: "stripe", EventID: "evt-1", EventType: "invoice.paid", Status: WebhookStatusReceived, ReceivedAt: now, CreatedAt: now, UpdatedAt: now}
	claimed, _, err := s.ClaimBillingWebhookEvent(ctx, event, now)
	if err != nil || !claimed {
		t.Fatalf("first claim: claimed=%v err=%v", claimed, err)
	}
	claimed, existing, err := s.ClaimBillingWebhookEvent(ctx, &BillingWebhookEvent{ID: "w2", GatewayID: "stripe", EventID: "evt-1", ReceivedAt: now}, now)
	if err != nil || claimed || existing == nil || existing.ID != "w1" {
		t.Fatalf("duplicate claim: claimed=%v existing=%+v err=%v", claimed, existing, err)
	}
	// Mark failed → re-claimable.
	existing.Status = WebhookStatusFailed
	if err := s.UpdateBillingWebhookEvent(ctx, existing); err != nil {
		t.Fatal(err)
	}
	claimed, _, err = s.ClaimBillingWebhookEvent(ctx, &BillingWebhookEvent{ID: "w3", GatewayID: "stripe", EventID: "evt-1", ReceivedAt: now}, now)
	if err != nil || !claimed {
		t.Fatalf("re-claim failed: claimed=%v err=%v", claimed, err)
	}
}

func TestMarkInvoicePaidAtomicIdempotentNoUnrevoke(t *testing.T) {
	s := newTestSQLite(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedLicense(t, s, "lic-pay", 1)
	seedProductPlan(t, s, "p1", "plan-1")
	end := now.AddDate(0, 1, 0)
	if err := s.SaveSubscription(ctx, &Subscription{
		ID: "sub-1", ClientID: "client-1", ProductID: "p1", PlanID: "plan-1", LicenseID: "lic-pay",
		Status: SubscriptionStatusPastDue, StartDate: now, EndDate: end, BillingCycle: "monthly",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	periodEnd := end.AddDate(0, 1, 0)
	if err := s.SaveBillingInvoice(ctx, &BillingInvoice{
		ID: "inv-1", SubscriptionID: "sub-1", ClientID: "client-1", ProductID: "p1", PlanID: "plan-1",
		Status: InvoiceStatusOpen, Currency: "USD", TotalAmount: 1000,
		PeriodStart: end, PeriodEnd: periodEnd, DueAt: end, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// Revoke license first: payment must extend expiry but never un-revoke.
	if _, err := s.RevokeLicenseAtomic(ctx, "lic-pay", "fraud", now); err != nil {
		t.Fatal(err)
	}
	res, err := s.MarkInvoicePaidAtomic(ctx, "inv-1", "pi_1", now)
	if err != nil {
		t.Fatal(err)
	}
	if res.AlreadyPaid {
		t.Fatal("first call reported AlreadyPaid")
	}
	lic, _ := s.GetLicense(ctx, "lic-pay")
	if !lic.IsRevoked {
		t.Fatal("payment un-revoked a revoked license")
	}
	if !lic.ExpiresAt.After(periodEnd.Add(-time.Second)) {
		t.Fatalf("license expiry %v not extended to period end %v", lic.ExpiresAt, periodEnd)
	}
	// Second call: idempotent, reports AlreadyPaid.
	res, err = s.MarkInvoicePaidAtomic(ctx, "inv-1", "pi_1", now)
	if err != nil || !res.AlreadyPaid {
		t.Fatalf("second call: res=%+v err=%v", res, err)
	}
	// Claim exclusivity on a fresh invoice.
	if err := s.SaveBillingInvoice(ctx, &BillingInvoice{
		ID: "inv-2", SubscriptionID: "sub-1", ClientID: "client-1", ProductID: "p1", PlanID: "plan-1",
		Status: InvoiceStatusOpen, Currency: "USD", TotalAmount: 1000,
		PeriodStart: periodEnd, PeriodEnd: periodEnd.AddDate(0, 1, 0), DueAt: periodEnd,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	ok1, err := s.ClaimInvoiceForCapture(ctx, "inv-2", "tok-a", now, time.Minute)
	if err != nil || !ok1 {
		t.Fatalf("claim A: ok=%v err=%v", ok1, err)
	}
	ok2, err := s.ClaimInvoiceForCapture(ctx, "inv-2", "tok-b", now, time.Minute)
	if err != nil || ok2 {
		t.Fatalf("claim B while A holds lease: ok=%v err=%v", ok2, err)
	}
	if err := s.ReleaseInvoiceClaim(ctx, "inv-2", "tok-a"); err != nil {
		t.Fatal(err)
	}
	ok3, err := s.ClaimInvoiceForCapture(ctx, "inv-2", "tok-b", now, time.Minute)
	if err != nil || !ok3 {
		t.Fatalf("claim B after release: ok=%v err=%v", ok3, err)
	}
}

func TestReplacementTokenAndOfflineUsesConcurrent(t *testing.T) {
	s := newTestSQLite(t)
	ctx := context.Background()
	now := time.Now().UTC()
	seedLicense(t, s, "lic-tok", 2)
	if err := s.SaveDeviceReplacementToken(ctx, &DeviceReplacementToken{
		ID: "rt-1", TokenHash: "hash-1", LicenseID: "lic-tok", OldFingerprint: "old",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	const n = 8
	var wg sync.WaitGroup
	spent := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.SpendReplacementToken(ctx, "hash-1", fmt.Sprintf("new-%d", i), now)
			spent <- err
		}(i)
	}
	wg.Wait()
	close(spent)
	wins := 0
	for err := range spent {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrTokenAlreadySpent) {
			t.Errorf("unexpected: %v", err)
		}
	}
	if wins != 1 {
		t.Fatalf("replacement token spent %d times, want 1", wins)
	}

	if err := s.SaveOfflineValidationToken(ctx, &OfflineValidationToken{
		Token: "off-1", LicenseKey: "KEY-lic-tok", ClientID: "client-1",
		ValidUntil: now.Add(time.Hour), MaxUses: 3, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	uses := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.ConsumeOfflineTokenUse(ctx, "off-1", now)
			uses <- err
		}()
	}
	wg.Wait()
	close(uses)
	wins = 0
	for err := range uses {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrOfflineTokenExhausted) {
			t.Errorf("unexpected: %v", err)
		}
	}
	if wins != 3 {
		t.Fatalf("offline token used %d times, want exactly MaxUses=3", wins)
	}
}

func TestProductDeleteRefusalAndSoftDelete(t *testing.T) {
	s := newTestSQLite(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.SaveProduct(ctx, &Product{ID: "p-used", Name: "Used", Slug: "used", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	seedClient(t, s, "client-1")
	seedProductPlan(t, s, "p-used", "plan-1")
	if err := s.SaveSubscription(ctx, &Subscription{
		ID: "sub-x", ClientID: "client-1", ProductID: "p-used", PlanID: "plan-1",
		Status: SubscriptionStatusActive, StartDate: now, EndDate: now.AddDate(0, 1, 0),
		BillingCycle: "monthly", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProduct(ctx, "p-used"); !errors.Is(err, ErrProductInUse) {
		t.Fatalf("delete in-use product err=%v want ErrProductInUse", err)
	}
	if err := s.SaveProduct(ctx, &Product{ID: "p-free", Name: "Free", Slug: "free", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProduct(ctx, "p-free"); err != nil {
		t.Fatalf("delete unused product: %v", err)
	}
	if _, err := s.GetProduct(ctx, "p-free"); err == nil {
		t.Fatal("soft-deleted product still visible via GetProduct")
	}
	// Slug is reusable after soft-delete.
	if err := s.SaveProduct(ctx, &Product{ID: "p-free-2", Name: "Free2", Slug: "free", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("reuse slug after soft-delete: %v", err)
	}
}

func TestSchedulerLeaseExclusion(t *testing.T) {
	s := newTestSQLite(t)
	ctx := context.Background()
	now := time.Now().UTC()
	ok, err := s.AcquireSchedulerLease(ctx, "billing-cycle", "owner-a", time.Minute, now)
	if err != nil || !ok {
		t.Fatalf("owner A: ok=%v err=%v", ok, err)
	}
	ok, err = s.AcquireSchedulerLease(ctx, "billing-cycle", "owner-b", time.Minute, now)
	if err != nil || ok {
		t.Fatalf("owner B while A holds: ok=%v err=%v", ok, err)
	}
	if err := s.ReleaseSchedulerLease(ctx, "billing-cycle", "owner-a"); err != nil {
		t.Fatal(err)
	}
	ok, err = s.AcquireSchedulerLease(ctx, "billing-cycle", "owner-b", time.Minute, now)
	if err != nil || !ok {
		t.Fatalf("owner B after release: ok=%v err=%v", ok, err)
	}
}

func TestTrialAtomicDuplicate(t *testing.T) {
	s := newTestSQLite(t)
	ctx := context.Background()
	now := time.Now().UTC()
	mk := func(id string) (*License, *DeviceTrial) {
		lic := &License{
			ID: id, ClientID: "client-1", Email: "Trial@Example.com", ProductID: "p1",
			LicenseKey: "KEY-" + id, IsTrial: true, IssuedAt: now, ExpiresAt: now.AddDate(0, 0, 14),
			MaxDevices: 1, Devices: map[string]*LicenseDevice{},
		}
		trial := &DeviceTrial{
			DeviceFingerprint: "fp-" + id, LicenseID: id, ClientID: "client-1",
			Email: "trial@example.com", ProductID: "p1",
			TrialStartedAt: now, TrialExpiresAt: now.AddDate(0, 0, 14), CreatedAt: now,
		}
		return lic, trial
	}
	seedClient(t, s, "client-1")
	seedProductPlan(t, s, "p1", "")
	lic, trial := mk("trial-1")
	if err := s.SaveTrialLicenseAtomic(ctx, lic, trial); err != nil {
		t.Fatal(err)
	}
	lic2, trial2 := mk("trial-2")
	if err := s.SaveTrialLicenseAtomic(ctx, lic2, trial2); err == nil {
		t.Fatal("second trial for same email+product accepted")
	}
	if _, err := s.GetLicense(ctx, "trial-2"); err == nil {
		t.Fatal("failed trial left a license row behind (not atomic)")
	}
}

func TestAPIKeyTouchThrottleAndPagination(t *testing.T) {
	s := newTestSQLite(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.CreateAdminUser(ctx, &AdminUser{ID: "u1", Username: "u1", PasswordHash: []byte("x"), CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAPIKey(ctx, &APIKeyRecord{ID: "k1", UserID: "u1", Hash: "h", Prefix: "sk_", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	written, err := s.TouchAPIKeyLastUsed(ctx, "k1", now)
	if err != nil || !written {
		t.Fatalf("first touch: written=%v err=%v", written, err)
	}
	written, err = s.TouchAPIKeyLastUsed(ctx, "k1", now.Add(10*time.Second))
	if err != nil || written {
		t.Fatalf("throttled touch: written=%v err=%v", written, err)
	}
	written, err = s.TouchAPIKeyLastUsed(ctx, "k1", now.Add(2*time.Minute))
	if err != nil || !written {
		t.Fatalf("touch after window: written=%v err=%v", written, err)
	}

	for i := 0; i < 5; i++ {
		seedLicense(t, s, fmt.Sprintf("lic-page-%d", i), 1)
	}
	page, err := s.ListLicensesPage(ctx, Page{Limit: 2, Offset: 0})
	if err != nil || len(page) != 2 {
		t.Fatalf("page1 len=%d err=%v", len(page), err)
	}
	page, err = s.ListLicensesPage(ctx, Page{Limit: 100000, Offset: 0})
	if err != nil || len(page) > 500 {
		t.Fatalf("oversized page len=%d err=%v (must clamp to 500)", len(page), err)
	}
}

// WAL readers must not block behind an open write transaction.
func TestWALConcurrentReadersDuringWriteTx(t *testing.T) {
	s := newTestSQLite(t)
	ctx := context.Background()
	seedLicense(t, s, "lic-wal", 1)
	release := make(chan struct{})
	txDone := make(chan error, 1)
	go func() {
		txDone <- s.WithTx(ctx, func(txCtx context.Context) error {
			if err := s.SaveClient(txCtx, &Client{ID: "c-wal", Email: "wal@example.com", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}); err != nil {
				return err
			}
			<-release
			return nil
		})
	}()
	// Give the writer a moment to open its transaction.
	time.Sleep(100 * time.Millisecond)
	readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, err := s.GetLicense(readCtx, "lic-wal"); err != nil {
		t.Fatalf("reader blocked/failed during write tx: %v", err)
	}
	close(release)
	if err := <-txDone; err != nil {
		t.Fatalf("write tx: %v", err)
	}
}

// File backend round-trip must preserve every entity class (no silent loss).
func TestPersistentRoundTripCompleteness(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "snapshot.json")
	ps, err := NewPersistentStorage(path)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(ps.SaveClient(ctx, &Client{ID: "c1", Email: "c@example.com", PasswordHash: []byte("hash-bytes"), CreatedAt: now, UpdatedAt: now}))
	lic := &License{
		ID: "lic-1", ClientID: "c1", Email: "c@example.com", LicenseKey: "KEY-1", ProductID: "p1",
		IssuedAt: now, ExpiresAt: now.AddDate(1, 0, 0), MaxDevices: 2,
		Devices: map[string]*LicenseDevice{
			"fp-1": {Fingerprint: "fp-1", TransportKey: []byte("transport"), ActivatedAt: now, LastSeenAt: now},
		},
	}
	must(ps.SaveLicense(ctx, lic))
	must(ps.SaveProduct(ctx, &Product{ID: "p1", Name: "P", Slug: "p", CreatedAt: now, UpdatedAt: now}))
	must(ps.SavePlan(ctx, &Plan{ID: "plan-1", ProductID: "p1", Name: "Pro", Slug: "pro", CreatedAt: now, UpdatedAt: now}))
	must(ps.SaveFeature(ctx, &Feature{ID: "f1", ProductID: "p1", Name: "Export", Slug: "export", CreatedAt: now, UpdatedAt: now}))
	must(ps.SaveFeatureScope(ctx, &FeatureScope{ID: "fs1", FeatureID: "f1", Name: "Run", Slug: "run", CreatedAt: now, UpdatedAt: now}))
	must(ps.SavePlanFeature(ctx, &PlanFeature{ID: "pf1", PlanID: "plan-1", FeatureID: "f1", Enabled: true, CreatedAt: now, UpdatedAt: now}))
	must(ps.SaveDeviceTrial(ctx, &DeviceTrial{DeviceFingerprint: "fp-t", LicenseID: "lic-1", ClientID: "c1", Email: "c@example.com", ProductID: "p1", TrialStartedAt: now, TrialExpiresAt: now.AddDate(0, 0, 14), CreatedAt: now}))
	must(ps.SaveOfflineValidationToken(ctx, &OfflineValidationToken{Token: "off-1", LicenseKey: "KEY-1", ClientID: "c1", ValidUntil: now.Add(time.Hour), MaxUses: 5, CreatedAt: now}))
	must(ps.SaveOfflineValidationLog(ctx, &OfflineValidationLog{ID: "log-1", Token: "off-1", LicenseKey: "KEY-1", ClientID: "c1", ValidationTime: now}))
	must(ps.SaveDeviceReplacementToken(ctx, &DeviceReplacementToken{ID: "rt-1", TokenHash: "secret-hash", LicenseID: "lic-1", OldFingerprint: "fp-1", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}))
	must(ps.SaveSigningKey(ctx, &SigningKey{ID: "sk-1", PublicKey: []byte("pub"), PrivateKey: []byte("priv"), IsActive: true, CreatedAt: now}))

	reloaded, err := NewPersistentStorage(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if _, err := reloaded.GetProduct(ctx, "p1"); err != nil {
		t.Errorf("product lost: %v", err)
	}
	if _, err := reloaded.GetPlan(ctx, "plan-1"); err != nil {
		t.Errorf("plan lost: %v", err)
	}
	if _, err := reloaded.GetFeature(ctx, "f1"); err != nil {
		t.Errorf("feature lost: %v", err)
	}
	if scopes, err := reloaded.ListFeatureScopes(ctx, "f1"); err != nil || len(scopes) != 1 {
		t.Errorf("feature scopes lost: %v len=%d", err, len(scopes))
	}
	if pfs, err := reloaded.ListPlanFeatures(ctx, "plan-1"); err != nil || len(pfs) != 1 {
		t.Errorf("plan features lost: %v len=%d", err, len(pfs))
	}
	if trials, err := reloaded.ListDeviceTrials(ctx); err != nil || len(trials) != 1 {
		t.Errorf("trials lost: %v len=%d", err, len(trials))
	}
	if _, err := reloaded.GetOfflineValidationToken(ctx, "off-1"); err != nil {
		t.Errorf("offline token lost: %v", err)
	}
	client, err := reloaded.GetClient(ctx, "c1")
	if err != nil || string(client.PasswordHash) != "hash-bytes" {
		t.Errorf("client password hash lost: %v %q", err, client.PasswordHash)
	}
	gotLic, err := reloaded.GetLicense(ctx, "lic-1")
	if err != nil || string(gotLic.Devices["fp-1"].TransportKey) != "transport" {
		t.Errorf("device transport key lost: %v", err)
	}
	token, err := reloaded.GetDeviceReplacementTokenByHash(ctx, "secret-hash")
	if err != nil || token.ID != "rt-1" {
		t.Errorf("replacement token hash lost: %v %+v", err, token)
	}
	key, err := reloaded.GetSigningKey(ctx, "sk-1")
	if err != nil || string(key.PrivateKey) != "priv" {
		t.Errorf("signing private key lost: %v", err)
	}
}

func TestDeletePlanRefusalInMemory(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	s := NewInMemoryStorage()
	if err := s.SaveProduct(ctx, &Product{ID: "p1", Name: "P", Slug: "p", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePlan(ctx, &Plan{ID: "plan-1", ProductID: "p1", Name: "Pro", Slug: "pro", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSubscription(ctx, &Subscription{
		ID: "sub-1", ClientID: "client-1", ProductID: "p1", PlanID: "plan-1",
		Status: SubscriptionStatusActive, StartDate: now, EndDate: now.AddDate(0, 1, 0),
		BillingCycle: "monthly", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePlan(ctx, "plan-1"); !errors.Is(err, ErrProductInUse) {
		t.Fatalf("DeletePlan in-use err=%v want ErrProductInUse", err)
	}
	if _, err := s.GetPlan(ctx, "plan-1"); err != nil {
		t.Fatalf("plan disappeared after refused delete: %v", err)
	}
}

// Migration from a pre-0.2.0 database containing duplicates that violate the
// new unique constraints: earliest rows stay, later duplicates are archived
// (not silently dropped), schema_version advances, unique indexes exist.
func TestMigrationArchivesDuplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	s, err := NewSQLiteStorage(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`DROP INDEX IF EXISTS uq_coupon_redemptions_coupon_license`,
		`DROP INDEX IF EXISTS uq_billing_invoices_sub_period`,
		`DROP INDEX IF EXISTS uq_device_trials_email_product`,
		`UPDATE schema_version SET version = 1 WHERE id = 1`,
		`INSERT INTO coupon_redemptions (id, coupon_id, coupon_code, license_id, client_id, redeemed_at)
		 VALUES ('r1','c1','SAVE','lic-1','client-1','2026-01-01T00:00:00Z'),
		        ('r2','c1','SAVE','lic-1','client-1','2026-01-02T00:00:00Z')`,
		`INSERT INTO billing_invoices (id, subscription_id, client_id, product_id, plan_id, status, currency,
		   period_start, period_end, due_at, created_at, updated_at)
		 VALUES ('inv1','sub-1','client-1','p1','plan-1','open','USD',
		         '2026-01-01T00:00:00Z','2026-02-01T00:00:00Z','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z'),
		        ('inv2','sub-1','client-1','p1','plan-1','open','USD',
		         '2026-01-01T00:00:00Z','2026-02-01T00:00:00Z','2026-01-01T00:00:00Z','2026-01-02T00:00:00Z','2026-01-02T00:00:00Z')`,
		`INSERT INTO device_trials (device_fingerprint, license_id, client_id, email, product_id,
		   trial_started_at, trial_expires_at, created_at)
		 VALUES ('fp1','lic-t1','client-1','Trial@Example.com','p1','2026-01-01T00:00:00Z','2026-01-15T00:00:00Z','2026-01-01T00:00:00Z'),
		        ('fp2','lic-t2','client-1','trial@example.com','p1','2026-01-02T00:00:00Z','2026-01-16T00:00:00Z','2026-01-02T00:00:00Z')`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("seed old DB: %v\n%s", err, stmt)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	migrated, err := NewSQLiteStorage(path)
	if err != nil {
		t.Fatalf("migrate old DB: %v", err)
	}
	defer migrated.Close()

	count := func(query string) int {
		t.Helper()
		var n int
		if err := migrated.db.QueryRow(query).Scan(&n); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return n
	}
	for table, archive := range map[string]string{
		"coupon_redemptions": "coupon_redemptions_duplicates_archive",
		"billing_invoices":   "billing_invoices_duplicates_archive",
		"device_trials":      "device_trials_duplicates_archive",
	} {
		if got := count(`SELECT COUNT(*) FROM ` + table); got != 1 {
			t.Errorf("%s rows=%d want 1 (earliest kept)", table, got)
		}
		if got := count(`SELECT COUNT(*) FROM ` + archive); got != 1 {
			t.Errorf("%s rows=%d want 1 (duplicate archived, not dropped)", archive, got)
		}
	}
	if got := count(`SELECT version FROM schema_version WHERE id = 1`); got != SchemaVersion {
		t.Errorf("schema_version=%d want %d", got, SchemaVersion)
	}
	if got := count(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name IN
		('uq_coupon_redemptions_coupon_license','uq_billing_invoices_sub_period','uq_device_trials_email_product')`); got != 3 {
		t.Errorf("unique indexes=%d want 3", got)
	}
	// Reopening is idempotent.
	if err := migrated.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := NewSQLiteStorage(path)
	if err != nil {
		t.Fatalf("reopen migrated DB: %v", err)
	}
	_ = again.Close()
}
