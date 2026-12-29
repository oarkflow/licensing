package licensing

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// Benchmarks for hot storage paths changed in 0.2.0. Run:
//   go test ./pkg/licensing/ -run XXX -bench BenchmarkStore -benchmem
// Numbers are from a shared VM; compare relatively, not absolutely.

func benchSQLite(b *testing.B) *SQLiteStorage {
	b.Helper()
	s, err := NewSQLiteStorage(filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })
	now := time.Now().UTC()
	if err := s.SaveClient(context.Background(), &Client{ID: "c1", Email: "c1@example.com", Status: ClientStatusActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		b.Fatal(err)
	}
	if err := s.CreateAdminUser(context.Background(), &AdminUser{ID: "u1", Username: "u1", PasswordHash: []byte("x"), CreatedAt: now, UpdatedAt: now}); err != nil {
		b.Fatal(err)
	}
	return s
}

func BenchmarkStoreActivateDeviceSeatExisting(b *testing.B) {
	s := benchSQLite(b)
	ctx := context.Background()
	now := time.Now().UTC()
	lic := &License{ID: "lic-b", ClientID: "c1", LicenseKey: "KEY-b", IssuedAt: now,
		ExpiresAt: now.AddDate(1, 0, 0), MaxDevices: 100000, Devices: map[string]*LicenseDevice{}}
	if err := s.SaveLicense(ctx, lic); err != nil {
		b.Fatal(err)
	}
	dev := &LicenseDevice{Fingerprint: "fp-0", ActivatedAt: now, LastSeenAt: now, TransportKey: make([]byte, 32)}
	if _, err := s.ActivateDeviceSeat(ctx, "lic-b", dev); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dev.LastSeenAt = time.Now().UTC()
		if _, err := s.ActivateDeviceSeat(ctx, "lic-b", dev); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStoreTouchDevice(b *testing.B) {
	s := benchSQLite(b)
	ctx := context.Background()
	now := time.Now().UTC()
	lic := &License{ID: "lic-b", ClientID: "c1", LicenseKey: "KEY-b", IssuedAt: now,
		ExpiresAt: now.AddDate(1, 0, 0), MaxDevices: 10, Devices: map[string]*LicenseDevice{}}
	if err := s.SaveLicense(ctx, lic); err != nil {
		b.Fatal(err)
	}
	dev := &LicenseDevice{Fingerprint: "fp-0", ActivatedAt: now, LastSeenAt: now, TransportKey: make([]byte, 32)}
	if _, err := s.ActivateDeviceSeat(ctx, "lic-b", dev); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dev.LastSeenAt = time.Now().UTC()
		if err := s.TouchDevice(ctx, "lic-b", dev); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStoreConsumeOfflineTokenUse(b *testing.B) {
	s := benchSQLite(b)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.SaveOfflineValidationToken(ctx, &OfflineValidationToken{
		Token: "off-b", LicenseKey: "KEY-b", ClientID: "c1",
		ValidUntil: now.Add(24 * time.Hour), MaxUses: 0, CreatedAt: now,
	}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.ConsumeOfflineTokenUse(ctx, "off-b", now); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStoreTouchAPIKeyThrottled(b *testing.B) {
	s := benchSQLite(b)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.SaveAPIKey(ctx, &APIKeyRecord{ID: "k-b", UserID: "u1", Hash: "h", Prefix: "sk_", CreatedAt: now}); err != nil {
		b.Fatal(err)
	}
	if _, err := s.TouchAPIKeyLastUsed(ctx, "k-b", now); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Within the throttle window: conditional UPDATE matches no row.
		if _, err := s.TouchAPIKeyLastUsed(ctx, "k-b", now.Add(10*time.Second)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStoreListLicensesPage(b *testing.B) {
	s := benchSQLite(b)
	ctx := context.Background()
	now := time.Now().UTC()
	for i := 0; i < 500; i++ {
		lic := &License{ID: fmt.Sprintf("lic-%04d", i), ClientID: "c1",
			LicenseKey: fmt.Sprintf("KEY-%04d", i), IssuedAt: now,
			ExpiresAt: now.AddDate(1, 0, 0), MaxDevices: 2, Devices: map[string]*LicenseDevice{}}
		if err := s.SaveLicense(ctx, lic); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		page, err := s.ListLicensesPage(ctx, Page{Limit: 100, Offset: 0})
		if err != nil || len(page) != 100 {
			b.Fatalf("page len=%d err=%v", len(page), err)
		}
	}
}

func BenchmarkStoreComputeEntitlementsCached(b *testing.B) {
	s := benchSQLite(b)
	ctx := context.Background()
	now := time.Now().UTC()
	if err := s.SaveProduct(ctx, &Product{ID: "p1", Name: "P", Slug: "p", CreatedAt: now, UpdatedAt: now}); err != nil {
		b.Fatal(err)
	}
	if err := s.SavePlan(ctx, &Plan{ID: "plan-1", ProductID: "p1", Name: "Pro", Slug: "pro", IsActive: true, CreatedAt: now, UpdatedAt: now}); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		featureID := fmt.Sprintf("f-%02d", i)
		if err := s.SaveFeature(ctx, &Feature{ID: featureID, ProductID: "p1", Name: featureID, Slug: featureID, CreatedAt: now, UpdatedAt: now}); err != nil {
			b.Fatal(err)
		}
		if err := s.SaveFeatureScope(ctx, &FeatureScope{ID: featureID + "-scope", FeatureID: featureID, Name: "Run", Slug: "run", Permission: ScopePermissionAllow, CreatedAt: now, UpdatedAt: now}); err != nil {
			b.Fatal(err)
		}
		if err := s.SavePlanFeature(ctx, &PlanFeature{ID: "pf-" + featureID, PlanID: "plan-1", FeatureID: featureID, Enabled: true, CreatedAt: now, UpdatedAt: now}); err != nil {
			b.Fatal(err)
		}
	}
	// Warm the 60s entitlement cache; the benchmark measures the cached path
	// (JSON clone on return), not the N+1 catalog recompute.
	if _, err := s.ComputeLicenseEntitlements(ctx, "p1", "plan-1"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ent, err := s.ComputeLicenseEntitlements(ctx, "p1", "plan-1")
		if err != nil || len(ent.Features) != 20 {
			b.Fatalf("entitlements features=%d err=%v", len(ent.Features), err)
		}
	}
}
