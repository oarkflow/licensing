package audit

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func rateLimitEvent(ip, bucket, path string, ts time.Time) *Event {
	event := NewEvent(EventAPIRateLimited, SeverityWarning, "rate_limit",
		fmt.Sprintf("rate limit hit for %s", path)).
		WithActor("anonymous", "unknown", ip).
		WithResult("failure").
		WithMetadata("path", path).
		WithMetadata("method", "POST").
		WithMetadata("bucket", bucket)
	event.Timestamp = ts
	return event
}

// A 429 flood from one key stores the first event plus one summary
// with the folded count — not one audit row per hit.
func TestRateLimitAuditCoalescing(t *testing.T) {
	storage := &memStorage{}
	logger, err := NewAuditLogger(&AuditLoggerConfig{
		Storage: storage, EnableChaining: true,
		RateLimitCoalesceWindow: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	for i := 0; i < 10; i++ {
		if err := logger.Log(ctx, rateLimitEvent("203.0.113.7", "client", "/api/activate", now)); err != nil {
			t.Fatal(err)
		}
	}
	// A different key gets its own first event.
	if err := logger.Log(ctx, rateLimitEvent("203.0.113.8", "client", "/api/activate", now)); err != nil {
		t.Fatal(err)
	}
	if got := len(storage.ascending()); got != 2 {
		t.Fatalf("expected 2 stored first-events, got %d", got)
	}
	if got := logger.CoalescedEvents(); got != 9 {
		t.Fatalf("expected 9 coalesced, got %d", got)
	}
	if err := logger.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	events := storage.ascending()
	if len(events) != 3 {
		t.Fatalf("expected first+first+summary, got %d events", len(events))
	}
	summary := events[2]
	if summary.Type != EventAPIRateLimited || summary.Metadata["coalesced_count"] != 9 {
		t.Fatalf("summary must carry coalesced_count=9, got %+v", summary.Metadata)
	}
	// Chain stays valid across coalesced summaries.
	if valid, problems := logger.VerifyChain(ctx, events); !valid {
		t.Fatalf("chain invalid after coalescing: %v", problems)
	}
}

// Window rollover emits the previous summary before the new first
// event, so counts are never silently lost.
func TestRateLimitCoalesceWindowRollover(t *testing.T) {
	storage := &memStorage{}
	logger, err := NewAuditLogger(&AuditLoggerConfig{
		Storage: storage, RateLimitCoalesceWindow: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	ctx := context.Background()
	t0 := time.Now().UTC()
	for i := 0; i < 4; i++ {
		if err := logger.Log(ctx, rateLimitEvent("203.0.113.9", "default", "/api/verify", t0)); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Log(ctx, rateLimitEvent("203.0.113.9", "default", "/api/verify", t0.Add(61*time.Second))); err != nil {
		t.Fatal(err)
	}
	events := storage.ascending()
	if len(events) != 3 {
		t.Fatalf("expected first+summary+first, got %d", len(events))
	}
	if events[1].Metadata["coalesced_count"] != 3 {
		t.Fatalf("rollover summary count = %v, want 3", events[1].Metadata["coalesced_count"])
	}
}

// Security events are never coalesced or dropped.
func TestSecurityEventsNotCoalesced(t *testing.T) {
	storage := &memStorage{}
	logger, err := NewAuditLogger(&AuditLoggerConfig{
		Storage: storage, Async: true, BufferSize: 100,
		RateLimitCoalesceWindow: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	for i := 0; i < 3; i++ {
		if err := logger.Log(context.Background(),
			NewEvent(EventAuthFailed, SeverityWarning, "login", "failed")); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(storage.ascending()); got != 3 {
		t.Fatalf("security events must all be stored synchronously, got %d", got)
	}
}

// Full async buffer: non-security events drop (counted, no error, no
// blocking); security events still write synchronously.
func TestNonSecurityDropOnFullBuffer(t *testing.T) {
	storage := &memStorage{}
	logger := &AuditLogger{
		storage:        storage,
		async:          true,
		bufferSize:     1,
		eventChan:      make(chan *Event, 1),
		coalesceWindow: time.Minute,
		coalesce:       make(map[string]*coalesceEntry),
	}
	logger.eventChan <- NewEvent(EventAPIRequest, SeverityInfo, "http_request", "queued")
	if err := logger.Log(context.Background(),
		NewEvent(EventAPIRequest, SeverityInfo, "http_request", "overflow")); err != nil {
		t.Fatalf("non-security overflow must not error: %v", err)
	}
	if got := logger.DroppedEvents(); got != 1 {
		t.Fatalf("expected 1 dropped, got %d", got)
	}
	if err := logger.Log(context.Background(),
		NewEvent(EventAuthFailed, SeverityWarning, "login", "failed")); err != nil {
		t.Fatal(err)
	}
	if got := len(storage.ascending()); got != 1 {
		t.Fatalf("security event must bypass full buffer, stored=%d", got)
	}
}

// Failing storage: security Log returns the error (fail closed for
// callers); the server layer decides best-effort for non-security.
func TestAuditWriteFailureSurfacesForSecurity(t *testing.T) {
	logger, err := NewAuditLogger(&AuditLoggerConfig{Storage: &failingStorage{}})
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	if err := logger.Log(context.Background(),
		NewEvent(EventAuthLogin, SeverityInfo, "auth_login", "login")); err == nil {
		t.Fatal("security audit write failure must return an error")
	}
}

type failingStorage struct{}

func (f *failingStorage) Store(context.Context, *Event) error {
	return fmt.Errorf("no space left on device")
}
func (f *failingStorage) Retrieve(context.Context, *AuditFilter) ([]*Event, error) {
	return nil, nil
}
func (f *failingStorage) Count(context.Context, *AuditFilter) (int64, error) { return 0, nil }
func (f *failingStorage) Close() error                                       { return nil }
