package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"sync"
	"testing"
	"time"
)

type memStorage struct {
	mu     sync.Mutex
	events []*Event
}

func (m *memStorage) Store(_ context.Context, event *Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
	return nil
}

func (m *memStorage) Retrieve(_ context.Context, filter *AuditFilter) ([]*Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit := 1000
	if filter != nil && filter.Limit > 0 {
		limit = filter.Limit
	}
	out := []*Event{}
	for i := len(m.events) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, m.events[i])
	}
	return out, nil
}

func (m *memStorage) Count(_ context.Context, _ *AuditFilter) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.events)), nil
}

func (m *memStorage) Close() error { return nil }

func (m *memStorage) ascending() []*Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Event, len(m.events))
	copy(out, m.events)
	return out
}

func TestSecurityEventsSynchronousInAsyncMode(t *testing.T) {
	storage := &memStorage{}
	logger, err := NewAuditLogger(&AuditLoggerConfig{
		Storage: storage, Async: true, BufferSize: 100, EnableChaining: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	if err := logger.Log(context.Background(),
		NewEvent(EventAuthFailed, SeverityWarning, "login", "failed")); err != nil {
		t.Fatal(err)
	}
	// No flush: a security event must already be stored.
	if got := len(storage.ascending()); got != 1 {
		t.Fatalf("security event must be synchronous, stored=%d", got)
	}
}

func TestVerifyChainTamperTruncationAndSignature(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519Signer(base64.StdEncoding.EncodeToString(privateKey.Seed()))
	if err != nil {
		t.Fatal(err)
	}
	storage := &memStorage{}
	logger, err := NewAuditLogger(&AuditLoggerConfig{
		Storage: storage, EnableChaining: true, Signer: signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	for i := 0; i < 3; i++ {
		if err := logger.Log(context.Background(),
			NewEvent(EventAdminAction, SeverityInfo, "act", "msg")); err != nil {
			t.Fatal(err)
		}
	}
	events := storage.ascending()
	if valid, problems := logger.VerifyChain(context.Background(), events); !valid {
		t.Fatalf("clean signed chain must verify: %v", problems)
	}
	head, signature, err := logger.Checkpoint()
	if err != nil || head == "" || signature == "" {
		t.Fatalf("checkpoint must be signed: head=%q sig=%q err=%v", head, signature, err)
	}
	// Tail truncation against checkpoint.
	if valid, _ := logger.VerifyChainWithHead(context.Background(), events[:2], head, 3); valid {
		t.Fatal("truncated chain must not verify against checkpoint")
	}
	// Tampered message breaks hash.
	tampered := *events[1]
	tampered.Message = "forged"
	broken := []*Event{events[0], &tampered, events[2]}
	if valid, _ := logger.VerifyChain(context.Background(), broken); valid {
		t.Fatal("tampered event must not verify")
	}
	// Forged signature.
	forged := *events[1]
	forged.Signature = "ed25519:" + signer.KeyID() + ":" +
		base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if valid, _ := logger.VerifyChain(context.Background(),
		[]*Event{events[0], &forged, events[2]}); valid {
		t.Fatal("forged signature must not verify")
	}
}

func TestComplianceReportHonestAndBounded(t *testing.T) {
	storage := &memStorage{}
	logger, err := NewAuditLogger(&AuditLoggerConfig{Storage: storage, EnableChaining: true})
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	for i := 0; i < 12; i++ {
		if err := logger.Log(context.Background(),
			NewEvent(EventAuthFailed, SeverityWarning, "login", "failed")); err != nil {
			t.Fatal(err)
		}
	}
	report, err := logger.GenerateComplianceReport(context.Background(), "SOC2",
		time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(report.Disclaimer, "not a SOC 2") {
		t.Fatalf("report must disclaim attestation, got %q", report.Disclaimer)
	}
	found := false
	for _, violation := range report.Violations {
		if violation.Type == "excessive_failed_auth" {
			found = true
		}
		if strings.Contains(strings.ToLower(violation.ID), "hipaa") ||
			strings.Contains(strings.ToLower(violation.ID), "soc2") {
			t.Fatalf("violation must not claim framework: %s", violation.ID)
		}
	}
	if !found {
		t.Fatal("failed-auth classification must count auth.failed events")
	}
}
