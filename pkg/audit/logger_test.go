package audit

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"

	_ "modernc.org/sqlite"
)

func TestAuditChainConcurrentOverflowAndRestart(t *testing.T) {
	db, err := sql.Open("sqlite", t.TempDir()+"/audit.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	storage, err := NewSQLiteStorage(db)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := NewAuditLogger(&AuditLoggerConfig{Storage: storage, Async: true, BufferSize: 1, EnableChaining: true})
	if err != nil {
		t.Fatal(err)
	}

	const workers, eventsPerWorker = 20, 25
	var wg sync.WaitGroup
	errors := make(chan error, workers*eventsPerWorker)
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < eventsPerWorker; i++ {
				event := NewEvent(EventAdminAction, SeverityInfo, "load", fmt.Sprintf("worker=%d event=%d", worker, i))
				if err := logger.Log(context.Background(), event); err != nil {
					errors <- err
				}
			}
		}(worker)
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	assertAuditChain(t, storage, workers*eventsPerWorker)

	restarted, err := NewAuditLogger(&AuditLoggerConfig{Storage: storage, EnableChaining: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Log(context.Background(), NewEvent(EventAdminAction, SeverityInfo, "restart", "after restart")); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}
	assertAuditChain(t, storage, workers*eventsPerWorker+1)
}

func assertAuditChain(t *testing.T, storage Storage, count int) {
	t.Helper()
	logger, err := NewAuditLogger(&AuditLoggerConfig{Storage: storage, EnableChaining: true})
	if err != nil {
		t.Fatal(err)
	}
	events, err := logger.Query(context.Background(), &AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != count {
		t.Fatalf("expected %d audit events, got %d", count, len(events))
	}
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	if valid, problems := logger.VerifyChain(context.Background(), events); !valid {
		t.Fatalf("audit chain invalid: %v", problems)
	}
}
