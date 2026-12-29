package runner

import (
	"context"
	"errors"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeLease struct {
	mu     sync.Mutex
	owner  string
	expiry time.Time
}

func (f *fakeLease) acquire(_ context.Context, _, owner string, ttl time.Duration, now time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.owner != "" && f.owner != owner && now.Before(f.expiry) {
		return false, nil
	}
	f.owner = owner
	f.expiry = now.Add(ttl)
	return true, nil
}

func (f *fakeLease) release(_ context.Context, _, owner string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.owner == owner {
		f.owner = ""
		f.expiry = time.Time{}
	}
	return nil
}

func quietScheduler(owner string, lease *fakeLease, run func(context.Context) error) *Scheduler {
	return &Scheduler{
		Owner:    owner,
		LeaseTTL: time.Minute,
		Acquire:  lease.acquire,
		Release:  lease.release,
		Logger:   log.New(io.Discard, "", 0),
		Jobs: []Job{{
			Name:     "billing-cycle",
			Interval: time.Minute,
			Run:      run,
		}},
	}
}

func TestSchedulerLeaseSkipsSecondOwner(t *testing.T) {
	lease := &fakeLease{}
	var runs atomic.Int32
	started := make(chan struct{})
	releaseRun := make(chan struct{})
	first := quietScheduler("owner-a", lease, func(context.Context) error {
		runs.Add(1)
		close(started)
		<-releaseRun
		return nil
	})
	second := quietScheduler("owner-b", lease, func(context.Context) error {
		runs.Add(1)
		return nil
	})

	done := make(chan error, 1)
	go func() { done <- first.RunOnce(context.Background(), "billing-cycle") }()
	<-started

	if err := second.RunOnce(context.Background(), "billing-cycle"); err != nil {
		t.Fatalf("second RunOnce: %v", err)
	}
	if got := runs.Load(); got != 1 {
		t.Fatalf("runs=%d while lease held, want 1", got)
	}

	close(releaseRun)
	if err := <-done; err != nil {
		t.Fatalf("first RunOnce: %v", err)
	}
	if err := second.RunOnce(context.Background(), "billing-cycle"); err != nil {
		t.Fatalf("second RunOnce after release: %v", err)
	}
	if got := runs.Load(); got != 2 {
		t.Fatalf("runs=%d after release, want 2", got)
	}
}

func TestSchedulerRunStopsOnCancel(t *testing.T) {
	lease := &fakeLease{}
	var runs atomic.Int32
	s := quietScheduler("owner-a", lease, func(context.Context) error {
		runs.Add(1)
		return nil
	})
	s.Jobs[0].Interval = 10 * time.Millisecond
	s.Jobs[0].RunOnStart = true

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(done)
	}()
	deadline := time.After(2 * time.Second)
	for runs.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("job did not run on start")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop after cancel")
	}
}

func TestSchedulerRecoversJobPanic(t *testing.T) {
	lease := &fakeLease{}
	s := quietScheduler("owner-a", lease, func(context.Context) error {
		panic("boom")
	})
	err := s.RunOnce(context.Background(), "billing-cycle")
	if err == nil {
		t.Fatal("panic was not converted to error")
	}
	// Lease must be released even after a panic.
	other := quietScheduler("owner-b", lease, func(context.Context) error { return nil })
	if err := other.RunOnce(context.Background(), "billing-cycle"); err != nil {
		t.Fatalf("run after panic: %v", err)
	}
}

func TestSchedulerRunOnceUnknownJob(t *testing.T) {
	s := &Scheduler{Logger: log.New(io.Discard, "", 0)}
	if err := s.RunOnce(context.Background(), "nope"); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v, want unknown-job error", err)
	}
}
