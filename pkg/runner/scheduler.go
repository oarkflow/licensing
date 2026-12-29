package runner

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"
)

// Scheduler runs periodic jobs with a cross-process lease so multiple
// server processes sharing one database do not double-run billing/email
// work. The lease is acquired per run and renewed while the job runs.
//
// Acquire/Release are injected (backed by licensing.AtomicStorage in the
// server binary) to avoid an import cycle. If Acquire is nil, jobs run
// without a lease (single-process development only).
type Scheduler struct {
	Jobs     []Job
	Owner    string
	LeaseTTL time.Duration
	Acquire  func(ctx context.Context, name, owner string, ttl time.Duration, now time.Time) (bool, error)
	Release  func(ctx context.Context, name, owner string) error
	Logger   Logger
	Now      func() time.Time
	// OnJobResult, if set, is called after every run (metrics/health wiring).
	OnJobResult func(name string, err error, duration time.Duration)
}

// Job is one periodic unit of work.
type Job struct {
	Name     string
	Interval time.Duration
	// RunOnStart runs the job shortly after Start instead of waiting a
	// full interval (catches up renewals/retries missed while down).
	RunOnStart bool
	Run        func(ctx context.Context) error
}

func (s *Scheduler) logger() Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return log.Default()
}

func (s *Scheduler) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Scheduler) leaseTTL(job Job) time.Duration {
	if s.LeaseTTL > 0 {
		return s.LeaseTTL
	}
	ttl := 2 * job.Interval
	if ttl < 5*time.Minute {
		ttl = 5 * time.Minute
	}
	return ttl
}

// Run blocks until ctx is cancelled, running each job on its interval.
// It returns after in-flight jobs finish or ctx cancellation propagates.
func (s *Scheduler) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, job := range s.Jobs {
		if job.Interval <= 0 || job.Run == nil {
			continue
		}
		wg.Add(1)
		go func(job Job) {
			defer wg.Done()
			if job.RunOnStart {
				s.runJob(ctx, job)
			}
			ticker := time.NewTicker(job.Interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					s.runJob(ctx, job)
				}
			}
		}(job)
	}
	<-ctx.Done()
	wg.Wait()
}

// RunOnce runs one named job immediately (still lease-guarded).
func (s *Scheduler) RunOnce(ctx context.Context, name string) error {
	for _, job := range s.Jobs {
		if job.Name == name {
			return s.runJob(ctx, job)
		}
	}
	return fmt.Errorf("scheduler job %q not found", name)
}

func (s *Scheduler) runJob(ctx context.Context, job Job) (err error) {
	start := s.now()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("scheduler job %s panicked: %v", job.Name, r)
		}
		if err != nil {
			s.logger().Printf("scheduler: job %s failed: %v", job.Name, err)
		}
		if s.OnJobResult != nil {
			s.OnJobResult(job.Name, err, time.Since(start))
		}
	}()
	if s.Acquire != nil {
		ttl := s.leaseTTL(job)
		acquired, err := s.Acquire(ctx, "scheduler:"+job.Name, s.Owner, ttl, s.now())
		if err != nil {
			return fmt.Errorf("acquire lease: %w", err)
		}
		if !acquired {
			s.logger().Printf("scheduler: job %s skipped (lease held by another process)", job.Name)
			return nil
		}
		stopRenew := s.renewLease(ctx, job, ttl)
		defer stopRenew()
		if s.Release != nil {
			defer func() {
				// Release with a fresh context: ctx may already be cancelled.
				relCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if rerr := s.Release(relCtx, "scheduler:"+job.Name, s.Owner); rerr != nil {
					s.logger().Printf("scheduler: release lease %s: %v", job.Name, rerr)
				}
			}()
		}
	}
	return job.Run(ctx)
}

func (s *Scheduler) renewLease(ctx context.Context, job Job, ttl time.Duration) func() {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(ttl / 3)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := s.Acquire(ctx, "scheduler:"+job.Name, s.Owner, ttl, s.now()); err != nil {
					s.logger().Printf("scheduler: renew lease %s: %v", job.Name, err)
				}
			}
		}
	}()
	return func() { close(done) }
}
