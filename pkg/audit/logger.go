package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// Logger is the audit logger interface
type Logger interface {
	Log(ctx context.Context, event *Event) error
	Query(ctx context.Context, filter *AuditFilter) ([]*Event, error)
	GetStatistics(ctx context.Context, filter *AuditFilter) (*EventStatistics, error)
	Close() error
}

// Storage is the interface for audit log storage backends
type Storage interface {
	Store(ctx context.Context, event *Event) error
	Retrieve(ctx context.Context, filter *AuditFilter) ([]*Event, error)
	Count(ctx context.Context, filter *AuditFilter) (int64, error)
	Close() error
}

// AuditLogger is the main audit logger implementation
type AuditLogger struct {
	storage        Storage
	signer         Signer // For signing events
	async          bool
	bufferSize     int
	eventChan      chan *Event
	wg             sync.WaitGroup
	ctx            context.Context
	cancel         context.CancelFunc
	lastEventHash  string
	hashMutex      sync.Mutex
	enableChaining bool // Link events in a chain for tamper detection

	// Rate-limit coalescing (0.3.0): a 429 flood must not become an
	// audit-write flood (disk amplification by unauthenticated
	// callers). The first EventAPIRateLimited per key in a window is
	// stored; repeats are counted and emitted as one summary event
	// (metadata coalesced_count) when the window rolls over or on
	// Flush/Close. Security events are never coalesced.
	coalesceWindow time.Duration
	coalesceMu     sync.Mutex
	coalesce       map[string]*coalesceEntry
	dropped        atomic.Uint64 // non-security events dropped (full buffer / coalesce cap)
	coalesced      atomic.Uint64 // rate-limit events folded into summaries
}

type coalesceEntry struct {
	windowStart time.Time
	count       int    // repeats folded since the stored first event
	template    *Event // last event seen, basis for the summary
}

// maxCoalesceKeys bounds coalescer memory under IP rotation.
const maxCoalesceKeys = 10000

// DefaultRateLimitCoalesceWindow is used when the config window is 0.
const DefaultRateLimitCoalesceWindow = 60 * time.Second

// Signer interface for signing audit events
type Signer interface {
	Sign(data []byte) (string, error)
	KeyID() string
}

// Verifier is implemented by signers that can also verify signatures
// (Ed25519Signer does). VerifyChain uses it when available and reports
// unsigned/unverifiable events honestly when it is not.
type Verifier interface {
	Verify(data []byte, signature string) bool
}

// AuditLoggerConfig configures the audit logger
type AuditLoggerConfig struct {
	Storage        Storage
	Signer         Signer
	Async          bool
	BufferSize     int
	EnableChaining bool // Enable event chaining for tamper detection
	// RateLimitCoalesceWindow: 0 = DefaultRateLimitCoalesceWindow,
	// negative = disable coalescing (every 429 stored; not
	// recommended on public endpoints).
	RateLimitCoalesceWindow time.Duration
}

// NewAuditLogger creates a new audit logger
func NewAuditLogger(config *AuditLoggerConfig) (*AuditLogger, error) {
	if config.Storage == nil {
		return nil, fmt.Errorf("storage backend is required")
	}

	if config.BufferSize == 0 {
		config.BufferSize = 1000
	}

	ctx, cancel := context.WithCancel(context.Background())

	coalesceWindow := config.RateLimitCoalesceWindow
	if coalesceWindow == 0 {
		coalesceWindow = DefaultRateLimitCoalesceWindow
	}
	logger := &AuditLogger{
		storage:        config.Storage,
		signer:         config.Signer,
		async:          config.Async,
		bufferSize:     config.BufferSize,
		eventChan:      make(chan *Event, config.BufferSize),
		ctx:            ctx,
		cancel:         cancel,
		enableChaining: config.EnableChaining,
		coalesceWindow: coalesceWindow,
		coalesce:       make(map[string]*coalesceEntry),
	}
	if config.EnableChaining {
		latest, err := config.Storage.Retrieve(context.Background(), &AuditFilter{Limit: 1})
		if err != nil {
			cancel()
			return nil, fmt.Errorf("load latest audit event: %w", err)
		}
		if len(latest) > 0 {
			logger.lastEventHash = latest[0].Hash
		}
	}

	if config.Async {
		logger.startWorker()
	}

	return logger, nil
}

// startWorker starts the async event processing worker
func (l *AuditLogger) startWorker() {
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		for {
			select {
			case event := <-l.eventChan:
				if err := l.processEvent(context.Background(), event); err != nil {
					// Log error but don't fail - audit logging should not block operations
					fmt.Printf("Failed to process audit event: %v\n", err)
				}
			case <-l.ctx.Done():
				// Drain remaining events
				for len(l.eventChan) > 0 {
					event := <-l.eventChan
					if err := l.processEvent(context.Background(), event); err != nil {
						fmt.Printf("Failed to process audit event during shutdown: %v\n", err)
					}
				}
				return
			}
		}
	}()
}

// Log logs an audit event
func (l *AuditLogger) Log(ctx context.Context, event *Event) error {
	if event == nil {
		return fmt.Errorf("event cannot be nil")
	}

	// Set timestamp if not already set
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	if event.Type == EventAPIRateLimited && l.coalesceWindow > 0 {
		if handled, err := l.coalesceRateLimit(ctx, event); handled {
			return err
		}
	}
	return l.logDirect(ctx, event)
}

// DroppedEvents counts non-security events dropped under overload
// (async buffer full or coalescer key cap). Security events are
// never dropped; their write errors are returned to the caller.
func (l *AuditLogger) DroppedEvents() uint64 { return l.dropped.Load() }

// CoalescedEvents counts rate-limit events folded into summaries.
func (l *AuditLogger) CoalescedEvents() uint64 { return l.coalesced.Load() }

func rateLimitCoalesceKey(event *Event) string {
	bucket, _ := event.Metadata["bucket"].(string)
	path, _ := event.Metadata["path"].(string)
	return event.ActorIP + "\x00" + bucket + "\x00" + path
}

// coalesceRateLimit returns handled=true when the event was folded
// into a pending summary (or dropped at the key cap). The first
// event of a window returns handled=false and is stored normally;
// when a window rolls over, the previous window's summary is stored
// first so counts are never silently lost.
func (l *AuditLogger) coalesceRateLimit(ctx context.Context, event *Event) (bool, error) {
	key := rateLimitCoalesceKey(event)
	now := event.Timestamp
	l.coalesceMu.Lock()
	entry, exists := l.coalesce[key]
	if exists && now.Before(entry.windowStart.Add(l.coalesceWindow)) {
		entry.count++
		entry.template = event
		l.coalesceMu.Unlock()
		l.coalesced.Add(1)
		return true, nil
	}
	var summary *Event
	if exists && entry.count > 0 {
		summary = coalesceSummary(entry, now)
	}
	if !exists && len(l.coalesce) >= maxCoalesceKeys {
		// Purge expired windows; if still full (IP rotation flood),
		// drop this non-security event rather than grow unbounded.
		for k, e := range l.coalesce {
			if !now.Before(e.windowStart.Add(l.coalesceWindow)) {
				delete(l.coalesce, k)
			}
		}
		if len(l.coalesce) >= maxCoalesceKeys {
			l.coalesceMu.Unlock()
			l.dropped.Add(1)
			return true, nil
		}
	}
	l.coalesce[key] = &coalesceEntry{windowStart: now, template: event}
	l.coalesceMu.Unlock()
	if summary != nil {
		// Best-effort: a failed summary write must not fail the
		// request that triggered rollover (non-security event).
		_ = l.logDirect(ctx, summary)
	}
	return false, nil
}

func coalesceSummary(entry *coalesceEntry, now time.Time) *Event {
	summary := *entry.template
	summary.ID = uuid.New().String()
	summary.Timestamp = now
	summary.Hash = ""
	summary.Signature = ""
	summary.PrevHash = ""
	summary.Message = fmt.Sprintf("%s (coalesced summary: %d additional rate-limit hits in %s)",
		entry.template.Message, entry.count, entry.windowStart.Format(time.RFC3339))
	summary.Metadata = make(map[string]interface{}, len(entry.template.Metadata)+2)
	for k, v := range entry.template.Metadata {
		summary.Metadata[k] = v
	}
	summary.Metadata["coalesced_count"] = entry.count
	summary.Metadata["coalesced_window_start"] = entry.windowStart.Format(time.RFC3339)
	return &summary
}

// flushCoalescedSummaries stores pending rate-limit summaries.
func (l *AuditLogger) flushCoalescedSummaries(ctx context.Context) {
	if l.coalesceWindow <= 0 {
		return
	}
	now := time.Now().UTC()
	l.coalesceMu.Lock()
	var summaries []*Event
	for key, entry := range l.coalesce {
		if entry.count > 0 {
			summaries = append(summaries, coalesceSummary(entry, now))
			entry.count = 0
		}
		if !now.Before(entry.windowStart.Add(l.coalesceWindow)) {
			delete(l.coalesce, key)
		}
	}
	l.coalesceMu.Unlock()
	for _, summary := range summaries {
		_ = l.logDirect(ctx, summary)
	}
}

// logDirect stores one event, bypassing coalescing. Security events
// are always synchronous, even in async mode: a queued-then-lost
// auth/billing event is a silent audit gap, and their errors are
// returned so callers fail closed. Non-security events are queued;
// when the queue is full (disk-full / flood) they are dropped and
// counted instead of blocking or failing the operation — audit
// backpressure must not turn e.g. login into a 500.
func (l *AuditLogger) logDirect(ctx context.Context, event *Event) error {
	if l.async && !IsSecurityEvent(event) {
		select {
		case l.eventChan <- event:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		default:
			l.dropped.Add(1)
			return nil
		}
	}
	return l.processEvent(ctx, event)
}

// processEvent processes and stores an audit event
func (l *AuditLogger) processEvent(ctx context.Context, event *Event) error {
	// Serialize the complete hash, store, and head update. The async queue can
	// overflow into synchronous calls, so separate locks around these steps
	// would allow a valid event to be stored out of chain order.
	if l.enableChaining {
		l.hashMutex.Lock()
		defer l.hashMutex.Unlock()
		event.PrevHash = l.lastEventHash
	}

	// Calculate event hash
	eventHash, err := l.calculateEventHash(event)
	if err != nil {
		return fmt.Errorf("failed to calculate event hash: %w", err)
	}
	event.Hash = eventHash

	// Sign event if signer is available
	if l.signer != nil {
		signature, err := l.signer.Sign([]byte(eventHash))
		if err != nil {
			return fmt.Errorf("failed to sign event: %w", err)
		}
		event.Signature = signature
	}

	// Store the event
	if err := l.storage.Store(ctx, event); err != nil {
		return fmt.Errorf("failed to store event: %w", err)
	}
	if l.enableChaining {
		l.lastEventHash = eventHash
	}

	return nil
}

// calculateEventHash calculates a SHA-256 hash of the event for tamper detection
func (l *AuditLogger) calculateEventHash(event *Event) (string, error) {
	// Create a copy of the event without hash and signature
	eventCopy := *event
	eventCopy.Hash = ""
	eventCopy.Signature = ""

	// Serialize to JSON
	data, err := json.Marshal(eventCopy)
	if err != nil {
		return "", fmt.Errorf("failed to marshal event: %w", err)
	}

	// Calculate SHA-256 hash
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:]), nil
}

// Query retrieves audit events based on filter criteria
func (l *AuditLogger) Query(ctx context.Context, filter *AuditFilter) ([]*Event, error) {
	if filter == nil {
		filter = &AuditFilter{}
	}

	return l.storage.Retrieve(ctx, filter)
}

// GetStatistics retrieves aggregated statistics for audit events
func (l *AuditLogger) GetStatistics(ctx context.Context, filter *AuditFilter) (*EventStatistics, error) {
	if filter == nil {
		filter = &AuditFilter{}
	}
	bounded := *filter
	if bounded.Limit <= 0 || bounded.Limit > 50000 {
		bounded.Limit = 50000
	}
	events, err := l.Query(ctx, &bounded)
	if err != nil {
		return nil, fmt.Errorf("failed to query events: %w", err)
	}
	total, err := l.storage.Count(ctx, filter)
	if err != nil {
		total = int64(len(events))
	}
	stats := &EventStatistics{
		TotalEvents:      total,
		EventsByType:     make(map[EventType]int64),
		EventsBySeverity: make(map[Severity]int64),
	}
	for _, event := range events {
		if stats.TimeRange.Start.IsZero() || event.Timestamp.Before(stats.TimeRange.Start) {
			stats.TimeRange.Start = event.Timestamp
		}
		if event.Timestamp.After(stats.TimeRange.End) {
			stats.TimeRange.End = event.Timestamp
		}
		stats.EventsByType[event.Type]++
		stats.EventsBySeverity[event.Severity]++
		if event.Result == "failure" {
			stats.FailedEvents++
		}
		if IsSecurityEvent(event) {
			stats.SecurityEvents++
		}
	}
	return stats, nil
}

// HeadHash returns the current chain head (last event hash), or "".
func (l *AuditLogger) HeadHash() string {
	l.hashMutex.Lock()
	defer l.hashMutex.Unlock()
	return l.lastEventHash
}

// Checkpoint returns the chain head and, when a signer is configured, a
// signature over it. Persist checkpoints outside the audit database:
// comparing a later chain against an earlier checkpoint is what makes
// tail truncation detectable (a slice alone cannot prove completeness).
func (l *AuditLogger) Checkpoint() (head string, signature string, err error) {
	head = l.HeadHash()
	if l.signer == nil {
		return head, "", nil
	}
	signature, err = l.signer.Sign([]byte("audit-checkpoint:" + head))
	return head, signature, err
}

// VerifyChain verifies hashes, linkage, and signatures of events in
// ascending chain order. It reports (as errors) unsigned events when a
// signer is configured, and notes when the slice is a partial chain
// whose anchor cannot be verified from the slice alone.
func (l *AuditLogger) VerifyChain(ctx context.Context, events []*Event) (bool, []string) {
	return l.verifyChain(events, "", -1)
}

// VerifyChainWithHead additionally checks the slice ends at the
// expected head hash (and count when >= 0), detecting tail truncation
// relative to a previously recorded checkpoint.
func (l *AuditLogger) VerifyChainWithHead(ctx context.Context, events []*Event, expectedHead string, expectedCount int) (bool, []string) {
	return l.verifyChain(events, expectedHead, expectedCount)
}

func (l *AuditLogger) verifyChain(events []*Event, expectedHead string, expectedCount int) (bool, []string) {
	if !l.enableChaining {
		return false, []string{"event chaining is disabled; chain integrity cannot be verified"}
	}
	var errors []string
	verifier, canVerify := l.signer.(Verifier)
	unsigned := 0
	var prevHash string
	for i, event := range events {
		calculatedHash, err := l.calculateEventHash(event)
		if err != nil {
			errors = append(errors, fmt.Sprintf("Event %d: failed to calculate hash: %v", i, err))
			continue
		}
		if calculatedHash != event.Hash {
			errors = append(errors, fmt.Sprintf("Event %d: hash mismatch", i))
		}
		if i == 0 && event.PrevHash != "" {
			errors = append(errors, "partial chain: first event anchors to an event outside this slice; anchor not verified")
		}
		if i > 0 && event.PrevHash != prevHash {
			errors = append(errors, fmt.Sprintf("Event %d: chain broken (prev_hash mismatch)", i))
		}
		if event.Signature == "" {
			unsigned++
		} else if canVerify {
			if !verifier.Verify([]byte(event.Hash), event.Signature) {
				errors = append(errors, fmt.Sprintf("Event %d: signature verification failed", i))
			}
		}
		prevHash = event.Hash
	}
	if l.signer != nil && unsigned > 0 {
		errors = append(errors, fmt.Sprintf("%d event(s) are unsigned although a signer is configured", unsigned))
	}
	if expectedHead != "" && prevHash != expectedHead {
		errors = append(errors, "chain head does not match expected checkpoint (possible tail truncation)")
	}
	if expectedCount >= 0 && len(events) != expectedCount {
		errors = append(errors, fmt.Sprintf("event count %d does not match expected %d (possible truncation)", len(events), expectedCount))
	}
	return len(errors) == 0, errors
}

// GenerateComplianceReport produces an internal audit summary. It is
// NOT a SOC 2, HIPAA, or GDPR attestation and makes no such claim; the
// framework argument is recorded as a label only. Events are bounded.
func (l *AuditLogger) GenerateComplianceReport(ctx context.Context, compliance string, startTime, endTime time.Time) (*ComplianceReport, error) {
	const maxReportEvents = 5000
	filter := &AuditFilter{StartTime: &startTime, EndTime: &endTime, Limit: maxReportEvents}
	events, err := l.Query(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("failed to query events: %w", err)
	}
	total, err := l.storage.Count(ctx, &AuditFilter{StartTime: &startTime, EndTime: &endTime})
	if err != nil {
		total = int64(len(events))
	}
	stats, err := l.GetStatistics(ctx, &AuditFilter{StartTime: &startTime, EndTime: &endTime})
	if err != nil {
		return nil, fmt.Errorf("failed to get statistics: %w", err)
	}
	if compliance == "" {
		compliance = "internal"
	}
	report := &ComplianceReport{
		ReportID:    fmt.Sprintf("audit-summary-%d", time.Now().Unix()),
		GeneratedAt: time.Now().UTC(),
		TimeRange:   TimeRange{Start: startTime, End: endTime},
		TotalEvents: total,
		Compliance:  compliance,
		Disclaimer: "Internal audit summary only. This report is not a SOC 2, HIPAA, or GDPR " +
			"attestation, certification, or compliance determination; it summarizes audit " +
			"events recorded by this system for the stated period.",
		Truncated:  total > int64(len(events)),
		Events:     events,
		Statistics: stats,
		Violations: []ComplianceViolation{},
	}
	report.Violations = l.checkViolations(events)
	report.Recommendations = l.generateRecommendations(events, stats)
	return report, nil
}

// checkViolations flags concrete audit signals. Failed authentication
// counts every auth-failure event type the server actually emits.
func (l *AuditLogger) checkViolations(events []*Event) []ComplianceViolation {
	var violations []ComplianceViolation
	failedAuth := 0
	for _, event := range events {
		switch {
		case event.Type == EventAuthFailed || (event.Type == EventAdminLogin && event.Result == "failure"):
			failedAuth++
		case event.Type == EventSecurityUnauthorized:
			violations = append(violations, ComplianceViolation{
				ID: "unauthorized-" + event.ID, Type: "unauthorized_access",
				Severity: SeverityCritical, Description: "Unauthorized access attempt recorded",
				EventID: event.ID, Timestamp: event.Timestamp,
				Remediation: "Review access controls and the actor involved",
			})
		case event.Type == EventSecurityTampering || event.Type == EventVerificationTampered:
			violations = append(violations, ComplianceViolation{
				ID: "tampering-" + event.ID, Type: "tampering_detected",
				Severity: SeverityCritical, Description: "Tampering signal recorded",
				EventID: event.ID, Timestamp: event.Timestamp,
				Remediation: "Investigate immediately and verify the audit chain against a checkpoint",
			})
		}
	}
	if failedAuth > 10 {
		violations = append(violations, ComplianceViolation{
			ID: fmt.Sprintf("failed-auth-%d", time.Now().Unix()), Type: "excessive_failed_auth",
			Severity:    SeverityWarning,
			Description: fmt.Sprintf("Excessive failed authentication attempts: %d", failedAuth),
			Timestamp:   time.Now().UTC(),
			Remediation: "Review source IPs/accounts; lockout and rate limiting are enforced in v0.2.0",
		})
	}
	return violations
}

func (l *AuditLogger) generateRecommendations(events []*Event, stats *EventStatistics) []string {
	var recommendations []string
	if stats.TotalEvents > 0 && stats.FailedEvents > stats.TotalEvents/10 {
		recommendations = append(recommendations,
			"High failure rate detected. Review license verification and client implementations.")
	}
	if stats.SecurityEvents > 0 {
		recommendations = append(recommendations,
			"Security events recorded. Review and investigate each incident.")
	}
	if l.signer == nil {
		recommendations = append(recommendations,
			"No audit signing key configured (LICENSE_AUDIT_SIGNING_KEY); events are hash-chained but unsigned, and tail truncation is only detectable against an externally stored checkpoint.")
	}
	return recommendations
}

// Close closes the audit logger and flushes any pending events
func (l *AuditLogger) Close() error {
	l.flushCoalescedSummaries(context.Background())
	if l.async {
		l.cancel()
		l.wg.Wait()
	}

	return l.storage.Close()
}

// Flush forces processing of all pending events (useful for async mode)
func (l *AuditLogger) Flush(ctx context.Context) error {
	l.flushCoalescedSummaries(ctx)
	if !l.async {
		return nil
	}

	// Wait for all events to be processed
	timeout := time.After(30 * time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-timeout:
			return fmt.Errorf("timeout waiting for events to flush")
		case <-ticker.C:
			if len(l.eventChan) == 0 {
				return nil
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
