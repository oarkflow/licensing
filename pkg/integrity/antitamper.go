package integrity

// Tamper checks with honest semantics (0.2.0).
//
// Earlier versions shipped checks that always returned "passed"
// (debugger detection on macOS/Windows, VM detection, memory protection,
// binary integrity without an expected hash). Those were placebo
// security claims and have been removed or made real:
//
//   - Linux debugger detection parses TracerPid from /proc/self/status.
//   - Binary integrity compares the executable SHA-256 against an
//     operator-supplied expected hash (env LICENSE_EXPECTED_BINARY_SHA256
//     or NewTamperDetectorWithExpectedBinaryHash). Without an expected
//     hash the check reports an error and does not pass.
//   - Platforms without a real implementation report an error and do
//     not pass. A check that cannot run is never reported as clean.
//
// These checks are defense-in-depth signals for the local operator.
// They are not a trust root: an attacker who controls the machine can
// patch them out, so license decisions must rest on signatures and
// device proof, not on this package.

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ExpectedBinaryHashEnv names the env var holding the expected SHA-256
// (hex) of the running executable for the binary-integrity check.
const ExpectedBinaryHashEnv = "LICENSE_EXPECTED_BINARY_SHA256"

// TamperDetector runs a set of named checks.
type TamperDetector struct {
	checks []TamperCheck
}

// TamperCheck represents a single tampering check. Check returns
// (passed, error); an error means the check could not be performed and
// is always treated as not passed.
type TamperCheck struct {
	Name        string
	Description string
	Check       func() (bool, error)
}

// NewTamperDetector creates a detector with the default real checks.
// The binary-integrity check uses ExpectedBinaryHashEnv.
func NewTamperDetector() *TamperDetector {
	return NewTamperDetectorWithExpectedBinaryHash(strings.TrimSpace(os.Getenv(ExpectedBinaryHashEnv)))
}

// NewTamperDetectorWithExpectedBinaryHash creates a detector whose
// binary-integrity check compares against expectedBinarySHA256Hex.
// An empty expected hash makes that check fail with an error.
func NewTamperDetectorWithExpectedBinaryHash(expectedBinarySHA256Hex string) *TamperDetector {
	detector := &TamperDetector{checks: []TamperCheck{}}
	detector.AddCheck("debugger_detection", "Detect if process is being traced (Linux TracerPid)", detectDebugger)
	detector.AddCheck("binary_integrity", "Verify executable SHA-256 against operator-supplied expected hash", func() (bool, error) {
		return checkBinaryIntegrity(expectedBinarySHA256Hex)
	})
	return detector
}

// AddCheck adds a custom tampering check.
func (t *TamperDetector) AddCheck(name, description string, check func() (bool, error)) {
	t.checks = append(t.checks, TamperCheck{Name: name, Description: description, Check: check})
}

// RunChecks runs all checks. A check that errors is reported as failed.
func (t *TamperDetector) RunChecks() (*TamperDetectionResult, error) {
	result := &TamperDetectionResult{
		Timestamp: time.Now().UTC(),
		Checks:    []TamperCheckResult{},
	}
	for _, check := range t.checks {
		passed, err := check.Check()
		if err != nil {
			passed = false
		}
		checkResult := TamperCheckResult{
			Name:        check.Name,
			Description: check.Description,
			Passed:      passed,
			Timestamp:   time.Now().UTC(),
		}
		if err != nil {
			checkResult.Error = err.Error()
		}
		result.Checks = append(result.Checks, checkResult)
		if !passed {
			result.TamperingDetected = true
			result.FailedChecks++
		} else {
			result.PassedChecks++
		}
	}
	return result, nil
}

// TamperDetectionResult represents the result of tampering detection.
type TamperDetectionResult struct {
	Timestamp         time.Time           `json:"timestamp"`
	TamperingDetected bool                `json:"tampering_detected"`
	PassedChecks      int                 `json:"passed_checks"`
	FailedChecks      int                 `json:"failed_checks"`
	Checks            []TamperCheckResult `json:"checks"`
}

// TamperCheckResult represents a single check result.
type TamperCheckResult struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Passed      bool      `json:"passed"`
	Timestamp   time.Time `json:"timestamp"`
	Error       string    `json:"error,omitempty"`
}

func detectDebugger() (bool, error) {
	switch runtime.GOOS {
	case "linux":
		return detectDebuggerLinux()
	default:
		// No real implementation without platform APIs; fail closed
		// rather than claim "not debugged".
		return false, fmt.Errorf("debugger detection not implemented on %s", runtime.GOOS)
	}
}

func detectDebuggerLinux() (bool, error) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false, fmt.Errorf("failed to read /proc/self/status: %w", err)
	}
	return parseTracerPid(string(data))
}

// parseTracerPid reports passed=true only when TracerPid is present and 0.
func parseTracerPid(status string) (bool, error) {
	for _, line := range strings.Split(status, "\n") {
		if !strings.HasPrefix(line, "TracerPid:") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, "TracerPid:"))
		pid, err := strconv.Atoi(value)
		if err != nil {
			return false, fmt.Errorf("unparseable TracerPid %q", value)
		}
		return pid == 0, nil
	}
	return false, errors.New("TracerPid not found in /proc/self/status")
}

func checkBinaryIntegrity(expectedSHA256Hex string) (bool, error) {
	expected := strings.ToLower(strings.TrimSpace(expectedSHA256Hex))
	if expected == "" {
		return false, fmt.Errorf("expected binary hash not configured (set %s); refusing to claim integrity", ExpectedBinaryHashEnv)
	}
	exePath, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("failed to get executable path: %w", err)
	}
	actual, err := ChecksumFile(exePath)
	if err != nil {
		return false, fmt.Errorf("failed to checksum executable: %w", err)
	}
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(actual)), []byte(expected)) == 1, nil
}

// ContinuousMonitor periodically runs tamper checks and reports failures.
type ContinuousMonitor struct {
	detector     *TamperDetector
	interval     time.Duration
	alertChannel chan *TamperDetectionResult
	stopChannel  chan struct{}
	stopOnce     sync.Once
}

// NewContinuousMonitor creates a monitor. A non-positive interval is
// clamped to one minute.
func NewContinuousMonitor(interval time.Duration) *ContinuousMonitor {
	if interval <= 0 {
		interval = time.Minute
	}
	return &ContinuousMonitor{
		detector:     NewTamperDetector(),
		interval:     interval,
		alertChannel: make(chan *TamperDetectionResult, 10),
		stopChannel:  make(chan struct{}),
	}
}

// Start starts continuous monitoring in a goroutine.
func (m *ContinuousMonitor) Start() {
	go func() {
		ticker := time.NewTicker(m.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				result, err := m.detector.RunChecks()
				if err != nil {
					continue
				}
				if result.TamperingDetected {
					select {
					case m.alertChannel <- result:
					default:
					}
				}
			case <-m.stopChannel:
				return
			}
		}
	}()
}

// Stop stops continuous monitoring. It is safe to call more than once.
func (m *ContinuousMonitor) Stop() {
	m.stopOnce.Do(func() { close(m.stopChannel) })
}

// GetAlerts returns the alert channel.
func (m *ContinuousMonitor) GetAlerts() <-chan *TamperDetectionResult {
	return m.alertChannel
}

// CheckIntegrity runs the default checks and returns an error if any
// check fails or cannot be performed.
func CheckIntegrity() error {
	detector := NewTamperDetector()
	result, err := detector.RunChecks()
	if err != nil {
		return fmt.Errorf("integrity check failed: %w", err)
	}
	if result.TamperingDetected {
		var failed []string
		for _, check := range result.Checks {
			if !check.Passed {
				failed = append(failed, check.Name)
			}
		}
		return fmt.Errorf("integrity checks failed: %s", strings.Join(failed, ", "))
	}
	return nil
}
