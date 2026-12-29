// Command loadtest is a bounded, stdlib-only load tester for a running
// licensing server. It is part of the main module on purpose:
//
//	go run ./examples/loadtest -scenario health -duration 10s -concurrency 20
//
// Scenarios:
//
//	health           GET  /health
//	challenge        POST /api/device/challenge {"purpose":"activate"}
//	login            POST /api/auth/login (admin credentials via flags)
//	mixed            round-robin health / challenge / login
//	activate-invalid POST /api/activate with an invalid device proof.
//	                 This exercises rate limiting + request validation
//	                 ONLY. It does NOT measure successful activation;
//	                 real activation needs a signed device proof (see
//	                 the licensing-go device-proof example).
//	verify-invalid   POST /api/verify with an invalid device proof.
//	                 Same caveat as activate-invalid.
//
// Safety bounds: duration is capped at 120s, concurrency at 500, each
// request has a 10s timeout, and a non-loopback -base prints a loud
// warning (load-testing a server you do not own is not supported).
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxDuration    = 120 * time.Second
	maxConcurrency = 500
)

type result struct {
	latency time.Duration
	status  int // 0 = transport error
	err     string
}

type requestSpec struct {
	name   string
	method string
	path   string
	body   []byte
}

func main() {
	base := flag.String("base", "http://127.0.0.1:6601", "server base URL")
	duration := flag.Duration("duration", 10*time.Second, "test duration (capped at 120s)")
	concurrency := flag.Int("concurrency", 20, "concurrent workers (capped at 500)")
	scenario := flag.String("scenario", "health", "health|challenge|login|mixed|activate-invalid|verify-invalid")
	username := flag.String("username", "admin", "admin username for login/mixed scenarios")
	password := flag.String("password", "admin-password-123", "admin password for login/mixed scenarios (first-run example default; pass your own)")
	flag.Parse()

	if *duration <= 0 {
		fmt.Fprintln(os.Stderr, "loadtest: -duration must be > 0")
		os.Exit(2)
	}
	if *duration > maxDuration {
		fmt.Fprintf(os.Stderr, "loadtest: -duration %s exceeds cap, clamping to %s\n", *duration, maxDuration)
		*duration = maxDuration
	}
	if *concurrency < 1 {
		fmt.Fprintln(os.Stderr, "loadtest: -concurrency must be >= 1")
		os.Exit(2)
	}
	if *concurrency > maxConcurrency {
		fmt.Fprintf(os.Stderr, "loadtest: -concurrency %d exceeds cap, clamping to %d\n", *concurrency, maxConcurrency)
		*concurrency = maxConcurrency
	}
	trimmedBase := strings.TrimRight(strings.TrimSpace(*base), "/")
	u, err := url.Parse(trimmedBase)
	if err != nil || u.Scheme == "" || u.Host == "" {
		fmt.Fprintf(os.Stderr, "loadtest: invalid -base %q\n", *base)
		os.Exit(2)
	}
	if !isLoopbackHost(u.Hostname()) {
		fmt.Fprintf(os.Stderr, "WARNING: -base host %q is NOT loopback. Only load-test servers you own and are authorised to test; results also include network latency.\n", u.Hostname())
	}

	specs, err := scenarioSpecs(*scenario, *username, *password)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loadtest: %v\n", err)
		os.Exit(2)
	}
	if *scenario == "activate-invalid" || *scenario == "verify-invalid" {
		fmt.Println("NOTE: invalid-proof scenario — measures rate-limit + validation path only, NOT successful activation/verification.")
	}

	transport := &http.Transport{
		MaxIdleConns:        *concurrency * 2,
		MaxIdleConnsPerHost: *concurrency * 2,
		IdleConnTimeout:     30 * time.Second,
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	fmt.Printf("scenario=%s base=%s duration=%s concurrency=%d\n", *scenario, trimmedBase, *duration, *concurrency)

	ctx, cancel := context.WithTimeout(context.Background(), *duration)
	defer cancel()

	var counter atomic.Uint64
	results := make(chan result, 4096)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				spec := specs[counter.Add(1)%uint64(len(specs))]
				results <- doRequest(ctx, client, trimmedBase, spec)
			}
		}()
	}
	go func() { wg.Wait(); close(results) }()

	var latencies []time.Duration
	statusCounts := map[int]int{}
	errorCounts := map[string]int{}
	total := 0
	for r := range results {
		if strings.HasPrefix(r.err, "context deadline") {
			continue // test ended mid-request; not a server result
		}
		total++
		latencies = append(latencies, r.latency)
		statusCounts[r.status]++
		if r.err != "" {
			errorCounts[r.err]++
		}
	}
	elapsed := time.Since(start)

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	fmt.Printf("requests=%d elapsed=%s rps=%.1f\n", total, elapsed.Round(time.Millisecond), float64(total)/elapsed.Seconds())
	if len(latencies) > 0 {
		fmt.Printf("latency p50=%s p95=%s p99=%s max=%s\n",
			percentile(latencies, 50).Round(time.Microsecond),
			percentile(latencies, 95).Round(time.Microsecond),
			percentile(latencies, 99).Round(time.Microsecond),
			latencies[len(latencies)-1].Round(time.Microsecond))
	}
	codes := make([]int, 0, len(statusCounts))
	for c := range statusCounts {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	parts := make([]string, 0, len(codes))
	for _, c := range codes {
		label := fmt.Sprintf("%d", c)
		if c == 0 {
			label = "transport-error"
		}
		parts = append(parts, fmt.Sprintf("%s=%d", label, statusCounts[c]))
	}
	fmt.Printf("status: %s\n", strings.Join(parts, " "))
	if len(errorCounts) > 0 {
		keys := make([]string, 0, len(errorCounts))
		for k := range errorCounts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("error x%d: %s\n", errorCounts[k], k)
		}
	}
	// Fail closed for scripting: any 5xx or transport error is a failure.
	for c, n := range statusCounts {
		if (c == 0 || c >= 500) && n > 0 {
			fmt.Println("RESULT: FAIL (5xx or transport errors present)")
			os.Exit(1)
		}
	}
	fmt.Println("RESULT: OK (no 5xx / transport errors; 4xx such as 401/429 may be expected — see README)")
}

func scenarioSpecs(scenario, username, password string) ([]requestSpec, error) {
	health := requestSpec{name: "health", method: http.MethodGet, path: "/health"}
	challenge := requestSpec{name: "challenge", method: http.MethodPost, path: "/api/device/challenge", body: []byte(`{"purpose":"activate"}`)}
	login := requestSpec{name: "login", method: http.MethodPost, path: "/api/auth/login",
		body: []byte(fmt.Sprintf(`{"username":%q,"password":%q}`, username, password))}
	activateInvalid := requestSpec{name: "activate-invalid", method: http.MethodPost, path: "/api/activate",
		body: []byte(`{"license_key":"LOADTEST-INVALID","email":"loadtest@example.com","device_proof":{"purpose":"activate","challenge_id":"invalid","nonce":"invalid","signature":"invalid"}}`)}
	verifyInvalid := requestSpec{name: "verify-invalid", method: http.MethodPost, path: "/api/verify",
		body: []byte(`{"license_key":"LOADTEST-INVALID","device_proof":{"purpose":"verify","challenge_id":"invalid","nonce":"invalid","signature":"invalid"}}`)}
	switch scenario {
	case "health":
		return []requestSpec{health}, nil
	case "challenge":
		return []requestSpec{challenge}, nil
	case "login":
		return []requestSpec{login}, nil
	case "mixed":
		return []requestSpec{health, challenge, login}, nil
	case "activate-invalid":
		return []requestSpec{activateInvalid}, nil
	case "verify-invalid":
		return []requestSpec{verifyInvalid}, nil
	default:
		return nil, fmt.Errorf("unknown -scenario %q (want health|challenge|login|mixed|activate-invalid|verify-invalid)", scenario)
	}
}

func doRequest(ctx context.Context, client *http.Client, base string, spec requestSpec) result {
	var body io.Reader
	if spec.body != nil {
		body = bytes.NewReader(spec.body)
	}
	req, err := http.NewRequestWithContext(ctx, spec.method, base+spec.path, body)
	if err != nil {
		return result{err: err.Error()}
	}
	if spec.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// Login may enforce Origin/CSRF checks; send the base as Origin.
	req.Header.Set("Origin", base)
	req.Header.Set("User-Agent", "licensing-loadtest")
	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start)
	if err != nil {
		if ctx.Err() != nil {
			// Deadline hit mid-flight: still count it, labelled.
			return result{latency: latency, status: 0, err: "context deadline (test ended mid-request)"}
		}
		return result{latency: latency, status: 0, err: err.Error()}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return result{latency: latency, status: resp.StatusCode}
}

func percentile(sorted []time.Duration, p int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	// Nearest-rank.
	idx := (p*len(sorted) + 99) / 100
	if idx < 1 {
		idx = 1
	}
	if idx > len(sorted) {
		idx = len(sorted)
	}
	return sorted[idx-1]
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
