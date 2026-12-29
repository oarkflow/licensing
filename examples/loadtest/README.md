# Load test example

Bounded, stdlib-only load tester for a running licensing server. It lives in
the main module (no separate `go.mod`), so from the repository root:

```sh
go run ./examples/loadtest -scenario health -duration 10s -concurrency 20
go run ./examples/loadtest -base http://127.0.0.1:6601 -scenario challenge -duration 10s -concurrency 50
go run ./examples/loadtest -scenario login -username admin -password 'your-admin-password' -duration 10s -concurrency 20
go run ./examples/loadtest -scenario mixed -duration 30s -concurrency 50
```

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `-base` | `http://127.0.0.1:6601` | Server base URL. Non-loopback prints a warning. |
| `-duration` | `10s` | Test length, hard-capped at `120s`. |
| `-concurrency` | `20` | Concurrent workers, hard-capped at `500`. |
| `-scenario` | `health` | See below. |
| `-username` / `-password` | `admin` / first-run example password | Admin credentials for `login`/`mixed`. Pass your own; the default only matches `examples/first-run`. |

## Scenarios

- `health` — `GET /health`. Cheapest path; an upper bound, not capacity.
- `challenge` — `POST /api/device/challenge {"purpose":"activate"}`. Creates
  an in-memory device challenge (5-minute TTL, capped outstanding count).
- `login` — `POST /api/auth/login`. Includes password hashing, so it is
  deliberately expensive; expect far lower rps than `health`.
- `mixed` — round-robin `health` / `challenge` / `login`.
- `activate-invalid` — `POST /api/activate` with an **invalid** device proof.
  Exercises client rate limiting + request validation only. It does **not**
  measure successful activation (that needs a signed device proof; see the
  `licensing-go` device-proof example used by `examples/first-run`).
- `verify-invalid` — `POST /api/verify` with an invalid device proof. Same
  caveat.

## Reading the output

```
scenario=health base=http://127.0.0.1:6601 duration=10s concurrency=20
requests=12345 elapsed=10.001s rps=1234.4
latency p50=1.2ms p95=3.4ms p99=5.6ms max=42ms
status: 200=12345
RESULT: OK (...)
```

- `rps` is completed requests / elapsed wall time (closed-loop: workers send
  the next request only after the previous response, so rps falls as latency
  rises — this is not an open-loop arrival-rate test).
- Percentiles are nearest-rank over completed requests. Requests still in
  flight when the duration ends are excluded.
- `status` counts every HTTP status. `429` means rate limiting engaged —
  expected for `challenge`/`login`/`activate-invalid` from one IP at high
  concurrency, and itself a useful signal (the limiter works). `401` on
  `login` means wrong credentials. Any `5xx` or transport error makes the
  tool exit non-zero with `RESULT: FAIL`.

## Caveats (read before quoting numbers)

- **Shared-VM / loopback numbers are not production capacity.** Client and
  server compete for the same CPU; loopback removes network latency; SQLite
  on local disk differs from your deployment storage. Re-run on hardware and
  topology resembling production before making capacity claims.
- A single source IP hits per-IP rate limits that real distributed clients
  would not. High `429` counts measure the limiter, not the handler.
- `login` throughput is bounded by password-hash cost by design; do not
  "fix" it by weakening hashing.
- Only load-test servers you own and are authorised to test.
