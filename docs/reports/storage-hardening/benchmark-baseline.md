# Benchmark baseline

Status: **limited baseline captured on the unmodified `origin/main` implementation, plus a Phase 0 audit regression test**.

## Revision and environment

- Base SHA: `dead7ba7ae7dae31e628d83fe0dda418ec009425`.
- OS: Darwin 25.3.0; kernel reports arm64.
- Go: `go1.25.0 darwin/amd64`; `GOOS=darwin`, `GOARCH=amd64`, `CGO_ENABLED=1`.
- Benchmark CPU label: `VirtualApple @ 2.50GHz`.
- Free disk reported before tests: about 60 GiB on a 460 GiB data volume.
- Exact memory size and filesystem personality: NOT RUN (the local query did not return a usable value).
- Go build cache was redirected to `/private/tmp/keeper-baseline-gocache` because the configured user cache was not writable in the sandbox.

## Local checks before implementation

| Check | Result | Observation |
|---|---|---|
| `go test ./...` | PASS | `internal/vault` reported 49.051 s; cold dependency compilation included in wall time. |
| `go test -race ./...` | PASS | `internal/vault` reported 148.040 s. |
| `go vet ./...` | PASS | No diagnostics. |
| `make bench` | PASS | One iteration, existing 8 MiB streaming-read heap microbenchmark. |
| `make fuzz` | NOT RUN | Deferred until the harness/runtime budget is established. |
| `make build` | NOT RUN | Not yet run at Phase 0. |
| fault injection / real UI | NOT RUN | No baseline evidence. |

## Existing benchmark command and output

Command: `GOCACHE=/private/tmp/keeper-baseline-gocache GOTMPDIR=/private/tmp/keeper-baseline-tmp make bench`

```text
goos: darwin
goarch: amd64
cpu: VirtualApple @ 2.50GHz
BenchmarkStreamReadSampledHeap-8  1  530332291 ns/op  5523936 sampled-heap-delta-B  25187368 B/op  250170 allocs/op
```

This benchmark creates and reads one deterministic 8 MiB item. It samples Go `HeapAlloc`, not process RSS; it is a one-repeat microbenchmark, not a production workload. No median, variance, disk I/O, compaction throughput, index replay cost, contention, or 1/10/100 GiB result is available yet.

## Reproducible deletion experiment

`TestPVLT0003DeleteRetainsPayloadUntilCompaction` ran locally on this branch with a deterministic 1,572,864-byte test payload:

```text
initial=1704461 after-delete=1704761 after-compaction=338 bytes
```

The first full baseline test run preceded adding this audit test. The focused test passed after the test was added. This confirms tombstone append and subsequent physical reclamation for this fixture only.
