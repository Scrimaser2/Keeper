.PHONY: build macos clean test race fuzz bench large-bench lint security crash-test load-test check test-space

GO ?= go
GOFMT ?= gofmt
FUZZTIME ?= 30s
TEST_TIMEOUT ?= 30m
BENCHCOUNT ?= 3
BENCHTIME ?= 1x
TEST_DATA_DIR ?= $(shell if [ -n "$$TMPDIR" ]; then printf '%s/keeper-tests' "$$TMPDIR"; else printf '%s' '/tmp/keeper-tests'; fi)
TEST_MAX_BYTES ?= 536870912
GO_TEST_PARALLEL ?= 4
GO_PACKAGE_PARALLEL ?= 4
LOAD_FILE_COUNT ?= 1000
LOAD_COUNT ?= 1
LOAD_BENCHTIME ?= 1x
LOAD_CPU_LIMIT ?= 2
LOAD_MEMORY_LIMIT ?= 524288000
LARGE_TEST_MAX_BYTES ?= 34359738368
COMPACTION_BENCH_BYTES ?=
LARGE_BENCH_COUNT ?= 1
GOFILES := $(shell rg --files -g '*.go')

build: macos

macos:
	sh scripts/build-macos-app.sh

clean:
	rm -rf dist

test-space:
	sh scripts/check-test-space.sh "$(TEST_DATA_DIR)" "$(TEST_MAX_BYTES)"

test: test-space
	TMPDIR="$(TEST_DATA_DIR)" GOMAXPROCS="$(LOAD_CPU_LIMIT)" KEEPER_TEST_MAX_BYTES="$(TEST_MAX_BYTES)" $(GO) test -timeout="$(TEST_TIMEOUT)" -p "$(GO_PACKAGE_PARALLEL)" -parallel "$(GO_TEST_PARALLEL)" ./...

race: test-space
	TMPDIR="$(TEST_DATA_DIR)" GOMAXPROCS="$(LOAD_CPU_LIMIT)" KEEPER_TEST_MAX_BYTES="$(TEST_MAX_BYTES)" $(GO) test -race -timeout="$(TEST_TIMEOUT)" -p "$(GO_PACKAGE_PARALLEL)" -parallel "$(GO_TEST_PARALLEL)" ./...

fuzz: test-space
	TMPDIR="$(TEST_DATA_DIR)" GOMAXPROCS="$(LOAD_CPU_LIMIT)" $(GO) test ./internal/vault -run '^$$' -fuzz '^FuzzLegacyVaultDecoder$$' -fuzztime="$(FUZZTIME)"
	TMPDIR="$(TEST_DATA_DIR)" GOMAXPROCS="$(LOAD_CPU_LIMIT)" $(GO) test ./internal/vault -run '^$$' -fuzz '^FuzzStreamIndexParser$$' -fuzztime="$(FUZZTIME)"
	TMPDIR="$(TEST_DATA_DIR)" GOMAXPROCS="$(LOAD_CPU_LIMIT)" $(GO) test ./internal/vault -run '^$$' -fuzz '^FuzzStreamV3CommitParser$$' -fuzztime="$(FUZZTIME)"
	TMPDIR="$(TEST_DATA_DIR)" GOMAXPROCS="$(LOAD_CPU_LIMIT)" $(GO) test ./internal/vault -run '^$$' -fuzz '^FuzzDecryptedStreamManifest$$' -fuzztime="$(FUZZTIME)"

bench: test-space
	TMPDIR="$(TEST_DATA_DIR)" GOMAXPROCS="$(LOAD_CPU_LIMIT)" KEEPER_BENCH_FILE_COUNT="$(LOAD_FILE_COUNT)" KEEPER_TEST_MAX_BYTES="$(TEST_MAX_BYTES)" $(GO) test ./internal/vault -run '^$$' -bench '^(BenchmarkStreamReadSampledHeap|BenchmarkStreamV3IndexOpen8MiB|BenchmarkStreamV3IndexOpen31CommitDeltaChain|BenchmarkStorageUsageFiles)$$' -benchmem -benchtime="$(BENCHTIME)" -count="$(BENCHCOUNT)"

large-bench:
	@if [ -z "$(COMPACTION_BENCH_BYTES)" ]; then echo "set COMPACTION_BENCH_BYTES (for example 1073741824 for 1 GiB)" >&2; exit 2; fi
	sh scripts/check-test-space.sh "$(TEST_DATA_DIR)" "$(LARGE_TEST_MAX_BYTES)"
	TMPDIR="$(TEST_DATA_DIR)" GOMAXPROCS="$(LOAD_CPU_LIMIT)" GOMEMLIMIT="$(LOAD_MEMORY_LIMIT)" KEEPER_COMPACTION_BENCH_BYTES="$(COMPACTION_BENCH_BYTES)" KEEPER_TEST_MAX_BYTES="$(LARGE_TEST_MAX_BYTES)" $(GO) test ./internal/vault -run '^$$' -bench '^BenchmarkCompactionLarge$$' -benchmem -benchtime=1x -count="$(LARGE_BENCH_COUNT)" -v

lint:
	@format_output="$$($(GOFMT) -l $(GOFILES))"; if [ -n "$$format_output" ]; then printf '%s\n' "$$format_output"; exit 1; fi
	$(GO) vet ./...

security:
	$(GO) mod verify
	sh scripts/security-check.sh

crash-test: test-space
	TMPDIR="$(TEST_DATA_DIR)" GOMAXPROCS="$(LOAD_CPU_LIMIT)" KEEPER_TEST_MAX_BYTES="$(TEST_MAX_BYTES)" $(GO) test ./internal/vault -run '^(TestCrashConsistency.*|TestPasswordChangeRejectsUnauthenticatedGenerationOverflow)$$' -count=1

load-test: test-space
	TMPDIR="$(TEST_DATA_DIR)" GOMAXPROCS="$(LOAD_CPU_LIMIT)" GOMEMLIMIT="$(LOAD_MEMORY_LIMIT)" KEEPER_BENCH_FILE_COUNT="$(LOAD_FILE_COUNT)" KEEPER_TEST_MAX_BYTES="$(TEST_MAX_BYTES)" $(GO) test ./internal/vault -run '^$$' -bench '^(BenchmarkStreamV3IndexOpen31CommitDeltaChain|BenchmarkStorageUsageFiles)$$' -benchmem -benchtime="$(LOAD_BENCHTIME)" -count="$(LOAD_COUNT)" -parallel="$(GO_TEST_PARALLEL)"

check:
	$(MAKE) lint
	$(MAKE) security
	$(MAKE) test
