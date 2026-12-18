#!/bin/sh
set -eu

TEST_DATA_DIR=${1:?usage: check-test-space.sh DIRECTORY MAX_BYTES}
MAX_BYTES=${2:?usage: check-test-space.sh DIRECTORY MAX_BYTES}

case "$MAX_BYTES" in
	''|*[!0-9]*) echo "MAX_BYTES must be a positive integer" >&2; exit 2 ;;
esac
if [ "$MAX_BYTES" -le 0 ]; then
	echo "MAX_BYTES must be a positive integer" >&2
	exit 2
fi

mkdir -p "$TEST_DATA_DIR"
if [ ! -w "$TEST_DATA_DIR" ]; then
	echo "test data directory is not writable: $TEST_DATA_DIR" >&2
	exit 1
fi

AVAILABLE_KIB=$(df -Pk "$TEST_DATA_DIR" | awk 'END { print $4 }')
REQUIRED_KIB=$(((MAX_BYTES + 1023) / 1024))
if [ -z "$AVAILABLE_KIB" ] || [ "$AVAILABLE_KIB" -lt "$REQUIRED_KIB" ]; then
	echo "insufficient free space for local test budget: need $REQUIRED_KIB KiB, available ${AVAILABLE_KIB:-unknown} KiB in $TEST_DATA_DIR" >&2
	exit 1
fi
printf 'Test space preflight: %s KiB available; %s KiB budget in %s\n' "$AVAILABLE_KIB" "$REQUIRED_KIB" "$TEST_DATA_DIR"
