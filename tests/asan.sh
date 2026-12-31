#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
logdir=$(mktemp -d)
trap 'rm -rf "$logdir"' EXIT
if [ -z "${ASAN_OPTIONS:-}" ]; then ASAN_OPTIONS="detect_leaks=0"; fi
export ASAN_OPTIONS="$ASAN_OPTIONS:log_path=$logdir/asan"
export TLD_TEST_CFLAGS="-fsanitize=address -fno-omit-frame-pointer ${TLD_TEST_CFLAGS:-}"
rc=0
bash tests/run.sh || rc=$?
status=$rc
for f in "$logdir"/asan.*; do
    [ -e "$f" ] || continue
    grep -q -e 'ERROR: AddressSanitizer' -e 'ERROR: LeakSanitizer' "$f" || continue
    echo "asan-test: sanitizer report in $f:" >&2
    cat "$f" >&2
    status=1
done
exit "$status"
