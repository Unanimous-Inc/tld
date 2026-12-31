#!/usr/bin/env bash
# Train the PGO profile on real link workloads instead of the test suite.
#
# Each argument, or the colon-separated TLD_WORKLOADS list when given none, is
# a directory holding an `rsp` response file; the instrumented ./tld links it
# once. Used as the training step of the default build:
#
#   make PGO_TRAIN="bash bench/pgo-train.sh /path/to/firefox-release ..."
#
# The profile is written by the instrumented binary on exit, so a directory
# whose command fails, or that ends in _exit() without flushing, contributes
# nothing.
set -euo pipefail
cd "$(dirname "$0")/.."
TLD="$PWD/tld"
if [ "$#" -eq 0 ]; then
    IFS=: read -r -a dirs <<< "${TLD_WORKLOADS:-}"
else
    dirs=("$@")
fi
if [ "${#dirs[@]}" -eq 0 ]; then
    echo "pgo-train: pass workload directories or set TLD_WORKLOADS" >&2
    exit 1
fi
for d in "${dirs[@]}"; do
    if [ ! -f "$d/rsp" ]; then
        echo "pgo-train: $d has no rsp file" >&2
        exit 1
    fi
    echo "pgo-train: $d"
    (cd "$d" && "$TLD" @rsp)
done
