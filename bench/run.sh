#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -f bench/corpus/gen/large/manifest.json ]; then
  python3 bench/gen_corpus.py
fi
exec python3 bench/bench.py "$@"
