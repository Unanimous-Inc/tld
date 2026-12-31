#!/usr/bin/env bash
# Link the mold benchmark workloads with tld and check each linked binary
# starts (--version). The suite lives outside the repository; point BENCH at
# it (default: ~/.capy/work/mold-bench/suite/bench).
#
# Usage: bench/smoke.sh [workload ...]
set -uo pipefail
cd "$(dirname "$0")/.."
TLD="$PWD/tld"
BENCH=$(readlink -f "${BENCH:-$HOME/.capy/work/mold-bench/suite/bench}")
OUT="$PWD/tests/out/bench-smoke"

if [ ! -x "$TLD" ]; then echo "smoke: $TLD not built" >&2; exit 2; fi
if [ $# -eq 0 ]; then
    set -- firefox-release blender-release chrome-release-x86_64
fi
mkdir -p "$OUT"

runtime_path() {
    local dir="$1" d p=""
    for d in "$dir/lib/x86_64-linux-gnu" "$dir/usr/lib/x86_64-linux-gnu" "$dir/lib64" \
             "$dir"/*/obj-release/dist/bin; do
        [ -d "$d" ] && p="${p:+$p:}$d"
    done
    printf '%s' "$p"
}

pass=0; fail=0
for w in "$@"; do
    dir="$BENCH/$w"
    if [ ! -f "$dir/rsp" ]; then
        echo "FAIL $w: no suite at $dir"
        fail=$((fail + 1)); continue
    fi
    out="$OUT/$w"
    rsp="$OUT/$w.rsp"
    rm -f "$out"
    awk -v old="out/$w" -v new="$out" '
        prev == "-o" { print new; prev = ""; next }
        { print; prev = $0 }
    ' "$dir/rsp" > "$rsp"
    t0=$(date +%s%N)
    if ! ( cd "$dir" && "$TLD" @"$rsp" >"$OUT/$w.link.log" 2>&1 ); then
        echo "FAIL $w link (see $OUT/$w.link.log)"
        fail=$((fail + 1)); continue
    fi
    t1=$(date +%s%N)
    ms=$(( (t1 - t0) / 1000000 ))
    lp=$(runtime_path "$dir")
    ver=$( cd "$dir" && LD_LIBRARY_PATH="${lp}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" timeout --kill-after=5 60 "$out" --version 2>&1 )
    rc=$?
    line=$(printf '%s\n' "$ver" | head -1)
    if [ "$rc" -eq 0 ] && [ -n "$line" ]; then
        echo "ok   $w link=${ms}ms version=$line"
        pass=$((pass + 1))
    else
        echo "FAIL $w link=${ms}ms version rc=$rc${line:+ out=$line}"
        fail=$((fail + 1))
    fi
done
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
