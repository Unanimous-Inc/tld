#!/usr/bin/env bash
# Link the mold release workloads with two tld builds and compare the outputs
# byte-for-byte.
#
#   bench/correctness.sh <baseline-tld> <candidate-tld> [suite-dir]
#
# The suite directory is the mold benchmark tree holding the nine release
# workload folders (default: ~/.capy/work/mold-bench/suite/bench).  Prints one
# CSV row per workload and exits nonzero when the candidate fails to link or
# produces a different file than the baseline.  When the baseline build is not
# deterministic on a workload (it differs from itself on a second link), the
# row says so instead of counting the workload as a candidate diff.
set -u

if [ "$#" -lt 2 ]; then
    echo "usage: $0 <baseline-tld> <candidate-tld> [suite-dir]" >&2
    exit 2
fi

BASE=$(readlink -f "$1") || exit 2
CAND=$(readlink -f "$2") || exit 2
SUITE=${3:-"$HOME/.capy/work/mold-bench/suite/bench"}
PROJECTS=${PROJECTS:-"blender-release chrome-release-x86_64 clang-release clickhouse-release firefox-release godot-release libmergedlo.so-release pytorch-release tensorflow-release"}

for bin in "$BASE" "$CAND"; do
    if [ ! -x "$bin" ]; then
        echo "not executable: $bin" >&2
        exit 2
    fi
done

out_list() {
    local p="$1"
    (cd "$p/out" && find . -maxdepth 1 -type f -printf '%f\n' | sort)
}

out_hash() {
    local p="$1" f
    (
        cd "$p/out" || exit 1
        for f in $(find . -maxdepth 1 -type f -printf '%f\n' | sort); do
            sha256sum -- "$f"
        done
    ) | sha256sum | cut -d' ' -f1
}

out_bytes() {
    local p="$1"
    find "$p/out" -maxdepth 1 -type f -printf '%s\n' | awk '{s+=$1} END {print s+0}'
}

link_one() {
    local ld="$1" p="$2"
    rm -f "$p"/out/*
    (cd "$p" && "$ld" @rsp >/dev/null 2>&1)
}

printf 'project,base_rc,cand_rc,base_bytes,cand_bytes,base_sha256,cand_sha256,result\n'
diffs=0
for name in $PROJECTS; do
    p="$SUITE/$name"
    if [ ! -f "$p/rsp" ]; then
        echo "missing workload: $p" >&2
        exit 2
    fi
    mkdir -p "$p/out"

    link_one "$BASE" "$p"
    brc=$?
    bbytes=$(out_bytes "$p")
    bsha=$(out_hash "$p")
    blink=$(out_list "$p")

    link_one "$CAND" "$p"
    crc=$?
    cbytes=$(out_bytes "$p")
    csha=$(out_hash "$p")
    clink=$(out_list "$p")

    result=match
    if [ "$brc" -ne 0 ] || [ "$crc" -ne 0 ] || [ "$blink" != "$clink" ] \
        || [ "$bbytes" != "$cbytes" ] || [ "$bsha" != "$csha" ]; then
        link_one "$BASE" "$p"
        brc2=$?
        b2sha=$(out_hash "$p")
        if [ "$brc2" -eq 0 ] && [ "$b2sha" != "$bsha" ]; then
            result=nondeterministic
        else
            result=diff
        fi
        diffs=$((diffs + 1))
    fi
    printf '%s,%d,%d,%d,%d,%s,%s,%s\n' \
        "$name" "$brc" "$crc" "$bbytes" "$cbytes" "$bsha" "$csha" "$result"
    rm -f "$p"/out/*
done

if [ "$diffs" -ne 0 ]; then
    echo "$diffs workload(s) did not match" >&2
    exit 1
fi
exit 0
