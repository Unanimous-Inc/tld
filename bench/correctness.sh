#!/usr/bin/env bash
# Link the mold release workloads with two tld builds and compare the outputs
# byte-for-byte.
#
#   bench/correctness.sh <baseline-tld> <candidate-tld> [suite-dir]
#
# The suite directory is the mold benchmark tree holding the nine release
# workload folders (default: ~/.capy/work/mold-bench/suite/bench).  Prints one
# CSV row per workload and exits nonzero when any row is not a match.  A row is
# `match` only when both links succeed, both write at least one output file
# with the same names, and the file contents are identical.  When the baseline
# build is not deterministic on a workload (it differs from itself on a second
# link), the row says `nondeterministic` instead of counting the workload as a
# candidate diff.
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

clean_out() {
    local p="$1"
    find "$p/out/." -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + || return 1
}

out_list() {
    local p="$1"
    (cd "$p/out" && find . -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort)
}

out_hash() {
    local p="$1" listing
    listing=$(
        cd "$p/out" || exit 1
        find . -maxdepth 1 -type f -print0 | LC_ALL=C sort -z |
            xargs -0 -r sha256sum --
    ) || return 1
    printf '%s\n' "$listing" | sha256sum | cut -d' ' -f1
}

out_bytes() {
    local p="$1" sizes
    sizes=$(find "$p/out/." -maxdepth 1 -type f -printf '%s\n') || return 1
    printf '%s\n' "$sizes" | awk '{s+=$1} END {print s+0}'
}

link_one() {
    local ld="$1" p="$2"
    clean_out "$p" || return 3
    (cd "$p" && "$ld" @rsp >/dev/null 2>&1)
}

printf 'project,base_rc,cand_rc,base_bytes,cand_bytes,base_sha256,cand_sha256,result\n'
bad=0
for name in $PROJECTS; do
    p="$SUITE/$name"
    if [ ! -f "$p/rsp" ]; then
        echo "missing workload: $p" >&2
        exit 2
    fi
    mkdir -p "$p/out"

    link_one "$BASE" "$p"
    brc=$?
    bbytes=$(out_bytes "$p") || bbytes=
    bsha=$(out_hash "$p") || bsha=
    blink=$(out_list "$p")

    link_one "$CAND" "$p"
    crc=$?
    cbytes=$(out_bytes "$p") || cbytes=
    csha=$(out_hash "$p") || csha=
    clink=$(out_list "$p")

    result=diff
    if [ "$brc" -eq 0 ] && [ "$crc" -eq 0 ] && [ -z "$blink" ] && [ -z "$clink" ]; then
        result=no_output
    elif [ "$brc" -eq 0 ] && [ "$crc" -eq 0 ] && [ -n "$blink" ] \
        && [ "$blink" = "$clink" ] && [ -n "$bbytes" ] && [ "$bbytes" = "$cbytes" ] \
        && [ -n "$bsha" ] && [ "$bsha" = "$csha" ]; then
        result=match
    elif [ "$brc" -eq 0 ] && [ "$crc" -eq 0 ] && [ -n "$blink" ] \
        && [ "$blink" = "$clink" ] && [ -n "$bbytes" ] && [ -n "$cbytes" ] \
        && [ -n "$bsha" ] && [ -n "$csha" ]; then
        link_one "$BASE" "$p"
        brc2=$?
        b2sha=$(out_hash "$p") || b2sha=
        if [ "$brc2" -eq 0 ] && [ -n "$b2sha" ] && [ "$b2sha" != "$bsha" ]; then
            result=nondeterministic
        fi
    fi
    case "$result" in
        match|nondeterministic) ;;
        *) bad=$((bad + 1)) ;;
    esac
    printf '%s,%d,%d,%d,%d,%s,%s,%s\n' \
        "$name" "$brc" "$crc" "$bbytes" "$cbytes" "$bsha" "$csha" "$result"
    clean_out "$p" || exit 2
done

if [ "$bad" -ne 0 ]; then
    echo "$bad workload(s) did not match" >&2
    exit 1
fi
exit 0
