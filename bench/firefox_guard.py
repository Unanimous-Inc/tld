#!/usr/bin/env python3
"""Regression guard: fail when tld's firefox-release link median exceeds 2x mold's."""
import argparse
import math
import os
import shutil
import statistics
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_WORKLOAD = os.path.expanduser("~/.capy/work/mold-bench/suite/bench/firefox-release")


def executable(path):
    return os.path.isfile(path) and os.access(path, os.X_OK)


def find_mold():
    for name in ("MOLD_BIN", "MOLD"):
        override = os.environ.get(name)
        if override:
            override = os.path.abspath(os.path.expanduser(override))
            if not executable(override):
                raise SystemExit(f"{name} is not an executable file: {override}")
            return override
    for cand in (
        shutil.which("ld.mold"),
        shutil.which("mold"),
        os.path.expanduser("~/.capy/work/tools/mold-3.1.0-x86_64-linux/bin/ld.mold"),
    ):
        if cand and executable(cand):
            return os.path.abspath(cand)
    return None


def clear_out(cwd):
    outdir = os.path.join(cwd, "out")
    os.makedirs(outdir, exist_ok=True)
    for name in os.listdir(outdir):
        path = os.path.join(outdir, name)
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)
    return outdir


def timed(linker, cwd):
    outdir = clear_out(cwd)
    t0 = time.perf_counter()
    p = subprocess.run([linker, "@rsp"], cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
    dt = time.perf_counter() - t0
    if p.returncode != 0:
        sys.stderr.write(p.stderr.decode(errors="replace"))
        raise SystemExit(f"{linker} failed on firefox-release with exit {p.returncode}")
    if not os.listdir(outdir):
        raise SystemExit(f"{linker} wrote no output to {outdir}")
    return dt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workload", default=os.environ.get("FIREFOX_BENCH", DEFAULT_WORKLOAD))
    ap.add_argument("--tld", default=os.environ.get("TLD_BIN", os.path.join(REPO, "tld")))
    ap.add_argument("--mold", default=None)
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--limit", type=float, default=2.0)
    args = ap.parse_args()

    args.workload = os.path.abspath(os.path.expanduser(args.workload))
    args.tld = os.path.abspath(os.path.expanduser(args.tld))
    if not os.path.isfile(os.path.join(args.workload, "rsp")):
        raise SystemExit(f"firefox-release workload (rsp) not found at {args.workload}; set FIREFOX_BENCH or pass --workload")
    if not executable(args.tld):
        raise SystemExit(f"tld binary not found or not executable at {args.tld}; run make first")
    if args.mold:
        mold = os.path.abspath(os.path.expanduser(args.mold))
        if not executable(mold):
            raise SystemExit(f"--mold is not an executable file: {mold}")
    else:
        mold = find_mold()
    if not mold:
        raise SystemExit("mold not found; set MOLD_BIN or pass --mold")
    if args.reps < 1:
        raise SystemExit("--reps must be at least 1")
    if not math.isfinite(args.limit) or args.limit <= 0:
        raise SystemExit("--limit must be a positive finite number")

    tld_times = []
    mold_times = []
    for i in range(args.reps):
        mold_times.append(timed(mold, args.workload))
        tld_times.append(timed(args.tld, args.workload))
        load = open("/proc/loadavg").read().split()[:3]
        print(
            f"run {i + 1}/{args.reps}: mold {mold_times[-1] * 1000:.0f} ms, "
            f"tld {tld_times[-1] * 1000:.0f} ms, load {' '.join(load)}",
            flush=True,
        )

    mold_med = statistics.median(mold_times)
    tld_med = statistics.median(tld_times)
    ratio = tld_med / mold_med
    print(f"firefox-release medians over {args.reps}: mold {mold_med * 1000:.0f} ms, tld {tld_med * 1000:.0f} ms, tld/mold {ratio:.2f}x")
    if tld_med > args.limit * mold_med:
        print(f"FAIL: tld median exceeds {args.limit:.2f}x mold ({ratio:.2f}x)")
        return 1
    print(f"PASS: tld median is within {args.limit:.2f}x mold ({ratio:.2f}x)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
