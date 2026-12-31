#!/usr/bin/env python3
"""Regression guard: link a mold benchmark workload N times with tld and mold
via benchmark/bench.py and fail when the tld median exceeds RATIO times the
mold median.

The default is the firefox-release workload, five runs per linker and a 2.0x
limit.  The mold suite is external to the repository, so the guard is opt-in
in tests/run.sh (TLD_BENCH_GUARD=1) and can be run directly:

    python3 tests/bench_guard.py [TLD] --workload firefox-release

Environment: TLD, MOLD, TLD_BENCH_DIR, TLD_BENCH_WORKLOAD.

Exit status: 0 pass, 1 link failure or ratio over the limit, 2 missing tool,
suite or usage error.
"""
import argparse
import csv
import io
import math
import os
import shutil
import statistics
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRIVER = os.path.join(REPO, "benchmark", "bench.py")


def find_mold(explicit):
    if explicit:
        return explicit if os.path.isfile(explicit) and os.access(explicit, os.X_OK) else None
    for cand in (
        os.environ.get("MOLD"),
        shutil.which("ld.mold"),
        shutil.which("mold"),
        os.path.expanduser("~/.capy/work/mold-bench/bin/ld.mold"),
        os.path.expanduser("~/.capy/work/tools/mold-3.1.0-x86_64-linux/bin/ld.mold"),
    ):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def find_bench_dir(explicit):
    if explicit:
        return explicit if os.path.isdir(explicit) else None
    for cand in (
        os.environ.get("TLD_BENCH_DIR"),
        os.path.expanduser("~/.capy/work/mold-bench/suite/bench"),
    ):
        if cand and os.path.isdir(cand):
            return cand
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("tld", nargs="?", default=os.environ.get("TLD") or os.path.join(REPO, "tld"))
    ap.add_argument("--mold", default=None)
    ap.add_argument("--bench-dir", default=None)
    ap.add_argument("--workload", default=os.environ.get("TLD_BENCH_WORKLOAD", "firefox-release"))
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--ratio", type=float, default=2.0)
    args = ap.parse_args()

    tld = os.path.abspath(args.tld)
    mold = find_mold(args.mold)
    bench = find_bench_dir(args.bench_dir)
    workdir = os.path.join(bench, args.workload) if bench else None
    errors = []
    if not os.path.isfile(tld) or not os.access(tld, os.X_OK):
        errors.append("tld binary not found or not executable: %s (run make)" % tld)
    if not mold or not os.access(mold, os.X_OK):
        errors.append("mold binary not found (set MOLD or put ld.mold on PATH)")
    if not bench:
        errors.append("mold bench suite not found (set TLD_BENCH_DIR)")
    elif not os.path.isfile(os.path.join(workdir, "rsp")):
        errors.append("workload %s has no rsp under %s" % (args.workload, bench))
    if not os.path.isfile(DRIVER):
        errors.append("benchmark driver not found: %s" % DRIVER)
    if args.runs < 1:
        errors.append("--runs must be positive")
    if not math.isfinite(args.ratio) or args.ratio <= 0:
        errors.append("--ratio must be a positive finite number")
    if errors:
        for e in errors:
            sys.stderr.write("bench_guard: %s\n" % e)
        return 2

    cmd = [sys.executable, DRIVER, workdir, "-n", str(args.runs),
           "--search", bench, "--linkers", "tld=%s,mold=%s" % (tld, mold), "--csv"]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    if proc.returncode != 0:
        sys.stderr.write("bench_guard: benchmark driver failed (rc=%d)\n" % proc.returncode)
        return 1

    samples = {"tld": [], "mold": []}
    loads = []
    for row in csv.DictReader(io.StringIO(proc.stdout)):
        name = row["linker"]
        if name in samples:
            samples[name].append(float(row["seconds"]))
        if row.get("loadavg"):
            loads.append(row["loadavg"])
    if not samples["mold"] or not samples["tld"]:
        sys.stderr.write("bench_guard: missing %s samples (mold=%d tld=%d)\n"
                         % (args.workload, len(samples["mold"]), len(samples["tld"])))
        return 1

    mold_med = statistics.median(samples["mold"])
    tld_med = statistics.median(samples["tld"])
    if mold_med <= 0:
        sys.stderr.write("bench_guard: mold median is not positive\n")
        return 1
    ratio = tld_med / mold_med

    print("workload %s: %d runs per linker, last loadavg %s"
          % (args.workload, args.runs, loads[-1] if loads else "n/a"))
    print("  tld  median %.4f s  runs: %s"
          % (tld_med, " ".join("%.3f" % t for t in samples["tld"])))
    print("  mold median %.4f s  runs: %s"
          % (mold_med, " ".join("%.3f" % t for t in samples["mold"])))
    print("  ratio tld/mold %.3fx (limit %.2fx)" % (ratio, args.ratio))

    if len(samples["tld"]) != args.runs or len(samples["mold"]) != args.runs:
        print("FAIL %s: expected %d runs per linker, got mold=%d tld=%d"
              % (args.workload, args.runs, len(samples["mold"]), len(samples["tld"])))
        return 1
    if ratio > args.ratio:
        print("FAIL %s: tld median %.4f s exceeds %.2fx mold median %.4f s (ratio %.3fx)"
              % (args.workload, tld_med, args.ratio, mold_med, ratio))
        return 1
    print("ok   %s: tld median %.4f s within %.2fx mold median %.4f s (ratio %.3fx)"
          % (args.workload, tld_med, args.ratio, mold_med, ratio))
    return 0


if __name__ == "__main__":
    sys.exit(main())
