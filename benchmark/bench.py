#!/usr/bin/env python3
"""Time one mold-suite workload across linkers and print per-linker medians.

The suite defaults to ~/.capy/work/mold-bench/suite/bench; each workload is a
directory holding an ELF link line in `rsp` and an `out` directory the link
writes into. Runs are interleaved by round so load drift hits every linker
equally, and each run's sample carries the load average observed after it.
"""
import argparse
import glob
import os
import platform
import shutil
import statistics
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SUITE = os.path.expanduser("~/.capy/work/mold-bench/suite/bench")


def loadavg():
    with open("/proc/loadavg") as f:
        return " ".join(f.read().split()[:3])


def find_mold():
    cands = [
        os.environ.get("MOLD"),
        shutil.which("ld.mold"),
        shutil.which("mold"),
        os.path.expanduser("~/.capy/work/mold-bench/bin/ld.mold"),
        os.path.expanduser("~/.capy/work/tools/mold-3.1.0-x86_64-linux/bin/ld.mold"),
    ]
    for c in cands:
        if c and os.path.exists(c):
            return c
    return None


def resolve_linkers(specs):
    """Parse `name=path` or bare names (`tld`, `mold`, `lld`, or a path)."""
    out = []
    for spec in specs:
        if "=" in spec:
            name, path = spec.split("=", 1)
        elif spec in ("tld",):
            name, path = "tld", os.path.join(REPO, "tld")
        elif spec in ("mold", "ld.mold"):
            name, path = "mold", find_mold()
        elif spec in ("lld", "ld.lld"):
            name, path = "lld", shutil.which("ld.lld")
        elif os.path.sep in spec:
            name, path = os.path.basename(spec), spec
        else:
            name, path = spec, shutil.which(spec)
        if not path or not os.path.exists(path):
            raise SystemExit(f"linker not found: {spec}")
        out.append((name, path))
    return out


def settle():
    os.sync()
    time.sleep(1)
    while True:
        with open("/proc/meminfo") as f:
            dirty = next(int(l.split()[1]) for l in f if l.startswith("Dirty:"))
        if dirty < 500000:
            return
        time.sleep(2)


def clear_out(wdir):
    outdir = os.path.join(wdir, "out")
    os.makedirs(outdir, exist_ok=True)
    for p in glob.glob(os.path.join(outdir, "*")):
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.unlink(p)


def run_once(name, path, wdir, do_settle):
    if do_settle:
        settle()
    clear_out(wdir)
    cmd = [os.path.abspath(path), "@rsp"]
    if "mold" in os.path.basename(path):
        cmd.append("--no-fork")
    t0 = time.perf_counter_ns()
    p = subprocess.run(cmd, cwd=wdir, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    dt = (time.perf_counter_ns() - t0) / 1e9
    return dt, p.returncode, p.stderr.decode(errors="replace"), loadavg()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("workload", nargs="+", help="workload directory name, or a path to one")
    ap.add_argument("-n", "--runs", type=int, default=5, help="measured runs per linker (default 5)")
    ap.add_argument("--warmup", type=int, default=0, help="untimed runs before the measured ones")
    ap.add_argument("--search", "--suite", dest="suite", default=os.environ.get("MOLD_BENCH_SUITE", DEFAULT_SUITE),
                    help="suite root holding workload directories (default: %(default)s)")
    ap.add_argument("--linkers", default="tld,mold",
                    help="comma list of name=path, or tld/mold/lld; default: tld,mold")
    ap.add_argument("--settle", action="store_true", help="sync and wait out dirty writeback before each run")
    ap.add_argument("--csv", action="store_true", help="print only result rows, no summary")
    args = ap.parse_args()

    linkers = resolve_linkers([s for s in args.linkers.split(",") if s])
    rows = []
    header = f"{'workload':<24} {'linker':<8} {'run':>4} {'seconds':>9} {'rc':>3} {'loadavg'}"
    if not args.csv:
        print(f"# host={platform.node()} runs={args.runs} warmup={args.warmup}")
        print(header)
    failed = False
    summaries = []
    errors = []
    for wl in args.workload:
        wdir = wl if os.path.isdir(wl) else os.path.join(args.suite, wl)
        if not os.path.isfile(os.path.join(wdir, "rsp")):
            raise SystemExit(f"no rsp in workload {wdir}")
        wname = os.path.basename(os.path.normpath(wdir))
        samples = {name: [] for name, _ in linkers}
        for name, path in linkers:
            for _ in range(args.warmup):
                run_once(name, path, wdir, args.settle)
        for i in range(1, args.runs + 1):
            for name, path in linkers:
                dt, rc, err, load = run_once(name, path, wdir, args.settle)
                if rc != 0:
                    failed = True
                    errors.append(f"{wname}/{name}: rc={rc} {err.strip()[:300]}")
                    continue
                samples[name].append(dt)
                rows.append((wname, name, i, dt, rc, load))
                if not args.csv:
                    print(f"{wname:<24} {name:<8} {i:>4} {dt:>9.3f} {rc:>3} {load}")
        summaries.append((wname, samples))
    if args.csv:
        print("workload,linker,run,seconds,rc,loadavg")
        for w, n, i, dt, rc, load in rows:
            print(f"{w},{n},{i},{dt:.3f},{rc},{load}")
        return 1 if failed else 0
    print()
    print(f"{'workload':<24} {'linker':<8} {'n':>3} {'median_s':>9} {'min_s':>9} {'max_s':>9}  {'loadavg'}")
    for wname, samples in summaries:
        for name, _ in linkers:
            s = samples[name]
            if not s:
                print(f"{wname:<24} {name:<8} {0:>3} {'-':>9} {'-':>9} {'-':>9}  FAILED")
                continue
            last_load = [r[5] for r in rows if r[0] == wname and r[1] == name][-1]
            print(f"{wname:<24} {name:<8} {len(s):>3} {statistics.median(s):>9.3f} {min(s):>9.3f} {max(s):>9.3f}  {last_load}")
    for err in errors:
        print(f"link failed: {err}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
