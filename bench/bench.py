#!/usr/bin/env python3
"""Benchmark tld against lld, mold, gold and bfd on the generated corpora."""
import argparse
import json
import os
import platform
import shutil
import statistics
import resource
import re
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.join(REPO, "bench", "corpus", "gen")
OUTDIR = os.path.join(REPO, "bench", "out")


def find_linkers():
    mold = os.environ.get("MOLD") or shutil.which("mold") or shutil.which("ld.mold")
    if not mold:
        local = os.path.expanduser("~/.capy/work/tools/mold-3.1.0-x86_64-linux/bin/ld.mold")
        if os.path.exists(local):
            mold = local
    cands = [
        ("tld", [os.path.join(REPO, "tld")]),
        ("lld", shutil.which("ld.lld") and [shutil.which("ld.lld")]),
        ("mold", mold and [mold]),
        ("gold", shutil.which("ld.gold") and [shutil.which("ld.gold")]),
        ("bfd", shutil.which("ld.bfd") and [shutil.which("ld.bfd")]),
    ]
    return [(n, c[0]) for n, c in cands if c]


def crt_paths():
    crtbegin = subprocess.run(["gcc", "-print-file-name=crtbeginS.o"], capture_output=True, text=True, check=True).stdout.strip()
    crtend = subprocess.run(["gcc", "-print-file-name=crtendS.o"], capture_output=True, text=True, check=True).stdout.strip()
    gccdir = os.path.dirname(crtbegin)
    return {
        "start": ["/usr/lib/Scrt1.o", "/usr/lib/crti.o", crtbegin],
        "end": [crtend, "/usr/lib/crtn.o"],
        "libdirs": [gccdir, "/usr/lib", "/usr/lib64"],
    }


def link_cmd(linker, manifest, outpath, crt):
    cmd = [linker, "-pie", "--dynamic-linker", "/lib64/ld-linux-x86-64.so.2", "-o", outpath]
    cmd += crt["start"]
    cmd += manifest["objects"]
    for d in crt["libdirs"]:
        cmd.append("-L" + d)
    cmd += ["-lc"]
    cmd += crt["end"]
    return cmd


def run_once(cmd):
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN).ru_minflt
    t0 = time.perf_counter_ns()
    p = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    t1 = time.perf_counter_ns()
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN).ru_minflt
    return (t1 - t0) / 1e6, p.returncode, p.stderr.decode(errors="replace"), r1 - r0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus-root", default=ROOT)
    ap.add_argument("--corpora", default="small,medium,large")
    ap.add_argument("--reps", type=int, default=0, help="default: 11 small, 9 medium, 7 large")
    ap.add_argument("--linkers", default="")
    ap.add_argument("--json", default=os.path.join(REPO, "bench", "results", "last.json"))
    ap.add_argument("--md", default=os.path.join(REPO, "bench", "results", "last.md"))
    ap.add_argument("--outdir", default=OUTDIR)
    args = ap.parse_args()

    linkers = find_linkers()
    if args.linkers:
        want = set(args.linkers.split(","))
        linkers = [(n, p) for n, p in linkers if n in want]
    if not linkers:
        print("no linkers found", file=sys.stderr)
        return 1
    crt = crt_paths()
    outdir = args.outdir
    os.makedirs(outdir, exist_ok=True)
    results = {}
    for cname in args.corpora.split(","):
        mpath = os.path.join(args.corpus_root, cname, "manifest.json")
        if not os.path.exists(mpath):
            print(f"missing corpus {cname}: run bench/gen_corpus.py", file=sys.stderr)
            return 1
        with open(mpath) as f:
            manifest = json.load(f)
        reps = args.reps or {"small": 11, "medium": 9, "large": 7}.get(cname, 7)
        results[cname] = {}
        ref_output = None
        for lname, lpath in linkers:
            out = os.path.join(outdir, f"{cname}-{lname}")
            cmd = link_cmd(lpath, manifest, out, crt)
            # verify
            t, rc, err, _mf = run_once(cmd)
            if rc != 0:
                print(f"{cname}/{lname}: link failed ({rc}): {err.strip()[:300]}")
                results[cname][lname] = {"error": err.strip()[:300]}
                continue
            try:
                run = subprocess.run([out], capture_output=True, text=True, timeout=10)
                got = run.stdout.strip()
                if run.returncode != 0:
                    got = f"exec failed rc={run.returncode}"
            except Exception as e:
                got = f"exec failed: {e}"
            if not got.startswith(manifest.get("output", "result ")):
                print(f"{cname}/{lname}: bad program output: {got[:120]!r}")
                results[cname][lname] = {"error": f"bad output: {got[:120]}"}
                continue
            if ref_output is None:
                ref_output = got
            elif got != ref_output:
                print(f"{cname}/{lname}: output mismatch: {got!r} vs {ref_output!r}")
                results[cname][lname] = {"error": "output mismatch"}
                continue
            times = []
            flts = []
            for _ in range(reps):
                dt, rc, err, mf = run_once(cmd)
                if rc != 0:
                    break
                times.append(dt)
                flts.append(mf)
            if len(times) != reps:
                results[cname][lname] = {"error": "intermittent failure"}
                continue
            entry = {
                "median_ms": round(statistics.median(times), 3),
                "min_ms": round(min(times), 3),
                "reps": reps,
                "minflt_median": int(statistics.median(flts)),
                "samples_ms": [round(x, 3) for x in times],
            }
            if lname == "tld":
                env = dict(os.environ)
                env["TLD_PROFILE"] = "1"
                prof = {}
                for _ in range(5):
                    pr = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
                    for m in re.finditer(r"tld-phase (\S+)\s+([0-9.]+) ms", pr.stderr.decode(errors="replace")):
                        prof.setdefault(m.group(1), []).append(float(m.group(2)))
                entry["phases_min_ms"] = {k: round(min(v), 3) for k, v in prof.items()}
                entry["phases_median_ms"] = {k: round(statistics.median(v), 3) for k, v in prof.items()}
            results[cname][lname] = entry
            print(f"{cname:7s} {lname:5s} median {statistics.median(times):8.2f} ms  min {min(times):8.2f} ms")

    load = open("/proc/loadavg").read().strip()
    meta = {
        "host": platform.node(),
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "loadavg": load,
        "cpu": platform.processor(),
        "results": results,
    }
    os.makedirs(os.path.dirname(args.json), exist_ok=True)
    with open(args.json, "w") as f:
        json.dump(meta, f, indent=1)

    lines = []
    lines.append(f"# tld benchmark (on {platform.node()}, loadavg {load})")
    lines.append("")
    lines.append("| corpus | linker | median ms | min ms | reps | minor faults | vs mold |")
    lines.append("|---|---|---:|---:|---:|---:|---:|")
    for cname in args.corpora.split(","):
        res = results.get(cname, {})
        mold_med = res.get("mold", {}).get("median_ms")
        for lname, _ in linkers:
            r = res.get(lname)
            if not r or "median_ms" not in r:
                lines.append(f"| {cname} | {lname} | - | - | - | - | {r.get('error','missing') if r else 'missing'} |")
                continue
            ratio = f"{r['median_ms'] / mold_med:.2f}x" if mold_med else "-"
            lines.append(f"| {cname} | {lname} | {r['median_ms']:.2f} | {r['min_ms']:.2f} | {r['reps']} | {r.get('minflt_median','-')} | {ratio} |")
    lines.append("")
    lines.append("## tld phase timings (min of 5 profiled runs)")
    lines.append("")
    lines.append("| corpus | phase | min ms | median ms |")
    lines.append("|---|---|---:|---:|")
    for cname in args.corpora.split(","):
        r = results.get(cname, {}).get("tld", {})
        for k, v in r.get("phases_min_ms", {}).items():
            med = r.get("phases_median_ms", {}).get(k, v)
            lines.append(f"| {cname} | {k} | {v:.3f} | {med:.3f} |")
    text = "\n".join(lines) + "\n"
    with open(args.md, "w") as f:
        f.write(text)
    print()
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
