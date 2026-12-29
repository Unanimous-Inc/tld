#!/usr/bin/env python3
"""Generate deterministic C link corpora for the tld benchmark."""
import argparse
import json
import os
import subprocess
import sys

SIZES = {
    "small": {"units": 1, "funcs": 1},
    "medium": {"units": 32, "funcs": 64},
    "large": {"units": 144, "funcs": 64},
}


def gen_corpus(root: str, name: str, units: int, funcs: int) -> dict:
    d = os.path.join(root, name)
    os.makedirs(d, exist_ok=True)
    manifest_path = os.path.join(d, "manifest.json")
    objs = [os.path.join(d, f"u{i}.o") for i in range(units)]
    main_o = os.path.join(d, "main.o")
    if os.path.exists(manifest_path) and all(os.path.exists(p) for p in objs + [main_o]):
        with open(manifest_path) as f:
            return json.load(f)

    # Shared header with cross-unit declarations.
    with open(os.path.join(d, "decl.h"), "w") as f:
        f.write("#ifndef DECL_H\n#define DECL_H\n")
        for i in range(units):
            f.write(f"extern int u{i}_data;\n")
            for k in range(funcs):
                f.write(f"int u{i}_f{k}(int);\n")
        f.write("#endif\n")

    linker_cmd = None
    for i in range(units):
        src = os.path.join(d, f"u{i}.c")
        with open(src, "w") as f:
            f.write('#include "decl.h"\n')
            f.write(f"int u{i}_data = {i + 1};\n")
            f.write(f"static int u{i}_local[8] = {{{i}, {i + 1}, {i + 2}, {i + 3}, {i + 4}, {i + 5}, {i + 6}, {i + 7}}};\n")
            for k in range(funcs):
                nxt = (i + 1) % units
                nk = (k + 1) % funcs
                f.write(
                    f"__attribute__((noinline)) int u{i}_f{k}(int x) {{\n"
                    f"    int r = x * {k + 1} + u{i}_data + u{i}_local[(x ^ {k}) & 7];\n"
                    f"    if (x) r += u{nxt}_f{nk}(0);\n"
                    f"    return r;\n"
                    f"}}\n"
                )
        obj = os.path.join(d, f"u{i}.o")
        subprocess.run(
            ["gcc", "-O2", "-fPIE", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
             "-I", d, "-c", src, "-o", obj],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
    with open(os.path.join(d, "main.c"), "w") as f:
        f.write('#include <stdio.h>\n#include "decl.h"\n')
        f.write("int main(void) {\n")
        f.write("    int x = 3;\n")
        for i in range(min(units, 4)):
            f.write(f"    x = u{i}_f0(x + {i});\n")
        f.write('    printf("result %d\\n", x);\n')
        f.write("    return 0;\n")
        f.write("}\n")
    subprocess.run(
        ["gcc", "-O2", "-fPIE", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
         "-I", d, "-c", os.path.join(d, "main.c"), "-o", main_o],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    manifest = {
        "name": name,
        "units": units,
        "funcs": funcs,
        "objects": [main_o] + objs,
        "output": "result ",
    }
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=1)
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="bench/corpus/gen")
    ap.add_argument("--sizes", default="small,medium,large")
    args = ap.parse_args()
    for name in args.sizes.split(","):
        if name not in SIZES:
            continue
        cfg = SIZES[name]
        print(f"generating {name}: {cfg['units']} units x {cfg['funcs']} funcs", file=sys.stderr)
        gen_corpus(args.root, name, cfg["units"], cfg["funcs"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
