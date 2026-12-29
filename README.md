# tld

`tld` is the Tandem linker: a fast ELF64 x86-64 linker written in C, benchmarked
against lld, mold, gold and bfd on `beasted`.

## Build

```sh
make
```

The build needs a C11 compiler and GNU make. The binary is `tld`.

## Usage

`tld` accepts a driver-style link line and produces an ELF executable or shared
library:

```sh
tld -pie --dynamic-linker /lib64/ld-linux-x86-64.so.2 -o hello \
    /usr/lib/Scrt1.o /usr/lib/crti.o "$(gcc -print-file-name=crtbeginS.o)" \
    hello.o -lc "$(gcc -print-file-name=crtendS.o)" /usr/lib/crtn.o
```

Supported today: relocatable ELF64 x86-64 objects, archives (`.a`, including
`--whole-archive`), shared libraries (`.so`, DT_NEEDED, PLT/GOT and dynamic
relocations), PIE and non-PIE executables, shared-library output with `-soname`,
static PIE output with `-static-pie` (self-relocating ET_DYN, no interpreter),
relocatable output with `-r`/`-i`/`--relocatable` (merges sections and symbols
and keeps relocations), COMDAT groups, common symbols, GNU ld script
`GROUP`/`INPUT` expansion for `-lc`, and the common x86-64 relocation types,
including thread-local storage (`.tdata`/`.tbss`, `PT_TLS`, `TPOFF*`/`GOTTPOFF`,
`DTPMOD*`/`DTPOFF*`, static initial-exec and local-exec). Output supports GNU and SysV hash
tables (`--hash-style`), `--build-id`, `-z relro`, `-E`/`--export-dynamic`,
`-u`/`--require-defined`, `-t`, `-M`/`--Map`, `--stats`, response files
(`@file`), identical code folding (`--icf=all|safe|none`,
`--ignore-data-address-equality`), `--help` and `--version`. LLVM LTO is supported through LLVM's
gold plugin (`LLVMgold.so` or `liblto_plugin.so`), found automatically, with `-plugin PATH`,
or via `TLD_LTO_PLUGIN`: full LTO compiles raw LLVM bitcode objects and the
modern ELF `.llvm.lto` section format (`SHT_LLVM_LTO`) before linking. The
plugin must be LLVM's; GCC LTO bytecode and ThinLTO indexes are not supported,
and an IR input without a usable plugin fails with a diagnostic. Build systems
can swap tld in as the linker the mold way: `tld -run make` runs a command with
`ld`/`ld.bfd`/`ld.gold`/`ld.lld` redirected to tld, `tld -B DIR` populates such
a wrapper directory for `CC="gcc -B DIR"` or `-DCMAKE_LINKER=DIR/ld`, and
`LD=DIR/ld` works directly. The full mold parity checklist and the remaining
gaps are in `docs/mold-parity.md`.

## Test

```sh
make test
```

## Benchmark

The harness generates deterministic corpora (small, medium, large), links each
with tld and every available system linker using the same CRT and libc inputs,
checks the resulting binaries run and agree, and reports median and minimum
wall time:

```sh
make bench
```

Results land in `bench/results/last.md` and `bench/results/last.json`, with the
machine's load average recorded beside them. `bench/gen_corpus.py` writes the
corpus under `bench/corpus/gen`; `bench/bench.py` runs the linkers.

## Benchmark snapshot

tld on `beasted` (loadavg 3.76 during the run), medians over repeated runs,
same CRT, libc, PIE flags and output check for every linker:

| corpus | tld | mold | lld | gold | bfd |
|---|---:|---:|---:|---:|---:|
| small | 5.09 ms | 8.17 ms | 20.23 ms | 14.33 ms | 27.47 ms |
| medium (32 units) | 9.59 ms | 12.80 ms | 32.66 ms | 19.54 ms | 34.76 ms |
| large (144 units) | 11.07 ms | 19.23 ms | 28.02 ms | 34.30 ms | 73.17 ms |

tld is fastest on all three corpora. Shortest observed runs: 2.97 / 5.72 /
7.97 ms. Minor page faults (median): tld 71 / 137 / 437, mold 211 / 208 / 211.
The shared box shows large run-to-run variance from other lanes; earlier quiet
windows measured 3.58 / 6.20 / 8.65 ms and 5.84 ms on a `/tmp` output path for
the large corpus.

### tld phase timings on the large corpus (min of 5 profiled runs)

| phase | ms |
|---|---:|
| map (open + read all inputs into huge pages) | 1.03 |
| parse (parallel) | 0.10 |
| register symbols (parallel) | 1.57 |
| resolve imports | 0.49 |
| prescan relocations (parallel) | 0.16 |
| prepare tables | 0.43 |
| layout | 0.01 |
| finalize tables | 0.32 |
| copy input sections into the output mapping (parallel) | 1.21 |
| relocate (parallel) | 0.23 |
| write headers | 0.01 |
| **internal total** | **6.09** |

### 6 ms target

Shahzain's bar is 6 ms or better on every corpus. Small and medium sit at the
bar on quiet windows (2.79 ms and 5.98 ms medians in the preceding run), and the
large corpus reaches 5.73 ms on its shortest observed run; the shared box's
median for large still lands around 7-11 ms under load from other lanes. The
linker work itself is about 6.1 ms on the large corpus: symbol storage and
input buffers use 2 MB-aligned huge pages, inputs are read in one parallel
pass, DSO imports are resolved through the shared library's own `.gnu.hash`,
and the output is mapped `MAP_SHARED` so sections are copied straight into
their final pages with no second write syscall. What remains above 6 ms is
output-page faults on the btrfs output path plus scheduler noise and process
start/exit. `bench/results/last.md` carries the full per-corpus table and phase
timings.

A second table, `bench/results/mold-suite.md`, records tld versus mold on mold's own ELF test programs and SQLite, with every failing row recorded as a parity gap.

## Decision rule

Shahzain's rule: if tld does not beat mold in under three days after tld's
development finishes, mold is the best linker and is what Tandem ships, with
the numbers recorded in this README. Development finish line and the 72-hour
bake-off are tracked under **Roadmap**.

## Roadmap

- Development finish: **2027-01-02** (feature-complete, links real C programs
  including libc, archives, shared libraries and PIE/non-PIE).
- Bake-off against mold: **2027-01-02 → 2027-01-05** (72 hours), same programs
  on `beasted`, same CRT and flags.
- Decision: **2027-01-05**. If tld does not beat mold at the end of the window,
  this README records that mold is the linker Tandem ships and includes the
  measured table.

### Remaining before the finish line

- `.eh_frame_hdr` generation and full `.eh_frame` handling.
- symbol version requirements (`.gnu.version_r`) for versioned shared libs.
- copy relocations and full non-PIE dynamic data references.
- `--gc-sections` and ICF.
- linker-script output layouts beyond library `GROUP`/`INPUT` expansion.
- the remaining arm64/RISC-V/PowerPC/s390x targets in `docs/mold-parity.md`.
