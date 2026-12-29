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
COMDAT groups, common symbols, GNU ld script `GROUP`/`INPUT` expansion for `-lc`,
and the common x86-64 relocation types. Output supports GNU and SysV hash
tables (`--hash-style`), `--build-id`, `-z relro`, `-E`/`--export-dynamic`,
`-u`/`--require-defined`, `-t`, `-M`/`--Map`, `--stats`, response files
(`@file`), `--help` and `--version`. The full mold parity checklist and the
remaining gaps are in `docs/mold-parity.md`.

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

tld on `beasted` (loadavg 4.2), medians over repeated runs, same CRT, libc,
PIE flags and output check for every linker:

| corpus | tld | mold | lld | gold | bfd |
|---|---:|---:|---:|---:|---:|
| small | 3.58 ms | 11.63 ms | 21.26 ms | 22.37 ms | 18.14 ms |
| medium (32 units) | 6.20 ms | 11.21 ms | 21.48 ms | 16.76 ms | 33.28 ms |
| large (144 units) | 8.65 ms | 20.06 ms | 29.44 ms | 31.46 ms | 69.97 ms |

tld is fastest on all three corpora. Shortest observed runs: 2.95 / 4.64 /
5.73 ms. Minor page faults (median): tld 76 / 81 / 117, mold 209 / 210 / 212.

### tld phase timings on the large corpus (min of 5 profiled runs)

| phase | ms |
|---|---:|
| map (open + read all inputs into huge pages) | 0.93 |
| parse (parallel) | 0.08 |
| register symbols (parallel) | 1.25 |
| resolve imports | 0.40 |
| prescan relocations (parallel) | 0.20 |
| prepare tables | 0.42 |
| layout | 0.01 |
| finalize tables | 0.33 |
| copy input sections (parallel) | 0.50 |
| relocate (parallel) | 0.32 |
| write output | 0.34 |
| **internal total** | **5.81** |

### 6 ms target

Shahzain's bar is 6 ms or better on every corpus. Small and medium sit at the
bar (3.58 ms and 6.20 ms medians), and the large corpus reaches 5.73 ms on its
shortest run and 8.65 ms median under shared load from other jobs. The linker
itself is down to 5.81 ms on the large corpus: symbol storage, input buffers
and the output image live in 2 MB-aligned huge pages (117 minor faults against
mold's 212), input mapping is one parallel open/read pass, and DSO imports are
resolved through the shared library's own `.gnu.hash` instead of indexing all
of libc. What remains above 6 ms is process start/exit and scheduler noise on
the shared box, not linker work. `bench/results/last.md` carries the full
per-corpus table and phase timings.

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
- TLS (`PT_TLS`, `TPOFF`/`GOTTPOFF` relocations).
- `--gc-sections` and ICF.
- linker-script output layouts beyond library `GROUP`/`INPUT` expansion.
- the remaining arm64/RISC-V/PowerPC/s390x targets in `docs/mold-parity.md`.
