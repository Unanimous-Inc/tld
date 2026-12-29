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

Parallel tld on `beasted` (loadavg ~7.7), medians over repeated runs, same CRT,
libc, PIE flags and output check for every linker:

| corpus | tld | mold | lld | gold | bfd |
|---|---:|---:|---:|---:|---:|
| small | 3.21 ms | 8.41 ms | 17.06 ms | 16.51 ms | 21.27 ms |
| medium (32 units) | 5.49 ms | 11.11 ms | 24.70 ms | 20.14 ms | 36.12 ms |
| large (144 units) | 17.64 ms | 23.22 ms | 32.65 ms | 38.56 ms | 88.79 ms |

tld is fastest on all three corpora. Shortest observed runs: 2.41 / 5.17 /
15.69 ms. Minor page faults (median): tld 180 / 676 / 1826, mold 208 / 209 / 212.

### tld phase timings on the large corpus (min of 5 profiled runs)

| phase | ms |
|---|---:|
| map (open + mmap + madvise) | 2.00 |
| parse (parallel) | 0.46 |
| register symbols (parallel) | 4.04 |
| resolve imports | 1.55 |
| prescan relocations (parallel) | 0.41 |
| prepare tables | 0.94 |
| layout | 0.01 |
| finalize tables | 1.27 |
| copy input sections (parallel) | 0.67 |
| relocate (parallel) | 0.48 |
| write headers | 0.01 |
| **internal total** | **12.91** |

### 6 ms target

Shahzain's bar is 6 ms or better on every corpus. Small (3.21 ms) and medium
(5.49 ms) are under it. Large sits at 17.64 ms on this box under shared
load, with 12.91 ms inside `tld` and the rest process start and exit. The
remaining large-corpus cost is symbol registration (4.04 ms), mapping 145
inputs (2.00 ms) and the two table-building phases (2.21 ms combined); the
linker pays 1826 minor faults against mold's 212. Under a loaded box the same
runs vary by 30-50%, so the floor here is the kernel's page-fault and mapping
work plus scheduler time, not a single hot loop. `bench/results/last.md` carries
the phase table and fault counts for every run.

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
