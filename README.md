# tld

`tld` is the Tandem linker: a fast ELF64 x86-64 linker written in C, benchmarked
against lld, mold, gold and bfd on `beasted`.

## Build

```sh
make
```

The build needs a C11 compiler and GNU make. The binary is `tld`. The default
optimization and debug flags are `-O3 -g -march=native`; on `beasted` these were
the best of the flags tried on the release links, with `-flto` giving no
measurable gain (CPU time within noise and slightly higher on `firefox-release`
and `clang-release`). A `-static` build fails to link on hosts without the
static `libz.a` and `libzstd.a` archives installed, because `-static` restricts
the `-lz`/`-lzstd` search to those archives.

The default release build uses `-O3` and profile-guided optimization: it
builds an instrumented linker into a freshly cleaned `build/pgo`, runs
`tests/run.sh` single-threaded (`TLD_WORKERS=1`) with it to collect the
profile, then rebuilds with `-fprofile-use`. Single-threaded training avoids
GCC's non-thread-safe value-profile counters; if the profile is still rejected
or missing the build logs a warning and rebuilds without PGO. With GCC the
profile is native `.gcda` data; with Clang (`CC=clang`) the raw profiles are
merged by `llvm-profdata`. Because training runs `tests/run.sh`, the default
build also needs everything the test suite uses: GCC, Clang with the
cross-target backends, binutils, and Python 3. Pass `PGO=0` to skip training
and those dependencies (for example `make PGO=0`). The pipeline is described in
`docs/pgo.md`.

The training step is `PGO_TRAIN`, which defaults to `bash tests/run.sh`. A
release build can train the profile on real link workloads instead, through
`bench/pgo-train.sh` (each argument is a directory holding an `rsp` file):

```sh
make PGO_TRAIN="bash bench/pgo-train.sh /path/to/firefox-release /path/to/clang-release"
```

On `beasted` (GCC 16.2.1, `perf stat -e instructions:u` over the whole link,
the same output sha from every build), a profile trained on six release
workloads (`firefox`, `libmergedlo`, `clang`, `godot`, `blender`, `pytorch`)
against the test-suite profile gave `firefox-release` 7.76B vs 7.89B
instructions (-1.7%), `libmergedlo.so-release` 6.18B vs 6.22B (-0.6%) and
`clang-release` 5.73B vs 5.78B (-0.9%); against `PGO=0` (8.05B on
`firefox-release`) the workload-trained build saves 3.7%. Training on the
generated `bench/` corpora instead is harmful (`firefox-release` 8.24B, 2.2%
worse than `PGO=0`): their links do not have the shape of release links.

## Usage

`tld` accepts a driver-style link line and produces an ELF executable or shared
library:

```sh
tld -pie --dynamic-linker /lib64/ld-linux-x86-64.so.2 -o hello \
    /usr/lib/Scrt1.o /usr/lib/crti.o "$(gcc -print-file-name=crtbeginS.o)" \
    hello.o -lc "$(gcc -print-file-name=crtendS.o)" /usr/lib/crtn.o
```

Supported today: relocatable ELF64 x86-64 objects (and ELFCLASS32 i386 objects
with `-m elf_i386`, plus ELFCLASS32 ARM EABI objects with
`-m armelf_linux_eabi`), archives (`.a`, including
`--whole-archive`), shared libraries (`.so`, DT_NEEDED, PLT/GOT and dynamic
relocations), PIE and non-PIE executables, shared-library output with `-soname`,
static PIE output with `-static-pie` (self-relocating ET_DYN, no interpreter),
relocatable output with `-r`/`-i`/`--relocatable` (merges sections and symbols
and keeps relocations), COMDAT groups, common symbols, GNU ld script
`GROUP`/`INPUT` expansion for `-lc`, `-m elf_x86_64`, `-m aarch64linux`/`aarch64elf`/`arm64`
and `-m elf64loongarch` / `-m elf32loongarch` / `-m elf32ppc` output targets, and the common x86-64 relocation types,
including thread-local storage (`.tdata`/`.tbss`, `PT_TLS`, `TPOFF*`/`GOTTPOFF`,
`DTPMOD*`/`DTPOFF*`, static initial-exec and local-exec). Cross-target output is
implemented for AArch64 little-endian (`-m aarch64linux`/`aarch64elf`) and for
PowerPC64 under the ELFv2 ABI (`-m elf64lppc` little-endian, `-m elf64ppc`
big-endian with `-mabi=elfv2` objects), SPARC64 (`-m elf64_sparc`, EM_SPARCV9
big-endian ELF64), 32-bit PowerPC (`-m elf32ppc`, big-endian EM_PPC) and
32-bit LoongArch (`-m elf32loongarch`); 32-bit SPARC is not supported. Output supports GNU and SysV hash
tables (`--hash-style`), `--build-id` (md5/sha1/sha256/fast select the width of an opaque fast digest, as mold does), `-z relro`, `.eh_frame_hdr` unwind tables
(`--eh-frame-hdr`, default on, and `--no-eh-frame-hdr`), `-E`/`--export-dynamic`,
`-u`/`--require-defined`, `-t`, `-M`/`--Map`, `--stats`, `.debug_*` debug
sections (with `--compress-debug-sections=zlib|zstd`), response files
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
`LD=DIR/ld` works directly. Linking is deterministic, and `--repro` (or
`TLD_REPRO=1`) writes `<output>.tar` with the exported command line (`command`,
replayable as `tld @command`) and every input file for a bit-identical rebuild.
The full mold parity checklist and the remaining gaps are in `docs/mold-parity.md`.

Set `TLD_PROFILE=1` to print per-phase link timings to stderr; the phase
names, boundaries and measurement recipe are in `docs/profiling.md`.

## Test

```sh
make test
```

To run the same suite under AddressSanitizer (leak detection is off by default
because process-lifetime allocations are not returned at exit; pass
`ASAN_OPTIONS=detect_leaks=1` to include them):

```sh
make asan-test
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

`benchmark/bench.py` times one workload from mold's own ELF benchmark suite
(default `~/.capy/work/mold-bench/suite/bench`) through each linker N times and
prints per-linker medians with the load average after every run. Runs go back to
back without the writeback settle sleeps of the full harness; pass `--settle`
when a sample must be waited out, `--linkers name=path,...` to pick binaries and
`--csv` for result rows only:

```sh
benchmark/bench.py firefox-release -n 5
benchmark/bench.py clickhouse-release --linkers tld=/path/to/tld,mold --settle
```

`bench/firefox_guard.py` links the `firefox-release` workload with tld and mold
(inputs at `FIREFOX_BENCH`, default
`~/.capy/work/mold-bench/suite/bench/firefox-release`) and exits non-zero when
tld's median wall time exceeds twice mold's.

`bench/smoke.sh [workload ...]` links the large mold benchmark workloads
(`firefox-release`, `blender-release`, `chrome-release-x86_64`) and checks each
linked binary starts (`--version`), exiting nonzero when one does not.

## Benchmark snapshot

tld on `beasted` (loadavg 3.25 during the run), medians over repeated runs,
same CRT, libc, PIE flags and output check for every linker. The harness
writes its outputs to `bench/out`, which is btrfs with `compress=zstd:3`:

| corpus | tld | mold | lld | gold | bfd |
|---|---:|---:|---:|---:|---:|
| small | 4.15 ms | 10.00 ms | 31.59 ms | 13.43 ms | 19.01 ms |
| medium (32 units) | 9.26 ms | 9.29 ms | 18.80 ms | 15.86 ms | 26.61 ms |
| large (144 units) | 7.96 ms | 16.68 ms | 31.56 ms | 26.69 ms | 61.32 ms |

tld is fastest on all three corpora. Shortest observed runs: 2.65 / 5.61 /
7.17 ms. Minor page faults (median): tld 73 / 88 / 149, mold 207 / 209 / 212.

The same harness writing to a tmpfs output (`--outdir`, loadavg 2.98):

| corpus | tld median | tld min | mold median |
|---|---:|---:|---:|
| small | 2.33 ms | 2.13 ms | 11.06 ms |
| medium (32 units) | 4.06 ms | 2.85 ms | 11.02 ms |
| large (144 units) | 6.69 ms | 5.73 ms | 19.00 ms |

A quiet window earlier measured 5.44 ms median (4.56 ms min) for the large
corpus on tmpfs at loadavg 1.2. On btrfs writing the ~1 MB output itself costs
2-3 ms in the compressor, so the wall number there includes filesystem work
the linker cannot avoid.

### tld phase timings on the large corpus (min of 5 profiled runs, btrfs output)

| phase | ms |
|---|---:|
| map (open + mmap all inputs) | 0.89 |
| parse (parallel) | 0.08 |
| register symbols (parallel) | 1.18 |
| resolve imports | 0.30 |
| prescan relocations (parallel) | 0.15 |
| prepare tables | 0.18 |
| layout | 0.01 |
| finalize tables | 0.15 |
| copy input sections (parallel, one pass per claimed output section) | 0.57 |
| relocate (parallel) | 0.27 |
| write (buffered chunks via `writev` on btrfs) | 1.93 |
| **internal total** | **5.88** |

Those finer rows were measured with an earlier instrument. `TLD_PROFILE=1` now
reports the canonical phases in `docs/profiling.md` (map, parse, resolve, gc,
merge, reloc, write, close, committed).

### 6 ms target

Shahzain's bar is 6 ms or better on every corpus. On tmpfs the large-corpus
median is under the bar on quiet windows and the small and medium medians sit
well below it; on btrfs the ~1 MB output's compressed write costs 2-3 ms, and
running the same link to tmpfs puts the internal total at 3.6-4.5 ms. The
shared box still adds scheduler noise from other lanes.

The speed-3 pass cut the large-corpus internal total from 6.09 ms to 5.88 ms
on btrfs (3.73 ms min on tmpfs): output sections are claimed as contiguous
chunks and copied in one pass per claiming thread, the symbol table is sized
from each object's global-symbol count (and probes a prefetched batch of
slots), and symbols are walked in arena order through a dense list instead of
a random linked list. The output file is mapped `MAP_SHARED` once and the
workers copy their assigned sections straight into the mapping, as mold does;
`--no-mmap-output-file` (or `TLD_OUTBUF=write`) keeps the buffered path, which
flushes in 1 MiB chunks batched through `writev()` and is also the fallback
when mapping the output file fails. `MAP_POPULATE` on the output mapping was
tried and dropped: it measured slightly slower on tmpfs.
`bench/results/last.md` carries the full per-corpus table and phase timings.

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

- symbol version requirements (`.gnu.version_r`) for versioned shared libs.
- copy relocations and full non-PIE dynamic data references.
- `--gc-sections` and ICF.
- linker-script output layouts beyond library `GROUP`/`INPUT` expansion.
- the remaining 32-bit SPARC target in `docs/mold-parity.md`.
- RISC-V big-endian output (`elf64briscv`, `elf32briscv`) is rejected; little-endian
  RV64/RV32 are supported via `-m elf64lriscv` and `-m elf32lriscv`.
- PowerPC64 big-endian output requires ELFv2 objects (`-mabi=elfv2`); ELFv1
  descriptors are not supported.
