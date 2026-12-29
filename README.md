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

Supported today: relocatable ELF64 x86-64 objects, archives (`.a`), shared
libraries (`.so`, SysV hash, DT_NEEDED, PLT/GOT and dynamic relocations), PIE
and non-PIE executables, shared-library output, COMDAT groups, common symbols,
GNU ld script `GROUP`/`INPUT` expansion for `-lc`, and the common x86-64
relocation types.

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
- `.gnu.hash` output alongside `.hash`.
- symbol version requirements (`.gnu.version_r`) for versioned shared libs.
- copy relocations and full non-PIE dynamic data references.
- TLS (`PT_TLS`, `TPOFF`/`GOTTPOFF` relocations).
- `--build-id`, `--gc-sections`, `.symtab`/`.strtab` output.
- linker-script output layouts beyond library `GROUP`/`INPUT` expansion.
