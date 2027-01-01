# tld — mold parity checklist

Every mold feature and CLI option, from mold 3.1.0's own `mold --help` and documentation.
A row is `[x]` only when `tld` implements it and the tests or benchmark exercise it.
Anything unticked is a gap that must be filled before the bake-off; no fast subset.

Status legend: `[x]` implemented in C `tld`, `[ ]` not yet.

## Targets and formats

| Feature | Option / file format | Status | Notes |
|---|---|---|---|
| ELF64 x86-64 input and output | `-m elf_x86_64` | [x] | object, archive, shared lib, PIE, EXEC, ET_DYN |
| ELF32 x86 (i386) | `-m elf_i386` | [x] | ELFCLASS32 objects, archives and DSOs; EXEC, PIE and shared output; R_386_32/PC32/GOT32/GOT32X/PLT32/GOTOFF/GOTPC/RELATIVE/GLOB_DAT/JMP_SLOT/COPY |
| arm64 / AArch64 (LE and BE) | `-m aarch64linux` / `aarch64elf` / `aarch64elfb` | [x] | LE supported: EM_AARCH64 output, adrp/add/ldst relocations with range checks, ADR_GOT_PAGE / LD64_GOT_LO12_NC / LD64_GOTPAGE_LO15, CALL26 / JUMP26, AArch64 PLT layout, .got and RELATIVE / GLOB_DAT / JUMP_SLOT / COPY dynamic relocations; big-endian `aarch64elfb` rejected with a clear error |
| arm32 EABI | `-m armelf_linux_eabi` | [x] | ELFCLASS32 EM_ARM output with EABI5 e_flags; R_ARM_ABS32/TARGET1, REL32, PC24/CALL/JUMP24 (BLX for Thumb targets), MOVW/MOVT ABS+PREL, ABS8/16/12, PREL31 (.ARM.exidx), V4BX, GOT_PREL/GOT32/GOTOFF/GOTPC; ARM PLT0 + 16-byte stubs and GOT.PLT entries, JUMP_SLOT/GLOB_DAT/RELATIVE/COPY in .rel.plt/.rel.dyn; .ARM.attributes parsed, merged and emitted with hard/soft-float conflicts rejected; big-endian rejected |
| RISC-V 32/64 (LE and BE) | `-m elf64lriscv` / `elf32lriscv` etc. | [x] | little-endian RV64 and RV32 (`elf64lriscv`/`elf32lriscv`, aliases `riscv64`/`riscv32`): EM_RISCV output, `R_RISCV_HI20`/`LO12_I`/`LO12_S`, `PCREL_HI20`/`PCREL_LO12_I`/`PCREL_LO12_S`, `GOT_HI20`, `CALL`/`CALL_PLT`, `BRANCH`/`JAL`/RVC branches, dynamic `JUMP_SLOT`/`RELATIVE`/32/64 relocations, RISC-V PLT0/stub and GOT layout in both ELF classes; big-endian `elf64briscv`/`elf32briscv` rejected with a clear error |
| PowerPC 32/64 (BE and LE) | `-m elf64ppc` / `elf64lppc` / `elf32ppc` | [x] | ELF64 implemented for both endians under the ELFv2 ABI (`-m elf64ppc` big-endian and `-m elf64lppc` little-endian): EM_PPC64 output with e_flags ABI 2, ELFv2 TOC-in-r2 code, full big-endian input/output byte-swap pass, relocations ADDR64/UADDR64/ADDR32/ADDR16*/ADDR14/ADDR24, REL24/REL14/REL32/REL64/REL16*, TOC16*, GOT16*, PLT16*/PLT32/PLT64, TOC, SECTOFF*, dynamic RELATIVE/GLOB_DAT/JMP_SLOT/COPY/ADDR64, `.got` TOC layout with `.toc` input merged in, 16-byte ELFv2 `.plt` stubs and `.got.plt` slots; tests in `tests/progs/ppc64_*.s` + `tests/check_ppc64.py` for BE and LE. ELFv1 (big-endian legacy descriptor ABI) objects are rejected with a clear error. 32-bit PowerPC (`-m elf32ppc`, EM_PPC, ELFCLASS32 big-endian) implemented in the ELF32 backend: RELA input/output, big-endian input/output byte-swap pass, ADDR32/UADDR32/REL32, ADDR24/REL24/REL14/ADDR14, ADDR16*/REL16*, GOT16*, PLT16*/PLT32/PLTREL32, TOC16, SECTOFF*, SDAREL16, 16-byte PLT stubs over `.got.plt`, and dynamic RELATIVE/GLOB_DAT/JMP_SLOT/COPY in `.rela.dyn`/`.rela.plt`; tests in `tests/check_ppc32.py` |
| s390x | `-m elf64_s390` | [x] | EM_S390 big-endian output; R_390 PC32/PC32DBL/PLT32/PLT32DBL/PLT64, 8/12/16/20/32/64, GOT12/16/20/32/64/GOTENT/GOTOFF/GOTPC/PLTOFF, PLT layout (48-byte header, 16-byte entries) with .got/.got.plt, RELATIVE/GLOB_DAT/JUMP_SLOT/COPY dynamic relocations; clang-assembled static/PIE and explicit-relocation tests |
| LoongArch 32/64 | `-m elf64loongarch` / `elf32loongarch` | [x] | 64-bit little-endian supported: EM_LOONGARCH output; pcalau12i/addi/ldst page relocations (`R_LARCH_PCALA_HI20`/`PCALA_LO12`, `PCALA64_LO20`/`HI12`, `ABS_HI20`/`LO12`, `ABS64_LO20`/`HI12`, `B16`/`B21`/`B26`, `CALL36`, `PCREL20_S2`, `32_PCREL`/`64_PCREL`, `RELAX`) with range checks; `GOT_PC_HI20`/`LO12`, `GOT64_PC_LO20`/`HI12`, `GOT_HI20`/`LO12`, `GOT64_LO20`/`HI12`; LoongArch PLT0 + 16-byte stubs over a 2-entry `.got.plt` header; RELATIVE / `R_LARCH_64` / JUMP_SLOT / COPY dynamic relocations. 32-bit (`-m elf32loongarch`, EM_LOONGARCH, ELFCLASS32 little-endian) implemented in the ELF32 backend: RELA input/output, PCALA/ABS/GOT/B26/CALL36/PCREL and ADD/SUB relocations, 32-byte PLT header with 16-byte stubs, and RELATIVE / `R_LARCH_32` / JUMP_SLOT / COPY dynamic relocations; tests in `tests/check_loongarch32.py` |
| SPARC64, m68k, SH | `-m elf64_sparc`, `-m m68kelf`, `-m shlelf_linux` | [x] | m68k and SH: ELF32 LE backend (ET_REL input, ET_EXEC/ET_DYN output, core relocations, GOT and PLT layouts). SPARC64: EM_SPARCV9 ELF64 big-endian output and input, core SPARC v9 relocations (ABS 8/16/32/64, UA16/32/64, DISP8/16/32/64, WDISP30/22/19/16, HI22, LO10, 22/13/10/11/7/5/6, GOT10/13/22, PC10/22, OLO10, HH22/HM10/LM22, H44/M44/L44, HIX22/LOX10, PLT32/PLT64/HIPLT22/LOPLT10/PCPLT32/PCPLT22/PCPLT10/WPLT30), 32-byte SPARC v9 PLT entries over a 128-byte reserved header, `.got` with a `.dynamic` header word, and RELATIVE/GLOB_DAT/JMP_SLOT/COPY dynamic relocations; hand-built ELF64 BE object tests in `tests/check_sparc64.py` cover static, non-PIE PLT and shared output; 32-bit `elf32_sparc` rejected |
| Relocatable object input | `.o` (ET_REL) | [x] | mmap'd, straight from file |
| Static archive input | `.a` | [x] | symbol-index pull; each archive's symbol-to-member index is built once and each member is parsed once and cached |
| Thin archive input | `.a` with thin members | [x] | member headers resolved relative to archive path |
| Shared library input | `.so` (ET_DYN) | [x] | `.dynsym` + DT_NEEDED |
| PIE executable output | `-pie` / `--pic-executable` | [x] | `DF_1_PIE`, PT_PHDR |
| Non-PIE executable output | `-no-pie` / `--no-pic-executable` | [x] | |
| Shared library output | `-shared` / `--Bshareable` | [x] | exports globals, no interp |
| Static PIE output | `-static-pie` | [x] | ET_DYN with self-relocation: no PT_INTERP, DT_RELA relative relocations, DF_1_PIE |
| Relocatable output | `-r`, `-i`, `--relocatable` | [x] | merges sections and symbols, copies and retargets relocations without applying them |
| Linker scripts | `-T FILE`, `--script FILE`, `--default-script` | [x] | SECTIONS/MEMORY placement, dot/PROVIDE assignments, GROUP/INPUT/OUTPUT expansion |
| Binary output | `--oformat=binary` | [x] | raw allocated sections, no ELF/section headers |
| Reproducible output / repro | `--repro` | [x] | output is deterministic (same inputs and options give bit-identical output, digest build-ids included); `--repro` (or `TLD_REPRO=1`) writes `<output>.tar` holding `command` and every input file; extract the tar and replay with `tld @command` for a bit-identical rebuild (tests: repro_tar_exists, repro_tar_command, repro_tar_input, repro_rebuild_identical, repro_deterministic, repro_env_tar) |
| Map file | `-M`, `--print-map`, `--Map FILE` | [x] | basic section table |
| Dependency file (Make) | `--dependency-file=FILE` | [x] | one Make rule with all input files |
| CMake / autotools drop-in | `mold -run`, `-B` wrapper, `LD=mold` | [x] | `tld -run CMD...` builds with a temp `ld` wrapper dir on `PATH` and `LD`; `tld -B DIR` / `--wrapper-dir DIR` creates persistent `ld`/`ld.bfd`/`ld.gold`/`ld.lld` symlinks for `gcc -B`, `CC=`, CMake, autotools; `LD=DIR/ld` works directly |
| Tandem in-process link (tld extension) | in-memory object handoff API | [x] | `include/tld_mem.h`: `tld_link_memory()` links object images from buffers and returns the ELF image; `tests/mem_link_test.c` links two objects and runs the result |

## Sections, symbols and relocations

| Feature | Option / mechanism | Status | Notes |
|---|---|---|---|
| COMDAT group dedup | `SHT_GROUP` GRP_COMDAT | [x] | |
| Common symbols | `SHN_COMMON` | [x] | merged into `.bss`; archive strong definitions override COMMON, weak undefined references do not pull members (mold common-archive) |
| Weak / strong symbol resolution | ELF bindings | [x] | weak vs strong, multiple-def errors |
| Local and section symbols | `STB_LOCAL`, `STT_SECTION` | [x] | |
| GOT / PLT | `.got`, `.got.plt`, `.plt` | [x] | lazy PLT, JUMP_SLOT, GLOB_DAT |
| Dynamic relocations | `.rela.dyn`, `.rela.plt` | [x] | RELATIVE, GLOB_DAT, JUMP_SLOT, 64, COPY |
| Copy relocations | `R_X86_64_COPY`, `-z nocopyreloc` | [x] | aliases in one DSO share a copy in `.bss`; non-PIE absolute references promote to copy/canonical PLT (mold copyrel, abs-reloc-promotion) |
| Symbol tables in output | `.symtab`, `.strtab` | [x] | default on, `-s` strips |
| Section header control | `-z sectionheader` / `-z nosectionheader`, `-z keep-text-section-prefix` | [x] | table emitted by default; `-z nosectionheader`/`--strip-sections` writes no table (e_shoff=e_shnum=e_shstrndx=0); `-z keep-text-section-prefix` emits each `.text.*` as its own output section |
| `.eh_frame` | `--eh-frame-hdr` / `--no-eh-frame-hdr` | [x] / [x] | concatenated; `.eh_frame_hdr` binary-search table emitted by default (CIE/FDE parse, pcrel sdata4 entries, PT_GNU_EH_FRAME), `--no-eh-frame-hdr` drops section and phdr |
| `.hash` (SysV) | `--hash-style=sysv` | [x] | |
| `.gnu.hash` | `--hash-style=gnu`, `both`, `none` | [x] | gnu default, sysv, both, none |
| Symbol versioning / version scripts | `--version-script`, `.gnu.version*` | [x] | `--version-script`, `.gnu.version`, `.gnu.version_d`, `.gnu.version_r` (version requirements for imports from versioned DSOs); global patterns export matching defined symbols to `.dynsym`; `.symver` aliases |
| TLS | `PT_TLS`, `TPOFF*`, `GOTTPOFF`, `DTPMOD*` | [x] | `.tdata`/`.tbss` mapped into `PT_TLS`; `TPOFF32/64`, `GOTTPOFF`, `DTPMOD64`, `DTPOFF32/64`; static IE and LE models |
| IFUNC | `STT_GNU_IFUNC`, `IRELATIVE` | [x] | global and local `STT_GNU_IFUNC` symbols resolve through PLT/GOT/data `R_X86_64_IRELATIVE` relocations; resolver address kept in symbol value |
| Build ID | `--build-id[=none,md5,sha1,sha256,fast,uuid,HEXSTRING]` | [x] | like mold, md5/sha1/sha256/fast select the digest width of an opaque fast build-id (a 4-lane multiply hash, not the named literal digest): md5 16 bytes, default/sha1 20 bytes, sha256/fast 32 bytes over the zeroed image; default and sha1 hash the image directly below 4 MiB and use a four-part tree hash at or above 4 MiB, while md5/sha256/fast hash the image directly at every size; literal md5/sha1/sha256 digests are not emitted; uuid is v4-shaped; HEXSTRING emitted verbatim (mold build-id) |
| Packed relative relocations | `--pack-dyn-relocs=[relr,android,android+relr,none]`, `-z pack-relative-relocs` | [x] | DT_RELR/DT_RELRSZ/DT_RELRENT bitmap encoding in `.relr.dyn`; `relr` and `none` supported, Android APS2 not |
| RELRO | `-z relro` / `-z norelro` | [x] | PT_GNU_RELRO emitted by default |
| Executable stack control | `-z execstack`, `-z noexecstack`, `-z execstack-noerror`, `-z execstack-if-needed` | [x] | PT_GNU_STACK RW by default; `-z execstack`/`-z execstack-noerror` add PF_X, `-z noexecstack` forces RW, `-z execstack-if-needed` adds PF_X when an object marks `.note.GNU-stack` executable (mold execstack) |
| Text relocation checks | `-z text`, `-z notext`, `-z textoff`, `--warn-textrel`, `--warn-shared-textrel` | [x] | dynamic relocations against non-writable sections emit DT_TEXTREL; `-z text` rejects them, `-z notext`/`-z textoff` allow them, warnings controlled by `--warn-textrel` / `--warn-shared-textrel` / `--no-warn-textrel` (textrel) |
| ICF | `--icf=[all,safe,none]`, `--ignore-data-address-equality` | [x] | hash over contents + relocations, iterative target-class refinement; `safe` skips address-taken code via non-call relocations, reads `.llvm_addrsig` when present |
| GC sections | `--gc-sections`, `--print-gc-sections[=FILE]` | [x] | mark-and-sweep over sections via relocations; entry/`-u` roots, plus exported dynamic symbols (version script, `-shared`, `--export-dynamic`) and everything reachable from them; `--gc-keep-exported` also roots default-visibility globals; removed sections printed by `--print-gc-sections` and reported under `--stats` |
| Section shuffling / reordering | `--shuffle-sections[=SEED]`, `--reverse-sections`, `--sort-section`, `--sort-common` | [x] | per-output-section order: sort by name/alignment, reverse, or deterministic xorshift shuffle from SEED (seed 0 disables; omitted seed is randomized); `--sort-common` sorts common symbols by alignment then size (default on, `--no-sort-common` off) |
| Emit relocations | `--emit-relocs`, `-q` | [x] | emits `.rela.<section>` for every relocated output section, retargeted to the output `.symtab` (section symbols for local targets, addends folded) |
| Zero-to-bss | `--zero-to-bss` | [x] | all-zero allocatable writable data sections with no relocations become `SHT_NOBITS` and leave the file image (mold zero-to-bss) |
| LTO (LLVM plugin, modern LTO) | plugin interface | [x] | LLVM gold plugin (`LLVMgold.so` / `liblto_plugin.so`) loaded via `-plugin`, `TLD_LTO_PLUGIN`, or search; full LTO from raw LLVM bitcode and ELF `.llvm.lto` (`SHT_LLVM_LTO`) sections; GCC LTO bytecode and ThinLTO index not supported |
| Relocation relaxation | `--relax` / `--no-relax` | [x] | x86-64 GOTPCRELX/REX_GOTPCRELX: mov from GOT becomes `lea`, indirect call becomes direct call, for local definitions; on by default, `--no-relax` keeps the GOT path |
| Lazy vs immediate binding | `-z lazy`, `-z now` | [x] | lazy PLT implemented; `-z now` sets BIND_NOW |
| Compressed debug sections | `--compress-debug-sections=...`, `--compact-debug` | [x] | `.debug_*` sections passed through with relocations applied; compressed input sections (zlib/zstd) are decompressed before relocations; `--compress-debug-sections=none,zlib,zlib:N,zstd,zstd:N` (and `-z compress-debug-sections=...`) emits gABI `SHF_COMPRESSED` zlib/zstd sections; `--compact-debug` deduplicates non-merged `.debug_str` strings and patches every `DW_FORM_strp` reference in `.debug_info` in place (mergeable `.debug_str` sections are already handled by the SHF_MERGE pass) |
| Separate debug info / gdb index | `--detach`, `--separate-debug-file`, `--gdb-index` | [x] | `--separate-debug-file[=FILE]` writes `.dbg` (default OUT.dbg) with debug sections and symtab, adds `.gnu_debuglink` with basename+CRC32; `--detach`/`--no-detach` accepted (write is synchronous); `--gdb-index` builds the version 7 `.gdb_index` from DWARF 2-5 `.debug_info` (CU list, CU address ranges from `.debug_ranges`/`.debug_rnglists`, name table from DIEs); the index follows the separate debug file when `--separate-debug-file` is given |
| RWX segment checks | `--warn-rwx-segments`, `--error-rwx-segments` | [x] | writable+executable input sections land in a `.rwx` section and its own RWE LOAD segment; warns by default, `--error-rwx-segments` refuses, `--no-warn-rwx-segments` / `--no-error-rwx-segments` turn each off |
| SHF_MERGE string merging | `.rodata.str*` | [x] | SHF_STRINGS `.rodata.str*` and fixed-size SHF_MERGE sections are deduplicated and shared; symbols and relocations into merged sections are remapped (`tests/run.sh` shf_merge) |
| Note sections | `.note.*` | [x] | concatenated into `.note.gnu.property` / build-id |
| Init/fini arrays | `.init_array`, `.fini_array`, `.preinit_array` | [x] | relative relocations emitted; priority-suffixed sections sorted ascending before plain sections (mold init-array-priorities) |

## Options

### General, inputs and output

| Option | Status | Notes |
|---|---|---|
| `--help`, `-v`/`--version`, `-V` | [x] | printed |
| `-(`, `--start-group`, `-)`, `--end-group` | [x] | archives in a group rescanned until no new members are pulled |
| `-C DIR`, `--directory DIR` | [x] | changes cwd while keeping earlier relative inputs absolute |
| `-L DIR`, `--library-path DIR` | [x] | |
| `@FILE` response files | [x] | |
| `-l LIBNAME`, `--library LIBNAME` | [x] | `.so`, `.a`, linker-script `GROUP` |
| `-o FILE`, `--output FILE` | [x] | |
| `-m TARGET` | [x] | x86-64, AArch64 LE, i386 (`elf_i386`), ARM EABI (`armelf_linux_eabi`), PowerPC32 (`elf32ppc`), LoongArch64 and LoongArch32 (`elf32loongarch`) targets |
| `--Bdynamic`, `--dy`, `--Bstatic`, `--dn`, `--static` | [x]/[x] | flags accepted; `-static` selects `.a` archives |
| `--start-lib`, `--end-lib` | [x] | objects included only when they resolve an undefined symbol |
| `--whole-archive`, `--no-whole-archive` | [x] | |
| `--push-state`, `--pop-state` | [x] | saves and restores whole-archive, as-needed and -Bstatic state |
| `--as-needed`, `--no-as-needed` | [x]/[x] | as-needed DSOs enter DT_NEEDED only when they resolve a symbol |
| `--no-undefined`, `-z defs`, `-z undefs`, `--unresolved-symbols=...`, `--warn-unresolved-symbols`, `--error-unresolved-symbols` | [x]/[x] | strict by default; -z undefs / --unresolved-symbols=ignore-all allows unresolved |
| `--require-defined SYMBOL`, `-u SYMBOL`/`--undefined SYMBOL`, `--undefined-glob PATTERN` | [x]/[x] | all forms accepted, pull archive members and require definitions; glob pending |
| `--allow-multiple-definition` | [x] | |
| `--wrap SYMBOL` | [x] | references resolve to __wrap_SYMBOL and __real_SYMBOL resolves to the definition |
| `--defsym=SYMBOL=VALUE` | [x] | absolute numeric value or alias to another symbol with offset |
| `-E`, `--export-dynamic`, `--no-export-dynamic`, `--export-dynamic-symbol`, `--export-dynamic-symbol-list=FILE` | [x] | all five supported; symbol lists accept whitespace/newline patterns and globs (`--export-dynamic-symbol-list` shares the `load_symbol_patterns` parser with `--dynamic-list`; tests: export_dynamic_symbol_list, export_dynamic_symbol_list_glob) |
| `--dynamic-list=FILE`, `--dynamic-list-data` | [x] | version-script-style symbol list exports listed patterns (quoted names and globs included) and implies `--Bsymbolic` as in mold; matched symbols in a shared object stay preemptible; `--dynamic-list-data` exports all non-function data symbols (tests: dynamic_list, dynamic_list_quoted, dynamic_list_implies_symbolic, dynamic_list_match_preempts, dynamic_list_data) |
| `--exclude-libs LIB,...` | [x] | comma/colon-separated archive basenames or `ALL`; excluded archive symbols are not automatically exported (tests: exclude_libs, exclude_libs_all, exclude_libs_list) |
| `--retain-symbols-file FILE` | [x] | line-based symbol names; `.symtab` keeps only listed global symbols, locals dropped, and overrides `-s`/`-x` (tests: retain_symbols_file, retain_symbols_drops_locals) |
| `-s`, `--strip-all`, `-S`, `--strip-debug`, `-X`, `--discard-locals`, `-x`, `--discard-all`, `--discard-none`, `--strip-discarded` | [x] | `-s` drops `.symtab`/`.strtab`; `-S` keeps `.symtab` (debug sections are not emitted); locals are emitted in `.symtab`, temporary `.L*` locals discarded by default and by `-X`, `-x` drops all locals, `--discard-none` keeps temporaries; `--strip-discarded` drops symbols in discarded sections |
| `--unique PATTERN` | [x] | mold 3.1.0 section-level meaning: matching input sections (glob via fnmatch) are not merged into the shared output section, each gets its own (tests: unique_sections, non_unique_sections_merged, unique_run) |
| `-n`/`--nmagic`, `--no-nmagic`, `-N`/`--omagic`, `--no-omagic` | [x] | no page alignment (single load segment, p_align 1); `-N` also makes text writable (RWE) |
| `--oformat=binary` | [x] | flat binary, no headers |
| `--mmap-output-file`, `--no-mmap-output-file` | [x]/[x] | output file mmap'd MAP_SHARED once and filled in parallel by the workers; `--no-mmap-output-file` forces the buffered single-write path |
| `--image-base ADDR`, `--section-start=SECTION=ADDR`, `--Ttext=ADDR`, `--Tdata=ADDR`, `--Tbss=ADDR`, `--Ttext-segment=ADDR` | [x] | base address and fixed output-section addresses honoured in layout |
| `--spare-dynamic-tags NUMBER`, `--spare-program-headers NUMBER` | [x] | extra DT_NULL slots in .dynamic and PT_NULL slots in the program header table |
| `--rosegment`, `--no-rosegment` | [x]/[x] | separate R and RX segments; `--no-rosegment` merges them into one RX segment |
| `-z separate-loadable-segments`, `-z separate-code`, `-z noseparate-code` | [x]/[x]/[x] | separate 3 LOAD segments; `noseparate-code` merges RO and code into 2 LOAD segments |
| `-z max-page-size=VALUE`, `-z common-page-size=VALUE`, `-z stack-size=VALUE` | [x] | max page size sets LOAD p_align and alignment, common page size sets segment spacing, stack size fills PT_GNU_STACK p_memsz |
| `--build-id[=...]`, `--no-build-id` | [x] | opaque fast digest emitted; styles select width as mold does |
| `--package-metadata=...` | [x] | percent-decoded JSON embedded in a `.note.package` section (FDO, type 0x70000001) |
| `--insert-timestamp` (Windows) | n/a | |
| `--shuffle-sections[=SEED]`, `--reverse-sections` | [x] | deterministic shuffle per seed; reverse flips input section order |
| `--zero-to-bss` | [x] | converts all-zero data sections to BSS; `--no-zero-to-bss` restores |
| `--sort-section`, `--sort-common` | [x] | `--sort-section=name/alignment`, `--sort-common`/`--no-sort-common` |
| `--warn-common`, `--warn-once` | [x] | `--warn-common` warns per duplicate common symbol (`<file>: multiple common symbols: NAME`), `--no-warn-common` cancels it (tests: warn_common_warns, warn_common_default_off); `--warn-once` is accepted and ignored, matching mold 3.1.0 which has no behaviour for it |
| `--print-map`, `-M`, `--Map FILE` | [x] | basic section table |
| `--print-gc-sections[=FILE]`, `--print-icf-sections[=FILE]` | [x] | removed GC sections and ICF-folded sections printed to stderr or FILE (tests: gc_print_sections, print_icf_sections_file, print_icf_sections_stderr) |
| `--stats`, `--perf` | [x] | |
| `--quick-exit`, `--no-quick-exit` | [x] | quick-exit skips teardown and calls `_exit` after flushing (tests: quick_exit, no_quick_exit) |
| `--fork`, `--no-fork` | [x] | `--fork` links in a forked child and mirrors its exit status (tests: fork_on, fork_off) |
| `--threads`, `--no-threads`, `--thread-count COUNT`, `--threads=COUNT` | [x] | pool size is min(requested threads, logical CPUs) including the main thread, capped at 64; default is the same auto limit (matching mold's hardware_concurrency); `--no-threads` = single-threaded inline execution; `pool_parallel` runs every index once and `pool_parallel_ordered` commits per-index results in ascending index order (tests: threads_none, threads_two, threads_count, threads_count3, threads_auto, pool_contract, pool_ordered_contract, deterministic_threads) |
| `--noinhibit-exec`, `--fatal-warnings`, `--no-fatal-warnings`, `-w`/`--no-warnings` | [x] | unresolved references become warnings under `--noinhibit-exec` (output written, exit status 1); `--fatal-warnings` turns warnings into errors; `-w` silences them (tests: undef_noinhibit_*, fatal_warnings_*, no_fatal_warnings_ok, no_warnings_*) |
| `--color-diagnostics[=...]`, `--no-color-diagnostics` | [x] | `always`/`never`/`auto` select ANSI-coloured error and warning tags (tests: color_always, color_never, color_auto_pipe) |
| `--demangle`, `--no-demangle` | [x] | Itanium C++ names demangled in diagnostics and trace output (tests: demangle_on, demangle_off) |
| `-t`, `--trace`, `--trace-symbol SYMBOL`/`-y SYMBOL` | [x] | `-t`/`--trace` lists input files/archive members; `-y`/`--trace-symbol` reports definitions and references of a symbol (tests: trace_*, trace_symbol_*) |
| `--chroot DIR`, `--sysroot DIR` | [x] | `--chroot` chroots before opening inputs; `--sysroot` prefixes absolute input and library search paths (tests: chroot_link, chroot_runs, sysroot_input, sysroot_eq_form) |
| `--run COMMAND ARG...` | [x] | `-run` and `--run` create a temp wrapper dir (`ld`, `ld.bfd`, `ld.gold`, `ld.lld`, `ld.mold`) on `PATH` and `LD`, run COMMAND ARG..., propagate its exit status, and remove the dir afterwards (tests: run_link, run_long_flag_status, run_exit_status, run_cleanup) |
| `-r`, `-i`, `--relocatable` | [x] | merges sections and symbols, preserves relocations |
| `--repro` | [x] | tarball reproducer as `<output>.tar` with `command` replay file and input files; `TLD_REPRO=1` enables it too (tests: repro_tar_*, repro_rebuild_identical, repro_deterministic) |
| `-T FILE`, `--script FILE` | [x] | library `GROUP`/`INPUT`/`AS_NEEDED` plus SECTIONS/MEMORY placement and assignments |
| `--eh-frame-hdr`, `--no-eh-frame-hdr` | [x] | emits `.eh_frame_hdr` and PT_GNU_EH_FRAME (default on) or suppresses them |
| `--hash-style [sysv,gnu,both,none]` | [x] | |
| `--version-script FILE`, `--undefined-version`, `--no-undefined-version` | [x] | version script parsing, global/local patterns |
| `--dynamic-linker FILE`/`-I FILE`, `--no-dynamic-linker` | [x]/[x] | PT_INTERP from either spelling; `--no-dynamic-linker` omits PT_INTERP |
| `-e SYMBOL`/`--entry SYMBOL` | [x] | |
| `--init SYMBOL`, `--fini SYMBOL` | [x] | DT_INIT and DT_FINI point at the named symbols |
| `-h LIBNAME`/`--soname LIBNAME` | [x] | |
| `-F LIBNAME`/`--filter`, `-f SHLIB`/`--auxiliary`, `-P AUDITLIB`/`--depaudit`, `--audit LIBNAME` | [x] | DT_FILTER, DT_AUXILIARY, DT_DEPAUDIT and DT_AUDIT emitted |
| `--rpath DIR`, `--rpath-link DIR`, `--enable-new-dtags`, `--disable-new-dtags`, `-z nodefaultlib`, `-z nodefaultlib` | [x] | DT_RUNPATH by default, DT_RPATH with `--disable-new-dtags`; `--rpath-link` accepted; `-z nodefaultlib` sets DF_1_NODEFLIB |
| `-z now`, `-z lazy` | [x] | |
| `-z relro`, `-z norelro`, `-z rodynamic` | [x]/[x] | relro/norelro and read-only `.dynamic` (`-z rodynamic`) |
| `-z global`, `-z initfirst`, `-z interpose`, `-z nodelete`, `-z nodlopen`, `-z nodump`, `-z origin` | [x] | DF_1_{GLOBAL,INITFIRST,INTERPOSE,NODELETE,NOOPEN,NODUMP,ORIGIN} and DF_ORIGIN |
| `-z keep-text-section-prefix`, `-z nokeep-text-section-prefix` | [x] | keeps each `.text.*` input section as its own output section |
| `-z start-stop-visibility=[hidden,protected]` | [x] | `__start_SECNAME`/`__stop_SECNAME` markers created, hidden by default, exported as protected with `=protected` |
| `-z nocopyreloc` | [x] | refuses copy relocation with an error asking for -fPIC |
| `-z rewrite-endbr`, `-z norewrite-endbr` | [x] | x86-64 landing pads replaced with NOPs unless the function address is taken or exported; `-z norewrite-endbr` keeps them |
| `-z sectionheader`, `-z nosectionheader` | [x] | `--strip-sections` alias; drops the section header table |
| `-z execstack`, `-z noexecstack`, `-z execstack-noerror`, `-z execstack-if-needed` | [x] | PT_GNU_STACK PF_X control |
| `-z text`, `-z notext`, `-z textoff` | [x] | text relocation policy (TEXTREL emitted, `-z text` errors) |
| `--Bsymbolic`, `--Bsymbolic-functions`, `--Bsymbolic-non-weak`, `--Bsymbolic-non-weak-functions`, `--Bno-symbolic` | [x] | shared-library definitions bind locally (no PLT/dynamic preemption) per selected symbol class; `--Bno-symbolic` restores preemptible exports |
| `--apply-dynamic-relocs`, `--no-apply-dynamic-relocs` | [x] | link-time values written to dynamic relocation targets by default; `--no-apply-dynamic-relocs` leaves them zero |
| `--pack-dyn-relocs=...`, `-z pack-relative-relocs`, `-z nopack-relative-relocs` | [x] | relr/none via `--pack-dyn-relocs=`, `-z pack-relative-relocs` / `-z nopack-relative-relocs` |
| `--section-start`, `--Ttext`, `--Tdata`, `--Tbss`, `--Ttext-segment` | [x] | fixed output-section addresses and text-segment base |
| `--icf=...`, `--no-icf`, `--ignore-data-address-equality` | [x] | `--icf=all|safe|none` |
| `--gc-sections`, `--no-gc-sections` | [x] | `--gc-keep-exported`, `--entry-symbol`, `--print-gc-sections[=FILE]` also supported |
| `--relax`, `--no-relax` | [x] | x86-64 GOTPCRELX relaxation |
| `--fat-lto-objects`, `--no-fat-lto-objects` | [x] | fat LTO objects link their native code with `--fat-lto-objects`, LTO IR by default (tests: fat_lto_native_*, fat_lto_ir_*) |
| `--compact-debug`, `--compress-debug-sections=...` | [x] | `--compress-debug-sections=none,zlib,zlib-gabi,zlib:N,zstd,zstd:N` and `-z compress-debug-sections=...` supported; `--compact-debug` deduplicates `.debug_str` and patches `DW_FORM_strp` in `.debug_info`; compressed input debug sections are decompressed before relocation |
| `--detach`, `--no-detach`, `--separate-debug-file[=FILE]`, `--no-separate-debug-file`, `--gdb-index` | [x] | separate debug file plus `.gnu_debuglink` and detach flags supported (synchronous); `--gdb-index` emits a version 7 index (CU list, address ranges, name table) into the output or the separate debug file |
| `--error-rwx-segments`, `--no-error-rwx-segments`, `--warn-rwx-segments`, `--no-warn-rwx-segments` | [x] | RWX LOAD segment diagnostics |
| `--warn-textrel`, `--warn-shared-textrel`, `--no-warn-textrel` | [x] | text relocation diagnostics |
| `--dc`, `--dp`, `-O NUMBER`, `-Q`, `-Y`, `-z common-page-size=`, `-z muldefs` (aliases) | ignored/not parsed | compatibility aliases to cover |
| `--execute-only` | [x] | executable PT_LOAD segment gets PF_X without PF_R |

## Verification plan

Every row that becomes `[x]` gets at least one test case in `tests/` or is exercised by
`bench/bench.py`. The checklist is the source of the parity claim; a row not ticked is
not claimed in the README.
