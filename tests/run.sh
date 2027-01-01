#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
TLD="$PWD/tld"
OUT="tests/out"
rm -rf "$OUT"; mkdir -p "$OUT/elf32"
GCC=$(command -v gcc)
CLANG=$(command -v clang || true)
GCCDIR=$("$GCC" -print-file-name=crtbeginS.o | xargs dirname)
GCCDIR_NP=$("$GCC" -print-file-name=crtbegin.o | xargs dirname)
crt_path() {
    local n="$1" p
    p=$("$GCC" -print-file-name="$n")
    if [ -f "$p" ]; then printf '%s\n' "$p"; return; fi
    for p in "/usr/lib/x86_64-linux-gnu/$n" "/usr/lib/$n" "/usr/lib64/$n" "/lib/x86_64-linux-gnu/$n"; do
        if [ -f "$p" ]; then printf '%s\n' "$p"; return; fi
    done
    printf '%s\n' "/usr/lib/$n"
}
CRT_PIE=("$(crt_path Scrt1.o)" "$(crt_path crti.o)" "$GCCDIR/crtbeginS.o")
CRT_PIE_END=("$GCCDIR/crtendS.o" "$(crt_path crtn.o)")
CRT_NOPIE=("$(crt_path crt1.o)" "$(crt_path crti.o)" "$GCCDIR_NP/crtbegin.o")
CRT_NOPIE_END=("$GCCDIR_NP/crtend.o" "$(crt_path crtn.o)")
DL=/lib64/ld-linux-x86-64.so.2

pass=0; fail=0
check() {
    local name="$1" want="$2" got="$3"
    if [[ "$got" == "$want" ]]; then echo "ok   $name"; pass=$((pass+1));
    else echo "FAIL $name: want [$want] got [$got]"; fail=$((fail+1)); fi
}
runcheck() {
    local name="$1"; shift
    local out
    if out=$("$@" 2>&1); then echo "ok   $name"; pass=$((pass+1));
    else echo "FAIL $name: $out"; fail=$((fail+1)); fi
}

# 1. freestanding static executable
"$GCC" -c tests/progs/start.s -o "$OUT/start.o"
"$TLD" -o "$OUT/start" "$OUT/start.o"
"$OUT/start"; check static_exit 0 $?

# 2. PIE hello
"$GCC" -c -fPIE tests/progs/hello.c -o "$OUT/hello.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/hello" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check hello "$("$OUT/hello")" "hello from tld"

# 3. non-PIE hello
"$GCC" -c -fno-pie tests/progs/hello.c -o "$OUT/hello_np.o"
"$TLD" -no-pie --dynamic-linker "$DL" -o "$OUT/hello_np" "${CRT_NOPIE[@]}" "$OUT/hello_np.o" -lc "${CRT_NOPIE_END[@]}"
check hello_nopie "$("$OUT/hello_np")" "hello from tld"

# 4. multi-object PIE with function pointer in .data
"$GCC" -c -fPIE -O2 tests/progs/multi_a.c -o "$OUT/multi_a.o"
"$GCC" -c -fPIE -O2 tests/progs/multi_b.c -o "$OUT/multi_b.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/multi" "${CRT_PIE[@]}" "$OUT/multi_a.o" "$OUT/multi_b.o" -lc "${CRT_PIE_END[@]}"
check multi "$("$OUT/multi")" "multi 45 3 Success"

# 5. archive
"$GCC" -c -fPIE tests/progs/arch_a.c -o "$OUT/arch_a.o"
"$GCC" -c -fPIE tests/progs/arch_b.c -o "$OUT/arch_b.o"
ar rcs "$OUT/libarch.a" "$OUT/arch_a.o" "$OUT/arch_b.o"
"$GCC" -c -fPIE tests/progs/arch_main.c -o "$OUT/arch_main.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/arch" "${CRT_PIE[@]}" "$OUT/arch_main.o" "$OUT/libarch.a" -lc "${CRT_PIE_END[@]}"
check archive "$("$OUT/arch")" "arch 42"

# 6. GNU hash, build-id, relro, export-dynamic
"$TLD" -pie -E --build-id=sha1 --dynamic-linker "$DL" -o "$OUT/hello_gnu" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check hello_gnu "$("$OUT/hello_gnu")" "hello from tld"
readelf -n "$OUT/hello_gnu" > "$OUT/check.out"; grep -q NT_GNU_BUILD_ID "$OUT/check.out"
check build_id 0 $?
readelf -lW "$OUT/hello_gnu" > "$OUT/check.out"; grep -q GNU_RELRO "$OUT/check.out"
check relro 0 $?
readelf --dyn-syms "$OUT/hello_gnu" > "$OUT/check.out"; grep -q ' main$' "$OUT/check.out"
check export_dynamic 0 $?

# 7. SysV hash style
"$TLD" -pie --hash-style=sysv --dynamic-linker "$DL" -o "$OUT/hello_sysv" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check sysv_hash "$("$OUT/hello_sysv")" "hello from tld"
readelf -SW "$OUT/hello_sysv" > "$OUT/check.out"; grep -q '\.hash' "$OUT/check.out"
check sysv_hash_section 0 $?

# 8. shared library with soname
cat > "$OUT/foo.c" <<'CEOF'
int foo_value(void) { return 7; }
CEOF
"$GCC" -c -fPIC -fno-stack-protector "$OUT/foo.c" -o "$OUT/foo.o"
"$TLD" -shared -soname libfoo_test.so.1 -o "$OUT/libfoo_test.so.1" "$OUT/foo.o"
readelf -dW "$OUT/libfoo_test.so.1" > "$OUT/check.out"; grep -q 'libfoo_test.so.1' "$OUT/check.out"
check soname 0 $?

# 9. --whole-archive pulls an unreferenced member
cat > "$OUT/whole_a.c" <<'CEOF'
int whole_unused_symbol(void) { return 1; }
CEOF
"$GCC" -c -fPIE "$OUT/whole_a.c" -o "$OUT/whole_a.o"
ar rcs "$OUT/libwhole.a" "$OUT/whole_a.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/whole" "${CRT_PIE[@]}" "$OUT/hello.o" --whole-archive "$OUT/libwhole.a" --no-whole-archive -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/whole" > "$OUT/check.out"; grep -q whole_unused_symbol "$OUT/check.out"
check whole_archive 0 $?

# 9b. single-dash long options accepted by GNU ld / mold
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/whole_dash" "${CRT_PIE[@]}" "$OUT/hello.o" \
    -whole-archive "$OUT/libwhole.a" -no-whole-archive -export-dynamic -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/whole_dash" > "$OUT/check.out"; grep -q whole_unused_symbol "$OUT/check.out"
check whole_archive_single_dash 0 $?
readelf --dyn-syms "$OUT/whole_dash" > "$OUT/check.out"; grep -q ' main$' "$OUT/check.out"
check export_dynamic_single_dash 0 $?

# 10. --require-defined fails when absent
if "$TLD" -pie --require-defined no_such_symbol --dynamic-linker "$DL" -o "$OUT/bad" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}" 2>/dev/null; then
    check require_defined 1 0
else
    check require_defined 1 1
fi

# 11. response file
echo "-pie --dynamic-linker $DL -o $OUT/hello_resp ${CRT_PIE[*]} $OUT/hello.o -lc ${CRT_PIE_END[*]}" > "$OUT/args.rsp"
"$TLD" @"$OUT/args.rsp"
check response_file "$("$OUT/hello_resp")" "hello from tld"

# 11b. --repro tarball archives inputs + command line; rebuild is bit-identical
"$TLD" --repro --build-id=sha1 -o "$OUT/repro_a" "$OUT/start.o"
check repro_tar_exists 1 "$(test -f "$OUT/repro_a.tar" && echo 1 || echo 0)"
tar_list=$(tar -tf "$OUT/repro_a.tar")
check repro_tar_command 1 "$(grep -qx command <<<"$tar_list" && echo 1 || echo 0)"
check repro_tar_input 1 "$(grep -q 'start\.o$' <<<"$tar_list" && echo 1 || echo 0)"
rm -rf "$OUT/repro_extract"; mkdir -p "$OUT/repro_extract"
tar -xf "$OUT/repro_a.tar" -C "$OUT/repro_extract"
( cd "$OUT/repro_extract" && "$TLD" @command )
if cmp -s "$OUT/repro_a" "$OUT/repro_extract/$OUT/repro_a"; then check repro_rebuild_identical 0 0; else check repro_rebuild_identical 0 1; fi
"$TLD" --build-id=sha1 -o "$OUT/repro_b" "$OUT/start.o"
if cmp -s "$OUT/repro_a" "$OUT/repro_b"; then check repro_deterministic 0 0; else check repro_deterministic 0 1; fi
TLD_REPRO=1 "$TLD" -o "$OUT/repro_env" "$OUT/start.o"
check repro_env_tar 1 "$(test -f "$OUT/repro_env.tar" && echo 1 || echo 0)"

# 12. in-process link API (tld_link_memory): two in-memory objects, run output
build_src_test() { # outfile source flags...
    local out="$1" src="$2"; shift 2
    local objs=() s o ready=1
    for s in src/*.c; do
        case "$s" in */main.c) continue ;; esac
        o="${s%.c}.o"
        if [ ! -f "$o" ]; then ready=0; break; fi
        objs+=("$o")
    done
    if [ "$ready" -eq 1 ] &&
       "$GCC" -pthread ${TLD_TEST_CFLAGS:-} -Iinclude "$@" -c "$src" -o "$OUT/$out.o" &&
       "$GCC" -pthread ${TLD_TEST_CFLAGS:-} -o "$OUT/$out" "$OUT/$out.o" "${objs[@]}" -lz -lzstd -ldl; then
        return 0
    fi
    "$GCC" -pthread ${TLD_TEST_CFLAGS:-} -Iinclude "$@" "$src" $(ls src/*.c | grep -v '/main.c$') -o "$OUT/$out" -lz -lzstd
}
"$GCC" -c -O2 -fno-stack-protector tests/progs/mem_a.c -o "$OUT/mem_a.o"
"$GCC" -c -O2 -fno-stack-protector tests/progs/mem_b.c -o "$OUT/mem_b.o"
build_src_test mem_link_test tests/mem_link_test.c -O0
check mem_link "$("$OUT/mem_link_test" "$OUT/mem_a.o" "$OUT/mem_b.o")" "mem link ok"
# 12b. in-memory CREL object: the diagnostic name must not substitute a file
if command -v clang >/dev/null 2>&1 &&
   clang -c -Wa,--crel,--allow-experimental-crel tests/progs/mem_crel.c \
       -o "$OUT/mem_crel.o" 2>/dev/null &&
   readelf -S "$OUT/mem_crel.o" 2>/dev/null | grep -q crel; then
    build_src_test mem_crel_test tests/mem_crel_test.c -O0
    check mem_crel_inmemory "$("$OUT/mem_crel_test" "$OUT/mem_crel.o" \
        "$OUT/mem_crel_decoy.bin")" "mem crel ok"
fi
# worker pool contract: ordered commit, --no-threads equivalence, re-init
build_src_test pool_ordered_test tests/pool_ordered_test.c -O1
check pool_ordered_contract "$("$OUT/pool_ordered_test")" "pool ok"
# 13. relocatable output: merge sections and symbols, keep relocations
"$GCC" -c -fPIE -O1 tests/progs/reloc_a.c -o "$OUT/reloc_a.o"
"$GCC" -c -fPIE -O1 tests/progs/reloc_b.c -o "$OUT/reloc_b.o"
"$GCC" -c -fPIE -O1 tests/progs/reloc_main.c -o "$OUT/reloc_main.o"
"$TLD" -r -o "$OUT/reloc_ab.o" "$OUT/reloc_a.o" "$OUT/reloc_b.o"
readelf -h "$OUT/reloc_ab.o" > "$OUT/check.out"
if grep -q 'REL (Relocatable file)' "$OUT/check.out"; then check relocatable_type 0 0; else check relocatable_type 0 1; fi
readelf -rW "$OUT/reloc_ab.o" > "$OUT/check.out"
if grep -qE 'R_X86_64_(PC32|PLT32)' "$OUT/check.out"; then check relocatable_relocs 0 0; else check relocatable_relocs 0 1; fi
readelf -sW "$OUT/reloc_ab.o" > "$OUT/check.out"
if grep -q reloc_hello "$OUT/check.out" && grep -q reloc_counter "$OUT/check.out"; then
    check relocatable_symbols 0 0
else
    check relocatable_symbols 0 1
fi
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/reloc_prog" "${CRT_PIE[@]}" "$OUT/reloc_main.o" "$OUT/reloc_ab.o" -lc "${CRT_PIE_END[@]}"
check relocatable_link "$("$OUT/reloc_prog")" "reloc 42"
"$TLD" -i -o "$OUT/reloc_ab_i.o" "$OUT/reloc_a.o" "$OUT/reloc_b.o"
if cmp -s "$OUT/reloc_ab.o" "$OUT/reloc_ab_i.o"; then check relocatable_alias_i 0 0; else check relocatable_alias_i 0 1; fi
"$TLD" --relocatable -o "$OUT/reloc_ab_long.o" "$OUT/reloc_a.o" "$OUT/reloc_b.o"
if cmp -s "$OUT/reloc_ab.o" "$OUT/reloc_ab_long.o"; then check relocatable_alias_long 0 0; else check relocatable_alias_long 0 1; fi

# 14. static PIE: ET_DYN, no PT_INTERP, DT_RELA self-relocation applied by _start
"$GCC" -c tests/progs/spie_start.s -o "$OUT/spie_start.o"
"$GCC" -c -fPIE -O1 tests/progs/spie_main.c -o "$OUT/spie_main.o"
"$TLD" -static-pie -o "$OUT/spie" "$OUT/spie_start.o" "$OUT/spie_main.o"
readelf -h "$OUT/spie" > "$OUT/check.out"
if grep -q 'DYN (Position-Independent Executable file)' "$OUT/check.out"; then check static_pie_type 0 0; else check static_pie_type 0 1; fi
readelf -lW "$OUT/spie" > "$OUT/check.out"
if grep -q 'INTERP' "$OUT/check.out"; then check static_pie_no_interp 0 1; else check static_pie_no_interp 0 0; fi
readelf -dW "$OUT/spie" > "$OUT/check.out"
if grep -q '(RELA)' "$OUT/check.out" && grep -q '(FLAGS_1)' "$OUT/check.out"; then
    check static_pie_dynamic 0 0
else
    check static_pie_dynamic 0 1
fi
readelf -rW "$OUT/spie" > "$OUT/check.out"
if grep -q 'R_X86_64_RELATIVE' "$OUT/check.out"; then check static_pie_reloc 0 0; else check static_pie_reloc 0 1; fi
check static_pie_run "$("$OUT/spie")" "static pie ok"

# 15. -static prefers an archive over a shared library of the same name
mkdir -p "$OUT/libdir"
cat > "$OUT/pref.c" <<'CEOF'
int pref_value(void) { return 3; }
CEOF
"$GCC" -c -fno-pie -fno-pic "$OUT/pref.c" -o "$OUT/pref_a.o"
"$GCC" -c -fPIC "$OUT/pref.c" -o "$OUT/pref_so.o"
ar rcs "$OUT/libdir/libpref.a" "$OUT/pref_a.o"
"$TLD" -shared -o "$OUT/libdir/libpref.so" "$OUT/pref_so.o"
cat > "$OUT/pref_start.s" <<'AEOF'
    .text
    .globl _start
_start:
    call pref_value
    mov %eax, %edi
    mov $60, %eax
    syscall
AEOF
"$GCC" -c "$OUT/pref_start.s" -o "$OUT/pref_start.o"
"$TLD" -static -o "$OUT/pref" "$OUT/pref_start.o" -L "$OUT/libdir" -lpref
rc=0; "$OUT/pref" || rc=$?
check static_archive_pref 3 "$rc"

# 13. --gc-sections removes unreferenced sections and reports them
cat > "$OUT/gc.c" <<'CEOF'
#include <stdio.h>
int gc_used_value = 42;
int gc_unused_func(void) { return 7; }
int gc_unused_data[8] = {1};
int main(void) { printf("gc %d\n", gc_used_value); return 0; }
CEOF
"$GCC" -c -fPIE -O2 -ffunction-sections -fdata-sections "$OUT/gc.c" -o "$OUT/gc.o"
"$TLD" -pie --gc-sections --stats --dynamic-linker "$DL" -o "$OUT/gc" "${CRT_PIE[@]}" "$OUT/gc.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/gc.stats"
check gc_runs "$("$OUT/gc")" "gc 42"
readelf -sW "$OUT/gc" > "$OUT/check.out"
if grep -q gc_unused_func "$OUT/check.out" || grep -q gc_unused_data "$OUT/check.out"; then
    check gc_removed_sym 0 1
else
    check gc_removed_sym 0 0
fi
grep -q 'gc_removed_sections=[1-9]' "$OUT/gc.stats" && grep -q 'gc_unused_func' "$OUT/gc.stats"
check gc_stats_reports_removed 0 $?

"$TLD" -pie --gc-sections --dynamic-linker "$DL" -o "$OUT/multi_gc" "${CRT_PIE[@]}" "$OUT/multi_a.o" "$OUT/multi_b.o" -lc "${CRT_PIE_END[@]}"
check gc_data_reloc_chain "$("$OUT/multi_gc")" "multi 45 3 Success"

# 14. --print-gc-sections writes removed section names to a file
"$TLD" -pie --gc-sections --print-gc-sections="$OUT/gc.removed" --dynamic-linker "$DL" -o "$OUT/gc_print" "${CRT_PIE[@]}" "$OUT/gc.o" -lc "${CRT_PIE_END[@]}"
grep -q 'gc_unused_func' "$OUT/gc.removed"
check gc_print_sections 0 $?

# 15. without --gc-sections (and with --no-gc-sections) the section survives
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/gc_none" "${CRT_PIE[@]}" "$OUT/gc.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/gc_none" > "$OUT/check.out"
grep -q gc_unused_func "$OUT/check.out"
check gc_disabled_keeps 0 $?
"$TLD" -pie --gc-sections --no-gc-sections --dynamic-linker "$DL" -o "$OUT/gc_off" "${CRT_PIE[@]}" "$OUT/gc.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/gc_off" > "$OUT/check.out"
grep -q gc_unused_func "$OUT/check.out"
check no_gc_sections_keeps 0 $?

# 16. --gc-keep-exported keeps sections holding default-visibility globals
"$TLD" -pie --gc-sections --gc-keep-exported --dynamic-linker "$DL" -o "$OUT/gc_keep" "${CRT_PIE[@]}" "$OUT/gc.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/gc_keep" > "$OUT/check.out"
grep -q gc_unused_func "$OUT/check.out"
check gc_keep_exported 0 $?
check gc_keep_runs "$("$OUT/gc_keep")" "gc 42"

# 17. --undefined is a GC root
"$TLD" -pie --gc-sections -u gc_unused_func --dynamic-linker "$DL" -o "$OUT/gc_u" "${CRT_PIE[@]}" "$OUT/gc.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/gc_u" > "$OUT/check.out"
grep -q gc_unused_func "$OUT/check.out"
check undefined_root 0 $?

# 18. --gc-keep-exported keeps exported symbols in a shared library
"$TLD" -shared --gc-sections --gc-keep-exported -soname libfoo_gc.so.1 -o "$OUT/libfoo_gc.so.1" "$OUT/foo.o"
readelf --dyn-syms "$OUT/libfoo_gc.so.1" > "$OUT/check.out"
grep -q foo_value "$OUT/check.out"
check gc_keep_exported_shared 0 $?

# 18b. version-script exports are GC roots and keep everything reachable from them
cat > "$OUT/gc_ver.c" <<'CEOF'
#define _GNU_SOURCE
#include <dlfcn.h>
static volatile int gc_ver_data = 37;
__attribute__((noinline)) static int gc_ver_helper(void) { return gc_ver_data; }
__attribute__((noinline)) int gc_ver_exported(void) { return gc_ver_helper() + 5; }
int main(void) {
    int (*fn)(void) = (int (*)(void))dlsym(RTLD_DEFAULT, "gc_ver_exported");
    return (fn && fn() == 42) ? 0 : 1;
}
CEOF
cat > "$OUT/gc_ver.map" <<'CEOF'
{
  global:
    gc_ver_exported;
  local:
    *;
};
CEOF
"$GCC" -c -fPIE -O1 -ffunction-sections -fdata-sections "$OUT/gc_ver.c" -o "$OUT/gc_ver.o"
"$TLD" -pie --dynamic-linker "$DL" --version-script="$OUT/gc_ver.map" --gc-sections --icf=all \
    -o "$OUT/gc_ver" "${CRT_PIE[@]}" "$OUT/gc_ver.o" -lc "${CRT_PIE_END[@]}"
"$OUT/gc_ver"; check gc_version_script_export_run 0 $?
readelf --dyn-syms -W "$OUT/gc_ver" > "$OUT/check.out"
grep -q gc_ver_exported "$OUT/check.out"
check gc_version_script_export_dynsym 0 $?

# 18c. -export-dynamic must not root a symbol the version script makes local
cat > "$OUT/gc_ver_exp.c" <<'CEOF'
__attribute__((noinline)) int gc_ver_kept(void) { return 9; }
__attribute__((noinline)) int gc_ver_other(void) { return 11; }
int main(void) { return gc_ver_kept() == 9 ? 0 : 1; }
CEOF
cat > "$OUT/gc_ver_exp.map" <<'CEOF'
{
  global:
    gc_ver_kept;
  local:
    *;
};
CEOF
"$GCC" -c -fPIE -O1 -ffunction-sections -fdata-sections "$OUT/gc_ver_exp.c" -o "$OUT/gc_ver_exp.o"
"$TLD" -pie -export-dynamic --dynamic-linker "$DL" --version-script="$OUT/gc_ver_exp.map" --gc-sections \
    -o "$OUT/gc_ver_exp" "${CRT_PIE[@]}" "$OUT/gc_ver_exp.o" -lc "${CRT_PIE_END[@]}"
"$OUT/gc_ver_exp"; check gc_ver_local_not_rooted_run 0 $?
readelf -sW "$OUT/gc_ver_exp" > "$OUT/check.out"
if grep -q 'gc_ver_other' "$OUT/check.out"; then check gc_ver_local_dropped 0 1; else check gc_ver_local_dropped 0 0; fi

# 19. --entry-symbol is a GC root
"$TLD" -pie --gc-sections --entry-symbol gc_unused_func --dynamic-linker "$DL" -o "$OUT/gc_entry" "${CRT_PIE[@]}" "$OUT/gc.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/gc_entry" > "$OUT/check.out"
grep -q gc_unused_func "$OUT/check.out"
check entry_symbol_root 0 $?
# 20. mold-compatible linker swap: -run, -B wrapper dir, LD=, CMake
bash tests/driver.sh
# 21. TLS: local-exec, initial-exec, relocations and shared-library IE
"$GCC" -c -fPIE -O2 tests/progs/tls_data.c -o "$OUT/tls_data.o"
"$GCC" -c -fPIE -O2 -ftls-model=initial-exec tests/progs/tls_main.c -o "$OUT/tls_ie.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/tls_ie" "${CRT_PIE[@]}" "$OUT/tls_data.o" "$OUT/tls_ie.o" -lc "${CRT_PIE_END[@]}"
check tls_initial_exec "$("$OUT/tls_ie")" "$(printf '11 22 0 33 34\n5 7 9 11 12')"
readelf -lW "$OUT/tls_ie" > "$OUT/check.out"; grep -q '^  TLS' "$OUT/check.out"
check tls_phdr 0 $?
"$GCC" -c -fPIE -O2 -ftls-model=local-exec tests/progs/tls_main.c -o "$OUT/tls_le.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/tls_le" "${CRT_PIE[@]}" "$OUT/tls_data.o" "$OUT/tls_le.o" -lc "${CRT_PIE_END[@]}"
check tls_local_exec "$("$OUT/tls_le")" "$(printf '11 22 0 33 34\n5 7 9 11 12')"
"$GCC" -c tests/progs/tls_relocs.s -o "$OUT/tls_relocs.o"
"$GCC" -c -fPIE -O2 -ftls-model=initial-exec tests/progs/tls_relocs_main.c -o "$OUT/tls_relocs_main.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/tls_rel" "${CRT_PIE[@]}" "$OUT/tls_relocs.o" "$OUT/tls_relocs_main.o" -lc "${CRT_PIE_END[@]}"
check tls_relocations "$("$OUT/tls_rel")" "tls relocs ok"
"$GCC" -c -fPIC -O2 -ftls-model=initial-exec tests/progs/tls_shared.c -o "$OUT/tls_shared.o"
"$TLD" -shared -soname libtls_test.so -o "$OUT/libtls_test.so" "$OUT/tls_shared.o"
"$GCC" -c -fPIE -O2 tests/progs/tls_shared_main.c -o "$OUT/tls_shared_main.o"
"$TLD" -pie --dynamic-linker "$DL" -L "$OUT" -o "$OUT/tls_shared" "${CRT_PIE[@]}" "$OUT/tls_shared_main.o" -ltls_test -lc "${CRT_PIE_END[@]}"
check tls_shared "$(LD_LIBRARY_PATH="$OUT" "$OUT/tls_shared")" "100 10"

# 20. LTO through the LLVM gold plugin: raw bitcode and modern .llvm.lto object
if command -v clang >/dev/null 2>&1; then
    cat > "$OUT/lto_a.c" <<'CEOF'
int lto_foo(int x) { return x * 6; }
int lto_unused(void) { return 99; }
CEOF
    cat > "$OUT/lto_b.c" <<'CEOF'
#include <stdio.h>
int lto_foo(int);
int main(void) { printf("lto %d\n", lto_foo(7)); return 0; }
CEOF
    cat > "$OUT/lto_reg.c" <<'CEOF'
int lto_foo(int x) { return x * 10; }
CEOF
    clang -flto -c "$OUT/lto_a.c" -o "$OUT/lto_a.o"
    clang -flto -c "$OUT/lto_b.c" -o "$OUT/lto_b.o"
    "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/lto_raw" "${CRT_PIE[@]}" "$OUT/lto_b.o" "$OUT/lto_a.o" -lc "${CRT_PIE_END[@]}"
    check lto_raw "$("$OUT/lto_raw")" "lto 42"
    if readelf -sW "$OUT/lto_raw" | grep -q lto_unused; then
        check lto_unused_eliminated 0 1
    else
        check lto_unused_eliminated 0 0
    fi

    clang -flto -ffat-lto-objects -c "$OUT/lto_a.c" -o "$OUT/lto_a_fat.o"
    clang -flto -ffat-lto-objects -c "$OUT/lto_b.c" -o "$OUT/lto_b_fat.o"
    readelf -SW "$OUT/lto_a_fat.o" > "$OUT/check.out"; grep -q '\.llvm\.lto' "$OUT/check.out"
    check lto_modern_section 0 $?
    "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/lto_modern" "${CRT_PIE[@]}" "$OUT/lto_b_fat.o" "$OUT/lto_a_fat.o" -lc "${CRT_PIE_END[@]}"
    check lto_modern "$("$OUT/lto_modern")" "lto 42"

    "$GCC" -c -fPIC "$OUT/lto_reg.c" -o "$OUT/lto_reg.o"
    "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/lto_reg" "${CRT_PIE[@]}" "$OUT/lto_b.o" "$OUT/lto_a.o" "$OUT/lto_reg.o" -lc "${CRT_PIE_END[@]}"
    check lto_regular_wins "$("$OUT/lto_reg")" "lto 70"
else
    echo "skip lto (clang not installed)"
fi

# 21. thin archive input (long member name from the name table, no member data)
"$GCC" -c -fPIE tests/progs/arch_b.c -o "$OUT/thin_long_member_name_arch_b.o"
"$GCC" -c -fPIE tests/progs/arch_a.c -o "$OUT/thin_arch_extra.o"
ar rcsT "$OUT/libarch_thin.a" "$OUT/thin_long_member_name_arch_b.o" "$OUT/thin_arch_extra.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/arch_thin" "${CRT_PIE[@]}" "$OUT/arch_main.o" "$OUT/libarch_thin.a" -lc "${CRT_PIE_END[@]}"
check thin_archive "$("$OUT/arch_thin")" "arch 42"

# 21b. thin archive member whose long name contains a directory separator
mkdir -p "$OUT/thinsub/with_no_strings"
cp "$OUT/thin_long_member_name_arch_b.o" "$OUT/thinsub/with_no_strings/initial_preferences.o"
cp "$OUT/thin_arch_extra.o" "$OUT/thinsub/extra.o"
(cd "$OUT" && ar rcsT libarch_thin_sub.a thinsub/with_no_strings/initial_preferences.o thinsub/extra.o)
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/arch_thin_sub" "${CRT_PIE[@]}" "$OUT/arch_main.o" "$OUT/libarch_thin_sub.a" -lc "${CRT_PIE_END[@]}"
check thin_archive_subdir "$("$OUT/arch_thin_sub")" "arch 42"

# 22. --oformat=binary
cat > "$OUT/binfmt.c" <<'CEOF'
const char bin_banner[] = "TLD_RAW_BINARY";
int bin_value(void) { return 42; }
CEOF
"$GCC" -c -fno-pie -O2 "$OUT/binfmt.c" -o "$OUT/binfmt.o"
"$TLD" -no-pie -e bin_value --oformat=binary --Map="$OUT/binfmt.map" -o "$OUT/binfmt.bin" "$OUT/binfmt.o"
if [[ "$(head -c 4 "$OUT/binfmt.bin" | od -An -tx1 | tr -d ' \n')" == "7f454c46" ]]; then
    check binary_no_elf 0 1
else
    check binary_no_elf 0 0
fi
grep -aq 'TLD_RAW_BINARY' "$OUT/binfmt.bin"
check binary_content 0 $?
if grep -aq 'GCC:' "$OUT/binfmt.bin"; then
    check binary_no_comment 0 1
else
    check binary_no_comment 0 0
fi
grep -q '\.text' "$OUT/binfmt.map"
check binary_map_text 0 $?
if grep -qE '\.(symtab|strtab|shstrtab|comment)' "$OUT/binfmt.map"; then
    check binary_map_no_meta 0 1
else
    check binary_map_no_meta 0 0
fi

# 23. --dependency-file
"$TLD" -pie --dynamic-linker "$DL" --dependency-file="$OUT/multi.dep" -o "$OUT/multi_dep" "${CRT_PIE[@]}" "$OUT/multi_a.o" "$OUT/multi_b.o" -lc "${CRT_PIE_END[@]}"
check dep_binary "$("$OUT/multi_dep")" "multi 45 3 Success"
dep_target=$(head -n 1 "$OUT/multi.dep")
if [[ "$dep_target" == "$OUT/multi_dep: "* ]] && [[ "$dep_target" == *"$OUT/multi_a.o"* ]] && [[ "$dep_target" == *"$OUT/multi_b.o"* ]]; then
    check dep_rule 0 0
else
    check dep_rule 0 1
fi
grep -Fxq "$OUT/multi_a.o:" "$OUT/multi.dep"
check dep_member_rule 0 $?

# 25. mold abs-reloc-promotion: a read-only absolute reference promotes the
# imported symbol to a copy relocation / canonical PLT, and writable
# references to the same symbol resolve at link time as well.
cat > "$OUT/abs_a.c" <<'CEOF'
int foo = 3;
void bar() {}
CEOF
"$GCC" -fPIC -shared "$OUT/abs_a.c" -o "$OUT/libabs_a.so"
cat > "$OUT/abs_b.c" <<'CEOF'
extern int foo;
void bar();
int *const foo1 = &foo;
void (*const bar1)() = bar;
CEOF
cat > "$OUT/abs_c.c" <<'CEOF'
#include <stdio.h>
extern int foo;
void bar();
extern int *const foo1;
extern void (*const bar1)();
#define REF(n) \
  __attribute__((section("rw" #n))) int *foo##n = &foo; \
  __attribute__((section("rw" #n))) void (*bar##n)() = bar;
REF(2) REF(3) REF(4) REF(5) REF(6) REF(7) REF(8) REF(9)
int main() { printf("%d %d\n", foo1 == foo2, bar1 == bar9); }
CEOF
"$GCC" -fno-PIC -c "$OUT/abs_b.c" -o "$OUT/abs_b.o"
"$GCC" -fno-PIC -c "$OUT/abs_c.c" -o "$OUT/abs_c.o"
"$TLD" -no-pie --dynamic-linker "$DL" -o "$OUT/abs_exe" "${CRT_NOPIE[@]}" \
    "$OUT/abs_b.o" "$OUT/abs_c.o" "$OUT/libabs_a.so" -lc "${CRT_NOPIE_END[@]}"
check abs_reloc_promotion "$(LD_LIBRARY_PATH="$OUT" "$OUT/abs_exe")" "1 1"
abs_rels=$(readelf -rW "$OUT/abs_exe")
check abs_reloc_foo_once 1 "$(printf '%s\n' "$abs_rels" | grep -cw foo || true)"
check abs_reloc_bar_once 1 "$(printf '%s\n' "$abs_rels" | grep -cw bar || true)"

# 26. mold copyrel: aliases in the shared library share one copy relocation
cat > "$OUT/copy_a.c" <<'CEOF'
#include <stdio.h>
extern int foo;
extern int *get_bar();
int main() {
  printf("%d %d %d\n", foo, *get_bar(), &foo == get_bar());
  return 0;
}
CEOF
cat > "$OUT/copy_b.c" <<'CEOF'
extern int bar;
int *get_bar() { return &bar; }
CEOF
cat > "$OUT/copy_c.c" <<'CEOF'
int foo = 42;
extern int bar __attribute__((alias("foo")));
extern int baz __attribute__((alias("foo")));
CEOF
"$GCC" -fno-PIC -c "$OUT/copy_a.c" -o "$OUT/copy_a.o"
"$GCC" -fno-PIC -c "$OUT/copy_b.c" -o "$OUT/copy_b.o"
"$GCC" -fPIC -c "$OUT/copy_c.c" -o "$OUT/copy_c.o"
"$TLD" -shared -o "$OUT/libcopy_c.so" "$OUT/copy_c.o"
"$TLD" -no-pie --dynamic-linker "$DL" -o "$OUT/copyrel" "${CRT_NOPIE[@]}" \
    "$OUT/copy_a.o" "$OUT/copy_b.o" "$OUT/libcopy_c.so" -lc "${CRT_NOPIE_END[@]}"
check copyrel "$(LD_LIBRARY_PATH="$OUT" "$OUT/copyrel")" "42 42 1"

# 27. mold common-archive: COMMON is overridden by an archive member's strong
# definition, and a weak undefined reference does not pull a member.
cat > "$OUT/ca.c" <<'CEOF'
#include <stdio.h>
int foo;
int bar;
extern int baz;
__attribute__((weak)) int two();
int main() {
  printf("%d %d %d %d\n", foo, bar, baz, two ? two() : -1);
}
CEOF
cat > "$OUT/cb.c" <<'CEOF'
int foo = 5;
CEOF
cat > "$OUT/cc.c" <<'CEOF'
int bar;
int two() { return 2; }
CEOF
cat > "$OUT/cd.c" <<'CEOF'
int baz;
CEOF
"$GCC" -fcommon -c "$OUT/ca.c" -o "$OUT/ca.o"
"$GCC" -fcommon -c "$OUT/cb.c" -o "$OUT/cb.o"
"$GCC" -fcommon -c "$OUT/cc.c" -o "$OUT/cc.o"
"$GCC" -fcommon -c "$OUT/cd.c" -o "$OUT/cd.o"
(cd "$OUT" && ar rcs libce.a cb.o cc.o cd.o)
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/common_exe" "${CRT_PIE[@]}" \
    "$OUT/ca.o" "$OUT/libce.a" -lc "${CRT_PIE_END[@]}"
check common_archive "$("$OUT/common_exe")" "5 0 0 -1"
cat > "$OUT/cf.c" <<'CEOF'
int bar = 0;
int baz = 7;
int two() { return 2; }
CEOF
"$GCC" -fcommon -c "$OUT/cf.c" -o "$OUT/cf.o"
(cd "$OUT" && ar rcs libcf.a cb.o cf.o)
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/common_exe2" "${CRT_PIE[@]}" \
    "$OUT/ca.o" "$OUT/libcf.a" -lc "${CRT_PIE_END[@]}"
check common_archive_strong "$("$OUT/common_exe2")" "5 0 7 2"

# 28. mold init-array-priorities: priority-suffixed sections run first in
# ascending order, plain sections after; glibc reverses .fini_array at exit.
"$GCC" -c -o "$OUT/ia_a.o" -xc - <<'CEOF'
#include <stdio.h>
__attribute__((constructor(10000))) void init4() { printf("1"); }
CEOF
"$GCC" -c -o "$OUT/ia_b.o" -xc - <<'CEOF'
#include <stdio.h>
__attribute__((constructor(1000))) void init3() { printf("2"); }
CEOF
"$GCC" -c -o "$OUT/ia_c.o" -xc - <<'CEOF'
#include <stdio.h>
__attribute__((constructor)) void init1() { printf("3"); }
CEOF
"$GCC" -c -o "$OUT/ia_d.o" -xc - <<'CEOF'
#include <stdio.h>
__attribute__((constructor)) void init2() { printf("4"); }
CEOF
"$GCC" -c -o "$OUT/ia_e.o" -xc - <<'CEOF'
#include <stdio.h>
__attribute__((destructor(10000))) void fini4() { printf("5"); }
CEOF
"$GCC" -c -o "$OUT/ia_f.o" -xc - <<'CEOF'
#include <stdio.h>
__attribute__((destructor(1000))) void fini3() { printf("6"); }
CEOF
"$GCC" -c -o "$OUT/ia_g.o" -xc - <<'CEOF'
#include <stdio.h>
__attribute__((destructor)) void fini1() { printf("7"); }
CEOF
"$GCC" -c -o "$OUT/ia_h.o" -xc - <<'CEOF'
#include <stdio.h>
__attribute__((destructor)) void fini2() { printf("8"); }
CEOF
echo 'int main() {}' > "$OUT/ia_i.c"
"$GCC" -c -o "$OUT/ia_i.o" "$OUT/ia_i.c"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/initarr" "${CRT_PIE[@]}" \
    "$OUT/ia_a.o" "$OUT/ia_b.o" "$OUT/ia_c.o" "$OUT/ia_d.o" \
    "$OUT/ia_e.o" "$OUT/ia_f.o" "$OUT/ia_g.o" "$OUT/ia_h.o" "$OUT/ia_i.o" \
    -lc "${CRT_PIE_END[@]}"
check init_array_priorities "$("$OUT/initarr")" "21348756"

# 29. mold build-id: like mold, md5/sha1/sha256/fast select the digest width
# of an opaque fast build-id (not the named literal digest); uuid is v4-shaped,
# and HEXSTRING is emitted verbatim. The expected digests below moved because
# the digest construction changed, not because the output bytes changed.
echo 'int main() { return 0; }' > "$OUT/bi.c"
"$GCC" -c -o "$OUT/bi.o" "$OUT/bi.c"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/bi_default" "${CRT_PIE[@]}" "$OUT/bi.o" -lc "${CRT_PIE_END[@]}" --build-id
check build_id_default 0 "$(readelf -n "$OUT/bi_default" | grep -q 'GNU.*0x00000014.*NT_GNU_BUILD_ID'; echo $?)"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/bi_uuid" "${CRT_PIE[@]}" "$OUT/bi.o" -lc "${CRT_PIE_END[@]}" --build-id=uuid
check build_id_uuid 0 "$(readelf -nW "$OUT/bi_uuid" | grep -qE 'Build ID: ............4...[89abcdef]'; echo $?)"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/bi_md5" "${CRT_PIE[@]}" "$OUT/bi.o" -lc "${CRT_PIE_END[@]}" --build-id=md5
check build_id_md5 0 "$(readelf -n "$OUT/bi_md5" | grep -q 'GNU.*0x00000010.*NT_GNU_BUILD_ID'; echo $?)"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/bi_sha1" "${CRT_PIE[@]}" "$OUT/bi.o" -lc "${CRT_PIE_END[@]}" --build-id=sha1
check build_id_sha1 0 "$(readelf -n "$OUT/bi_sha1" | grep -q 'GNU.*0x00000014.*NT_GNU_BUILD_ID'; echo $?)"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/bi_sha256" "${CRT_PIE[@]}" "$OUT/bi.o" -lc "${CRT_PIE_END[@]}" --build-id=sha256
check build_id_sha256 0 "$(readelf -n "$OUT/bi_sha256" | grep -q 'GNU.*0x00000020.*NT_GNU_BUILD_ID'; echo $?)"
check build_id_md5_digest 0 "$(python3 tests/check_build_id.py fast16 "$OUT/bi_md5"; echo $?)"
check build_id_sha1_digest 0 "$(python3 tests/check_build_id.py fast "$OUT/bi_sha1"; echo $?)"
check build_id_sha256_digest 0 "$(python3 tests/check_build_id.py fast32 "$OUT/bi_sha256"; echo $?)"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/bi_fast" "${CRT_PIE[@]}" "$OUT/bi.o" -lc "${CRT_PIE_END[@]}" --build-id=fast
check build_id_fast 0 "$(readelf -n "$OUT/bi_fast" | grep -q 'GNU.*0x00000020.*NT_GNU_BUILD_ID'; echo $?)"
check build_id_fast_digest 0 "$(python3 tests/check_build_id.py fast32 "$OUT/bi_fast"; echo $?)"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/bi_hex" "${CRT_PIE[@]}" "$OUT/bi.o" -lc "${CRT_PIE_END[@]}" --build-id=0xdeadbeefdeadbeef
check build_id_hex 0 "$(readelf -n "$OUT/bi_hex" | grep -q 'Build ID: deadbeefdeadbeef'; echo $?)"
check build_id_default_small_digest 0 "$(python3 tests/check_build_id.py fast "$OUT/bi_default"; echo $?)"
cat > "$OUT/bi_big.S" <<'CEOF'
.section .data
.globl bi_big_data
bi_big_data:
.fill 4194321, 1, 0x5a
CEOF
"$GCC" -c -o "$OUT/bi_big.o" "$OUT/bi_big.S"
"$TLD" --build-id -o "$OUT/bi_big" "$OUT/start.o" "$OUT/bi_big.o"
"$TLD" --build-id --threads 1 -o "$OUT/bi_big_t1" "$OUT/start.o" "$OUT/bi_big.o"
"$TLD" --build-id --threads 4 -o "$OUT/bi_big_t4" "$OUT/start.o" "$OUT/bi_big.o"
check build_id_big_digest 0 "$(python3 tests/check_build_id.py fast-tree "$OUT/bi_big"; echo $?)"
if cmp -s "$OUT/bi_big" "$OUT/bi_big_t1"; then check build_id_big_threads1 0 0; else check build_id_big_threads1 0 1; fi
if cmp -s "$OUT/bi_big" "$OUT/bi_big_t4"; then check build_id_big_threads4 0 0; else check build_id_big_threads4 0 1; fi
"$TLD" --build-id=sha1 -o "$OUT/bi_big_sha1" "$OUT/start.o" "$OUT/bi_big.o"
# --build-id=sha1 selects a 20-byte opaque id, not literal SHA-1 (mold parity)
check build_id_big_sha1_digest 0 "$(python3 tests/check_build_id.py fast-tree "$OUT/bi_big_sha1"; echo $?)"
# 30. --version-script and .symver
cat > "$OUT/ver.c" <<'CEOF'
int foo_v1(void) { return 11; }
int foo_v2(void) { return 22; }
int keep_v(void) { return 44; }
int hidden_v(void) { return 33; }
__asm__(".symver foo_v1,foo@VER_1.0");
__asm__(".symver foo_v2,foo@@VER_2.0");
CEOF
cat > "$OUT/ver.map" <<'CEOF'
VER_1.0 {
  global:
    foo;
    keep_*;
  local:
    *;
};
VER_2.0 {
  global:
    foo;
};
CEOF
"$GCC" -fPIC -c "$OUT/ver.c" -o "$OUT/ver.o"
"$TLD" -shared -soname libver_test.so.1 --version-script="$OUT/ver.map" \
    -o "$OUT/libver_test.so.1" "$OUT/ver.o"
ln -sf libver_test.so.1 "$OUT/libver_test.so"
readelf -V "$OUT/libver_test.so.1" > "$OUT/check.out"
grep -q 'VER_1.0' "$OUT/check.out" && grep -q 'VER_2.0' "$OUT/check.out" && grep -q 'BASE' "$OUT/check.out"
check version_verdef 0 $?
readelf --dyn-syms -W "$OUT/libver_test.so.1" > "$OUT/check.out"
grep -q 'foo@@VER_2.0' "$OUT/check.out" && grep -q 'foo@VER_1.0' "$OUT/check.out" \
    && grep -q 'keep_v@@VER_1.0' "$OUT/check.out"
check version_dynsym 0 $?
if grep -q 'hidden_v' "$OUT/check.out"; then
    check version_local_hidden 1 0
else
    check version_local_hidden 1 1
fi
readelf -dW "$OUT/libver_test.so.1" > "$OUT/check.out"
grep -q '(VERSYM)' "$OUT/check.out" && grep -q '(VERDEF)' "$OUT/check.out" \
    && grep -q '(VERDEFNUM)' "$OUT/check.out"
check version_dynamic 0 $?
cat > "$OUT/ver_user.c" <<'CEOF'
#include <stdio.h>
extern int foo(void);
extern int foo_old(void);
__asm__(".symver foo_old,foo@VER_1.0");
int main(void) { printf("%d %d\n", foo(), foo_old()); return 0; }
CEOF
"$GCC" "$OUT/ver_user.c" -L"$OUT" -lver_test -o "$OUT/ver_user"
check version_runtime "$(LD_LIBRARY_PATH="$OUT" "$OUT/ver_user")" "22 11"
cat > "$OUT/ver_dso_user.c" <<'CEOF'
extern int foo(void);
extern int foo_old(void);
__asm__(".symver foo_old,foo@VER_1.0");
int main(void) { return foo() + foo_old() == 33 ? 0 : 1; }
CEOF
"$GCC" -c -fPIE "$OUT/ver_dso_user.c" -o "$OUT/ver_dso_user.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/ver_dso_user" "${CRT_PIE[@]}" \
    "$OUT/ver_dso_user.o" -L"$OUT" -lver_test -lc "${CRT_PIE_END[@]}"
check version_dso_link 0 $?
cat > "$OUT/ver_static_def.c" <<'CEOF'
int foo_impl(void) { return 7; }
__asm__(".symver foo_impl,foo@V1");
CEOF
cat > "$OUT/ver_static_user.c" <<'CEOF'
extern int foo_v1(void);
__asm__(".symver foo_v1,foo@V1");
int main(void) { return foo_v1() == 7 ? 0 : 1; }
CEOF
"$GCC" -fPIC -c "$OUT/ver_static_def.c" -o "$OUT/ver_static_def.o"
"$GCC" -fPIC -c "$OUT/ver_static_user.c" -o "$OUT/ver_static_user.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/ver_static_user" "${CRT_PIE[@]}" \
    "$OUT/ver_static_def.o" "$OUT/ver_static_user.o" -lc "${CRT_PIE_END[@]}"
check version_static_symver_link 0 $?
"$OUT/ver_static_user"; check version_static_symver_run 0 $?
cat > "$OUT/vglob2.c" <<'CEOF'
int v_foo_1(void) { return 1; }
int x_mid_b(void) { return 2; }
int b_mid_x(void) { return 3; }
int zfoo(void) { return 4; }
int f1x(void) { return 5; }
int f12x(void) { return 6; }
CEOF
cat > "$OUT/vglob2.map" <<'CEOF'
VG_2 {
  global:
    *foo*;
    *mid*b;
    f?x;
  local:
    *;
};
CEOF
"$GCC" -fPIC -c "$OUT/vglob2.c" -o "$OUT/vglob2.o"
"$TLD" -shared -soname libvglob2.so --version-script="$OUT/vglob2.map" \
    -o "$OUT/libvglob2.so" "$OUT/vglob2.o"
readelf --dyn-syms -W "$OUT/libvglob2.so" > "$OUT/check.out"
grep -q 'v_foo_1@@VG_2' "$OUT/check.out" && grep -q 'zfoo@@VG_2' "$OUT/check.out" \
    && grep -q 'x_mid_b@@VG_2' "$OUT/check.out" && ! grep -q 'b_mid_x' "$OUT/check.out" \
    && grep -q 'f1x@@VG_2' "$OUT/check.out" && ! grep -q 'f12x' "$OUT/check.out"
check version_glob_segment_match 0 $?
cat > "$OUT/bad_ver.map" <<'CEOF'
V1 { global: no_such_version_symbol; local: *; };
CEOF
"$TLD" -shared --undefined-version --version-script="$OUT/bad_ver.map" \
    -o "$OUT/libbadver.so" "$OUT/foo.o"
check version_undefined_version_ok 0 $?
if "$TLD" -shared --no-undefined-version --version-script="$OUT/bad_ver.map" \
    -o "$OUT/libbadver.so" "$OUT/foo.o" 2>/dev/null; then
    check version_no_undefined_version 1 0
else
    check version_no_undefined_version 1 1
fi

cat > "$OUT/vglob.c" <<'CEOF'
int a_mid_b(void) { return 1; }
int amidx(void) { return 1; }
int f1x(void) { return 2; }
int f12x(void) { return 2; }
int axbyc(void) { return 3; }
CEOF
cat > "$OUT/vglob.map" <<'CEOF'
VG_1 {
  global:
    *mid*b;
    f?x;
    a*y*c;
  local:
    *;
};
CEOF
"$GCC" -fPIC -c "$OUT/vglob.c" -o "$OUT/vglob.o"
"$TLD" -shared -soname libvglob.so --version-script="$OUT/vglob.map" \
    -o "$OUT/libvglob.so" "$OUT/vglob.o"
readelf --dyn-syms -W "$OUT/libvglob.so" > "$OUT/check.out"
grep -q 'a_mid_b@@VG_1' "$OUT/check.out" && grep -q 'f1x@@VG_1' "$OUT/check.out" \
    && grep -q 'axbyc@@VG_1' "$OUT/check.out" && ! grep -q 'amidx' "$OUT/check.out" \
    && ! grep -q 'f12x' "$OUT/check.out"
check version_glob_match 0 $?

symval() {
    readelf -sW "$1" | awk -v s="$2" '$8 == s { print $2; exit }'
}

# 30. ICF: --icf=all|safe|none, address significance, --ignore-data-address-equality
cat > "$OUT/icf_calls.c" <<'CEOF'
int foo(int x) { return x * 2 + 1; }
int bar(int x) { return x * 2 + 1; }
int main(void) { return (foo(1) == 3 && bar(2) == 5) ? 0 : 1; }
CEOF
"$GCC" -c -fPIE -O1 -ffunction-sections -fdata-sections "$OUT/icf_calls.c" -o "$OUT/icf_calls.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/icf_none" "${CRT_PIE[@]}" "$OUT/icf_calls.o" -lc "${CRT_PIE_END[@]}"
"$OUT/icf_none"; check icf_none_run 0 $?
[[ "$(symval "$OUT/icf_none" foo)" != "$(symval "$OUT/icf_none" bar)" ]]
check icf_none_unfolded 0 $?
"$TLD" -pie --icf=safe --dynamic-linker "$DL" -o "$OUT/icf_safe" "${CRT_PIE[@]}" "$OUT/icf_calls.o" -lc "${CRT_PIE_END[@]}"
"$OUT/icf_safe"; check icf_safe_run 0 $?
[[ "$(symval "$OUT/icf_safe" foo)" == "$(symval "$OUT/icf_safe" bar)" ]]
check icf_safe_folded 0 $?
"$TLD" -pie --icf=all --dynamic-linker "$DL" -o "$OUT/icf_all" "${CRT_PIE[@]}" "$OUT/icf_calls.o" -lc "${CRT_PIE_END[@]}"
[[ "$(symval "$OUT/icf_all" foo)" == "$(symval "$OUT/icf_all" bar)" ]]
check icf_all_folded 0 $?

cat > "$OUT/icf_addr.c" <<'CEOF'
int h1(int x) { return x + 5; }
int h2(int x) { return x + 5; }
int (*p)(int) = h1;
int main(void) { return (p(1) == 6 && h2(2) == 7) ? 0 : 1; }
CEOF
"$GCC" -c -fPIE -O1 -ffunction-sections -fdata-sections "$OUT/icf_addr.c" -o "$OUT/icf_addr.o"
"$TLD" -pie --icf=safe --dynamic-linker "$DL" -o "$OUT/icf_addr_safe" "${CRT_PIE[@]}" "$OUT/icf_addr.o" -lc "${CRT_PIE_END[@]}"
"$OUT/icf_addr_safe"; check icf_safe_addr_run 0 $?
[[ "$(symval "$OUT/icf_addr_safe" h1)" != "$(symval "$OUT/icf_addr_safe" h2)" ]]
check icf_safe_addr_kept 0 $?
"$TLD" -pie --icf=all --dynamic-linker "$DL" -o "$OUT/icf_addr_all" "${CRT_PIE[@]}" "$OUT/icf_addr.o" -lc "${CRT_PIE_END[@]}"
"$OUT/icf_addr_all"; check icf_all_addr_run 0 $?
[[ "$(symval "$OUT/icf_addr_all" h1)" == "$(symval "$OUT/icf_addr_all" h2)" ]]
check icf_all_addr_folded 0 $?

cat > "$OUT/icf_data.c" <<'CEOF'
const int arr1[4] = {1, 2, 3, 4};
const int arr2[4] = {1, 2, 3, 4};
int main(void) { return (arr1[1] + arr2[2] == 5) ? 0 : 1; }
CEOF
"$GCC" -c -fPIE -O1 -ffunction-sections -fdata-sections "$OUT/icf_data.c" -o "$OUT/icf_data.o"
"$TLD" -pie --icf=all --dynamic-linker "$DL" -o "$OUT/icf_data_plain" "${CRT_PIE[@]}" "$OUT/icf_data.o" -lc "${CRT_PIE_END[@]}"
[[ "$(symval "$OUT/icf_data_plain" arr1)" != "$(symval "$OUT/icf_data_plain" arr2)" ]]
check icf_data_kept 0 $?
"$TLD" -pie --icf=all --ignore-data-address-equality --dynamic-linker "$DL" -o "$OUT/icf_data_fold" "${CRT_PIE[@]}" "$OUT/icf_data.o" -lc "${CRT_PIE_END[@]}"
"$OUT/icf_data_fold"; check icf_data_fold_run 0 $?
[[ "$(symval "$OUT/icf_data_fold" arr1)" == "$(symval "$OUT/icf_data_fold" arr2)" ]]
check icf_data_folded 0 $?
"$TLD" -pie --icf=all --no-icf --dynamic-linker "$DL" -o "$OUT/icf_data_no" "${CRT_PIE[@]}" "$OUT/icf_data.o" -lc "${CRT_PIE_END[@]}"
[[ "$(symval "$OUT/icf_data_no" arr1)" != "$(symval "$OUT/icf_data_no" arr2)" ]]
check icf_no_icf 0 $?






# 30. AArch64 static executable: machine, adrp/add, adr, bl/b, GOT, ABS64
if [[ -z "$CLANG" ]]; then
    echo "FAIL aarch64_static: clang is required to assemble the aarch64 fixtures"
    fail=$((fail+1))
else
    "$CLANG" --target=aarch64-linux-gnu -c tests/progs/a64_static.s -o "$OUT/a64_static.o"
    "$TLD" -m aarch64elf -no-pie -o "$OUT/a64_static" "$OUT/a64_static.o"
    runcheck aarch64_static python3 tests/check_aarch64.py static "$OUT/a64_static"

    # 31. AArch64 PIE against a shared library: PLT0/stubs, .got/.got.plt, dynamic relocations
    "$CLANG" --target=aarch64-linux-gnu -c tests/progs/a64_lib.s -o "$OUT/a64_lib.o"
    "$CLANG" --target=aarch64-linux-gnu -c tests/progs/a64_pie.s -o "$OUT/a64_pie.o"
    "$TLD" -m aarch64linux -shared -soname liba64ext.so -o "$OUT/liba64ext.so" "$OUT/a64_lib.o"
    "$TLD" -m aarch64linux -pie --dynamic-linker /lib/ld-linux-aarch64.so.1 -o "$OUT/a64_pie" "$OUT/a64_pie.o" "$OUT/liba64ext.so"
    runcheck aarch64_pie python3 tests/check_aarch64.py pie "$OUT/a64_pie"

    # 32. AArch64 out-of-range relocation checks
    cat > "$OUT/a64_bad_adrp.s" <<'AEOF'
.text
.globl _start
_start:
    adrp x0, far
    ret
.bss
.space 0x100000000
.globl far
far:
    .skip 8
AEOF
    "$CLANG" --target=aarch64-linux-gnu -c "$OUT/a64_bad_adrp.s" -o "$OUT/a64_bad_adrp.o"
    if "$TLD" -m aarch64linux -no-pie -o "$OUT/a64_bad_adrp" "$OUT/a64_bad_adrp.o" 2>"$OUT/a64_bad_adrp.err"; then
        check aarch64_range_adrp 1 0
    else
        if grep -q "out of range" "$OUT/a64_bad_adrp.err"; then check aarch64_range_adrp 1 1; else check aarch64_range_adrp 1 0; fi
    fi
    cat > "$OUT/a64_bad_call.s" <<'AEOF'
.text
.globl _start
_start:
    bl far2
    ret
.bss
.space 0x8000000
.globl far2
far2:
    .skip 8
AEOF
    "$CLANG" --target=aarch64-linux-gnu -c "$OUT/a64_bad_call.s" -o "$OUT/a64_bad_call.o"
    if "$TLD" -m aarch64linux -no-pie -o "$OUT/a64_bad_call" "$OUT/a64_bad_call.o" 2>"$OUT/a64_bad_call.err"; then
        check aarch64_range_call 1 0
    else
        if grep -q "out of range" "$OUT/a64_bad_call.err"; then check aarch64_range_call 1 1; else check aarch64_range_call 1 0; fi
    fi
fi

# 32b. s390x: EM_S390 big-endian output, R_390 relocations, PLT/GOT layout
if [[ -n "$CLANG" ]]; then
    "$CLANG" --target=s390x-linux-gnu -c tests/progs/s390x_static.s -o "$OUT/s390x_static.o"
    "$TLD" -m elf64_s390 -no-pie -o "$OUT/s390x_static" "$OUT/s390x_static.o"
    runcheck s390x_static python3 tests/check_s390x.py static "$OUT/s390x_static"

    "$CLANG" --target=s390x-linux-gnu -c tests/progs/s390x_lib.s -o "$OUT/s390x_lib.o"
    "$CLANG" --target=s390x-linux-gnu -c tests/progs/s390x_pie.s -o "$OUT/s390x_pie.o"
    "$TLD" -m elf64_s390 -shared -soname libs390ext.so -o "$OUT/libs390ext.so" "$OUT/s390x_lib.o"
    "$TLD" -m elf64_s390 -pie --dynamic-linker /lib/ld64.so.1 -o "$OUT/s390x_pie" "$OUT/s390x_pie.o" "$OUT/libs390ext.so"
    runcheck s390x_pie python3 tests/check_s390x.py pie "$OUT/s390x_pie"

    python3 tests/gen_s390x_reloc.py "$OUT/s390x_reloc.o"
    "$TLD" -m elf64_s390 -no-pie -o "$OUT/s390x_reloc" "$OUT/s390x_reloc.o"
    runcheck s390x_reloc python3 tests/check_s390x.py reloc "$OUT/s390x_reloc"

    if "$TLD" -m elf64_s390 -no-pie -o "$OUT/s390x_mismatch" "$OUT/start.o" 2>/dev/null; then
        check s390x_machine_mismatch 1 0
    else
        check s390x_machine_mismatch 1 1
    fi
fi

# RISC-V 64/32 (LE): static, PIE/shared, relocations, PLT/GOT, range checks
if [[ -n "$CLANG" ]]; then
    "$CLANG" --target=riscv64-linux-gnu -c tests/progs/rv64_static.s -o "$OUT/rv64_static.o"
    "$TLD" -m elf64lriscv -no-pie -o "$OUT/rv64_static" "$OUT/rv64_static.o"
    runcheck riscv64_static python3 tests/check_riscv.py static "$OUT/rv64_static"

    "$CLANG" --target=riscv64-linux-gnu -c tests/progs/rv64_lib.s -o "$OUT/rv64_lib.o"
    "$CLANG" --target=riscv64-linux-gnu -c tests/progs/rv64_pie.s -o "$OUT/rv64_pie.o"
    "$TLD" -m elf64lriscv -shared -soname librvext.so -o "$OUT/librvext.so" "$OUT/rv64_lib.o"
    "$TLD" -m riscv64 -pie --dynamic-linker /lib/ld-linux-riscv64-lp64d.so.1 -o "$OUT/rv64_pie" "$OUT/rv64_pie.o" "$OUT/librvext.so"
    runcheck riscv64_pie python3 tests/check_riscv.py pie "$OUT/rv64_pie"

    "$CLANG" --target=riscv32-linux-gnu -c tests/progs/rv32_static.s -o "$OUT/rv32_static.o"
    "$TLD" -m elf32lriscv -no-pie -o "$OUT/rv32_static" "$OUT/rv32_static.o"
    runcheck riscv32_static python3 tests/check_riscv32.py static "$OUT/rv32_static"

    "$CLANG" --target=riscv32-linux-gnu -c tests/progs/rv32_lib.s -o "$OUT/rv32_lib.o"
    "$CLANG" --target=riscv32-linux-gnu -c tests/progs/rv32_pie.s -o "$OUT/rv32_pie.o"
    "$TLD" -m elf32lriscv -shared -soname librv32ext.so -o "$OUT/librv32ext.so" "$OUT/rv32_lib.o"
    "$TLD" -m elf32lriscv -pie --dynamic-linker /lib/ld-linux-riscv32-ilp32d.so.1 -o "$OUT/rv32_pie" "$OUT/rv32_pie.o" "$OUT/librv32ext.so"
    runcheck riscv32_pie python3 tests/check_riscv32.py pie "$OUT/rv32_pie"

    cat > "$OUT/rv64_bad_call.s" <<'AEOF'
.text
.globl _start
_start:
    call far3
    ret
.bss
.space 0x90000000
.globl far3
far3:
    .skip 8
AEOF
    "$CLANG" --target=riscv64-linux-gnu -c "$OUT/rv64_bad_call.s" -o "$OUT/rv64_bad_call.o"
    if "$TLD" -m elf64lriscv -no-pie -o "$OUT/rv64_bad_call" "$OUT/rv64_bad_call.o" 2>"$OUT/rv64_bad_call.err"; then
        check riscv_range_call 1 0
    else
        if grep -q "out of range" "$OUT/rv64_bad_call.err"; then check riscv_range_call 1 1; else check riscv_range_call 1 0; fi
    fi
    if "$TLD" -m elf64briscv -no-pie -o "$OUT/rv64be" "$OUT/rv64_static.o" 2>"$OUT/rv64be.err"; then
        check riscv_be_reject 1 0
    else
        if grep -q "big-endian RISC-V" "$OUT/rv64be.err"; then check riscv_be_reject 1 1; else check riscv_be_reject 1 0; fi
    fi
fi
# PowerPC64 (elf64ppc BE + elf64lppc LE): ELFv2 ABI, TOC/GOT/PLT, relocations
if [[ -z "$CLANG" ]]; then
    echo "FAIL ppc64_static: clang is required to assemble the ppc64 fixtures"
    fail=$((fail+1))
else
    for spec in "le|powerpc64le-linux-gnu||elf64lppc" "be|powerpc64-linux-gnu|-mabi=elfv2|elf64ppc"; do
        IFS='|' read -r ptag ptriple pabi ptarget <<< "$spec"
        "$CLANG" --target="$ptriple" $pabi -c tests/progs/ppc64_static.s -o "$OUT/ppc64_static_$ptag.o"
        "$TLD" -m "$ptarget" -no-pie -o "$OUT/ppc64_static_$ptag" "$OUT/ppc64_static_$ptag.o"
        runcheck "ppc64_static_$ptag" python3 tests/check_ppc64.py static "$ptag" "$OUT/ppc64_static_$ptag"
        ar rcs "$OUT/libppc64_$ptag.a" "$OUT/ppc64_static_$ptag.o"
        "$TLD" -m "$ptarget" -no-pie --whole-archive "$OUT/libppc64_$ptag.a" -o "$OUT/ppc64_static_ar_$ptag"
        runcheck "ppc64_static_archive_$ptag" python3 tests/check_ppc64.py static "$ptag" "$OUT/ppc64_static_ar_$ptag"

        "$CLANG" --target="$ptriple" $pabi -c tests/progs/ppc64_lib.s -o "$OUT/ppc64_lib_$ptag.o"
        "$CLANG" --target="$ptriple" $pabi -c tests/progs/ppc64_pie.s -o "$OUT/ppc64_pie_$ptag.o"
        "$TLD" -m "$ptarget" -shared -soname libppc64ext.so -o "$OUT/libppc64ext_$ptag.so" "$OUT/ppc64_lib_$ptag.o"
        "$TLD" -m "$ptarget" -pie --dynamic-linker /lib/ld64.so.2 -o "$OUT/ppc64_pie_$ptag" "$OUT/ppc64_pie_$ptag.o" "$OUT/libppc64ext_$ptag.so"
        runcheck "ppc64_pie_$ptag" python3 tests/check_ppc64.py pie "$ptag" "$OUT/ppc64_pie_$ptag"

        "$CLANG" --target="$ptriple" $pabi -c -O2 -fPIC tests/progs/ppc64_c.c -o "$OUT/ppc64_c_$ptag.o"
        "$TLD" -m "$ptarget" -pie --dynamic-linker /lib/ld64.so.2 -o "$OUT/ppc64_c_$ptag" "$OUT/ppc64_c_$ptag.o" "$OUT/libppc64ext_$ptag.so"
        runcheck "ppc64_c_$ptag" python3 tests/check_ppc64.py cobj "$ptag" "$OUT/ppc64_c_$ptag"
    done

    # ppc64 out-of-range branch
    cat > "$OUT/ppc64_bad_call.s" <<'PEOF'
.abiversion 2
.text
.globl _start
_start:
    bl far
    blr
.bss
.space 0x8000000
.globl far
far:
    .skip 8
PEOF
    "$CLANG" --target=powerpc64le-linux-gnu -c "$OUT/ppc64_bad_call.s" -o "$OUT/ppc64_bad_call.o"
    if "$TLD" -m elf64lppc -no-pie -o "$OUT/ppc64_bad_call" "$OUT/ppc64_bad_call.o" 2>"$OUT/ppc64_bad_call.err"; then
        check ppc64_range_rel24 1 0
    else
        if grep -q "out of range" "$OUT/ppc64_bad_call.err"; then check ppc64_range_rel24 1 1; else check ppc64_range_rel24 1 0; fi
    fi

    # endianness mismatch between target and object is rejected
    if "$TLD" -m elf64ppc -no-pie -o "$OUT/ppc64_bad_endian" "$OUT/ppc64_static_le.o" 2>"$OUT/ppc64_bad_endian.err"; then
        check ppc64_endian_mismatch 1 0
    else
        if grep -q "endianness does not match" "$OUT/ppc64_bad_endian.err"; then check ppc64_endian_mismatch 1 1; else check ppc64_endian_mismatch 1 0; fi
    fi

    # ELFv1 big-endian objects are refused with a clear message
    "$CLANG" --target=powerpc64-linux-gnu -c tests/progs/ppc64_c.c -o "$OUT/ppc64_lib_v1.o"
    if "$TLD" -m elf64ppc -shared -o "$OUT/ppc64_lib_v1.so" "$OUT/ppc64_lib_v1.o" 2>"$OUT/ppc64_lib_v1.err"; then
        check ppc64_elfv1_rejected 1 0
    else
        if grep -q "ELFv1" "$OUT/ppc64_lib_v1.err"; then check ppc64_elfv1_rejected 1 1; else check ppc64_elfv1_rejected 1 0; fi
    fi
fi

# 32-bit PowerPC target rejects a mismatched input machine
if "$TLD" -m elf32ppc -no-pie -o "$OUT/ppc32" "$OUT/start.o" 2>"$OUT/ppc32.err"; then
    check ppc32_machine_mismatch 1 0
else
    check ppc32_machine_mismatch 1 1
fi
# 33. Target machine mismatch is rejected
if "$TLD" -m aarch64linux -no-pie -o "$OUT/mismatch" "$OUT/start.o" 2>"$OUT/mismatch.err"; then
    check aarch64_machine_mismatch 1 0
else
    check aarch64_machine_mismatch 1 1
fi
if "$TLD" -m elf64lriscv -no-pie -o "$OUT/mismatch_rv" "$OUT/start.o" 2>"$OUT/mismatch_rv.err"; then
    check riscv_machine_mismatch 1 0
else
    check riscv_machine_mismatch 1 1
fi

# 34. linker scripts: GROUP/INPUT/OUTPUT expansion from mold's own tests
cat > "$OUT/group.script" <<EOF
GROUP("$PWD/$OUT/start.o")
EOF
"$TLD" -o "$OUT/script_group" -T "$OUT/group.script"
"$OUT/script_group"; check script_group_exit 0 $?

mkdir -p "$OUT/scriptdir"
cp "$OUT/start.o" "$OUT/scriptdir/a.o"
cat > "$OUT/scriptdir/input.script" <<'EOF'
INPUT(a.o)
EOF
"$TLD" -o "$OUT/script_input" --default-script "$OUT/scriptdir/input.script"
"$OUT/script_input"; check script_input_exit 0 $?

mkdir -p "$OUT/scriptnested/lib" "$OUT/scriptnested/obj"
cp "$OUT/start.o" "$OUT/scriptnested/obj/a.o"
cat > "$OUT/scriptnested/lib/nested.script" <<'EOF'
GROUP ( ../obj/a.o )
EOF
"$TLD" -o "$OUT/script_nested" "$OUT/scriptnested/lib/nested.script"
"$OUT/script_nested"; check script_nested_exit 0 $?

cat > "$OUT/output.script" <<EOF
OUTPUT("$PWD/$OUT/script_named")
GROUP("$PWD/$OUT/start.o")
EOF
"$TLD" -T "$OUT/output.script"
"$OUT/script_named"; check script_output_exit 0 $?

# 32. SECTIONS, MEMORY/REGIONS, dot and PROVIDE assignments
"$GCC" -c tests/progs/script_start.s -o "$OUT/script_start.o"
cat > "$OUT/placement.ld" <<'EOF'
ENTRY(_start)
MEMORY
{
  FLASH (rx) : ORIGIN = 0x400000, LENGTH = 0x10000
  RAM (rw)   : ORIGIN = 0x410000, LENGTH = 0x10000
}
SECTIONS
{
  . = 0x401000;
  .text : {
    *(.text .text.*)
    PROVIDE(script_text_end = .);
  } > FLASH
  .rodata : { *(.rodata .rodata.*) } > FLASH
  .data : {
    *(.data .data.*)
    PROVIDE(script_data_end = .);
  } > RAM
  .bss : {
    *(.bss .bss.*)
    PROVIDE(script_bss_end = .);
  } > RAM
  script_const = 0x40 + (0x10 - 0xe);
  PROVIDE(script_var = 0x999999);
}
EOF
"$TLD" -no-pie -o "$OUT/script_place" --script "$OUT/placement.ld" "$OUT/script_start.o"
"$OUT/script_place"; check script_place_exit 0 $?
readelf -SW "$OUT/script_place" > "$OUT/check.out"
grep -qE '\.text[[:space:]]+PROGBITS[[:space:]]+0000000000401000' "$OUT/check.out"
check script_text_addr 0 $?
grep -qE '\.data[[:space:]]+PROGBITS[[:space:]]+0000000000410000' "$OUT/check.out"
check script_data_addr 0 $?
readelf -sW "$OUT/script_place" > "$OUT/check.out"
grep -qE '0000000000000042 .* ABS script_const' "$OUT/check.out"
check script_const 0 $?
grep -qE '0000000000410000 +[0-9]+ +NOTYPE +GLOBAL +DEFAULT +[0-9]+ +script_var' "$OUT/check.out"
check script_provide_no_override 0 $?
grep -qE '0000000000401014 .* ABS script_text_end' "$OUT/check.out"
check script_provide_referenced 0 $?

# 35. every output path (shared map, buffered write, and the chunked writev
# fallback used when the output cannot be mapped) produces a working binary
for mode in mmap write fallback; do
    TLD_OUTBUF="$mode" "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/hello_$mode" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
    check "output_$mode" "$("$OUT/hello_$mode")" "hello from tld"
done
head -c 200000 /dev/zero > "$OUT/hello_fallback_trunc"; chmod +x "$OUT/hello_fallback_trunc"
TLD_OUTBUF=fallback "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/hello_fallback_trunc" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check output_fallback_truncate "$("$OUT/hello_fallback_trunc")" "hello from tld"
[[ "$(stat -c %s "$OUT/hello_fallback_trunc")" -lt 200000 ]]
check output_fallback_truncate_size 0 $?

# 36. linking over a larger existing file truncates it
head -c 200000 /dev/zero > "$OUT/hello_trunc"; chmod +x "$OUT/hello_trunc"
TLD_OUTBUF=write "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/hello_trunc" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check output_truncate "$("$OUT/hello_trunc")" "hello from tld"
[[ "$(stat -c %s "$OUT/hello_trunc")" -lt 200000 ]]
check output_truncate_size 0 $?

# 37. i386 (ELFCLASS32) target suite
if bash tests/i386.sh "$TLD" "$OUT"; then pass=$((pass+1)); else fail=$((fail+1)); fi
# start-group
cat > "$OUT/grp_a.c" <<'CEOF'
int grp_b(void);
int grp_a(void) { return grp_b() + 1; }
CEOF
cat > "$OUT/grp_b.c" <<'CEOF'
int grp_a2(void);
int grp_b(void) { return grp_a2() + 1; }
CEOF
cat > "$OUT/grp_a2.c" <<'CEOF'
int grp_a2(void) { return 10; }
CEOF
cat > "$OUT/grp_main.c" <<'CEOF'
extern int grp_a(void);
int main(void) { return grp_a() - 12; }
CEOF
"$GCC" -c -fPIE "$OUT/grp_a.c" -o "$OUT/grp_a.o"
"$GCC" -c -fPIE "$OUT/grp_b.c" -o "$OUT/grp_b.o"
"$GCC" -c -fPIE "$OUT/grp_a2.c" -o "$OUT/grp_a2.o"
"$GCC" -c -fPIE "$OUT/grp_main.c" -o "$OUT/grp_main.o"
ar rcs "$OUT/libgrpa.a" "$OUT/grp_a.o" "$OUT/grp_a2.o"
ar rcs "$OUT/libgrpb.a" "$OUT/grp_b.o"
if "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/grp_bad" "${CRT_PIE[@]}" "$OUT/grp_main.o" "$OUT/libgrpa.a" "$OUT/libgrpb.a" -lc "${CRT_PIE_END[@]}" 2>/dev/null; then
    check group_requires 1 1
else check group_requires 1 0; fi
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/grp_ok" "${CRT_PIE[@]}" "$OUT/grp_main.o" --start-group "$OUT/libgrpa.a" "$OUT/libgrpb.a" --end-group -lc "${CRT_PIE_END[@]}"
rc=0; "$OUT/grp_ok" || rc=$?; check group_runs 0 "$rc"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/grp_ok2" "${CRT_PIE[@]}" "$OUT/grp_main.o" -\( "$OUT/libgrpa.a" "$OUT/libgrpb.a" -\) -lc "${CRT_PIE_END[@]}"
rc=0; "$OUT/grp_ok2" || rc=$?; check group_paren_runs 0 "$rc"

# explicit object files inside --start-group are always linked
cat > "$OUT/grp_obj.c" <<'CEOF'
int grp_obj_unused_global = 7;
CEOF
"$GCC" -c -fPIE "$OUT/grp_obj.c" -o "$OUT/grp_obj.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/grp_obj_out" "${CRT_PIE[@]}" "$OUT/hello.o" --start-group "$OUT/grp_obj.o" --end-group -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/grp_obj_out" > "$OUT/check.out"
if grep -q ' grp_obj_unused_global$' "$OUT/check.out"; then check group_object_included 0 0; else check group_object_included 0 1; fi

# -C DIR
mkdir -p "$OUT/cdir"
cat > "$OUT/cdir/hello_c.c" <<'CEOF'
#include <stdio.h>
int main(void) { printf("cdir ok\n"); return 0; }
CEOF
"$GCC" -c -fPIE "$OUT/cdir/hello_c.c" -o "$OUT/cdir/hello_c.o"
CDIR_ABS=$(cd "$OUT/cdir" && pwd)
OUT_ABS=$(cd "$OUT" && pwd)
(cd /tmp && "$TLD" -C "$CDIR_ABS" -pie --dynamic-linker "$DL" -o "$OUT_ABS/cdir_out" "${CRT_PIE[@]}" hello_c.o -lc "${CRT_PIE_END[@]}")
check cd_dir "$("$OUT/cdir_out")" "cdir ok"
(cd /tmp && "$TLD" --directory="$CDIR_ABS" -pie --dynamic-linker "$DL" -o "$OUT_ABS/cdir_out2" "${CRT_PIE[@]}" hello_c.o -lc "${CRT_PIE_END[@]}")
check cd_dir_long "$("$OUT/cdir_out2")" "cdir ok"

# start-lib / end-lib
cat > "$OUT/sl_used.c" <<'CEOF'
int sl_used(void) { return 5; }
CEOF
cat > "$OUT/sl_unused.c" <<'CEOF'
int sl_unused(void) { return 9; }
CEOF
cat > "$OUT/sl_main.c" <<'CEOF'
int sl_used(void);
int main(void) { return sl_used() - 5; }
CEOF
"$GCC" -c -fPIE "$OUT/sl_used.c" -o "$OUT/sl_used.o"
"$GCC" -c -fPIE "$OUT/sl_unused.c" -o "$OUT/sl_unused.o"
"$GCC" -c -fPIE "$OUT/sl_main.c" -o "$OUT/sl_main.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/sl_out" "${CRT_PIE[@]}" "$OUT/sl_main.o" --start-lib "$OUT/sl_used.o" "$OUT/sl_unused.o" --end-lib -lc "${CRT_PIE_END[@]}"
rc=0; "$OUT/sl_out" || rc=$?; check startlib_runs 0 "$rc"
readelf -sW "$OUT/sl_out" > "$OUT/check.out"
if grep -q ' sl_unused$' "$OUT/check.out"; then check startlib_unused_dropped 0 1; else check startlib_unused_dropped 0 0; fi
if grep -q ' sl_used$' "$OUT/check.out"; then check startlib_used_pulled 0 0; else check startlib_used_pulled 0 1; fi

# push-state / pop-state
cat > "$OUT/push_whole.c" <<'CEOF'
int push_whole_unused(void) { return 1; }
CEOF
cat > "$OUT/push_skip.c" <<'CEOF'
int push_skip_unused(void) { return 2; }
CEOF
"$GCC" -c -fPIE "$OUT/push_whole.c" -o "$OUT/push_whole.o"
"$GCC" -c -fPIE "$OUT/push_skip.c" -o "$OUT/push_skip.o"
ar rcs "$OUT/libpush_whole.a" "$OUT/push_whole.o"
ar rcs "$OUT/libpush_skip.a" "$OUT/push_skip.o"
cat > "$OUT/push_main.c" <<'CEOF'
int main(void) { return 0; }
CEOF
"$GCC" -c -fPIE "$OUT/push_main.c" -o "$OUT/push_main.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/push_out" "${CRT_PIE[@]}" "$OUT/push_main.o" --push-state --whole-archive "$OUT/libpush_whole.a" --pop-state "$OUT/libpush_skip.a" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/push_out" > "$OUT/check.out"
if grep -q ' push_whole_unused$' "$OUT/check.out"; then check pushstate_whole_pulled 0 0; else check pushstate_whole_pulled 0 1; fi
if grep -q ' push_skip_unused$' "$OUT/check.out"; then check pushstate_restored 0 1; else check pushstate_restored 0 0; fi

# as-needed / no-as-needed
cat > "$OUT/need_used.c" <<'CEOF'
int need_used_fn(void) { return 4; }
CEOF
cat > "$OUT/need_unused.c" <<'CEOF'
int need_unused_fn(void) { return 8; }
CEOF
cat > "$OUT/need_main.c" <<'CEOF'
int need_used_fn(void);
int main(void) { return need_used_fn() - 4; }
CEOF
"$GCC" -c -fPIC "$OUT/need_used.c" -o "$OUT/need_used.o"
"$GCC" -c -fPIC "$OUT/need_unused.c" -o "$OUT/need_unused.o"
"$GCC" -c -fPIE "$OUT/need_main.c" -o "$OUT/need_main.o"
"$TLD" -shared -soname libneed_used.so -o "$OUT/libneed_used.so" "$OUT/need_used.o"
"$TLD" -shared -soname libneed_unused.so -o "$OUT/libneed_unused.so" "$OUT/need_unused.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/asneeded" "${CRT_PIE[@]}" "$OUT/need_main.o" --as-needed "$OUT/libneed_used.so" "$OUT/libneed_unused.so" -lc "${CRT_PIE_END[@]}"
readelf -dW "$OUT/asneeded" > "$OUT/check.out"
if grep -q 'libneed_unused.so' "$OUT/check.out"; then check as_needed_drops 0 1; else check as_needed_drops 0 0; fi
if grep -q 'libneed_used.so' "$OUT/check.out"; then check as_needed_keeps 0 0; else check as_needed_keeps 0 1; fi
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/noasneeded" "${CRT_PIE[@]}" "$OUT/need_main.o" --no-as-needed "$OUT/libneed_used.so" "$OUT/libneed_unused.so" -lc "${CRT_PIE_END[@]}"
readelf -dW "$OUT/noasneeded" > "$OUT/check.out"
if grep -q 'libneed_unused.so' "$OUT/check.out"; then check no_as_needed_keeps 0 0; else check no_as_needed_keeps 0 1; fi

# -z defs / -z undefs / --no-undefined
cat > "$OUT/undef_main.c" <<'CEOF'
extern int undef_missing_fn(void);
int main(void) { return undef_missing_fn(); }
CEOF
"$GCC" -c -fPIE "$OUT/undef_main.c" -o "$OUT/undef_main.o"
if "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/undef_bad" "${CRT_PIE[@]}" "$OUT/undef_main.o" -lc "${CRT_PIE_END[@]}" 2>/dev/null; then check undef_default_fails 1 0; else check undef_default_fails 1 1; fi
if "$TLD" -pie -z defs --dynamic-linker "$DL" -o "$OUT/undef_bad2" "${CRT_PIE[@]}" "$OUT/undef_main.o" -lc "${CRT_PIE_END[@]}" 2>/dev/null; then check z_defs_fails 1 0; else check z_defs_fails 1 1; fi
if "$TLD" -pie -z undefs --dynamic-linker "$DL" -o "$OUT/undef_ok" "${CRT_PIE[@]}" "$OUT/undef_main.o" -lc "${CRT_PIE_END[@]}" 2>/dev/null; then check z_undefs_links 0 0; else check z_undefs_links 0 1; fi
if "$TLD" -pie -z undefs --no-undefined --dynamic-linker "$DL" -o "$OUT/undef_bad3" "${CRT_PIE[@]}" "$OUT/undef_main.o" -lc "${CRT_PIE_END[@]}" 2>/dev/null; then check no_undefined_overrides 1 0; else check no_undefined_overrides 1 1; fi

# -u / --undefined / --require-defined=SYM pulls or requires
cat > "$OUT/upull.c" <<'CEOF'
int u_pull_sym(void) { return 6; }
CEOF
cat > "$OUT/umain.c" <<'CEOF'
int main(void) { return 0; }
CEOF
"$GCC" -c -fPIE "$OUT/upull.c" -o "$OUT/upull.o"
"$GCC" -c -fPIE "$OUT/umain.c" -o "$OUT/umain.o"
ar rcs "$OUT/libupull.a" "$OUT/upull.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/u_out" "${CRT_PIE[@]}" "$OUT/umain.o" -u u_pull_sym "$OUT/libupull.a" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/u_out" > "$OUT/check.out"
if grep -q ' u_pull_sym$' "$OUT/check.out"; then check undefined_u_pulls 0 0; else check undefined_u_pulls 0 1; fi
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/u_out2" "${CRT_PIE[@]}" "$OUT/umain.o" --undefined=u_pull_sym "$OUT/libupull.a" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/u_out2" > "$OUT/check.out"
if grep -q ' u_pull_sym$' "$OUT/check.out"; then check undefined_long_pulls 0 0; else check undefined_long_pulls 0 1; fi
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/u_out3" "${CRT_PIE[@]}" "$OUT/umain.o" --require-defined=u_pull_sym "$OUT/libupull.a" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/u_out3" > "$OUT/check.out"
if grep -q ' u_pull_sym$' "$OUT/check.out"; then check require_defined_eq_pulls 0 0; else check require_defined_eq_pulls 0 1; fi
if "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/u_bad" "${CRT_PIE[@]}" "$OUT/umain.o" --require-defined=no_such_sym -lc "${CRT_PIE_END[@]}" 2>/dev/null; then check require_defined_eq_fails 1 0; else check require_defined_eq_fails 1 1; fi

# --wrap
cat > "$OUT/wrap_real.c" <<'CEOF'
int wrap_foo(void) { return 7; }
CEOF
cat > "$OUT/wrap_wrap.c" <<'CEOF'
int __real_wrap_foo(void);
int __wrap_wrap_foo(void) { return __real_wrap_foo() + 2; }
CEOF
cat > "$OUT/wrap_main.c" <<'CEOF'
int wrap_foo(void);
int main(void) { return wrap_foo(); }
CEOF
"$GCC" -c -fPIE "$OUT/wrap_real.c" -o "$OUT/wrap_real.o"
"$GCC" -c -fPIE "$OUT/wrap_wrap.c" -o "$OUT/wrap_wrap.o"
"$GCC" -c -fPIE "$OUT/wrap_main.c" -o "$OUT/wrap_main.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/wrap_out" "${CRT_PIE[@]}" "$OUT/wrap_main.o" "$OUT/wrap_real.o" "$OUT/wrap_wrap.o" --wrap wrap_foo -lc "${CRT_PIE_END[@]}"
rc=0; "$OUT/wrap_out" || rc=$?; check wrap_runs 9 "$rc"

# --defsym
cat > "$OUT/defsym_main.c" <<'CEOF'
extern char defsym_val[];
int main(void) { return (int)(unsigned long)defsym_val; }
CEOF
"$GCC" -c -fno-pie "$OUT/defsym_main.c" -o "$OUT/defsym_main.o"
"$TLD" -no-pie --dynamic-linker "$DL" -o "$OUT/defsym_out" "${CRT_NOPIE[@]}" "$OUT/defsym_main.o" --defsym=defsym_val=42 -lc "${CRT_NOPIE_END[@]}"
rc=0; "$OUT/defsym_out" || rc=$?; check defsym_runs 42 "$rc"
readelf -sW "$OUT/defsym_out" > "$OUT/check.out"
if grep -qE '000000000000002a .* ABS defsym_val' "$OUT/check.out"; then check defsym_abs 0 0; else check defsym_abs 0 1; fi
# 38. -n/--nmagic and -N/--omagic layout
"$TLD" -n -o "$OUT/nmagic" "$OUT/start.o"
check nmagic_run "$("$OUT/nmagic"; echo $?)" 0
readelf -lW "$OUT/nmagic" > "$OUT/check.out"
if grep -qE 'LOAD.*0x1$' "$OUT/check.out"; then check nmagic_no_page_align 0 0; else check nmagic_no_page_align 0 1; fi
"$TLD" -N -o "$OUT/omagic" "$OUT/start.o"
check omagic_run "$("$OUT/omagic"; echo $?)" 0
readelf -lW "$OUT/omagic" > "$OUT/check.out"
if grep -qE 'LOAD.*RWE 0x1$' "$OUT/check.out"; then check omagic_writable 0 0; else check omagic_writable 0 1; fi

# 39. --mmap-output-file and --no-mmap-output-file
"$TLD" -pie --dynamic-linker "$DL" --mmap-output-file -o "$OUT/mmap_out" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check mmap_output_file "$("$OUT/mmap_out")" "hello from tld"
TLD_OUTBUF=mmap "$TLD" -pie --dynamic-linker "$DL" --no-mmap-output-file -o "$OUT/write_out" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check no_mmap_output_file "$("$OUT/write_out")" "hello from tld"

# 40. --image-base and --Ttext-segment move the executable base
"$TLD" -no-pie --image-base=0x500000 -o "$OUT/imgbase" "$OUT/start.o"
check image_base_run "$("$OUT/imgbase"; echo $?)" 0
readelf -SW "$OUT/imgbase" > "$OUT/check.out"
if grep -qE '\.text[[:space:]]+PROGBITS[[:space:]]+000000000050' "$OUT/check.out"; then check image_base_addr 0 0; else check image_base_addr 0 1; fi
"$TLD" -no-pie --Ttext-segment=0x600000 -o "$OUT/tseg" "$OUT/start.o"
check ttext_segment_run "$("$OUT/tseg"; echo $?)" 0
readelf -SW "$OUT/tseg" > "$OUT/check.out"
if grep -qE '\.text[[:space:]]+PROGBITS[[:space:]]+000000000060' "$OUT/check.out"; then check ttext_segment_addr 0 0; else check ttext_segment_addr 0 1; fi

# 41. --section-start / --Ttext / --Tdata / --Tbss
"$TLD" -no-pie --dynamic-linker "$DL" --Ttext=0x401234 --Tdata=0x410000 --Tbss=0x420000 -o "$OUT/sections_fixed" "${CRT_NOPIE[@]}" "$OUT/hello_np.o" -lc "${CRT_NOPIE_END[@]}"
check section_start_run "$("$OUT/sections_fixed")" "hello from tld"
readelf -SW "$OUT/sections_fixed" > "$OUT/check.out"
if grep -qE '\.text[[:space:]]+PROGBITS[[:space:]]+0000000000401234' "$OUT/check.out"; then check ttext_addr 0 0; else check ttext_addr 0 1; fi
if grep -qE '\.data[[:space:]]+PROGBITS[[:space:]]+0000000000410000' "$OUT/check.out"; then check tdata_addr 0 0; else check tdata_addr 0 1; fi
if grep -qE '\.bss[[:space:]]+NOBITS[[:space:]]+0000000000420000' "$OUT/check.out"; then check tbss_addr 0 0; else check tbss_addr 0 1; fi
"$TLD" -no-pie --dynamic-linker "$DL" --section-start=.text=0x402000 -o "$OUT/section_start_eq" "${CRT_NOPIE[@]}" "$OUT/hello_np.o" -lc "${CRT_NOPIE_END[@]}"
check section_start_eq_run "$("$OUT/section_start_eq")" "hello from tld"
readelf -SW "$OUT/section_start_eq" > "$OUT/check.out"
if grep -qE '\.text[[:space:]]+PROGBITS[[:space:]]+0000000000402000' "$OUT/check.out"; then check section_start_eq_addr 0 0; else check section_start_eq_addr 0 1; fi

# 42. --spare-dynamic-tags adds DT_NULL slots
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/spare_dyn0" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
"$TLD" -pie --dynamic-linker "$DL" --spare-dynamic-tags=4 -o "$OUT/spare_dyn4" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check spare_dynamic_run "$("$OUT/spare_dyn4")" "hello from tld"
d0=$(readelf -SW "$OUT/spare_dyn0" | awk '$2 == ".dynamic" { print $6 }')
d4=$(readelf -SW "$OUT/spare_dyn4" | awk '$2 == ".dynamic" { print $6 }')
check spare_dynamic_tags "$((16#$d4 - 16#$d0))" 64

# 43. --spare-program-headers appends PT_NULL entries
"$TLD" -pie --dynamic-linker "$DL" --spare-program-headers=3 -o "$OUT/spare_phdr" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check spare_phdr_run "$("$OUT/spare_phdr")" "hello from tld"
nspare=$(readelf -lW "$OUT/spare_phdr" | grep -cE '^  NULL ')
check spare_program_headers "$nspare" 3

# 44. --rosegment/--no-rosegment and -z separate-* segment counts
count_loads() { readelf -lW "$1" | grep -cE '^  LOAD '; }
"$TLD" -no-pie --dynamic-linker "$DL" -o "$OUT/seg_def" "${CRT_NOPIE[@]}" "$OUT/hello_np.o" -lc "${CRT_NOPIE_END[@]}"
"$TLD" -no-pie --no-rosegment --dynamic-linker "$DL" -o "$OUT/seg_norose" "${CRT_NOPIE[@]}" "$OUT/hello_np.o" -lc "${CRT_NOPIE_END[@]}"
"$TLD" -no-pie --rosegment --dynamic-linker "$DL" -o "$OUT/seg_rose" "${CRT_NOPIE[@]}" "$OUT/hello_np.o" -lc "${CRT_NOPIE_END[@]}"
"$TLD" -no-pie -z noseparate-code --dynamic-linker "$DL" -o "$OUT/seg_nosep" "${CRT_NOPIE[@]}" "$OUT/hello_np.o" -lc "${CRT_NOPIE_END[@]}"
"$TLD" -no-pie -z separate-code --dynamic-linker "$DL" -o "$OUT/seg_sep" "${CRT_NOPIE[@]}" "$OUT/hello_np.o" -lc "${CRT_NOPIE_END[@]}"
"$TLD" -no-pie -z separate-loadable-segments --dynamic-linker "$DL" -o "$OUT/seg_load" "${CRT_NOPIE[@]}" "$OUT/hello_np.o" -lc "${CRT_NOPIE_END[@]}"
check rosegment_default "$(count_loads "$OUT/seg_def")" 3
check no_rosegment "$(count_loads "$OUT/seg_norose")" 2
check rosegment_flag "$(count_loads "$OUT/seg_rose")" 3
check noseparate_code "$(count_loads "$OUT/seg_nosep")" 2
check separate_code "$(count_loads "$OUT/seg_sep")" 3
check separate_loadable "$(count_loads "$OUT/seg_load")" 3
check no_rosegment_run "$("$OUT/seg_norose")" "hello from tld"
check noseparate_code_run "$("$OUT/seg_nosep")" "hello from tld"

# 45. -z max-page-size / common-page-size / stack-size
"$TLD" -pie --dynamic-linker "$DL" -z max-page-size=0x200000 -o "$OUT/pagemax" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check max_page_size_run "$("$OUT/pagemax")" "hello from tld"
readelf -lW "$OUT/pagemax" > "$OUT/check.out"
if grep -qE '^  LOAD .*0x200000$' "$OUT/check.out"; then check max_page_size_align 0 0; else check max_page_size_align 0 1; fi
"$TLD" -pie --dynamic-linker "$DL" -z max-page-size=0x10000 -z common-page-size=0x10000 -o "$OUT/pagecommon" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check common_page_size_run "$("$OUT/pagecommon")" "hello from tld"
readelf -lW "$OUT/pagecommon" > "$OUT/check.out"
ok=1
for off in $(awk '$1 == "LOAD" { print $2 }' "$OUT/check.out"); do
    if (( off % 0x10000 != 0 )); then ok=0; fi
done
check common_page_size_offsets "$ok" 1
"$TLD" -o "$OUT/stack_size" -z stack-size=0x800000 "$OUT/start.o"
readelf -lW "$OUT/stack_size" > "$OUT/check.out"
if grep -qE 'GNU_STACK.*0x800000 RW ' "$OUT/check.out"; then check stack_size 0 0; else check stack_size 0 1; fi

# 46. --package-metadata embeds a .note.package section
"$TLD" -pie --dynamic-linker "$DL" --package-metadata=%7B%22type%22%3A%22rpm%22%2C%22name%22%3A%22tld%22%7D -o "$OUT/pkgmeta" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check package_metadata_run "$("$OUT/pkgmeta")" "hello from tld"
readelf -x .note.package "$OUT/pkgmeta" > "$OUT/check.out"
if grep -q FDO "$OUT/check.out" && grep -q 'tld' "$OUT/check.out"; then check package_metadata_note 0 0; else check package_metadata_note 0 1; fi
if grep -q '7b227479 7065223a 2272706d' "$OUT/check.out"; then check package_metadata_percent_decode 0 0; else check package_metadata_percent_decode 0 1; fi

# 38. ELF32 m68k and SH targets: relocations, GOT and PLT layout
if python3 tests/check_elf32_targets.py "$TLD" "$OUT/elf32" > "$OUT/elf32.out" 2>&1; then
    for t in m68k_static m68k_shared sh_static sh_shared; do
        check "elf32_$t" 0 0
    done
else
    cat "$OUT/elf32.out"
    check elf32_targets 0 1
fi

# 38b. SPARC64 target: big-endian ELF64 I/O, core relocations, GOT and PLT
if python3 tests/check_sparc64.py "$TLD" "$OUT/sparc64" > "$OUT/sparc64.out" 2>&1; then
    for t in sparc_static sparc_exe sparc_shared; do
        check "sparc64_$t" 0 0
    done
else
    cat "$OUT/sparc64.out"
    check sparc64_targets 0 1
fi
if "$TLD" -m elf32_sparc -no-pie -o "$OUT/sparc32" "$OUT/start.o" 2>"$OUT/sparc32.err"; then
    check sparc32_unsupported 1 0
else
    if grep -q "not supported" "$OUT/sparc32.err"; then check sparc32_unsupported 1 1; else check sparc32_unsupported 1 0; fi
fi



# 39. dynamic linking option family (mold parity group 4)
# 39a. -I / --dynamic-linker / --no-dynamic-linker
"$TLD" -pie -I "$DL" -o "$OUT/dyn_interp" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check dyn_interp_run "$("$OUT/dyn_interp")" "hello from tld"
readelf -lW "$OUT/dyn_interp" > "$OUT/check.out"
grep -q "Requesting program interpreter: $DL" "$OUT/check.out"
check dyn_interp_phdr 0 $?
"$TLD" -pie --no-dynamic-linker -o "$OUT/dyn_nointerp" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
readelf -lW "$OUT/dyn_nointerp" > "$OUT/check.out"
if grep -q "INTERP" "$OUT/check.out"; then check dyn_no_interp 1 0; else check dyn_no_interp 1 1; fi

# 39b. --init / --fini
cat > "$OUT/dyn_if.c" <<'CEOF'
#include <stdio.h>
void my_init(void) { puts("my_init"); }
void my_fini(void) { puts("my_fini"); }
int main(void) { puts("main"); return 0; }
CEOF
"$GCC" -c -fPIE "$OUT/dyn_if.c" -o "$OUT/dyn_if.o"
"$TLD" -pie -I "$DL" --init=my_init --fini=my_fini -o "$OUT/dyn_if" \
    "${CRT_PIE[@]}" "$OUT/dyn_if.o" -lc "${CRT_PIE_END[@]}"
check dyn_init_fini_order "$("$OUT/dyn_if" | tr '\n' ' ')" "my_init main my_fini "
readelf -dW "$OUT/dyn_if" > "$OUT/check.out"
grep -q '(INIT)' "$OUT/check.out" && grep -q '(FINI)' "$OUT/check.out"
check dyn_init_fini_tags 0 $?

# 39c. filter, auxiliary, depaudit, audit
"$TLD" -shared -soname libdynfoo.so -F libfilter.so -f libaux.so -P libdep.so \
    --audit libaudit.so -o "$OUT/libdynfoo.so" "$OUT/foo.o"
readelf -dW "$OUT/libdynfoo.so" > "$OUT/check.out"
for tag in FILTER AUXILIARY DEPAUDIT AUDIT; do
    if grep -q "($tag)" "$OUT/check.out"; then check "dyn_tag_$tag" 0 0; else check "dyn_tag_$tag" 0 1; fi
done
grep -q 'libfilter.so' "$OUT/check.out" && grep -q 'libaux.so' "$OUT/check.out" \
    && grep -q 'libdep.so' "$OUT/check.out" && grep -q 'libaudit.so' "$OUT/check.out"
check dyn_audit_strings 0 $?

# 39d. rpath / rpath-link / enable-new-dtags / disable-new-dtags
"$TLD" -shared --rpath /opt/one --rpath /opt/two --rpath-link "$OUT" \
    -o "$OUT/libdynrpath.so" "$OUT/foo.o"
readelf -dW "$OUT/libdynrpath.so" > "$OUT/check.out"
grep -q 'RUNPATH.*\[/opt/one:/opt/two\]' "$OUT/check.out"
check dyn_rpath_runpath 0 $?
"$TLD" -shared --disable-new-dtags --rpath /opt/one -o "$OUT/libdynrpath2.so" "$OUT/foo.o"
readelf -dW "$OUT/libdynrpath2.so" > "$OUT/check.out"
if grep -q '(RPATH).*\[/opt/one\]' "$OUT/check.out" && ! grep -q RUNPATH "$OUT/check.out"; then
    check dyn_rpath_disable_new 0 0
else
    check dyn_rpath_disable_new 0 1
fi
"$TLD" -shared --disable-new-dtags --enable-new-dtags --rpath /opt/one -o "$OUT/libdynrpath3.so" "$OUT/foo.o"
readelf -dW "$OUT/libdynrpath3.so" > "$OUT/check.out"
grep -q '(RUNPATH)' "$OUT/check.out"
check dyn_rpath_enable_new 0 $?

# 39e. -z relro/norelro/rodynamic and DT_FLAGS_1 flags
"$TLD" -shared -z global -z initfirst -z interpose -z nodelete -z nodlopen -z nodump \
    -z origin -z nodefaultlib -o "$OUT/libdynflags.so" "$OUT/foo.o"
readelf -dW "$OUT/libdynflags.so" > "$OUT/check.out"
grep -q '(FLAGS).*ORIGIN' "$OUT/check.out"
check dyn_flags_origin 0 $?
for tok in GLOBAL NODELETE INITFIRST NOOPEN ORIGIN INTERPOSE NODEFLIB NODUMP; do
    if grep -q "(FLAGS_1).*$tok" "$OUT/check.out"; then check "dyn_flags1_$tok" 0 0; else check "dyn_flags1_$tok" 0 1; fi
done
"$TLD" -shared -z rodynamic -o "$OUT/libdynrod.so" "$OUT/foo.o"
readelf -SW "$OUT/libdynrod.so" > "$OUT/check.out"
line=$(grep ' \.dynamic ' "$OUT/check.out")
if printf '%s\n' "$line" | grep -q 'A'; then
    if printf '%s\n' "$line" | grep -q 'W'; then check dyn_rodynamic_section 0 1; else check dyn_rodynamic_section 0 0; fi
else
    check dyn_rodynamic_section 0 1
fi
readelf -lW "$OUT/libdynrod.so" > "$OUT/check.out"
grep -E '^  DYNAMIC ' "$OUT/check.out" | grep -q ' R ' 
check dyn_rodynamic_phdr 0 $?
"$TLD" -shared -z norelro -o "$OUT/libdynnorelro.so" "$OUT/foo.o"
readelf -lW "$OUT/libdynnorelro.so" > "$OUT/check.out"
if grep -q GNU_RELRO "$OUT/check.out"; then check dyn_norelro 0 1; else check dyn_norelro 0 0; fi

# 39f. -z start-stop-visibility=hidden|protected and __start_/__stop_
cat > "$OUT/dyn_sect.s" <<'SEOF'
.section mysection,"a"
.globl mysection_sym
mysection_sym:
.byte 1,2,3,4,5,6,7,8
.text
.globl get_start
get_start:
 lea __start_mysection(%rip), %rax
 ret
.globl get_stop
get_stop:
 lea __stop_mysection(%rip), %rax
 ret
SEOF
cat > "$OUT/dyn_sect_main.c" <<'CEOF'
#include <stdio.h>
char *get_start(void);
char *get_stop(void);
int main(void) { printf("%ld\n", (long)(get_stop() - get_start())); return 0; }
CEOF
"$GCC" -c "$OUT/dyn_sect.s" -o "$OUT/dyn_sect.o"
"$GCC" -c -fPIE "$OUT/dyn_sect_main.c" -o "$OUT/dyn_sect_main.o"
"$TLD" -shared -z start-stop-visibility=hidden -soname libdynsect.so -o "$OUT/libdynsect.so" "$OUT/dyn_sect.o"
"$TLD" -pie -I "$DL" -o "$OUT/dyn_sect_hidden" "${CRT_PIE[@]}" "$OUT/dyn_sect_main.o" \
    -L"$OUT" -ldynsect -lc "${CRT_PIE_END[@]}"
check dyn_start_stop_hidden_run "$(LD_LIBRARY_PATH="$OUT" "$OUT/dyn_sect_hidden")" "8"
readelf --dyn-syms "$OUT/libdynsect.so" > "$OUT/check.out"
if grep -q '__start_mysection' "$OUT/check.out"; then check dyn_start_stop_hidden_dynsym 1 0; else check dyn_start_stop_hidden_dynsym 1 1; fi
"$TLD" -shared -z start-stop-visibility=protected -soname libdynsect.so -o "$OUT/libdynsect.so" "$OUT/dyn_sect.o"
readelf --dyn-syms "$OUT/libdynsect.so" > "$OUT/check.out"
if grep -q 'PROTECTED.*__start_mysection' "$OUT/check.out" && grep -q 'PROTECTED.*__stop_mysection' "$OUT/check.out"; then
    check dyn_start_stop_protected_dynsym 0 0
else
    check dyn_start_stop_protected_dynsym 0 1
fi
check dyn_start_stop_protected_run "$(LD_LIBRARY_PATH="$OUT" "$OUT/dyn_sect_hidden")" "8"

# 39g. -z nocopyreloc
cat > "$OUT/dyn_data.c" <<'CEOF'
int dyn_data_val = 42;
CEOF
cat > "$OUT/dyn_data_main.c" <<'CEOF'
#include <stdio.h>
extern int dyn_data_val;
int main(void) { printf("%d\n", dyn_data_val); return 0; }
CEOF
"$GCC" -fPIC -shared "$OUT/dyn_data.c" -o "$OUT/libdyndata.so"
"$GCC" -fno-pic -c "$OUT/dyn_data_main.c" -o "$OUT/dyn_data_main_np.o"
"$TLD" -no-pie -I "$DL" -o "$OUT/dyn_copy" "${CRT_NOPIE[@]}" "$OUT/dyn_data_main_np.o" \
    "$OUT/libdyndata.so" -lc "${CRT_NOPIE_END[@]}"
check dyn_copyreloc_run "$(LD_LIBRARY_PATH="$OUT" "$OUT/dyn_copy")" "42"
if "$TLD" -no-pie -z nocopyreloc -I "$DL" -o "$OUT/dyn_copy_nc" "${CRT_NOPIE[@]}" \
    "$OUT/dyn_data_main_np.o" "$OUT/libdyndata.so" -lc "${CRT_NOPIE_END[@]}" 2>"$OUT/nocopy.err"; then
    check dyn_nocopyreloc_refused 1 0
else
    grep -q 'nocopyreloc' "$OUT/nocopy.err"
    check dyn_nocopyreloc_refused 0 $?
fi

# 39h. -z rewrite-endbr / -z norewrite-endbr
cat > "$OUT/dyn_endbr.c" <<'CEOF'
int dyn_helper(void) { return 7; }
int main(void) { return dyn_helper() == 7 ? 0 : 1; }
CEOF
"$GCC" -c -fPIE -O1 -fcf-protection=branch "$OUT/dyn_endbr.c" -o "$OUT/dyn_endbr.o"
"$TLD" -pie -I "$DL" -z norewrite-endbr -o "$OUT/dyn_endbr_no" "${CRT_PIE[@]}" "$OUT/dyn_endbr.o" -lc "${CRT_PIE_END[@]}"
"$TLD" -pie -I "$DL" -z rewrite-endbr -o "$OUT/dyn_endbr_rw" "${CRT_PIE[@]}" "$OUT/dyn_endbr.o" -lc "${CRT_PIE_END[@]}"
"$OUT/dyn_endbr_rw"; check dyn_endbr_rw_run 0 $?
objdump -d "$OUT/dyn_endbr_no" > "$OUT/check.out"
line=$(grep -A2 '<dyn_helper>:' "$OUT/check.out" | head -2 | tail -1)
if printf '%s\n' "$line" | grep -q 'endbr64'; then check dyn_norewrite_endbr_kept 0 0; else check dyn_norewrite_endbr_kept 0 1; fi
objdump -d "$OUT/dyn_endbr_rw" > "$OUT/check.out"
line=$(grep -A2 '<dyn_helper>:' "$OUT/check.out" | head -2 | tail -1)
if printf '%s\n' "$line" | grep -q 'nopl'; then check dyn_rewrite_endbr_nop 0 0; else check dyn_rewrite_endbr_nop 0 1; fi

# 39i. --Bsymbolic family
cat > "$OUT/dyn_top.c" <<'CEOF'
int dyn_base(void) { return 2; }
int dyn_top(void) { return dyn_base(); }
CEOF
cat > "$OUT/dyn_top_main.c" <<'CEOF'
#include <stdio.h>
int dyn_top(void);
int dyn_base(void) { return 3; }
int main(void) { printf("%d\n", dyn_top()); return 0; }
CEOF
"$GCC" -fPIC -c "$OUT/dyn_top.c" -o "$OUT/dyn_top.o"
"$GCC" -fPIC -c "$OUT/dyn_top_main.c" -o "$OUT/dyn_top_main.o"
"$TLD" -shared -soname libdyntop.so -o "$OUT/libdyntop.so" "$OUT/dyn_top.o"
"$TLD" -pie -E -I "$DL" -o "$OUT/dyn_top_exe" "${CRT_PIE[@]}" "$OUT/dyn_top_main.o" \
    -L"$OUT" -ldyntop -lc "${CRT_PIE_END[@]}"
check dyn_bsymbolic_default "$(LD_LIBRARY_PATH="$OUT" "$OUT/dyn_top_exe")" "3"
for opt in --Bsymbolic --Bsymbolic-functions --Bsymbolic-non-weak --Bsymbolic-non-weak-functions; do
    "$TLD" -shared "$opt" -soname libdyntop.so -o "$OUT/libdyntop.so" "$OUT/dyn_top.o"
    name=$(printf '%s' "$opt" | tr -d '-' | tr 'A-Z' 'a-z')
    check "dyn_$name" "$(LD_LIBRARY_PATH="$OUT" "$OUT/dyn_top_exe")" "2"
done
"$TLD" -shared --Bsymbolic --Bno-symbolic -soname libdyntop.so -o "$OUT/libdyntop.so" "$OUT/dyn_top.o"
check dyn_bno_symbolic "$(LD_LIBRARY_PATH="$OUT" "$OUT/dyn_top_exe")" "3"

# 39j. --apply-dynamic-relocs / --no-apply-dynamic-relocs
cat > "$OUT/dyn_apply.c" <<'CEOF'
int dyn_apply_val = 5;
int *dyn_apply_ptr = &dyn_apply_val;
int main(void) { return *dyn_apply_ptr == 5 ? 0 : 1; }
CEOF
"$GCC" -c -fPIE -O1 "$OUT/dyn_apply.c" -o "$OUT/dyn_apply.o"
"$TLD" -pie -I "$DL" --apply-dynamic-relocs -o "$OUT/dyn_apply" "${CRT_PIE[@]}" "$OUT/dyn_apply.o" -lc "${CRT_PIE_END[@]}"
"$TLD" -pie -I "$DL" --no-apply-dynamic-relocs -o "$OUT/dyn_noapply" "${CRT_PIE[@]}" "$OUT/dyn_apply.o" -lc "${CRT_PIE_END[@]}"
"$OUT/dyn_apply"; check dyn_apply_run 0 $?
"$OUT/dyn_noapply"; check dyn_noapply_run 0 $?
runcheck dyn_apply_bytes python3 - "$OUT/dyn_apply" "$OUT/dyn_noapply" <<'PYEOF'
import re, struct, subprocess, sys
def target(path):
    out = subprocess.check_output(['readelf', '-rW', path], text=True)
    sh = subprocess.check_output(['readelf', '-SW', path], text=True)
    m = re.search(r'\.data\s+PROGBITS\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)', sh)
    dstart, dsize = int(m.group(1), 16), int(m.group(2), 16)
    data = open(path, 'rb').read()
    for m in re.finditer(r'^([0-9a-f]+)\s+0000000000000008\s+R_X86_64_RELATIVE\s+([0-9a-f]+)', out, re.M):
        off, add = int(m.group(1), 16), int(m.group(2), 16)
        if dstart <= off < dstart + dsize:
            return struct.unpack('<Q', data[off:off + 8])[0], add
    raise SystemExit('no relative relocation in .data')
applied, addend = target(sys.argv[1])
unapplied, _ = target(sys.argv[2])
assert applied == addend, (applied, addend)
assert unapplied == 0, unapplied
PYEOF

# 39k. --execute-only
"$TLD" -pie -I "$DL" --execute-only -o "$OUT/dyn_xonly" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check dyn_execute_only_run "$("$OUT/dyn_xonly")" "hello from tld"
readelf -lW "$OUT/dyn_xonly" > "$OUT/check.out"
if grep -E '^  LOAD ' "$OUT/check.out" | grep -q '  E '; then check dyn_execute_only_phdr 0 0; else check dyn_execute_only_phdr 0 1; fi
# 40. Group 5 driver and diagnostics options
# --threads / --no-threads / --thread-count
"$TLD" -pie --dynamic-linker "$DL" --no-threads -o "$OUT/thr_none" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check threads_none "$("$OUT/thr_none")" "hello from tld"
"$TLD" -pie --dynamic-linker "$DL" --threads 2 -o "$OUT/thr_two" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check threads_two "$("$OUT/thr_two")" "hello from tld"
"$TLD" -pie --dynamic-linker "$DL" --thread-count=1 -o "$OUT/thr_one" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check threads_count "$("$OUT/thr_one")" "hello from tld"
"$TLD" -pie --dynamic-linker "$DL" --thread-count 3 -o "$OUT/thr_three" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check threads_count3 "$("$OUT/thr_three")" "hello from tld"
# default pool is min(requested threads, logical CPUs) including the caller
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/thr_auto" "${CRT_PIE[@]}" "$OUT/multi_a.o" "$OUT/multi_b.o" -lc "${CRT_PIE_END[@]}"
check threads_auto "$("$OUT/thr_auto")" "multi 45 3 Success"
"$GCC" -O1 -pthread -Iinclude tests/pool_test.c src/pool.c -o "$OUT/pool_test"
check pool_contract "$("$OUT/pool_test" | grep -c '^pool ok ')" "1"

# Deterministic output: identical bytes across repeated runs and across
# thread counts 1 and 4 on a multi-object link that exercises parallel
# symbol registration, layout, and relocation scanning.
mkdir -p "$OUT/det"
for i in 1 2 3 4 5 6 7 8; do
    {
        for j in $(seq 1 40); do
            echo "int det_${i}_${j} = ${i}*100+${j};"
            echo "int detfn_${i}_${j}(int x) { return x + det_${i}_${j}; }"
        done
        if [ "$i" -eq 1 ]; then
            echo 'int main(void) { int s = 0;'
            for j in $(seq 1 40); do echo "s += detfn_1_${j}($j);"; done
            echo 'return s == 0; }'
        fi
    } > "$OUT/det/d$i.c"
    "$GCC" -c -fPIC -O1 "$OUT/det/d$i.c" -o "$OUT/det/d$i.o"
done
"$GCC" -c tests/progs/start.s -o "$OUT/det/start.o"
"$TLD" -static --build-id=sha1 --threads 1 -o "$OUT/det/t1a" "$OUT/det/start.o" "$OUT"/det/d*.o
"$TLD" -static --build-id=sha1 --threads 1 -o "$OUT/det/t1b" "$OUT/det/start.o" "$OUT"/det/d*.o
"$TLD" -static --build-id=sha1 --threads 4 -o "$OUT/det/t4a" "$OUT/det/start.o" "$OUT"/det/d*.o
"$TLD" -static --build-id=sha1 --threads 4 -o "$OUT/det/t4b" "$OUT/det/start.o" "$OUT"/det/d*.o
if cmp -s "$OUT/det/t1a" "$OUT/det/t1b"; then check deterministic_runs_1 0 0; else check deterministic_runs_1 0 1; fi
if cmp -s "$OUT/det/t4a" "$OUT/det/t4b"; then check deterministic_runs_4 0 0; else check deterministic_runs_4 0 1; fi

# Determinism with dynamic symbol/PLT/GOT/relocation allocation and weak
# duplicate definitions: bytes must match across runs and thread counts.
cat > "$OUT/det_a.c" <<'CEOF'
#include <stdio.h>
#include <string.h>
int det_data = 7;
const char *det_str = "deterministic";
extern int det_other(int);
int main(void) {
    char buf[64];
    snprintf(buf, sizeof buf, "%d %d %zu", det_other(3), det_data, strlen(det_str));
    puts(buf);
    return 0;
}
CEOF
cat > "$OUT/det_b.c" <<'CEOF'
#include <string.h>
extern int det_data;
extern const char *det_str;
int det_other(int x) { return x + det_data + (int)strlen(det_str); }
CEOF
cat > "$OUT/det_w.c" <<'CEOF'
__attribute__((weak)) int det_weak(void) { return 11; }
CEOF
cat > "$OUT/det_w2.c" <<'CEOF'
__attribute__((weak)) int det_weak(void) { return 22; }
CEOF
"$GCC" -c -fPIE -O1 "$OUT/det_a.c" -o "$OUT/det_a.o"
"$GCC" -c -fPIE -O1 "$OUT/det_b.c" -o "$OUT/det_b.o"
"$GCC" -c -fPIE -O1 "$OUT/det_w.c" -o "$OUT/det_w.o"
"$GCC" -c -fPIE -O1 "$OUT/det_w2.c" -o "$OUT/det_w2.o"
for dmode in 1a:1 1b:1 4a:4 4b:4; do
    name=${dmode%:*}; thr=${dmode#*:}
    "$TLD" -pie --dynamic-linker "$DL" -z now --threads "$thr" -o "$OUT/det/pie_$name" "${CRT_PIE[@]}" "$OUT/det_a.o" "$OUT/det_b.o" "$OUT/det_w.o" "$OUT/det_w2.o" -lc "${CRT_PIE_END[@]}"
done
check determinism_pie_run "$("$OUT/det/pie_4a")" "23 7 13"
if cmp -s "$OUT/det/pie_1a" "$OUT/det/pie_1b" && cmp -s "$OUT/det/pie_1a" "$OUT/det/pie_4a" && cmp -s "$OUT/det/pie_1a" "$OUT/det/pie_4b"; then
    check determinism_pie_bytes 0 0
else
    check determinism_pie_bytes 0 1
fi
if cmp -s "$OUT/det/t1a" "$OUT/det/t4a"; then check deterministic_threads 0 0; else check deterministic_threads 0 1; fi
"$OUT/det/t4a"; check deterministic_exec 0 $?
"$TLD" -pie --dynamic-linker "$DL" --build-id=sha1 --threads 1 -o "$OUT/det/p1a" "$OUT"/det/d*.o
"$TLD" -pie --dynamic-linker "$DL" --build-id=sha1 --threads 4 -o "$OUT/det/p4a" "$OUT"/det/d*.o
if cmp -s "$OUT/det/p1a" "$OUT/det/p4a"; then check deterministic_pie_threads 0 0; else check deterministic_pie_threads 0 1; fi

# Weak definitions versus global undefined references in the same parallel
# symbol registration batch: repeated links of a tiny workload must be
# byte-identical, so an undefined reference cannot overwrite a weak
# definition's binding depending on worker timing.
mkdir -p "$OUT/detwk"
python3 - "$OUT/detwk" <<'PYEOF'
import os, sys
d = sys.argv[1]
K, M = 64, 32
with open(os.path.join(d, "weak.c"), "w") as f:
    for j in range(K):
        f.write(f"__attribute__((weak)) int det_wk_{j}(int x) {{ return x + {j}; }}\n")
for i in range(M):
    with open(os.path.join(d, f"u{i}.c"), "w") as f:
        for j in range(K):
            f.write(f"int det_wk_{j}(int);\n")
        f.write(f"int det_use_{i}(int x) {{ long s = 0;\n")
        for j in range(K):
            f.write(f"  s += det_wk_{j}(x + {j});\n")
        f.write("  return (int)s; }\n")
with open(os.path.join(d, "main.c"), "w") as f:
    f.write("int det_use_0(int);\nint main(void) { return det_use_0(1) == 0; }\n")
PYEOF
"$GCC" -c -O1 "$OUT/detwk/weak.c" -o "$OUT/detwk/weak.o"
for i in $(seq 0 31); do
    "$GCC" -c -O1 "$OUT/detwk/u$i.c" -o "$OUT/detwk/u$i.o"
done
"$GCC" -c -O1 "$OUT/detwk/main.c" -o "$OUT/detwk/main.o"
"$GCC" -c tests/progs/start.s -o "$OUT/detwk/start.o"
"$TLD" -static --threads 4 -o "$OUT/detwk/ref" "$OUT/detwk/start.o" "$OUT/detwk/main.o" \
    "$OUT/detwk"/u*.o "$OUT/detwk/weak.o"
detwk_ok=1
for i in $(seq 1 100); do
    "$TLD" -static --threads 4 -o "$OUT/detwk/out" "$OUT/detwk/start.o" "$OUT/detwk/main.o" \
        "$OUT/detwk"/u*.o "$OUT/detwk/weak.o"
    if ! cmp -s "$OUT/detwk/ref" "$OUT/detwk/out"; then detwk_ok=0; break; fi
done
check deterministic_weak_undef 0 $((1 - detwk_ok))

# Parallel registration must not let worker order pick the winning common
# symbol type, absolute symbol definition, or versioned definition.
mkdir -p "$OUT/detcm"
printf 'int det_common_sym;\n' > "$OUT/detcm/c1.c"
printf 'int det_common_sym;\n' > "$OUT/detcm/c2.c"
"$GCC" -fcommon -c -O1 "$OUT/detcm/c1.c" -o "$OUT/detcm/c1.o"
"$GCC" -fcommon -c -O1 "$OUT/detcm/c2.c" -o "$OUT/detcm/c2.o"
python3 - "$OUT/detcm/c2.o" <<'PYEOF'
import struct, sys
p = sys.argv[1]
d = bytearray(open(p, "rb").read())
shoff, = struct.unpack_from("<Q", d, 40)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 58)
shdrs = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize) for i in range(shnum)]
shstr = d[shdrs[shstrndx][4]:shdrs[shstrndx][4] + shdrs[shstrndx][5]]
def secname(i):
    off = shdrs[i][0]
    return shstr[off:shstr.find(b"\0", off)].decode()
symi = next(i for i in range(shnum) if secname(i) == ".symtab")
stri = next(i for i in range(shnum) if secname(i) == ".strtab")
sym, st = shdrs[symi], shdrs[stri]
strtab = d[st[4]:st[4] + st[5]]
for i in range(sym[5] // sym[9]):
    off = sym[4] + i * sym[9]
    nameoff, info = struct.unpack_from("<IB", d, off)
    if strtab[nameoff:strtab.find(b"\0", nameoff)].decode() == "det_common_sym":
        d[off + 4] = (info & 0xf0) | 0
        open(p, "wb").write(d)
        break
PYEOF
printf 'extern int det_common_sym;\nint main(void) { return det_common_sym != 0; }\n' > "$OUT/detcm/cm_main.c"
"$GCC" -c -O1 -fno-common "$OUT/detcm/cm_main.c" -o "$OUT/detcm/cm_main.o"
for i in $(seq 1 16); do
    printf 'int det_cm_fill_%d = %d;\n' "$i" "$i" > "$OUT/detcm/f$i.c"
    "$GCC" -c -O1 "$OUT/detcm/f$i.c" -o "$OUT/detcm/f$i.o"
done
"$GCC" -c tests/progs/start.s -o "$OUT/detcm/start.o"
"$TLD" -static --threads 4 -o "$OUT/detcm/ref" "$OUT/detcm/start.o" \
    "$OUT/detcm/cm_main.o" "$OUT/detcm/c1.o" "$OUT/detcm/c2.o" "$OUT/detcm"/f*.o
detcm_ok=1
for i in $(seq 1 100); do
    "$TLD" -static --threads 4 -o "$OUT/detcm/out" "$OUT/detcm/start.o" \
        "$OUT/detcm/cm_main.o" "$OUT/detcm/c1.o" "$OUT/detcm/c2.o" "$OUT/detcm"/f*.o
    if ! cmp -s "$OUT/detcm/ref" "$OUT/detcm/out"; then detcm_ok=0; break; fi
done
check deterministic_common_type 0 $((1 - detcm_ok))

cat > "$OUT/detcm/abs.s" <<'SEOF'
.globl det_abs_sym
.set det_abs_sym, 0x1234
SEOF
printf 'int det_abs_sym = 5;\n' > "$OUT/detcm/abs_b.c"
printf 'extern int det_abs_sym;\nint main(void) { return det_abs_sym == 5 ? 0 : 1; }\n' > "$OUT/detcm/abs_main.c"
"$GCC" -c "$OUT/detcm/abs.s" -o "$OUT/detcm/abs.o"
"$GCC" -c -O1 "$OUT/detcm/abs_b.c" -o "$OUT/detcm/abs_b.o"
"$GCC" -c -O1 "$OUT/detcm/abs_main.c" -o "$OUT/detcm/abs_main.o"
"$TLD" -static --threads 4 --allow-multiple-definition -o "$OUT/detcm/abs_ref" \
    "$OUT/detcm/start.o" "$OUT/detcm/abs_main.o" "$OUT/detcm/abs.o" \
    "$OUT/detcm/abs_b.o" "$OUT/detcm"/f*.o
detabs_ok=1
for i in $(seq 1 100); do
    "$TLD" -static --threads 4 --allow-multiple-definition -o "$OUT/detcm/abs_out" \
        "$OUT/detcm/start.o" "$OUT/detcm/abs_main.o" "$OUT/detcm/abs.o" \
        "$OUT/detcm/abs_b.o" "$OUT/detcm"/f*.o
    if ! cmp -s "$OUT/detcm/abs_ref" "$OUT/detcm/abs_out"; then detabs_ok=0; break; fi
done
check deterministic_abs_definition 0 $((1 - detabs_ok))

cat > "$OUT/detcm/wabs.s" <<'SEOF'
.weak det_wabs_sym
.set det_wabs_sym, 0x1234
SEOF
printf '__attribute__((weak)) int det_wabs_sym = 5;\n' > "$OUT/detcm/wdef.c"
printf 'extern int det_wabs_sym;\nint main(void) { return det_wabs_sym == 5 ? 0 : 1; }\n' > "$OUT/detcm/wabs_main.c"
"$GCC" -c "$OUT/detcm/wabs.s" -o "$OUT/detcm/wabs.o"
"$GCC" -c -O1 "$OUT/detcm/wdef.c" -o "$OUT/detcm/wdef.o"
"$GCC" -c -O1 "$OUT/detcm/wabs_main.c" -o "$OUT/detcm/wabs_main.o"
detwabs_ok=1
for oi in 1 2; do
    if [ "$oi" -eq 1 ]; then
        first="$OUT/detcm/wabs.o"; second="$OUT/detcm/wdef.o"
    else
        first="$OUT/detcm/wdef.o"; second="$OUT/detcm/wabs.o"
    fi
    if ! "$TLD" -static --threads 4 -o "$OUT/detcm/wabs_ref" "$OUT/detcm/start.o" \
        "$OUT/detcm/wabs_main.o" "$first" "$second" "$OUT/detcm"/f*.o; then
        detwabs_ok=0; break
    fi
    readelf -sW "$OUT/detcm/wabs_ref" > "$OUT/detcm/wabs_syms.txt"
    if [ "$oi" -eq 1 ]; then
        if ! awk '$8 == "det_wabs_sym" && $7 == "ABS" && $2 == "0000000000001234" {found=1} END {exit !found}' "$OUT/detcm/wabs_syms.txt"; then
            detwabs_ok=0; break
        fi
    else
        if ! awk '$8 == "det_wabs_sym" && $7 ~ /^[0-9]+$/ {found=1} END {exit !found}' "$OUT/detcm/wabs_syms.txt"; then
            detwabs_ok=0; break
        fi
    fi
    for i in $(seq 1 100); do
        if ! "$TLD" -static --threads 4 -o "$OUT/detcm/wabs_out" "$OUT/detcm/start.o" \
            "$OUT/detcm/wabs_main.o" "$first" "$second" "$OUT/detcm"/f*.o; then
            detwabs_ok=0; break 2
        fi
        if ! cmp -s "$OUT/detcm/wabs_ref" "$OUT/detcm/wabs_out"; then
            detwabs_ok=0; break 2
        fi
    done
done
check deterministic_weak_abs_order 0 $((1 - detwabs_ok))

cat > "$OUT/detcm/v1.s" <<'SEOF'
.section .text
.globl det_ver_v1
.type det_ver_v1, @function
det_ver_v1:
  mov $1, %eax
  ret
.symver det_ver_v1, det_ver_fn@V1
SEOF
cat > "$OUT/detcm/v2.s" <<'SEOF'
.section .text
.globl det_ver_v2
.type det_ver_v2, @function
det_ver_v2:
  mov $2, %eax
  ret
.symver det_ver_v2, det_ver_fn@V2
SEOF
printf 'extern int det_ver_fn(void);\nint main(void) { return det_ver_fn() == 1 ? 0 : 1; }\n' > "$OUT/detcm/ver_main.c"
"$GCC" -c "$OUT/detcm/v1.s" -o "$OUT/detcm/v1.o"
"$GCC" -c "$OUT/detcm/v2.s" -o "$OUT/detcm/v2.o"
"$GCC" -c -O1 "$OUT/detcm/ver_main.c" -o "$OUT/detcm/ver_main.o"
"$TLD" -static --threads 4 -o "$OUT/detcm/ver_ref" "$OUT/detcm/start.o" \
    "$OUT/detcm/ver_main.o" "$OUT/detcm/v1.o" "$OUT/detcm/v2.o" "$OUT/detcm"/f*.o
detver_ok=1
for i in $(seq 1 100); do
    "$TLD" -static --threads 4 -o "$OUT/detcm/ver_out" "$OUT/detcm/start.o" \
        "$OUT/detcm/ver_main.o" "$OUT/detcm/v1.o" "$OUT/detcm/v2.o" "$OUT/detcm"/f*.o
    if ! cmp -s "$OUT/detcm/ver_ref" "$OUT/detcm/ver_out"; then detver_ok=0; break; fi
done
check deterministic_version_choice 0 $((1 - detver_ok))

# --fork / --no-fork
"$TLD" -pie --dynamic-linker "$DL" --fork -o "$OUT/fork_on" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check fork_on "$("$OUT/fork_on")" "hello from tld"
"$TLD" -pie --dynamic-linker "$DL" --fork --no-fork -o "$OUT/fork_off" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check fork_off "$("$OUT/fork_off")" "hello from tld"

# -t / --trace and -y / --trace-symbol
"$TLD" -pie --dynamic-linker "$DL" -t --trace-symbol main -y puts -o "$OUT/trace_bin" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/trace.err"
check trace_runs "$("$OUT/trace_bin")" "hello from tld"
grep -q 'hello.o: definition of main' "$OUT/trace.err"
check trace_symbol_def 0 $?
grep -q 'hello.o: reference to puts' "$OUT/trace.err"
check trace_symbol_ref 0 $?
grep -q 'hello.o' "$OUT/trace.err" && grep -q 'Scrt1.o' "$OUT/trace.err"
check trace_inputs 0 $?
"$TLD" -pie --dynamic-linker "$DL" --trace --trace-symbol=puts -o "$OUT/trace_bin2" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/trace2.err"
grep -q 'hello.o: reference to puts' "$OUT/trace2.err"
check trace_symbol_eq 0 $?

# --noinhibit-exec writes output despite an unresolved symbol, still exiting nonzero
cat > "$OUT/undef.c" <<'CEOF'
extern int no_such_function(void);
int _start(void) { return no_such_function(); }
CEOF
"$GCC" -c -fno-pie "$OUT/undef.c" -o "$OUT/undef.o"
rc=0; "$TLD" -no-pie -o "$OUT/undef_out" "$OUT/undef.o" >/dev/null 2>&1 || rc=$?
check undef_strict_fails 1 "$rc"
rc=0; "$TLD" -no-pie --noinhibit-exec -o "$OUT/undef_out" "$OUT/undef.o" 2> "$OUT/undef.err" || rc=$?
check undef_noinhibit_status 1 "$rc"
grep -q 'undefined reference' "$OUT/undef.err" && [ -s "$OUT/undef_out" ]
check undef_noinhibit_output 0 $?

# --fatal-warnings / --no-fatal-warnings
echo 'int not_main(void) { return 1; }' > "$OUT/noentry.c"
"$GCC" -c -fno-pie "$OUT/noentry.c" -o "$OUT/noentry.o"
rc=0; "$TLD" -no-pie --fatal-warnings -o "$OUT/noentry_fail" "$OUT/noentry.o" 2> "$OUT/fatal.err" || rc=$?
check fatal_warnings_fails 1 "$rc"
grep -qi 'warning' "$OUT/fatal.err"
check fatal_warnings_message 0 $?
"$TLD" -no-pie --no-fatal-warnings -o "$OUT/noentry_ok" "$OUT/noentry.o" 2> /dev/null
check no_fatal_warnings_ok 0 $?
rc=0; "$TLD" -no-pie -o "$OUT/noentry_warn" "$OUT/noentry.o" 2> "$OUT/warn.err" || rc=$?
check warnings_nonfatal_default 0 "$rc"
"$TLD" -no-pie -w -o "$OUT/noentry_w" "$OUT/noentry.o" 2> "$OUT/nowarn.err"
if grep -q 'warning' "$OUT/nowarn.err"; then check no_warnings_silenced 0 1; else check no_warnings_silenced 0 0; fi
"$TLD" -no-pie --no-warnings -o "$OUT/noentry_w2" "$OUT/noentry.o" 2> "$OUT/nowarn2.err"
if grep -q 'warning' "$OUT/nowarn2.err"; then check no_warnings_long_silenced 0 1; else check no_warnings_long_silenced 0 0; fi

# --color-diagnostics / --no-color-diagnostics
"$TLD" --color-diagnostics=always -o "$OUT/color_out" "$OUT/missing_input.o" 2> "$OUT/color.err" || true
grep -q $'\033\[' "$OUT/color.err"
check color_always 0 $?
"$TLD" --no-color-diagnostics -o "$OUT/color_out" "$OUT/missing_input.o" 2> "$OUT/nocolor.err" || true
if grep -q $'\033\[' "$OUT/nocolor.err"; then check color_never 0 1; else check color_never 0 0; fi
"$TLD" --color-diagnostics=auto -o "$OUT/color_out" "$OUT/missing_input.o" 2> "$OUT/auto.err" || true
if grep -q $'\033\[' "$OUT/auto.err"; then check color_auto_pipe 0 1; else check color_auto_pipe 0 0; fi

# --demangle / --no-demangle in diagnostics
if command -v g++ >/dev/null 2>&1; then
    cat > "$OUT/dem.cpp" <<'CEOF'
extern int demangled_target() __asm__("_Z3foov");
int main() { return demangled_target(); }
CEOF
    g++ -c -fPIE "$OUT/dem.cpp" -o "$OUT/dem.o"
    "$TLD" -pie --demangle --dynamic-linker "$DL" -o "$OUT/dem_out" "${CRT_PIE[@]}" "$OUT/dem.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/dem.err" || true
    grep -q "undefined reference to 'foo()" "$OUT/dem.err"
    check demangle_on 0 $?
    "$TLD" -pie --no-demangle --dynamic-linker "$DL" -o "$OUT/dem_out" "${CRT_PIE[@]}" "$OUT/dem.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/nodem.err" || true
    grep -q "undefined reference to '_Z3foov'" "$OUT/nodem.err"
    check demangle_off 0 $?
    "$TLD" -pie --demangle --noinhibit-exec --dynamic-linker "$DL" -o "$OUT/dem_out" "${CRT_PIE[@]}" "$OUT/dem.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/dem_noinh.err" || true
    grep -q "undefined reference to 'foo()" "$OUT/dem_noinh.err"
    check demangle_noinhibit_on 0 $?
    "$TLD" -pie --demangle --noinhibit-exec --no-warnings --dynamic-linker "$DL" -o "$OUT/dem_out" "${CRT_PIE[@]}" "$OUT/dem.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/dem_quiet.err" || true
    if [ -s "$OUT/dem_quiet.err" ]; then check demangle_noinhibit_quiet 0 1; else check demangle_noinhibit_quiet 0 0; fi
else
    echo "skip demangle (g++ not installed)"
fi

# --quick-exit / --no-quick-exit
"$TLD" -pie --dynamic-linker "$DL" --quick-exit -o "$OUT/quick_on" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check quick_exit "$("$OUT/quick_on")" "hello from tld"
"$TLD" -pie --dynamic-linker "$DL" --no-quick-exit -o "$OUT/quick_off" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check no_quick_exit "$("$OUT/quick_off")" "hello from tld"

# --print-icf-sections[=FILE] (and --print-gc-sections already covered at #14)
cat > "$OUT/icf.c" <<'CEOF'
int icf_f1(int x) { return x * 3; }
int icf_f2(int x) { return x * 3; }
int main(void) { return icf_f1(1) + icf_f2(2); }
CEOF
"$GCC" -c -fPIE -O2 -ffunction-sections "$OUT/icf.c" -o "$OUT/icf.o"
"$TLD" -pie --icf=all --print-icf-sections="$OUT/icf.removed" --dynamic-linker "$DL" -o "$OUT/icf_p" "${CRT_PIE[@]}" "$OUT/icf.o" -lc "${CRT_PIE_END[@]}"
grep -q 'folded section' "$OUT/icf.removed"
check print_icf_sections_file 0 $?
"$TLD" -pie --icf=all --print-icf-sections --dynamic-linker "$DL" -o "$OUT/icf_p2" "${CRT_PIE[@]}" "$OUT/icf.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/icf.err"
grep -q 'folded section' "$OUT/icf.err"
check print_icf_sections_stderr 0 $?

# --fat-lto-objects / --no-fat-lto-objects
if command -v clang >/dev/null 2>&1; then
    cat > "$OUT/fat_a.c" <<'CEOF'
int fat_foo(int x) { return x * 6; }
int fat_unused(void) { return 99; }
CEOF
    cat > "$OUT/fat_b.c" <<'CEOF'
#include <stdio.h>
int fat_foo(int);
int main(void) { printf("fat %d\n", fat_foo(7)); return 0; }
CEOF
    clang -flto -ffat-lto-objects -c "$OUT/fat_a.c" -o "$OUT/fat_a.o"
    clang -flto -ffat-lto-objects -c "$OUT/fat_b.c" -o "$OUT/fat_b.o"
    "$TLD" -pie --fat-lto-objects --dynamic-linker "$DL" -o "$OUT/fat_native" "${CRT_PIE[@]}" "$OUT/fat_b.o" "$OUT/fat_a.o" -lc "${CRT_PIE_END[@]}"
    check fat_lto_native_runs "$("$OUT/fat_native")" "fat 42"
    readelf -sW "$OUT/fat_native" > "$OUT/check.out"; grep -q fat_unused "$OUT/check.out"
    check fat_lto_native_keeps_unused 0 $?
    "$TLD" -pie --no-fat-lto-objects --dynamic-linker "$DL" -o "$OUT/fat_lto" "${CRT_PIE[@]}" "$OUT/fat_b.o" "$OUT/fat_a.o" -lc "${CRT_PIE_END[@]}"
    check fat_lto_ir_runs "$("$OUT/fat_lto")" "fat 42"
    if readelf -sW "$OUT/fat_lto" | grep -q fat_unused; then
        check fat_lto_ir_strips_unused 0 1
    else
        check fat_lto_ir_strips_unused 0 0
    fi
else
    echo "skip fat-lto-objects (clang not installed)"
fi

# --sysroot / --chroot
mkdir -p "$OUT/sysroot/tmp"
cp "$OUT/hello.o" "$OUT/sysroot/tmp/hello.o"
"$TLD" -pie --sysroot "$OUT/sysroot" --dynamic-linker "$DL" -o "$OUT/sysroot_bin" "${CRT_PIE[@]}" /tmp/hello.o -lc "${CRT_PIE_END[@]}"
check sysroot_input "$("$OUT/sysroot_bin")" "hello from tld"
"$TLD" -pie --sysroot="$OUT/sysroot" --dynamic-linker "$DL" -o "$OUT/sysroot_bin2" "${CRT_PIE[@]}" /tmp/hello.o -lc "${CRT_PIE_END[@]}"
check sysroot_eq_form "$("$OUT/sysroot_bin2")" "hello from tld"
rc=0; "$TLD" --chroot "$OUT/does-not-exist" -o "$OUT/cr_fail" "$OUT/start.o" >/dev/null 2>&1 || rc=$?
check chroot_missing_fails 1 "$rc"
mkdir -p "$OUT/chroot"
cp "$OUT/start.o" "$OUT/chroot/start.o"
if unshare -r true >/dev/null 2>&1; then
    unshare -r "$TLD" --chroot "$OUT/chroot" -o /chroot_start /start.o
    check chroot_link 0 $?
    "$OUT/chroot/chroot_start"
    check chroot_runs 0 $?
else
    echo "skip chroot success (unprivileged user namespaces unavailable)"
fi

# 44. relocation relaxation: --relax turns GOTPCRELX mov into lea and indirect
# calls into direct calls; --no-relax keeps the GOT indirection
cat > "$OUT/rlx.s" <<'AEOF'
    .text
    .globl rlx_get
rlx_get:
    mov rlx_value@GOTPCREL(%rip), %rax
    mov (%rax), %eax
    ret
    .globl rlx_call
rlx_call:
    call rlx_fn@GOTPCREL(%rip)
    ret
    .globl rlx_fn
rlx_fn:
    mov $7, %eax
    ret
    .data
    .globl rlx_value
rlx_value: .long 41
AEOF
cat > "$OUT/rlx_main.c" <<'CEOF'
int rlx_get(void);
int rlx_call(void);
int main(void) { return (rlx_get() == 41 && rlx_call() == 7) ? 0 : 1; }
CEOF
"$GCC" -c "$OUT/rlx.s" -o "$OUT/rlx.o"
"$GCC" -c -fPIE -O1 "$OUT/rlx_main.c" -o "$OUT/rlx_main.o"
"$TLD" -pie --relax --dynamic-linker "$DL" -o "$OUT/rlx_relax" "${CRT_PIE[@]}" "$OUT/rlx_main.o" "$OUT/rlx.o" -lc "${CRT_PIE_END[@]}"
"$OUT/rlx_relax"; check relax_runs 0 $?
objdump -d "$OUT/rlx_relax" > "$OUT/rlx_relax.dis"
sed -n '/<rlx_get>:/,/ret/p' "$OUT/rlx_relax.dis" | grep -q 'lea'
check relax_mov_to_lea 0 $?
if sed -n '/<rlx_call>:/,/ret/p' "$OUT/rlx_relax.dis" | grep -q 'call *\*'; then
    check relax_call_direct 0 1
else
    sed -n '/<rlx_call>:/,/ret/p' "$OUT/rlx_relax.dis" | grep -q 'call.*<rlx_fn>'
    check relax_call_direct 0 $?
fi
"$TLD" -pie --no-relax --dynamic-linker "$DL" -o "$OUT/rlx_norelax" "${CRT_PIE[@]}" "$OUT/rlx_main.o" "$OUT/rlx.o" -lc "${CRT_PIE_END[@]}"
"$OUT/rlx_norelax"; check norelax_runs 0 $?
objdump -d "$OUT/rlx_norelax" > "$OUT/rlx_norelax.dis"
if sed -n '/<rlx_get>:/,/ret/p' "$OUT/rlx_norelax.dis" | grep -q 'lea'; then
    check norelax_keeps_got 0 1
else
    sed -n '/<rlx_get>:/,/ret/p' "$OUT/rlx_norelax.dis" | grep -q 'mov.*(%rip)'
    check norelax_keeps_got 0 $?
fi
sed -n '/<rlx_call>:/,/ret/p' "$OUT/rlx_norelax.dis" | grep -q 'call *\*'
check norelax_call_indirect 0 $?

# 47. RWX segment checks: --warn-rwx-segments, --error-rwx-segments and
# their no- variants, with a writable+executable section producing an RWX LOAD
cat > "$OUT/rwx.s" <<'AEOF'
    .section .rwx,"awx",@progbits
    .globl rwx_fn
rwx_fn:
    mov $60, %eax
    xor %edi, %edi
    syscall
    .text
    .globl _start
_start:
    call rwx_fn
AEOF
"$GCC" -c "$OUT/rwx.s" -o "$OUT/rwx.o"
"$TLD" -no-pie -o "$OUT/rwx_exe" "$OUT/rwx.o" 2>"$OUT/rwx.err"
readelf -lW "$OUT/rwx_exe" > "$OUT/check.out"
grep '^  LOAD' "$OUT/check.out" | grep -q 'RWE'
check rwx_segment_emitted 0 $?
grep -q 'RWX' "$OUT/rwx.err"
check rwx_default_warns 0 $?
rc=0; "$OUT/rwx_exe" || rc=$?
check rwx_segment_runs 0 "$rc"
"$TLD" -no-pie --no-warn-rwx-segments -o "$OUT/rwx_quiet" "$OUT/rwx.o" 2>"$OUT/rwx_quiet.err"
if grep -q 'RWX' "$OUT/rwx_quiet.err"; then check rwx_no_warn 0 1; else check rwx_no_warn 0 0; fi
"$TLD" -no-pie --warn-rwx-segments -o "$OUT/rwx_warn" "$OUT/rwx.o" 2>"$OUT/rwx_warn.err"
grep -q 'RWX' "$OUT/rwx_warn.err"
check rwx_warn_flag 0 $?
if "$TLD" -no-pie --error-rwx-segments -o "$OUT/rwx_err" "$OUT/rwx.o" 2>"$OUT/rwx_err.err"; then
    check rwx_error_refused 1 0
else
    if grep -q 'RWX' "$OUT/rwx_err.err"; then
        check rwx_error_refused 1 1
    else
        check rwx_error_refused 1 0
    fi
fi
"$TLD" -no-pie --error-rwx-segments --no-error-rwx-segments -o "$OUT/rwx_noerr" "$OUT/rwx.o" 2>"$OUT/rwx_noerr.err"
check rwx_no_error_ok 0 $?
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/rwx_normal" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}" 2>"$OUT/rwx_normal.err"
if grep -q 'RWX' "$OUT/rwx_normal.err"; then check rwx_normal_no_warning 0 1; else check rwx_normal_no_warning 0 0; fi

# 41. SHF_MERGE string merging: identical strings from two objects share bytes
cat > "$OUT/merge_a.c" <<'CEOF'
const char *merge_a(void) { return "merged-string-alpha"; }
CEOF
cat > "$OUT/merge_b.c" <<'CEOF'
const char *merge_b(void) { return "merged-string-alpha"; }
CEOF
cat > "$OUT/merge_main.c" <<'CEOF'
extern const char *merge_a(void);
extern const char *merge_b(void);
int main(void) { return (merge_a() == merge_b()) ? 0 : 1; }
CEOF
"$GCC" -c -fPIE -O2 "$OUT/merge_a.c" -o "$OUT/merge_a.o"
"$GCC" -c -fPIE -O2 "$OUT/merge_b.c" -o "$OUT/merge_b.o"
"$GCC" -c -fPIE -O2 "$OUT/merge_main.c" -o "$OUT/merge_main.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/merge_prog" "${CRT_PIE[@]}" "$OUT/merge_main.o" "$OUT/merge_a.o" "$OUT/merge_b.o" -lc "${CRT_PIE_END[@]}"
"$OUT/merge_prog"; check shf_merge_run 0 $?
python3 - "$OUT/merge_prog" <<'PYEOF2'
import sys
d = open(sys.argv[1], 'rb').read()
assert d.count(b'merged-string-alpha') == 1, d.count(b'merged-string-alpha')
PYEOF2
check shf_merge_dedup 0 $?

# 39. arm32 EABI (ELFCLASS32) target suite
if bash tests/arm32.sh "$TLD" "$OUT"; then pass=$((pass+1)); else fail=$((fail+1)); fi

# 40. IFUNC: STT_GNU_IFUNC resolver and R_X86_64_IRELATIVE relocation
cat > "$OUT/ifunc.c" <<'CEOF'
#include <stdio.h>
static int ifunc_impl(int x) { return x + 100; }
static int (*resolve_test_ifunc(void))(int) { return ifunc_impl; }
int test_ifunc(int) __attribute__((ifunc("resolve_test_ifunc")));
int (*test_ifunc_ptr)(int) = test_ifunc;
int main(void) {
    printf("ifunc %d %d\n", test_ifunc(1), test_ifunc_ptr(5));
    return 0;
}
CEOF
"$GCC" -c -fPIE -O1 "$OUT/ifunc.c" -o "$OUT/ifunc.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/ifunc_pie" "${CRT_PIE[@]}" "$OUT/ifunc.o" -lc "${CRT_PIE_END[@]}"
check ifunc_run "$("$OUT/ifunc_pie")" "ifunc 101 105"
readelf -rW "$OUT/ifunc_pie" > "$OUT/check.out"
grep -q 'R_X86_64_IRELATIVE' "$OUT/check.out"
check ifunc_irelative 0 $?
readelf -sW "$OUT/ifunc_pie" > "$OUT/check.out"
grep -qE 'IFUNC .* test_ifunc' "$OUT/check.out"
check ifunc_symbol_type 0 $?


# 47. Options group 2: export lists, dynamic lists, exclude-libs, retain-file,
# strip/discard family, --unique
cat > "$OUT/exp.c" <<'CEOF'
#include <stdio.h>
int exp_one = 11;
int exp_two = 22;
int exp_func(void) { return 5; }
int exp_other(void) { return 6; }
int main(void) { printf("exp %d\n", exp_one); return 0; }
CEOF
"$GCC" -c -fPIE -O1 "$OUT/exp.c" -o "$OUT/exp.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/exp_plain" "${CRT_PIE[@]}" "$OUT/exp.o" -lc "${CRT_PIE_END[@]}"
readelf --dyn-syms -W "$OUT/exp_plain" > "$OUT/check.out"
if grep -q ' exp_one$' "$OUT/check.out"; then check export_dynamic_default_off 0 1; else check export_dynamic_default_off 0 0; fi
"$TLD" -pie -E --no-export-dynamic --dynamic-linker "$DL" -o "$OUT/exp_noexp" "${CRT_PIE[@]}" "$OUT/exp.o" -lc "${CRT_PIE_END[@]}"
readelf --dyn-syms -W "$OUT/exp_noexp" > "$OUT/check.out"
if grep -q ' exp_one$' "$OUT/check.out"; then check no_export_dynamic 0 1; else check no_export_dynamic 0 0; fi
"$TLD" -pie --dynamic-linker "$DL" --export-dynamic-symbol=exp_one -o "$OUT/exp_sym" "${CRT_PIE[@]}" "$OUT/exp.o" -lc "${CRT_PIE_END[@]}"
readelf --dyn-syms -W "$OUT/exp_sym" > "$OUT/check.out"
if grep -q ' exp_one$' "$OUT/check.out" && ! grep -q ' exp_other$' "$OUT/check.out"; then
    check export_dynamic_symbol 0 0
else
    check export_dynamic_symbol 0 1
fi
printf 'exp_one\nexp_other\n' > "$OUT/exp.list"
"$TLD" -pie --dynamic-linker "$DL" --export-dynamic-symbol-list="$OUT/exp.list" -o "$OUT/exp_list" "${CRT_PIE[@]}" "$OUT/exp.o" -lc "${CRT_PIE_END[@]}"
readelf --dyn-syms -W "$OUT/exp_list" > "$OUT/check.out"
if grep -q ' exp_one$' "$OUT/check.out" && grep -q ' exp_other$' "$OUT/check.out" && ! grep -q ' exp_func$' "$OUT/check.out"; then
    check export_dynamic_symbol_list 0 0
else
    check export_dynamic_symbol_list 0 1
fi
printf 'exp_t*\n' > "$OUT/exp.glob"
"$TLD" -pie --dynamic-linker "$DL" --export-dynamic-symbol-list="$OUT/exp.glob" -o "$OUT/exp_list_glob" "${CRT_PIE[@]}" "$OUT/exp.o" -lc "${CRT_PIE_END[@]}"
readelf --dyn-syms -W "$OUT/exp_list_glob" > "$OUT/check.out"
if grep -q ' exp_two$' "$OUT/check.out" && ! grep -q ' exp_one$' "$OUT/check.out"; then
    check export_dynamic_symbol_list_glob 0 0
else
    check export_dynamic_symbol_list_glob 0 1
fi
echo '{ exp_one; };' > "$OUT/dyn.list"
"$TLD" -pie --dynamic-linker "$DL" --dynamic-list="$OUT/dyn.list" -o "$OUT/exp_dynlist" "${CRT_PIE[@]}" "$OUT/exp.o" -lc "${CRT_PIE_END[@]}"
readelf --dyn-syms -W "$OUT/exp_dynlist" > "$OUT/check.out"
if grep -q ' exp_one$' "$OUT/check.out" && ! grep -q ' exp_other$' "$OUT/check.out"; then
    check dynamic_list 0 0
else
    check dynamic_list 0 1
fi
echo '{ "exp_one"; };' > "$OUT/dyn_quoted.list"
"$TLD" -pie --dynamic-linker "$DL" --dynamic-list="$OUT/dyn_quoted.list" -o "$OUT/exp_dynquoted" "${CRT_PIE[@]}" "$OUT/exp.o" -lc "${CRT_PIE_END[@]}"
readelf --dyn-syms -W "$OUT/exp_dynquoted" > "$OUT/check.out"
if grep -q ' exp_one$' "$OUT/check.out" && ! grep -q ' exp_other$' "$OUT/check.out"; then
    check dynamic_list_quoted 0 0
else
    check dynamic_list_quoted 0 1
fi
"$TLD" -pie --dynamic-linker "$DL" --dynamic-list-data -o "$OUT/exp_dyndata" "${CRT_PIE[@]}" "$OUT/exp.o" -lc "${CRT_PIE_END[@]}"
readelf --dyn-syms -W "$OUT/exp_dyndata" > "$OUT/check.out"
if grep -q ' exp_one$' "$OUT/check.out" && grep -q ' exp_two$' "$OUT/check.out" && ! grep -q ' exp_func$' "$OUT/check.out"; then
    check dynamic_list_data 0 0
else
    check dynamic_list_data 0 1
fi

cat > "$OUT/dlv_base.c" <<'CEOF'
int dlv_base(void) { return 1; }
int dlv_call(void) { return dlv_base(); }
CEOF
cat > "$OUT/dlv_main.c" <<'CEOF'
#include <stdio.h>
int dlv_base(void) { return 2; }
int dlv_call(void);
int main(void) { printf("%d\n", dlv_call()); return 0; }
CEOF
"$GCC" -fPIC -c "$OUT/dlv_base.c" -o "$OUT/dlv_base.o"
"$GCC" -fPIE -c "$OUT/dlv_main.c" -o "$OUT/dlv_main.o"
"$TLD" -shared -soname libdlv.so -o "$OUT/libdlv.so" "$OUT/dlv_base.o"
"$TLD" -pie -E -I "$DL" -o "$OUT/dlv_exe" "${CRT_PIE[@]}" "$OUT/dlv_main.o" -L"$OUT" -ldlv -lc "${CRT_PIE_END[@]}"
check dynamic_list_default_preempts "$(LD_LIBRARY_PATH="$OUT" "$OUT/dlv_exe")" "2"
echo '{ dlv_call; };' > "$OUT/dlv.list"
"$TLD" -shared --dynamic-list="$OUT/dlv.list" -soname libdlv.so -o "$OUT/libdlv.so" "$OUT/dlv_base.o"
check dynamic_list_implies_symbolic "$(LD_LIBRARY_PATH="$OUT" "$OUT/dlv_exe")" "1"
echo '{ dlv_base; };' > "$OUT/dlv2.list"
"$TLD" -shared --dynamic-list="$OUT/dlv2.list" -soname libdlv.so -o "$OUT/libdlv.so" "$OUT/dlv_base.o"
check dynamic_list_match_preempts "$(LD_LIBRARY_PATH="$OUT" "$OUT/dlv_exe")" "2"

cat > "$OUT/ex_lib.c" <<'CEOF'
int ex_lib_sym(void) { return 1; }
CEOF
cat > "$OUT/ex_obj.c" <<'CEOF'
int ex_obj_sym(void) { return 2; }
CEOF
"$GCC" -c -fPIC "$OUT/ex_lib.c" -o "$OUT/ex_lib.o"
"$GCC" -c -fPIC "$OUT/ex_obj.c" -o "$OUT/ex_obj.o"
ar rcs "$OUT/libexclude.a" "$OUT/ex_lib.o"
"$TLD" -shared -E --whole-archive "$OUT/libexclude.a" --no-whole-archive \
    --exclude-libs=libexclude.a -o "$OUT/libexcl.so" "$OUT/ex_obj.o"
readelf --dyn-syms -W "$OUT/libexcl.so" > "$OUT/check.out"
if grep -q ' ex_obj_sym$' "$OUT/check.out" && ! grep -q ' ex_lib_sym$' "$OUT/check.out"; then
    check exclude_libs 0 0
else
    check exclude_libs 0 1
fi
"$TLD" -shared -E --whole-archive "$OUT/libexclude.a" --no-whole-archive \
    --exclude-libs=ALL -o "$OUT/libexcl_all.so" "$OUT/ex_obj.o"
readelf --dyn-syms -W "$OUT/libexcl_all.so" > "$OUT/check.out"
if grep -q ' ex_obj_sym$' "$OUT/check.out" && ! grep -q ' ex_lib_sym$' "$OUT/check.out"; then
    check exclude_libs_all 0 0
else
    check exclude_libs_all 0 1
fi
cat > "$OUT/ex_lib2.c" <<'CEOF'
int ex_lib2_sym(void) { return 3; }
CEOF
"$GCC" -c -fPIC "$OUT/ex_lib2.c" -o "$OUT/ex_lib2.o"
ar rcs "$OUT/libexclude2.a" "$OUT/ex_lib2.o"
"$TLD" -shared -E --whole-archive "$OUT/libexclude.a" "$OUT/libexclude2.a" --no-whole-archive \
    --exclude-libs=libexclude.a:libexclude2.a -o "$OUT/libexcl_multi.so" "$OUT/ex_obj.o"
readelf --dyn-syms -W "$OUT/libexcl_multi.so" > "$OUT/check.out"
if grep -q ' ex_obj_sym$' "$OUT/check.out" && ! grep -q ' ex_lib_sym$' "$OUT/check.out" && ! grep -q ' ex_lib2_sym$' "$OUT/check.out"; then
    check exclude_libs_list 0 0
else
    check exclude_libs_list 0 1
fi

echo 'exp_one' > "$OUT/retain.txt"
"$TLD" -pie --retain-symbols-file="$OUT/retain.txt" --dynamic-linker "$DL" \
    -o "$OUT/exp_retain" "${CRT_PIE[@]}" "$OUT/exp.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/exp_retain" > "$OUT/check.out"
if grep -q ' exp_one$' "$OUT/check.out" && ! grep -q ' exp_other$' "$OUT/check.out"; then
    check retain_symbols_file 0 0
else
    check retain_symbols_file 0 1
fi
check retain_symbols_run "$("$OUT/exp_retain")" "exp 11"

cat > "$OUT/loc2.c" <<'CEOF'
#include <stdio.h>
__attribute__((noinline)) static int local_static(int x) { return x + 1; }
int glob_keep(int x) { return local_static(x); }
int main(void) { printf("val %d\n", glob_keep(4)); return 0; }
CEOF
"$GCC" -c -fPIE -O0 "$OUT/loc2.c" -o "$OUT/loc2.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/loc2_def" "${CRT_PIE[@]}" "$OUT/loc2.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/loc2_def" > "$OUT/check.out"
if grep -q 'local_static' "$OUT/check.out"; then check symtab_locals_default 0 0; else check symtab_locals_default 0 1; fi
"$TLD" -pie -s --dynamic-linker "$DL" -o "$OUT/loc2_s" "${CRT_PIE[@]}" "$OUT/loc2.o" -lc "${CRT_PIE_END[@]}"
readelf -SW "$OUT/loc2_s" > "$OUT/check.out"
if grep -q '\.symtab' "$OUT/check.out"; then check strip_all_no_symtab 0 1; else check strip_all_no_symtab 0 0; fi
check strip_all_run "$("$OUT/loc2_s")" "val 5"
"$TLD" -pie -S --dynamic-linker "$DL" -o "$OUT/loc2_S" "${CRT_PIE[@]}" "$OUT/loc2.o" -lc "${CRT_PIE_END[@]}"
readelf -SW "$OUT/loc2_S" > "$OUT/check.out"
if grep -q '\.symtab' "$OUT/check.out" && ! grep -q '\.debug_' "$OUT/check.out"; then
    check strip_debug_keeps_symtab 0 0
else
    check strip_debug_keeps_symtab 0 1
fi
readelf -sW "$OUT/loc2_S" > "$OUT/check.out"
grep -q local_static "$OUT/check.out"
check strip_debug_keeps_locals 0 $?
"$TLD" -pie -x --dynamic-linker "$DL" -o "$OUT/loc2_x" "${CRT_PIE[@]}" "$OUT/loc2.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/loc2_x" > "$OUT/check.out"
if grep -q local_static "$OUT/check.out"; then check discard_all_locals 0 1; else check discard_all_locals 0 0; fi
check discard_all_run "$("$OUT/loc2_x")" "val 5"
echo 'glob_keep' > "$OUT/retain_locals.txt"
"$TLD" -pie --retain-symbols-file="$OUT/retain_locals.txt" --dynamic-linker "$DL" \
    -o "$OUT/loc2_retain" "${CRT_PIE[@]}" "$OUT/loc2.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/loc2_retain" > "$OUT/check.out"
if grep -q ' glob_keep$' "$OUT/check.out" && ! grep -q 'local_static' "$OUT/check.out"; then
    check retain_symbols_drops_locals 0 0
else
    check retain_symbols_drops_locals 0 1
fi

cat > "$OUT/temp_label.s" <<'AEOF'
.text
.globl main
main:
    mov .Lval(%rip), %eax
    ret
.data
.local .Lval
.Lval:
    .long 12
AEOF
"$GCC" -c -Wa,-L "$OUT/temp_label.s" -o "$OUT/temp_label.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/lab_def" "${CRT_PIE[@]}" "$OUT/temp_label.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/lab_def" > "$OUT/check.out"
if grep -q 'Lval' "$OUT/check.out"; then check discard_locals_default 0 1; else check discard_locals_default 0 0; fi
"$TLD" -pie -X --dynamic-linker "$DL" -o "$OUT/lab_X" "${CRT_PIE[@]}" "$OUT/temp_label.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/lab_X" > "$OUT/check.out"
if grep -q 'Lval' "$OUT/check.out"; then check discard_locals_X 0 1; else check discard_locals_X 0 0; fi
"$TLD" -pie --discard-none --dynamic-linker "$DL" -o "$OUT/lab_none" "${CRT_PIE[@]}" "$OUT/temp_label.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/lab_none" > "$OUT/check.out"
grep -q 'Lval' "$OUT/check.out"
check discard_none_keeps_temps 0 $?
"$OUT/lab_none" || true

cat > "$OUT/disc.c" <<'CEOF'
int disc_used(void) { return 1; }
int disc_gone(void) { return 2; }
int main(void) { return disc_used() - 1; }
CEOF
"$GCC" -c -fPIE -O1 -ffunction-sections -fdata-sections "$OUT/disc.c" -o "$OUT/disc.o"
"$TLD" -pie --gc-sections --strip-discarded --dynamic-linker "$DL" \
    -o "$OUT/disc_out" "${CRT_PIE[@]}" "$OUT/disc.o" -lc "${CRT_PIE_END[@]}"
readelf -sW "$OUT/disc_out" > "$OUT/check.out"
if grep -q disc_gone "$OUT/check.out"; then check strip_discarded 0 1; else check strip_discarded 0 0; fi
"$OUT/disc_out"; check strip_discarded_run 0 $?

cat > "$OUT/uniq_a.c" <<'CEOF'
__attribute__((section(".uniq"))) int ua_fn(void) { return 1; }
__attribute__((section(".uniq"))) int ua_other(void) { return 2; }
int main(void) { return ua_fn() + ua_other() - 3; }
CEOF
cat > "$OUT/uniq_b.c" <<'CEOF'
__attribute__((section(".uniq"))) int ub_fn(void) { return 3; }
CEOF
"$GCC" -c -fPIE "$OUT/uniq_a.c" -o "$OUT/uniq_a.o"
"$GCC" -c -fPIE "$OUT/uniq_b.c" -o "$OUT/uniq_b.o"
"$TLD" -pie --unique=.uniq --dynamic-linker "$DL" -o "$OUT/uniq_out" "${CRT_PIE[@]}" "$OUT/uniq_a.o" "$OUT/uniq_b.o" -lc "${CRT_PIE_END[@]}"
ucnt=$(readelf -SW "$OUT/uniq_out" | awk '$2 == ".uniq" { n++ } END { print n + 0 }')
check unique_sections 2 "$ucnt"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/uniq_norm" "${CRT_PIE[@]}" "$OUT/uniq_a.o" "$OUT/uniq_b.o" -lc "${CRT_PIE_END[@]}"
ncnt=$(readelf -SW "$OUT/uniq_norm" | awk '$2 == ".uniq" { n++ } END { print n + 0 }')
check non_unique_sections_merged 0 "$ncnt"
"$OUT/uniq_out"; check unique_run 0 $?

cat > "$OUT/wc_a.c" <<'CEOF'
int dup_common;
CEOF
cat > "$OUT/wc_b.c" <<'CEOF'
int dup_common;
CEOF
cat > "$OUT/wc_main.c" <<'CEOF'
extern int dup_common;
int main(void) { return dup_common; }
CEOF
"$GCC" -fcommon -c "$OUT/wc_a.c" -o "$OUT/wc_a.o"
"$GCC" -fcommon -c "$OUT/wc_b.c" -o "$OUT/wc_b.o"
"$GCC" -c "$OUT/wc_main.c" -o "$OUT/wc_main.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/wc_plain" "${CRT_PIE[@]}" "$OUT/wc_main.o" "$OUT/wc_a.o" "$OUT/wc_b.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/wc_plain.err"
if grep -q 'multiple common symbols: dup_common' "$OUT/wc_plain.err"; then
    check warn_common_default_off 0 1
else
    check warn_common_default_off 0 0
fi
"$TLD" -pie --warn-common --dynamic-linker "$DL" -o "$OUT/wc_warn" "${CRT_PIE[@]}" "$OUT/wc_main.o" "$OUT/wc_a.o" "$OUT/wc_b.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/wc_warn.err"
if grep -q 'multiple common symbols: dup_common' "$OUT/wc_warn.err"; then
    check warn_common_warns 0 0
else
    check warn_common_warns 0 1
fi
"$TLD" -pie --warn-common --warn-once --dynamic-linker "$DL" -o "$OUT/wc_once" "${CRT_PIE[@]}" "$OUT/wc_main.o" "$OUT/wc_a.o" "$OUT/wc_b.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/wc_once.err"
check warn_once_accepted 0 $?
"$OUT/wc_once"; check warn_common_run 0 $?

# 39. packed relative relocations (DT_RELR): --pack-dyn-relocs=relr, -z pack-relative-relocs
cat > "$OUT/relr.c" <<'CEOF'
#include <stdio.h>
static int rv[8] = {11, 22, 33, 44, 55, 66, 77, 88};
static int *rp1[] = {&rv[0], &rv[1], &rv[2], &rv[3], &rv[4], &rv[5], &rv[6], &rv[7]};
int *rp2[] = {&rv[7], &rv[6], &rv[5], &rv[4], &rv[3], &rv[2], &rv[1], &rv[0]};
int main(void) {
    int s = 0;
    for (int i = 0; i < 8; i++) s += *rp1[i] + *rp2[i];
    printf("relr %d\n", s);
    return 0;
}
CEOF
"$GCC" -c -fPIE -O1 "$OUT/relr.c" -o "$OUT/relr.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/relr_plain" "${CRT_PIE[@]}" "$OUT/relr.o" -lc "${CRT_PIE_END[@]}"
check relr_plain "$("$OUT/relr_plain")" "relr 792"
"$TLD" -pie --pack-dyn-relocs=relr --dynamic-linker "$DL" -o "$OUT/relr_packed" "${CRT_PIE[@]}" "$OUT/relr.o" -lc "${CRT_PIE_END[@]}"
check relr_packed_run "$("$OUT/relr_packed")" "relr 792"
readelf -dW "$OUT/relr_packed" > "$OUT/check.out"
grep -q '(RELR)' "$OUT/check.out" && grep -q '(RELRSZ)' "$OUT/check.out" && grep -q '(RELRENT)' "$OUT/check.out"
check relr_tags 0 $?
readelf -SW "$OUT/relr_packed" > "$OUT/check.out"
grep -qE '\.relr\.dyn[[:space:]]+RELR' "$OUT/check.out"
check relr_section 0 $?
readelf -rW "$OUT/relr_packed" > "$OUT/check.out"
if grep -q R_X86_64_RELATIVE "$OUT/check.out"; then check relr_no_rela_relative 0 1; else check relr_no_rela_relative 0 0; fi
"$TLD" -pie -z pack-relative-relocs --dynamic-linker "$DL" -o "$OUT/relr_z" "${CRT_PIE[@]}" "$OUT/relr.o" -lc "${CRT_PIE_END[@]}"
check relr_z_run "$("$OUT/relr_z")" "relr 792"
readelf -dW "$OUT/relr_z" > "$OUT/check.out"
grep -q '(RELR)' "$OUT/check.out"
check relr_z_tags 0 $?
"$TLD" -pie -z pack-relative-relocs -z nopack-relative-relocs --dynamic-linker "$DL" -o "$OUT/relr_none" "${CRT_PIE[@]}" "$OUT/relr.o" -lc "${CRT_PIE_END[@]}"
readelf -dW "$OUT/relr_none" > "$OUT/check.out"
if grep -q '(RELR)' "$OUT/check.out"; then check relr_nopack 0 1; else check relr_nopack 0 0; fi

# 45. executable stack control: -z execstack, -z execstack-noerror, -z noexecstack,
# -z execstack-if-needed
"$TLD" -pie --dynamic-linker "$DL" -z execstack -o "$OUT/stack_exec" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
readelf -lW "$OUT/stack_exec" > "$OUT/check.out"
grep 'GNU_STACK' "$OUT/check.out" | grep -q 'RWE'
check stack_execstack 0 $?
check stack_execstack_runs "$("$OUT/stack_exec")" "hello from tld"
"$TLD" -pie --dynamic-linker "$DL" -z execstack-noerror -o "$OUT/stack_exec_ne" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
readelf -lW "$OUT/stack_exec_ne" > "$OUT/check.out"
grep 'GNU_STACK' "$OUT/check.out" | grep -q 'RWE'
check stack_execstack_noerror 0 $?
"$TLD" -pie --dynamic-linker "$DL" -z noexecstack -o "$OUT/stack_noexec" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
readelf -lW "$OUT/stack_noexec" > "$OUT/check.out"
grep 'GNU_STACK' "$OUT/check.out" | grep -q 'RW ' && ! grep 'GNU_STACK' "$OUT/check.out" | grep -q 'RWE'
check stack_noexecstack 0 $?
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/stack_default" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
readelf -lW "$OUT/stack_default" > "$OUT/check.out"
grep 'GNU_STACK' "$OUT/check.out" | grep -q 'RW ' && ! grep 'GNU_STACK' "$OUT/check.out" | grep -q 'RWE'
check stack_default_noexec 0 $?
cat > "$OUT/stack_note.s" <<'AEOF'
    .text
    .globl _start
_start:
    mov $60, %eax
    xor %edi, %edi
    syscall
    .section .note.GNU-stack,"x",@progbits
AEOF
"$GCC" -c "$OUT/stack_note.s" -o "$OUT/stack_note.o"
"$TLD" -z execstack-if-needed -o "$OUT/stack_ifneeded" "$OUT/stack_note.o"
readelf -lW "$OUT/stack_ifneeded" > "$OUT/check.out"
grep 'GNU_STACK' "$OUT/check.out" | grep -q 'RWE'
check stack_if_needed_exec 0 $?
"$TLD" -z execstack-if-needed -o "$OUT/stack_ifneeded_plain" "$OUT/start.o"
readelf -lW "$OUT/stack_ifneeded_plain" > "$OUT/check.out"
grep 'GNU_STACK' "$OUT/check.out" | grep -q 'RW ' && ! grep 'GNU_STACK' "$OUT/check.out" | grep -q 'RWE'
check stack_if_needed_plain 0 $?


# 37. LoongArch static executable: machine, pcalau12i/addi.d, got, bl/b, ABS64
if [[ -z "$CLANG" ]]; then
    echo "FAIL loongarch_static: clang is required to assemble the loongarch fixtures"
    fail=$((fail+1))
else
    "$CLANG" --target=loongarch64-linux-gnu -c tests/progs/la_static.s -o "$OUT/la_static.o"
    "$TLD" -m elf64loongarch -no-pie -o "$OUT/la_static" "$OUT/la_static.o"
    runcheck loongarch_static python3 tests/check_loongarch.py static "$OUT/la_static"

    # 38. LoongArch PIE against a shared library: PLT0/stubs, .got/.got.plt, dynamic relocations
    "$CLANG" --target=loongarch64-linux-gnu -c tests/progs/la_lib.s -o "$OUT/la_lib.o"
    "$CLANG" --target=loongarch64-linux-gnu -c tests/progs/la_pie.s -o "$OUT/la_pie.o"
    "$TLD" -m elf64loongarch -shared -soname liblaext.so -o "$OUT/liblaext.so" "$OUT/la_lib.o"
    "$TLD" -m elf64loongarch -pie --dynamic-linker /lib/ld-linux-loongarch-lp64d.so.1 -o "$OUT/la_pie" "$OUT/la_pie.o" "$OUT/liblaext.so"
    runcheck loongarch_pie python3 tests/check_loongarch.py pie "$OUT/la_pie"

    # 39. LoongArch out-of-range relocation checks
    cat > "$OUT/la_bad_pcala.s" <<'AEOF'
.text
.globl _start
_start:
    pcalau12i $a0, %pc_hi20(far)
    jirl $zero, $ra, 0
.bss
.space 0x100000000
.globl far
far:
    .skip 8
AEOF
    "$CLANG" --target=loongarch64-linux-gnu -c "$OUT/la_bad_pcala.s" -o "$OUT/la_bad_pcala.o"
    if "$TLD" -m elf64loongarch -no-pie -o "$OUT/la_bad_pcala" "$OUT/la_bad_pcala.o" 2>"$OUT/la_bad_pcala.err"; then
        check loongarch_range_pcala 1 0
    else
        if grep -q "out of range" "$OUT/la_bad_pcala.err"; then check loongarch_range_pcala 1 1; else check loongarch_range_pcala 1 0; fi
    fi
    cat > "$OUT/la_bad_b.s" <<'AEOF'
.text
.globl _start
_start:
    b far2
.bss
.space 0x8000000
.globl far2
far2:
    .skip 8
AEOF
    "$CLANG" --target=loongarch64-linux-gnu -c "$OUT/la_bad_b.s" -o "$OUT/la_bad_b.o"
    if "$TLD" -m elf64loongarch -no-pie -o "$OUT/la_bad_b" "$OUT/la_bad_b.o" 2>"$OUT/la_bad_b.err"; then
        check loongarch_range_b 1 0
    else
        if grep -q "out of range" "$OUT/la_bad_b.err"; then check loongarch_range_b 1 1; else check loongarch_range_b 1 0; fi
    fi
fi

# 40. 32-bit PowerPC and LoongArch ELF32 targets: static and shared output
if python3 tests/check_ppc32.py "$TLD" static > "$OUT/ppc32_static.out" 2>&1; then
    check ppc32_static 0 0
else
    cat "$OUT/ppc32_static.out"
    check ppc32_static 0 1
fi
if python3 tests/check_ppc32.py "$TLD" shared > "$OUT/ppc32_shared.out" 2>&1; then
    check ppc32_shared 0 0
else
    cat "$OUT/ppc32_shared.out"
    check ppc32_shared 0 1
fi
if python3 tests/check_loongarch32.py "$TLD" static > "$OUT/la32_static.out" 2>&1; then
    check loongarch32_static 0 0
else
    cat "$OUT/la32_static.out"
    check loongarch32_static 0 1
fi
if python3 tests/check_loongarch32.py "$TLD" shared > "$OUT/la32_shared.out" 2>&1; then
    check loongarch32_shared 0 0
else
    cat "$OUT/la32_shared.out"
    check loongarch32_shared 0 1
fi
if "$TLD" -m elf64loongarch -no-pie -o "$OUT/la_mismatch" "$OUT/start.o" 2>"$OUT/la_mismatch.err"; then
    check loongarch_machine_mismatch 1 0
else
    check loongarch_machine_mismatch 1 1
fi

# 46. text relocation checks: -z text, -z notext/-z textoff, --warn-textrel,
# --warn-shared-textrel, and DT_TEXTREL emission
cat > "$OUT/textrel.s" <<'AEOF'
    .data
    .globl textrel_var
textrel_var:
    .long 7
    .text
    .globl textrel_addr
textrel_addr:
    .quad textrel_var
    .long 8
    ret
AEOF
"$GCC" -c "$OUT/textrel.s" -o "$OUT/textrel.o"
"$TLD" -shared -o "$OUT/libtextrel.so" "$OUT/textrel.o" 2>"$OUT/textrel.err"
readelf -dW "$OUT/libtextrel.so" > "$OUT/check.out"
grep -q '(TEXTREL)' "$OUT/check.out"
check textrel_dt_textrel 0 $?
grep -q 'DT_TEXTREL' "$OUT/textrel.err"
check textrel_default_warns 0 $?
if "$TLD" -shared -z text -o "$OUT/libtextrel_bad.so" "$OUT/textrel.o" 2>"$OUT/textrel_ztext.err"; then
    check textrel_z_text_refused 1 0
else
    if grep -q 'text relocation' "$OUT/textrel_ztext.err"; then
        check textrel_z_text_refused 1 1
    else
        check textrel_z_text_refused 1 0
    fi
fi
"$TLD" -shared -z notext -o "$OUT/libtextrel_ne.so" "$OUT/textrel.o" 2>"$OUT/textrel_ne.err"
readelf -dW "$OUT/libtextrel_ne.so" > "$OUT/check.out"
grep -q '(TEXTREL)' "$OUT/check.out"
check textrel_z_notext_ok 0 $?
"$TLD" -shared -z textoff -o "$OUT/libtextrel_off.so" "$OUT/textrel.o" 2>/dev/null
readelf -dW "$OUT/libtextrel_off.so" > "$OUT/check.out"
grep -q '(TEXTREL)' "$OUT/check.out"
check textrel_z_textoff_ok 0 $?
"$TLD" -shared --warn-textrel -z notext -o "$OUT/libtextrel_w.so" "$OUT/textrel.o" 2>"$OUT/textrel_w.err"
grep -q 'DT_TEXTREL' "$OUT/textrel_w.err"
check textrel_warn_textrel 0 $?
"$TLD" -shared --warn-shared-textrel -z notext -o "$OUT/libtextrel_ws.so" "$OUT/textrel.o" 2>"$OUT/textrel_ws.err"
grep -q 'DT_TEXTREL' "$OUT/textrel_ws.err"
check textrel_warn_shared_textrel 0 $?
"$TLD" -shared --no-warn-textrel -z notext -o "$OUT/libtextrel_nowarn.so" "$OUT/textrel.o" 2>"$OUT/textrel_nw.err"
if grep -q 'DT_TEXTREL' "$OUT/textrel_nw.err"; then check textrel_no_warn 0 1; else check textrel_no_warn 0 0; fi

# 37. .eh_frame_hdr: emitted by default, binary-search table matches .eh_frame
# FDEs, unwinds a backtrace, and --no-eh-frame-hdr drops section and phdr
cat > "$OUT/eh.c" <<'CEOF'
#include <stdio.h>
#include <execinfo.h>
__attribute__((noinline)) static int eh_callee(int x) { return x + 1; }
int main(void) {
    void *b[16];
    int c = backtrace(b, 16);
    printf("eh %d %d\n", eh_callee(41), c > 2);
    return 0;
}
CEOF
"$GCC" -c -fPIE -O1 -fasynchronous-unwind-tables "$OUT/eh.c" -o "$OUT/eh.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/eh" "${CRT_PIE[@]}" "$OUT/eh.o" -lc "${CRT_PIE_END[@]}"
check eh_frame_hdr_run "$("$OUT/eh")" "eh 42 1"
readelf -SW "$OUT/eh" > "$OUT/check.out"
grep -q '\.eh_frame_hdr' "$OUT/check.out"; check eh_frame_hdr_section 0 $?
readelf -lW "$OUT/eh" > "$OUT/check.out"
grep -q 'GNU_EH_FRAME' "$OUT/check.out"; check eh_frame_hdr_phdr 0 $?
python3 - "$OUT/eh" <<'PY'
import struct, sys, subprocess, re
path = sys.argv[1]
data = open(path, 'rb').read()
def sec(name):
    out = subprocess.check_output(['readelf', '-SW', path], text=True)
    for line in out.splitlines():
        m = re.search(r'\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)', line)
        if m and m.group(1) == name:
            return int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16)
    raise SystemExit('no section ' + name)
had, hof, hsz = sec('.eh_frame_hdr')
h = data[hof:hof + hsz]
assert hsz >= 12
ver, enc, ce, te = h[0], h[1], h[2], h[3]
assert (ver, enc, ce, te) == (1, 0x1b, 0x03, 0x3b), (ver, hex(enc), ce, te)
fp = struct.unpack_from('<i', h, 4)[0]
cnt = struct.unpack_from('<I', h, 8)[0]
ead, eof, esz = sec('.eh_frame')
assert had + 4 + fp == ead, (hex(had + 4 + fp), hex(ead))
assert hsz == 12 + 8 * cnt, (hsz, cnt)
out = subprocess.check_output(['readelf', '--debug-dump=frames', path], text=True)
pcs = sorted(int(m.group(1), 16) for m in re.finditer(r'FDE cie=\w+ pc=([0-9a-f]+)\.\.', out))
assert cnt == len(pcs) and cnt > 1, (cnt, pcs)
ents = []
for i in range(cnt):
    a, b = struct.unpack_from('<ii', h, 12 + 8 * i)
    ents.append((had + a, had + b))
assert [e[0] for e in ents] == pcs, ([hex(e[0]) for e in ents], [hex(p) for p in pcs])
for pc, fe in ents:
    assert ead <= fe < ead + esz, (hex(fe), hex(ead))
print('ok')
PY
check eh_frame_hdr_table 0 $?
"$TLD" -pie --no-eh-frame-hdr --dynamic-linker "$DL" -o "$OUT/eh_nohdr" "${CRT_PIE[@]}" "$OUT/eh.o" -lc "${CRT_PIE_END[@]}"
check eh_no_hdr_run "$("$OUT/eh_nohdr" | awk '{print $1, $2}')" "eh 42"
if readelf -SW "$OUT/eh_nohdr" | grep -q '\.eh_frame_hdr' || readelf -lW "$OUT/eh_nohdr" | grep -q GNU_EH_FRAME; then
    check eh_no_hdr_absent 0 1
else
    check eh_no_hdr_absent 0 0
fi
"$TLD" -pie --no-eh-frame-hdr --eh-frame-hdr --dynamic-linker "$DL" -o "$OUT/eh_hdr_on" "${CRT_PIE[@]}" "$OUT/eh.o" -lc "${CRT_PIE_END[@]}"
readelf -SW "$OUT/eh_hdr_on" > "$OUT/check.out"
grep -q '\.eh_frame_hdr' "$OUT/check.out"; check eh_frame_hdr_reenable 0 $?

# 38. debug sections are kept, and --compress-debug-sections=zlib/zstd writes
# gABI SHF_COMPRESSED sections whose DWARF still reads back
cat > "$OUT/dbg.c" <<'CEOF'
#include <stdio.h>
int dbg_add(int a, int b) { return a + b; }
int main(void) { printf("dbg %d\n", dbg_add(2, 3)); return 0; }
CEOF
"$GCC" -g -gz=none -c "$OUT/dbg.c" -o "$OUT/dbg.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/dbg" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
check dbg_plain_run "$("$OUT/dbg")" "dbg 5"
readelf -SW "$OUT/dbg" > "$OUT/check.out"
grep -q '\.debug_info' "$OUT/check.out"; check dbg_plain_info 0 $?
if grep '\.debug_info' "$OUT/check.out" | grep -q ' C '; then check dbg_plain_uncompressed 0 1; else check dbg_plain_uncompressed 0 0; fi
readelf --debug-dump=info "$OUT/dbg" > "$OUT/dbg.info"
grep -q 'DW_AT_name.*dbg_add' "$OUT/dbg.info"; check dbg_plain_dwarf 0 $?
for algo in zlib zstd; do
    if [ "$algo" = zlib ]; then magic=01000000; else magic=02000000; fi
    "$TLD" -pie --compress-debug-sections=$algo --dynamic-linker "$DL" -o "$OUT/dbg_$algo" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
    check "dbg_${algo}_run" "$("$OUT/dbg_$algo")" "dbg 5"
    readelf -SW "$OUT/dbg_$algo" > "$OUT/check.out"
    if grep '\.debug_info' "$OUT/check.out" | grep -q ' C '; then check "dbg_${algo}_compressed" 0 0; else check "dbg_${algo}_compressed" 0 1; fi
    info_off=$(grep '\.debug_info' "$OUT/check.out" | awk '{print $5}')
    magic_got=$(dd if="$OUT/dbg_$algo" bs=1 skip=$((16#$info_off)) count=4 2>/dev/null | od -An -tx1 | tr -d ' \n')
    check "dbg_${algo}_chdr" "$magic" "$magic_got"
    readelf --debug-dump=info "$OUT/dbg_$algo" > "$OUT/dbg.info"
    grep -q 'DW_AT_name.*dbg_add' "$OUT/dbg.info"; check "dbg_${algo}_dwarf" 0 $?
done
"$TLD" -pie -z compress-debug-sections=zlib --dynamic-linker "$DL" -o "$OUT/dbg_z" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
check dbg_z_flag_run "$("$OUT/dbg_z")" "dbg 5"
readelf -SW "$OUT/dbg_z" > "$OUT/check.out"
if grep '\.debug_info' "$OUT/check.out" | grep -q ' C '; then check dbg_z_flag_compressed 0 0; else check dbg_z_flag_compressed 0 1; fi
"$TLD" -pie --compress-debug-sections=zlib --compress-debug-sections=none --dynamic-linker "$DL" -o "$OUT/dbg_none" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
readelf -SW "$OUT/dbg_none" > "$OUT/check.out"
if grep '\.debug_info' "$OUT/check.out" | grep -q ' C '; then check dbg_none_uncompressed 0 1; else check dbg_none_uncompressed 0 0; fi
"$TLD" -pie -S --dynamic-linker "$DL" -o "$OUT/dbg_S" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
check dbg_S_run "$("$OUT/dbg_S")" "dbg 5"
readelf -SW "$OUT/dbg_S" > "$OUT/check.out"
if grep -qE ' \.(debug|zdebug)' "$OUT/check.out"; then check dbg_S_no_debug 0 1; else check dbg_S_no_debug 0 0; fi
grep -q '\.symtab' "$OUT/check.out"; check dbg_S_symtab 0 $?
"$TLD" -pie --strip-all --dynamic-linker "$DL" -o "$OUT/dbg_s" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
check dbg_s_run "$("$OUT/dbg_s")" "dbg 5"
readelf -SW "$OUT/dbg_s" > "$OUT/check.out"
if grep -qE ' \.(debug|zdebug|symtab)' "$OUT/check.out"; then check dbg_s_stripped 0 1; else check dbg_s_stripped 0 0; fi
"$TLD" -pie --strip-sections --dynamic-linker "$DL" -o "$OUT/dbg_nosec" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
check dbg_nosec_run "$("$OUT/dbg_nosec")" "dbg 5"
python3 - "$OUT/dbg_nosec" <<'PYEOF'
import struct, sys
d = open(sys.argv[1], 'rb').read(64)
shoff = struct.unpack_from('<Q', d, 0x28)[0]
shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 0x3a)
assert shoff == 0 and shnum == 0 and shstrndx == 0, (shoff, shnum, shstrndx)
PYEOF
check dbg_nosec_header 0 $?
python3 - "$OUT/dbg_nosec" <<'PYEOF'
import struct, sys
d = open(sys.argv[1], 'rb').read()
phoff = struct.unpack_from('<Q', d, 0x20)[0]
phentsize, phnum = struct.unpack_from('<HH', d, 0x36)
end = 0
for i in range(phnum):
    off = phoff + i * phentsize
    p_type = struct.unpack_from('<I', d, off)[0]
    p_offset, _, _, p_filesz, _ = struct.unpack_from('<QQQQQ', d, off + 8)
    if p_type == 1:
        end = max(end, p_offset + p_filesz)
assert len(d) <= (end + 7) & ~7, (len(d), end)
PYEOF
check dbg_nosec_no_debug_payload 0 $?

# 38. --emit-relocs keeps input relocations in .rela.<section>, retargeted
"$GCC" -c -fPIE -O1 tests/progs/hello.c -o "$OUT/er_hello.o"
"$TLD" -pie --emit-relocs --dynamic-linker "$DL" -o "$OUT/er_hello" "${CRT_PIE[@]}" "$OUT/er_hello.o" -lc "${CRT_PIE_END[@]}"
check emit_relocs_run "$("$OUT/er_hello")" "hello from tld"
readelf -SW "$OUT/er_hello" > "$OUT/check.out"
grep -qE '\.rela\.text[[:space:]]+RELA' "$OUT/check.out"
check emit_relocs_section 0 $?
readelf -rW "$OUT/er_hello" > "$OUT/check.out"
grep -q 'R_X86_64_.* main ' "$OUT/check.out"
check emit_relocs_target 0 $?
"$GCC" -c -fPIE -O1 tests/progs/hello.c -o "$OUT/er_hello2.o"
"$TLD" -pie -q --dynamic-linker "$DL" -o "$OUT/er_hello_q" "${CRT_PIE[@]}" "$OUT/er_hello2.o" -lc "${CRT_PIE_END[@]}"
readelf -SW "$OUT/er_hello_q" > "$OUT/check.out"
grep -qE '\.rela\.text[[:space:]]+RELA' "$OUT/check.out"
check emit_relocs_short_q 0 $?


# 37. section header control: -z nosectionheader strips the table, still runnable
"$TLD" -pie -z nosectionheader --dynamic-linker "$DL" -o "$OUT/hello_nosec" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check nosectionheader_run "$("$OUT/hello_nosec")" "hello from tld"
python3 - "$OUT/hello_nosec" <<'PYEOF'
import struct, sys
d = open(sys.argv[1], 'rb').read(64)
shoff = struct.unpack_from('<Q', d, 0x28)[0]
shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 0x3a)
assert shoff == 0, shoff
assert shnum == 0, shnum
assert shstrndx == 0, shstrndx
assert shentsize == 64, shentsize
PYEOF
check nosectionheader_header 0 $?
[[ "$(stat -c %s "$OUT/hello_nosec")" -lt "$(stat -c %s "$OUT/hello")" ]]
check nosectionheader_smaller 0 $?
"$TLD" -pie -z sectionheader --dynamic-linker "$DL" -o "$OUT/hello_sec" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}"
check sectionheader_run "$("$OUT/hello_sec")" "hello from tld"
readelf -SW "$OUT/hello_sec" > "$OUT/check.out"; grep -q '\.text' "$OUT/check.out"
check sectionheader_present 0 $?

# 38. -z keep-text-section-prefix keeps .text.* output sections separate
cat > "$OUT/ktsp.c" <<'CEOF'
int helper_a(void) { return 3; }
int helper_b(void) { return 4; }
int main(void) { return (helper_a() + helper_b() == 7) ? 0 : 1; }
CEOF
"$GCC" -c -fPIE -O1 -ffunction-sections "$OUT/ktsp.c" -o "$OUT/ktsp.o"
"$TLD" -pie -z keep-text-section-prefix --dynamic-linker "$DL" -o "$OUT/ktsp" "${CRT_PIE[@]}" "$OUT/ktsp.o" -lc "${CRT_PIE_END[@]}"
"$OUT/ktsp"; check keep_text_prefix_run 0 $?
readelf -SW "$OUT/ktsp" > "$OUT/check.out"
grep -qE '\.text\.helper_a[[:space:]]+PROGBITS' "$OUT/check.out"
check keep_text_prefix_helper_a 0 $?
grep -qE '\.text\.main[[:space:]]+PROGBITS' "$OUT/check.out"
check keep_text_prefix_main 0 $?
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/ktsp_merged" "${CRT_PIE[@]}" "$OUT/ktsp.o" -lc "${CRT_PIE_END[@]}"
"$OUT/ktsp_merged"; check keep_text_merged_run 0 $?
readelf -SW "$OUT/ktsp_merged" > "$OUT/check.out"
if grep -qE '\.text\.helper_a[[:space:]]+PROGBITS' "$OUT/check.out"; then check keep_text_merged_no_split 0 1; else check keep_text_merged_no_split 0 0; fi
"$TLD" -pie -z keep-text-section-prefix -z nokeep-text-section-prefix --dynamic-linker "$DL" -o "$OUT/ktsp_off" "${CRT_PIE[@]}" "$OUT/ktsp.o" -lc "${CRT_PIE_END[@]}"
readelf -SW "$OUT/ktsp_off" > "$OUT/check.out"
if grep -qE '\.text\.helper_a[[:space:]]+PROGBITS' "$OUT/check.out"; then check keep_text_prefix_off 0 1; else check keep_text_prefix_off 0 0; fi

# 37. --zero-to-bss converts an all-zero data section into BSS
cat > "$OUT/ztb.c" <<'CEOF'
#include <stdio.h>
__attribute__((section(".sectzero"))) int ztb_vec[4096];
int ztb_seed = 5;
int main(void) {
    ztb_vec[7] = 3;
    printf("ztb %d %d\n", ztb_seed, ztb_vec[7]);
    return 0;
}
CEOF
"$GCC" -c -fPIE -O1 "$OUT/ztb.c" -o "$OUT/ztb.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/ztb_plain" "${CRT_PIE[@]}" "$OUT/ztb.o" -lc "${CRT_PIE_END[@]}"
check zero_to_bss_plain "$("$OUT/ztb_plain")" "ztb 5 3"
"$TLD" -pie --zero-to-bss --dynamic-linker "$DL" -o "$OUT/ztb_bss" "${CRT_PIE[@]}" "$OUT/ztb.o" -lc "${CRT_PIE_END[@]}"
check zero_to_bss_run "$("$OUT/ztb_bss")" "ztb 5 3"
s_plain=$(stat -c %s "$OUT/ztb_plain"); s_bss=$(stat -c %s "$OUT/ztb_bss")
[[ $((s_plain - s_bss)) -ge 8192 ]]
check zero_to_bss_size 0 $?
# 39. --separate-debug-file moves .debug_* into a .dbg file with .gnu_debuglink
"$TLD" -pie --separate-debug-file --dynamic-linker "$DL" -o "$OUT/dbg_sep" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
check dbg_sep_run "$("$OUT/dbg_sep")" "dbg 5"
readelf -SW "$OUT/dbg_sep" > "$OUT/check.out"
if grep -q '\.debug_info' "$OUT/check.out"; then check dbg_sep_no_debug 0 1; else check dbg_sep_no_debug 0 0; fi
grep -q '\.gnu_debuglink' "$OUT/check.out"; check dbg_sep_debuglink 0 $?
test -f "$OUT/dbg_sep.dbg"; check dbg_sep_file 0 $?
readelf -SW "$OUT/dbg_sep.dbg" > "$OUT/check.out"
grep -q '\.debug_info' "$OUT/check.out"; check dbg_sep_file_debug 0 $?
grep -q '\.symtab' "$OUT/check.out"; check dbg_sep_file_symtab 0 $?
readelf --debug-dump=info "$OUT/dbg_sep.dbg" > "$OUT/dbg.info"
grep -q 'DW_AT_name.*dbg_add' "$OUT/dbg.info"; check dbg_sep_dwarf 0 $?
"$TLD" -pie --separate-debug-file="$OUT/custom.dbg" --no-detach --compress-debug-sections=zlib --dynamic-linker "$DL" -o "$OUT/dbg_sep2" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
check dbg_sep2_run "$("$OUT/dbg_sep2")" "dbg 5"
test -f "$OUT/custom.dbg"; check dbg_sep_custom_file 0 $?
readelf -SW "$OUT/custom.dbg" > "$OUT/check.out"
if grep '\.debug_info' "$OUT/check.out" | grep -q ' C '; then check dbg_sep2_compressed 0 0; else check dbg_sep2_compressed 0 1; fi
python3 - "$OUT/dbg_sep2" "$OUT/custom.dbg" <<'PY'
import struct, sys, zlib
binpath, dbgpath = sys.argv[1], sys.argv[2]
data = open(binpath, 'rb').read()
import subprocess, re
out = subprocess.check_output(['readelf', '-SW', binpath], text=True)
m = [l for l in out.splitlines() if '.gnu_debuglink' in l][0]
mm = re.search(r'\.gnu_debuglink\s+PROGBITS\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)', m)
off = int(mm.group(1), 16); size = int(mm.group(2), 16)
sec = data[off:off+size]
dbg = open(dbgpath, 'rb').read()
name = b'custom.dbg'
pad = (4 - (len(name) + 1) % 4) % 4
want = name + b'\0' + b'\0' * pad + struct.pack('<I', zlib.crc32(dbg) & 0xffffffff)
assert sec == want, (sec.hex(), want.hex())
print('ok')
PY
check dbg_sep_debuglink_crc 0 $?
"$TLD" -pie --separate-debug-file --no-separate-debug-file --dynamic-linker "$DL" -o "$OUT/dbg_embed" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
readelf -SW "$OUT/dbg_embed" > "$OUT/check.out"
grep -q '\.debug_info' "$OUT/check.out"; check dbg_no_sep_embeds 0 $?
if grep -q '\.gnu_debuglink' "$OUT/check.out"; then check dbg_no_sep_no_link 0 1; else check dbg_no_sep_no_link 0 0; fi
"$TLD" -pie --detach --separate-debug-file="$OUT/detached.dbg" --dynamic-linker "$DL" -o "$OUT/dbg_det" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
check dbg_detach_run "$("$OUT/dbg_det")" "dbg 5"
test -f "$OUT/detached.dbg"; check dbg_detach_file 0 $?

# 46. an archive rescan must pull a member whose weak reference was strengthened
#     by a member pulled later in the same pass (shadow entry updated in place)
cat > "$OUT/arch_str_w.c" <<'CEOF'
int w(void) { return 1; }
CEOF
cat > "$OUT/arch_str_a.c" <<'CEOF'
extern int w(void) __attribute__((weak));
int a(void) { return w ? w() : 0; }
CEOF
cat > "$OUT/arch_str_b.c" <<'CEOF'
int w(void);
int b(void) { return w(); }
CEOF
cat > "$OUT/arch_str_root.c" <<'CEOF'
int a(void);
int b(void);
int root(void) { return a() + b(); }
CEOF
for f in w a b root; do
    "$GCC" -c -fno-asynchronous-unwind-tables -o "$OUT/arch_str_$f.o" "$OUT/arch_str_$f.c"
done
ar rcs "$OUT/libarch_str.a" "$OUT/arch_str_w.o" "$OUT/arch_str_a.o" \
    "$OUT/arch_str_b.o" "$OUT/arch_str_root.o"
"$TLD" -r -u root "$OUT/libarch_str.a" -o "$OUT/arch_str.o"
nm "$OUT/arch_str.o" > "$OUT/arch_str.nm"
grep -q ' T w$' "$OUT/arch_str.nm"; check archive_strengthened_weak_pull 0 $?

# 47. a repeated common definition must leave the shadow entry common so the
#     member holding the real definition is still pulled
cat > "$OUT/arch_com_a.c" <<'CEOF'
int x;
int a(void) { return x; }
CEOF
cat > "$OUT/arch_com_b.c" <<'CEOF'
int x;
int b(void) { return x; }
CEOF
cat > "$OUT/arch_com_c.c" <<'CEOF'
int x = 42;
CEOF
cat > "$OUT/arch_com_main.c" <<'CEOF'
#include <stdio.h>
int a(void);
int b(void);
int main(void) { printf("com %d\n", a() + b()); return 0; }
CEOF
for f in a b; do
    "$GCC" -c -fcommon -fno-asynchronous-unwind-tables -o "$OUT/arch_com_$f.o" "$OUT/arch_com_$f.c"
done
"$GCC" -c -fno-asynchronous-unwind-tables -o "$OUT/arch_com_c.o" "$OUT/arch_com_c.c"
"$GCC" -c -fno-asynchronous-unwind-tables -o "$OUT/arch_com_main.o" "$OUT/arch_com_main.c"
ar rcs "$OUT/libarch_com.a" "$OUT/arch_com_a.o" "$OUT/arch_com_b.o" "$OUT/arch_com_c.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/arch_com" "${CRT_PIE[@]}" "$OUT/arch_com_main.o" \
    "$OUT/libarch_com.a" -lc "${CRT_PIE_END[@]}"
check archive_common_real_definition "$("$OUT/arch_com")" "com 84"

echo "$pass passed, $fail failed"
# 40. --compact-debug deduplicates .debug_str and --gdb-index builds .gdb_index
cat > "$OUT/dbg_second.c" <<'CEOF'
int dbg_second(int alpha, int beta) { return alpha - beta; }
CEOF
for dw in 4 5; do
    "$GCC" -g -gdwarf-$dw -gz=none -ffunction-sections -c "$OUT/dbg.c" -o "$OUT/dbg_a$dw.o"
    "$GCC" -g -gdwarf-$dw -gz=none -ffunction-sections -c "$OUT/dbg_second.c" -o "$OUT/dbg_b$dw.o"
    # Drop SHF_MERGE on .debug_str so the duplicate strings reach the linker;
    # the SHF_MERGE pass already deduplicates mergeable .debug_str on its own.
    objcopy --set-section-flags .debug_str=readonly "$OUT/dbg_a$dw.o" "$OUT/dbg_a$dw.o"
    objcopy --set-section-flags .debug_str=readonly "$OUT/dbg_b$dw.o" "$OUT/dbg_b$dw.o"
    "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/dbg_plain$dw" "${CRT_PIE[@]}" "$OUT/dbg_a$dw.o" "$OUT/dbg_b$dw.o" -lc "${CRT_PIE_END[@]}"
    "$TLD" -pie --compact-debug --dynamic-linker "$DL" -o "$OUT/dbg_cmp$dw" "${CRT_PIE[@]}" "$OUT/dbg_a$dw.o" "$OUT/dbg_b$dw.o" -lc "${CRT_PIE_END[@]}"
    check "dbg_cmp${dw}_run" "$("$OUT/dbg_cmp$dw")" "dbg 5"
    plain_str=$(readelf -SW "$OUT/dbg_plain$dw" | awk '/\.debug_str /{print $6}')
    cmp_str=$(readelf -SW "$OUT/dbg_cmp$dw" | awk '/\.debug_str /{print $6}')
    if [ $((16#$cmp_str)) -lt $((16#$plain_str)) ]; then check "dbg_cmp${dw}_smaller" 0 0; else check "dbg_cmp${dw}_smaller" 0 1; fi
    readelf --debug-dump=info "$OUT/dbg_cmp$dw" > "$OUT/dbg.info"
    grep -q 'DW_AT_name.*dbg_add' "$OUT/dbg.info"; check "dbg_cmp${dw}_add" 0 $?
    grep -q 'DW_AT_name.*dbg_second' "$OUT/dbg.info"; check "dbg_cmp${dw}_second" 0 $?
    "$TLD" -pie --gdb-index --dynamic-linker "$DL" -o "$OUT/dbg_idx$dw" "${CRT_PIE[@]}" "$OUT/dbg_a$dw.o" "$OUT/dbg_b$dw.o" -lc "${CRT_PIE_END[@]}"
    check "dbg_idx${dw}_run" "$("$OUT/dbg_idx$dw")" "dbg 5"
    readelf -SW "$OUT/dbg_idx$dw" > "$OUT/check.out"
    grep -q '\.gdb_index' "$OUT/check.out"; check "dbg_idx${dw}_section" 0 $?
    readelf --debug-dump=info --debug-dump=gdb_index "$OUT/dbg_idx$dw" > "$OUT/dbg_idx.info"
    grep -q 'dbg_add: 0' "$OUT/dbg_idx.info"; check "dbg_idx${dw}_add" 0 $?
    grep -q 'dbg_second: 1' "$OUT/dbg_idx.info"; check "dbg_idx${dw}_second" 0 $?
done
# 41. --gdb-index follows --separate-debug-file and survives --compact-debug with compression
"$TLD" -pie --separate-debug-file --no-detach --compact-debug --gdb-index \
    --compress-debug-sections=zlib --dynamic-linker "$DL" -o "$OUT/dbg_sepidx" \
    "${CRT_PIE[@]}" "$OUT/dbg_a5.o" "$OUT/dbg_b5.o" -lc "${CRT_PIE_END[@]}"
check dbg_sepidx_run "$("$OUT/dbg_sepidx")" "dbg 5"
readelf -SW "$OUT/dbg_sepidx" > "$OUT/check.out"
if grep -q '\.gdb_index' "$OUT/check.out"; then check dbg_sepidx_main_clean 0 1; else check dbg_sepidx_main_clean 0 0; fi
grep -q '\.gnu_debuglink' "$OUT/check.out"; check dbg_sepidx_debuglink 0 $?
readelf -SW "$OUT/dbg_sepidx.dbg" > "$OUT/check.out"
grep -q '\.gdb_index' "$OUT/check.out"; check dbg_sepidx_in_dbg 0 $?
readelf --debug-dump=info --debug-dump=gdb_index "$OUT/dbg_sepidx.dbg" > "$OUT/dbg_idx.dbg"
grep -q 'dbg_add: 0' "$OUT/dbg_idx.dbg"; check dbg_sepidx_add 0 $?
grep -q 'DW_AT_name.*dbg_second' "$OUT/dbg_idx.dbg"; check dbg_sepidx_second 0 $?
# 41b. --separate-debug-file .dbg section headers stay inside .shstrtab and are stable
"$TLD" -pie --separate-debug-file --no-detach --dynamic-linker "$DL" \
    -o "$OUT/dbg_hdr1" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
"$TLD" -pie --separate-debug-file --no-detach --dynamic-linker "$DL" \
    -o "$OUT/dbg_hdr2" "${CRT_PIE[@]}" "$OUT/dbg.o" -lc "${CRT_PIE_END[@]}"
hdr_rc=0; python3 - "$OUT/dbg_hdr1.dbg" "$OUT/dbg_hdr2.dbg" <<'PY' || hdr_rc=$?
import struct, sys
def load(path):
    d = open(path, 'rb').read()
    e = struct.unpack_from('<16sHHIQQQIHHHHHH', d, 0)
    shoff, shentsize, shnum, shstrndx = e[6], e[11], e[12], e[13]
    assert shentsize == 64, 'bad e_shentsize'
    assert shoff + shnum * shentsize <= len(d), 'header table runs past end of file'
    sh = [struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shentsize) for i in range(shnum)]
    assert 0 < shstrndx < shnum, 'e_shstrndx out of range'
    st = sh[shstrndx]
    assert st[1] == 3 and st[4] + st[5] <= len(d), '.shstrtab header invalid'
    strtab = d[st[4]:st[4] + st[5]]
    names = {}
    for i, s in enumerate(sh):
        if i == 0:
            continue
        no = s[0]
        assert no < len(strtab), f'sh_name {no} of section {i} past .shstrtab ({len(strtab)} bytes)'
        end = strtab.find(b'\0', no)
        assert end >= 0, f'section {i} name is not terminated'
        names[strtab[no:end].decode('latin1')] = (i, s)
    return d, names
da, na = load(sys.argv[1])
db, nb = load(sys.argv[2])
assert da == db, 'two identical links wrote different .dbg bytes'
for want in ('.debug_info', '.debug_line', '.symtab', '.strtab'):
    assert want in na and want in nb, f'missing {want} in .dbg'
st_i, st = na['.strtab']
sy_i, sy = na['.symtab']
assert st[1] == 3 and sy[1] == 2, 'wrong types for .strtab/.symtab'
assert sy[6] == st_i, '.symtab sh_link does not name .strtab'
print('ok')
PY
check dbg_sep_hdr_table 0 $hdr_rc

# 39. section ordering: --sort-section, --reverse-sections, --shuffle-sections
cat > "$OUT/order.c" <<'CEOF'
int ord_z __attribute__((section(".data.zsec"))) = 1;
int ord_a __attribute__((section(".data.asec"))) = 2;
int ord_m __attribute__((section(".data.msec"), aligned(16))) = 3;
int main(void) { return (ord_z + ord_a + ord_m == 6) ? 0 : 1; }
CEOF
"$GCC" -c -fPIE -O1 "$OUT/order.c" -o "$OUT/order.o"
link_order() { # $1 = output, rest = flags
    local out="$1"; shift
    "$TLD" -pie --dynamic-linker "$DL" "$@" -o "$OUT/$out" "${CRT_PIE[@]}" "$OUT/order.o" -lc "${CRT_PIE_END[@]}"
}
link_order order_default
"$OUT/order_default"; check sort_default_run 0 $?
z=$(symval "$OUT/order_default" ord_z); a=$(symval "$OUT/order_default" ord_a); m=$(symval "$OUT/order_default" ord_m)
if (( 0x$m < 0x$a && 0x$a < 0x$z )); then check sort_default_order 0 0; else check sort_default_order 0 1; fi
link_order order_name --sort-section=name
"$OUT/order_name"; check sort_name_run 0 $?
z=$(symval "$OUT/order_name" ord_z); a=$(symval "$OUT/order_name" ord_a); m=$(symval "$OUT/order_name" ord_m)
if (( 0x$a < 0x$m && 0x$m < 0x$z )); then check sort_name_order 0 0; else check sort_name_order 0 1; fi
link_order order_align --sort-section alignment
z=$(symval "$OUT/order_align" ord_z); a=$(symval "$OUT/order_align" ord_a); m=$(symval "$OUT/order_align" ord_m)
if (( 0x$m < 0x$a && 0x$a < 0x$z )); then check sort_align_order 0 0; else check sort_align_order 0 1; fi
link_order order_rev --reverse-sections
"$OUT/order_rev"; check reverse_run 0 $?
z=$(symval "$OUT/order_rev" ord_z); a=$(symval "$OUT/order_rev" ord_a); m=$(symval "$OUT/order_rev" ord_m)
if (( 0x$z < 0x$a && 0x$a < 0x$m )); then check reverse_order 0 0; else check reverse_order 0 1; fi
link_order order_shuf1 --shuffle-sections=12345
link_order order_shuf1b --shuffle-sections=12345
"$OUT/order_shuf1"; check shuffle_run 0 $?
order_key() {
    local f="$1"
    readelf -sW "$f" | awk '$8=="ord_z"{z=$2} $8=="ord_a"{a=$2} $8=="ord_m"{m=$2} END{print z a m}'
}
k1=$(order_key "$OUT/order_shuf1")
k2=$(order_key "$OUT/order_shuf1b")
if [[ "$k1" == "$k2" ]]; then check shuffle_deterministic 0 0; else check shuffle_deterministic 0 1; fi
seen_diff=0
for seed in $(seq 1 64); do
    link_order "order_shuf_$seed" --shuffle-sections=$seed
    k=$(order_key "$OUT/order_shuf_$seed")
    if [[ "$k" != "$k1" ]]; then seen_diff=1; break; fi
done
check shuffle_changes_order 1 $seen_diff

# 40. --sort-common / --no-sort-common
cat > "$OUT/common.c" <<'CEOF'
int common_first;
int common_big __attribute__((aligned(16)));
int main(void) { common_first = 1; common_big = 2; return (common_first + common_big == 3) ? 0 : 1; }
CEOF
"$GCC" -c -fPIE -O1 -fcommon "$OUT/common.c" -o "$OUT/common.o"
"$TLD" -pie --sort-common --dynamic-linker "$DL" -o "$OUT/common_sorted" "${CRT_PIE[@]}" "$OUT/common.o" -lc "${CRT_PIE_END[@]}"
"$OUT/common_sorted"; check sort_common_run 0 $?
f1=$(symval "$OUT/common_sorted" common_first); b1=$(symval "$OUT/common_sorted" common_big)
if (( 0x$b1 < 0x$f1 )); then check sort_common_order 0 0; else check sort_common_order 0 1; fi
"$TLD" -pie --no-sort-common --dynamic-linker "$DL" -o "$OUT/common_unsorted" "${CRT_PIE[@]}" "$OUT/common.o" -lc "${CRT_PIE_END[@]}"
"$OUT/common_unsorted"; check no_sort_common_run 0 $?
f2=$(symval "$OUT/common_unsorted" common_first); b2=$(symval "$OUT/common_unsorted" common_big)
if [[ -n "$f2" && -n "$b2" ]]; then check no_sort_common_symbols 0 0; else check no_sort_common_symbols 0 1; fi

# 41b. SHT_CREL compact relocations are decoded for GC, relocation and ICF
if [[ -n "${CLANG:-}" ]]; then
    cat > "$OUT/crel_main.c" <<'CEOF'
#include <stdio.h>
extern int crel_value(void);
int main(void) { printf("crel %d\n", crel_value()); return 0; }
CEOF
    cat > "$OUT/crel_lib.c" <<'CEOF'
int crel_value(void) { return 42; }
CEOF
    if "$CLANG" -c -fPIE -O1 -ffunction-sections -fdata-sections \
        -Wa,--allow-experimental-crel,--crel "$OUT/crel_main.c" -o "$OUT/crel_main.o" 2>/dev/null \
       && "$CLANG" -c -fPIE -O1 -ffunction-sections -fdata-sections \
        -Wa,--allow-experimental-crel,--crel "$OUT/crel_lib.c" -o "$OUT/crel_lib.o" 2>/dev/null; then
        "$TLD" -pie --dynamic-linker "$DL" --gc-sections --icf=all \
            -o "$OUT/crel" "${CRT_PIE[@]}" "$OUT/crel_main.o" "$OUT/crel_lib.o" -lc "${CRT_PIE_END[@]}"
        check crel_run "$("$OUT/crel")" "crel 42"
    fi
fi

# 41c. imports from versioned DSOs get .gnu.version_r requirements
cat > "$OUT/verneed.c" <<'CEOF'
#include <pthread.h>
int main(void) {
    pthread_condattr_t a;
    if (pthread_condattr_init(&a)) return 1;
    if (pthread_condattr_setclock(&a, CLOCK_MONOTONIC)) return 2;
    pthread_cond_t c;
    return pthread_cond_init(&c, &a);
}
CEOF
"$GCC" -c -fPIE -O1 "$OUT/verneed.c" -o "$OUT/verneed.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/verneed" "${CRT_PIE[@]}" "$OUT/verneed.o" -lc "${CRT_PIE_END[@]}"
"$OUT/verneed"; check version_need_runtime 0 $?
readelf -V "$OUT/verneed" > "$OUT/check.out"
grep -q 'Version needs section' "$OUT/check.out"
check version_need_table 0 $?

# 42. TLD_PROFILE=1 reports the canonical phase timers
env -u TLD_PROFILE "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/prof_off" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/prof_off.err"
if grep -q '^tld-phase ' "$OUT/prof_off.err"; then check profile_off_silent 0 1; else check profile_off_silent 0 0; fi
TLD_PROFILE=1 "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/prof_on" "${CRT_PIE[@]}" "$OUT/hello.o" -lc "${CRT_PIE_END[@]}" 2> "$OUT/prof_on.err"
prof_phases=$(awk '/^tld-phase /{printf "%s ", $2}' "$OUT/prof_on.err")
check profile_phases "$prof_phases" "map parse resolve gc merge reloc write close committed "
if grep -qE '^tld-phase committed +[0-9]+\.[0-9]{3} ms +flt [0-9]+$' "$OUT/prof_on.err"; then
    check profile_committed_line 0 0
else
    check profile_committed_line 0 1
fi
check profile_on_runs "$("$OUT/prof_on")" "hello from tld"
TLD_PROFILE=1 "$TLD" -r -o "$OUT/prof_r.o" "$OUT/reloc_a.o" "$OUT/reloc_b.o" 2> "$OUT/prof_r.err"
prof_r_phases=$(awk '/^tld-phase /{printf "%s ", $2}' "$OUT/prof_r.err")
check profile_relocatable_phases "$prof_r_phases" "map parse resolve gc merge reloc write close committed "

# mold benchmark guard (opt-in: needs the external mold bench suite and mold;
# TLD_BENCH_WORKLOAD selects the workload, default firefox-release)
if [[ "${TLD_BENCH_GUARD:-0}" = "1" ]]; then
    if python3 tests/bench_guard.py "$TLD"; then pass=$((pass+1)); else fail=$((fail+1)); fi
fi

# 42. duplicate input paths: an archive or DSO listed twice is mapped once and
# every occurrence still links the same way
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/arch_dup" "${CRT_PIE[@]}" "$OUT/arch_main.o" \
    --start-group "$OUT/libarch.a" "$OUT/libarch.a" --end-group -lc -lc "${CRT_PIE_END[@]}"
check duplicate_archive_run "$("$OUT/arch_dup")" "arch 42"
"$OUT/arch_dup"; check duplicate_archive_exit 0 $?
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/arch_dup2" "${CRT_PIE[@]}" "$OUT/arch_main.o" \
    "$OUT/libarch.a" "$OUT/libarch.a" -lc "${CRT_PIE_END[@]}"
check duplicate_archive_plain_run "$("$OUT/arch_dup2")" "arch 42"

# 43. a whole-archive batch larger than the initial symbol table grows up front
# instead of filling the table while its members register in parallel
mkdir -p "$OUT/symbatch"
for i in 1 2; do
    {
        for j in $(seq 1 5000); do
            echo "int symbatch_${i}_${j}(void) { return ${j}; }"
        done
    } > "$OUT/symbatch/m$i.c"
    "$GCC" -c -fPIE -O0 "$OUT/symbatch/m$i.c" -o "$OUT/symbatch/m$i.o"
done
cat > "$OUT/symbatch/main.c" <<'CEOF'
#include <stdio.h>
int symbatch_1_1(void);
int symbatch_2_5000(void);
int main(void) { printf("symbatch %d %d\n", symbatch_1_1(), symbatch_2_5000()); return 0; }
CEOF
"$GCC" -c -fPIE -O0 "$OUT/symbatch/main.c" -o "$OUT/symbatch/main.o"
ar rcs "$OUT/symbatch/libmany.a" "$OUT/symbatch/m1.o" "$OUT/symbatch/m2.o"
"$TLD" -pie --whole-archive "$OUT/symbatch/libmany.a" --no-whole-archive --dynamic-linker "$DL" \
    -o "$OUT/symbatch/prog" "${CRT_PIE[@]}" "$OUT/symbatch/main.o" -lc "${CRT_PIE_END[@]}"
check sym_batch_over_cap "$("$OUT/symbatch/prog")" "symbatch 1 5000"

# 44. an input section relocated by the fused copy+reloc pass, in an output
# section that also receives a generated image, is not overwritten by it
cat > "$OUT/gotin.S" <<'CEOF'
.globl _start
.text
_start: ret
.section .got,"aw",@progbits
.quad _start
.quad _start+1
CEOF
"$GCC" -c -o "$OUT/gotin.o" "$OUT/gotin.S"
"$TLD" --threads 1 -o "$OUT/gotin_t1" "$OUT/gotin.o"
"$TLD" --threads 4 -o "$OUT/gotin_t4" "$OUT/gotin.o"
if cmp -s "$OUT/gotin_t1" "$OUT/gotin_t4"; then check fused_got_threads 0 0; else check fused_got_threads 0 1; fi
cat > "$OUT/gotin_check.py" <<'CEOF'
import struct, sys
d = open(sys.argv[1], "rb").read()
shoff, = struct.unpack_from("<Q", d, 40)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 58)
shstr_off, shstr_size = struct.unpack_from("<QQ", d, shoff + shstrndx * shentsize + 24)
shstr = d[shstr_off:shstr_off + shstr_size]
for i in range(shnum):
    o = shoff + i * shentsize
    no, = struct.unpack_from("<I", d, o)
    nm = shstr[no:shstr.find(b"\0", no)]
    if nm == b".got":
        off, sz = struct.unpack_from("<QQ", d, o + 24)
        a, b = struct.unpack_from("<QQ", d, off)
        print(0 if a and b == a + 1 else 1)
        break
else:
    print(1)
CEOF
check fused_got_relocated 0 "$(python3 "$OUT/gotin_check.py" "$OUT/gotin_t1")"

# 45. a compressed (SHF_COMPRESSED) .symtab whose on-disk section size is
# larger than its decompressed size keeps its entry count from the decompressed
# size, not from the compressed sh_size
cat > "$OUT/csym.S" <<'CEOF'
.globl csym_a
.globl csym_b
.text
csym_a: mov $42, %eax; ret
csym_b: mov $7, %eax; ret
CEOF
cat > "$OUT/csym_main.c" <<'CEOF'
#include <stdio.h>
int csym_a(void);
int main(void) { printf("csym %d\n", csym_a()); return 0; }
CEOF
"$GCC" -c -fPIE -o "$OUT/csym.o" "$OUT/csym.S"
"$GCC" -c -fPIE -o "$OUT/csym_main.o" "$OUT/csym_main.c"
cat > "$OUT/csym_zip.py" <<'CEOF'
import struct, sys, zlib
d = bytearray(open(sys.argv[1], "rb").read())
shoff, = struct.unpack_from("<Q", d, 40)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 58)
def shdr(i):
    return struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize)
shstr = shdr(shstrndx)
shstrtab = bytes(d[shstr[4]:shstr[4] + shstr[5]])
def secname(i):
    no = shdr(i)[0]
    return shstrtab[no:shstrtab.find(b"\0", no)].decode()
sym_i = next(i for i in range(shnum) if secname(i) == ".symtab")
st = shdr(sym_i)
symtab = bytes(d[st[4]:st[4] + st[5]])
# stored (level 0) deflate: the on-disk section is longer than the table
payload = struct.pack("<IIQQ", 1, 0, len(symtab), st[8]) + zlib.compress(symtab, 0)
while len(d) % 8:
    d.append(0)
new_off = len(d)
d += payload
o = shoff + sym_i * shentsize
flags, = struct.unpack_from("<Q", d, o + 8)
struct.pack_into("<QQ", d, o + 24, new_off, len(payload))
struct.pack_into("<Q", d, o + 8, flags | 0x800)
assert len(payload) // st[9] * st[9] > len(symtab)
open(sys.argv[2], "wb").write(d)
CEOF
python3 "$OUT/csym_zip.py" "$OUT/csym.o" "$OUT/csym_z.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/csym_prog" "${CRT_PIE[@]}" \
    "$OUT/csym_main.o" "$OUT/csym_z.o" -lc "${CRT_PIE_END[@]}"
check compressed_symtab "csym 42" "$("$OUT/csym_prog")"

# 46. a freshly linked output runs at once through the mapped write path
cat > "$OUT/fresh.c" <<'CEOF'
int main(void) { return 0; }
CEOF
"$GCC" -c -fPIE -O1 "$OUT/fresh.c" -o "$OUT/fresh.o"
fresh_rc=0
for i in $(seq 1 20); do
    TLD_OUTBUF=mmap "$TLD" -pie --dynamic-linker "$DL" -o "$OUT/fresh" \
        "${CRT_PIE[@]}" "$OUT/fresh.o" -lc "${CRT_PIE_END[@]}"
    if ! "$OUT/fresh"; then fresh_rc=1; break; fi
done
check fresh_mapped_exec 0 $fresh_rc

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
