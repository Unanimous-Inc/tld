#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
TLD="$PWD/tld"
OUT="tests/out"
rm -rf "$OUT"; mkdir -p "$OUT"
GCC=$(command -v gcc)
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

# 12. in-process link API (tld_link_memory): two in-memory objects, run output
"$GCC" -c -O2 -fno-stack-protector tests/progs/mem_a.c -o "$OUT/mem_a.o"
"$GCC" -c -O2 -fno-stack-protector tests/progs/mem_b.c -o "$OUT/mem_b.o"
"$GCC" -O1 -pthread -Iinclude tests/mem_link_test.c $(ls src/*.c | grep -v '/main.c$') -o "$OUT/mem_link_test"
check mem_link "$("$OUT/mem_link_test" "$OUT/mem_a.o" "$OUT/mem_b.o")" "mem link ok"

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
