#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
TLD="$PWD/tld"
OUT="tests/out"
rm -rf "$OUT"; mkdir -p "$OUT"
GCC=$(command -v gcc)
GCCDIR=$("$GCC" -print-file-name=crtbeginS.o | xargs dirname)
GCCDIR_NP=$("$GCC" -print-file-name=crtbegin.o | xargs dirname)
CRT_PIE=(/usr/lib/Scrt1.o /usr/lib/crti.o "$GCCDIR/crtbeginS.o")
CRT_PIE_END=("$GCCDIR/crtendS.o" /usr/lib/crtn.o)
CRT_NOPIE=(/usr/lib/crt1.o /usr/lib/crti.o "$GCCDIR_NP/crtbegin.o")
CRT_NOPIE_END=("$GCCDIR_NP/crtend.o" /usr/lib/crtn.o)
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

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
