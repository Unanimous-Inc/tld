#!/usr/bin/env bash
# i386 (ELFCLASS32) output tests: -m elf_i386 fixtures built with gcc -m32.
set -uo pipefail
cd "$(dirname "$0")/.."
TLD="${1:-$PWD/tld}"
OUT="${2:-tests/out}"
D="$OUT/i386"
rm -rf "$D"; mkdir -p "$D"

GCC=$(command -v gcc || true)
if [ -z "$GCC" ]; then echo "skip i386: no gcc"; exit 0; fi
LIB32=""
for d in /usr/lib32 /lib32 /usr/lib/i386-linux-gnu /lib/i386-linux-gnu; do
    if [ -f "$d/Scrt1.o" ] && [ -f "$d/crt1.o" ]; then LIB32="$d"; break; fi
done
if [ -z "$LIB32" ]; then echo "skip i386: no 32-bit CRT"; exit 0; fi
if ! "$GCC" -m32 -x c - -o "$D/toolchain_probe" <<< 'int main(void){return 0;}' 2>/dev/null; then
    echo "skip i386: gcc -m32 cannot link"; exit 0
fi
GCC32=$("$GCC" -m32 -print-file-name=crtbeginS.o | xargs dirname)
DL=/lib/ld-linux.so.2
if [ ! -e "$DL" ]; then echo "skip i386: no $DL"; exit 0; fi

pass=0; fail=0
check() {
    local name="$1" want="$2" got="$3"
    if [[ "$got" == "$want" ]]; then echo "ok   i386_$name"; pass=$((pass+1));
    else echo "FAIL i386_$name: want [$want] got [$got]"; fail=$((fail+1)); fi
}
check_has() {
    local name="$1" pat="$2" file="$3"
    if grep -qE -- "$pat" "$file"; then echo "ok   i386_$name"; pass=$((pass+1));
    else echo "FAIL i386_$name: '$pat' missing from $file"; fail=$((fail+1)); fi
}

# 1. PIE executable, ELFCLASS32 headers, RELATIVE + JUMP_SLOT dynamic relocs
cat > "$D/hello.c" <<'CEOF'
#include <stdio.h>
int main(void) { printf("hello from tld32\n"); return 0; }
CEOF
"$GCC" -m32 -fPIE -fno-stack-protector -O2 -c "$D/hello.c" -o "$D/hello_pie.o"
"$TLD" -m elf_i386 -pie --dynamic-linker "$DL" -o "$D/hello_pie" \
    "$LIB32/Scrt1.o" "$LIB32/crti.o" "$GCC32/crtbeginS.o" "$D/hello_pie.o" -lc "$GCC32/crtendS.o" "$LIB32/crtn.o"
check pie_run "hello from tld32" "$("$D/hello_pie")"
readelf -hW "$D/hello_pie" > "$D/check.out"
check_has pie_class 'Class:[[:space:]]+ELF32' "$D/check.out"
check_has pie_machine 'Machine:[[:space:]]+Intel 80386' "$D/check.out"
check_has pie_ehsize 'Size of this header:[[:space:]]+52' "$D/check.out"
check_has pie_phentsize 'Size of program headers:[[:space:]]+32' "$D/check.out"
check_has pie_shentsize 'Size of section headers:[[:space:]]+40' "$D/check.out"
check_has pie_type 'Type:[[:space:]]+DYN' "$D/check.out"
readelf -rW "$D/hello_pie" > "$D/check.out"
check_has pie_relative 'R_386_RELATIVE' "$D/check.out"
check_has pie_jumpslot 'R_386_JUMP_SLOT' "$D/check.out"

# 2. non-PIE executable
"$GCC" -m32 -fno-pie -fno-stack-protector -O2 -c "$D/hello.c" -o "$D/hello_np.o"
"$TLD" -m elf_i386 -no-pie --dynamic-linker "$DL" -o "$D/hello_np" \
    "$LIB32/crt1.o" "$LIB32/crti.o" "$GCC32/crtbegin.o" "$D/hello_np.o" -lc "$GCC32/crtend.o" "$LIB32/crtn.o"
check nopie_run "hello from tld32" "$("$D/hello_np")"
readelf -hW "$D/hello_np" > "$D/check.out"
check_has nopie_type 'Type:[[:space:]]+EXEC' "$D/check.out"
check_has nopie_machine 'Machine:[[:space:]]+Intel 80386' "$D/check.out"
readelf -rW "$D/hello_np" > "$D/check.out"
check_has nopie_jumpslot 'R_386_JUMP_SLOT' "$D/check.out"

# 3. shared library, GOT32X / PLT32 consumer, GLOB_DAT
cat > "$D/foo.c" <<'CEOF'
int foo_data = 7;
int foo_add(int a, int b) { return a + b; }
CEOF
"$GCC" -m32 -fPIC -fno-stack-protector -O2 -c "$D/foo.c" -o "$D/foo.o"
"$TLD" -m elf_i386 -shared -soname libfoo.so -o "$D/libfoo.so" "$D/foo.o"
readelf -dW "$D/libfoo.so" > "$D/check.out"
check_has shared_soname 'libfoo.so' "$D/check.out"
cat > "$D/cons.c" <<'CEOF'
#include <stdio.h>
extern int foo_data;
int foo_add(int, int);
int main(void) { printf("cons %d %d\n", foo_data, foo_add(20, 22)); return 0; }
CEOF
"$GCC" -m32 -fPIE -fno-stack-protector -O2 -c "$D/cons.c" -o "$D/cons_pie.o"
"$TLD" -m elf_i386 -pie --dynamic-linker "$DL" -o "$D/cons_pie" \
    "$LIB32/Scrt1.o" "$LIB32/crti.o" "$GCC32/crtbeginS.o" "$D/cons_pie.o" -L"$D" -lfoo -lc "$GCC32/crtendS.o" "$LIB32/crtn.o"
check pie_consumer "cons 7 42" "$(LD_LIBRARY_PATH="$D" "$D/cons_pie")"
readelf -rW "$D/cons_pie" > "$D/check.out"
check_has pie_globdat 'R_386_GLOB_DAT' "$D/check.out"
check_has pie_consumer_jumpslot 'R_386_JUMP_SLOT' "$D/check.out"

# 4. non-PIE consumer: R_386_COPY for DSO data, R_386_JUMP_SLOT for calls
"$GCC" -m32 -fno-pie -fno-stack-protector -O2 -c "$D/cons.c" -o "$D/cons_np.o"
"$TLD" -m elf_i386 -no-pie --dynamic-linker "$DL" -o "$D/cons_np" \
    "$LIB32/crt1.o" "$LIB32/crti.o" "$GCC32/crtbegin.o" "$D/cons_np.o" -L"$D" -lfoo -lc "$GCC32/crtend.o" "$LIB32/crtn.o"
check nopie_consumer "cons 7 42" "$(LD_LIBRARY_PATH="$D" "$D/cons_np")"
readelf -rW "$D/cons_np" > "$D/check.out"
check_has nopie_copy 'R_386_COPY' "$D/check.out"
check_has nopie_consumer_jumpslot 'R_386_JUMP_SLOT' "$D/check.out"

# 5. freestanding static executable (non-PIE layout without dynamic linker)
cat > "$D/start32.s" <<'CEOF'
.globl _start
_start:
    movl $1, %eax
    xorl %ebx, %ebx
    int $0x80
CEOF
"$GCC" -m32 -c "$D/start32.s" -o "$D/start32.o"
"$TLD" -m elf_i386 -o "$D/start32" "$D/start32.o"
"$D/start32"; check static_exit 0 $?
readelf -lW "$D/start32" > "$D/check.out"
if grep -q INTERP "$D/check.out"; then
    check static_no_interp 0 1
else
    check static_no_interp 0 0
fi
readelf -hW "$D/start32" > "$D/check.out"
check_has static_class 'Class:[[:space:]]+ELF32' "$D/check.out"
check_has static_type 'Type:[[:space:]]+EXEC' "$D/check.out"

# 6. multi-object PIE with a function pointer in data (RELATIVE)
cat > "$D/ma.c" <<'CEOF'
extern int mb(int);
typedef int (*fn)(int);
fn table[2] = { mb, 0 };
int ma(int x) { return table[0](x) + 3; }
CEOF
cat > "$D/mb.c" <<'CEOF'
int mb(int x) { return x * 2; }
CEOF
cat > "$D/mmain.c" <<'CEOF'
#include <stdio.h>
int ma(int);
int main(void) { printf("multi %d\n", ma(21)); return 0; }
CEOF
for f in ma mb mmain; do
    "$GCC" -m32 -fPIE -fno-stack-protector -O2 -c "$D/$f.c" -o "$D/$f.o"
done
"$TLD" -m elf_i386 -pie --dynamic-linker "$DL" -o "$D/multi" \
    "$LIB32/Scrt1.o" "$LIB32/crti.o" "$GCC32/crtbeginS.o" "$D/mmain.o" "$D/ma.o" "$D/mb.o" -lc "$GCC32/crtendS.o" "$LIB32/crtn.o"
check multi "multi 45" "$("$D/multi")"
readelf -rW "$D/multi" > "$D/check.out"
check_has multi_relative 'R_386_RELATIVE' "$D/check.out"

# 7. relocation forms exercised by the fixture objects
for f in "$D/hello_pie.o" "$D/cons_pie.o" "$D/cons_np.o" "$D/foo.o"; do
    readelf -rW "$f" >> "$D/check.out.rel"
done
for t in R_386_GOT32X R_386_PC32 R_386_PLT32 R_386_GOTOFF R_386_GOTPC R_386_32; do
    check_has "fixture_$t" "$t" "$D/check.out.rel"
done

# 8. archive member pulled for an undefined symbol + stack protector helper
cat > "$D/arch_a.c" <<'CEOF'
int arch_value(void) { return 11; }
CEOF
cat > "$D/arch_main.c" <<'CEOF'
#include <stdio.h>
int arch_value(void);
int main(void) { printf("arch %d\n", arch_value()); return 0; }
CEOF
"$GCC" -m32 -fPIE -fno-stack-protector -O2 -c "$D/arch_a.c" -o "$D/arch_a.o"
"$GCC" -m32 -fPIE -fno-stack-protector -O2 -c "$D/arch_main.c" -o "$D/arch_main.o"
ar rcs "$D/libarch32.a" "$D/arch_a.o"
"$TLD" -m elf_i386 -pie --dynamic-linker "$DL" -o "$D/arch" \
    "$LIB32/Scrt1.o" "$LIB32/crti.o" "$GCC32/crtbeginS.o" "$D/arch_main.o" "$D/libarch32.a" -lc "$GCC32/crtendS.o" "$LIB32/crtn.o"
check archive "arch 11" "$("$D/arch")"

# 9. default stack protector pulls __stack_chk_fail_local from libc_nonshared.a
cat > "$D/sp.c" <<'CEOF'
#include <stdio.h>
int main(void) { char buf[32]; snprintf(buf, sizeof buf, "sp %d", 9); puts(buf); return 0; }
CEOF
"$GCC" -m32 -fPIE -O2 -c "$D/sp.c" -o "$D/sp.o"
"$TLD" -m elf_i386 -pie --dynamic-linker "$DL" -o "$D/sp" \
    "$LIB32/Scrt1.o" "$LIB32/crti.o" "$GCC32/crtbeginS.o" "$D/sp.o" -lc "$GCC32/crtendS.o" "$LIB32/crtn.o"
check stack_protector "sp 9" "$("$D/sp")"

echo "i386: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
