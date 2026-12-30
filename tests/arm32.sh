#!/usr/bin/env bash
# arm32 EABI (ELFCLASS32, EM_ARM) tests: fixtures assembled with clang
# --target=arm-linux-gnueabihf, linked by tld -m armelf_linux_eabi.
set -uo pipefail
cd "$(dirname "$0")/.."
TLD="${1:-$PWD/tld}"
OUT="${2:-tests/out}"
D="$OUT/arm32"
rm -rf "$D"; mkdir -p "$D"

CLANG=$(command -v clang || true)
if [ -z "$CLANG" ]; then echo "skip arm32: no clang"; exit 0; fi
cat > "$D/probe.s" <<'ASEOF'
.syntax unified
.arm
.text
.global probe
probe:
  bx lr
ASEOF
if ! "$CLANG" --target=arm-linux-gnueabihf -march=armv7-a -marm -c "$D/probe.s" -o "$D/probe.o" 2>/dev/null; then
    echo "skip arm32: clang cannot assemble arm-linux-gnueabihf"; exit 0
fi

pass=0; fail=0
check() {
    local name="$1" want="$2" got="$3"
    if [[ "$got" == "$want" ]]; then echo "ok   arm32_$name"; pass=$((pass+1));
    else echo "FAIL arm32_$name: want [$want] got [$got]"; fail=$((fail+1)); fi
}
check_has() {
    local name="$1" pat="$2" file="$3"
    if grep -qE -- "$pat" "$file"; then echo "ok   arm32_$name"; pass=$((pass+1));
    else echo "FAIL arm32_$name: '$pat' missing from $file"; fail=$((fail+1)); fi
}
CC_ARM="$CLANG --target=arm-linux-gnueabihf -march=armv7-a -marm"

# 1. static executable: MOVW/MOVT, CALL/BL, JUMP24/B, ABS32, .ARM.exidx PREL31
cat > "$D/start.s" <<'ASEOF'
.syntax unified
.arm
.eabi_attribute 28, 1
.text
.global _start
.type _start,%function
_start:
  movw r0, #:lower16:value
  movt r0, #:upper16:value
  bl helper
  b helper
  ldr r2, valueptr
  b .
.global helper
.type helper,%function
helper:
  bx lr
valueptr:
  .word value
.data
.global value
value: .word 0x12345678
ASEOF
cat > "$D/cfunc.c" <<'CEOF'
int cfunc(int x) { return x * 3 + 1; }
CEOF
$CC_ARM -c "$D/start.s" -o "$D/start.o"
$CC_ARM -fno-pic -O1 -c "$D/cfunc.c" -o "$D/cfunc.o"
"$TLD" -m armelf_linux_eabi -no-pie -o "$D/static" "$D/start.o" "$D/cfunc.o"
check static_link 0 $?
readelf -hW "$D/static" > "$D/check.out"
check_has static_class 'Class:[[:space:]]+ELF32' "$D/check.out"
check_has static_machine 'Machine:[[:space:]]+ARM' "$D/check.out"
check_has static_type 'Type:[[:space:]]+EXEC' "$D/check.out"
check_has static_flags 'Version5 EABI' "$D/check.out"
readelf -A "$D/static" > "$D/attrs.out" 2>"$D/attrs.err"
check attrs_readelf 0 $?
check_has attrs_cpu 'Tag_CPU_arch' "$D/attrs.out"
if python3 tests/check_arm32.py static "$D/static" "$(cat "$D/attrs.out")" > "$D/py.out" 2>&1; then
    check static_elf 0 0
else
    check static_elf 0 1; head -5 "$D/py.out"
fi

# 2. R_ARM_REL32
cat > "$D/def.s" <<'ASEOF'
.syntax unified
.arm
.text
.global remote_fn
.type remote_fn,%function
remote_fn:
  bx lr
ASEOF
cat > "$D/rel2.s" <<'ASEOF'
.syntax unified
.arm
.text
.global _start
.type _start,%function
_start:
  b .
  .word remote_fn - . - 8
ASEOF
$CC_ARM -c "$D/def.s" -o "$D/def.o"
$CC_ARM -c "$D/rel2.s" -o "$D/rel2.o"
"$TLD" -m armelf_linux_eabi -no-pie -o "$D/rel32" "$D/rel2.o" "$D/def.o"
if python3 tests/check_arm32.py rel32 "$D/rel32" > "$D/py.out" 2>&1; then
    check rel32 0 0
else
    check rel32 0 1; head -5 "$D/py.out"
fi

# 3. shared library + PIE consumer: PLT layout, JUMP_SLOT/GLOB_DAT/RELATIVE
cat > "$D/lib.s" <<'ASEOF'
.syntax unified
.arm
.text
.global foo
.type foo,%function
foo:
  mov r0, #42
  bx lr
.data
.global foo_data
foo_data: .word 7
ASEOF
cat > "$D/main.c" <<'CEOF'
extern int foo_data;
extern int foo(void);
static int local = 3;
int *local_ptr = &local;
int _start(void) { return foo() + foo_data + *local_ptr; }
CEOF
$CC_ARM -c "$D/lib.s" -o "$D/lib.o"
"$TLD" -m armelf_linux_eabi -shared -soname libfoo.so -o "$D/libfoo.so" "$D/lib.o"
check shared_link 0 $?
readelf -A "$D/libfoo.so" > "$D/attrs.out" 2>"$D/attrs.err"
check shared_attrs 0 $?
if python3 tests/check_arm32.py shared "$D/libfoo.so" "$(cat "$D/attrs.out")" > "$D/py.out" 2>&1; then
    check shared_elf 0 0
else
    check shared_elf 0 1; head -5 "$D/py.out"
fi
$CC_ARM -fPIC -O1 -c "$D/main.c" -o "$D/main.o"
"$TLD" -m armelf_linux_eabi -pie --dynamic-linker /lib/ld-linux-armhf.so.3 \
    -o "$D/pie" "$D/main.o" "$D/libfoo.so"
check pie_link 0 $?
readelf -hW "$D/pie" > "$D/check.out"
check_has pie_type 'Type:[[:space:]]+DYN' "$D/check.out"
check_has pie_machine 'Machine:[[:space:]]+ARM' "$D/check.out"
readelf -rW "$D/pie" > "$D/rel.out"
check_has pie_jumpslot 'R_ARM_JUMP_SLOT' "$D/rel.out"
check_has pie_globdat 'R_ARM_GLOB_DAT' "$D/rel.out"
check_has pie_relative 'R_ARM_RELATIVE' "$D/rel.out"
readelf -A "$D/pie" > "$D/attrs.out" 2>"$D/attrs.err"
check pie_attrs 0 $?
if python3 tests/check_arm32.py pie "$D/pie" "$(cat "$D/attrs.out")" > "$D/py.out" 2>&1; then
    check pie_elf 0 0
else
    check pie_elf 0 1; head -5 "$D/py.out"
fi

# 4. .ARM.attributes: hard-float vs soft-float must be refused
cat > "$D/soft.s" <<'ASEOF'
.syntax unified
.arm
.eabi_attribute 28, 0
.text
.global soft_fn
.type soft_fn,%function
soft_fn:
  bx lr
ASEOF
$CC_ARM -c "$D/soft.s" -o "$D/soft.o" 2>/dev/null
if [ -f "$D/soft.o" ]; then
    if "$TLD" -m armelf_linux_eabi -no-pie -o "$D/conflict" "$D/start.o" "$D/soft.o" \
        2>"$D/conflict.err"; then
        check attrs_conflict 1 0
    else
        if grep -qE "incompatible ARM" "$D/conflict.err"; then check attrs_conflict 1 1; else check attrs_conflict 1 0; fi
    fi
else
    echo "skip arm32 attrs_conflict: clang cannot build soft-float object"
fi

# 5. non-EABI object must be refused
python3 - "$D/start.o" "$D/bad_eabi.o" <<'PYEOF'
import sys, struct
d = bytearray(open(sys.argv[1], "rb").read())
struct.pack_into("<I", d, 36, 0)  # e_flags = 0 (old ABI)
open(sys.argv[2], "wb").write(d)
PYEOF
if "$TLD" -m armelf_linux_eabi -no-pie -o "$D/bad" "$D/bad_eabi.o" 2>"$D/bad.err"; then
    check eabi_required 1 0
else
    if grep -q "not ARM EABI" "$D/bad.err"; then check eabi_required 1 1; else check eabi_required 1 0; fi
fi

echo "arm32: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
