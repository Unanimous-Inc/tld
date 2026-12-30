#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
TLD="$PWD/tld"
OUT="tests/out/driver"
rm -rf "$OUT"; mkdir -p "$OUT/tmp"
GCC=$(command -v gcc)
crt_path() {
    local n="$1" p
    p=$("$GCC" -print-file-name="$n")
    if [ -f "$p" ]; then printf '%s\n' "$p"; return; fi
    for p in "/usr/lib/x86_64-linux-gnu/$n" "/usr/lib/$n" "/usr/lib64/$n" "/lib/x86_64-linux-gnu/$n"; do
        if [ -f "$p" ]; then printf '%s\n' "$p"; return; fi
    done
    printf '%s\n' "/usr/lib/$n"
}

GCCDIR=$("$GCC" -print-file-name=crtbeginS.o | xargs dirname)
CRT_PIE=("$(crt_path Scrt1.o)" "$(crt_path crti.o)" "$GCCDIR/crtbeginS.o")
CRT_PIE_END=("$GCCDIR/crtendS.o" "$(crt_path crtn.o)")
DL=/lib64/ld-linux-x86-64.so.2

pass=0; fail=0
check() {
    local name="$1" want="$2" got="$3"
    if [[ "$got" == "$want" ]]; then echo "ok   $name"; pass=$((pass+1));
    else echo "FAIL $name: want [$want] got [$got]"; fail=$((fail+1)); fi
}

cat > "$OUT/hello.c" <<'CEOF'
#include <stdio.h>
int main(void) { puts("tld driver"); return 0; }
CEOF

# 1. tld -run gcc: gcc invokes ld from the wrapper dir; TLD_PROFILE proves it.
if TMPDIR="$OUT/tmp" TLD_PROFILE=1 "$TLD" -run "$GCC" "$OUT/hello.c" -o "$OUT/hello_run" 2>"$OUT/run.err"; then
    check run_link 0 0
else
    check run_link 0 1
fi
check run_output "$("$OUT/hello_run")" "tld driver"
check run_used_tld yes "$(grep -q 'tld-phase' "$OUT/run.err" && echo yes || echo no)"

# 2. child exit status is propagated.
set +e
"$TLD" -run sh -c 'exit 7'
rc=$?
set -e
check run_exit_status 7 "$rc"

# 2b. --run long spelling behaves like -run.
set +e
"$TLD" --run sh -c 'exit 5'
rc=$?
set -e
check run_long_flag_status 5 "$rc"

# 3. temp wrapper directory cleaned up after the child exits.
left=$(find "$OUT/tmp" -maxdepth 1 -name 'tld-run-*' | wc -l)
check run_cleanup 0 "$left"

# 4. -B wrapper directory: gcc -B DIR picks tld up as ld.
"$TLD" -B "$OUT/wdir" > "$OUT/wdir.out"
check wrapper_dir_printed "$(realpath "$OUT/wdir")" "$(cat "$OUT/wdir.out")"
check wrapper_ld_symlink 1 "$(test -L "$OUT/wdir/ld" && echo 1 || echo 0)"
TLD_PROFILE=1 "$GCC" -B "$OUT/wdir" "$OUT/hello.c" -o "$OUT/hello_B" 2>"$OUT/b.err"
check wrapper_output "$("$OUT/hello_B")" "tld driver"
check wrapper_used_tld yes "$(grep -q 'tld-phase' "$OUT/b.err" && echo yes || echo no)"

# 5. LD=DIR/ld direct invocation (autotools-style):
#    compile an object, then link with the wrapper as the linker driver.
"$GCC" -c -fPIE "$OUT/hello.c" -o "$OUT/hello.o"
GCCDIR=$("$GCC" -print-file-name=crtbeginS.o | xargs dirname)
TLD_PROFILE=1 "$OUT/wdir/ld" -pie --dynamic-linker /lib64/ld-linux-x86-64.so.2 \
    -o "$OUT/hello_ld" "$(crt_path Scrt1.o)" "$(crt_path crti.o)" "$GCCDIR/crtbeginS.o" \
    "$OUT/hello.o" -lc "$GCCDIR/crtendS.o" "$(crt_path crtn.o)" 2>"$OUT/ld.err"
check ld_output "$("$OUT/hello_ld")" "tld driver"
check ld_used_tld yes "$(grep -q 'tld-phase' "$OUT/ld.err" && echo yes || echo no)"

# 6. a linker script naming a bare library file resolves it through -L dirs
#    (Ubuntu's libgcc_s.so is GROUP ( libgcc_s.so.1 AS_NEEDED ( libc.so.6 ) )).
mkdir -p "$OUT/scriptlib"
cat > "$OUT/scriptlib/foo.c" <<'CEOF'
int scripted_value(void) { return 3; }
CEOF
"$GCC" -c -fPIC "$OUT/scriptlib/foo.c" -o "$OUT/scriptlib/foo.o"
"$TLD" -shared -soname libscripted.so.1 -o "$OUT/scriptlib/libscripted.so.1" "$OUT/scriptlib/foo.o"
printf 'GROUP ( libscripted.so.1 )\n' > "$OUT/scriptlib/libwrap.so"
cat > "$OUT/scriptlib/main.c" <<'CEOF'
extern int scripted_value(void);
int main(void) { return scripted_value() == 3 ? 0 : 1; }
CEOF
"$GCC" -c -fPIE "$OUT/scriptlib/main.c" -o "$OUT/scriptlib/main.o"
"$TLD" -pie --dynamic-linker "$DL" -o "$OUT/scriptlib/wrap" "${CRT_PIE[@]}" \
    "$OUT/scriptlib/main.o" -L "$OUT/scriptlib" -lwrap -lc "${CRT_PIE_END[@]}"
LD_LIBRARY_PATH="$OUT/scriptlib" "$OUT/scriptlib/wrap"
check lib_script_bare_name 0 $?

# 7. CMake drop-in with one env var: CC="gcc -B DIR".
if command -v cmake >/dev/null 2>&1; then
    mkdir -p "$OUT/cmake_src"
    cp "$OUT/hello.c" "$OUT/cmake_src/main.c"
    cat > "$OUT/cmake_src/CMakeLists.txt" <<'CEOF'
cmake_minimum_required(VERSION 3.10)
project(tld_driver_demo C)
add_executable(demo main.c)
CEOF
    WDIR="$PWD/$OUT/wdir"
    ( cd "$OUT" && CC="$GCC -B $WDIR" cmake -S cmake_src -B cmake_build >/dev/null 2>&1 )
    ( cd "$OUT" && TLD_PROFILE=1 cmake --build cmake_build 2>cmake.err >/dev/null )
    check cmake_output "$("$OUT/cmake_build/demo")" "tld driver"
    check cmake_used_tld yes "$(grep -q 'tld-phase' "$OUT/cmake.err" && echo yes || echo no)"
fi

echo "driver: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
