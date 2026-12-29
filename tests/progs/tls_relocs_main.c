#include <stdint.h>
#include <stdio.h>

extern __thread int ta;
extern __thread int tc;
extern uint64_t g_dtpoff64;
extern uint64_t g_dtpmod;
extern uint64_t g_tpoff64;
extern int32_t g_dtpoff32;
extern int32_t g_tpoff32;

static long thread_pointer(void) {
    long v;
    __asm__ volatile("movq %%fs:0, %0" : "=r"(v));
    return v;
}

int main(void) {
    long tp = thread_pointer();
    long real_ta = (long)&ta - tp;
    long real_tc = (long)&tc - tp;
    int ok = g_dtpmod == 1 && g_dtpoff64 == 0 && g_dtpoff32 == 0 &&
             (long)g_tpoff64 == real_ta && (long)g_tpoff32 == real_ta &&
             real_tc == real_ta + 16;
    printf("tls relocs %s\n", ok ? "ok" : "bad");
    return 0;
}
