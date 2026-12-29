#include <stdio.h>
#include <string.h>
extern int compute(int x);
static int table[4] = {1, 2, 3, 4};
int (*fnptr)(int) = compute;
int global_val = 41;
int get_val(void) { return global_val + 1; }
int main(void) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%d", fnptr(10));
    printf("multi %s %d %s\n", buf, table[2], strerror(0));
    return 0;
}
