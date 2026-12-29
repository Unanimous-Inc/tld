#include <stdio.h>

extern __thread int tls_a;
extern __thread long tls_b;
extern __thread int tls_c;
extern __thread int tls_d;

int tls_local(void) { return tls_d + 1; }

int main(void) {
    printf("%d %ld %d %d %d\n", tls_a, tls_b, tls_c, tls_d, tls_local());
    tls_a = 5;
    tls_b = 7;
    tls_c = 9;
    tls_d = 11;
    printf("%d %ld %d %d %d\n", tls_a, tls_b, tls_c, tls_d, tls_local());
    return 0;
}
