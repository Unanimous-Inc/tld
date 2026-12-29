#include <stdio.h>

int tls_shared_get(void);
void tls_shared_set(int v);

int main(void) {
    printf("%d", tls_shared_get());
    tls_shared_set(9);
    printf(" %d\n", tls_shared_get());
    return 0;
}
