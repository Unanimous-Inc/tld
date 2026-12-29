#include <stdio.h>

int reloc_counter = 41;

void reloc_hello(void) {
    printf("reloc %d\n", reloc_counter + 1);
}
