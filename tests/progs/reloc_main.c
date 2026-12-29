void reloc_hello(void);
int reloc_helper(int x);

int main(void) {
    reloc_hello();
    return reloc_helper(0) == 41 ? 0 : 1;
}
