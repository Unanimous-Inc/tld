extern int mem_add(int, int);

__attribute__((noreturn)) void _start(void) {
    int r = mem_add(20, 22);
    __asm__ volatile("syscall" : : "a"(60), "D"((long)r) : "rcx", "r11", "memory");
    __builtin_unreachable();
}
