static const char spie_msg[] = "static pie ok\n";

static int spie_helper(void) {
    return 0;
}

const char *spie_msg_ptr = spie_msg;
int (*spie_fn_ptr)(void) = spie_helper;

int spie_main(void) {
    const char *p = spie_msg_ptr;
    long n = 0;
    while (p[n]) n++;
    long r;
    __asm__ volatile("syscall"
                     : "=a"(r)
                     : "a"(1), "D"(1), "S"(p), "d"(n)
                     : "rcx", "r11", "memory");
    return spie_fn_ptr() ? 9 : 0;
}
