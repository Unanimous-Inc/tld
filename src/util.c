#include "tld.h"

__thread jmp_buf *tld_die_jmp;
__thread char tld_die_msg[512];

void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tld_die_msg, sizeof(tld_die_msg), fmt, ap);
    va_end(ap);
    if (tld_die_jmp) longjmp(*tld_die_jmp, 1);
    fprintf(stderr, "tld: error: %s\n", tld_die_msg);
    exit(1);
}

void warn(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "tld: warning: ");
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

void *huge_alloc(size_t n) {
    size_t len = ALIGN_UP(n ? n : 1, 2u * 1024 * 1024);
    size_t total = len + 2u * 1024 * 1024;
    uint8_t *raw = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED) die("mmap: %s", strerror(errno));
    uintptr_t base = (uintptr_t)raw;
    uintptr_t aligned = ALIGN_UP(base, 2u * 1024 * 1024);
    if (aligned > base) munmap(raw, aligned - base);
    uintptr_t end = aligned + len;
    if (base + total > end) munmap((void *)end, base + total - end);
    madvise((void *)aligned, len, MADV_HUGEPAGE);
    return (void *)aligned;
}

void *thread_alloc(size_t n) {
    static __thread uint8_t *ptr, *end;
    n = ALIGN_UP(n ? n : 1, 16);
    if (!ptr || (size_t)(end - ptr) < n) {
        size_t chunk = n > 2u * 1024 * 1024 - 64 ? n : 2u * 1024 * 1024 - 64;
        ptr = huge_alloc(chunk);
        end = ptr + chunk;
    }
    void *p = ptr;
    ptr += n;
    return p;
}

void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) die("out of memory allocating %zu bytes", n);
    return p;
}

void *xcalloc(size_t n, size_t sz) {
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p) die("out of memory allocating %zu bytes", n * sz);
    return p;
}

void *xrealloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) die("out of memory reallocating %zu bytes", n);
    return q;
}

char *xstrdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = xmalloc(n);
    memcpy(p, s, n);
    return p;
}

char *xstrndup(const char *s, size_t n) {
    char *p = xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = 0;
    return p;
}

void buf_reserve(Buf *b, size_t extra) {
    if (b->len + extra <= b->cap) return;
    size_t cap = b->cap ? b->cap * 2 : 256;
    while (cap < b->len + extra) cap *= 2;
    b->p = xrealloc(b->p, cap);
    b->cap = cap;
}

void buf_append(Buf *b, const void *p, size_t n) {
    if (!n) return;
    buf_reserve(b, n);
    memcpy(b->p + b->len, p, n);
    b->len += n;
}

void buf_append_str(Buf *b, const char *s) {
    buf_append(b, s, strlen(s));
}

void buf_append_u8(Buf *b, uint8_t v) {
    buf_reserve(b, 1);
    b->p[b->len++] = v;
}

void buf_append_u32(Buf *b, uint32_t v) {
    buf_reserve(b, 4);
    memcpy(b->p + b->len, &v, 4);
    b->len += 4;
}

void buf_append_u64(Buf *b, uint64_t v) {
    buf_reserve(b, 8);
    memcpy(b->p + b->len, &v, 8);
    b->len += 8;
}

size_t buf_align(Buf *b, size_t align) {
    if (align <= 1) return b->len;
    size_t newlen = ALIGN_UP(b->len, align);
    if (newlen > b->len) {
        buf_reserve(b, newlen - b->len);
        memset(b->p + b->len, 0, newlen - b->len);
        b->len = newlen;
    }
    return b->len;
}

void buf_zero(Buf *b, size_t n) {
    if (!n) return;
    buf_reserve(b, n);
    memset(b->p + b->len, 0, n);
    b->len += n;
}

void buf_put(Buf *b, size_t off, const void *p, size_t n) {
    if (off + n > b->len) die("internal: buf_put past end");
    memcpy(b->p + off, p, n);
}

void buf_set_u32(Buf *b, size_t off, uint32_t v) {
    buf_put(b, off, &v, 4);
}

void buf_set_u64(Buf *b, size_t off, uint64_t v) {
    buf_put(b, off, &v, 8);
}

uint32_t hash_bytes(const char *s, size_t len) {
    uint64_t h = 0x9e3779b97f4a7c15ULL ^ (uint64_t)len;
    while (len >= 8) {
        uint64_t v;
        memcpy(&v, s, 8);
        h = (h ^ v) * 0xff51afd7ed558ccdULL;
        s += 8;
        len -= 8;
    }
    if (len) {
        uint64_t v = 0;
        memcpy(&v, s, len);
        h = (h ^ v) * 0xff51afd7ed558ccdULL;
    }
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    h ^= h >> 33;
    return (uint32_t)h;
}

uint64_t hash_u64(uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}
