/* Hash-interned string pool for output string tables (.strtab, .dynstr). */
#include "tld.h"

void strpool_init(StrPool *p) {
    memset(p, 0, sizeof(*p));
    buf_append_u8(&p->buf, 0);
}

static void strpool_grow(StrPool *p, size_t want) {
    size_t cap = p->cap ? p->cap * 2 : 1024;
    while (cap * 7 < want * 10) cap <<= 1;
    uint32_t *slots = xcalloc(cap, sizeof(uint32_t));
    size_t mask = cap - 1;
    for (size_t i = 0; i < p->cap; i++) {
        uint32_t entry = p->slots[i];
        if (!entry) continue;
        const char *s = (const char *)p->buf.p + (entry - 1);
        size_t j = hash_bytes(s, strlen(s)) & mask;
        while (slots[j]) j = (j + 1) & mask;
        slots[j] = entry;
    }
    free(p->slots);
    p->slots = slots;
    p->cap = cap;
}

uint32_t strpool_intern(StrPool *p, const char *s, size_t n) {
    if (!n) return 0;
    uint32_t h = hash_bytes(s, n);
    if (!p->cap || (p->n + 1) * 10 > p->cap * 7) strpool_grow(p, p->n + 1);
    size_t mask = p->cap - 1;
    size_t i = h & mask;
    while (p->slots[i]) {
        uint32_t off = p->slots[i] - 1;
        const char *e = (const char *)p->buf.p + off;
        if (strncmp(e, s, n) == 0 && e[n] == '\0') return off;
        i = (i + 1) & mask;
    }
    uint32_t off = (uint32_t)p->buf.len;
    buf_reserve(&p->buf, n + 1);
    memcpy(p->buf.p + p->buf.len, s, n);
    p->buf.len += n;
    buf_append_u8(&p->buf, 0);
    p->slots[i] = off + 1;
    p->n++;
    return off;
}

void strpool_free(StrPool *p) {
    free(p->buf.p);
    free(p->slots);
    memset(p, 0, sizeof(*p));
}
