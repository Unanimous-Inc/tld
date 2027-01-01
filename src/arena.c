#include "tld.h"

/* Chunked, thread-local bump allocator for link-lifetime data. Chunks are
   never returned to the system; arena_mark/arena_reset reclaim scratch
   allocations made since the mark on the same thread. */

#define ARENA_CHUNK (2u * 1024u * 1024u)
#define ARENA_PAGE (2u * 1024u * 1024u)

typedef struct ArenaChunk {
    struct ArenaChunk *prev;
    size_t cap;
    size_t used;
    size_t map_len;
    uint8_t data[];
} ArenaChunk;

static __thread ArenaChunk *arena_cur;

/* Chunks are mapped on a 2 MiB boundary so THP can back them; a 1 MiB
   chunk can never form a huge page and pays one minor fault per 4 KiB. */
static ArenaChunk *arena_new_chunk(size_t need) {
    if (need > SIZE_MAX - sizeof(ArenaChunk) - 2 * ARENA_PAGE)
        die("out of memory allocating %zu bytes", need);
    size_t max_default = ARENA_CHUNK - sizeof(ArenaChunk);
    size_t cap = need > max_default ? need : max_default;
    size_t keep = ALIGN_UP(sizeof(ArenaChunk) + cap, ARENA_PAGE);
    uint8_t *raw = mmap(NULL, keep + ARENA_PAGE, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED) die("mmap: %s", strerror(errno));
    uintptr_t base = (uintptr_t)raw;
    uintptr_t aligned = ALIGN_UP(base, (uintptr_t)ARENA_PAGE);
    if (aligned > base) munmap(raw, aligned - base);
    if (base + keep + ARENA_PAGE > aligned + keep)
        munmap((void *)(aligned + keep), base + keep + ARENA_PAGE - (aligned + keep));
    madvise((void *)aligned, keep, MADV_HUGEPAGE);
    ArenaChunk *c = (ArenaChunk *)aligned;
    c->prev = arena_cur;
    c->cap = keep - sizeof(ArenaChunk);
    c->used = 0;
    c->map_len = keep;
    arena_cur = c;
    return c;
}

void *arena_alloc(size_t n) {
    if (n > SIZE_MAX - 16) die("out of memory allocating %zu bytes", n);
    n = ALIGN_UP(n ? n : 1, 16);
    ArenaChunk *c = arena_cur;
    if (!c || c->cap - c->used < n) c = arena_new_chunk(n);
    void *p = c->data + c->used;
    c->used += n;
    return p;
}

void *arena_calloc(size_t n, size_t sz) {
    if (sz && n > SIZE_MAX / sz) die("out of memory allocating %zu*%zu bytes", n, sz);
    size_t total = n * sz;
    void *p = arena_alloc(total);
    if (total) memset(p, 0, total);
    return p;
}

char *arena_strdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = arena_alloc(n);
    memcpy(p, s, n);
    return p;
}

char *arena_strndup(const char *s, size_t n) {
    char *p = arena_alloc(n + 1);
    memcpy(p, s, n);
    p[n] = 0;
    return p;
}

ArenaMark arena_mark(void) {
    ArenaMark m;
    m.chunk = arena_cur;
    m.used = arena_cur ? arena_cur->used : 0;
    return m;
}

void arena_reset(ArenaMark m) {
    if (!m.chunk) {
        /* Scratch-only scope that predates any chunk: keep one chunk warm so
           repeated task scopes reuse it instead of mapping per task. */
        ArenaChunk *keep = arena_cur;
        if (!keep) return;
        while (keep->prev) {
            ArenaChunk *c = keep;
            keep = c->prev;
            munmap(c, c->map_len);
        }
        keep->used = 0;
        arena_cur = keep;
        return;
    }
    while (arena_cur && arena_cur != (ArenaChunk *)m.chunk) {
        ArenaChunk *c = arena_cur;
        arena_cur = c->prev;
        munmap(c, c->map_len);
    }
    if (arena_cur) arena_cur->used = m.used;
}
