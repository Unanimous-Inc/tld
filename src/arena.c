#include "tld.h"

/* Chunked, thread-local bump allocator for link-lifetime data. Chunks are
   never returned to the system; arena_mark/arena_reset reclaim scratch
   allocations made since the mark on the same thread. */

#define ARENA_CHUNK (1024u * 1024u)

typedef struct ArenaChunk {
    struct ArenaChunk *prev;
    size_t cap;
    size_t used;
    size_t map_len;
    uint8_t data[];
} ArenaChunk;

static __thread ArenaChunk *arena_cur;

static ArenaChunk *arena_new_chunk(size_t need) {
    if (need > SIZE_MAX - sizeof(ArenaChunk)) die("out of memory allocating %zu bytes", need);
    size_t cap = need > ARENA_CHUNK ? need : ARENA_CHUNK;
    size_t bytes = sizeof(ArenaChunk) + cap;
    uint8_t *raw = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED) die("mmap: %s", strerror(errno));
    madvise(raw, bytes, MADV_HUGEPAGE);
    ArenaChunk *c = (ArenaChunk *)raw;
    c->prev = arena_cur;
    c->cap = cap;
    c->used = 0;
    c->map_len = bytes;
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
