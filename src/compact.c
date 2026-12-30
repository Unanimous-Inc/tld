/* --compact-debug: deduplicate the DWARF string pools. */
#include "dwarf.h"

typedef struct {
    uint64_t *v;
    size_t n, cap;
} U64Vec;

static void u64_push(U64Vec *a, uint64_t x) {
    if (a->n == a->cap) {
        a->cap = a->cap ? a->cap * 2 : 64;
        a->v = xrealloc(a->v, a->cap * sizeof(uint64_t));
    }
    a->v[a->n++] = x;
}

typedef struct {
    const uint8_t *p;
    size_t len;
} StrKey;

typedef struct {
    StrKey *keys;
    uint32_t *off;
    size_t cap;
} StrTable;

static uint32_t str_hash(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

static uint32_t intern_str(StrTable *t, Buf *pool, const char *s, size_t n, int *added) {
    if (!t->cap) {
        t->cap = 256;
        t->keys = xcalloc(t->cap, sizeof(StrKey));
        t->off = xcalloc(t->cap, sizeof(uint32_t));
    }
    uint32_t h = str_hash(s, n);
    size_t mask = t->cap - 1;
    size_t i = h & mask;
    while (t->off[i] != 0 || t->keys[i].p) {
        StrKey k = t->keys[i];
        if (k.len == n && memcmp(k.p, s, n) == 0) return t->off[i];
        i = (i + 1) & mask;
    }
    if (pool->len > 0x7fffffff) return 0;
    uint32_t off = (uint32_t)pool->len;
    buf_append(pool, s, n);
    buf_append_u8(pool, 0);
    t->keys[i] = (StrKey){ (const uint8_t *)s, n };
    t->off[i] = off;
    if (added) *added = 1;
    return off;
}

static void collect_strp(void *ctx, uint64_t off) { u64_push(ctx, off); }

static void compact_pool(Link *l, const char *secname, DbgSecs *ds) {
    DW sec = ds->str;
    if (!sec.p || sec.len < 2) return;
    const uint8_t *old = sec.p;
    size_t oldlen = sec.len;
    uint32_t *map = xmalloc((oldlen + 1) * sizeof(uint32_t));
    for (size_t i = 0; i <= oldlen; i++) map[i] = UINT32_MAX;

    Buf pool = { 0 };
    buf_append_u8(&pool, 0); /* offset 0 is always the empty string */
    StrTable tab = { 0 };
    map[0] = 0;
    size_t off = 0;
    size_t empty_off = 0;
    (void)empty_off;
    while (off < oldlen) {
        const char *s = (const char *)old + off;
        size_t n = strnlen(s, oldlen - off);
        if (n == 0) {
            map[off] = 0;
        } else if (map[off] == UINT32_MAX) {
            int added = 0;
            uint32_t noff = intern_str(&tab, &pool, s, n, &added);
            (void)added;
            map[off] = noff;
        }
        off += n + 1;
        if (n > oldlen - (off - n - 1)) break;
    }
    if (pool.len >= oldlen) {
        free(pool.p);
        free(map);
        free(tab.keys);
        free(tab.off);
        return;
    }

    uint8_t *keep_old = (uint8_t *)old;
    for (int id = OS_COUNT; id < l->nos; id++) {
        OutSection *o = &l->os[id];
        if (o->present && strcmp(o->name, secname) == 0) {
            /* remap offsets into the section we are replacing */
            o->gen = pool;
            o->size = pool.len;
            break;
        }
    }
    DwarfVisitor pv;
    memset(&pv, 0, sizeof(pv));
    pv.patch = 1;
    pv.str_map = map;
    pv.str_map_n = oldlen + 1;
    dwarf_run_info(ds, &pv);
    free(keep_old);
    free(map);
    free(tab.keys);
    free(tab.off);
}

void compact_debug(Link *l) {
    DbgSecs ds;
    dwarf_sections(l, &ds);
    if (!ds.info.p || !ds.str.p) return;
    /* Other sections that can reference .debug_str are left untouched; only
       compact the pools when nothing we do not patch can point into them. */
    for (int id = OS_COUNT; id < l->nos; id++) {
        OutSection *o = &l->os[id];
        if (!o->present) continue;
        if (strcmp(o->name, ".debug_types") == 0 ||
            strcmp(o->name, ".debug_macro") == 0 ||
            strcmp(o->name, ".debug_names") == 0 ||
            strcmp(o->name, ".debug_str_offsets") == 0)
            return;
    }
    compact_pool(l, ".debug_str", &ds);
}
