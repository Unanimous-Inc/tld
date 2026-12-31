#include "tld.h"

/* Address of (isec, value) inside the output image, remapping offsets for
 * input sections whose contents were merged by SHF_MERGE. */
uint64_t isec_addr(Link *l, InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->merge_map) {
        InputSection *base = isec->merge_carrier ? isec->merge_carrier : isec;
        OutSection *os = &l->os[base->outsec];
        uint64_t off;
        if (isec->merge_orig) {
            uint64_t lo = 0, hi = isec->merge_n;
            while (lo < hi) {
                uint64_t mid = lo + (hi - lo) / 2;
                if (isec->merge_orig[mid] <= value) lo = mid + 1;
                else hi = mid;
            }
            if (lo == 0) off = isec->merge_n ? isec->merge_map[0] : 0;
            else off = isec->merge_map[lo - 1] + (value - isec->merge_orig[lo - 1]);
        } else {
            uint64_t e = isec->merge_entsize ? isec->merge_entsize : 1;
            uint64_t idx = value / e;
            uint64_t rem = value % e;
            if (idx < isec->merge_n) off = isec->merge_map[idx] + rem;
            else off = isec->merge_n ? isec->merge_map[isec->merge_n - 1] : 0;
        }
        return os->vaddr + base->out_off + off;
    }
    OutSection *os = &l->os[isec->outsec];
    return os->vaddr + isec->out_off + value;
}

typedef struct {
    uint64_t hash;
    uint32_t off;
    uint32_t len;
} MergeEnt;

typedef struct {
    int strings;
    int outsec;
    uint32_t entsize;
    InputSection *carrier;
    Buf buf;
    MergeEnt *ents;
    size_t nents, capents;
    uint32_t *slots;
    size_t nslots;
} MergeGroup;

static uint64_t fnv1a64(const void *p, size_t n) {
    const uint8_t *q = p;
    uint64_t h = 0x9e3779b97f4a7c15ULL ^ (uint64_t)n;
    while (n >= 8) {
        uint64_t v;
        memcpy(&v, q, 8);
        q += 8;
        n -= 8;
        h ^= v;
        h *= 0xbf58476d1ce4e5b9ULL;
        h ^= h >> 29;
    }
    if (n) {
        uint64_t v = 0;
        for (size_t i = 0; i < n; i++) v |= (uint64_t)q[i] << (8 * i);
        h ^= v;
        h *= 0x94d049bb133111ebULL;
        h ^= h >> 32;
    }
    return h ? h : 1;
}

static uint32_t group_intern(MergeGroup *g, const void *key, uint32_t len) {
    if (!g->nslots || (g->nents + 1) * 4 >= g->nslots * 3) {
        size_t ns = g->nslots ? g->nslots * 2 : 256;
        uint32_t *slots = xcalloc(ns, sizeof(uint32_t));
        for (size_t i = 0; i < g->nents; i++) {
            size_t j = (size_t)g->ents[i].hash & (ns - 1);
            while (slots[j]) j = (j + 1) & (ns - 1);
            slots[j] = (uint32_t)(i + 1);
        }
        free(g->slots);
        g->slots = slots;
        g->nslots = ns;
    }
    uint64_t h = fnv1a64(key, len);
    size_t j = (size_t)h & (g->nslots - 1);
    while (g->slots[j]) {
        MergeEnt *e = &g->ents[g->slots[j] - 1];
        if (e->hash == h && e->len == len && memcmp(g->buf.p + e->off, key, len) == 0)
            return e->off;
        j = (j + 1) & (g->nslots - 1);
    }
    if (g->entsize > 1) {
        size_t pad = ALIGN_UP(g->buf.len, g->entsize) - g->buf.len;
        if (pad) buf_zero(&g->buf, pad);
    }
    uint32_t off = (uint32_t)g->buf.len;
    buf_append(&g->buf, key, len);
    if (g->nents == g->capents) {
        g->capents = g->capents ? g->capents * 2 : 64;
        g->ents = xrealloc(g->ents, g->capents * sizeof(MergeEnt));
    }
    MergeEnt *e = &g->ents[g->nents];
    e->hash = h;
    e->off = off;
    e->len = len;
    g->slots[j] = (uint32_t)(++g->nents);
    return off;
}

void merge_sections(Link *l) {
    MergeGroup groups[16];
    memset(groups, 0, sizeof(groups));
    int ngroups = 0;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs) continue;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->discarded || is->folded || is->outsec < 0) continue;
            if (!(is->flags & SHF_MERGE)) continue;
            if (is->type == SHT_NOBITS || !is->data || is->size == 0) continue;
            uint32_t es = is->entsize ? is->entsize : 1;
            int strings = (is->flags & SHF_STRINGS) != 0;
            if (strings && es != 1) continue;
            if (!strings && (is->size % es) != 0) continue;
            MergeGroup *g = NULL;
            for (int k = 0; k < ngroups; k++) {
                if (groups[k].entsize == es && groups[k].strings == strings &&
                    groups[k].outsec == is->outsec) {
                    g = &groups[k];
                    break;
                }
            }
            if (!g) {
                if (ngroups >= 16) continue;
                g = &groups[ngroups++];
                g->entsize = es;
                g->strings = strings;
                g->outsec = is->outsec;
                g->carrier = is;
            }
            if (g->carrier == is) {
                is->merge_carrier = is;
            } else {
                is->merge_carrier = g->carrier;
                is->outsec = g->carrier->outsec;
            }
            if (strings) {
                size_t cap = 16, n = 0, p = 0;
                uint64_t *orig = xmalloc(cap * sizeof(uint64_t));
                uint32_t *map = xmalloc(cap * sizeof(uint32_t));
                while (p < is->size) {
                    const uint8_t *s = is->data + p;
                    size_t maxlen = is->size - p;
                    const uint8_t *z = memchr(s, 0, maxlen);
                    size_t sl = z ? (size_t)(z - s) : maxlen;
                    size_t keylen = (sl < maxlen) ? sl + 1 : sl;
                    uint32_t off = group_intern(g, s, (uint32_t)keylen);
                    if (n == cap) {
                        cap *= 2;
                        orig = xrealloc(orig, cap * sizeof(uint64_t));
                        map = xrealloc(map, cap * sizeof(uint32_t));
                    }
                    orig[n] = p;
                    map[n] = off;
                    n++;
                    if (!z) break;
                    p += keylen;
                }
                is->merge_map = map;
                is->merge_orig = orig;
                is->merge_n = n;
                is->merge_entsize = 1;
            } else {
                uint64_t n = is->size / es;
                uint32_t *map = xmalloc((n ? n : 1) * sizeof(uint32_t));
                for (uint64_t e = 0; e < n; e++)
                    map[e] = group_intern(g, is->data + e * es, es);
                is->merge_map = map;
                is->merge_n = n;
                is->merge_entsize = es;
            }
        }
    }
    for (int k = 0; k < ngroups; k++) {
        MergeGroup *g = &groups[k];
        InputSection *c = g->carrier;
        c->data = g->buf.p;
        c->size = g->buf.len;
        c->mem_size = g->buf.len;
        free(g->ents);
        free(g->slots);
    }
}
