#include "tld.h"

/* Address of (isec, value) inside the output image, remapping offsets for
 * input sections whose contents were merged by SHF_MERGE. */
uint64_t isec_addr(Link *l, InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->merge) {
        MergeInfo *m = isec->merge;
        InputSection *base = m->carrier ? m->carrier : isec;
        OutSection *os = &l->os[base->outsec];
        uint64_t off;
        if (m->orig) {
            /* SHF_STRINGS: orig holds the start offset of each string,
               sorted; locate the string containing value. */
            uint64_t lo = 0, hi = m->n;
            while (lo < hi) {
                uint64_t mid = lo + (hi - lo) / 2;
                if (m->orig[mid] <= value) lo = mid + 1;
                else hi = mid;
            }
            if (lo == 0) off = m->n ? m->map[0] : 0;
            else off = m->map[lo - 1] + (value - m->orig[lo - 1]);
        } else {
            uint64_t e = m->entsize ? m->entsize : 1;
            uint64_t idx = value / e;
            uint64_t rem = value % e;
            if (idx < m->n) off = m->map[idx] + rem;
            else off = m->n ? m->map[m->n - 1] : 0;
        }
        return os->vaddr + base->out_off + off;
    }
    OutSection *os = &l->os[isec->outsec];
    return os->vaddr + isec->out_off + value;
}

typedef struct {
    uint64_t hash;
    uint64_t off;
    uint32_t len;
} MergeEnt;

typedef struct {
    int strings;
    uint32_t entsize;
    uint64_t flags;
    uint64_t align;
    int outsec;
    InputSection *carrier;
    Buf buf;
    MergeEnt *ents;
    size_t nents, capents;
    uint32_t *slots;
    size_t nslots;
} MergeGroup;

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x ? x : 1;
}

/* Hash words aligned to the buffer; short strings are mostly a single tail
   load. Length and offset are folded in by the caller through len. */
static uint64_t merge_hash(const void *p, size_t len) {
    const uint8_t *q = p;
    uint64_t h = 0x9E3779B97F4A7C15ULL ^ (uint64_t)len;
    while (len >= 8) {
        uint64_t v;
        memcpy(&v, q, 8);
        h = (h ^ v) * 0x9E3779B97F4A7C15ULL;
        h ^= h >> 29;
        q += 8;
        len -= 8;
    }
    if (len) {
        uint64_t tail = 0;
        memcpy(&tail, q, len);
        h = (h ^ tail) * 0x9E3779B97F4A7C15ULL;
    }
    return mix64(h);
}

/* Find the NUL in s[0..maxlen) while hashing the string, including the
 * terminator when one is present.  Full eight-byte chunks are mixed as a
 * word; the final partial chunk and the terminator use the same steps in
 * every path, so the hash depends only on the string's bytes and not on
 * what follows it. */
static size_t scan_hash_string(const uint8_t *s, size_t maxlen, uint64_t *out) {
    uint64_t h = 0x9E3779B97F4A7C15ULL;
    size_t i = 0;
    size_t sl;
    uint64_t partial = 0;
    size_t k;
    while (i + 8 <= maxlen) {
        uint64_t w;
        memcpy(&w, s + i, 8);
        uint64_t z = (w - 0x0101010101010101ULL) & ~w & 0x8080808080808080ULL;
        if (z) {
            k = (size_t)(__builtin_ctzll(z) >> 3);
            sl = i + k;
            partial = k ? (w & ((1ULL << (8 * k)) - 1)) : 0;
            goto done;
        }
        h = (h ^ w) * 0x9E3779B97F4A7C15ULL;
        h ^= h >> 29;
        i += 8;
    }
    sl = i;
    while (sl < maxlen && s[sl]) sl++;
    k = sl - i;
    for (size_t j = 0; j < k; j++) partial |= (uint64_t)s[i + j] << (8 * j);
done:
    h = (h ^ partial) * 0x9E3779B97F4A7C15ULL;
    h ^= h >> 29;
    if (sl < maxlen) {
        h = (h ^ (uint64_t)(k + 1)) * 0x9E3779B97F4A7C15ULL;
        h ^= h >> 29;
    }
    *out = mix64(h);
    return sl;
}

static uint64_t group_intern(MergeGroup *g, const void *key, uint32_t len, uint64_t h) {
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
    size_t j = (size_t)h & (g->nslots - 1);
    while (g->slots[j]) {
        MergeEnt *e = &g->ents[g->slots[j] - 1];
        if (e->hash == h && e->len == len && memcmp(g->buf.p + e->off, key, len) == 0)
            return e->off;
        j = (j + 1) & (g->nslots - 1);
    }
    {
        uint64_t a = g->align, b = g->entsize;
        while (b) { uint64_t t = a % b; a = b; b = t; }
        uint64_t es = g->align && g->entsize
                          ? (g->align / a) * g->entsize
                          : (g->align > g->entsize ? g->align : g->entsize);
        if (es > 1) {
            size_t pad = (size_t)(((g->buf.len + es - 1) / es) * es - g->buf.len);
            if (pad) buf_zero(&g->buf, pad);
        }
    }
    uint64_t off = g->buf.len;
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

static void mark_reloc_targets(InputFile *f, uint8_t *targets) {
    memset(targets, 0, (size_t)f->nisec);
    for (int si = 0; si < f->nisec; si++) {
        Elf64_Shdr *rsh = &f->shdrs[si];
        if (rsh->sh_type != SHT_RELA && rsh->sh_type != SHT_REL) continue;
        if (rsh->sh_info < (uint32_t)f->nisec) targets[rsh->sh_info] = 1;
    }
}

static MergeGroup *find_group(MergeGroup **groups, int *ngroups, InputSection *is,
                              int strings, uint32_t es) {
    uint64_t f = is->flags & (SHF_WRITE | SHF_EXECINSTR | SHF_ALLOC);
    uint64_t align = is->align ? is->align : 1;
    for (int k = 0; k < *ngroups; k++) {
        MergeGroup *g = &(*groups)[k];
        if (g->strings == strings && g->entsize == es && g->flags == f &&
            g->outsec == is->outsec && g->align == align)
            return g;
    }
    MergeGroup *ng = xrealloc(*groups, (size_t)(*ngroups + 1) * sizeof(MergeGroup));
    *groups = ng;
    MergeGroup *g = &ng[(*ngroups)++];
    memset(g, 0, sizeof(*g));
    g->strings = strings;
    g->entsize = es;
    g->flags = f;
    g->align = align;
    g->outsec = is->outsec;
    g->carrier = is;
    return g;
}

typedef struct {
    uint64_t hash;
    uint32_t off;
    uint32_t len;
} MergeItemEnt;

typedef struct {
    InputSection *is;
    int gi;
    int strings;
    uint32_t es;
    MergeItemEnt *ents;
    size_t n, cap;
} MergeItem;

static void merge_prep_task(void *arg, size_t idx) {
    MergeItem *it = &((MergeItem *)arg)[idx];
    InputSection *is = it->is;
    size_t cap = 0;
    MergeItemEnt *ents = NULL;
    size_t n = 0;
    if (it->strings) {
        size_t p = 0;
        while (p < is->size) {
            const uint8_t *s = is->data + p;
            size_t maxlen = is->size - p;
            uint64_t h;
            size_t sl = scan_hash_string(s, maxlen, &h);
            int has_nul = sl < maxlen;
            size_t keylen = has_nul ? sl + 1 : sl;
            if (n == cap) {
                cap = cap ? cap * 2 : 16;
                ents = xrealloc(ents, cap * sizeof(MergeItemEnt));
            }
            ents[n++] = (MergeItemEnt){ .hash = h, .off = (uint32_t)p,
                                        .len = (uint32_t)keylen };
            if (!has_nul) break;
            p += keylen;
        }
    } else {
        uint64_t cnt = is->size / it->es;
        if (cnt) ents = xmalloc((size_t)cnt * sizeof(MergeItemEnt));
        for (uint64_t e = 0; e < cnt; e++) {
            const uint8_t *s = is->data + e * it->es;
            uint64_t h = merge_hash(s, it->es);
            ents[e] = (MergeItemEnt){ .hash = h, .off = (uint32_t)(e * it->es),
                                      .len = it->es };
        }
        n = (size_t)cnt;
    }
    it->ents = ents;
    it->n = n;
    it->cap = cap;
}

typedef struct {
    InputSection *is;
    uint32_t es;
    int strings;
} MergeCand;

typedef struct {
    InputFile *f;
    MergeCand *cands;
    size_t n;
} MergeScanOut;

static void merge_scan_task(void *arg, size_t idx) {
    MergeScanOut *o = &((MergeScanOut *)arg)[idx];
    InputFile *f = o->f;
    o->cands = NULL;
    o->n = 0;
    uint8_t *rel_targets = NULL;
    int rel_ready = 0;
    size_t cap = 0;
    for (int i = 0; i < f->nisec; i++) {
        InputSection *is = &f->isecs[i];
        if (is->discarded || is->folded || is->outsec < 0) continue;
        if (!(is->flags & SHF_MERGE)) continue;
        if (is->type == SHT_NOBITS || !is->data || is->size == 0) continue;
        if (is->size > UINT32_MAX) continue;
        if (!rel_ready) {
            rel_targets = xmalloc((size_t)f->nisec);
            mark_reloc_targets(f, rel_targets);
            rel_ready = 1;
        }
        if (rel_targets[is->index]) continue;
        uint32_t es = is->entsize ? is->entsize : 1;
        int strings = (is->flags & SHF_STRINGS) != 0;
        if (strings && es != 1) continue;
        if (!strings && (is->size % es) != 0) continue;
        if (o->n == cap) {
            cap = cap ? cap * 2 : 16;
            o->cands = xrealloc(o->cands, cap * sizeof(MergeCand));
        }
        o->cands[o->n++] = (MergeCand){ .is = is, .es = es, .strings = strings };
    }
    free(rel_targets);
}

void merge_sections(Link *l) {
    MergeGroup *groups = NULL;
    int ngroups = 0;
    MergeItem *items = NULL;
    size_t nitems = 0, capitems = 0;
    MergeScanOut *outs = NULL;
    size_t nouts = 0, capouts = 0;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs) continue;
        if (nouts == capouts) {
            capouts = capouts ? capouts * 2 : 64;
            outs = xrealloc(outs, capouts * sizeof(MergeScanOut));
        }
        outs[nouts].f = f;
        outs[nouts].cands = NULL;
        outs[nouts].n = 0;
        nouts++;
    }
    if (nouts) pool_parallel(merge_scan_task, outs, nouts);
    for (size_t k = 0; k < nouts; k++) {
        MergeCand *cands = outs[k].cands;
        for (size_t ci = 0; ci < outs[k].n; ci++) {
            InputSection *is = cands[ci].is;
            uint32_t es = cands[ci].es;
            int strings = cands[ci].strings;
            MergeGroup *g = find_group(&groups, &ngroups, is, strings, es);
            int gi = (int)(g - groups);
            if (!is->merge) is->merge = xcalloc(1, sizeof(MergeInfo));
            if (g->carrier == is) {
                is->merge->carrier = is;
            } else {
                is->merge->carrier = g->carrier;
                is->outsec = g->carrier->outsec;
                if (is->align > g->carrier->align) g->carrier->align = is->align;
            }
            if (nitems == capitems) {
                capitems = capitems ? capitems * 2 : 32;
                items = xrealloc(items, capitems * sizeof(MergeItem));
            }
            items[nitems++] = (MergeItem){ .is = is, .gi = gi, .strings = strings,
                                           .es = es };
        }
        free(cands);
    }
    free(outs);
    if (nitems) {
        if (nitems == 1)
            merge_prep_task(items, 0);
        else
            pool_parallel(merge_prep_task, items, nitems);
    }
    for (size_t k = 0; k < nitems; k++) {
        MergeItem *it = &items[k];
        InputSection *is = it->is;
        MergeGroup *g = &groups[it->gi];
        size_t n = it->n;
        uint64_t *map = xmalloc((n ? n : 1) * sizeof(uint64_t));
        if (it->strings) {
            uint64_t *orig = xmalloc((n ? n : 1) * sizeof(uint64_t));
            for (size_t e = 0; e < n; e++) {
                MergeItemEnt *me = &it->ents[e];
                orig[e] = me->off;
                map[e] = group_intern(g, is->data + me->off, me->len, me->hash);
            }
            is->merge->map = map;
            is->merge->orig = orig;
            is->merge->n = n;
            is->merge->entsize = 1;
        } else {
            for (size_t e = 0; e < n; e++) {
                MergeItemEnt *me = &it->ents[e];
                map[e] = group_intern(g, is->data + me->off, me->len, me->hash);
            }
            is->merge->map = map;
            is->merge->n = (uint64_t)n;
            is->merge->entsize = it->es;
        }
        free(it->ents);
    }
    free(items);
    for (int k = 0; k < ngroups; k++) {
        MergeGroup *g = &groups[k];
        InputSection *c = g->carrier;
        c->data = g->buf.p;
        c->size = g->buf.len;
        free(g->ents);
        free(g->slots);
    }
    free(groups);
}
