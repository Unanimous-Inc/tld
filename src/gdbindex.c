/* --gdb-index: build the .gdb_index accelerator for DWARF 2-5 units. */
#include "dwarf.h"

typedef struct {
    uint64_t off, size;
    uint16_t version;
    uint8_t unit_type, addr_size;
    int off_size;
    uint64_t die_start;
    int has_low, has_high, high_is_addr;
    uint64_t low, high;
    int has_ranges, ranges_is_index;
    uint64_t ranges_off;
    uint64_t rnglists_base, addr_base;
    uint64_t *subs;
    size_t nsubs, capsubs;
} GCU;

typedef struct {
    char *name;
    uint32_t name_len;
    uint8_t kind;
    uint32_t cu;
} GName;

typedef struct {
    GCU *cus;
    size_t ncu, capcu;
    GName *names;
    size_t nnames, capnames;
    const DbgSecs *ds;
    size_t cur_cu;
} GState;

static void cu_push(GState *st, const DVisUnit *u) {
    if (st->ncu == st->capcu) {
        st->capcu = st->capcu ? st->capcu * 2 : 16;
        st->cus = xrealloc(st->cus, st->capcu * sizeof(GCU));
    }
    GCU *c = &st->cus[st->ncu++];
    memset(c, 0, sizeof(*c));
    c->off = u->offset;
    c->size = u->size;
    c->version = u->version;
    c->unit_type = u->unit_type;
    c->addr_size = u->addr_size;
    c->off_size = u->off_size;
    c->die_start = u->die_start;
    st->cur_cu = st->ncu - 1;
}

static void g_on_unit(void *ctx, const DVisUnit *u) { cu_push(ctx, u); }

static void cu_add_range(GCU *c, uint64_t start, uint64_t end) {
    if (c->nsubs == c->capsubs) {
        c->capsubs = c->capsubs ? c->capsubs * 2 : 8;
        c->subs = xrealloc(c->subs, c->capsubs * 2 * sizeof(uint64_t));
    }
    c->subs[c->nsubs * 2] = start;
    c->subs[c->nsubs * 2 + 1] = end;
    c->nsubs++;
}

static uint8_t name_kind(uint64_t tag) {
    switch (tag) {
    case 0x2e: /* DW_TAG_subprogram */
        return 3;
    case 0x34: /* DW_TAG_variable */
        return 2;
    case 0x02: /* class */
    case 0x04: /* enumeration_type */
    case 0x13: /* structure_type */
    case 0x16: /* typedef */
    case 0x17: /* union_type */
    case 0x24: /* base_type */
        return 1;
    case 0x39: /* namespace */
        return 4;
    default:
        return 0;
    }
}

static int want_name(uint64_t tag, int depth) {
    if (tag == 0x2e) return 1;
    if (depth <= 1) return name_kind(tag) != 0;
    return 0;
}

static void g_on_die(void *ctx, const DVisDie *d, const DVisUnit *u) {
    (void)u;
    GState *st = ctx;
    GCU *c = &st->cus[st->cur_cu];
    if (d->depth == 0) {
        c->has_low = d->has_low;
        c->low = d->low;
        c->has_high = d->has_high;
        c->high = d->high;
        c->high_is_addr = d->high_is_addr;
        c->has_ranges = d->has_ranges;
        c->ranges_is_index = d->ranges_is_index;
        c->ranges_off = d->ranges_off;
        c->rnglists_base = d->rnglists_base;
        c->addr_base = d->addr_base;
        return;
    }
    if (d->tag == 0x2e && d->has_low && d->has_high) {
        uint64_t end = d->high_is_addr ? d->high : d->low + d->high;
        if (d->low != 0 && end > d->low) cu_add_range(c, d->low, end);
    }
    if (d->name && d->name_len && want_name(d->tag, d->depth)) {
        uint8_t k = name_kind(d->tag);
        if (!k) return;
        if (st->nnames == st->capnames) {
            st->capnames = st->capnames ? st->capnames * 2 : 256;
            st->names = xrealloc(st->names, st->capnames * sizeof(GName));
        }
        GName *n = &st->names[st->nnames++];
        n->name = xmalloc(d->name_len + 1);
        memcpy(n->name, d->name, d->name_len);
        n->name[d->name_len] = 0;
        n->name_len = (uint32_t)d->name_len;
        n->kind = k;
        n->cu = (uint32_t)st->cur_cu;
    }
}

static uint32_t rd32(const uint8_t *p, size_t len, size_t off) {
    if (off + 4 > len) return 0;
    return (uint32_t)p[off] | ((uint32_t)p[off + 1] << 8) |
           ((uint32_t)p[off + 2] << 16) | ((uint32_t)p[off + 3] << 24);
}

static uint64_t rd_uleb(const uint8_t **pp, const uint8_t *end) {
    const uint8_t *p = *pp;
    uint64_t v = 0;
    int s = 0;
    while (p < end) {
        uint8_t b = *p++;
        if (s < 64) v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) break;
        s += 7;
    }
    *pp = p;
    return v;
}

static uint64_t rd_addr(const uint8_t **pp, const uint8_t *end, int n) {
    const uint8_t *p = *pp;
    if (p + n > end) { *pp = end; return 0; }
    uint64_t v = 0;
    for (int i = 0; i < n && i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
    *pp = p + n;
    return v;
}

typedef struct {
    uint64_t start, end;
} Pair;

typedef struct {
    Pair *v;
    size_t n, cap;
} PairVec;

static void pair_push(PairVec *a, uint64_t s, uint64_t e) {
    if (s == 0 || e <= s) return;
    if (a->n == a->cap) {
        a->cap = a->cap ? a->cap * 2 : 16;
        a->v = xrealloc(a->v, a->cap * sizeof(Pair));
    }
    a->v[a->n++] = (Pair){ s, e };
}

static uint64_t addr_at(const DbgSecs *ds, uint64_t base, uint64_t idx, int addr_size) {
    if (!ds->addr.p) return 0;
    uint64_t off = base + idx * (uint64_t)addr_size;
    if (off + (uint64_t)addr_size > ds->addr.len) return 0;
    uint64_t v = 0;
    for (int i = 0; i < addr_size && i < 8; i++) v |= (uint64_t)ds->addr.p[off + i] << (8 * i);
    return v;
}

static void read_ranges(const DbgSecs *ds, GCU *c, PairVec *out) {
    if (!c->has_ranges) return;
    int as = c->addr_size ? c->addr_size : 8;
    if (c->version >= 5) {
        if (!ds->rnglists.p) return;
        uint64_t off = c->ranges_off;
        if (c->ranges_is_index) {
            uint64_t slot = c->rnglists_base + off * 4;
            off = c->rnglists_base + rd32(ds->rnglists.p, ds->rnglists.len, (size_t)slot);
        }
        if (off >= ds->rnglists.len) return;
        const uint8_t *p = ds->rnglists.p + off;
        const uint8_t *end = ds->rnglists.p + ds->rnglists.len;
        uint64_t base = 0;
        for (;;) {
            if (p >= end) break;
            uint8_t kind = *p++;
            if (kind == 0) break;
            switch (kind) {
            case 1: {
                uint64_t idx = rd_uleb(&p, end);
                base = addr_at(ds, c->addr_base, idx, as);
                break;
            }
            case 2: {
                uint64_t a = addr_at(ds, c->addr_base, rd_uleb(&p, end), as);
                uint64_t b = addr_at(ds, c->addr_base, rd_uleb(&p, end), as);
                pair_push(out, base + a, base + b);
                break;
            }
            case 3: {
                uint64_t a = addr_at(ds, c->addr_base, rd_uleb(&p, end), as);
                uint64_t len = rd_uleb(&p, end);
                pair_push(out, base + a, base + a + len);
                break;
            }
            case 4: {
                uint64_t a = rd_uleb(&p, end);
                uint64_t b = rd_uleb(&p, end);
                pair_push(out, base + a, base + b);
                break;
            }
            case 5:
                base = rd_addr(&p, end, as);
                break;
            case 6: {
                uint64_t a = rd_addr(&p, end, as);
                uint64_t b = rd_addr(&p, end, as);
                pair_push(out, a, b);
                break;
            }
            case 7: {
                uint64_t a = rd_addr(&p, end, as);
                uint64_t len = rd_uleb(&p, end);
                pair_push(out, a, a + len);
                break;
            }
            default:
                return;
            }
        }
        return;
    }
    if (!ds->ranges.p) return;
    if (c->ranges_off + 16 > ds->ranges.len) return;
    const uint8_t *p = ds->ranges.p + c->ranges_off;
    const uint8_t *end = ds->ranges.p + ds->ranges.len;
    uint64_t base = 0;
    while (p + 16 <= end) {
        uint64_t s = rd_addr(&p, end, 8);
        uint64_t e = rd_addr(&p, end, 8);
        if (s == 0 && e == 0) break;
        if (s == UINT64_MAX) { base = e; continue; }
        pair_push(out, base + s, base + e);
    }
}

typedef struct {
    uint64_t start, end;
    uint32_t cu;
} GRange;

static int range_cmp(const void *a, const void *b) {
    const GRange *x = a, *y = b;
    if (x->start != y->start) return x->start < y->start ? -1 : 1;
    if (x->end != y->end) return x->end < y->end ? -1 : 1;
    return x->cu < y->cu ? -1 : (x->cu > y->cu);
}

typedef struct {
    char *name;
    uint32_t name_len;
    uint32_t *vals;
    size_t nvals, capvals;
} UName;

static uint32_t gdb_hash(const char *s, uint32_t len) {
    uint32_t h = 0;
    for (uint32_t i = 0; i < len; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c >= 'A' && c <= 'Z') c = (uint8_t)(c - 'A' + 'a');
        h = h * 67u + (uint32_t)c - 113u;
    }
    return h;
}

static uint32_t name_bytes_hash(const char *s, uint32_t len) {
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < len; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

static void uname_push(UName *u, uint32_t v) {
    for (size_t i = 0; i < u->nvals; i++)
        if (u->vals[i] == v) return;
    if (u->nvals == u->capvals) {
        u->capvals = u->capvals ? u->capvals * 2 : 4;
        u->vals = xrealloc(u->vals, u->capvals * sizeof(uint32_t));
    }
    u->vals[u->nvals++] = v;
}

static int u32_cmp(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : (x > y);
}

void gdb_index_build(Link *l) {
    DbgSecs ds;
    dwarf_sections(l, &ds);
    if (!ds.info.p || !ds.abbrev.p) return;

    GState st;
    memset(&st, 0, sizeof(st));
    st.ds = &ds;
    DwarfVisitor v;
    memset(&v, 0, sizeof(v));
    v.ctx = &st;
    v.on_unit = g_on_unit;
    v.on_die = g_on_die;
    dwarf_run_info(&ds, &v);
    if (!st.ncu) return;

    PairVec *pvs = xcalloc(st.ncu, sizeof(PairVec));
    size_t nranges = 0;
    for (size_t i = 0; i < st.ncu; i++) {
        GCU *c = &st.cus[i];
        read_ranges(&ds, c, &pvs[i]);
        if (pvs[i].n == 0 && c->has_low && c->has_high) {
            uint64_t end = c->high_is_addr ? c->high : c->low + c->high;
            pair_push(&pvs[i], c->low, end);
        }
        if (pvs[i].n == 0) {
            for (size_t j = 0; j < c->nsubs; j++)
                pair_push(&pvs[i], c->subs[j * 2], c->subs[j * 2 + 1]);
        }
        nranges += pvs[i].n;
    }
    GRange *ranges = xcalloc(nranges ? nranges : 1, sizeof(GRange));
    size_t ri = 0;
    for (size_t i = 0; i < st.ncu; i++)
        for (size_t j = 0; j < pvs[i].n; j++) {
            GRange r = { pvs[i].v[j].start, pvs[i].v[j].end, (uint32_t)i };
            if (r.start != 0 && r.end > r.start) ranges[ri++] = r;
        }
    nranges = ri;
    qsort(ranges, nranges, sizeof(GRange), range_cmp);

    size_t nt_slots = 1;
    while (nt_slots < st.nnames * 2 + 16) nt_slots <<= 1;
    uint32_t *nt = xmalloc(nt_slots * sizeof(uint32_t));
    for (size_t i = 0; i < nt_slots; i++) nt[i] = UINT32_MAX;
    UName *uniq = NULL;
    size_t nuniq = 0, capuniq = 0;
    for (size_t i = 0; i < st.nnames; i++) {
        GName *g = &st.names[i];
        uint32_t h = name_bytes_hash(g->name, g->name_len);
        size_t mask = nt_slots - 1;
        size_t idx = h & mask;
        uint32_t e;
        for (;;) {
            e = nt[idx];
            if (e == UINT32_MAX) {
                if (nuniq == capuniq) {
                    capuniq = capuniq ? capuniq * 2 : 64;
                    uniq = xrealloc(uniq, capuniq * sizeof(UName));
                }
                UName *un = &uniq[nuniq];
                memset(un, 0, sizeof(*un));
                un->name = g->name;
                un->name_len = g->name_len;
                g->name = NULL;
                nt[idx] = (uint32_t)nuniq;
                e = (uint32_t)nuniq;
                nuniq++;
                break;
            }
            UName *un = &uniq[e];
            if (un->name_len == g->name_len && memcmp(un->name, g->name, g->name_len) == 0)
                break;
            idx = (idx + 1) & mask;
        }
        uname_push(&uniq[e], ((uint32_t)g->kind << 24) | g->cu);
    }
    free(nt);

    uint64_t type_bytes = 0, name_bytes = 0;
    for (size_t i = 0; i < nuniq; i++) {
        qsort(uniq[i].vals, uniq[i].nvals, sizeof(uint32_t), u32_cmp);
        type_bytes += (uniq[i].nvals + 1) * 4;
        name_bytes += uniq[i].name_len + 1;
    }
    size_t ht_size = 1;
    while (ht_size < nuniq * 5 / 4 + 1) ht_size <<= 1;
    uint64_t header_size = 24;
    uint64_t cu_list_off = header_size;
    uint64_t tu_list_off = cu_list_off + st.ncu * 16;
    uint64_t ranges_off = tu_list_off;
    uint64_t symtab_off = ranges_off + nranges * 20;
    uint64_t const_off = symtab_off + ht_size * 8;
    uint64_t total = const_off + type_bytes + name_bytes;

    Buf out = { 0 };
    buf_zero(&out, (size_t)total);
    uint32_t *w = (uint32_t *)out.p;
    w[0] = 7;
    w[1] = (uint32_t)cu_list_off;
    w[2] = (uint32_t)tu_list_off;
    w[3] = (uint32_t)ranges_off;
    w[4] = (uint32_t)symtab_off;
    w[5] = (uint32_t)const_off;

    uint8_t *p = out.p;
    for (size_t i = 0; i < st.ncu; i++) {
        uint64_t *q = (uint64_t *)(p + cu_list_off + i * 16);
        q[0] = st.cus[i].off;
        q[1] = st.cus[i].size;
    }
    for (size_t i = 0; i < nranges; i++) {
        uint8_t *q = p + ranges_off + i * 20;
        uint64_t s = ranges[i].start, e = ranges[i].end;
        uint32_t ci = ranges[i].cu;
        memcpy(q, &s, 8);
        memcpy(q + 8, &e, 8);
        memcpy(q + 16, &ci, 4);
    }

    uint8_t *cp = p + const_off;
    uint64_t *vec_off = xcalloc(nuniq ? nuniq : 1, sizeof(uint64_t));
    uint64_t *nm_off = xcalloc(nuniq ? nuniq : 1, sizeof(uint64_t));
    uint64_t tcur = 0, ncur = type_bytes;
    for (size_t i = 0; i < nuniq; i++) {
        vec_off[i] = tcur;
        nm_off[i] = ncur;
        uint32_t *tw = (uint32_t *)(cp + tcur);
        tw[0] = (uint32_t)uniq[i].nvals;
        for (size_t j = 0; j < uniq[i].nvals; j++) tw[1 + j] = uniq[i].vals[j];
        tcur += (uniq[i].nvals + 1) * 4;
        memcpy(cp + ncur, uniq[i].name, uniq[i].name_len);
        cp[ncur + uniq[i].name_len] = 0;
        ncur += uniq[i].name_len + 1;
    }

    uint32_t *ht = (uint32_t *)(p + symtab_off);
    size_t mask = ht_size - 1;
    for (size_t i = 0; i < nuniq; i++) {
        uint32_t h = gdb_hash(uniq[i].name, uniq[i].name_len);
        size_t idx = h & mask;
        size_t step = (((size_t)h * 17u) & mask) | 1;
        while (ht[idx * 2] != 0 || ht[idx * 2 + 1] != 0) idx = (idx + step) & mask;
        ht[idx * 2] = (uint32_t)nm_off[i];
        ht[idx * 2 + 1] = (uint32_t)vec_off[i];
    }

    OutSection *g = &l->os[l->gdb_index_id];
    g->gen = out;
    g->size = out.len;
    g->present = 1;

    for (size_t i = 0; i < nuniq; i++) {
        free(uniq[i].name);
        free(uniq[i].vals);
    }
    free(uniq);
    free(vec_off);
    free(nm_off);
    for (size_t i = 0; i < st.ncu; i++) {
        free(pvs[i].v);
        free(st.cus[i].subs);
    }
    free(pvs);
    free(ranges);
    for (size_t i = 0; i < st.nnames; i++) free(st.names[i].name);
    free(st.names);
    free(st.cus);
}
