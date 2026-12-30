/* Minimal DWARF reader shared by --gdb-index and --compact-debug. */
#include "dwarf.h"

static DW sec_find(Link *l, const char *name) {
    for (int id = OS_COUNT; id < l->nos; id++) {
        OutSection *o = &l->os[id];
        if (!o->present) continue;
        if (strcmp(o->name, name) == 0) return (DW){ o->gen.p, o->gen.len };
    }
    return (DW){ 0, 0 };
}

void dwarf_sections(Link *l, DbgSecs *d) {
    d->info = sec_find(l, ".debug_info");
    d->abbrev = sec_find(l, ".debug_abbrev");
    d->str = sec_find(l, ".debug_str");
    d->line_str = sec_find(l, ".debug_line_str");
    d->ranges = sec_find(l, ".debug_ranges");
    d->rnglists = sec_find(l, ".debug_rnglists");
    d->addr = sec_find(l, ".debug_addr");
    d->str_offsets = sec_find(l, ".debug_str_offsets");
    d->types = sec_find(l, ".debug_types");
}

size_t dwarf_sec_len(const DW *d) { return d->len; }
const uint8_t *dwarf_sec_data(const DW *d) { return d->p; }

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

static int64_t rd_sleb(const uint8_t **pp, const uint8_t *end) {
    const uint8_t *p = *pp;
    uint64_t v = 0;
    int s = 0;
    uint8_t b = 0;
    while (p < end) {
        b = *p++;
        if (s < 64) v |= (uint64_t)(b & 0x7f) << s;
        s += 7;
        if (!(b & 0x80)) break;
    }
    if (s < 64 && (b & 0x40)) v |= ~0ULL << s;
    *pp = p;
    return (int64_t)v;
}

static uint64_t rd_fixed(const uint8_t **pp, const uint8_t *end, int n) {
    const uint8_t *p = *pp;
    if (p + n > end) { *pp = end; return 0; }
    uint64_t v = 0;
    for (int i = 0; i < n; i++) v |= (uint64_t)p[i] << (8 * i);
    *pp = p + n;
    return v;
}

static uint16_t rd16(const uint8_t *p, size_t len, size_t off) {
    if (off + 2 > len) return 0;
    return (uint16_t)(p[off] | (p[off + 1] << 8));
}

static uint32_t rd32(const uint8_t *p, size_t len, size_t off) {
    if (off + 4 > len) return 0;
    return (uint32_t)p[off] | ((uint32_t)p[off + 1] << 8) |
           ((uint32_t)p[off + 2] << 16) | ((uint32_t)p[off + 3] << 24);
}

static uint64_t rd64(const uint8_t *p, size_t len, size_t off) {
    if (off + 8 > len) return 0;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)p[off + i] << (8 * i);
    return v;
}

typedef struct {
    uint32_t attr;
    uint32_t form;
    int64_t implicit;
} DAttr;

typedef struct {
    uint64_t code;
    uint64_t tag;
    int children;
    DAttr *attrs;
    int nattrs;
    int capattrs;
} DAbbrev;

typedef struct {
    DAbbrev *a;
    int n;
    int cap;
} AbbrevTable;

static void abbrev_free(AbbrevTable *t) {
    for (int i = 0; i < t->n; i++) free(t->a[i].attrs);
    free(t->a);
}

static AbbrevTable parse_abbrevs(const uint8_t *base, size_t len, uint64_t off) {
    AbbrevTable t = { 0 };
    if (!base || off >= len) return t;
    const uint8_t *p = base + off, *end = base + len;
    for (;;) {
        if (p >= end) break;
        uint64_t code = rd_uleb(&p, end);
        if (code == 0) break;
        DAbbrev ab;
        memset(&ab, 0, sizeof(ab));
        ab.code = code;
        ab.tag = rd_uleb(&p, end);
        if (p >= end) break;
        ab.children = *p++;
        for (;;) {
            if (p >= end) break;
            uint64_t attr = rd_uleb(&p, end);
            uint64_t form = rd_uleb(&p, end);
            if (attr == 0 && form == 0) break;
            if (ab.nattrs == ab.capattrs) {
                ab.capattrs = ab.capattrs ? ab.capattrs * 2 : 8;
                ab.attrs = xrealloc(ab.attrs, (size_t)ab.capattrs * sizeof(DAttr));
            }
            DAttr *da = &ab.attrs[ab.nattrs++];
            da->attr = (uint32_t)attr;
            da->form = (uint32_t)form;
            da->implicit = 0;
            if (form == 0x21) da->implicit = rd_sleb(&p, end);
        }
        if (t.n == t.cap) {
            t.cap = t.cap ? t.cap * 2 : 16;
            t.a = xrealloc(t.a, (size_t)t.cap * sizeof(DAbbrev));
        }
        t.a[t.n++] = ab;
    }
    return t;
}

static DAbbrev *abbrev_find(AbbrevTable *t, uint64_t code) {
    for (int i = 0; i < t->n; i++)
        if (t->a[i].code == code) return &t->a[i];
    return NULL;
}

static const char *str_at(const DW *sec, uint64_t off) {
    if (!sec->p || off >= sec->len) return NULL;
    const char *s = (const char *)sec->p + off;
    size_t max = sec->len - (size_t)off;
    if (!memchr(s, 0, max)) return NULL;
    return s;
}

static uint64_t addr_index(const DbgSecs *ds, uint64_t base, uint64_t idx, int addr_size) {
    if (!ds->addr.p) return 0;
    uint64_t off = base + idx * (uint64_t)addr_size;
    if (off + (uint64_t)addr_size > ds->addr.len) return 0;
    uint64_t v = 0;
    for (int i = 0; i < addr_size && i < 8; i++) v |= (uint64_t)ds->addr.p[off + i] << (8 * i);
    return v;
}

static void run_units(const DbgSecs *ds, DwarfVisitor *v, const DW *sec) {
    if (!sec->p || sec->len < 4) return;
    size_t pos = 0;
    while (pos + 4 <= sec->len) {
        uint64_t unit_off = pos;
        uint32_t l32 = rd32(sec->p, sec->len, pos);
        int off_size = 4;
        uint64_t ulen;
        size_t hdr;
        if (l32 == 0xffffffff) {
            off_size = 8;
            ulen = rd64(sec->p, sec->len, pos + 4);
            hdr = pos + 12;
        } else {
            ulen = l32;
            hdr = pos + 4;
        }
        if (ulen == 0 || hdr + ulen > sec->len) break;
        size_t unit_end = hdr + (size_t)ulen;
        uint16_t ver = rd16(sec->p, sec->len, hdr);
        DVisUnit u;
        memset(&u, 0, sizeof(u));
        u.offset = unit_off;
        u.size = (unit_end - pos);
        u.version = ver;
        u.off_size = off_size;
        size_t hp = hdr + 2;
        uint64_t abbrev_off = 0;
        if (ver >= 5) {
            if (hp + 2 + off_size > unit_end) break;
            u.unit_type = sec->p[hp++];
            u.addr_size = sec->p[hp++];
            abbrev_off = off_size == 4 ? (uint64_t)rd32(sec->p, sec->len, hp)
                                       : rd64(sec->p, sec->len, hp);
            hp += (size_t)off_size;
            if (u.unit_type == 2 || u.unit_type == 6) {
                u.signature = rd64(sec->p, sec->len, hp);
                hp += 8;
                u.type_off = off_size == 4 ? (uint64_t)rd32(sec->p, sec->len, hp)
                                           : rd64(sec->p, sec->len, hp);
                hp += (size_t)off_size;
            }
        } else {
            if (hp + off_size + 1 > unit_end) break;
            u.addr_size = 0;
            abbrev_off = off_size == 4 ? (uint64_t)rd32(sec->p, sec->len, hp)
                                       : rd64(sec->p, sec->len, hp);
            hp += (size_t)off_size;
            u.addr_size = sec->p[hp++];
        }
        if (u.addr_size == 0 || u.addr_size > 8) u.addr_size = 8;
        u.die_start = hp;
        if (v->on_unit) v->on_unit(v->ctx, &u);

        AbbrevTable at = parse_abbrevs(ds->abbrev.p, ds->abbrev.len, abbrev_off);
        const uint8_t *p = sec->p + u.die_start;
        const uint8_t *end = sec->p + unit_end;
        int depth = 0;
        uint64_t str_offsets_base = 0, addr_base = 0, rnglists_base = 0;
        int bases_set = 0;
        while (p < end) {
            const uint8_t *die_start = p;
            uint64_t code = rd_uleb(&p, end);
            if (code == 0) {
                if (depth > 0) depth--;
                continue;
            }
            DAbbrev *ab = abbrev_find(&at, code);
            if (!ab) break;
            DVisDie d;
            memset(&d, 0, sizeof(d));
            d.tag = ab->tag;
            d.depth = depth;
            d.version = ver;
            d.addr_size = u.addr_size;
            d.off_size = off_size;
            d.is_cu = (depth == 0 && (ab->tag == 0x11 || ab->tag == 0x4a));
            if (!bases_set) {
                /* sensible defaults when the base attribute follows the values */
                str_offsets_base = 8;
                addr_base = 8;
                rnglists_base = 0;
            }
            for (int ai = 0; ai < ab->nattrs; ai++) {
                DAttr *da = &ab->attrs[ai];
                uint32_t form = da->form;
                uint64_t uval = 0;
                int64_t sval = 0;
                const char *sp = NULL;
                uint64_t stroff = 0;
                int is_strp = 0;
                const char *inline_str = NULL;
                const uint8_t *valpos = p;
                while (form == 0x16) {
                    form = (uint32_t)rd_uleb(&p, end);
                    valpos = p;
                }
                switch (form) {
                case 0x01:
                    uval = rd_fixed(&p, end, u.addr_size);
                    break;
                case 0x17:
                    uval = rd_fixed(&p, end, off_size);
                    break;
                case 0x1d:
                    rd_fixed(&p, end, off_size);
                    break;
                case 0x1f:
                    stroff = rd_fixed(&p, end, off_size);
                    is_strp = 2;
                    break;
                case 0x03: {
                    uint64_t n = rd_fixed(&p, end, 2);
                    if (p + n > end) { p = end; break; }
                    p += n;
                    break;
                }
                case 0x04: {
                    uint64_t n = rd_fixed(&p, end, 4);
                    if (p + n > end) { p = end; break; }
                    p += n;
                    break;
                }
                case 0x05:
                    uval = rd_fixed(&p, end, 2);
                    break;
                case 0x06:
                    uval = rd_fixed(&p, end, 4);
                    break;
                case 0x07:
                    uval = rd_fixed(&p, end, 8);
                    break;
                case 0x09: {
                    uint64_t n = rd_uleb(&p, end);
                    if (p + n > end) { p = end; break; }
                    p += n;
                    break;
                }
                case 0x0a: {
                    uint64_t n = rd_fixed(&p, end, 1);
                    if (p + n > end) { p = end; break; }
                    p += n;
                    break;
                }
                case 0x0b:
                    uval = rd_fixed(&p, end, 1);
                    break;
                case 0x08: {
                    inline_str = (const char *)p;
                    while (p < end && *p) p++;
                    if (p < end) p++;
                    break;
                }
                case 0x0c:
                    uval = rd_fixed(&p, end, 1);
                    break;
                case 0x0d:
                    sval = rd_sleb(&p, end);
                    uval = (uint64_t)sval;
                    break;
                case 0x0e:
                    stroff = rd_fixed(&p, end, off_size);
                    is_strp = 1;
                    break;
                case 0x0f:
                    uval = rd_uleb(&p, end);
                    break;
                case 0x10:
                    if (ver == 2) rd_fixed(&p, end, u.addr_size);
                    else rd_fixed(&p, end, off_size);
                    break;
                case 0x11:
                    p += 1; if (p > end) p = end;
                    break;
                case 0x12:
                    rd_fixed(&p, end, 2);
                    break;
                case 0x13:
                    rd_fixed(&p, end, 4);
                    break;
                case 0x14:
                    rd_fixed(&p, end, 8);
                    break;
                case 0x15:
                    rd_uleb(&p, end);
                    break;
                case 0x18: {
                    uint64_t n = rd_uleb(&p, end);
                    if (p + n > end) { p = end; break; }
                    p += n;
                    break;
                }
                case 0x19:
                    uval = 1;
                    break;
                case 0x1a: {
                    uint64_t idx = rd_uleb(&p, end);
                    if (ds->str_offsets.p) {
                        uint64_t off = str_offsets_base + idx * (uint64_t)off_size;
                        if (off + (uint64_t)off_size <= ds->str_offsets.len)
                            stroff = off_size == 4 ? (uint64_t)rd32(ds->str_offsets.p, ds->str_offsets.len, off)
                                                   : rd64(ds->str_offsets.p, ds->str_offsets.len, off);
                        is_strp = 1;
                    }
                    break;
                }
                case 0x1b: {
                    uint64_t idx = rd_uleb(&p, end);
                    uval = addr_index(ds, addr_base, idx, u.addr_size);
                    break;
                }
                case 0x1c:
                    rd_fixed(&p, end, 4);
                    break;
                case 0x1e:
                    p = (p + 16 <= end) ? p + 16 : end;
                    break;
                case 0x20:
                    rd_fixed(&p, end, 8);
                    break;
                case 0x21:
                    uval = (uint64_t)da->implicit;
                    sval = da->implicit;
                    break;
                case 0x22:
                    rd_uleb(&p, end);
                    break;
                case 0x23:
                    uval = rd_uleb(&p, end);
                    break;
                case 0x24:
                    rd_fixed(&p, end, 8);
                    break;
                case 0x25:
                    uval = rd_fixed(&p, end, 1);
                    break;
                case 0x26:
                    uval = rd_fixed(&p, end, 2);
                    break;
                case 0x27:
                    uval = rd_fixed(&p, end, 3);
                    break;
                case 0x28:
                    uval = rd_fixed(&p, end, 4);
                    break;
                case 0x29:
                    uval = addr_index(ds, addr_base, rd_fixed(&p, end, 1), u.addr_size);
                    break;
                case 0x2a:
                    uval = addr_index(ds, addr_base, rd_fixed(&p, end, 2), u.addr_size);
                    break;
                case 0x2b:
                    uval = addr_index(ds, addr_base, rd_fixed(&p, end, 3), u.addr_size);
                    break;
                case 0x2c:
                    uval = addr_index(ds, addr_base, rd_fixed(&p, end, 4), u.addr_size);
                    break;
                case 0x1f01:
                    uval = addr_index(ds, addr_base, rd_uleb(&p, end), u.addr_size);
                    break;
                case 0x1f02: {
                    uint64_t idx = rd_uleb(&p, end);
                    if (ds->str_offsets.p) {
                        uint64_t off = str_offsets_base + idx * (uint64_t)off_size;
                        if (off + (uint64_t)off_size <= ds->str_offsets.len)
                            stroff = off_size == 4 ? (uint64_t)rd32(ds->str_offsets.p, ds->str_offsets.len, off)
                                                   : rd64(ds->str_offsets.p, ds->str_offsets.len, off);
                        is_strp = 1;
                    }
                    break;
                }
                case 0x1f20:
                    rd_fixed(&p, end, 4);
                    break;
                case 0x1f21:
                    rd_fixed(&p, end, 8);
                    break;
                default:
                    /* unknown form: stop this DIE */
                    p = end;
                    break;
                }
                if (is_strp == 1 && v->on_strp) v->on_strp(v->ctx, stroff);
                if (is_strp == 1 && v->patch && v->str_map && stroff < v->str_map_n &&
                    valpos + off_size <= end) {
                    uint32_t noff = v->str_map[stroff];
                    if (noff != UINT32_MAX) {
                        if (off_size == 4) {
                            uint8_t *q = (uint8_t *)valpos;
                            q[0] = (uint8_t)noff; q[1] = (uint8_t)(noff >> 8);
                            q[2] = (uint8_t)(noff >> 16); q[3] = (uint8_t)(noff >> 24);
                        } else {
                            uint8_t *q = (uint8_t *)valpos;
                            for (int k = 0; k < 4; k++) q[k] = 0;
                            q[4] = (uint8_t)noff; q[5] = (uint8_t)(noff >> 8);
                            q[6] = (uint8_t)(noff >> 16); q[7] = (uint8_t)(noff >> 24);
                        }
                    }
                }
                if (is_strp == 1) sp = str_at(&ds->str, stroff);
                if (is_strp == 2) sp = str_at(&ds->line_str, stroff);
                if (inline_str) sp = inline_str;

                switch (da->attr) {
                case 0x03: /* DW_AT_name */
                    if (sp) { d.name = sp; d.name_len = strlen(sp); }
                    break;
                case 0x10: /* DW_AT_stmt_list */
                    break;
                case 0x11: /* DW_AT_low_pc */
                    d.has_low = 1;
                    d.low = uval;
                    break;
                case 0x12: /* DW_AT_high_pc */
                    d.has_high = 1;
                    d.high = uval;
                    d.high_is_addr = (form == 0x01 || form == 0x1b || (form >= 0x29 && form <= 0x2c) ||
                                      form == 0x1f01);
                    break;
                case 0x55: /* DW_AT_ranges */
                    d.has_ranges = 1;
                    d.ranges_off = uval;
                    d.ranges_is_index = (form == 0x23);
                    break;
                case 0x72: /* DW_AT_str_offsets_base */
                    str_offsets_base = uval;
                    bases_set = 1;
                    break;
                case 0x73: /* DW_AT_addr_base */
                    addr_base = uval;
                    bases_set = 1;
                    break;
                case 0x74: /* DW_AT_rnglists_base */
                    rnglists_base = uval;
                    bases_set = 1;
                    break;
                default:
                    break;
                }
            }
            if (p <= die_start) break;
            d.str_offsets_base = str_offsets_base;
            d.addr_base = addr_base;
            d.rnglists_base = rnglists_base;
            if (v->on_die) v->on_die(v->ctx, &d, &u);
            if (ab->children) depth++;
        }
        abbrev_free(&at);
        pos = unit_end;
    }
}

void dwarf_run_info(const DbgSecs *ds, DwarfVisitor *v) { run_units(ds, v, &ds->info); }
void dwarf_run_types(const DbgSecs *ds, DwarfVisitor *v) { run_units(ds, v, &ds->types); }
