#include "tld.h"

typedef struct {
    uint64_t pc;
    uint64_t fde;
} EhEntry;

typedef struct {
    uint64_t offset;
    uint8_t enc;
} EhCie;

static uint64_t read_uleb(const uint8_t *b, size_t end, size_t *pos) {
    uint64_t v = 0;
    int shift = 0;
    while (*pos < end) {
        uint8_t c = b[(*pos)++];
        v |= (uint64_t)(c & 0x7f) << shift;
        if (!(c & 0x80)) break;
        shift += 7;
    }
    return v;
}

static int64_t read_sleb(const uint8_t *b, size_t end, size_t *pos) {
    uint64_t v = 0;
    int shift = 0;
    uint8_t c = 0;
    while (*pos < end) {
        c = b[(*pos)++];
        v |= (uint64_t)(c & 0x7f) << shift;
        shift += 7;
        if (!(c & 0x80)) break;
    }
    if (shift < 64 && (c & 0x40)) v |= ~0ULL << shift;
    return (int64_t)v;
}

static int enc_size(uint8_t enc) {
    switch (enc & 0x0f) {
    case 0x00: return 8;
    case 0x02: return 2;
    case 0x03: return 4;
    case 0x04: return 8;
    case 0x0a: return 2;
    case 0x0b: return 4;
    case 0x0c: return 8;
    default: return 0;
    }
}

static int skip_encoded(const uint8_t *b, size_t end, size_t *pos, uint8_t enc) {
    if (enc == 0xff) return 0;
    switch (enc & 0x0f) {
    case 0x01: read_uleb(b, end, pos); return 0;
    case 0x09: read_sleb(b, end, pos); return 0;
    default: {
        int n = enc_size(enc);
        if (*pos + (size_t)n > end) return -1;
        *pos += (size_t)n;
        return 0;
    }
    }
}

static int read_encoded(const uint8_t *b, size_t end, size_t *pos, uint8_t enc,
                        uint64_t field_vaddr, int64_t *out) {
    if (enc == 0xff) return -1;
    size_t s = *pos;
    int64_t v = 0;
    switch (enc & 0x0f) {
    case 0x01: v = (int64_t)read_uleb(b, end, pos); break;
    case 0x09: v = read_sleb(b, end, pos); break;
    case 0x00: {
        if (s + 8 > end) return -1;
        uint64_t u;
        memcpy(&u, b + s, 8);
        *pos = s + 8;
        v = (int64_t)u;
        break;
    }
    case 0x02:
    case 0x0a: {
        if (s + 2 > end) return -1;
        if ((enc & 0x0f) == 0x0a) { int16_t t; memcpy(&t, b + s, 2); v = t; }
        else { uint16_t t; memcpy(&t, b + s, 2); v = t; }
        *pos = s + 2;
        break;
    }
    case 0x03:
    case 0x0b: {
        if (s + 4 > end) return -1;
        if ((enc & 0x0f) == 0x0b) { int32_t t; memcpy(&t, b + s, 4); v = t; }
        else { uint32_t t; memcpy(&t, b + s, 4); v = t; }
        *pos = s + 4;
        break;
    }
    case 0x04:
    case 0x0c: {
        if (s + 8 > end) return -1;
        uint64_t u;
        memcpy(&u, b + s, 8);
        *pos = s + 8;
        v = (int64_t)u;
        break;
    }
    default:
        return -1;
    }
    switch (enc & 0x70) {
    case 0x10: v += (int64_t)field_vaddr; break;
    case 0x00: break;
    default: break;
    }
    *out = v;
    return 0;
}

static int parse_cie(const uint8_t *b, size_t end, size_t p, uint8_t *enc_out) {
    uint8_t enc = 0x00;
    if (p + 9 > end) return -1;
    uint32_t len;
    memcpy(&len, b + p, 4);
    if (len == 0 || len == 0xffffffffu) return -1;
    size_t e = p + 4 + len;
    if (e > end) return -1;
    size_t q = p + 8;
    if (q >= e) return -1;
    uint8_t version = b[q++];
    const char *aug = (const char *)(b + q);
    while (q < e && b[q]) q++;
    if (q >= e) return -1;
    q++;
    if (version >= 4) {
        if (q + 2 > e) return -1;
        q += 2;
    }
    read_uleb(b, e, &q);
    read_sleb(b, e, &q);
    if (version == 1) { if (q >= e) return -1; q++; }
    else read_uleb(b, e, &q);
    if (aug[0] == 'z') {
        uint64_t alen = read_uleb(b, e, &q);
        size_t aend = q + (size_t)alen;
        if (aend > e) return -1;
        for (const char *ap = aug + 1; *ap; ap++) {
            if (*ap == 'L') {
                if (q >= aend) break;
                q++;
            } else if (*ap == 'P') {
                if (q >= aend) break;
                uint8_t penc = b[q++];
                if (skip_encoded(b, aend, &q, penc) < 0) break;
            } else if (*ap == 'R') {
                if (q >= aend) break;
                enc = b[q++];
            } else if (*ap == 'S' || *ap == 'B' || *ap == 'G') {
                /* no augmentation data */
            } else {
                break;
            }
        }
    }
    *enc_out = enc;
    return 0;
}

typedef struct {
    EhCie *cies;
    size_t ncies, capcies;
    size_t *cie_map; /* open-addressed index: cies slot + 1, 0 empty */
    size_t cie_map_cap;
    EhEntry *ents;
    size_t nents, capents;
} EhParse;

static size_t eh_hash_cie(uint64_t off) {
    off *= 0x9e3779b97f4a7c15ULL;
    return (size_t)(off ^ (off >> 32));
}

static void eh_index_cie(EhParse *ep, size_t slot) {
    if (ep->cie_map_cap <= ep->ncies * 2) {
        size_t ncap = ep->cie_map_cap ? ep->cie_map_cap * 2 : 32;
        size_t *map = xcalloc(ncap, sizeof(size_t));
        for (size_t i = 0; i < ep->ncies; i++) {
            size_t h = eh_hash_cie(ep->cies[i].offset) & (ncap - 1);
            while (map[h]) h = (h + 1) & (ncap - 1);
            map[h] = i + 1;
        }
        free(ep->cie_map);
        ep->cie_map = map;
        ep->cie_map_cap = ncap;
    }
    size_t h = eh_hash_cie(ep->cies[slot].offset) & (ep->cie_map_cap - 1);
    while (ep->cie_map[h]) h = (h + 1) & (ep->cie_map_cap - 1);
    ep->cie_map[h] = slot + 1;
}

static void eh_add_cie(EhParse *ep, uint64_t off, uint8_t enc) {
    if (ep->ncies == ep->capcies) {
        ep->capcies = ep->capcies ? ep->capcies * 2 : 16;
        ep->cies = xrealloc(ep->cies, ep->capcies * sizeof(EhCie));
    }
    ep->cies[ep->ncies].offset = off;
    ep->cies[ep->ncies].enc = enc;
    eh_index_cie(ep, ep->ncies);
    ep->ncies++;
}

static int eh_find_cie(EhParse *ep, uint64_t off, uint8_t *enc) {
    if (!ep->cie_map_cap) return -1;
    size_t h = eh_hash_cie(off) & (ep->cie_map_cap - 1);
    while (ep->cie_map[h]) {
        EhCie *c = &ep->cies[ep->cie_map[h] - 1];
        if (c->offset == off) { *enc = c->enc; return 0; }
        h = (h + 1) & (ep->cie_map_cap - 1);
    }
    return -1;
}

static void eh_add_ent(EhParse *ep, uint64_t pc, uint64_t fde) {
    if (ep->nents == ep->capents) {
        ep->capents = ep->capents ? ep->capents * 2 : 16;
        ep->ents = xrealloc(ep->ents, ep->capents * sizeof(EhEntry));
    }
    ep->ents[ep->nents].pc = pc;
    ep->ents[ep->nents].fde = fde;
    ep->nents++;
}

static int eh_parse(const uint8_t *b, size_t len, uint64_t base, int resolve, EhParse *ep) {
    size_t p = 0;
    while (p + 4 <= len) {
        uint32_t elen;
        memcpy(&elen, b + p, 4);
        if (elen == 0) { p += 4; continue; }
        if (elen == 0xffffffffu) return -1;
        size_t e = p + 4 + elen;
        if (elen < 4) break;
        if (e > len) e = len;
        uint32_t ident;
        memcpy(&ident, b + p + 4, 4);
        if (ident == 0) {
            uint8_t enc = 0;
            if (parse_cie(b, len, p, &enc) == 0) eh_add_cie(ep, p, enc);
            p = e;
            continue;
        }
        uint64_t cie_off = (uint64_t)(p + 4) - ident;
        uint8_t enc = 0;
        if (eh_find_cie(ep, cie_off, &enc) == 0) {
            if (resolve) {
                size_t q = p + 8;
                int64_t pc = 0;
                if (read_encoded(b, e, &q, enc, base + q, &pc) == 0) {
                    int64_t range = 0;
                    read_encoded(b, e, &q, (uint8_t)(enc & 0x0f), base + q, &range);
                    eh_add_ent(ep, (uint64_t)pc, base + p);
                }
            } else {
                eh_add_ent(ep, 0, 0);
            }
        }
        p = e;
    }
    return 0;
}

static int eh_count_fdes(Link *l) {
    OutSection *os = &l->os[OS_EH_FRAME];
    int total = 0;
    for (size_t i = 0; i < os->nins; i++) {
        InputSection *is = os->ins[i];
        const uint8_t *b = is->data;
        size_t len = (size_t)is->copy_size;
        if (!b || !len) continue;
        size_t p = 0;
        while (p + 4 <= len) {
            uint32_t elen;
            memcpy(&elen, b + p, 4);
            if (elen == 0) { p += 4; continue; }
            if (elen == 0xffffffffu) break;
            if (elen < 4) break;
            size_t e = p + 4 + elen;
            if (e > len) e = len;
            uint32_t ident;
            memcpy(&ident, b + p + 4, 4);
            if (ident != 0) total++;
            p = e;
        }
    }
    return total;
}

void eh_frame_prepare(Link *l) {
    OutSection *eh = &l->os[OS_EH_FRAME];
    OutSection *hdr = &l->os[OS_EH_FRAME_HDR];
    hdr->present = 0;
    hdr->size = 0;
    if (!l->opt.eh_frame_hdr) return;
    if (l->script) return;
    if (!eh->present || eh->nins == 0) return;
    int nfde = eh_count_fdes(l);
    hdr->size = 12 + 8 * (uint64_t)nfde;
    hdr->present = 1;
}

static void sort_eh_entries(EhEntry *ents, size_t n) {
    if (n < 2) return;
    uint64_t mn = ents[0].pc, mx = ents[0].pc;
    for (size_t i = 1; i < n; i++) {
        if (ents[i].pc < mn) mn = ents[i].pc;
        if (ents[i].pc > mx) mx = ents[i].pc;
    }
    int passes = ((mx - mn) >> 32) ? 8 : 4;
    EhEntry *tmp = xmalloc(n * sizeof(EhEntry));
    EhEntry *src = ents, *dst = tmp;
    for (int pass = 0; pass < passes; pass++) {
        size_t cnt[256] = {0};
        int shift = pass * 8;
        for (size_t i = 0; i < n; i++)
            cnt[(uint8_t)((src[i].pc - mn) >> shift)]++;
        size_t sum = 0;
        for (int d = 0; d < 256; d++) {
            size_t c = cnt[d];
            cnt[d] = sum;
            sum += c;
        }
        for (size_t i = 0; i < n; i++) {
            uint8_t d = (uint8_t)((src[i].pc - mn) >> shift);
            dst[cnt[d]++] = src[i];
        }
        EhEntry *t = src;
        src = dst;
        dst = t;
    }
    if (src != ents) memcpy(ents, src, n * sizeof(EhEntry));
    free(tmp);
}

void eh_frame_finalize(Link *l) {
    OutSection *hdr = &l->os[OS_EH_FRAME_HDR];
    if (!hdr->present || !hdr->size) return;
    OutSection *eh = &l->os[OS_EH_FRAME];
    if (hdr->shndx <= 0 || eh->shndx <= 0) return;
    if (!l->outbuf || hdr->offset + hdr->size > l->outbuf_size) return;
    const uint8_t *buf = l->outbuf + eh->offset;
    EhParse ep = {0};
    eh_parse(buf, (size_t)eh->size, eh->vaddr, 1, &ep);
    uint64_t want = 12 + 8 * (uint64_t)ep.nents;
    if (want != hdr->size) {
        /* layout is immutable; keep the header consistent by truncating the table */
        if (want > hdr->size) ep.nents = (size_t)((hdr->size - 12) / 8);
    }
    sort_eh_entries(ep.ents, ep.nents);
    uint8_t *h = l->outbuf + hdr->offset;
    memset(h, 0, (size_t)hdr->size);
    h[0] = 1;
    h[1] = 0x1b;
    h[2] = 0x03;
    h[3] = 0x3b;
    int32_t fp = (int32_t)((int64_t)eh->vaddr - (int64_t)(hdr->vaddr + 4));
    memcpy(h + 4, &fp, 4);
    uint32_t cnt = (uint32_t)ep.nents;
    memcpy(h + 8, &cnt, 4);
    for (size_t i = 0; i < ep.nents; i++) {
        int32_t a = (int32_t)((int64_t)ep.ents[i].pc - (int64_t)hdr->vaddr);
        int32_t b = (int32_t)((int64_t)ep.ents[i].fde - (int64_t)hdr->vaddr);
        memcpy(h + 12 + 8 * i, &a, 4);
        memcpy(h + 12 + 8 * i + 4, &b, 4);
    }
    free(ep.ents);
    free(ep.cies);
    free(ep.cie_map);
}

/* ---------- dead-FDE pruning for --gc-sections ---------- */

typedef struct {
    uint64_t off;
    uint64_t len;
    uint64_t cie_off;      /* FDE: offset of the CIE it belongs to */
    int is_cie;
    int live;
} EhRaw;

static InputSection *eh_rela_section(InputFile *f, uint32_t symidx) {
    if (!f->syms || symidx >= f->nsyms) return NULL;
    Elf64_Sym *es = &f->syms[symidx];
    if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) {
        uint32_t shndx = input_sym_shndx(f, es);
        if (shndx == SHN_UNDEF || shndx == SHN_ABS) return NULL;
        if (shndx >= (uint32_t)f->nisec) return NULL;
        return &f->isecs[shndx];
    }
    Symbol *gs = f->symmap ? f->symmap[symidx] : NULL;
    if (!gs && f->strtab) gs = sym_find(f->strtab + es->st_name);
    if (!gs || gs->state != 1 || gs->is_abs) return NULL;
    return gs->isec;
}

/* Relocations of one .eh_frame section sorted by offset for lookup. */
typedef struct {
    const Elf64_Rela *rels;
    size_t n;
} EhRelaIndex;

static int eh_rela_idx_cmp(const void *a, const void *b) {
    const Elf64_Rela *x = *(const Elf64_Rela *const *)a;
    const Elf64_Rela *y = *(const Elf64_Rela *const *)b;
    if (x->r_offset < y->r_offset) return -1;
    if (x->r_offset > y->r_offset) return 1;
    return 0;
}

static void eh_rela_index_build(EhRelaIndex *ix, const Elf64_Rela *rels, size_t n) {
    const Elf64_Rela **p = xmalloc((n ? n : 1) * sizeof(*p));
    for (size_t i = 0; i < n; i++) p[i] = &rels[i];
    qsort(p, n, sizeof(*p), eh_rela_idx_cmp);
    ix->rels = (const Elf64_Rela *)p;
    ix->n = n;
    /* store the pointer array; free it after the caller is done */
}

static const Elf64_Rela *eh_rela_at(const EhRelaIndex *ix, uint64_t off) {
    const Elf64_Rela *const *p = (const Elf64_Rela *const *)ix->rels;
    size_t lo = 0, hi = ix->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (p[mid]->r_offset < off) lo = mid + 1;
        else hi = mid;
    }
    if (lo < ix->n && p[lo]->r_offset == off) return p[lo];
    return NULL;
}

static void eh_prune_section(InputFile *f, InputSection *is) {
    InputRela *ir = NULL;
    for (int k = 0; k < f->nrela; k++)
        if (f->relas[k].target == is) { ir = &f->relas[k]; break; }
    if (!ir || !ir->rels || !ir->n) return;

    EhRelaIndex ix;
    eh_rela_index_build(&ix, ir->rels, ir->n);
    const uint8_t *b = is->data;
    size_t len = (size_t)is->size;
    EhRaw *ents = NULL;
    size_t nents = 0, cap = 0;
    size_t p = 0;
    int dropped = 0;
    while (p + 4 <= len) {
        uint32_t elen;
        memcpy(&elen, b + p, 4);
        if (elen == 0) break;
        if (elen == 0xffffffffu || elen < 4) break;
        size_t e = p + 4 + elen;
        if (e > len) break;
        uint32_t ident;
        memcpy(&ident, b + p + 4, 4);
        if (nents == cap) {
            cap = cap ? cap * 2 : 64;
            ents = xrealloc(ents, cap * sizeof(*ents));
        }
        EhRaw *en = &ents[nents++];
        en->off = p;
        en->len = 4 + elen;
        en->is_cie = ident == 0;
        en->cie_off = ident ? (uint64_t)(p + 4) - ident : 0;
        en->live = 1;
        if (!en->is_cie) {
            const Elf64_Rela *r = eh_rela_at(&ix, p + 8);
            if (r) {
                InputSection *t = eh_rela_section(f, (uint32_t)ELF64_R_SYM(r->r_info));
                if (t && t->discarded) { en->live = 0; dropped++; }
            }
        }
        p = e;
    }
    if (!dropped) { free((void *)ix.rels); free(ents); return; }

    /* Any CIE that still has a live FDE stays; CIEs are always kept so the
       CIE pointer rewrite never has to drop a referenced entry. */
    size_t *newoff = xcalloc(nents, sizeof(*newoff));
    size_t out_len = 0;
    for (size_t i = 0; i < nents; i++) {
        if (!ents[i].live) { newoff[i] = SIZE_MAX; continue; }
        newoff[i] = out_len;
        out_len += ents[i].len;
    }
    uint8_t *nb = xmalloc(out_len + 4);
    memset(nb + out_len, 0, 4);   /* keep the layout terminator trim exact */
    for (size_t i = 0; i < nents; i++) {
        if (!ents[i].live) continue;
        memcpy(nb + newoff[i], b + ents[i].off, ents[i].len);
        if (!ents[i].is_cie) {
            /* find the CIE entry this FDE pointed at and rewrite the offset */
            for (size_t c = 0; c < nents; c++) {
                if (!ents[c].is_cie || ents[c].off != ents[i].cie_off) continue;
                uint32_t v = (uint32_t)((newoff[i] + 4) - newoff[c]);
                memcpy(nb + newoff[i] + 4, &v, 4);
                break;
            }
        }
    }

    /* Rebuild the relocation array for the kept ranges. */
    size_t nkeep = 0;
    for (size_t i = 0; i < nents; i++) {
        if (!ents[i].live) continue;
        uint64_t a = ents[i].off, z = ents[i].off + ents[i].len;
        for (size_t k = 0; k < ir->n; k++)
            if (ir->rels[k].r_offset >= a && ir->rels[k].r_offset < z) nkeep++;
    }
    Elf64_Rela *nrels = xmalloc((nkeep ? nkeep : 1) * sizeof(Elf64_Rela));
    size_t wn = 0;
    for (size_t i = 0; i < nents; i++) {
        if (!ents[i].live) continue;
        uint64_t a = ents[i].off, z = ents[i].off + ents[i].len;
        int64_t delta = (int64_t)newoff[i] - (int64_t)ents[i].off;
        for (size_t k = 0; k < ir->n; k++) {
            if (ir->rels[k].r_offset < a || ir->rels[k].r_offset >= z) continue;
            nrels[wn] = ir->rels[k];
            nrels[wn].r_offset = (uint64_t)((int64_t)nrels[wn].r_offset + delta);
            wn++;
        }
    }
    free(newoff);
    free(ents);
    free((void *)ix.rels);

    is->data = nb;
    is->size = out_len + 4;
    ir->rels = nrels;
    ir->n = wn;
}

void eh_frame_prune(Link *l) {
    if (!l->opt.gc_sections) return;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs || !f->nrela) continue;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->outsec != OS_EH_FRAME || !is->data || is->size < 8) continue;
            if (is->discarded) continue;
            eh_prune_section(f, is);
        }
    }
}
