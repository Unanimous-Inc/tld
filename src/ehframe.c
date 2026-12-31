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
    EhEntry *ents;
    size_t nents, capents;
} EhParse;

static void eh_add_cie(EhParse *ep, uint64_t off, uint8_t enc) {
    if (ep->ncies == ep->capcies) {
        ep->capcies = ep->capcies ? ep->capcies * 2 : 16;
        ep->cies = xrealloc(ep->cies, ep->capcies * sizeof(EhCie));
    }
    ep->cies[ep->ncies].offset = off;
    ep->cies[ep->ncies].enc = enc;
    ep->ncies++;
}

static int eh_find_cie(EhParse *ep, uint64_t off, uint8_t *enc) {
    for (size_t i = ep->ncies; i > 0; i--) {
        if (ep->cies[i - 1].offset == off) { *enc = ep->cies[i - 1].enc; return 0; }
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
        if (eh_find_cie(ep, cie_off, &enc) == 0 && resolve) {
            size_t q = p + 8;
            int64_t pc = 0;
            if (read_encoded(b, e, &q, enc, base + q, &pc) == 0) {
                int64_t range = 0;
                read_encoded(b, e, &q, (uint8_t)(enc & 0x0f), base + q, &range);
                eh_add_ent(ep, (uint64_t)pc, base + p);
            }
        } else if (eh_find_cie(ep, cie_off, &enc) == 0 && !resolve) {
            eh_add_ent(ep, 0, 0);
        }
        p = e;
    }
    return 0;
}

static int eh_count_fdes(Link *l) {
    OutSection *os = &l->os[OS_EH_FRAME];
    int total = 0;
    size_t cies_cap = 0;
    size_t *cies = NULL;
    for (size_t i = 0; i < os->nins; i++) {
        InputSection *is = os->ins[i];
        if (!is->data || !is->copy_size) continue;
        const uint8_t *b = is->data;
        size_t len = (size_t)is->copy_size;
        size_t ncies = 0;
        size_t p = 0;
        while (p + 4 <= len) {
            uint32_t elen;
            memcpy(&elen, b + p, 4);
            if (elen == 0) { p += 4; continue; }
            if (elen == 0xffffffffu || elen < 4) break;
            if (p + 8 > len) break;
            uint32_t ident;
            memcpy(&ident, b + p + 4, 4);
            if (ident == 0) {
                uint8_t enc = 0;
                if (parse_cie(b, len, p, &enc) == 0) {
                    if (ncies == cies_cap) {
                        cies_cap = cies_cap ? cies_cap * 2 : 8;
                        cies = xrealloc(cies, cies_cap * sizeof(size_t));
                    }
                    cies[ncies++] = p;
                }
            } else {
                size_t cie_off = (size_t)(p + 4) - ident;
                for (size_t c = ncies; c > 0; c--) {
                    if (cies[c - 1] == cie_off) { total++; break; }
                }
            }
            p += 4 + (size_t)elen;
        }
    }
    free(cies);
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

static int cmp_eh_entry(const void *a, const void *b) {
    const EhEntry *ea = a, *eb = b;
    if (ea->pc != eb->pc) return ea->pc < eb->pc ? -1 : 1;
    return 0;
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
    if (ep.nents > 1) qsort(ep.ents, ep.nents, sizeof(EhEntry), cmp_eh_entry);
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
}
