#include "tld.h"

typedef struct {
    uint64_t a, b;
} Digest;

typedef struct {
    InputSection *is;
    const Elf64_Rela *rels;
    size_t nrels;
    Digest base;
    size_t rel_off;
} IcfSec;

enum { ICF_NONE = 0, ICF_SAFE = 1, ICF_ALL = 2 };

static void d_mix(Digest *d, uint64_t v) {
    d->a = (d->a ^ v) * 0x9e3779b97f4a7c15ULL;
    d->a ^= d->a >> 29;
    d->b = (d->b + v + 0x517cc1b727220a95ULL) * 0xbf58476d1ce4e5b9ULL;
    d->b ^= d->b >> 31;
}

static void d_bytes(Digest *d, const void *p, size_t n) {
    d_mix(d, (uint64_t)n);
    const uint8_t *q = p;
    while (n >= 8) {
        uint64_t v;
        memcpy(&v, q, 8);
        d_mix(d, v);
        q += 8;
        n -= 8;
    }
    if (n) {
        uint64_t v = 0;
        memcpy(&v, q, n);
        d_mix(d, v);
    }
}

static int digest_eq(const Digest *x, const Digest *y) {
    return x->a == y->a && x->b == y->b;
}

/* ---------- address significance (safe mode) ---------- */

static void mark_is(InputSection *is) {
    if (is) is->address_taken = 1;
}

static InputSection *isec_of_symidx(InputFile *f, uint32_t idx) {
    if (!f->syms || idx >= f->nsyms) return NULL;
    Elf64_Sym *es = &f->syms[idx];
    if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) {
        uint32_t shndx = input_sym_shndx(f, es);
        if (shndx == SHN_ABS || shndx == SHN_UNDEF) return NULL;
        if (shndx >= (uint32_t)f->nisec) return NULL;
        return &f->isecs[shndx];
    }
    Symbol *gs = f->symmap ? f->symmap[idx] : NULL;
    if (!gs) {
        const char *name = f->strtab + es->st_name;
        gs = sym_find(name);
    }
    if (!gs || gs->state != 1 || gs->is_abs || !gs->isec) return NULL;
    return gs->isec;
}

static void parse_addrsig(InputFile *f, InputSection *sig) {
    if (!sig->data || !f->syms) return;
    const uint8_t *p = sig->data;
    const uint8_t *end = p + sig->size;
    while (p < end) {
        uint64_t v = 0;
        int shift = 0;
        uint8_t b;
        do {
            if (p >= end) return;
            b = *p++;
            v |= (uint64_t)(b & 0x7f) << shift;
            shift += 7;
        } while ((b & 0x80) && shift < 64);
        if (v < f->nsyms) mark_is(isec_of_symidx(f, (uint32_t)v));
    }
}

static int is_func_call_rel(uint32_t type) {
    return type == R_X86_64_PLT32 || type == R_X86_64_PLTOFF64;
}

static void compute_address_significance(Link *l) {
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->shdrs || !f->isecs) continue;

        InputSection *addrsig = NULL;
        for (int i = 0; i < f->nisec; i++) {
            if (strcmp(f->isecs[i].name, ".llvm_addrsig") == 0) {
                addrsig = &f->isecs[i];
                break;
            }
        }
        if (addrsig) {
            parse_addrsig(f, addrsig);
            continue;
        }

        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->outsec < 0 || is->discarded) continue;
            if (!(is->flags & SHF_ALLOC)) continue;
            if (!(is->flags & SHF_EXECINSTR)) is->address_taken = 1;
        }

        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nisec) continue;
            InputSection *src = &f->isecs[ti];
            if (src->outsec < 0 || src->discarded) continue;
            if (strncmp(src->name, ".eh_frame", 9) == 0) continue;
            const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
            size_t n = rsh->sh_size / sizeof(Elf64_Rela);
            for (size_t ri = 0; ri < n; ri++) {
                uint32_t type = ELF64_R_TYPE(rels[ri].r_info);
                if (is_func_call_rel(type)) continue;
                uint32_t symidx = ELF64_R_SYM(rels[ri].r_info);
                InputSection *dst = isec_of_symidx(f, symidx);
                if (dst && (dst->flags & SHF_EXECINSTR)) dst->address_taken = 1;
            }
        }
    }

    if (l->opt.entry) {
        Symbol *s = sym_find(l->opt.entry);
        if (s && s->isec) mark_is(s->isec);
    } else {
        Symbol *s = sym_find("_start");
        if (s && s->isec) mark_is(s->isec);
    }
    Symbol *init = sym_find("_init");
    if (init && init->isec) mark_is(init->isec);
    Symbol *fini = sym_find("_fini");
    if (fini && fini->isec) mark_is(fini->isec);

    for (size_t i = 0; i < l->ndynsyms; i++) {
        Symbol *s = l->dynsyms[i];
        if (s && s->is_exported && s->isec) mark_is(s->isec);
    }
}

/* ---------- eligibility ---------- */

static int icf_eligible(Link *l, InputSection *is) {
    if (!is || is->discarded || is->outsec < 0) return 0;
    if (is->merge) return 0;
    if (is->size == 0 || is->type == SHT_NOBITS) return 0;
    if (!(is->flags & SHF_ALLOC)) return 0;
    if (is->outsec == OS_EH_FRAME || is->outsec == OS_EH_FRAME_HDR ||
        is->outsec == OS_NOTE_BUILDID || is->outsec == OS_NOTE_PROPERTY)
        return 0;
    if (strcmp(is->name, ".init") == 0 || strcmp(is->name, ".fini") == 0) return 0;

    if (is->flags & SHF_EXECINSTR) {
        if (l->opt.icf == ICF_SAFE && is->address_taken) return 0;
        return 1;
    }

    int is_readonly = !(is->flags & SHF_WRITE);
    int is_relro = is->outsec == OS_DATA_REL_RO;
    if (!(is_readonly || is_relro)) return 0;
    if (!l->opt.ignore_data_address_equality && is->address_taken) return 0;
    return 1;
}

/* ---------- target identity ---------- */

typedef struct {
    int kind; /* 0=abs value, 1=section, 2=opaque symbol */
    uint64_t value;
    InputSection *isec;
    Symbol *sym;
} Target;

static Target target_of(InputFile *f, uint32_t symidx) {
    Target t = {0};
    if (symidx == 0) return t;
    if (!f->syms || symidx >= f->nsyms) return t;
    Elf64_Sym *es = &f->syms[symidx];
    if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) {
        uint32_t shndx = input_sym_shndx(f, es);
        if (shndx == SHN_UNDEF) return t;
        if (shndx == SHN_ABS) {
            t.kind = 0;
            t.value = es->st_value;
            return t;
        }
        if (shndx < (uint32_t)f->nisec) {
            t.kind = 1;
            t.isec = &f->isecs[shndx];
            t.value = es->st_value;
            return t;
        }
        t.kind = 0;
        return t;
    }
    Symbol *gs = f->symmap ? f->symmap[symidx] : NULL;
    if (!gs) {
        const char *name = f->strtab + es->st_name;
        gs = sym_find(name);
    }
    if (!gs) {
        t.kind = 0;
        return t;
    }
    if (gs->state == 1) {
        if (gs->is_abs) {
            t.kind = 0;
            t.value = gs->value;
            return t;
        }
        if (gs->isec) {
            t.kind = 1;
            t.isec = gs->isec;
            t.value = gs->value;
            return t;
        }
        t.kind = 0;
        t.value = gs->value;
        return t;
    }
    t.kind = 2;
    t.sym = gs;
    return t;
}

static inline uint64_t mix64(uint64_t v) {
    v ^= v >> 30;
    v *= 0xbf58476d1ce4e5b9ULL;
    v ^= v >> 27;
    v *= 0x94d049bb133111ebULL;
    v ^= v >> 31;
    return v;
}

static void compute_base_digest(IcfSec *s) {
    Digest d = { 0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL };
    InputSection *is = s->is;
    d_bytes(&d, is->data, is->size);
    d_mix(&d, is->flags);
    d_mix(&d, is->type);
    d_mix(&d, is->size);
    d_mix(&d, is->align);
    d_mix(&d, is->outsec);
    d_mix(&d, s->nrels);
    s->base = d;
}

static void compute_digest_fast(const IcfSec *s, const uint64_t *cls,
                                const uint64_t *rfast, const uint32_t *rkey, Digest *out) {
    Digest d = s->base;
    size_t end = s->rel_off + s->nrels;
    for (size_t i = s->rel_off; i < end; i++) {
        d_mix(&d, rfast[i]);
        uint32_t k = rkey[i];
        if (k != UINT32_MAX) d_mix(&d, cls[k]);
    }
    *out = d;
}

/* fixed part of one relocation's digest: everything except the target class. */
static uint64_t rel_fixed(const InputFile *f, const Elf64_Rela *r, uint32_t *key) {
    uint64_t h = 0x243f6a8885a308d3ULL;
    h = mix64(h ^ r->r_offset);
    h = mix64(h ^ ELF64_R_TYPE(r->r_info));
    h = mix64(h ^ (uint64_t)r->r_addend);
    Target t = target_of((InputFile *)f, ELF64_R_SYM(r->r_info));
    *key = UINT32_MAX;
    if (t.kind == 0) {
        h = mix64(h ^ 0x10);
        h = mix64(h ^ t.value);
    } else if (t.kind == 1) {
        h = mix64(h ^ 0x11);
        h = mix64(h ^ t.value);
        if (t.isec && t.isec->icf_idx >= 0) {
            *key = (uint32_t)t.isec->icf_idx;
        } else {
            h = mix64(h ^ 0x13);
            h = mix64(h ^ (uintptr_t)t.isec);
        }
    } else {
        h = mix64(h ^ 0x14);
        h = mix64(h ^ (uintptr_t)t.sym);
    }
    return h;
}

typedef struct {
    IcfSec *secs;
    size_t n, per;
} IcfBaseArg;

static void icf_base_task(void *arg, size_t ci) {
    IcfBaseArg *a = arg;
    size_t start = ci * a->per;
    size_t end = start + a->per;
    if (end > a->n) end = a->n;
    for (size_t i = start; i < end; i++) compute_base_digest(&a->secs[i]);
}

typedef struct {
    IcfSec *secs;
    uint64_t *rfast;
    uint32_t *rkey;
    size_t n, per;
} IcfRelArg;

static void icf_rel_task(void *arg, size_t ci) {
    IcfRelArg *a = arg;
    size_t start = ci * a->per;
    size_t end = start + a->per;
    if (end > a->n) end = a->n;
    for (size_t i = start; i < end; i++) {
        IcfSec *s = &a->secs[i];
        InputFile *sf = s->is->file;
        for (size_t j = 0; j < s->nrels; j++)
            a->rfast[s->rel_off + j] =
                rel_fixed(sf, &s->rels[j], &a->rkey[s->rel_off + j]);
    }
}

typedef struct {
    const IcfSec *secs;
    const uint64_t *cls;
    const uint64_t *rfast;
    const uint32_t *rkey;
    Digest *dig;
    size_t n, per;
} IcfDigArg;

static void icf_dig_task(void *arg, size_t ci) {
    IcfDigArg *a = arg;
    size_t start = ci * a->per;
    size_t end = start + a->per;
    if (end > a->n) end = a->n;
    for (size_t i = start; i < end; i++)
        compute_digest_fast(&a->secs[i], a->cls, a->rfast, a->rkey, &a->dig[i]);
}

static size_t icf_chunk_per(size_t n) {
    size_t nchunks = (size_t)pool_workers() * 64;
    if (nchunks < 1) nchunks = 1;
    if (nchunks > n) nchunks = n ? n : 1;
    size_t per = (n + nchunks - 1) / nchunks;
    return per ? per : 1;
}

static int target_equiv(const Target *a, const Target *b, const uint64_t *cls) {
    if (a->kind != b->kind) return 0;
    if (a->kind == 0) return a->value == b->value;
    if (a->kind == 2) return a->sym == b->sym;
    if (a->value != b->value) return 0;
    if (a->isec == b->isec) return 1;
    if (a->isec && b->isec && a->isec->icf_idx >= 0 && b->isec->icf_idx >= 0)
        return cls[a->isec->icf_idx] == cls[b->isec->icf_idx];
    return 0;
}

static int secs_equal(const IcfSec *a, const IcfSec *b, const uint64_t *cls) {
    InputSection *x = a->is, *y = b->is;
    if (x->flags != y->flags || x->type != y->type || x->size != y->size ||
        x->align != y->align || x->outsec != y->outsec)
        return 0;
    if (memcmp(x->data, y->data, x->size) != 0) return 0;
    if (a->nrels != b->nrels) return 0;
    for (size_t i = 0; i < a->nrels; i++) {
        const Elf64_Rela *ra = &a->rels[i];
        const Elf64_Rela *rb = &b->rels[i];
        if (ra->r_offset != rb->r_offset ||
            ELF64_R_TYPE(ra->r_info) != ELF64_R_TYPE(rb->r_info) ||
            ra->r_addend != rb->r_addend)
            return 0;
        Target ta = target_of(x->file, ELF64_R_SYM(ra->r_info));
        Target tb = target_of(y->file, ELF64_R_SYM(rb->r_info));
        if (!target_equiv(&ta, &tb, cls)) return 0;
    }
    return 1;
}

/* ---------- partition refinement ---------- */

static int digest_less(const Digest *x, const Digest *y) {
    if (x->a != y->a) return x->a < y->a;
    return x->b < y->b;
}

typedef struct {
    uint64_t key;
    uint32_t idx;
} SortKey;

static const Digest *sort_dig;

static int cmp_sort_digest(const void *pa, const void *pb) {
    const SortKey *a = pa, *b = pb;
    if (digest_less(&sort_dig[a->idx], &sort_dig[b->idx])) return -1;
    if (digest_less(&sort_dig[b->idx], &sort_dig[a->idx])) return 1;
    if (a->idx < b->idx) return -1;
    if (a->idx > b->idx) return 1;
    return 0;
}

static size_t icf_sort_parts(size_t n) {
    size_t p = (size_t)pool_workers();
    if (p < 1) p = 1;
    if (p > 16) p = 16;
    if (p > n) p = n ? n : 1;
    return p;
}

static void radix_sort_keys_serial(SortKey *a, SortKey *tmp, size_t n) {
    size_t *cnt = xmalloc(65536 * sizeof(size_t));
    SortKey *src = a, *dst = tmp;
    for (int pass = 0; pass < 4; pass++) {
        int sh = 16 * pass;
        memset(cnt, 0, 65536 * sizeof(size_t));
        for (size_t i = 0; i < n; i++) cnt[(src[i].key >> sh) & 0xffff]++;
        size_t sum = 0;
        for (size_t i = 0; i < 65536; i++) {
            size_t c = cnt[i];
            cnt[i] = sum;
            sum += c;
        }
        for (size_t i = 0; i < n; i++)
            dst[cnt[(src[i].key >> sh) & 0xffff]++] = src[i];
        SortKey *t = src; src = dst; dst = t;
    }
    if (src != a) memcpy(a, src, n * sizeof(SortKey));
    free(cnt);
}

typedef struct {
    SortKey *a, *tmp;
    size_t n, per;
} RadixChunkArg;

static void radix_chunk(void *arg, size_t ci) {
    RadixChunkArg *a = arg;
    size_t start = ci * a->per;
    size_t end = start + a->per;
    if (end > a->n) end = a->n;
    radix_sort_keys_serial(a->a + start, a->tmp + start, end - start);
}

typedef struct {
    SortKey *src, *dst;
    const size_t *bounds;
    size_t nruns;
} RadixMergeArg;

static void radix_merge_chunk(void *arg, size_t j) {
    RadixMergeArg *m = arg;
    size_t li = 2 * j;
    size_t l0 = m->bounds[li], l1 = m->bounds[li + 1];
    size_t ri = li + 1;
    if (ri >= m->nruns) {
        memcpy(m->dst + l0, m->src + l0, (l1 - l0) * sizeof(SortKey));
        return;
    }
    size_t r1 = m->bounds[ri + 1];
    size_t i = l0, k = l1, o = l0;
    while (i < l1 && k < r1) {
        if (m->src[k].key < m->src[i].key)
            m->dst[o++] = m->src[k++];
        else
            m->dst[o++] = m->src[i++];
    }
    while (i < l1) m->dst[o++] = m->src[i++];
    while (k < r1) m->dst[o++] = m->src[k++];
}

static void radix_sort_keys(SortKey *a, SortKey *tmp, size_t n) {
    size_t p = icf_sort_parts(n);
    if (n < 16384 || p < 2) {
        radix_sort_keys_serial(a, tmp, n);
        return;
    }
    size_t per = (n + p - 1) / p;
    p = (n + per - 1) / per;
    RadixChunkArg ca = { .a = a, .tmp = tmp, .n = n, .per = per };
    pool_parallel(radix_chunk, &ca, p);
    size_t *b = xmalloc((p + 1) * sizeof(size_t));
    size_t *nb = xmalloc((p + 1) * sizeof(size_t));
    b[0] = 0;
    for (size_t k = 1; k <= p; k++) {
        size_t v = k * per;
        b[k] = v > n ? n : v;
    }
    size_t nruns = p;
    SortKey *src = a, *dst = tmp;
    while (nruns > 1) {
        size_t npairs = (nruns + 1) / 2;
        nb[0] = 0;
        for (size_t j = 0; j < npairs; j++) {
            size_t right = 2 * j + 1 < nruns ? b[2 * j + 2] : b[2 * j + 1];
            nb[j + 1] = right;
        }
        RadixMergeArg ma = { .src = src, .dst = dst, .bounds = b, .nruns = nruns };
        pool_parallel(radix_merge_chunk, &ma, npairs);
        SortKey *t = src; src = dst; dst = t;
        size_t *bt = b; b = nb; nb = bt;
        nruns = npairs;
    }
    free(b);
    free(nb);
    if (src != a) memcpy(a, src, n * sizeof(SortKey));
}

static size_t compress_classes(const Digest *dig, size_t n, uint64_t *cls,
                               SortKey *keys, SortKey *tmp) {
    for (size_t i = 0; i < n; i++) {
        keys[i].key = dig[i].a ^ (dig[i].b * 0x9e3779b97f4a7c15ULL);
        keys[i].idx = (uint32_t)i;
    }
    radix_sort_keys(keys, tmp, n);
    sort_dig = dig;
    size_t nclasses = 0;
    for (size_t i = 0; i < n; ) {
        size_t j = i + 1;
        while (j < n && keys[j].key == keys[i].key) j++;
        if (j - i > 1) {
            int mixed = 0;
            for (size_t k = i + 1; k < j; k++)
                if (!digest_eq(&dig[keys[k].idx], &dig[keys[i].idx])) { mixed = 1; break; }
            if (mixed) qsort(keys + i, j - i, sizeof(SortKey), cmp_sort_digest);
        }
        for (size_t k = i; k < j; k++) {
            if (k == i || !digest_eq(&dig[keys[k].idx], &dig[keys[k - 1].idx]))
                nclasses++;
            cls[keys[k].idx] = nclasses - 1;
        }
        i = j;
    }
    return nclasses;
}

typedef struct {
    InputFile *f;
    IcfSec *secs;
    size_t n;
} IcfScanOut;

typedef struct {
    Link *l;
    IcfScanOut *out;
} IcfScanArg;

static _Thread_local const Elf64_Rela **icf_tl_rel;
static _Thread_local size_t *icf_tl_nrel;
static _Thread_local size_t icf_tl_rel_cap;
static _Thread_local IcfSec *icf_tl_secs;
static _Thread_local size_t icf_tl_secs_cap;

static void icf_scan_task(void *arg, size_t idx) {
    IcfScanArg *a = arg;
    Link *l = a->l;
    IcfScanOut *o = &a->out[idx];
    InputFile *f = o->f;
    o->secs = NULL;
    o->n = 0;
    if ((size_t)f->nisec > icf_tl_rel_cap) {
        icf_tl_rel_cap = (size_t)f->nisec;
        icf_tl_rel = xrealloc(icf_tl_rel, icf_tl_rel_cap * sizeof(*icf_tl_rel));
        icf_tl_nrel = xrealloc(icf_tl_nrel, icf_tl_rel_cap * sizeof(*icf_tl_nrel));
    }
    if (f->nisec > 0) {
        memset(icf_tl_rel, 0, (size_t)f->nisec * sizeof(*icf_tl_rel));
        memset(icf_tl_nrel, 0, (size_t)f->nisec * sizeof(*icf_tl_nrel));
    }
    if (f->shdrs) {
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *sh = &f->shdrs[si];
            if (sh->sh_type != SHT_RELA || sh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = sh->sh_info;
            if (ti >= (uint32_t)f->nisec || icf_tl_rel[ti]) continue;
            icf_tl_rel[ti] = (const Elf64_Rela *)(f->data + sh->sh_offset);
            icf_tl_nrel[ti] = sh->sh_size / sizeof(Elf64_Rela);
        }
    }
    size_t n = 0;
    for (int i = 0; i < f->nisec; i++) {
        InputSection *is = &f->isecs[i];
        is->folded = 0;
        is->folded_into = NULL;
        is->icf_idx = -1;
        if (!icf_eligible(l, is)) continue;
        if (n == icf_tl_secs_cap) {
            icf_tl_secs_cap = icf_tl_secs_cap ? icf_tl_secs_cap * 2 : 16;
            icf_tl_secs = xrealloc(icf_tl_secs, icf_tl_secs_cap * sizeof(IcfSec));
        }
        IcfSec *s = &icf_tl_secs[n++];
        s->is = is;
        s->rels = icf_tl_rel[i];
        s->nrels = icf_tl_nrel[i];
    }
    if (n) {
        o->secs = xmalloc(n * sizeof(IcfSec));
        memcpy(o->secs, icf_tl_secs, n * sizeof(IcfSec));
        o->n = n;
    }
}

typedef struct {
    IcfSec *secs;
    const uint64_t *cls;
    const size_t *leader;
    size_t n, per;
} IcfFoldArg;

static void icf_fold_task(void *arg, size_t ci) {
    IcfFoldArg *a = arg;
    size_t start = ci * a->per;
    size_t end = start + a->per;
    if (end > a->n) end = a->n;
    for (size_t i = start; i < end; i++) {
        size_t c = (size_t)a->cls[i];
        if (a->leader[c] == i) continue;
        IcfSec *s = &a->secs[i];
        IcfSec *b = &a->secs[a->leader[c]];
        if (!secs_equal(s, b, a->cls)) continue;
        s->is->folded = 1;
        s->is->folded_into = b->is;
    }
}

void icf_fold(Link *l) {
    if (l->opt.icf == ICF_NONE) return;
    compute_address_significance(l);

    IcfScanOut *outs = NULL;
    size_t nouts = 0, capouts = 0;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs) continue;
        if (nouts == capouts) {
            capouts = capouts ? capouts * 2 : 64;
            outs = xrealloc(outs, capouts * sizeof(IcfScanOut));
        }
        outs[nouts].f = f;
        outs[nouts].secs = NULL;
        outs[nouts].n = 0;
        nouts++;
    }
    if (nouts) {
        IcfScanArg sa = { .l = l, .out = outs };
        pool_parallel(icf_scan_task, &sa, nouts);
    }
    size_t n = 0;
    for (size_t k = 0; k < nouts; k++) n += outs[k].n;
    IcfSec *secs = n ? xmalloc(n * sizeof(IcfSec)) : NULL;
    size_t off = 0;
    for (size_t k = 0; k < nouts; k++) {
        if (outs[k].n) memcpy(secs + off, outs[k].secs, outs[k].n * sizeof(IcfSec));
        for (size_t j = 0; j < outs[k].n; j++)
            secs[off + j].is->icf_idx = (int)(off + j);
        off += outs[k].n;
        free(outs[k].secs);
    }
    free(outs);
    if (n < 2) { free(secs); return; }

    size_t per = icf_chunk_per(n);
    size_t nchunks = (n + per - 1) / per;
    {
        IcfBaseArg ba = { .secs = secs, .n = n, .per = per };
        pool_parallel(icf_base_task, &ba, nchunks);
    }

    Digest *dig = xmalloc(n * sizeof(Digest));
    uint64_t *cls = xcalloc(n, sizeof(uint64_t));
    uint64_t *ncls = xcalloc(n, sizeof(uint64_t));
    SortKey *pairs = xmalloc(n * sizeof(SortKey));
    SortKey *ptmp = xmalloc(n * sizeof(SortKey));

    size_t rtotal = 0;
    for (size_t i = 0; i < n; i++) rtotal += secs[i].nrels;
    uint64_t *rfast = xmalloc((rtotal ? rtotal : 1) * sizeof(uint64_t));
    uint32_t *rkey = xmalloc((rtotal ? rtotal : 1) * sizeof(uint32_t));
    size_t roff = 0;
    for (size_t i = 0; i < n; i++) {
        secs[i].rel_off = roff;
        roff += secs[i].nrels;
    }
    {
        IcfRelArg rarg = { .secs = secs, .rfast = rfast, .rkey = rkey,
                           .n = n, .per = per };
        pool_parallel(icf_rel_task, &rarg, nchunks);
    }

    IcfDigArg darg = { .secs = secs, .cls = cls, .rfast = rfast, .rkey = rkey,
                       .dig = dig, .n = n, .per = per };
    pool_parallel(icf_dig_task, &darg, nchunks);
    size_t nclasses = compress_classes(dig, n, cls, pairs, ptmp);
    for (int round = 0; round < 64; round++) {
        darg.cls = cls;
        pool_parallel(icf_dig_task, &darg, nchunks);
        size_t nn = compress_classes(dig, n, ncls, pairs, ptmp);
        if (nn == nclasses) break;
        nclasses = nn;
        uint64_t *tmp = cls;
        cls = ncls;
        ncls = tmp;
    }
    free(rfast);
    free(rkey);

    /* Group by final class id, choose lowest-index section as leader. */
    size_t *leader = xmalloc(n * sizeof(size_t));
    memset(leader, 0xff, n * sizeof(size_t));
    for (size_t i = 0; i < n; i++) {
        size_t c = (size_t)cls[i];
        if (leader[c] == SIZE_MAX) leader[c] = i;
    }
    {
        IcfFoldArg fa = { .secs = secs, .cls = cls, .leader = leader,
                          .n = n, .per = per };
        pool_parallel(icf_fold_task, &fa, nchunks);
    }

    free(pairs);
    free(ptmp);
    if (l->opt.print_icf_sections) {
        FILE *icf_out = stderr;
        int close_icf = 0;
        if (l->opt.icf_file) {
            icf_out = fopen(l->opt.icf_file, "w");
            if (!icf_out) die("cannot open %s: %s", l->opt.icf_file, strerror(errno));
            close_icf = 1;
        }
        for (size_t oi = 0; oi < l->nordered; oi++) {
            InputFile *f = l->ordered[oi];
            if (!f->is_obj || !f->isecs) continue;
            for (int i = 0; i < f->nisec; i++) {
                InputSection *is = &f->isecs[i];
                if (!is->folded || !is->folded_into) continue;
                fprintf(icf_out, "folded section %s from %s into %s from %s\n",
                        is->name, f->path, is->folded_into->name,
                        is->folded_into->file ? is->folded_into->file->path : "?");
            }
        }
        if (close_icf) fclose(icf_out);
    }

    free(leader);
    free(dig);
    free(cls);
    free(ncls);
    free(secs);
}
