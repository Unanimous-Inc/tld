#include "tld.h"

static uint32_t elf_hash(const char *s) {
    uint32_t h = 0, g;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h = (h << 4) + *p;
        g = h & 0xf0000000;
        if (g) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

static uint32_t gnu_hash_str(const char *s) {
    uint32_t h = 5381;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        h = (h << 5) + h + *p;
    return h;
}

static size_t count_dynamic_entries(Link *l) {
    size_t n = 0;
    n += l->nneeded;
    if (l->opt.soname) n += 1;
    if (l->opt.rpath && *l->opt.rpath) n += 1;
    n += l->opt.nfilters;
    n += l->opt.nauxiliaries;
    if (l->opt.audit && *l->opt.audit) n += 1;
    if (l->opt.depaudit && *l->opt.depaudit) n += 1;
    if (l->opt.init_sym) n += 1;
    if (l->opt.fini_sym) n += 1;
    if (l->opt.hash_sysv) n += 1; /* HASH */
    if (l->opt.hash_gnu) n += 1; /* GNU_HASH */
    n += 4; /* STRTAB, SYMTAB, STRSZ, SYMENT */
    if (l->n_dynrels_emitted) n += 3; /* RELA, RELASZ, RELAENT */
    if (l->os[OS_RELR].present) n += 3; /* RELR, RELRSZ, RELRENT */
    if (l->npltrels) n += 4; /* PLTGOT, PLTRELSZ, PLTREL, JMPREL */
    if (l->os[OS_INIT].present && !l->opt.init_sym) n += 1;
    if (l->os[OS_FINI].present && !l->opt.fini_sym) n += 1;
    if (l->os[OS_INIT_ARRAY].present) n += 2;
    if (l->os[OS_FINI_ARRAY].present) n += 2;
    if (l->os[OS_PREINIT_ARRAY].present) n += 2;
    if (l->ntextrel && (l->opt.pie || l->opt.shared)) n += 1; /* TEXTREL */
    if ((l->opt.pie && !l->opt.shared) || l->opt.flags1_extra || l->opt.now ||
        l->opt.z_origin || l->opt.z_nodefaultlib) n += 1; /* FLAGS_1 */
    if (l->opt.now || l->opt.z_origin) n += 1; /* FLAGS */
    if (l->verdef_count || l->verneed_count) n += 1; /* VERSYM */
    if (l->verdef_count) n += 2; /* VERDEF, VERDEFNUM */
    if (l->verneed_count) n += 2; /* VERNEED, VERNEEDNUM */
    n += 1; /* NULL */
    n += l->opt.spare_dynamic_tags;
    return n;
}

typedef struct {
    Link *l;
    uint32_t *nhashes;
    uint32_t *hist;
    Symbol **sorted;
    uint32_t *shashes;
    size_t n, nbuckets, per;
} GnuHashArg;

static void gnu_hash_count_chunk(void *arg, size_t ci) {
    GnuHashArg *a = arg;
    uint32_t *h = a->hist + ci * a->nbuckets;
    memset(h, 0, a->nbuckets * sizeof(uint32_t));
    size_t start = ci * a->per;
    size_t end = start + a->per;
    if (end > a->n) end = a->n;
    uint32_t mask = (uint32_t)(a->nbuckets - 1);
    for (size_t i = start; i < end; i++) {
        uint32_t hv = gnu_hash_str(sym_dyn_name(a->l->dynsyms[i]));
        a->nhashes[i] = hv;
        h[hv & mask]++;
    }
}

static void gnu_hash_scatter_chunk(void *arg, size_t ci) {
    GnuHashArg *a = arg;
    uint32_t *h = a->hist + ci * a->nbuckets;
    size_t start = ci * a->per;
    size_t end = start + a->per;
    if (end > a->n) end = a->n;
    uint32_t mask = (uint32_t)(a->nbuckets - 1);
    for (size_t i = start; i < end; i++) {
        uint32_t hv = a->nhashes[i];
        size_t pos = h[hv & mask]++;
        a->sorted[pos] = a->l->dynsyms[i];
        a->shashes[pos] = hv;
    }
}

typedef struct {
    Symbol **syms;
    const char **names;
    uint32_t *lens;
    uint32_t *hashes;
    size_t n, per;
} DynStrArg;

static void dyn_str_hash_chunk(void *arg, size_t ci) {
    DynStrArg *a = arg;
    size_t start = ci * a->per;
    size_t end = start + a->per;
    if (end > a->n) end = a->n;
    for (size_t i = start; i < end; i++) {
        Symbol *s = a->syms[i];
        const char *nm = sym_dyn_name(s);
        size_t len = nm == s->name ? s->name_len : strlen(nm);
        a->names[i] = nm;
        a->lens[i] = (uint32_t)len;
        a->hashes[i] = (uint32_t)hash_bytes(nm, len);
    }
}

static void gnu_hash_build(Link *l) {
    OutSection *os = l->os;
    size_t n = l->ndynsyms;
    if (!n) {
        Buf b = {0};
        uint32_t hdr[4] = { 1, 1, 1, 6 };
        buf_append(&b, hdr, sizeof(hdr));
        buf_zero(&b, 8 + 4);
        os[OS_GNU_HASH].gen = b;
        os[OS_GNU_HASH].size = b.len;
        return;
    }
    size_t nbuckets = 1;
    while (nbuckets < n) nbuckets <<= 1;
    l->gnu_nbucket = nbuckets;
    uint32_t bucket_mask = (uint32_t)(nbuckets - 1);
    uint32_t *nhashes = thread_alloc(n * sizeof(uint32_t));
    Symbol **sorted = thread_alloc(n * sizeof(Symbol *));
    uint32_t *shashes = thread_alloc(n * sizeof(uint32_t));
    size_t nparts = (size_t)pool_workers();
    if (nparts < 1) nparts = 1;
    if (nparts > 16) nparts = 16;
    if (nparts > n) nparts = n ? n : 1;
    size_t per = (n + nparts - 1) / nparts;
    nparts = (n + per - 1) / per;
    if (n >= 16384 && nparts > 1) {
        uint32_t *hist = xmalloc(nparts * nbuckets * sizeof(uint32_t));
        GnuHashArg ga = { .l = l, .nhashes = nhashes, .hist = hist,
                          .sorted = sorted, .shashes = shashes,
                          .n = n, .nbuckets = nbuckets, .per = per };
        pool_parallel(gnu_hash_count_chunk, &ga, nparts);
        size_t sum = 0;
        for (size_t b = 0; b < nbuckets; b++) {
            size_t total = 0;
            for (size_t c = 0; c < nparts; c++) {
                uint32_t v = hist[c * nbuckets + b];
                hist[c * nbuckets + b] = (uint32_t)(sum + total);
                total += v;
            }
            sum += total;
        }
        pool_parallel(gnu_hash_scatter_chunk, &ga, nparts);
        free(hist);
    } else {
        uint32_t *bcounts = thread_alloc(nbuckets * sizeof(uint32_t));
        memset(bcounts, 0, nbuckets * sizeof(uint32_t));
        for (size_t i = 0; i < n; i++) {
            uint32_t h = gnu_hash_str(sym_dyn_name(l->dynsyms[i]));
            nhashes[i] = h;
            bcounts[h & bucket_mask]++;
        }
        uint32_t *boffs = thread_alloc(nbuckets * sizeof(uint32_t));
        uint32_t sum = 0;
        for (size_t i = 0; i < nbuckets; i++) {
            boffs[i] = sum;
            sum += bcounts[i];
        }
        for (size_t i = 0; i < n; i++) {
            uint32_t h = nhashes[i];
            size_t pos = boffs[h & bucket_mask]++;
            sorted[pos] = l->dynsyms[i];
            shashes[pos] = h;
        }
    }
    memcpy(l->dynsyms, sorted, n * sizeof(Symbol *));
    size_t maskwords = 1;
    while (maskwords * 64 < n + 1) maskwords <<= 1;
    l->gnu_maskwords = maskwords;
    l->gnu_shift2 = 6;
    size_t shift2 = l->gnu_shift2;
    size_t bloom_off = 16;
    size_t buckets_off = bloom_off + maskwords * 8;
    size_t chains_off = buckets_off + nbuckets * 4;
    Buf b = {0};
    buf_zero(&b, chains_off + n * 4);
    uint32_t *hdr = (uint32_t *)b.p;
    hdr[0] = (uint32_t)nbuckets;
    hdr[1] = 1;
    hdr[2] = (uint32_t)maskwords;
    hdr[3] = (uint32_t)shift2;
    uint64_t *bloom = (uint64_t *)(b.p + bloom_off);
    uint32_t *buckets = (uint32_t *)(b.p + buckets_off);
    uint32_t *chains = (uint32_t *)(b.p + chains_off);
    for (size_t i = 0; i < n; i++) {
        uint32_t h = shashes[i];
        size_t w = (h >> 6) & (maskwords - 1);
        bloom[w] |= (1ULL << (h & 63)) | (1ULL << ((h >> shift2) & 63));
    }
    for (size_t i = 0; i < n; i++) {
        uint32_t h = shashes[i];
        uint32_t bucket = h & bucket_mask;
        if (!buckets[bucket]) buckets[bucket] = (uint32_t)(i + 1);
        chains[i] = h & ~1u;
        if (i + 1 == n) {
            chains[i] |= 1;
        } else if ((shashes[i + 1] & bucket_mask) != bucket) {
            chains[i] |= 1;
        }
    }
    os[OS_GNU_HASH].gen = b;
    os[OS_GNU_HASH].size = b.len;
}

void dyn_prepare(Link *l) {
    OutSection *os = l->os;
    if (l->opt.rodynamic) os[OS_DYNAMIC].flags &= ~(uint64_t)SHF_WRITE;
    size_t n = l->ndynsyms;
    l->needed_off = thread_alloc((l->nneeded ? l->nneeded : 1) * sizeof(uint64_t));

    if (l->opt.hash_gnu) gnu_hash_build(l);
    if (!l->opt.hash_sysv) {
        if (l->opt.hash_gnu && n) {
            for (size_t i = 0; i < n; i++) l->dynsyms[i]->dynsym_idx = (int)(i + 1);
        }
    }
    StrIntern str;
    str_intern_init(&str);
    if (l->opt.soname) {
        l->soname_off = str_intern_add(&str, l->opt.soname, strlen(l->opt.soname));
    }
    for (size_t i = 0; i < l->nneeded; i++) {
        l->needed_off[i] = str_intern_add(&str, l->needed[i], strlen(l->needed[i]));
    }
    if (l->opt.rpath && *l->opt.rpath) {
        l->rpath_off = str_intern_add(&str, l->opt.rpath, strlen(l->opt.rpath));
    }
    if (l->opt.nfilters) {
        l->filter_offs = thread_alloc(l->opt.nfilters * sizeof(uint32_t));
        for (size_t i = 0; i < l->opt.nfilters; i++)
            l->filter_offs[i] = str_intern_add(&str, l->opt.filters[i], strlen(l->opt.filters[i]));
    }
    if (l->opt.nauxiliaries) {
        l->aux_offs = thread_alloc(l->opt.nauxiliaries * sizeof(uint32_t));
        for (size_t i = 0; i < l->opt.nauxiliaries; i++)
            l->aux_offs[i] = str_intern_add(&str, l->opt.auxiliaries[i], strlen(l->opt.auxiliaries[i]));
    }
    if (l->opt.audit && *l->opt.audit) {
        l->audit_off = str_intern_add(&str, l->opt.audit, strlen(l->opt.audit));
    }
    if (l->opt.depaudit && *l->opt.depaudit) {
        l->depaudit_off = str_intern_add(&str, l->opt.depaudit, strlen(l->opt.depaudit));
    }
    size_t nds = l->ndynsyms;
    size_t dpn = (size_t)pool_workers();
    if (dpn < 1) dpn = 1;
    if (dpn > 16) dpn = 16;
    if (dpn > nds) dpn = nds ? nds : 1;
    size_t dper = (nds + dpn - 1) / dpn;
    dpn = nds ? (nds + dper - 1) / dper : 1;
    if (nds >= 16384 && dpn > 1) {
        const char **names = xmalloc(nds * sizeof(const char *));
        uint32_t *lens = xmalloc(nds * sizeof(uint32_t));
        uint32_t *hashes = xmalloc(nds * sizeof(uint32_t));
        DynStrArg da = { .syms = l->dynsyms, .names = names, .lens = lens,
                         .hashes = hashes, .n = nds, .per = dper };
        pool_parallel(dyn_str_hash_chunk, &da, dpn);
        for (size_t i = 0; i < nds; i++) {
            Symbol *s = l->dynsyms[i];
            s->dynsym_idx = (int)(i + 1);
            s->dynstr_off = str_intern_add_hashed(&str, names[i], lens[i], hashes[i]);
        }
        free(names);
        free(lens);
        free(hashes);
    } else {
        for (size_t i = 0; i < nds; i++) {
            Symbol *s = l->dynsyms[i];
            const char *nm = sym_dyn_name(s);
            s->dynsym_idx = (int)(i + 1);
            s->dynstr_off = str_intern_add(&str, nm, nm == s->name ? s->name_len : strlen(nm));
        }
    }
    uint32_t rel_type = (l->machine == EM_AARCH64) ? R_AARCH64_RELATIVE : R_X86_64_RELATIVE;
    size_t nrel = 0;
    if (l->opt.pack_dyn_relocs) {
        for (size_t i = 0; i < l->ndynrels; i++)
            if (l->dynrels[i].type == rel_type) nrel++;
    }
    l->n_dynrels_emitted = l->ndynrels - nrel;
    if (nrel) {
        os[OS_RELR].present = 1;
        os[OS_RELR].size = nrel * 8;
    }
    version_prepare(l, &str.buf);
    os[OS_DYNSTR].gen = str.buf;
    os[OS_DYNSTR].size = str.buf.len;
    free(str.ents);

    /* SysV .hash */
    if (l->opt.hash_sysv) {
        size_t nbuckets = 2;
        while (nbuckets < n + 1) nbuckets <<= 1;
        l->hash_nbucket = nbuckets;
        size_t nchain = n + 1;
        Buf hb = {0};
        buf_zero(&hb, (2 + nbuckets + nchain) * 4);
        buf_set_u32(&hb, 0, (uint32_t)nbuckets);
        buf_set_u32(&hb, 4, (uint32_t)nchain);
        uint32_t *buckets = (uint32_t *)(hb.p + 8);
        uint32_t *chains = buckets + nbuckets;
        for (size_t i = 0; i < n; i++) {
            uint32_t h = elf_hash(sym_dyn_name(l->dynsyms[i])) % (uint32_t)nbuckets;
            chains[i + 1] = buckets[h];
            buckets[h] = (uint32_t)(i + 1);
        }
        os[OS_HASH].gen = hb;
        os[OS_HASH].size = hb.len;
    }

    os[OS_DYNSYM].size = (n + 1) * 24;
    os[OS_RELA_DYN].size = l->n_dynrels_emitted * 24;
    os[OS_RELA_PLT].size = l->npltrels * 24;
    os[OS_DYNAMIC].size = count_dynamic_entries(l) * 16;
    if (!os[OS_GOT].nins) os[OS_GOT].size = l->ngot * 8;
    os[OS_GOT_PLT].size = l->nplt ? (3 + l->nplt) * 8 : 0;
    if (l->machine == EM_AARCH64)
        aarch64_dyn_prepare(l);
    else if (l->machine == EM_S390)
        s390x_dyn_prepare(l);
    else if (l->machine == EM_RISCV)
        riscv_dyn_prepare(l);
    else if (l->machine == EM_PPC64)
        ppc64_dyn_prepare(l);
    else if (l->machine == EM_LOONGARCH)
        loongarch_dyn_prepare(l);
    else if (l->machine == EM_SPARCV9)
        sparc64_dyn_prepare(l);
    else
        os[OS_PLT].size = l->nplt ? (1 + l->nplt) * 16 : 0;
}

static void dyn_emit(Buf *b, uint64_t tag, uint64_t val) {
    buf_append_u64(b, tag);
    buf_append_u64(b, val);
}

static uint64_t dynrel_target(Link *l, DynReloc *d) {
    switch (d->got_kind) {
    case 1: return l->os[OS_GOT].vaddr + d->got_off;
    case 2:
        if (l->machine == EM_SPARCV9) return l->os[OS_PLT].vaddr + d->got_off;
        return l->os[OS_GOT_PLT].vaddr + d->got_off;
    case 3: return l->os[OS_BSS].vaddr + d->got_off;
    default:
        if (!d->isec) return 0;
        return l->os[d->isec->outsec].vaddr + d->isec->out_off + d->off;
    }
}

static uint64_t local_sym_addr(InputFile *f, uint32_t idx) {
    Elf64_Sym *es = &f->syms[idx];
    uint32_t shndx = input_sym_shndx(f, es);
    if (shndx == SHN_ABS) return es->st_value;
    if (shndx >= (uint32_t)f->nisec) return 0;
    InputSection *is = &f->isecs[shndx];
    return isec_addr(L, is, es->st_value);
}

static void fill_rela_buf(Link *l, Buf *b, DynReloc *arr, size_t n, int skip_relative,
                          size_t cnt) {
    uint32_t rel_type = (l->machine == EM_AARCH64) ? R_AARCH64_RELATIVE :
                        (l->machine == EM_S390) ? R_390_RELATIVE :
                        (l->machine == EM_RISCV) ? R_RISCV_RELATIVE :
                        (l->machine == EM_LOONGARCH) ? loongarch_relative_type() :
                        (l->machine == EM_PPC64) ? R_PPC64_RELATIVE :
                        (l->machine == EM_SPARCV9) ? R_SPARC_RELATIVE : R_X86_64_RELATIVE;
    uint32_t irel_type = (l->machine == EM_AARCH64) ? R_AARCH64_IRELATIVE : R_X86_64_IRELATIVE;
    Elf64_Rela *out = xmalloc((cnt ? cnt : 1) * sizeof(Elf64_Rela));
    b->p = (uint8_t *)out;
    b->len = cnt * sizeof(Elf64_Rela);
    b->cap = b->len;
    size_t j = 0;
    for (size_t i = 0; i < n; i++) {
        DynReloc *d = &arr[i];
        if (skip_relative && d->type == rel_type) continue;
        uint64_t target = dynrel_target(l, d);
        (void)0;
        uint32_t symidx = (d->type == rel_type || d->type == irel_type) ? 0
                          : (d->sym && d->sym->dynsym_idx > 0 ? (uint32_t)d->sym->dynsym_idx : 0);
        uint64_t addend = d->addend;
        if (d->type == rel_type) {
            uint64_t S = 0;
            if (d->sym) S = d->sym->final_addr;
            if (d->is_local) {
                if (d->local_isec) {
                    if (d->local_isec->merge && d->addend >= 0) {
                        S = isec_addr(l, d->local_isec, d->local_value + d->addend);
                        d->addend = 0;
                    } else {
                        OutSection *o = &l->os[d->local_isec->outsec];
                        S = o->vaddr + d->local_isec->out_off + d->local_value;
                    }
                } else if (d->local_isec == NULL && d->local_value == 0 && d->sym == NULL) {
                    /* GOTPLT[0] special */
                }
            }
            if (!d->sym && !d->is_local && d->got_kind == 2 && d->got_off == 0)
                S = l->os[OS_DYNAMIC].vaddr;
            addend = S + d->addend;
        } else if (d->type == irel_type) {
            uint64_t S = d->sym ? d->sym->resolver_addr : 0;
            addend = S + d->addend;
        }
        out[j].r_offset = target;
        out[j].r_info = ((uint64_t)symidx << 32) | d->type;
        out[j].r_addend = (int64_t)addend;
        j++;
    }
    if (j != cnt)
        die("internal: dynamic relocation count mismatch (%zu vs %zu)", j, cnt);
}

void dyn_finalize(Link *l) {
    OutSection *os = l->os;

    /* .dynsym */
    if (os[OS_DYNSYM].size) {
        Buf b = {0};
        buf_zero(&b, (l->ndynsyms + 1) * 24);
        for (size_t i = 0; i < l->ndynsyms; i++) {
            Symbol *s = l->dynsyms[i];
            Elf64_Sym es;
            memset(&es, 0, sizeof(es));
            es.st_name = s->dynstr_off;
            if (s->state == 2 && !s->is_copy) {
                es.st_info = ELF64_ST_INFO(STB_GLOBAL, s->type ? s->type : STT_NOTYPE);
                es.st_shndx = SHN_UNDEF;
            } else if (s->is_copy || s->state == 4) {
                es.st_info = ELF64_ST_INFO(STB_GLOBAL, s->type ? s->type : STT_OBJECT);
                es.st_shndx = (uint16_t)os[OS_BSS].shndx;
                es.st_value = tls_sym_st_value(l, s);
                es.st_size = s->dso_size ? s->dso_size : s->sym_size;
            } else {
                es.st_info = ELF64_ST_INFO(s->binding ? s->binding : STB_GLOBAL,
                                           s->type ? s->type : STT_NOTYPE);
                es.st_shndx = (s->final_sec >= 0 && os[s->final_sec].shndx > 0)
                                ? (uint16_t)os[s->final_sec].shndx
                                : SHN_ABS;
                es.st_value = (s->type == STT_GNU_IFUNC)
                                ? s->resolver_addr : tls_sym_st_value(l, s);
                es.st_size = s->sym_size;
            }
            es.st_other = s->visibility;
            buf_put(&b, (i + 1) * 24, &es, 24);
        }
        os[OS_DYNSYM].gen = b;
    }

    if (os[OS_RELA_DYN].size) {
        Buf b = {0};
        fill_rela_buf(l, &b, l->dynrels, l->ndynrels, l->opt.pack_dyn_relocs,
                      l->n_dynrels_emitted);
        os[OS_RELA_DYN].gen = b;
    }
    if (os[OS_RELA_PLT].size) {
        Buf b = {0};
        fill_rela_buf(l, &b, l->pltrels, l->npltrels, 0, l->npltrels);
        os[OS_RELA_PLT].gen = b;
    }

    /* .dynamic */
    if (!l->has_dynamic) goto fill_tables;
    Buf dyn = {0};
    if (l->opt.soname) dyn_emit(&dyn, DT_SONAME, l->soname_off);
    for (size_t i = 0; i < l->nneeded; i++)
        dyn_emit(&dyn, DT_NEEDED, l->needed_off[i]);
    if (l->opt.rpath && *l->opt.rpath)
        dyn_emit(&dyn, l->opt.enable_new_dtags ? DT_RUNPATH : DT_RPATH, l->rpath_off);
    for (size_t i = 0; i < l->opt.nauxiliaries; i++)
        dyn_emit(&dyn, DT_AUXILIARY, l->aux_offs[i]);
    if (l->opt.audit && *l->opt.audit) dyn_emit(&dyn, DT_AUDIT, l->audit_off);
    if (l->opt.depaudit && *l->opt.depaudit) dyn_emit(&dyn, DT_DEPAUDIT, l->depaudit_off);
    for (size_t i = 0; i < l->opt.nfilters; i++)
        dyn_emit(&dyn, DT_FILTER, l->filter_offs[i]);
    if (l->opt.hash_sysv) dyn_emit(&dyn, DT_HASH, os[OS_HASH].vaddr);
    if (l->opt.hash_gnu) dyn_emit(&dyn, DT_GNU_HASH, os[OS_GNU_HASH].vaddr);
    dyn_emit(&dyn, DT_STRTAB, os[OS_DYNSTR].vaddr);
    dyn_emit(&dyn, DT_SYMTAB, os[OS_DYNSYM].vaddr);
    dyn_emit(&dyn, DT_STRSZ, os[OS_DYNSTR].size);
    dyn_emit(&dyn, DT_SYMENT, 24);
    if (l->ndynrels) {
        dyn_emit(&dyn, DT_RELA, os[OS_RELA_DYN].vaddr);
        dyn_emit(&dyn, DT_RELASZ, os[OS_RELA_DYN].size);
        dyn_emit(&dyn, DT_RELAENT, 24);
    }
    if (os[OS_RELR].present) {
        dyn_emit(&dyn, DT_RELR, os[OS_RELR].vaddr);
        dyn_emit(&dyn, DT_RELRSZ, os[OS_RELR].size);
        dyn_emit(&dyn, DT_RELRENT, 8);
    }
    if (l->npltrels) {
        dyn_emit(&dyn, DT_PLTGOT,
                 l->machine == EM_SPARCV9 ? os[OS_PLT].vaddr : os[OS_GOT_PLT].vaddr);
        dyn_emit(&dyn, DT_PLTRELSZ, os[OS_RELA_PLT].size);
        dyn_emit(&dyn, DT_PLTREL, DT_RELA);
        dyn_emit(&dyn, DT_JMPREL, os[OS_RELA_PLT].vaddr);
    }
    if (l->opt.init_sym) {
        Symbol *s = sym_find(l->opt.init_sym);
        if (!s || s->state != 1)
            die("--init symbol '%s' is not defined", l->opt.init_sym);
        dyn_emit(&dyn, DT_INIT, s->final_addr);
    } else if (os[OS_INIT].present) {
        dyn_emit(&dyn, DT_INIT, os[OS_INIT].vaddr);
    }
    if (l->opt.fini_sym) {
        Symbol *s = sym_find(l->opt.fini_sym);
        if (!s || s->state != 1)
            die("--fini symbol '%s' is not defined", l->opt.fini_sym);
        dyn_emit(&dyn, DT_FINI, s->final_addr);
    } else if (os[OS_FINI].present) {
        dyn_emit(&dyn, DT_FINI, os[OS_FINI].vaddr);
    }
    if (os[OS_INIT_ARRAY].present) {
        dyn_emit(&dyn, DT_INIT_ARRAY, os[OS_INIT_ARRAY].vaddr);
        dyn_emit(&dyn, DT_INIT_ARRAYSZ, os[OS_INIT_ARRAY].size);
    }
    if (os[OS_FINI_ARRAY].present) {
        dyn_emit(&dyn, DT_FINI_ARRAY, os[OS_FINI_ARRAY].vaddr);
        dyn_emit(&dyn, DT_FINI_ARRAYSZ, os[OS_FINI_ARRAY].size);
    }
    if (os[OS_PREINIT_ARRAY].present) {
        dyn_emit(&dyn, DT_PREINIT_ARRAY, os[OS_PREINIT_ARRAY].vaddr);
        dyn_emit(&dyn, DT_PREINIT_ARRAYSZ, os[OS_PREINIT_ARRAY].size);
    }
    if (l->verdef_count || l->verneed_count)
        dyn_emit(&dyn, DT_VERSYM, os[OS_GNU_VERSION].vaddr);
    if (l->verdef_count) {
        dyn_emit(&dyn, DT_VERDEF, os[OS_GNU_VERSION_D].vaddr);
        dyn_emit(&dyn, DT_VERDEFNUM, (uint64_t)l->verdef_count);
    }
    if (l->verneed_count) {
        dyn_emit(&dyn, DT_VERNEED, os[OS_GNU_VERSION_R].vaddr);
        dyn_emit(&dyn, DT_VERNEEDNUM, (uint64_t)l->verneed_count);
    }
    {
        uint32_t fl = 0;
        uint64_t f1 = 0;
        if (l->opt.now) { fl |= DF_BIND_NOW; f1 |= DF_1_NOW; }
        if (l->opt.z_origin) { fl |= DF_ORIGIN; f1 |= DF_1_ORIGIN; }
        f1 |= l->opt.flags1_extra;
        if (l->opt.z_nodefaultlib) f1 |= 0x00000800u;
        if (l->output_type == ET_DYN && !l->opt.shared && (l->opt.pie || l->opt.shared))
            f1 |= DF_1_PIE;
        if (fl) dyn_emit(&dyn, DT_FLAGS, fl);
        if (f1) dyn_emit(&dyn, DT_FLAGS_1, f1);
    }
    if (l->ntextrel && (l->opt.pie || l->opt.shared))
        dyn_emit(&dyn, DT_TEXTREL, 0);
    dyn_emit(&dyn, DT_NULL, 0);
    for (size_t i = 0; i < l->opt.spare_dynamic_tags; i++)
        dyn_emit(&dyn, DT_NULL, 0);
    if (dyn.len != os[OS_DYNAMIC].size)
        die("internal: dynamic size mismatch (%zu vs %llu)", dyn.len,
            (unsigned long long)os[OS_DYNAMIC].size);
    os[OS_DYNAMIC].gen = dyn;

fill_tables:
    /* .got and .got.plt */
    if (os[OS_GOT].size) {
        Buf gb = {0};
        buf_zero(&gb, os[OS_GOT].size);
        for (size_t i = 0; i < os[OS_GOT].nins; i++) {
            InputSection *is = os[OS_GOT].ins[i];
            if (is->type == SHT_NOBITS || !is->data || !is->copy_size) continue;
            buf_put(&gb, is->out_off, is->data, is->copy_size);
        }
        for (size_t si = 0; si < l->nsym_all; si++) {
            Symbol *s = l->sym_all[si];
            if (s->got_idx < 0) continue;
            if (s->state == 2) continue; /* loader fills GLOB_DAT */
            uint64_t v = s->final_addr;
            tls_got_value_symbol(l, s, &v);
            buf_put(&gb, (size_t)s->got_idx * 8, &v, 8);
        }
        for (size_t i = 0; i < l->nlocal_got_refs; i++) {
            LocalGotRef *r = &l->local_got_refs[i];
            uint64_t v = local_sym_addr(r->f, r->symidx);
            tls_got_value_local(l, r->f, r->symidx, &v);
            buf_put(&gb, (size_t)r->slot * 8, &v, 8);
        }
        os[OS_GOT].gen = gb;
    }
    if (l->machine == EM_PPC64) {
        ppc64_finalize_plt(l);
    } else if (l->machine == EM_AARCH64) {
        aarch64_finalize_plt(l);
    } else if (l->machine == EM_S390) {
        s390x_finalize_plt(l);
    } else if (l->machine == EM_RISCV) {
        riscv_finalize_plt(l);
    } else if (l->machine == EM_LOONGARCH) {
        loongarch_finalize_plt(l);
    } else if (l->machine == EM_SPARCV9) {
        sparc64_finalize_plt(l);
    } else if (os[OS_GOT_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_GOT_PLT].size);
        uint64_t dyn_addr = os[OS_DYNAMIC].vaddr;
        buf_put(&b, 0, &dyn_addr, 8);
        uint64_t plt_base = os[OS_PLT].vaddr;
        for (size_t i = 0; i < l->nplt; i++) {
            uint64_t init = plt_base + 16 * (i + 1) + 6;
            buf_put(&b, 24 + 8 * i, &init, 8);
        }
        os[OS_GOT_PLT].gen = b;
    }
    if (l->machine != EM_AARCH64 && l->machine != EM_S390 &&
        l->machine != EM_RISCV && l->machine != EM_PPC64 &&
        l->machine != EM_LOONGARCH && l->machine != EM_SPARCV9 && os[OS_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_PLT].size);
        uint64_t plt = os[OS_PLT].vaddr;
        uint64_t gotplt = os[OS_GOT_PLT].vaddr;
        /* PLT0 */
        {
            int32_t disp1 = (int32_t)((gotplt + 8) - (plt + 6));
            int32_t disp2 = (int32_t)((gotplt + 16) - (plt + 12));
            uint8_t code[16] = { 0xff, 0x35, 0, 0, 0, 0,
                                 0xff, 0x25, 0, 0, 0, 0,
                                 0x0f, 0x1f, 0x40, 0x00 };
            memcpy(code + 2, &disp1, 4);
            memcpy(code + 8, &disp2, 4);
            buf_put(&b, 0, code, 16);
        }
        for (size_t i = 0; i < l->nplt; i++) {
            uint64_t stub = plt + 16 * (i + 1);
            uint8_t code[16];
            code[0] = 0xff; code[1] = 0x25;
            int32_t disp = (int32_t)((gotplt + 24 + 8 * i) - (stub + 6));
            memcpy(code + 2, &disp, 4);
            code[6] = 0x68;
            uint32_t idx = (uint32_t)i;
            memcpy(code + 7, &idx, 4);
            code[11] = 0xe9;
            int32_t jmp = (int32_t)(plt - (stub + 16));
            memcpy(code + 12, &jmp, 4);
            buf_put(&b, 16 * (i + 1), code, 16);
        }
        os[OS_PLT].gen = b;
    }

    /* .interp */
    if (!l->has_dynamic) return;
}


size_t dyn_reloc_writes(Link *l, DynWrite **out) {
    *out = NULL;
    if (!l->outbuf) return 0;
    DynWrite *w = l->ndynrels ? xmalloc(l->ndynrels * sizeof(DynWrite)) : NULL;
    size_t n = 0;
    uint64_t file_limit = l->seg_off[2] + l->seg_filesz[2];
    for (size_t i = 0; i < l->ndynrels; i++) {
        DynReloc *d = &l->dynrels[i];
        if (!d->isec) continue;
        uint64_t target = dynrel_target(l, d);
        if (target < l->base_addr) continue;
        uint64_t off = target - l->base_addr;
        if (off + 8 > l->outbuf_size || off + 8 > file_limit) continue;
        uint64_t val = 0;
        if (l->opt.apply_dynamic_relocs) {
            uint32_t rel_type = (l->machine == EM_AARCH64) ? R_AARCH64_RELATIVE :
                                (l->machine == EM_SPARCV9) ? R_SPARC_RELATIVE : R_X86_64_RELATIVE;
            if (d->type == rel_type) {
                uint64_t S = 0;
                if (d->sym) S = d->sym->final_addr;
                if (d->is_local && d->local_isec) {
                    OutSection *o = &l->os[d->local_isec->outsec];
                    S = o->vaddr + d->local_isec->out_off + d->local_value;
                }
                if (!d->sym && !d->is_local && d->got_kind == 2 && d->got_off == 0)
                    S = l->os[OS_DYNAMIC].vaddr;
                val = S + d->addend;
            } else if (d->type == R_X86_64_64 ||
                       (l->machine == EM_AARCH64 && d->type == R_AARCH64_ABS64) ||
                       (l->machine == EM_SPARCV9 && d->type == R_SPARC_64)) {
                val = (d->sym ? d->sym->final_addr : 0) + d->addend;
            } else {
                val = d->addend;
            }
        }
        w[n].off = off;
        w[n].val = val;
        n++;
    }
    *out = w;
    return n;
}

void dyn_apply_relocs(Link *l) {
    if (!l->outbuf) return;
    uint64_t file_limit = l->seg_off[2] + l->seg_filesz[2];
    for (size_t i = 0; i < l->ndynrels; i++) {
        DynReloc *d = &l->dynrels[i];
        if (!d->isec) continue;
        uint64_t target = dynrel_target(l, d);
        if (target < l->base_addr) continue;
        uint64_t off = target - l->base_addr;
        if (off + 8 > l->outbuf_size || off + 8 > file_limit) continue;
        if (!l->opt.apply_dynamic_relocs) {
            uint64_t zero = 0;
            memcpy(l->outbuf + off, &zero, 8);
            continue;
        }
        uint32_t rel_type = (l->machine == EM_AARCH64) ? R_AARCH64_RELATIVE :
                            (l->machine == EM_SPARCV9) ? R_SPARC_RELATIVE : R_X86_64_RELATIVE;
        uint64_t val = 0;
        if (d->type == rel_type) {
            uint64_t S = 0;
            if (d->sym) S = d->sym->final_addr;
            if (d->is_local && d->local_isec) {
                OutSection *o = &l->os[d->local_isec->outsec];
                S = o->vaddr + d->local_isec->out_off + d->local_value;
            }
            if (!d->sym && !d->is_local && d->got_kind == 2 && d->got_off == 0)
                S = l->os[OS_DYNAMIC].vaddr;
            val = S + d->addend;
        } else if (d->type == R_X86_64_64 ||
                   (l->machine == EM_AARCH64 && d->type == R_AARCH64_ABS64) ||
                   (l->machine == EM_SPARCV9 && d->type == R_SPARC_64)) {
            val = (d->sym ? d->sym->final_addr : 0) + d->addend;
        } else {
            val = d->addend;
        }
        memcpy(l->outbuf + off, &val, 8);
    }
}

static void relr_sort_u64(uint64_t *a, size_t n) {
    if (n < 2) return;
    uint64_t mx = 0;
    for (size_t i = 0; i < n; i++)
        if (a[i] > mx) mx = a[i];
    int passes = 0;
    while (mx) { passes++; mx >>= 8; }
    if (!passes) passes = 1;
    uint64_t *tmp = xmalloc(n * sizeof(uint64_t));
    uint64_t *src = a, *dst = tmp;
    for (int pass = 0; pass < passes; pass++) {
        size_t count[256] = {0};
        int shift = pass * 8;
        for (size_t i = 0; i < n; i++)
            count[(src[i] >> shift) & 0xff]++;
        size_t pos[256], sum = 0;
        for (int k = 0; k < 256; k++) { pos[k] = sum; sum += count[k]; }
        for (size_t i = 0; i < n; i++) {
            uint8_t d = (uint8_t)((src[i] >> shift) & 0xff);
            dst[pos[d]++] = src[i];
        }
        uint64_t *t = src; src = dst; dst = t;
    }
    if (src != a) memcpy(a, src, n * sizeof(uint64_t));
    free(tmp);
}

void relr_build(Link *l) {
    uint32_t rel_type = (l->machine == EM_AARCH64) ? R_AARCH64_RELATIVE : R_X86_64_RELATIVE;
    size_t n = l->ndynrels - l->n_dynrels_emitted;
    uint64_t *offs = xmalloc((n ? n : 1) * sizeof(uint64_t));
    size_t k = 0;
    for (size_t i = 0; i < l->ndynrels; i++) {
        DynReloc *d = &l->dynrels[i];
        if (d->type != rel_type) continue;
        offs[k++] = dynrel_target(l, d);
    }
    relr_sort_u64(offs, k);
    size_t m = 0;
    for (size_t i = 0; i < k; i++) {
        if (i && offs[i] == offs[i - 1]) continue;
        offs[m++] = offs[i];
    }
    Buf b = {0};
    size_t i = 0;
    while (i < m) {
        uint64_t base = offs[i];
        buf_append_u64(&b, base);
        i++;
        for (uint64_t win = 0; i < m; win++) {
            uint64_t ws = base + 8 + win * 63ull * 8ull;
            if (offs[i] < ws || offs[i] >= ws + 63ull * 8ull) break;
            uint64_t bitmap = 1;
            while (i < m && offs[i] >= ws && offs[i] < ws + 63ull * 8ull) {
                uint64_t bit = (offs[i] - ws) / 8 + 1;
                bitmap |= 1ULL << bit;
                i++;
            }
            buf_append_u64(&b, bitmap);
            uint64_t nws = base + 8 + (win + 1) * 63ull * 8ull;
            if (i >= m || offs[i] != nws) break;
        }
    }
    free(offs);
    l->os[OS_RELR].gen = b;
    l->os[OS_RELR].size = b.len;
    l->os[OS_RELR].present = b.len > 0;
}
