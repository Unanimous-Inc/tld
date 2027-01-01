#include "tld.h"

static int retain_has(Link *l, const char *name) {
    for (size_t i = 0; i < l->nretain_syms; i++)
        if (strcmp(l->retain_syms[i], name) == 0) return 1;
    return 0;
}

static int global_sym_eligible(Link *l, Symbol *s) {
    if (s->state == 5 || s->state == 6) return 0;
    if (s->state == 0 && s->binding != STB_WEAK) return 0;
    if (l->nretain_syms && !retain_has(l, s->name)) return 0;
    return 1;
}

static int local_sym_eligible(Link *l, const char *name, size_t len, uint8_t type) {
    if (l->nretain_syms) return 0;
    if (l->opt.discard_all) return 0;
    if (type == STT_SECTION) return 0;
    if (!l->opt.discard_none && len >= 2 && name[0] == '.' && name[1] == 'L') return 0;
    return 1;
}

static int outsec_present_for_symtab(Link *l, int id) {
    if (id == OS_COMMENT) return 0;
    if (id == OS_SHSTRTAB) return 1;
    OutSection *o = &l->os[id];
    if (o->size > 0 || o->nins > 0 || o->gen.len > 0) return 1;
    if (id == OS_INTERP && l->has_dynamic && l->opt.dynamic_linker &&
        !l->opt.shared && !l->opt.no_dynamic_linker)
        return 1;
    return 0;
}

typedef struct {
    const char *name;
    uint32_t len;
    uint32_t off;
    uint32_t hash;
} NameEnt;

typedef struct {
    uint32_t hash;
    uint32_t idx;
} NameSort;

typedef struct {
    NameEnt *ents;
    size_t n, chunk;
} NameHashArg;

static void name_hash_task(void *arg, size_t ci) {
    NameHashArg *a = arg;
    size_t start = ci * a->chunk;
    size_t end = start + a->chunk;
    if (end > a->n) end = a->n;
    for (size_t i = start; i < end; i++) {
        NameEnt *e = &a->ents[i];
        e->hash = e->len ? (uint32_t)hash_bytes(e->name, e->len) : 0;
    }
}

static NameEnt *name_sort_cmp_base;
static int name_sort_cmp(const void *pa, const void *pb) {
    const NameEnt *a = &name_sort_cmp_base[*(const uint32_t *)pa];
    const NameEnt *b = &name_sort_cmp_base[*(const uint32_t *)pb];
    if (a->len != b->len) return a->len < b->len ? -1 : 1;
    int c = memcmp(a->name, b->name, a->len);
    return c;
}

typedef struct {
    NameSort *src, *dst;
    size_t *count;
    size_t n, per, nch;
    int shift;
} RadixArg;

static void radix_count_task(void *arg, size_t ci) {
    RadixArg *r = arg;
    size_t *count = r->count + ci * 65536;
    memset(count, 0, 65536 * sizeof(size_t));
    size_t start = ci * r->per;
    size_t end = start + r->per;
    if (end > r->n) end = r->n;
    for (size_t i = start; i < end; i++)
        count[(r->src[i].hash >> r->shift) & 0xffff]++;
}

static void radix_scatter_task(void *arg, size_t ci) {
    RadixArg *r = arg;
    size_t *count = r->count + ci * 65536;
    size_t start = ci * r->per;
    size_t end = start + r->per;
    if (end > r->n) end = r->n;
    for (size_t i = start; i < end; i++) {
        uint16_t d = (uint16_t)((r->src[i].hash >> r->shift) & 0xffff);
        r->dst[count[d]++] = r->src[i];
    }
}

static void sort_name_hashes(NameSort *a, size_t n) {
    NameSort *b = xmalloc(n * sizeof(NameSort));
    NameSort *src = a, *dst = b;
    /* Each chunk pays a 64K histogram and 64K serial prefix entries per
       pass, so a chunk is only worth its own histogram once it has a
       histogram's worth of keys. */
    size_t nch = (size_t)pool_workers() * 2;
    if (nch > 1 && nch > n / 65536) nch = n / 65536;
    if (nch < 1) nch = 1;
    size_t per = (n + nch - 1) / nch;
    if (!per) per = 1;
    nch = (n + per - 1) / per;
    size_t *count = nch > 1 ? xmalloc(nch * 65536 * sizeof(size_t)) : NULL;
    for (int shift = 0; shift < 32; shift += 16) {
        if (nch > 1) {
            RadixArg ra = { .src = src, .dst = dst, .count = count,
                            .n = n, .per = per, .nch = nch, .shift = shift };
            pool_parallel(radix_count_task, &ra, nch);
            uint64_t sum = 0;
            for (int k = 0; k < 65536; k++) {
                uint64_t at = sum;
                for (size_t ci = 0; ci < nch; ci++) {
                    size_t c = count[ci * 65536 + k];
                    count[ci * 65536 + k] = (size_t)at;
                    at += c;
                }
                sum = at;
            }
            pool_parallel(radix_scatter_task, &ra, nch);
        } else {
            size_t *cnt = xmalloc(65536 * sizeof(size_t));
            memset(cnt, 0, 65536 * sizeof(size_t));
            for (size_t i = 0; i < n; i++)
                cnt[(src[i].hash >> shift) & 0xffff]++;
            size_t sum = 0;
            for (int k = 0; k < 65536; k++) {
                size_t c = cnt[k];
                cnt[k] = sum;
                sum += c;
            }
            for (size_t i = 0; i < n; i++) {
                uint16_t d = (uint16_t)((src[i].hash >> shift) & 0xffff);
                dst[cnt[d]++] = src[i];
            }
            free(cnt);
        }
        NameSort *t = src; src = dst; dst = t;
    }
    free(count);
    if (src != a) memcpy(a, src, n * sizeof(NameSort));
    free(b);
}

/* Assign each name its first-occurrence index within the batch. */
static void name_assign_canon(NameEnt *ents, size_t n, uint32_t *canon) {
    NameSort *srt = xmalloc(n * sizeof(NameSort));
    for (size_t i = 0; i < n; i++) { srt[i].hash = ents[i].hash; srt[i].idx = (uint32_t)i; }
    sort_name_hashes(srt, n);
    for (size_t i = 0; i < n; i++) canon[i] = (uint32_t)i;
    for (size_t g = 0; g < n;) {
        size_t ge = g + 1;
        while (ge < n && srt[ge].hash == srt[g].hash) ge++;
        size_t glen = ge - g;
        if (glen > 1) {
            if (glen <= 64) {
                for (size_t a = g; a < ge; a++) {
                    uint32_t ia = srt[a].idx;
                    NameEnt *ea = &ents[ia];
                    if (ea->len == 0) {
                        for (size_t b = g; b < a; b++) {
                            if (ents[srt[b].idx].len == 0) {
                                canon[ia] = canon[srt[b].idx];
                                break;
                            }
                        }
                        continue;
                    }
                    for (size_t b = g; b < a; b++) {
                        uint32_t ib = srt[b].idx;
                        NameEnt *eb = &ents[ib];
                        if (eb->len == ea->len &&
                            memcmp(eb->name, ea->name, ea->len) == 0) {
                            canon[ia] = canon[ib];
                            break;
                        }
                    }
                }
            } else {
                uint32_t *tmp = xmalloc(glen * sizeof(uint32_t));
                for (size_t a = 0; a < glen; a++) tmp[a] = srt[g + a].idx;
                name_sort_cmp_base = ents;
                qsort(tmp, glen, sizeof(uint32_t), name_sort_cmp);
                for (size_t a = 0; a < glen;) {
                    size_t b = a + 1;
                    while (b < glen &&
                           ents[tmp[b]].len == ents[tmp[a]].len &&
                           memcmp(ents[tmp[b]].name, ents[tmp[a]].name,
                                  ents[tmp[a]].len) == 0)
                        b++;
                    uint32_t best = tmp[a];
                    for (size_t c = a + 1; c < b; c++)
                        if (tmp[c] < best) best = tmp[c];
                    for (size_t c = a; c < b; c++) canon[tmp[c]] = best;
                    a = b;
                }
                free(tmp);
            }
        }
        g = ge;
    }
    free(srt);
}

typedef struct {
    char *data;
    NameEnt *ents;
    uint32_t *canon;
    size_t n, chunk;
} NameCopyArg;

static void name_copy_task(void *arg, size_t ci) {
    NameCopyArg *ca = arg;
    size_t start = ci * ca->chunk;
    size_t end = start + ca->chunk;
    if (end > ca->n) end = ca->n;
    for (size_t i = start; i < end; i++) {
        if (ca->canon[i] != (uint32_t)i) continue;
        NameEnt *e = &ca->ents[i];
        if (!e->len) continue;
        memcpy(ca->data + e->off, e->name, e->len);
        ca->data[(size_t)e->off + e->len] = 0;
    }
}

static void name_push(NameEnt **ents, size_t *n, size_t *cap,
                      const char *name, uint32_t len) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 1024;
        *ents = xrealloc(*ents, *cap * sizeof(NameEnt));
    }
    NameEnt *e = &(*ents)[(*n)++];
    e->name = name;
    e->len = len;
    e->off = 0;
    e->hash = 0;
}

typedef struct {
    LocalSymOut *los;
    size_t n, cap;
    NameEnt *ents;
    size_t ne, cape;
} LocalChunk;

typedef struct {
    Link *l;
    size_t per;
    LocalChunk *chunks;
} LocalArg;

static void local_gather_task(void *arg, size_t ci) {
    LocalArg *la = arg;
    Link *l = la->l;
    LocalChunk *c = &la->chunks[ci];
    size_t start = ci * la->per;
    size_t end = start + la->per;
    if (end > l->nordered) end = l->nordered;
    size_t bound = 0;
    for (size_t oi = start; oi < end; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->syms || !f->strtab) continue;
        size_t nlocal = f->nsyms - f->nglobal_entries;
        if (nlocal > 1) bound += nlocal - 1;
    }
    if (!bound) return;
    c->los = xmalloc(bound * sizeof(LocalSymOut));
    c->ents = xmalloc(bound * sizeof(NameEnt));
    for (size_t oi = start; oi < end; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->syms || !f->strtab) continue;
        size_t nlocal = f->nsyms - f->nglobal_entries;
        for (size_t i = 1; i < nlocal; i++) {
            Elf64_Sym *es = &f->syms[i];
            if (es->st_name == 0) continue;
            uint8_t type = ELF64_ST_TYPE(es->st_info);
            if (type == STT_SECTION) continue;
            const char *name = f->strtab + es->st_name;
            if (!l->opt.discard_none && name[0] == '.' && name[1] == 'L') continue;
            size_t nlen = strlen(name);
            if (!nlen) continue;
            if (!local_sym_eligible(l, name, nlen, type)) continue;
            InputSection *is = NULL;
            uint32_t shndx = input_sym_shndx(f, es);
            if (shndx != SHN_ABS) {
                if (shndx == SHN_UNDEF || shndx == SHN_COMMON) continue;
                if (shndx >= (uint32_t)f->nisec) continue;
                is = &f->isecs[shndx];
                if (is->discarded || is->outsec < 0) continue;
            }
            LocalSymOut *lo = &c->los[c->n++];
            lo->name = name;
            lo->name_len = (uint32_t)nlen;
            lo->symtab_off = 0;
            lo->file = f;
            lo->isec = is;
            lo->value = es->st_value;
            lo->size = es->st_size;
            lo->type = type;
            lo->other = es->st_other;
            lo->is_abs = shndx == SHN_ABS;
            NameEnt *e = &c->ents[c->ne++];
            e->name = name;
            e->len = (uint32_t)nlen;
            e->off = 0;
            e->hash = 0;
        }
    }
    c->cap = c->n;
    c->cape = c->ne;
}

void symtab_prepare(Link *l) {
    if (!l->opt.emit_symtab) return;
    int nsyms_sec = 0;
    if (l->opt.emit_relocs) {
        for (int id = 0; id < OS_COUNT; id++) {
            if (!outsec_present_for_symtab(l, id)) continue;
            l->os_secsym[id] = ++nsyms_sec;
        }
    }
    l->nsymtab_secsyms = nsyms_sec;
    size_t count = 0;
    NameEnt *ents = NULL;
    size_t nents = 0, capents = 0;

    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (!global_sym_eligible(l, s)) continue;
        if (l->nout_syms == l->cap_out_syms) {
            l->cap_out_syms = l->cap_out_syms ? l->cap_out_syms * 2 : 256;
            l->out_syms = xrealloc(l->out_syms, l->cap_out_syms * sizeof(Symbol *));
        }
        l->out_syms[l->nout_syms++] = s;
        name_push(&ents, &nents, &capents, s->name, s->name_len);
        count++;
    }
    if (!l->nretain_syms && !l->opt.discard_all && l->nordered) {
        size_t nchunks = (size_t)pool_workers() * 4;
        if (nchunks < 1) nchunks = 1;
        if (nchunks > l->nordered) nchunks = l->nordered;
        size_t per = (l->nordered + nchunks - 1) / nchunks;
        if (!per) per = 1;
        LocalChunk *chunks = xcalloc(nchunks, sizeof(LocalChunk));
        LocalArg la = { .l = l, .per = per, .chunks = chunks };
        pool_parallel(local_gather_task, &la, nchunks);
        size_t total_loc = 0, total_ent = 0;
        for (size_t ci = 0; ci < nchunks; ci++) {
            total_loc += chunks[ci].n;
            total_ent += chunks[ci].ne;
        }
        if (total_loc) {
            size_t need = l->nlocal_out_syms + total_loc;
            if (need > l->cap_local_out_syms) {
                l->local_out_syms = xrealloc(l->local_out_syms, need * sizeof(LocalSymOut));
                l->cap_local_out_syms = need;
            }
        }
        if (nents + total_ent > capents) {
            capents = nents + total_ent;
            ents = xrealloc(ents, capents * sizeof(NameEnt));
        }
        size_t loc_at = l->nlocal_out_syms;
        size_t ent_at = nents;
        for (size_t ci = 0; ci < nchunks; ci++) {
            if (chunks[ci].n) {
                memcpy(l->local_out_syms + loc_at, chunks[ci].los,
                       chunks[ci].n * sizeof(LocalSymOut));
                loc_at += chunks[ci].n;
            }
            if (chunks[ci].ne) {
                memcpy(ents + ent_at, chunks[ci].ents,
                       chunks[ci].ne * sizeof(NameEnt));
                ent_at += chunks[ci].ne;
            }
            free(chunks[ci].los);
            free(chunks[ci].ents);
        }
        l->nlocal_out_syms = loc_at;
        nents = ent_at;
        count += total_loc;
        free(chunks);
    }

    size_t buflen = 1;
    if (nents) {
        {
            size_t chunk = 4096;
            NameHashArg ha = { .ents = ents, .n = nents, .chunk = chunk };
            pool_parallel(name_hash_task, &ha, (nents + chunk - 1) / chunk);
        }
        uint32_t *canon = xmalloc(nents * sizeof(uint32_t));
        name_assign_canon(ents, nents, canon);
        for (size_t i = 0; i < nents; i++) {
            if (canon[i] != (uint32_t)i) {
                ents[i].off = ents[canon[i]].off;
            } else if (ents[i].len == 0) {
                ents[i].off = 0;
            } else {
                size_t next = buflen + ents[i].len + 1;
                if (buflen > UINT32_MAX || next > (size_t)UINT32_MAX + 1)
                    die("symbol string table exceeds 4 GiB");
                ents[i].off = (uint32_t)buflen;
                buflen = next;
            }
        }
        char *data = xmalloc(buflen);
        data[0] = 0;
        {
            size_t chunk = 4096;
            NameCopyArg ca = { .data = data, .ents = ents, .canon = canon,
                               .n = nents, .chunk = chunk };
            pool_parallel(name_copy_task, &ca, (nents + chunk - 1) / chunk);
        }
        Buf b = { .p = (uint8_t *)data, .len = buflen, .cap = buflen };
        l->os[OS_STRTAB].gen = b;
        l->os[OS_STRTAB].size = buflen;
        for (size_t i = 0; i < l->nout_syms; i++)
            l->out_syms[i]->symtab_off = ents[i].off;
        for (size_t i = 0; i < l->nlocal_out_syms; i++)
            l->local_out_syms[i].symtab_off = ents[l->nout_syms + i].off;
        free(canon);
    } else {
        char *data = xmalloc(1);
        data[0] = 0;
        Buf b = { .p = (uint8_t *)data, .len = 1, .cap = 1 };
        l->os[OS_STRTAB].gen = b;
        l->os[OS_STRTAB].size = 1;
    }
    free(ents);
    l->os[OS_SYMTAB].size = (size_t)(nsyms_sec + 1 + count) * 24;
    l->symtab_first_global = 1 + nsyms_sec + l->nlocal_out_syms;
}

typedef struct {
    Link *l;
    uint8_t *tabp;
    size_t base;
} SymTabArg;

static void symtab_local_task(void *arg, size_t i) {
    SymTabArg *sa = arg;
    Link *l = sa->l;
    LocalSymOut *lo = &l->local_out_syms[i];
    Elf64_Sym es;
    memset(&es, 0, sizeof(es));
    es.st_name = lo->symtab_off;
    es.st_info = ELF64_ST_INFO(STB_LOCAL, lo->type ? lo->type : STT_NOTYPE);
    es.st_other = lo->other;
    es.st_size = lo->size;
    if (lo->is_abs) {
        es.st_shndx = SHN_ABS;
        es.st_value = lo->value;
    } else if (lo->isec) {
        OutSection *o = &l->os[lo->isec->outsec];
        es.st_shndx = o->shndx > 0 ? (uint16_t)o->shndx : SHN_ABS;
        es.st_value = o->vaddr + lo->isec->out_off + lo->value;
    } else {
        es.st_shndx = SHN_ABS;
        es.st_value = lo->value;
    }
    memcpy(sa->tabp + (sa->base + i) * 24, &es, 24);
}

static void symtab_global_task(void *arg, size_t i) {
    SymTabArg *sa = arg;
    Link *l = sa->l;
    Symbol *s = l->out_syms[i];
    Elf64_Sym es;
    memset(&es, 0, sizeof(es));
    es.st_name = s->symtab_off;
    uint8_t bind = s->binding ? s->binding : STB_GLOBAL;
    uint8_t type = s->type ? s->type : STT_NOTYPE;
    if (s->state == 2 && !s->is_copy) {
        es.st_shndx = SHN_UNDEF;
        es.st_info = ELF64_ST_INFO(bind, type);
    } else if (s->state == 3 || s->state == 4 || s->is_copy) {
        es.st_shndx = (uint16_t)l->os[OS_BSS].shndx;
        es.st_value = tls_sym_st_value(l, s);
        es.st_size = s->state == 3 ? s->common_size : s->dso_size;
        es.st_info = ELF64_ST_INFO(bind, type);
    } else if (s->state == 1) {
        if (s->is_abs) es.st_shndx = SHN_ABS;
        else if (s->final_sec >= 0 && l->os[s->final_sec].shndx > 0)
            es.st_shndx = (uint16_t)l->os[s->final_sec].shndx;
        else es.st_shndx = SHN_ABS;
        es.st_value = (s->type == STT_GNU_IFUNC)
                        ? s->resolver_addr : tls_sym_st_value(l, s);
        es.st_size = s->sym_size;
        es.st_info = ELF64_ST_INFO(bind, type);
    } else {
        es.st_shndx = SHN_UNDEF;
        es.st_info = ELF64_ST_INFO(STB_WEAK, type);
    }
    es.st_other = s->visibility;
    s->out_sym_idx = (int)(sa->base + i);
    memcpy(sa->tabp + (sa->base + i) * 24, &es, 24);
}

void symtab_finalize(Link *l) {
    if (!l->opt.emit_symtab) return;
    if (!l->os[OS_SYMTAB].size) return;
    size_t tabsize = l->os[OS_SYMTAB].size;
    uint8_t *tabp = thread_alloc(tabsize);
    for (int id = 0; id < OS_COUNT; id++) {
        int idx = l->os_secsym[id];
        if (!idx) continue;
        Elf64_Sym es;
        memset(&es, 0, sizeof(es));
        es.st_info = ELF64_ST_INFO(STB_LOCAL, STT_SECTION);
        es.st_shndx = (uint16_t)l->os[id].shndx;
        memcpy(tabp + (size_t)idx * 24, &es, 24);
    }
    size_t idx = 1 + (size_t)l->nsymtab_secsyms;
    if (l->nlocal_out_syms) {
        SymTabArg sa = { .l = l, .tabp = tabp, .base = idx };
        pool_parallel(symtab_local_task, &sa, l->nlocal_out_syms);
        idx += l->nlocal_out_syms;
    }
    l->symtab_first_global = (int)idx;
    if (l->nout_syms) {
        SymTabArg ga = { .l = l, .tabp = tabp, .base = idx };
        pool_parallel(symtab_global_task, &ga, l->nout_syms);
    }
    Buf b = { .p = tabp, .len = tabsize, .cap = tabsize };
    l->os[OS_SYMTAB].gen = b;
}
