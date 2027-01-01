#include "tld.h"
#include <pthread.h>
#include <stdatomic.h>

typedef struct SymRef {
    Symbol *gs;
    InputSection *isec;
    uint64_t value;
    int is_local;
    int is_abs;
    int is_zero;
    int weak_undef;
    uint8_t type;
} SymRef;

static pthread_mutex_t ifunc_mu = PTHREAD_MUTEX_INITIALIZER;

static Symbol *local_ifunc_sym(Link *l, InputFile *f, uint32_t idx, Elf64_Sym *es) {
    pthread_mutex_lock(&ifunc_mu);
    Symbol *s = f->local_ifunc ? f->local_ifunc[idx] : NULL;
    if (!s) {
        if (!f->local_ifunc) f->local_ifunc = xcalloc(f->nsyms, sizeof(Symbol *));
        s = xcalloc(1, sizeof(Symbol));
        s->name = es->st_name ? f->strtab + es->st_name : "";
        s->name_len = (uint32_t)strlen(s->name);
        s->hash = hash_bytes(s->name, s->name_len);
        s->binding = STB_LOCAL;
        s->type = STT_GNU_IFUNC;
        s->visibility = STV_DEFAULT;
        s->state = 1;
        s->file = f;
        s->isec = &f->isecs[input_sym_shndx(f, es)];
        s->value = es->st_value;
        s->sym_size = es->st_size;
        s->is_abs = 0;
        s->final_sec = -1;
        s->dynsym_idx = -1;
        s->got_idx = -1;
        s->plt_idx = -1;
        f->local_ifunc[idx] = s;
        if (l->nxifuncs == l->cap_xifuncs) {
            l->cap_xifuncs = l->cap_xifuncs ? l->cap_xifuncs * 2 : 16;
            l->xifuncs = xrealloc(l->xifuncs, l->cap_xifuncs * sizeof(Symbol *));
        }
        l->xifuncs[l->nxifuncs++] = s;
    }
    pthread_mutex_unlock(&ifunc_mu);
    return s;
}

static void get_symref_slow(InputFile *f, uint32_t idx, SymRef *sr) __attribute__((noinline));

static inline void get_symref(InputFile *f, uint32_t idx, SymRef *sr) {
    if (__builtin_expect(idx != 0 && idx < f->nsyms, 1)) {
        Symbol *gs = f->symmap ? f->symmap[idx] : NULL;
        if (__builtin_expect(gs != NULL, 1)) {
            sr->gs = gs;
            sr->isec = NULL;
            sr->value = 0;
            sr->is_local = 0;
            sr->is_abs = 0;
            sr->is_zero = 0;
            sr->weak_undef = gs->state == 0 && gs->binding == STB_WEAK;
            sr->type = gs->type ? gs->type : ELF64_ST_TYPE(f->syms[idx].st_info);
            return;
        }
        Elf64_Sym *es = &f->syms[idx];
        uint8_t info = es->st_info;
        uint8_t bind = ELF64_ST_BIND(info);
        uint8_t type = ELF64_ST_TYPE(info);
        if (bind == STB_LOCAL && type != STT_GNU_IFUNC) {
            uint32_t shndx = es->st_shndx == SHN_XINDEX ? input_sym_shndx(f, es) : es->st_shndx;
            if (shndx != SHN_ABS && shndx != SHN_UNDEF && shndx < (uint32_t)f->nisec) {
                sr->gs = NULL;
                sr->isec = &f->isecs[shndx];
                sr->value = es->st_value;
                sr->is_local = 1;
                sr->is_abs = 0;
                sr->is_zero = 0;
                sr->weak_undef = 0;
                sr->type = type;
                return;
            }
        }
    }
    get_symref_slow(f, idx, sr);
}

static void get_symref_slow(InputFile *f, uint32_t idx, SymRef *sr) {
    memset(sr, 0, sizeof(*sr));
    if (idx == 0) { sr->is_zero = 1; return; }
    if (idx >= f->nsyms) die("%s: bad symbol index %u", f->path, idx);
    Elf64_Sym *es = &f->syms[idx];
    uint8_t bind = ELF64_ST_BIND(es->st_info);
    uint8_t type = ELF64_ST_TYPE(es->st_info);
    sr->type = type;
    uint32_t shndx = input_sym_shndx(f, es);
    if (bind == STB_LOCAL) {
        if (type == STT_GNU_IFUNC && shndx != SHN_ABS &&
            shndx != SHN_UNDEF && shndx < (uint32_t)f->nisec) {
            sr->gs = local_ifunc_sym(L, f, idx, es);
            sr->type = STT_GNU_IFUNC;
            return;
        }
        sr->is_local = 1;
        if (shndx == SHN_ABS) {
            sr->is_abs = 1;
            sr->value = es->st_value;
        } else if (shndx == SHN_UNDEF) {
            sr->is_abs = 1;
            sr->value = 0;
        } else if (shndx < (uint32_t)f->nisec) {
            sr->isec = &f->isecs[shndx];
            sr->value = es->st_value;
        } else {
            die("%s: local symbol in unsupported section %u", f->path, shndx);
        }
        return;
    }
    Symbol *gs = f->symmap[idx];
    if (!gs) {
        const char *name = f->strtab + es->st_name;
        gs = sym_find(name);
        if (!gs) die("%s: internal: missing symbol %s", f->path, name);
        f->symmap[idx] = gs;
    }
    sr->gs = gs;
    if (gs->state == 0 && gs->binding == STB_WEAK) sr->weak_undef = 1;
    sr->type = gs->type ? gs->type : type;
}

uint64_t sym_addr(Symbol *s) {
    return s->final_addr;
}

static inline uint64_t local_addr(InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->discarded) return 0;
    if (__builtin_expect(!isec->merge, 1)) {
        OutSection *os = &L->os[isec->outsec];
        return os->vaddr + isec->out_off + value;
    }
    return isec_addr(L, isec, value);
}

void bss_alloc_reserved(Link *l, uint64_t size, uint64_t align, uint64_t *off_out);

static void add_local_got_ref(Link *l, InputFile *f, uint32_t symidx, uint32_t slot) {
    if (l->nlocal_got_refs == l->cap_local_got_refs) {
        l->cap_local_got_refs = l->cap_local_got_refs ? l->cap_local_got_refs * 2 : 32;
        l->local_got_refs = xrealloc(l->local_got_refs,
                                     l->cap_local_got_refs * sizeof(LocalGotRef));
    }
    LocalGotRef *r = &l->local_got_refs[l->nlocal_got_refs++];
    r->f = f;
    r->symidx = symidx;
    r->slot = slot;
}

static DynReloc *add_dynrel_raw(DynReloc **arr, size_t *n, size_t *cap) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 64;
        *arr = xrealloc(*arr, *cap * sizeof(DynReloc));
    }
    DynReloc *d = &(*arr)[(*n)++];
    memset(d, 0, sizeof(*d));
    return d;
}

static DynReloc *add_dynrel(Link *l, int is_plt) {
    if (is_plt) return add_dynrel_raw(&l->pltrels, &l->npltrels, &l->cap_pltrels);
    return add_dynrel_raw(&l->dynrels, &l->ndynrels, &l->cap_dynrels);
}

/* GOTPCRELX relaxation: return 1 for a REX.W mov that can become lea,
 * 2 for an indirect call that can become a direct call, 0 otherwise. */
static int relax_site(Link *l, InputFile *f, InputSection *target,
                      const Elf64_Rela *r, const SymRef *sr) {
    if (!l->opt.relax) return 0;
    if (!target || !target->data) return 0;
    uint32_t type = ELF64_R_TYPE(r->r_info);
    if (type != R_X86_64_GOTPCRELX && type != R_X86_64_REX_GOTPCRELX) return 0;
    int relaxable;
    if (sr->is_local) {
        relaxable = !sr->is_abs;
    } else {
        Symbol *s = sr->gs;
        if (!s || sr->is_zero || sr->weak_undef) return 0;
        if (s->state != 1 && s->state != 3) return 0;
        if (s->is_copy) return 0;
        relaxable = !l->opt.shared || s->binding == STB_LOCAL ||
                    s->visibility == STV_HIDDEN || s->visibility == STV_PROTECTED;
    }
    if (!relaxable) return 0;
    if (r->r_offset < 3 || r->r_offset + 4 > target->size) return 0;
    const uint8_t *p = target->data + r->r_offset;
    if (type == R_X86_64_REX_GOTPCRELX) {
        if ((p[-3] & 0xf8) == 0x48 && p[-2] == 0x8b && (p[-1] & 0xc7) == 0x05)
            return 1;
    } else {
        if (p[-2] == 0xff && p[-1] == 0x15) return 2;
    }
    return 0;
}

static void mark_copy_symbol(Link *l, Symbol *s, uint64_t off) {
    s->is_copy = 1;
    s->state = 4;
    s->common_off = off;
    sym_ensure_dynsym(l, s);
}

/* Symbols imported from the same DSO at the same st_value share one copy
   relocation. Every lookup below used to scan sym_all, which is quadratic on
   a shared library with many copy relocations; index the imported symbols
   once by (dso, dso_value) instead. */
typedef struct {
    Symbol *s;
    size_t next;
} CopyPeer;

typedef struct {
    InputFile *dso;
    uint64_t value;
    uint64_t off;
    int has_copy;
    size_t head, tail;
} CopyGroup;

typedef struct {
    CopyGroup *groups;
    size_t ngroups, capgroups;
    size_t *slots;
    size_t nslots;
    CopyPeer *peers;
    size_t npeers, cappeers;
} CopyIndex;

static size_t copy_index_hash(InputFile *dso, uint64_t value) {
    return (size_t)hash_u64(value ^ (uint64_t)(uintptr_t)dso);
}

static CopyGroup *copy_index_find(CopyIndex *ci, InputFile *dso, uint64_t value) {
    if (!ci->nslots) return NULL;
    size_t j = copy_index_hash(dso, value) & (ci->nslots - 1);
    while (ci->slots[j]) {
        CopyGroup *g = &ci->groups[ci->slots[j] - 1];
        if (g->dso == dso && g->value == value) return g;
        j = (j + 1) & (ci->nslots - 1);
    }
    return NULL;
}

static CopyGroup *copy_index_get(CopyIndex *ci, InputFile *dso, uint64_t value) {
    if (!ci->nslots) {
        ci->nslots = 4096;
        ci->slots = xcalloc(ci->nslots, sizeof(size_t));
    }
    for (;;) {
        size_t j = copy_index_hash(dso, value) & (ci->nslots - 1);
        while (ci->slots[j]) {
            CopyGroup *g = &ci->groups[ci->slots[j] - 1];
            if (g->dso == dso && g->value == value) return g;
            j = (j + 1) & (ci->nslots - 1);
        }
        if ((ci->ngroups + 1) * 4 >= ci->nslots * 3) {
            size_t n = ci->nslots * 2;
            size_t *sl = xcalloc(n, sizeof(size_t));
            for (size_t i = 0; i < ci->ngroups; i++) {
                CopyGroup *g = &ci->groups[i];
                size_t k = copy_index_hash(g->dso, g->value) & (n - 1);
                while (sl[k]) k = (k + 1) & (n - 1);
                sl[k] = i + 1;
            }
            free(ci->slots);
            ci->slots = sl;
            ci->nslots = n;
            continue;
        }
        if (ci->ngroups == ci->capgroups) {
            ci->capgroups = ci->capgroups ? ci->capgroups * 2 : 256;
            ci->groups = xrealloc(ci->groups, ci->capgroups * sizeof(CopyGroup));
        }
        CopyGroup *g = &ci->groups[ci->ngroups];
        g->dso = dso;
        g->value = value;
        g->off = 0;
        g->has_copy = 0;
        g->head = g->tail = SIZE_MAX;
        ci->slots[j] = ++ci->ngroups;
        return g;
    }
}

static void copy_index_add(CopyIndex *ci, CopyGroup *g, Symbol *s) {
    if (ci->npeers == ci->cappeers) {
        ci->cappeers = ci->cappeers ? ci->cappeers * 2 : 256;
        ci->peers = xrealloc(ci->peers, ci->cappeers * sizeof(CopyPeer));
    }
    size_t idx = ci->npeers++;
    ci->peers[idx].s = s;
    ci->peers[idx].next = SIZE_MAX;
    if (g->tail == SIZE_MAX) g->head = idx;
    else ci->peers[g->tail].next = idx;
    g->tail = idx;
}

static void copy_index_build(Link *l, CopyIndex *ci) {
    memset(ci, 0, sizeof(*ci));
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        CopyGroup *g = copy_index_get(ci, s->dso, s->dso_value);
        copy_index_add(ci, g, s);
    }
}

static void copy_index_free(CopyIndex *ci) {
    free(ci->groups);
    free(ci->slots);
    free(ci->peers);
}

static void ensure_copy_reloc(Link *l, Symbol *gs, CopyIndex *ci) {
    if (gs->is_copy) return;
    if (l->opt.nocopyreloc)
        die("-z nocopyreloc: cannot create a copy relocation for symbol '%s'; recompile with -fPIC",
            gs->name);
    CopyGroup *g = copy_index_find(ci, gs->dso, gs->dso_value);
    if (g && g->has_copy) {
        mark_copy_symbol(l, gs, g->off);
        return;
    }
    uint64_t align = gs->dso_size >= 16 ? 16 : (gs->dso_size >= 8 ? 8 : (gs->dso_size >= 4 ? 4 : 1));
    uint64_t off;
    bss_alloc_reserved(l, gs->dso_size ? gs->dso_size : 1, align, &off);
    mark_copy_symbol(l, gs, off);
    DynReloc *d = add_dynrel(l, 0);
    d->type = R_X86_64_COPY;
    d->sym = gs;
    d->got_kind = 3;
    d->got_off = off;
    if (g) {
        g->has_copy = 1;
        g->off = off;
        for (size_t idx = g->head; idx != SIZE_MAX; idx = ci->peers[idx].next) {
            Symbol *s = ci->peers[idx].s;
            if (s != gs && !s->is_copy && s->state == 2)
                mark_copy_symbol(l, s, off);
        }
        return;
    }
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s != gs && !s->is_copy && s->state == 2 &&
            s->dso == gs->dso && s->dso_value == gs->dso_value) {
            mark_copy_symbol(l, s, off);
        }
    }
}

static int is_got_reloc(uint32_t t) {
    return t == R_X86_64_GOTPCREL || t == R_X86_64_GOTPCRELX ||
           t == R_X86_64_REX_GOTPCRELX || t == R_X86_64_GOT32 ||
           t == R_X86_64_GOT64 || t == R_X86_64_GOTPC32 ||
           t == R_X86_64_GOTPC64 || t == R_X86_64_GOTOFF64;
}

typedef struct {
    InputFile *f;
    InputSection *target;
    const Elf64_Rela *r;
} RelocRec;

typedef struct {
    InputSection *isec;
    InputSection *local_isec;
    Symbol *sym;
    Symbol *ensure;
    uint64_t off;
    uint64_t addend;
    uint64_t local_value;
    uint32_t type;
    int is_local;
} DynRec;

typedef struct {
    RelocRec *relaxes;
    size_t nrelaxes, caprelaxes;
    RelocRec *tls;
    size_t ntls, captls;
    DynRec *dyn;
    size_t ndyn, capdyn;
    Symbol **local_plts;
    size_t nlocal_plts, caplocal_plts;
    Symbol **local_gs_got;
    size_t nlocal_gs_got, caplocal_gs_got;
    Symbol **ensures;
    size_t nensures, capensures;
} PrescanOut;

typedef struct {
    Link *l;
    RelaWork *tasks;
    PrescanOut **outs;
} PrescanCtx;

/* Most relocation sections produce no prescan records, so their row is
   allocated only when the first record lands in it. */
static PrescanOut *prescan_row(PrescanOut **slot) {
    if (!*slot) *slot = xcalloc(1, sizeof(PrescanOut));
    return *slot;
}

static void reloc_rec_add(RelocRec **arr, size_t *n, size_t *cap, RelocRec v) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 2;
        *arr = xrealloc(*arr, *cap * sizeof(RelocRec));
    }
    (*arr)[(*n)++] = v;
}

static void sym_ptr_add(Symbol ***arr, size_t *n, size_t *cap, Symbol *s) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 2;
        *arr = xrealloc(*arr, *cap * sizeof(Symbol *));
    }
    (*arr)[(*n)++] = s;
}

static void mark_plt(PrescanOut **slot, Symbol *gs) {
    if (gs->binding == STB_LOCAL) {
        PrescanOut *out = prescan_row(slot);
        sym_ptr_add(&out->local_plts, &out->nlocal_plts, &out->caplocal_plts, gs);
        return;
    }
    __atomic_store_n(&gs->needs_plt, 1, __ATOMIC_RELAXED);
}

static void dyn_rec_add(DynRec **arr, size_t *n, size_t *cap, const DynRec *v) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 2;
        *arr = xrealloc(*arr, *cap * sizeof(DynRec));
    }
    (*arr)[(*n)++] = *v;
}

/* Same as relax_site but ignores is_copy, which is only settled by the
   serial replay pass; candidates are re-checked there. */
static int relax_candidate(Link *l, InputSection *target,
                           const Elf64_Rela *r, const SymRef *sr) {
    if (!l->opt.relax) return 0;
    if (!target || !target->data) return 0;
    uint32_t type = ELF64_R_TYPE(r->r_info);
    if (type != R_X86_64_GOTPCRELX && type != R_X86_64_REX_GOTPCRELX) return 0;
    int relaxable;
    if (sr->is_local) {
        relaxable = !sr->is_abs;
    } else {
        Symbol *s = sr->gs;
        if (!s || sr->is_zero || sr->weak_undef) return 0;
        if (s->state != 1 && s->state != 3) return 0;
        relaxable = !l->opt.shared || s->binding == STB_LOCAL ||
                    s->visibility == STV_HIDDEN || s->visibility == STV_PROTECTED;
    }
    if (!relaxable) return 0;
    if (r->r_offset < 3 || r->r_offset + 4 > target->size) return 0;
    const uint8_t *p = target->data + r->r_offset;
    if (type == R_X86_64_REX_GOTPCRELX) {
        if ((p[-3] & 0xf8) == 0x48 && p[-2] == 0x8b && (p[-1] & 0xc7) == 0x05)
            return 1;
    } else {
        if (p[-2] == 0xff && p[-1] == 0x15) return 2;
    }
    return 0;
}

/* Phase 1 runs in parallel and only records what the relocations need. */
static void prescan_task(void *arg, size_t idx) {
    PrescanCtx *cx = arg;
    RelaWork *t = &cx->tasks[idx];
    Link *l = cx->l;
    InputFile *f = t->f;
    PrescanOut **oslot = &cx->outs[idx];
    const InputRela *ir = t->rel;
    InputSection *target = ir->target;
    if (target->discarded || target->outsec < 0) return;
    const Elf64_Rela *rels = ir->rels;
    size_t n = (size_t)ir->n;
    int dynamic = l->opt.pie || l->opt.shared;

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint64_t rinfo = r->r_info;
        uint32_t type = (uint32_t)rinfo;
        uint32_t symidx = (uint32_t)(rinfo >> 32);
        if (type == R_X86_64_NONE) continue;
        if (tls_reloc_type(type)) {
            if (!l->opt.shared &&
                (type == R_X86_64_TLSGD || type == R_X86_64_TLSLD) &&
                (r->r_offset < 4 || r->r_offset + 12 > target->size))
                __atomic_store_n(&l->tls_window_cross, 1, __ATOMIC_RELAXED);
            {
                PrescanOut *o = prescan_row(oslot);
                reloc_rec_add(&o->tls, &o->ntls, &o->captls,
                              (RelocRec){ .f = f, .target = target, .r = r });
            }
            continue;
        }
        if (type == R_X86_64_PLT32 || type == R_X86_64_PC32) {
            /* A local symbol records nothing for either type, and most
               relocations of an object call its own code; skip the symbol
               table read for those. */
            if (symidx != 0 && symidx < f->nsyms &&
                !(f->symmap && f->symmap[symidx]) && !f->has_local_ifunc)
                continue;
            SymRef sr;
            get_symref(f, symidx, &sr);
            if (sr.is_local) continue;
            Symbol *gs = sr.gs;
            if (type == R_X86_64_PLT32) {
                if (gs->state == 2 ||
                    (gs->state == 1 && (gs->preemptible || gs->type == STT_GNU_IFUNC)))
                    mark_plt(oslot, gs);
            } else if (gs->state == 2 || (gs->state == 1 && gs->preemptible)) {
                if (gs->type == STT_FUNC || gs->type == STT_NOTYPE ||
                    gs->type == STT_GNU_IFUNC)
                    mark_plt(oslot, gs);
                else
                    __atomic_store_n(&gs->needs_copy, 1, __ATOMIC_RELAXED);
            } else if (gs->state == 1 && gs->type == STT_GNU_IFUNC) {
                mark_plt(oslot, gs);
            }
            continue;
        }
        SymRef sr;
        get_symref(f, symidx, &sr);

        if (is_got_reloc(type)) {
            if (relax_candidate(l, target, r, &sr)) {
                {
                    PrescanOut *o = prescan_row(oslot);
                    reloc_rec_add(&o->relaxes, &o->nrelaxes, &o->caprelaxes,
                                  (RelocRec){ .f = f, .target = target, .r = r });
                }
                continue;
            }
            if (sr.is_local) {
                if (f->local_got[symidx] < 0) f->local_got[symidx] = -2;
            } else if (sr.gs && sr.gs->binding == STB_LOCAL) {
                {
                    PrescanOut *o = prescan_row(oslot);
                    sym_ptr_add(&o->local_gs_got, &o->nlocal_gs_got,
                                &o->caplocal_gs_got, sr.gs);
                }
            } else if (sr.gs && sr.gs->got_idx < 0) {
                __atomic_store_n(&sr.gs->got_idx, -2, __ATOMIC_RELAXED);
            }
            continue;
        }
        switch (type) {
        case R_X86_64_64:
            if (dynamic) {
                if (sr.is_local) {
                    if (!sr.is_abs) {
                        DynRec dr;
                        memset(&dr, 0, sizeof(dr));
                        dr.type = R_X86_64_RELATIVE;
                        dr.is_local = 1;
                        dr.local_isec = sr.isec;
                        dr.local_value = sr.value;
                        dr.isec = target;
                        dr.off = r->r_offset;
                        dr.addend = (uint64_t)r->r_addend;
                        { PrescanOut *o = prescan_row(oslot); dyn_rec_add(&o->dyn, &o->ndyn, &o->capdyn, &dr); }
                    }
                } else {
                    Symbol *gs = sr.gs;
                    if (gs->state == 2 || (gs->state == 1 && gs->preemptible)) {
                        DynRec dr;
                        memset(&dr, 0, sizeof(dr));
                        dr.type = R_X86_64_64;
                        dr.sym = gs;
                        dr.isec = target;
                        dr.off = r->r_offset;
                        dr.addend = (uint64_t)r->r_addend;
                        dr.ensure = gs;
                        { PrescanOut *o = prescan_row(oslot); dyn_rec_add(&o->dyn, &o->ndyn, &o->capdyn, &dr);
                          sym_ptr_add(&o->ensures, &o->nensures, &o->capensures, gs); }
                    } else if (gs->state == 1 || gs->state == 3 ||
                               (gs->state == 5 && gs->start_stop)) {
                        DynRec dr;
                        memset(&dr, 0, sizeof(dr));
                        dr.type = (gs->type == STT_GNU_IFUNC)
                            ? ((l->machine == EM_AARCH64) ? R_AARCH64_IRELATIVE : R_X86_64_IRELATIVE)
                            : R_X86_64_RELATIVE;
                        dr.sym = gs;
                        dr.isec = target;
                        dr.off = r->r_offset;
                        dr.addend = (uint64_t)r->r_addend;
                        { PrescanOut *o = prescan_row(oslot); dyn_rec_add(&o->dyn, &o->ndyn, &o->capdyn, &dr); }
                    }
                }
            } else if (!sr.is_local && !sr.is_zero && !sr.weak_undef) {
                Symbol *gs = sr.gs;
                if (gs && gs->state == 1 && gs->type == STT_GNU_IFUNC) {
                    DynRec dr;
                    memset(&dr, 0, sizeof(dr));
                    dr.type = (l->machine == EM_AARCH64) ? R_AARCH64_IRELATIVE : R_X86_64_IRELATIVE;
                    dr.sym = gs;
                    dr.isec = target;
                    dr.off = r->r_offset;
                    dr.addend = (uint64_t)r->r_addend;
                    { PrescanOut *o = prescan_row(oslot); dyn_rec_add(&o->dyn, &o->ndyn, &o->capdyn, &dr); }
                } else if (gs->state == 2) {
                    if (gs->type == STT_FUNC || gs->type == STT_GNU_IFUNC)
                        mark_plt(oslot, gs);
                    else
                        __atomic_store_n(&gs->needs_copy, 1, __ATOMIC_RELAXED);
                }
            }
            break;
        case R_X86_64_32:
        case R_X86_64_32S:
            if (!sr.is_local && sr.gs->state == 2)
                __atomic_store_n(&sr.gs->needs_copy, 1, __ATOMIC_RELAXED);
            break;
        default:
            break;
        }
    }
}

static void alloc_plt_entry(Link *l, Symbol *gs) {
    int pi = (int)l->nplt++;
    int is_ifunc = gs->type == STT_GNU_IFUNC && gs->state == 1;
    if (!is_ifunc) sym_ensure_dynsym(l, gs);
    DynReloc *d = add_dynrel(l, 1);
    memset(d, 0, sizeof(*d));
    d->type = is_ifunc
        ? ((l->machine == EM_AARCH64) ? R_AARCH64_IRELATIVE : R_X86_64_IRELATIVE)
        : R_X86_64_JUMP_SLOT;
    d->sym = gs;
    d->got_kind = 2;
    d->got_off = 24 + 8 * (uint64_t)pi;
    d->is_rela_plt = 1;
    gs->plt_idx = pi;
}

static void alloc_local_got_slot(Link *l, InputFile *f, uint32_t symidx) {
    if (f->local_got[symidx] >= 0) return;
    Elf64_Sym *es = &f->syms[symidx];
    uint32_t shndx = input_sym_shndx(f, es);
    InputSection *isec = NULL;
    uint64_t value = es->st_value;
    int is_abs = 0;
    if (shndx == SHN_ABS) {
        is_abs = 1;
    } else if (shndx == SHN_UNDEF) {
        is_abs = 1;
        value = 0;
    } else if (shndx < (uint32_t)f->nisec) {
        isec = &f->isecs[shndx];
    }
    int slot = (int)l->ngot++;
    f->local_got[symidx] = slot;
    add_local_got_ref(l, f, symidx, (uint32_t)slot);
    int dynamic = l->opt.pie || l->opt.shared;
    if (dynamic && !is_abs) {
        DynReloc *d = add_dynrel(l, 0);
        memset(d, 0, sizeof(*d));
        d->type = R_X86_64_RELATIVE;
        d->is_local = 1;
        d->local_isec = isec;
        d->local_value = value;
        d->got_kind = 1;
        d->got_off = 8 * (uint64_t)slot;
    }
}

static void alloc_global_got_slot(Link *l, Symbol *gs) {
    if (gs->got_idx >= 0) return;
    int dynamic = l->opt.pie || l->opt.shared;
    int got = (int)l->ngot++;
    gs->got_idx = got;
    if (gs->state == 2 || (gs->state == 1 && gs->preemptible)) {
        sym_ensure_dynsym(l, gs);
        DynReloc *d = add_dynrel(l, 0);
        memset(d, 0, sizeof(*d));
        d->type = R_X86_64_GLOB_DAT;
        d->sym = gs;
        d->got_kind = 1;
        d->got_off = 8 * (uint64_t)got;
    } else if ((gs->state == 1 || gs->state == 3 || gs->state == 4 ||
                (gs->state == 5 && gs->start_stop)) &&
               (dynamic || gs->type == STT_GNU_IFUNC)) {
        DynReloc *d = add_dynrel(l, 0);
        memset(d, 0, sizeof(*d));
        d->type = (gs->type == STT_GNU_IFUNC)
            ? ((l->machine == EM_AARCH64) ? R_AARCH64_IRELATIVE : R_X86_64_IRELATIVE)
            : R_X86_64_RELATIVE;
        d->sym = gs;
        d->got_kind = 1;
        d->got_off = 8 * (uint64_t)got;
    }
}

/* Phase 2 replays every recorded request in task, then relocation, order. */
typedef struct {
    Link *l;
    PrescanOut **outs;
    size_t *offs;
    size_t ntasks;
    size_t nchunks;
} DynFillCtx;

#define DYN_FILL_CHUNKS 256

static void dyn_fill_task(void *arg, size_t cidx) {
    DynFillCtx *c = arg;
    size_t a = (c->ntasks * cidx) / c->nchunks;
    size_t b = (c->ntasks * (cidx + 1)) / c->nchunks;
    for (size_t ti = a; ti < b; ti++) {
        PrescanOut *o = c->outs[ti];
        if (!o || !o->ndyn) continue;
        DynReloc *dst = c->l->dynrels + c->offs[ti];
        for (size_t k = 0; k < o->ndyn; k++) {
            const DynRec *r = &o->dyn[k];
            DynReloc *d = &dst[k];
            memset(d, 0, sizeof(*d));
            d->type = r->type;
            d->is_local = r->is_local;
            d->local_isec = r->local_isec;
            d->local_value = r->local_value;
            d->isec = r->isec;
            d->off = r->off;
            d->addend = r->addend;
            d->sym = r->sym;
        }
    }
}

static void prescan_serial(Link *l, PrescanCtx *cx, size_t ntasks) {
    int any_copy = 0;
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s->needs_copy && !s->is_copy) { any_copy = 1; break; }
    }
    if (any_copy) {
        CopyIndex ci;
        copy_index_build(l, &ci);
        for (size_t si = 0; si < l->nsym_all; si++) {
            Symbol *s = l->sym_all[si];
            if (s->needs_copy && !s->is_copy) ensure_copy_reloc(l, s, &ci);
        }
        copy_index_free(&ci);
    }
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->syms || !f->local_got) continue;
        for (size_t idx = 1; idx < f->nsyms; idx++) {
            if (f->local_got[idx] != -2) continue;
            alloc_local_got_slot(l, f, (uint32_t)idx);
        }
    }
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *gs = l->sym_all[si];
        if (gs->got_idx == -2) alloc_global_got_slot(l, gs);
    }
    for (size_t ti = 0; ti < ntasks; ti++) {
        PrescanOut *o = cx->outs[ti];
        if (!o) continue;
        for (size_t k = 0; k < o->nlocal_gs_got; k++)
            alloc_global_got_slot(l, o->local_gs_got[k]);
    }
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *gs = l->sym_all[si];
        if (!gs->needs_plt || gs->is_copy || gs->plt_idx >= 0) continue;
        alloc_plt_entry(l, gs);
    }
    for (size_t ti = 0; ti < ntasks; ti++) {
        PrescanOut *o = cx->outs[ti];
        if (!o) continue;
        for (size_t k = 0; k < o->nlocal_plts; k++) {
            Symbol *gs = o->local_plts[k];
            if (gs->is_copy || gs->plt_idx >= 0) continue;
            alloc_plt_entry(l, gs);
        }
    }
    for (size_t ti = 0; ti < ntasks; ti++) {
        PrescanOut *o = cx->outs[ti];
        if (!o) continue;
        for (size_t k = 0; k < o->nrelaxes; k++) {
            RelocRec *rc = &o->relaxes[k];
            uint32_t symidx = ELF64_R_SYM(rc->r->r_info);
            SymRef sr;
            get_symref(rc->f, symidx, &sr);
            if (relax_site(l, rc->f, rc->target, rc->r, &sr)) continue;
            if (sr.is_local) alloc_local_got_slot(l, rc->f, symidx);
            else if (sr.gs) alloc_global_got_slot(l, sr.gs);
        }
    }
    for (size_t ti = 0; ti < ntasks; ti++) {
        PrescanOut *o = cx->outs[ti];
        if (!o) continue;
        for (size_t k = 0; k < o->ntls; k++) {
            RelocRec *rc = &o->tls[k];
            uint32_t symidx = ELF64_R_SYM(rc->r->r_info);
            SymRef sr;
            get_symref(rc->f, symidx, &sr);
            tls_reloc_prescan(l, rc->f, rc->target, rc->r, sr.gs, sr.isec, sr.value,
                              sr.is_local, sr.is_abs, sr.is_zero, sr.weak_undef);
        }
    }
    {
        /* Promote the ensured symbols in task order, then fill the dynrel
           array in parallel at the same offsets: both keep the sequential
           loop's order (task index, record index). */
        size_t total = 0;
        for (size_t ti = 0; ti < ntasks; ti++) {
            PrescanOut *o = cx->outs[ti];
            if (!o) continue;
            total += o->ndyn;
            for (size_t k = 0; k < o->nensures; k++)
                sym_ensure_dynsym(l, o->ensures[k]);
        }
        if (total) {
            size_t need = l->ndynrels + total;
            if (need > l->cap_dynrels) {
                size_t nc = l->cap_dynrels ? l->cap_dynrels : 64;
                while (nc < need) nc *= 2;
                l->dynrels = xrealloc(l->dynrels, nc * sizeof(DynReloc));
                l->cap_dynrels = nc;
            }
            size_t *offs = xmalloc(ntasks * sizeof(size_t));
            size_t at = l->ndynrels;
            for (size_t ti = 0; ti < ntasks; ti++) {
                offs[ti] = at;
                if (cx->outs[ti]) at += cx->outs[ti]->ndyn;
            }
            size_t nchunks = ntasks < DYN_FILL_CHUNKS ? ntasks : DYN_FILL_CHUNKS;
            DynFillCtx fc = { .l = l, .outs = cx->outs, .offs = offs,
                              .ntasks = ntasks, .nchunks = nchunks };
            if (nchunks > 16) pool_parallel(dyn_fill_task, &fc, nchunks);
            else
                for (size_t ci = 0; ci < nchunks; ci++) dyn_fill_task(&fc, ci);
            l->ndynrels = need;
            free(offs);
        }
    }
}

void textrel_check(Link *l) {
    if (!l->has_dynamic) return;
    l->ntextrel = 0;
    l->textrel_sec = NULL;
    for (size_t i = 0; i < l->ndynrels; i++) {
        DynReloc *d = &l->dynrels[i];
        if (!d->isec || d->got_kind) continue;
        if (d->isec->flags & SHF_WRITE) continue;
        if (!l->ntextrel) l->textrel_sec = (char *)d->isec->name;
        l->ntextrel++;
    }
    if (!l->ntextrel) return;
    if (l->opt.text_mode == 1)
        die("text relocation against %s in read-only section (use -z notext to allow)",
            l->textrel_sec ? l->textrel_sec : "?");
    int warn_on = l->opt.warn_textrel == 1 ||
                  (l->opt.warn_textrel == 2 && l->opt.shared);
    if (warn_on)
        warn("creating DT_TEXTREL in %s (%zu relocation%s against %s)",
             l->opt.shared ? "a shared library" : "an executable",
             l->ntextrel, l->ntextrel == 1 ? "" : "s",
             l->textrel_sec ? l->textrel_sec : "?");
}

void reloc_prescan(Link *l) {
    if (l->machine == EM_AARCH64) { aarch64_prescan(l); return; }
    if (l->machine == EM_S390) { s390x_prescan(l); return; }
    if (l->machine == EM_RISCV) { riscv_prescan(l); return; }
    if (l->machine == EM_PPC64) { ppc64_prescan(l); return; }
    if (l->machine == EM_SPARCV9) { sparc64_prescan(l); return; }
    if (l->machine == EM_LOONGARCH) { loongarch_prescan(l); return; }
    size_t ntasks = 0, cap = 0;
    RelaWork *tasks = NULL;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->shdrs) continue;
        for (int k = 0; k < f->nrela; k++) {
            const InputRela *ir = &f->relas[k];
            InputSection *target = ir->target;
            if (target->discarded || target->folded || target->outsec < 0) continue;
            if (!(target->flags & SHF_ALLOC)) continue;
            if (ntasks == cap) {
                cap = cap ? cap * 2 : 64;
                tasks = xrealloc(tasks, cap * sizeof(RelaWork));
            }
            tasks[ntasks++] = (RelaWork){ .f = f, .rel = ir };
        }
    }
    l->rela_work = tasks;
    l->nrela_work = ntasks;
    if (ntasks) {
        PrescanOut **outs = xcalloc(ntasks, sizeof(PrescanOut *));
        PrescanCtx cx = { .l = l, .tasks = tasks, .outs = outs };
        pool_parallel(prescan_task, &cx, ntasks);
        prescan_serial(l, &cx, ntasks);
        for (size_t i = 0; i < ntasks; i++) {
            PrescanOut *o = outs[i];
            if (!o) continue;
            free(o->relaxes);
            free(o->tls);
            free(o->dyn);
            free(o->local_plts);
            free(o->local_gs_got);
            free(o->ensures);
            free(o);
        }
        free(outs);
    }
    if (l->nplt && (l->opt.pie || l->opt.shared)) {
        DynReloc *d = add_dynrel(l, 0);
        memset(d, 0, sizeof(*d));
        d->type = R_X86_64_RELATIVE;
        d->got_kind = 2;
        d->got_off = 0;
    }
}

static inline void write_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static inline void write_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static inline void write_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static inline void write_u8(uint8_t *p, uint8_t v) { *p = v; }

static uint32_t reloc_write_width(uint32_t type) {
    switch (type) {
    case R_X86_64_64:
    case R_X86_64_PC64:
    case R_X86_64_GOT64:
    case R_X86_64_GOTPC64:
    case R_X86_64_GOTOFF64:
    case R_X86_64_SIZE64:
        return 8;
    case R_X86_64_PC32:
    case R_X86_64_PLT32:
    case R_X86_64_32:
    case R_X86_64_32S:
    case R_X86_64_GOTPCREL:
    case R_X86_64_GOTPCRELX:
    case R_X86_64_REX_GOTPCRELX:
    case R_X86_64_GOT32:
    case R_X86_64_GOTPC32:
    case R_X86_64_SIZE32:
        return 4;
    case R_X86_64_16:
    case R_X86_64_PC16:
        return 2;
    case R_X86_64_8:
    case R_X86_64_PC8:
        return 1;
    default:
        return 0;
    }
}

typedef struct {
    Link *l;
    InputFile *f;
    InputSection *target;
    const Elf64_Rela *rels;
    size_t n;
    uint64_t out_addr;
    uint64_t target_size;
} RelaTask;

/* Reorder the relocation work list by output address: tasks are counted per
 * output section, then the work items are placed in ascending output-section
 * address order, so workers sweep the output image in address order instead
 * of jumping between output sections in input file order. */
typedef struct {
    Link *l;
    size_t nos;
    size_t *counts;
    size_t *pos;
    RelaWork *sorted;
    size_t chunk;
    size_t nwork;
} SortWorkCtx;

static void sort_count_task(void *arg, size_t idx) {
    SortWorkCtx *c = (SortWorkCtx *)arg;
    size_t a = idx * c->chunk;
    size_t b = a + c->chunk;
    if (b > c->nwork) b = c->nwork;
    size_t *cnt = c->counts + idx * c->nos;
    RelaWork *work = c->l->rela_work;
    for (size_t w = a; w < b; w++) {
        InputSection *target = work[w].rel->target;
        if (target->discarded || target->folded || target->outsec < 0) continue;
        if (!(target->flags & SHF_ALLOC)) continue;
        cnt[target->outsec]++;
    }
}

static void sort_scatter_task(void *arg, size_t idx) {
    SortWorkCtx *c = (SortWorkCtx *)arg;
    size_t a = idx * c->chunk;
    size_t b = a + c->chunk;
    if (b > c->nwork) b = c->nwork;
    size_t *pos = c->pos + idx * c->nos;
    RelaWork *work = c->l->rela_work;
    for (size_t w = a; w < b; w++) {
        InputSection *target = work[w].rel->target;
        if (target->discarded || target->folded || target->outsec < 0) continue;
        if (!(target->flags & SHF_ALLOC)) continue;
        c->sorted[pos[target->outsec]++] = work[w];
    }
}

static RelaWork *sort_rela_work(Link *l, size_t *n_out) {
    RelaWork *work = l->rela_work;
    size_t nwork = l->nrela_work;
    size_t nos = (size_t)l->nos;
    if (pool_workers() > 1 && nwork >= 16384) {
        size_t nchunks = (size_t)pool_workers() * 4;
        if (nchunks > nwork) nchunks = nwork;
        size_t chunk = (nwork + nchunks - 1) / nchunks;
        nchunks = (nwork + chunk - 1) / chunk;
        size_t *ccounts = xcalloc(nchunks * nos, sizeof(size_t));
        SortWorkCtx c = { .l = l, .nos = nos, .counts = ccounts, .chunk = chunk,
                          .nwork = nwork };
        pool_parallel(sort_count_task, &c, nchunks);
        size_t *counts = xcalloc(nos, sizeof(size_t));
        size_t n = 0;
        for (size_t id = 0; id < nos; id++) {
            size_t s = 0;
            for (size_t cidx = 0; cidx < nchunks; cidx++)
                s += ccounts[cidx * nos + id];
            counts[id] = s;
            n += s;
        }
        *n_out = n;
        if (!n) {
            free(ccounts);
            free(counts);
            return NULL;
        }
        size_t *order = xmalloc(nos * sizeof(size_t));
        size_t no = 0;
        for (size_t id = 0; id < nos; id++)
            if (counts[id]) order[no++] = id;
        for (size_t i = 1; i < no; i++) {
            size_t id = order[i];
            uint64_t va = l->os[id].vaddr;
            size_t j = i;
            while (j > 0 && l->os[order[j - 1]].vaddr > va) {
                order[j] = order[j - 1];
                j--;
            }
            order[j] = id;
        }
        size_t *base = xcalloc(nos, sizeof(size_t));
        size_t at = 0;
        for (size_t i = 0; i < no; i++) {
            base[order[i]] = at;
            at += counts[order[i]];
        }
        size_t *cpos = xmalloc(nchunks * nos * sizeof(size_t));
        for (size_t id = 0; id < nos; id++) {
            size_t cur = base[id];
            for (size_t cidx = 0; cidx < nchunks; cidx++) {
                cpos[cidx * nos + id] = cur;
                cur += ccounts[cidx * nos + id];
            }
        }
        RelaWork *sorted = xmalloc(n * sizeof(RelaWork));
        c.counts = NULL;
        c.pos = cpos;
        c.sorted = sorted;
        pool_parallel(sort_scatter_task, &c, nchunks);
        free(cpos);
        free(base);
        free(order);
        free(ccounts);
        free(counts);
        return sorted;
    }
    size_t *counts = xcalloc(nos, sizeof(size_t));
    size_t n = 0;
    for (size_t w = 0; w < nwork; w++) {
        InputSection *target = work[w].rel->target;
        if (target->discarded || target->folded || target->outsec < 0) continue;
        if (!(target->flags & SHF_ALLOC)) continue;
        counts[target->outsec]++;
        n++;
    }
    *n_out = n;
    if (!n) {
        free(counts);
        return NULL;
    }
    size_t *order = xmalloc((size_t)l->nos * sizeof(size_t));
    size_t no = 0;
    for (size_t id = 0; id < (size_t)l->nos; id++)
        if (counts[id]) order[no++] = id;
    for (size_t i = 1; i < no; i++) {
        size_t id = order[i];
        uint64_t va = l->os[id].vaddr;
        size_t j = i;
        while (j > 0 && l->os[order[j - 1]].vaddr > va) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = id;
    }
    size_t *pos = xmalloc((size_t)l->nos * sizeof(size_t));
    size_t at = 0;
    for (size_t i = 0; i < no; i++) {
        size_t id = order[i];
        pos[id] = at;
        at += counts[id];
    }
    RelaWork *sorted = xmalloc(n * sizeof(RelaWork));
    for (size_t w = 0; w < nwork; w++) {
        InputSection *target = work[w].rel->target;
        if (target->discarded || target->folded || target->outsec < 0) continue;
        if (!(target->flags & SHF_ALLOC)) continue;
        sorted[pos[target->outsec]++] = work[w];
    }
    free(counts);
    free(order);
    free(pos);
    return sorted;
}

static Symbol *apply_tls_call_sym;

/* Per-symbol apply table: three words per symtab index.
   [0] S for PC32/PLT32 (PLT entry for a preemptible definition)
   [1] S for absolute and relaxed relocations
   [2] GOT slot address, bit 0 set when the symbol can be relaxed, or
       UINT64_MAX when the symbol has to take the slow path. */
#define APPLY_UNRESOLVED UINT64_MAX

static void apply_prep_task(void *arg, size_t idx) {
    InputFile *f = ((InputFile **)arg)[idx];
    if (!f->is_obj || !f->syms || !f->nsyms) return;
    size_t n = f->nsyms;
    uint64_t *tab = xmalloc(n * 3 * sizeof(uint64_t));
    f->apply_syms = tab;
    tab[0] = 0;
    tab[1] = 0;
    tab[2] = APPLY_UNRESOLVED;
    uint64_t plt_base = L->os[OS_PLT].vaddr;
    uint64_t got_base = L->os[OS_GOT].vaddr;
    int got_tag = (got_base & 1) == 0; /* low bit carries the relax flag */
    for (size_t i = 1; i < n; i++) {
        if (i + 24 < n) {
            size_t j = i + 24;
            Symbol *gsp = f->symmap ? f->symmap[j] : NULL;
            if (gsp) {
                __builtin_prefetch(gsp, 0, 3);
                __builtin_prefetch((const char *)gsp + 64, 0, 3);
            } else {
                const Elf64_Sym *esp = &f->syms[j];
                __builtin_prefetch(esp, 0, 3);
                if (ELF64_ST_BIND(esp->st_info) == STB_LOCAL) {
                    uint32_t sp = esp->st_shndx == SHN_XINDEX
                        ? input_sym_shndx(f, esp) : esp->st_shndx;
                    if (sp < (uint32_t)f->nisec)
                        __builtin_prefetch(&f->isecs[sp], 0, 3);
                }
            }
        }
        uint64_t s32 = APPLY_UNRESOLVED, s64 = APPLY_UNRESOLVED;
        uint64_t gval = APPLY_UNRESOLVED;
        Symbol *gs = f->symmap ? f->symmap[i] : NULL;
        if (gs) {
            if (gs != apply_tls_call_sym) {
                if (gs->state == 0 && gs->binding == STB_WEAK) {
                    s32 = 0;
                    s64 = 0;
                } else {
                    s64 = gs->final_addr;
                    s32 = (gs->state == 1 && gs->plt_idx >= 0)
                        ? plt_base + 16 * (uint64_t)(gs->plt_idx + 1) : s64;
                }
                if (got_tag) {
                    int relaxable = (gs->state == 1 || gs->state == 3) &&
                        !gs->is_copy &&
                        (!L->opt.shared || gs->binding == STB_LOCAL ||
                         gs->visibility == STV_HIDDEN ||
                         gs->visibility == STV_PROTECTED);
                    if (gs->got_idx >= 0)
                        gval = (got_base + 8 * (uint64_t)gs->got_idx) | (uint64_t)relaxable;
                    else if (relaxable)
                        gval = 1; /* relaxable, no GOT slot: LEA/CALL rewrite only */
                }
            }
        } else {
            const Elf64_Sym *es = &f->syms[i];
            uint8_t info = es->st_info;
            if (ELF64_ST_BIND(info) == STB_LOCAL &&
                ELF64_ST_TYPE(info) != STT_GNU_IFUNC) {
                uint32_t shndx = es->st_shndx == SHN_XINDEX
                    ? input_sym_shndx(f, es) : es->st_shndx;
                if (shndx != SHN_ABS && shndx != SHN_UNDEF &&
                    shndx < (uint32_t)f->nisec) {
                    InputSection *isec = &f->isecs[shndx];
                    if (!isec->merge &&
                        (isec->discarded || isec->outsec >= 0)) {
                        s32 = s64 = isec->discarded ? 0
                            : L->os[isec->outsec].vaddr + isec->out_off + es->st_value;
                        if (got_tag) {
                            if (f->local_got && f->local_got[i] >= 0)
                                gval = (got_base + 8 * (uint64_t)f->local_got[i]) | 1;
                            else
                                gval = 1;
                        }
                    }
                }
            }
        }
        tab[i * 3] = s32;
        tab[i * 3 + 1] = s64;
        tab[i * 3 + 2] = gval;
    }
}

static inline void prefetch_rela_sym(uint64_t *tab, size_t nsyms, uint32_t sn) {
    if (sn < nsyms) __builtin_prefetch(tab + (size_t)sn * 3, 0, 3);
}

typedef struct {
    InputSection *isec;
    uint32_t idx;
} MergeCacheEnt;

static __thread MergeCacheEnt merged_cache;

static uint64_t merged_addr_cached(Link *l, InputSection *isec, uint64_t value) {
    MergeInfo *m = isec->merge;
    if (!m->orig) return isec_addr(l, isec, value);
    InputSection *base = m->carrier ? m->carrier : isec;
    OutSection *os = &l->os[base->outsec];
    uint64_t n = m->n;
    uint64_t i;
    MergeCacheEnt *mc = &merged_cache;
    if (mc->isec == isec && mc->idx < n &&
        m->orig[mc->idx] <= value &&
        (mc->idx + 1 == n || value < m->orig[mc->idx + 1])) {
        i = mc->idx;
    } else {
        uint64_t lo = 0, hi = n;
        while (lo < hi) {
            uint64_t mid = lo + (hi - lo) / 2;
            if (m->orig[mid] <= value) lo = mid + 1;
            else hi = mid;
        }
        if (lo == 0) return os->vaddr + base->out_off + (n ? m->map[0] : 0);
        i = lo - 1;
        mc->isec = isec;
        mc->idx = (uint32_t)i;
    }
    return os->vaddr + base->out_off + m->map[i] + (value - m->orig[i]);
}

static void __attribute__((noinline)) apply_rela_slow(Link *l, InputFile *f, InputSection *target,
    const Elf64_Rela *r, uint64_t out_vaddr, uint8_t *out_base, uint64_t target_size,
    uint64_t got_base);

enum {
    APPLY_SLOW = 0,
    APPLY_ABS64,
    APPLY_PCREL32,
    APPLY_GOTPCREL,
    APPLY_ABS32,
    APPLY_ABS32S,
    APPLY_PCREL64,
};

static const uint8_t apply_kind[256] = {
    [R_X86_64_64] = APPLY_ABS64,
    [R_X86_64_PC32] = APPLY_PCREL32,
    [R_X86_64_PLT32] = APPLY_PCREL32,
    [R_X86_64_GOTPCREL] = APPLY_GOTPCREL,
    [R_X86_64_GOTPCRELX] = APPLY_GOTPCREL,
    [R_X86_64_REX_GOTPCRELX] = APPLY_GOTPCREL,
    [R_X86_64_32] = APPLY_ABS32,
    [R_X86_64_32S] = APPLY_ABS32S,
    [R_X86_64_PC64] = APPLY_PCREL64,
};

/* Local symbols in a SHF_MERGE section have no fixed target address, so the
   prep table leaves them unresolved and the generic slow path resolves the
   symbol again for every relocation.  The references that dominate release
   links are section symbols into a merged string section: resolve them here
   straight from the symtab entry and the merge map. */
static inline int apply_rela_merge_local(Link *l, InputFile *f,
    InputSection *target, const Elf64_Rela *r, uint64_t out_vaddr, uint8_t *out_base,
    uint64_t target_size, uint32_t type, uint32_t symidx) {
    if (symidx >= f->nsyms) return 0;
    const Elf64_Sym *es = &f->syms[symidx];
    uint8_t info = es->st_info;
    if (ELF64_ST_BIND(info) != STB_LOCAL ||
        ELF64_ST_TYPE(info) == STT_GNU_IFUNC)
        return 0;
    uint32_t shndx = es->st_shndx == SHN_XINDEX
        ? input_sym_shndx(f, es) : es->st_shndx;
    if (shndx == SHN_ABS || shndx == SHN_UNDEF || shndx >= (uint32_t)f->nisec)
        return 0;
    InputSection *isec = &f->isecs[shndx];
    if (!isec->merge) return 0;
    int64_t A = r->r_addend;
    uint64_t S;
    if (A >= 0) {
        S = merged_addr_cached(l, isec, es->st_value + (uint64_t)A);
        A = 0;
    } else {
        S = local_addr(isec, es->st_value);
    }
    uint64_t P = out_vaddr + r->r_offset;
    uint8_t *wp = out_base + r->r_offset;
    if (type == R_X86_64_64) {
        if (target_size < 8 || r->r_offset > target_size - 8)
            die("%s: relocation offset %llu outside section %s (size %llu)",
                f->path, (unsigned long long)r->r_offset, target->name,
                (unsigned long long)target_size);
        write_u64(wp, S + (uint64_t)A);
        return 1;
    }
    if (target_size < 4 || r->r_offset > target_size - 4)
        die("%s: relocation offset %llu outside section %s (size %llu)",
            f->path, (unsigned long long)r->r_offset, target->name,
            (unsigned long long)target_size);
    int64_t sval = (int64_t)(S + (uint64_t)A - P);
    if (sval < INT32_MIN || sval > INT32_MAX)
        die("%s: relocation %s out of range at %s (value %lld)",
            f->path, type == R_X86_64_PLT32 ? "PLT32" : "PC32",
            target->name, (long long)sval);
    write_u32(wp, (uint32_t)(int32_t)sval);
    return 1;
}

static void apply_rela_task(RelaTask *t) {
    Link *l = t->l;
    InputFile *f = t->f;
    InputSection *target = t->target;
    const Elf64_Rela *rels = t->rels;
    size_t n = t->n;
    uint64_t got_base = l->os[OS_GOT].vaddr;
    uint64_t out_vaddr = t->out_addr;
    uint64_t target_size = t->target_size;
    if (out_vaddr < l->base_addr)
        die("internal: relocation target outside output");
    uint64_t sec_off = out_vaddr - l->base_addr;
    if (sec_off > l->outbuf_size || target_size > l->outbuf_size - sec_off)
        die("internal: relocation target outside output");
    uint8_t *out_base = l->outbuf + sec_off;
    size_t nsyms = f->nsyms;
    uint64_t *tab = f->apply_syms;
    int relax_on = l->opt.relax;
    const uint8_t *in_data = target->data;
    uint32_t last_type = R_X86_64_NONE;
    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 32 < n) {
            const Elf64_Rela *rn = &rels[ri + 32];
            prefetch_rela_sym(tab, nsyms, ELF64_R_SYM(rn->r_info));
            __builtin_prefetch(out_base + rn->r_offset, 1, 3);
        }
        const Elf64_Rela *r = &rels[ri];
        uint64_t info = r->r_info;
        uint32_t type = (uint32_t)info;
        uint32_t symidx = (uint32_t)(info >> 32);
        uint32_t prev_type = last_type;
        last_type = type;
        if (__builtin_expect(type >= 256, 0)) goto slow;
        uint8_t kind = apply_kind[type];
        if (kind == APPLY_SLOW || symidx >= nsyms ||
            prev_type == R_X86_64_TLSGD || prev_type == R_X86_64_TLSLD)
            goto slow;
        const uint64_t *e = tab + (size_t)symidx * 3;
        int64_t A = r->r_addend;
        uint64_t off = r->r_offset;
        uint64_t P = out_vaddr + off;
        int64_t sval;
        if (__builtin_expect(kind == APPLY_PCREL32, 1)) {
            if (__builtin_expect(e[0] == APPLY_UNRESOLVED, 0)) {
                if (apply_rela_merge_local(l, f, target, r, out_vaddr, out_base,
                                           target_size, type, symidx))
                    continue;
                goto slow;
            }
            if (__builtin_expect(target_size < 4 || off > target_size - 4, 0))
                goto out_of_range;
            sval = (int64_t)(e[0] + (uint64_t)A - P);
            if (__builtin_expect(sval < INT32_MIN || sval > INT32_MAX, 0))
                die("%s: relocation %s out of range at %s (value %lld)",
                    f->path, type == R_X86_64_PLT32 ? "PLT32" : "PC32",
                    target->name, (long long)sval);
            write_u32(out_base + off, (uint32_t)(int32_t)sval);
            continue;
        }
        switch (kind) {
        case APPLY_ABS64:
            if (__builtin_expect(e[1] == APPLY_UNRESOLVED, 0)) {
                if (apply_rela_merge_local(l, f, target, r, out_vaddr, out_base,
                                           target_size, type, symidx))
                    continue;
                goto slow;
            }
            if (__builtin_expect(target_size < 8 || off > target_size - 8, 0))
                goto out_of_range;
            write_u64(out_base + off, e[1] + (uint64_t)A);
            continue;
        case APPLY_GOTPCREL: {
            uint64_t gv = e[2];
            if (__builtin_expect(gv == APPLY_UNRESOLVED, 0)) goto slow;
            if (type != R_X86_64_GOTPCREL && relax_on && (gv & 1)) {
                const uint8_t *p = in_data ? in_data + off : NULL;
                int rk = 0;
                if (p && off >= 3 && target_size >= 4 && off <= target_size - 4) {
                    if (type == R_X86_64_REX_GOTPCRELX) {
                        if ((p[-3] & 0xf8) == 0x48 && p[-2] == 0x8b &&
                            (p[-1] & 0xc7) == 0x05)
                            rk = 1;
                    } else if (p[-2] == 0xff && p[-1] == 0x15) {
                        rk = 2;
                    }
                }
                if (rk == 1) {
                    sval = (int64_t)(e[1] + (uint64_t)A - P);
                    if (__builtin_expect(sval < INT32_MIN || sval > INT32_MAX, 0))
                        die("%s: relaxed LEA out of range", f->path);
                    write_u8(out_base + off - 2, 0x8d);
                    write_u32(out_base + off, (uint32_t)(int32_t)sval);
                    continue;
                }
                if (rk == 2) {
                    sval = (int64_t)(e[1] + (uint64_t)A - P) + 1;
                    if (__builtin_expect(sval < INT32_MIN || sval > INT32_MAX, 0))
                        die("%s: relaxed CALL out of range", f->path);
                    write_u8(out_base + off - 2, 0xe8);
                    write_u32(out_base + off - 1, (uint32_t)(int32_t)sval);
                    write_u8(out_base + off + 3, 0x90);
                    continue;
                }
            }
            if ((gv & ~(uint64_t)1) == 0)
                goto slow; /* relaxable but no GOT slot to reference */
            if (__builtin_expect(target_size < 4 || off > target_size - 4, 0))
                goto out_of_range;
            sval = (int64_t)((gv & ~(uint64_t)1) + (uint64_t)A - P);
            if (__builtin_expect(sval < INT32_MIN || sval > INT32_MAX, 0))
                die("%s: GOTPCREL out of range", f->path);
            write_u32(out_base + off, (uint32_t)(int32_t)sval);
            continue;
        }
        case APPLY_ABS32:
            if (__builtin_expect(e[1] == APPLY_UNRESOLVED, 0)) goto slow;
            if (__builtin_expect(target_size < 4 || off > target_size - 4, 0))
                goto out_of_range;
            {
                uint64_t val = e[1] + (uint64_t)A;
                if (__builtin_expect(val > UINT32_MAX, 0))
                    die("%s: R_X86_64_32 overflow", f->path);
                write_u32(out_base + off, (uint32_t)val);
            }
            continue;
        case APPLY_ABS32S:
            if (__builtin_expect(e[1] == APPLY_UNRESOLVED, 0)) goto slow;
            if (__builtin_expect(target_size < 4 || off > target_size - 4, 0))
                goto out_of_range;
            sval = (int64_t)(e[1] + (uint64_t)A);
            if (__builtin_expect(sval < INT32_MIN || sval > INT32_MAX, 0))
                die("%s: R_X86_64_32S overflow", f->path);
            write_u32(out_base + off, (uint32_t)(int32_t)sval);
            continue;
        case APPLY_PCREL64:
            if (__builtin_expect(e[1] == APPLY_UNRESOLVED, 0)) goto slow;
            if (__builtin_expect(target_size < 8 || off > target_size - 8, 0))
                goto out_of_range;
            write_u64(out_base + off, e[1] + (uint64_t)A - P);
            continue;
        default:
            goto slow;
        }
    out_of_range:
        die("%s: relocation offset %llu outside section %s (size %llu)",
            f->path, (unsigned long long)off, target->name,
            (unsigned long long)target_size);
    slow:
        apply_rela_slow(l, f, target, r, out_vaddr, out_base, target_size, got_base);
    }
}

static void __attribute__((noinline))
apply_rela_slow(Link *l, InputFile *f, InputSection *target, const Elf64_Rela *r,
                uint64_t out_vaddr, uint8_t *out_base, uint64_t target_size,
                uint64_t got_base) {
    uint32_t type = ELF64_R_TYPE(r->r_info);
    uint32_t symidx = ELF64_R_SYM(r->r_info);
    if (type == R_X86_64_NONE) return;
    SymRef sr;
    get_symref(f, symidx, &sr);

    uint64_t P = out_vaddr + r->r_offset;
    uint8_t *wp = out_base + r->r_offset;
    int64_t A = r->r_addend;

    if ((type == R_X86_64_PLT32 || type == R_X86_64_PC32) &&
        P >= l->base_addr + 12) {
        const uint8_t *ob = l->outbuf + (P - l->base_addr);
        if (memcmp(ob - 12,
                   "\x64\x48\x8b\x04\x25\x00\x00\x00\x00\x48\x8d\x80", 12) == 0 ||
            memcmp(ob - 12,
                   "\x64\x48\x8b\x04\x25\x00\x00\x00\x00\x48\x2d", 11) == 0)
            return;
    }

    if (type >= 16 && type <= 23 &&
        tls_reloc_apply(l, f, target, r, sr.gs, sr.isec, sr.value,
                        sr.is_local, sr.is_abs, sr.is_zero, sr.weak_undef, P, A))
        return;

    uint64_t S = 0;
    uint64_t G = 0;

    if (sr.is_local) {
        if (sr.is_abs) S = sr.value;
        else if (sr.isec && sr.isec->merge && A >= 0) {
            S = merged_addr_cached(l, sr.isec, sr.value + (uint64_t)A);
            A = 0;
        } else S = local_addr(sr.isec, sr.value);
    } else if (sr.is_zero || sr.weak_undef) {
        S = 0;
    } else {
        Symbol *gs = sr.gs;
        S = gs->final_addr;
        if ((type == R_X86_64_PLT32 || type == R_X86_64_PC32) &&
            gs->state == 1 && gs->plt_idx >= 0)
            S = l->os[OS_PLT].vaddr + 16 * (uint64_t)(gs->plt_idx + 1);
    }

    int relax_kind = 0;
    if ((type == R_X86_64_GOTPCRELX || type == R_X86_64_REX_GOTPCRELX) && l->opt.relax)
        relax_kind = relax_site(l, f, target, r, &sr);
    if (is_got_reloc(type) && !relax_kind) {
        if (sr.is_local) {
            int slot = f->local_got[symidx];
            if (slot < 0) die("internal: got slot missing for %s", f->path);
            G = got_base + 8 * (uint64_t)slot;
        } else if (sr.gs && sr.gs->got_idx >= 0) {
            G = got_base + 8 * (uint64_t)sr.gs->got_idx;
        } else {
            G = got_base;
        }
    }

    uint32_t width = relax_kind ? 4 : reloc_write_width(type);
    if (width && (r->r_offset < (relax_kind ? 2u : 0u) ||
                  width > target_size || r->r_offset > target_size - width))
        die("%s: relocation offset %llu outside section %s (size %llu)",
            f->path, (unsigned long long)r->r_offset, target->name,
            (unsigned long long)target_size);

    uint64_t val64 = 0;
    int64_t sval = 0;
    switch (type) {
    case R_X86_64_64:
        val64 = S + (uint64_t)A;
        write_u64(wp, val64);
        break;
    case R_X86_64_PC32:
    case R_X86_64_PLT32: {
        sval = (int64_t)(S + (uint64_t)A - P);
        if (sval < INT32_MIN || sval > INT32_MAX)
            die("%s: relocation %s out of range at %s (value %lld)",
                f->path, type == R_X86_64_PLT32 ? "PLT32" : "PC32",
                target->name, (long long)sval);
        int32_t v32 = (int32_t)sval;
        write_u32(wp, (uint32_t)v32);
        break;
    }
    case R_X86_64_32:
        val64 = S + (uint64_t)A;
        if (val64 > UINT32_MAX) die("%s: R_X86_64_32 overflow", f->path);
        write_u32(wp, (uint32_t)val64);
        break;
    case R_X86_64_32S:
        sval = (int64_t)(S + (uint64_t)A);
        if (sval < INT32_MIN || sval > INT32_MAX)
            die("%s: R_X86_64_32S overflow", f->path);
        write_u32(wp, (uint32_t)(int32_t)sval);
        break;
    case R_X86_64_16:
        write_u16(wp, (uint16_t)(S + A));
        break;
    case R_X86_64_PC16:
        write_u16(wp, (uint16_t)(S + A - P));
        break;
    case R_X86_64_8:
        write_u8(wp, (uint8_t)(S + A));
        break;
    case R_X86_64_PC8:
        write_u8(wp, (uint8_t)(S + A - P));
        break;
    case R_X86_64_PC64:
        write_u64(wp, S + (uint64_t)A - P);
        break;
    case R_X86_64_GOTPCREL:
    case R_X86_64_GOTPCRELX:
    case R_X86_64_REX_GOTPCRELX: {
        int rk = type == R_X86_64_GOTPCREL ? 0 : relax_kind;
        if (rk == 1) {
            sval = (int64_t)(S + (uint64_t)A - P);
            if (sval < INT32_MIN || sval > INT32_MAX)
                die("%s: relaxed LEA out of range", f->path);
            write_u8(wp - 2, 0x8d);
            write_u32(wp, (uint32_t)(int32_t)sval);
            break;
        }
        if (rk == 2) {
            sval = (int64_t)(S + (uint64_t)A - P) + 1;
            if (sval < INT32_MIN || sval > INT32_MAX)
                die("%s: relaxed CALL out of range", f->path);
            write_u8(wp - 2, 0xe8);
            write_u32(wp - 1, (uint32_t)(int32_t)sval);
            write_u8(wp + 3, 0x90);
            break;
        }
        sval = (int64_t)(G + (uint64_t)A - P);
        if (sval < INT32_MIN || sval > INT32_MAX)
            die("%s: GOTPCREL out of range", f->path);
        write_u32(wp, (uint32_t)(int32_t)sval);
        break;
    }
    case R_X86_64_GOT32:
        write_u32(wp, (uint32_t)((G - got_base) + (uint64_t)A));
        break;
    case R_X86_64_GOT64:
        write_u64(wp, (G - got_base) + (uint64_t)A);
        break;
    case R_X86_64_GOTPC32:
        write_u32(wp, (uint32_t)((int64_t)(got_base + (uint64_t)A - P)));
        break;
    case R_X86_64_GOTPC64:
        write_u64(wp, got_base + (uint64_t)A - P);
        break;
    case R_X86_64_GOTOFF64:
        write_u64(wp, S + (uint64_t)A - got_base);
        break;
    case R_X86_64_SIZE32:
        write_u32(wp, (uint32_t)((sr.gs ? sr.gs->sym_size : 0) + A));
        break;
    case R_X86_64_SIZE64:
        write_u64(wp, (sr.gs ? sr.gs->sym_size : 0) + (uint64_t)A);
        break;
    case 250: /* GNU_VTINHERIT */
    case 251: /* GNU_VTENTRY */
        break;
    default:
        die("%s: unsupported relocation type %u against %s in %s",
            f->path, type,
            sr.gs ? sr.gs->name : (sr.is_local ? "(local)" : "?"),
            target->name);
    }
}

typedef struct {
    Link *l;
    RelaWork *work;
    char **errs;
} ApplyCtx;

static void apply_work_item(ApplyCtx *cx, size_t idx) {
    const InputRela *ir = cx->work[idx].rel;
    InputSection *target = ir->target;
    RelaTask t = {
        .l = cx->l,
        .f = cx->work[idx].f,
        .target = target,
        .rels = ir->rels,
        .n = (size_t)ir->n,
        .out_addr = cx->l->os[target->outsec].vaddr + target->out_off,
        .target_size = target->size,
    };
    apply_rela_task(&t);
}

static void apply_work_one(ApplyCtx *cx, size_t idx) {
    jmp_buf jb;
    jmp_buf *prev = tld_die_jmp;
    tld_die_jmp = &jb;
    if (setjmp(jb) == 0) {
        apply_work_item(cx, idx);
        tld_die_jmp = prev;
        return;
    }
    tld_die_jmp = prev;
    cx->errs[idx] = xstrdup(tld_die_msg);
}

static void reloc_apply_task(void *arg, size_t idx) {
    apply_work_one((ApplyCtx *)arg, idx);
}

void reloc_apply(Link *l) {
    if (l->machine == EM_AARCH64) { aarch64_apply(l); return; }
    if (l->machine == EM_S390) { s390x_apply(l); return; }
    if (l->machine == EM_RISCV) { riscv_apply(l); return; }
    if (l->machine == EM_PPC64) { ppc64_apply(l); return; }
    if (l->machine == EM_SPARCV9) { sparc64_apply(l); return; }
    if (l->machine == EM_LOONGARCH) { loongarch_apply(l); return; }
    if (!l->outbuf) die("internal: outbuf not built");
    size_t ntasks = 0;
    RelaWork *work = sort_rela_work(l, &ntasks);
    apply_tls_call_sym = sym_find("__tls_get_addr");
    if (ntasks) {
        size_t nprep = 0, capprep = 0;
        InputFile **prep = NULL;
        for (size_t oi = 0; oi < l->nordered; oi++) {
            InputFile *pf = l->ordered[oi];
            if (!pf->is_obj || !pf->syms) continue;
            if (nprep == capprep) {
                capprep = capprep ? capprep * 2 : 64;
                prep = xrealloc(prep, capprep * sizeof(InputFile *));
            }
            prep[nprep++] = pf;
        }
        if (nprep) pool_parallel(apply_prep_task, prep, nprep);
        char **errs = xcalloc(ntasks, sizeof(char *));
        ApplyCtx cx = { .l = l, .work = work, .errs = errs };
        pool_parallel(reloc_apply_task, &cx, ntasks);
        for (size_t i = 0; i < nprep; i++) {
            free(prep[i]->apply_syms);
            prep[i]->apply_syms = NULL;
        }
        free(prep);
        char *first_err = NULL;
        uint64_t first_addr = 0;
        for (size_t i = 0; i < ntasks; i++) {
            if (!errs[i]) continue;
            InputSection *target = work[i].rel->target;
            uint64_t addr = l->os[target->outsec].vaddr + target->out_off;
            if (!first_err || addr < first_addr) {
                first_err = errs[i];
                first_addr = addr;
            }
        }
        if (first_err) die("%s", first_err);
        free(errs);
    }
    free(work);
    free(l->rela_work);
    l->rela_work = NULL;
    l->nrela_work = 0;
}


typedef struct {
    uint64_t lo, hi;
} FuseItem;

typedef struct {
    Link *l;
    ApplyCtx apply;
    CopyTask *tasks;
    FuseItem *items;
    size_t *heads;
    size_t *next;
    size_t *order;
    size_t *claim;
    size_t *dyn_head;
    size_t *dyn_next;
    DynWrite *dw;
    _Atomic size_t pending[BUILD_ID_TREE_PARTS];
    uint8_t hash_parts[BUILD_ID_TREE_PARTS][20];
    int hash_mode;          /* 0 none, 1 chunk tree */
    size_t ntasks;
} FuseCtx;

static void copy_task_range(Link *l, const CopyTask *t, uint64_t *lo, uint64_t *hi) {
    if (t->src) {
        *lo = t->dst_off;
        *hi = t->dst_off + t->len;
    } else if (t->gen) {
        OutSection *o = &l->os[t->sec_id];
        *lo = o->offset;
        *hi = o->offset + o->gen.len;
    } else if (t->sec_id >= 0 && (size_t)t->sec_id < (size_t)l->nos &&
               t->end > t->start) {
        OutSection *o = &l->os[t->sec_id];
        InputSection *first = o->ins[t->start];
        InputSection *last = o->ins[t->end - 1];
        *lo = o->offset + first->out_off;
        *hi = o->offset + last->out_off + last->copy_size;
    } else {
        *lo = 0;
        *hi = 0;
    }
}

static void apply_work_batch(FuseCtx *c, size_t ti) {
    ApplyCtx *cx = &c->apply;
    size_t k = c->heads[ti];
    if (k == SIZE_MAX) return;
    for (;;) {
        jmp_buf jb;
        jmp_buf *prev = tld_die_jmp;
        tld_die_jmp = &jb;
        volatile size_t cur = k;
        if (setjmp(jb) == 0) {
            while (cur != SIZE_MAX) {
                size_t idx = cur;
                apply_work_item(cx, idx);
                cur = c->next[idx];
            }
            tld_die_jmp = prev;
            return;
        }
        tld_die_jmp = prev;
        size_t idx = cur;
        cx->errs[idx] = xstrdup(tld_die_msg);
        k = c->next[idx];
        if (k == SIZE_MAX) return;
    }
}

static void fuse_item_run(FuseCtx *c, size_t ti) {
    Link *l = c->l;
    copy_task_exec(l, &c->tasks[ti]);
    apply_work_batch(c, ti);
    if (c->dyn_head) {
        for (size_t k = c->dyn_head[ti]; k != SIZE_MAX; k = c->dyn_next[k])
            memcpy(l->outbuf + c->dw[k].off, &c->dw[k].val, 8);
    }
}

static void fused_region_task(void *arg, size_t idx) {
    FuseCtx *c = arg;
    size_t ti = c->claim[idx];
    fuse_item_run(c, ti);
}

static void hash_part(FuseCtx *c, size_t ch) {
    Link *l = c->l;
    size_t q = (size_t)l->file_size / BUILD_ID_TREE_PARTS;
    size_t start = q * ch;
    size_t len = ch == BUILD_ID_TREE_PARTS - 1
                     ? (size_t)l->file_size - (BUILD_ID_TREE_PARTS - 1) * q : q;
    build_id_tree_part(l->outbuf + start, len, c->hash_parts[ch]);
}

static void overlap_task(void *arg, size_t idx) {
    FuseCtx *c = arg;
    Link *l = c->l;
    size_t ti = c->claim[idx];
    fuse_item_run(c, ti);
    FuseItem *it = &c->items[ti];
    size_t q = (size_t)l->file_size / BUILD_ID_TREE_PARTS;
    if (!q || it->hi <= it->lo) return;
    size_t c0 = (size_t)(it->lo / q), c1 = (size_t)((it->hi - 1) / q);
    if (c0 >= BUILD_ID_TREE_PARTS) c0 = BUILD_ID_TREE_PARTS - 1;
    if (c1 >= BUILD_ID_TREE_PARTS) c1 = BUILD_ID_TREE_PARTS - 1;
    for (size_t ch = c0; ch <= c1; ch++)
        if (atomic_fetch_sub_explicit(&c->pending[ch], 1, memory_order_acq_rel) == 1)
            hash_part(c, ch);
}

typedef struct {
    uint64_t cost;
    size_t ti;
} ClaimKey;

static int cmp_claim_key(const void *a, const void *b) {
    const ClaimKey *x = a, *y = b;
    if (x->cost != y->cost) return x->cost > y->cost ? -1 : 1;
    return x->ti < y->ti ? -1 : (x->ti > y->ti ? 1 : 0);
}

/* Heaviest regions are claimed first so a coarse list finishes on its
   lightest tails instead of stranding a worker with a late heavy region. */
static size_t *build_claim_order(const size_t *order, size_t n, const uint64_t *cost) {
    size_t *claim = xmalloc((n ? n : 1) * sizeof(size_t));
    ClaimKey *keys = xmalloc((n ? n : 1) * sizeof(ClaimKey));
    for (size_t i = 0; i < n; i++) {
        keys[i].cost = cost[order[i]];
        keys[i].ti = order[i];
    }
    qsort(keys, n, sizeof(ClaimKey), cmp_claim_key);
    for (size_t i = 0; i < n; i++) claim[i] = keys[i].ti;
    free(keys);
    return claim;
}

typedef struct {
    uint64_t key;
    size_t ti;
} FuseOrder;

static int cmp_fuse_order(const void *a, const void *b) {
    const FuseOrder *x = a, *y = b;
    if (x->key < y->key) return -1;
    if (x->key > y->key) return 1;
    return x->ti < y->ti ? -1 : (x->ti > y->ti ? 1 : 0);
}

/* Copy the input bytes and apply the static and dynamic relocations that
   target them in one work item per output region, so the copy and the
   apply advance together instead of running as two dispatched passes with
   a barrier.  A large build-id hash is streamed over the output quarters
   or prefixes as soon as their last region is written. */
int reloc_fused_pass(Link *l, CopyTask *tasks, size_t ntasks) {
    if (l->machine == EM_AARCH64 || l->machine == EM_S390 ||
        l->machine == EM_RISCV || l->machine == EM_PPC64 ||
        l->machine == EM_SPARCV9 || l->machine == EM_LOONGARCH)
        return 0;
    if (!l->outbuf) die("internal: outbuf not built");
    if (l->tls_window_cross) return 0;
    size_t nwork = 0;
    RelaWork *work = sort_rela_work(l, &nwork);
    for (size_t k = 0; k < nwork; k++) {
        InputSection *target = work[k].rel->target;
        if (l->os[target->outsec].gen.len) {
            /* the generated image of this section is a separate copy task
               that must land before the relocations run */
            free(work);
            return 0;
        }
    }

    /* Index the input-section copy regions per output section: they were
       built in o->ins order, so each section's out_off falls in the last
       region whose first section starts at or before it. */
    size_t nos = (size_t)l->nos;
    size_t *sec_first = xmalloc((nos + 1) * sizeof(size_t));
    size_t *sec_count = xmalloc((nos + 1) * sizeof(size_t));
    for (size_t i = 0; i <= nos; i++) { sec_first[i] = SIZE_MAX; sec_count[i] = 0; }
    size_t nreg = 0;
    for (size_t ti = 0; ti < ntasks; ti++) {
        CopyTask *t = &tasks[ti];
        if (t->src || t->gen || t->end <= t->start) continue;
        if (t->sec_id < 0 || (size_t)t->sec_id >= nos) continue;
        nreg++;
    }
    size_t *reg_ti = xmalloc((nreg ? nreg : 1) * sizeof(size_t));
    size_t *reg_off = xmalloc((nreg ? nreg : 1) * sizeof(uint64_t));
    size_t ri = 0;
    for (size_t ti = 0; ti < ntasks; ti++) {
        CopyTask *t = &tasks[ti];
        if (t->src || t->gen || t->end <= t->start) continue;
        if (t->sec_id < 0 || (size_t)t->sec_id >= nos) continue;
        OutSection *o = &l->os[t->sec_id];
        if (sec_first[t->sec_id] == SIZE_MAX) sec_first[t->sec_id] = ri;
        sec_count[t->sec_id]++;
        reg_ti[ri] = ti;
        reg_off[ri] = o->ins[t->start]->out_off;
        ri++;
    }
    if (nwork > 0 && nreg == 0) {
        free(sec_first); free(sec_count); free(reg_ti); free(reg_off);
        free(work);
        return 0;
    }

    char **errs = xcalloc(nwork ? nwork : 1, sizeof(char *));
    size_t *heads = xmalloc((ntasks ? ntasks : 1) * sizeof(size_t));
    for (size_t i = 0; i < ntasks; i++) heads[i] = SIZE_MAX;
    size_t *next = xmalloc((nwork ? nwork : 1) * sizeof(size_t));
    /* prepend in reverse so a region's relocation list runs in work order
       and the last relocation section targeting a section still wins */
    for (size_t k = nwork; k-- > 0; ) {
        InputSection *target = work[k].rel->target;
        int sid = target->outsec;
        size_t r0 = sec_first[sid], rc = sec_count[sid];
        if (r0 == SIZE_MAX || rc == 0) {
            free(sec_first); free(sec_count); free(reg_ti); free(reg_off);
            free(heads); free(next); free(errs); free(work);
            return 0;
        }
        uint64_t off = target->out_off;
        size_t lo = 0, hi = rc;
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (reg_off[r0 + mid] <= off) lo = mid + 1;
            else hi = mid;
        }
        if (lo == 0) {
            free(sec_first); free(sec_count); free(reg_ti); free(reg_off);
            free(heads); free(next); free(errs); free(work);
            return 0;
        }
        size_t ti = reg_ti[r0 + lo - 1];
        next[k] = heads[ti];
        heads[ti] = k;
    }
    free(sec_first);
    free(sec_count);
    free(reg_ti);
    free(reg_off);

    FuseCtx ctx = {0};
    ctx.l = l;
    ctx.apply.l = l;
    ctx.apply.work = work;
    ctx.apply.errs = errs;
    ctx.tasks = tasks;
    ctx.heads = heads;
    ctx.next = next;

    FuseItem *items = xmalloc((ntasks ? ntasks : 1) * sizeof(FuseItem));
    for (size_t ti = 0; ti < ntasks; ti++)
        copy_task_range(l, &tasks[ti], &items[ti].lo, &items[ti].hi);
    ctx.items = items;

    FuseOrder *fo = xmalloc((ntasks ? ntasks : 1) * sizeof(FuseOrder));
    for (size_t ti = 0; ti < ntasks; ti++) {
        fo[ti].key = items[ti].lo;
        fo[ti].ti = ti;
    }
    qsort(fo, ntasks, sizeof(FuseOrder), cmp_fuse_order);
    size_t *order = xmalloc((ntasks ? ntasks : 1) * sizeof(size_t));
    for (size_t i = 0; i < ntasks; i++) order[i] = fo[i].ti;
    free(fo);
    ctx.order = order;

    DynWrite *dw = NULL;
    size_t ndw = dyn_reloc_writes(l, &dw);
    for (int e = 0; e < 2; e++) {
        /* dynamic writes into .eh_frame must run after eh_frame_finalize has
           read the FDE addresses, so keep this image on the unfused order */
        OutSection *o = &l->os[e == 0 ? OS_EH_FRAME : OS_EH_FRAME_HDR];
        if (!o->present || o->size == 0) continue;
        for (size_t k = 0; k < ndw; k++) {
            if (dw[k].off >= o->offset && dw[k].off < o->offset + o->size) {
                free(dw);
                free(order);
                free(items);
                free(heads);
                free(next);
                free(errs);
                free(work);
                return 0;
            }
        }
    }
    size_t *dyn_head = xmalloc((ntasks ? ntasks : 1) * sizeof(size_t));
    for (size_t i = 0; i < ntasks; i++) dyn_head[i] = SIZE_MAX;
    size_t *dyn_next = xmalloc((ndw ? ndw : 1) * sizeof(size_t));
    unsigned char *dyn_attached = xcalloc(ndw ? ndw : 1, 1);
    /* prepend in reverse so a region's list keeps dyn_reloc_writes order
       and a later relocation record still wins on an overlapping target */
    for (size_t k = ndw; k-- > 0; ) {
        uint64_t off = dw[k].off;
        size_t lo = 0, hi = ntasks;
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (items[order[mid]].lo <= off) lo = mid + 1;
            else hi = mid;
        }
        if (lo > 0) {
            size_t ti = order[lo - 1];
            if (off >= items[ti].lo && off + 8 <= items[ti].hi) {
                dyn_next[k] = dyn_head[ti];
                dyn_head[ti] = k;
                dyn_attached[k] = 1;
            }
        }
    }
    for (size_t k = 0; k < ndw; k++)
        if (!dyn_attached[k]) memcpy(l->outbuf + dw[k].off, &dw[k].val, 8);
    free(dyn_attached);
    ctx.dyn_head = dyn_head;
    ctx.dyn_next = dyn_next;
    ctx.dw = dw;

    apply_tls_call_sym = sym_find("__tls_get_addr");
    size_t nprep = 0, capprep = 0;
    InputFile **prep = NULL;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *pf = l->ordered[oi];
        if (!pf->is_obj || !pf->syms) continue;
        if (nprep == capprep) {
            capprep = capprep ? capprep * 2 : 64;
            prep = xrealloc(prep, capprep * sizeof(InputFile *));
        }
        prep[nprep++] = pf;
    }
    if (nprep) pool_parallel(apply_prep_task, prep, nprep);
    #define FUSE_FREE_PREP() do { \
        for (size_t pi = 0; pi < nprep; pi++) { \
            free(prep[pi]->apply_syms); \
            prep[pi]->apply_syms = NULL; \
        } \
        free(prep); \
    } while (0)

    int hash_mode = 0;
    if (!l->opt.rewrite_endbr && l->file_size >= 8 &&
        build_id_tree_hash_applies(l))
        hash_mode = 1;
    uint64_t *tcost = xcalloc(ntasks ? ntasks : 1, sizeof(uint64_t));
    for (size_t i = 0; i < ntasks; i++) {
        size_t ti = order[i];
        uint64_t bytes = items[ti].hi > items[ti].lo ? items[ti].hi - items[ti].lo : 0;
        uint64_t rels = 0;
        for (size_t k = heads[ti]; k != SIZE_MAX; k = next[k])
            rels += (size_t)work[k].rel->n;
        tcost[ti] = bytes + rels * 1024;
    }
    ctx.hash_mode = hash_mode;
    ctx.ntasks = ntasks;
    if (!hash_mode) {
        ctx.claim = build_claim_order(order, ntasks, tcost);
        pool_parallel(fused_region_task, &ctx, ntasks);
        free(ctx.claim);
        ctx.claim = NULL;
    } else {
        size_t n1 = 0, n2 = 0;
        for (size_t i = 0; i < ntasks; i++) {
            CopyTask *t = &tasks[order[i]];
            int sec = t->src ? -1 : t->sec_id;
            if (sec == OS_EH_FRAME || sec == OS_EH_FRAME_HDR) n1++; else n2++;
        }
        size_t *order1 = xmalloc((n1 ? n1 : 1) * sizeof(size_t));
        size_t *order2 = xmalloc((n2 ? n2 : 1) * sizeof(size_t));
        size_t i1 = 0, i2 = 0;
        for (size_t i = 0; i < ntasks; i++) {
            CopyTask *t = &tasks[order[i]];
            int sec = t->src ? -1 : t->sec_id;
            if (sec == OS_EH_FRAME || sec == OS_EH_FRAME_HDR) order1[i1++] = order[i];
            else order2[i2++] = order[i];
        }
        ctx.order = order1;
        if (n1) {
            ctx.claim = build_claim_order(order1, n1, tcost);
            pool_parallel(fused_region_task, &ctx, n1);
            free(ctx.claim);
        }
        link_build_headers(l);
        eh_frame_finalize(l);

        {
            size_t q = (size_t)l->file_size / BUILD_ID_TREE_PARTS;
            for (size_t c = 0; c < BUILD_ID_TREE_PARTS; c++) atomic_init(&ctx.pending[c], 0);
            for (size_t p = 0; p < n2; p++) {
                FuseItem *it = &items[order2[p]];
                if (!q || it->hi <= it->lo) continue;
                size_t c0 = (size_t)(it->lo / q), c1 = (size_t)((it->hi - 1) / q);
                if (c0 >= BUILD_ID_TREE_PARTS) c0 = BUILD_ID_TREE_PARTS - 1;
                if (c1 >= BUILD_ID_TREE_PARTS) c1 = BUILD_ID_TREE_PARTS - 1;
                for (size_t ch = c0; ch <= c1; ch++) ctx.pending[ch]++;
            }
            for (size_t ch = 0; ch < BUILD_ID_TREE_PARTS; ch++)
                if (atomic_load(&ctx.pending[ch]) == 0) hash_part(&ctx, ch);
        }
        ctx.order = order2;
        ctx.ntasks = n2;
        ctx.claim = build_claim_order(order2, n2, tcost);
        pool_parallel(overlap_task, &ctx, n2);
        free(ctx.claim);
        ctx.claim = NULL;
        uint8_t digest[20];
        build_id_tree_combine(ctx.hash_parts, digest);
        free(order1);
        free(order2);
        memcpy(l->build_id_precomputed, digest, 20);
        l->build_id_precomputed_ok = 1;
        l->build_tail_done = 1;
    }

    char *first_err = NULL;
    uint64_t first_addr = 0;
    for (size_t i = 0; i < nwork; i++) {
        if (!errs[i]) continue;
        InputSection *target = work[i].rel->target;
        uint64_t addr = l->os[target->outsec].vaddr + target->out_off;
        if (!first_err || addr < first_addr) {
            first_err = errs[i];
            first_addr = addr;
        }
    }
    FUSE_FREE_PREP();
    if (first_err) die("%s", first_err);
    for (size_t i = 0; i < nwork; i++) free(errs[i]);
    free(errs);
    free(work);
    free(l->rela_work);
    l->rela_work = NULL;
    l->nrela_work = 0;
    free(heads);
    free(next);
    free(order);
    free(tcost);
    free(items);
    free(dyn_head);
    free(dyn_next);
    free(dw);
    return 1;
}

static int debug_reloc_fast_s(Link *l, InputFile *f, uint32_t symidx, uint64_t *S) {
    if (symidx == 0) { *S = 0; return 1; }
    if (symidx >= f->nsyms) return 0;
    const Elf64_Sym *es = &f->syms[symidx];
    if (ELF64_ST_BIND(es->st_info) != STB_LOCAL || ELF64_ST_TYPE(es->st_info) != STT_SECTION ||
        es->st_shndx == SHN_UNDEF || es->st_shndx >= SHN_LORESERVE ||
        es->st_shndx >= (uint32_t)f->nisec)
        return 0;
    InputSection *tsec = &f->isecs[es->st_shndx];
    if (tsec->discarded) { *S = 0; return 1; }
    if (!tsec->merge) {
        *S = l->os[tsec->outsec].vaddr + tsec->out_off + es->st_value;
    } else {
        *S = isec_addr(l, tsec, es->st_value);
    }
    return 1;
}

static void debug_apply_rela(Link *l, InputFile *f, InputSection *is, Elf64_Shdr *rsh,
                             uint8_t *buf, size_t bufsize) {
    if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) return;
    const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
    size_t n = rsh->sh_size / sizeof(Elf64_Rela);
    for (size_t ri = 0; ri < n; ri++) {
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_X86_64_NONE) continue;
        uint64_t P = is->out_off + r->r_offset;
        int64_t A = r->r_addend;
        uint64_t S = 0;
        if (!debug_reloc_fast_s(l, f, symidx, &S)) {
            SymRef sr;
            get_symref(f, symidx, &sr);
            if (sr.is_local) {
                if (sr.is_abs) S = sr.value;
                else if (sr.isec) S = local_addr(sr.isec, sr.value);
            } else if (sr.is_zero || sr.weak_undef) {
                S = 0;
            } else if (sr.gs) {
                S = sr.gs->final_addr;
            }
        }
        size_t wsize = 0;
        uint64_t val = 0;
        int64_t sval = 0;
        switch (type) {
        case R_X86_64_64: wsize = 8; val = S + (uint64_t)A; break;
        case R_X86_64_PC64: wsize = 8; val = S + (uint64_t)A - P; break;
        case R_X86_64_32: wsize = 4; val = S + (uint64_t)A; break;
        case R_X86_64_32S: wsize = 4; sval = (int64_t)(S + (uint64_t)A); val = (uint64_t)(int32_t)sval; break;
        case R_X86_64_PC32:
        case R_X86_64_PLT32: wsize = 4; sval = (int64_t)(S + (uint64_t)A - P); val = (uint64_t)(int32_t)sval; break;
        case R_X86_64_16: wsize = 2; val = S + (uint64_t)A; break;
        case R_X86_64_PC16: wsize = 2; val = S + (uint64_t)A - P; break;
        case R_X86_64_8: wsize = 1; val = S + (uint64_t)A; break;
        case R_X86_64_PC8: wsize = 1; val = S + (uint64_t)A - P; break;
        case R_AARCH64_ABS64: wsize = 8; val = S + (uint64_t)A; break;
        case R_AARCH64_PREL64: wsize = 8; val = S + (uint64_t)A - P; break;
        case R_AARCH64_ABS32: wsize = 4; val = S + (uint64_t)A; break;
        case R_AARCH64_PREL32: wsize = 4; val = S + (uint64_t)A - P; break;
        case R_AARCH64_PREL16: wsize = 2; val = S + (uint64_t)A - P; break;
        default:
            continue;
        }
        if (P + wsize > bufsize) continue;
        memcpy(buf + P, &val, wsize);
    }
}

void reloc_apply_debug(Link *l, InputFile *f, InputSection *is, uint8_t *buf, size_t bufsize) {
    if (!f->shdrs) return;
    if (is->reloc_sec) {
        for (int k = 0; k < is->reloc_count; k++)
            debug_apply_rela(l, f, is, &f->shdrs[is->reloc_sec[k]], buf, bufsize);
        return;
    }
    if (is->relsec < 0) return;
    debug_apply_rela(l, f, is, &f->shdrs[is->relsec], buf, bufsize);
}

/* ---------- --emit-relocs ---------- */

void emit_relocs_prepare(Link *l) {
    if (!l->opt.emit_relocs) return;
    size_t counts[OS_COUNT] = {0};
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->shdrs) continue;
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nisec) continue;
            InputSection *target = &f->isecs[ti];
            if (target->discarded || target->folded || target->outsec < 0) continue;
            counts[target->outsec] += rsh->sh_size / sizeof(Elf64_Rela);
        }
    }
    size_t n = 0;
    for (int id = 0; id < OS_COUNT; id++)
        if (counts[id]) n++;
    l->erels = xcalloc(n ? n : 1, sizeof(EmitRelSec));
    l->nerels = n;
    size_t k = 0;
    for (int id = 0; id < OS_COUNT; id++) {
        if (!counts[id]) continue;
        EmitRelSec *e = &l->erels[k++];
        e->outsec = id;
        char *nm = xmalloc(strlen(l->os[id].name) + 8);
        snprintf(nm, strlen(l->os[id].name) + 8, ".rela%s", l->os[id].name);
        e->name = nm;
        e->size = counts[id] * 24;
        e->shndx = -1;
    }
}

static EmitRelSec *find_erel(Link *l, int outsec) {
    for (size_t i = 0; i < l->nerels; i++)
        if (l->erels[i].outsec == outsec) return &l->erels[i];
    return NULL;
}

void emit_relocs_finalize(Link *l) {
    if (!l->opt.emit_relocs || !l->nerels) return;
    for (size_t i = 0; i < l->nerels; i++) {
        EmitRelSec *e = &l->erels[i];
        buf_zero(&e->gen, e->size);
        e->written = 0;
    }
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->shdrs || !f->syms) continue;
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nisec) continue;
            InputSection *target = &f->isecs[ti];
            if (target->discarded || target->folded || target->outsec < 0) continue;
            EmitRelSec *e = find_erel(l, target->outsec);
            if (!e) continue;
            const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
            size_t n = rsh->sh_size / sizeof(Elf64_Rela);
            for (size_t ri = 0; ri < n; ri++) {
                const Elf64_Rela *r = &rels[ri];
                uint32_t type = ELF64_R_TYPE(r->r_info);
                uint32_t symidx = ELF64_R_SYM(r->r_info);
                uint64_t out_sym = 0;
                int64_t addend = r->r_addend;
                if (symidx != 0) {
                    if (symidx >= f->nsyms)
                        die("%s: relocation references bad symbol index %u", f->path, symidx);
                    Elf64_Sym *es = &f->syms[symidx];
                    uint8_t bind = ELF64_ST_BIND(es->st_info);
                    uint8_t stype = ELF64_ST_TYPE(es->st_info);
                    if (bind == STB_LOCAL) {
                        if (es->st_shndx == SHN_ABS) {
                            addend += (int64_t)es->st_value;
                        } else if (es->st_shndx < (uint32_t)f->nisec) {
                            InputSection *is = &f->isecs[es->st_shndx];
                            if (is->outsec >= 0) {
                                out_sym = (uint64_t)l->os_secsym[is->outsec];
                                if (stype != STT_SECTION)
                                    addend += (int64_t)(is->out_off + es->st_value);
                                else
                                    addend += (int64_t)is->out_off;
                            }
                        }
                    } else {
                        Symbol *gs = f->symmap ? f->symmap[symidx] : NULL;
                        if (!gs && es->st_name && f->strtab)
                            gs = sym_find(f->strtab + es->st_name);
                        if (gs && gs->out_sym_idx > 0) {
                            out_sym = (uint64_t)gs->out_sym_idx;
                        } else if (gs && gs->is_abs) {
                            addend += (int64_t)gs->final_addr;
                        } else if (gs && gs->final_sec >= 0) {
                            out_sym = (uint64_t)l->os_secsym[gs->final_sec];
                            if (gs->final_addr >= l->os[gs->final_sec].vaddr)
                                addend += (int64_t)(gs->final_addr - l->os[gs->final_sec].vaddr);
                        }
                    }
                }
                Elf64_Rela nr;
                nr.r_offset = l->os[target->outsec].vaddr + target->out_off + r->r_offset;
                nr.r_info = (out_sym << 32) | (uint64_t)type;
                nr.r_addend = addend;
                if (e->written * 24 + 24 > e->size)
                    die("internal: emitted relocation overflow in %s", e->name);
                buf_put(&e->gen, e->written * 24, &nr, 24);
                e->written++;
            }
        }
    }
}
