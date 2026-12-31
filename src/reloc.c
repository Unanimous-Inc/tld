#include "tld.h"
#include <pthread.h>
#include <sched.h>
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
    if (f->local_ifunc && f->local_ifunc[idx]) return f->local_ifunc[idx];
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
    if (__builtin_expect(!isec->merge_map, 1)) {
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

static void ensure_copy_reloc(Link *l, Symbol *gs) {
    if (gs->is_copy) return;
    if (l->opt.nocopyreloc)
        die("-z nocopyreloc: cannot create a copy relocation for symbol '%s'; recompile with -fPIC",
            gs->name);
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s->is_copy && s->dso == gs->dso && s->dso_value == gs->dso_value) {
            mark_copy_symbol(l, gs, s->common_off);
            return;
        }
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
    DynReloc d;
    Symbol *ensure;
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
} PrescanOut;

typedef struct {
    InputFile *f;
    int si;
} PrescanTask;

typedef struct {
    Link *l;
    PrescanTask *tasks;
    PrescanOut *outs;
} PrescanCtx;

static void reloc_rec_add(RelocRec **arr, size_t *n, size_t *cap, RelocRec v) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        *arr = xrealloc(*arr, *cap * sizeof(RelocRec));
    }
    (*arr)[(*n)++] = v;
}

static void sym_ptr_add(Symbol ***arr, size_t *n, size_t *cap, Symbol *s) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        *arr = xrealloc(*arr, *cap * sizeof(Symbol *));
    }
    (*arr)[(*n)++] = s;
}

static void mark_plt(PrescanOut *out, Symbol *gs) {
    if (gs->binding == STB_LOCAL) {
        sym_ptr_add(&out->local_plts, &out->nlocal_plts, &out->caplocal_plts, gs);
        return;
    }
    __atomic_store_n(&gs->needs_plt, 1, __ATOMIC_RELAXED);
}

static void dyn_rec_add(DynRec **arr, size_t *n, size_t *cap, const DynRec *v) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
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
    PrescanTask *t = &cx->tasks[idx];
    Link *l = cx->l;
    InputFile *f = t->f;
    PrescanOut *out = &cx->outs[idx];
    Elf64_Shdr *rsh = &f->shdrs[t->si];
    uint32_t ti = rsh->sh_info;
    if (ti >= (uint32_t)f->nisec) return;
    InputSection *target = &f->isecs[ti];
    if (target->discarded || target->outsec < 0) return;
    const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
    size_t n = rsh->sh_size / sizeof(Elf64_Rela);
    int dynamic = l->opt.pie || l->opt.shared;

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_X86_64_NONE) continue;
        if (tls_reloc_type(type)) {
            if (!l->opt.shared &&
                (type == R_X86_64_TLSGD || type == R_X86_64_TLSLD) &&
                (r->r_offset < 4 || r->r_offset + 12 > target->size))
                __atomic_store_n(&l->tls_window_cross, 1, __ATOMIC_RELAXED);
            reloc_rec_add(&out->tls, &out->ntls, &out->captls,
                          (RelocRec){ .f = f, .target = target, .r = r });
            continue;
        }
        SymRef sr;
        get_symref(f, symidx, &sr);

        if (is_got_reloc(type)) {
            if (relax_candidate(l, target, r, &sr)) {
                reloc_rec_add(&out->relaxes, &out->nrelaxes, &out->caprelaxes,
                              (RelocRec){ .f = f, .target = target, .r = r });
                continue;
            }
            if (sr.is_local) {
                if (f->local_got[symidx] < 0) f->local_got[symidx] = -2;
            } else if (sr.gs && sr.gs->binding == STB_LOCAL) {
                sym_ptr_add(&out->local_gs_got, &out->nlocal_gs_got,
                            &out->caplocal_gs_got, sr.gs);
            } else if (sr.gs && sr.gs->got_idx < 0) {
                __atomic_store_n(&sr.gs->got_idx, -2, __ATOMIC_RELAXED);
            }
            continue;
        }
        switch (type) {
        case R_X86_64_PLT32:
            if (!sr.is_local && (sr.gs->state == 2 ||
                                 (sr.gs->state == 1 && sr.gs->preemptible)))
                mark_plt(out, sr.gs);
            else if (!sr.is_local && sr.gs && sr.gs->state == 1 &&
                     sr.gs->type == STT_GNU_IFUNC)
                mark_plt(out, sr.gs);
            break;
        case R_X86_64_PC32:
            if (!sr.is_local && (sr.gs->state == 2 ||
                                 (sr.gs->state == 1 && sr.gs->preemptible))) {
                if (sr.gs->type == STT_FUNC || sr.gs->type == STT_NOTYPE ||
                    sr.gs->type == STT_GNU_IFUNC)
                    mark_plt(out, sr.gs);
                else
                    __atomic_store_n(&sr.gs->needs_copy, 1, __ATOMIC_RELAXED);
            } else if (!sr.is_local && sr.gs && sr.gs->state == 1 &&
                       sr.gs->type == STT_GNU_IFUNC) {
                mark_plt(out, sr.gs);
            }
            break;
        case R_X86_64_64:
            if (dynamic) {
                if (sr.is_local) {
                    if (!sr.is_abs) {
                        DynRec dr;
                        memset(&dr, 0, sizeof(dr));
                        dr.d.type = R_X86_64_RELATIVE;
                        dr.d.is_local = 1;
                        dr.d.local_isec = sr.isec;
                        dr.d.local_value = sr.value;
                        dr.d.isec = target;
                        dr.d.off = r->r_offset;
                        dr.d.addend = (uint64_t)r->r_addend;
                        dyn_rec_add(&out->dyn, &out->ndyn, &out->capdyn, &dr);
                    }
                } else {
                    Symbol *gs = sr.gs;
                    if (gs->state == 2 || (gs->state == 1 && gs->preemptible)) {
                        DynRec dr;
                        memset(&dr, 0, sizeof(dr));
                        dr.d.type = R_X86_64_64;
                        dr.d.sym = gs;
                        dr.d.isec = target;
                        dr.d.off = r->r_offset;
                        dr.d.addend = (uint64_t)r->r_addend;
                        dr.ensure = gs;
                        dyn_rec_add(&out->dyn, &out->ndyn, &out->capdyn, &dr);
                    } else if (gs->state == 1 || gs->state == 3 ||
                               (gs->state == 5 && gs->start_stop)) {
                        DynRec dr;
                        memset(&dr, 0, sizeof(dr));
                        dr.d.type = (gs->type == STT_GNU_IFUNC)
                            ? ((l->machine == EM_AARCH64) ? R_AARCH64_IRELATIVE : R_X86_64_IRELATIVE)
                            : R_X86_64_RELATIVE;
                        dr.d.sym = gs;
                        dr.d.isec = target;
                        dr.d.off = r->r_offset;
                        dr.d.addend = (uint64_t)r->r_addend;
                        dyn_rec_add(&out->dyn, &out->ndyn, &out->capdyn, &dr);
                    }
                }
            } else if (!sr.is_local && !sr.is_zero && !sr.weak_undef) {
                Symbol *gs = sr.gs;
                if (gs && gs->state == 1 && gs->type == STT_GNU_IFUNC) {
                    DynRec dr;
                    memset(&dr, 0, sizeof(dr));
                    dr.d.type = (l->machine == EM_AARCH64) ? R_AARCH64_IRELATIVE : R_X86_64_IRELATIVE;
                    dr.d.sym = gs;
                    dr.d.isec = target;
                    dr.d.off = r->r_offset;
                    dr.d.addend = (uint64_t)r->r_addend;
                    dyn_rec_add(&out->dyn, &out->ndyn, &out->capdyn, &dr);
                } else if (gs->state == 2) {
                    if (gs->type == STT_FUNC || gs->type == STT_GNU_IFUNC)
                        mark_plt(out, gs);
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
static void prescan_serial(Link *l, PrescanCtx *cx, size_t ntasks) {
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s->needs_copy && !s->is_copy) ensure_copy_reloc(l, s);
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
        PrescanOut *o = &cx->outs[ti];
        for (size_t k = 0; k < o->nlocal_gs_got; k++)
            alloc_global_got_slot(l, o->local_gs_got[k]);
    }
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *gs = l->sym_all[si];
        if (!gs->needs_plt || gs->is_copy || gs->plt_idx >= 0) continue;
        alloc_plt_entry(l, gs);
    }
    for (size_t ti = 0; ti < ntasks; ti++) {
        PrescanOut *o = &cx->outs[ti];
        for (size_t k = 0; k < o->nlocal_plts; k++) {
            Symbol *gs = o->local_plts[k];
            if (gs->is_copy || gs->plt_idx >= 0) continue;
            alloc_plt_entry(l, gs);
        }
    }
    for (size_t ti = 0; ti < ntasks; ti++) {
        PrescanOut *o = &cx->outs[ti];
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
        PrescanOut *o = &cx->outs[ti];
        for (size_t k = 0; k < o->ntls; k++) {
            RelocRec *rc = &o->tls[k];
            uint32_t symidx = ELF64_R_SYM(rc->r->r_info);
            SymRef sr;
            get_symref(rc->f, symidx, &sr);
            tls_reloc_prescan(l, rc->f, rc->target, rc->r, sr.gs, sr.isec, sr.value,
                              sr.is_local, sr.is_abs, sr.is_zero, sr.weak_undef);
        }
    }
    for (size_t ti = 0; ti < ntasks; ti++) {
        PrescanOut *o = &cx->outs[ti];
        for (size_t k = 0; k < o->ndyn; k++) {
            DynRec *dr = &o->dyn[k];
            if (dr->ensure) sym_ensure_dynsym(l, dr->ensure);
            DynReloc *d = add_dynrel(l, 0);
            *d = dr->d;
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
    PrescanTask *tasks = NULL;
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
            if (!(target->flags & SHF_ALLOC)) continue;
            if (ntasks == cap) {
                cap = cap ? cap * 2 : 64;
                tasks = xrealloc(tasks, cap * sizeof(PrescanTask));
            }
            tasks[ntasks++] = (PrescanTask){ .f = f, .si = si };
        }
    }
    if (ntasks) {
        PrescanOut *outs = xcalloc(ntasks, sizeof(PrescanOut));
        PrescanCtx cx = { .l = l, .tasks = tasks, .outs = outs };
        pool_parallel(prescan_task, &cx, ntasks);
        prescan_serial(l, &cx, ntasks);
        for (size_t i = 0; i < ntasks; i++) {
            free(outs[i].relaxes);
            free(outs[i].tls);
            free(outs[i].dyn);
            free(outs[i].local_plts);
            free(outs[i].local_gs_got);
        }
        free(outs);
    }
    free(tasks);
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
    char *err;   /* set only when the task fails */
} RelaTask;

/* Order relocation runs by their output address with a counting sort over
 * output pages: pages are counted per output section and offset, so workers
 * sweep the output image in address order instead of jumping between output
 * sections in input file order. */
static RelaTask *bucket_rela_tasks(RelaTask *tasks, size_t n) {
    if (n < 2) return tasks;
    uint64_t lo = UINT64_MAX, hi = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t a = tasks[i].out_addr;
        if (a < lo) lo = a;
        if (a > hi) hi = a;
    }
    uint64_t span = hi - lo;
    unsigned shift = 12;
    size_t limit = n > 1024 ? n * 4 : 4096;
    while (shift < 63 && ((span >> shift) + 1) > limit) shift++;
    size_t nbuckets = (size_t)((span >> shift) + 1);
    size_t *counts = xcalloc(nbuckets + 1, sizeof(size_t));
    for (size_t i = 0; i < n; i++)
        counts[((tasks[i].out_addr - lo) >> shift) + 1]++;
    for (size_t b = 0; b < nbuckets; b++) counts[b + 1] += counts[b];
    RelaTask *sorted = xmalloc(n * sizeof(RelaTask));
    for (size_t i = 0; i < n; i++) {
        size_t b = (size_t)((tasks[i].out_addr - lo) >> shift);
        sorted[counts[b]++] = tasks[i];
    }
    free(counts);
    free(tasks);
    return sorted;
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
    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 16 < n) {
            uint32_t s16 = ELF64_R_SYM(rels[ri + 16].r_info);
            if (s16 && s16 < f->nsyms) {
                __builtin_prefetch(&f->syms[s16], 0, 1);
                if (f->symmap) __builtin_prefetch(&f->symmap[s16], 0, 1);
            }
        }
        if (ri + 8 < n) {
            const Elf64_Rela *rn = &rels[ri + 8];
            if (ELF64_R_TYPE(rn->r_info) != R_X86_64_NONE) {
                uint32_t sn = ELF64_R_SYM(rn->r_info);
                if (sn && sn < f->nsyms) {
                    Symbol *gsn = f->symmap ? f->symmap[sn] : NULL;
                    if (gsn) {
                        __builtin_prefetch(gsn, 0, 1);
                        __builtin_prefetch(&gsn->final_addr, 0, 1);
                    } else {
                        Elf64_Sym *esn = &f->syms[sn];
                        if (ELF64_ST_BIND(esn->st_info) == STB_LOCAL) {
                            uint32_t shndx = input_sym_shndx(f, esn);
                            if (shndx < (uint32_t)f->nisec)
                                __builtin_prefetch(&f->isecs[shndx], 0, 1);
                        }
                    }
                }
                uint64_t Pn = out_vaddr + rn->r_offset;
                if (Pn >= l->base_addr && Pn - l->base_addr < l->outbuf_size)
                    __builtin_prefetch(l->outbuf + (Pn - l->base_addr), 1, 1);
            }
        }
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_X86_64_NONE) continue;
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
                continue;
        }

        if (type >= 16 && type <= 23 &&
            tls_reloc_apply(l, f, target, r, sr.gs, sr.isec, sr.value,
                            sr.is_local, sr.is_abs, sr.is_zero, sr.weak_undef, P, A))
            continue;

        uint64_t S = 0;
        uint64_t G = 0;

        if (sr.is_local) {
            if (sr.is_abs) S = sr.value;
            else if (sr.isec && sr.isec->merge_map && A >= 0) {
                S = isec_addr(l, sr.isec, sr.value + (uint64_t)A);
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
}

static void reloc_apply_one(RelaTask *t) {
    jmp_buf jb;
    jmp_buf *prev = tld_die_jmp;
    tld_die_jmp = &jb;
    if (setjmp(jb) == 0) {
        apply_rela_task(t);
        tld_die_jmp = prev;
        return;
    }
    tld_die_jmp = prev;
    t->err = xstrdup(tld_die_msg);
}

static void reloc_apply_task(void *arg, size_t idx) {
    reloc_apply_one(&((RelaTask *)arg)[idx]);
}

void reloc_apply(Link *l) {
    if (l->machine == EM_AARCH64) { aarch64_apply(l); return; }
    if (l->machine == EM_S390) { s390x_apply(l); return; }
    if (l->machine == EM_RISCV) { riscv_apply(l); return; }
    if (l->machine == EM_PPC64) { ppc64_apply(l); return; }
    if (l->machine == EM_SPARCV9) { sparc64_apply(l); return; }
    if (l->machine == EM_LOONGARCH) { loongarch_apply(l); return; }
    if (!l->outbuf) die("internal: outbuf not built");
    size_t ntasks = 0, cap = 0;
    RelaTask *tasks = NULL;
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
            if (!(target->flags & SHF_ALLOC)) continue;
            if (ntasks == cap) {
                cap = cap ? cap * 2 : 64;
                tasks = xrealloc(tasks, cap * sizeof(RelaTask));
            }
            tasks[ntasks++] = (RelaTask){
                .l = l,
                .f = f,
                .target = target,
                .rels = (const Elf64_Rela *)(f->data + rsh->sh_offset),
                .n = rsh->sh_size / sizeof(Elf64_Rela),
                .out_addr = l->os[target->outsec].vaddr + target->out_off,
                .target_size = target->size,
            };
        }
    }
    if (ntasks) {
        tasks = bucket_rela_tasks(tasks, ntasks);
        pool_parallel(reloc_apply_task, tasks, ntasks);
        RelaTask *first_err = NULL;
        for (size_t i = 0; i < ntasks; i++) {
            if (!tasks[i].err) continue;
            if (!first_err || tasks[i].out_addr < first_err->out_addr)
                first_err = &tasks[i];
        }
        if (first_err) die("%s", first_err->err);
    }
    free(tasks);
}

typedef struct {
    uint64_t lo, hi;
} FuseItem;

typedef struct {
    Link *l;
    CopyTask *tasks;
    FuseItem *items;
    size_t *heads;
    size_t *next;
    RelaTask *rt;
    size_t *order;
    size_t *dyn_head;
    size_t *dyn_next;
    DynWrite *dw;
    _Atomic size_t pending[4];
    uint8_t hash_parts[4][20];
    int hash_mode;          /* 0 none, 1 quarter tree, 2 stream sha1 */
    size_t ntasks;
    size_t *addr_order;
    unsigned char *item_done;
    pthread_mutex_t hash_mu;
    size_t hash_cursor;
    size_t hash_first;
    Sha1Stream hash_stream;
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

static void fuse_item_run(FuseCtx *c, size_t ti) {
    Link *l = c->l;
    copy_task_exec(l, &c->tasks[ti]);
    for (size_t k = c->heads[ti]; k != SIZE_MAX; k = c->next[k])
        reloc_apply_one(&c->rt[k]);
    if (c->dyn_head) {
        for (size_t k = c->dyn_head[ti]; k != SIZE_MAX; k = c->dyn_next[k])
            memcpy(l->outbuf + c->dw[k].off, &c->dw[k].val, 8);
    }
}

static void fused_region_task(void *arg, size_t idx) {
    FuseCtx *c = arg;
    size_t ti = c->order[idx];
    fuse_item_run(c, ti);
    if (c->hash_mode == 2)
        __atomic_store_n(&c->item_done[ti], 1, __ATOMIC_RELEASE);
}

/* Advance the streaming SHA-1 over every byte that is now final: the
   address-sorted task list tells where the first unfinished region starts,
   so everything before it has been written and headers/eh_frame are done. */
static void stream_advance(FuseCtx *c) {
    Link *l = c->l;
    while (c->hash_first < c->ntasks &&
           __atomic_load_n(&c->item_done[c->addr_order[c->hash_first]], __ATOMIC_ACQUIRE))
        c->hash_first++;
    size_t limit = c->hash_first < c->ntasks
                       ? (size_t)c->items[c->addr_order[c->hash_first]].lo
                       : (size_t)l->file_size;
    if (limit > (size_t)l->file_size) limit = (size_t)l->file_size;
    if (limit > c->hash_cursor) {
        sha1_stream_update(&c->hash_stream, l->outbuf + c->hash_cursor,
                           limit - c->hash_cursor);
        c->hash_cursor = limit;
    }
}

/* The worker that writes the last region of an output quarter hashes that
   quarter right there, so no task ever waits for another to finish. */
static void hash_quarter(FuseCtx *c, size_t ch) {
    Link *l = c->l;
    size_t q = (size_t)l->file_size / 4;
    size_t start = q * ch;
    size_t len = ch == 3 ? (size_t)l->file_size - 3 * q : q;
    build_id_tree_part(l->outbuf + start, len, c->hash_parts[ch]);
}

static void overlap_task(void *arg, size_t idx) {
    FuseCtx *c = arg;
    Link *l = c->l;
    size_t ti = c->order[idx];
    fuse_item_run(c, ti);
    if (c->hash_mode == 2) {
        __atomic_store_n(&c->item_done[ti], 1, __ATOMIC_RELEASE);
        pthread_mutex_lock(&c->hash_mu);
        stream_advance(c);
        pthread_mutex_unlock(&c->hash_mu);
        return;
    }
    FuseItem *it = &c->items[ti];
    size_t q = (size_t)l->file_size / 4;
    if (!q || it->hi <= it->lo) return;
    size_t c0 = (size_t)(it->lo / q), c1 = (size_t)((it->hi - 1) / q);
    if (c1 > 3) c1 = 3;
    for (size_t ch = c0; ch <= c1; ch++)
        if (atomic_fetch_sub_explicit(&c->pending[ch], 1, memory_order_acq_rel) == 1)
            hash_quarter(c, ch);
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
   target them in one work item per output region: the target bytes a
   relocation patches were just written by the same task, so they sit in
   cache and the copy and apply passes spend one dispatch instead of two
   with a barrier between.

   When the link asks for the tree build-id over a large output, the four
   SHA-1 chunks are appended to the same dispatch, each right after the
   last region that writes it: a worker can start hashing a finished
   quarter while other workers still copy and patch later quarters. */
int reloc_fused_pass(Link *l, CopyTask *tasks, size_t ntasks) {
    if (l->machine == EM_AARCH64 || l->machine == EM_S390 ||
        l->machine == EM_RISCV || l->machine == EM_PPC64 ||
        l->machine == EM_SPARCV9 || l->machine == EM_LOONGARCH)
        return 0;
    if (!l->outbuf) die("internal: outbuf not built");
    if (l->tls_window_cross) return 0;
    size_t nt = 0, capt = 0;
    RelaTask *rt = NULL;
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
            if (!(target->flags & SHF_ALLOC)) continue;
            if (l->os[target->outsec].gen.len) {
                /* the generated image of this section is a separate copy
                   task that must land before the relocations run */
                free(rt);
                return 0;
            }
            if (nt == capt) {
                capt = capt ? capt * 2 : 64;
                rt = xrealloc(rt, capt * sizeof(RelaTask));
            }
            rt[nt++] = (RelaTask){
                .l = l,
                .f = f,
                .target = target,
                .rels = (const Elf64_Rela *)(f->data + rsh->sh_offset),
                .n = rsh->sh_size / sizeof(Elf64_Rela),
                .out_addr = l->os[target->outsec].vaddr + target->out_off,
                .target_size = target->size,
            };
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

    if (nt > 0 && nreg == 0) {
        free(sec_first); free(sec_count); free(reg_ti); free(reg_off);
        free(rt);
        return 0;
    }

    size_t *heads = xmalloc((ntasks ? ntasks : 1) * sizeof(size_t));
    for (size_t i = 0; i < ntasks; i++) heads[i] = SIZE_MAX;
    size_t *next = xmalloc((nt ? nt : 1) * sizeof(size_t));
    for (size_t k = 0; k < nt; k++) {
        InputSection *target = rt[k].target;
        int sid = target->outsec;
        size_t r0 = sec_first[sid], rc = sec_count[sid];
        if (r0 == SIZE_MAX || rc == 0) {
            free(sec_first); free(sec_count); free(reg_ti); free(reg_off);
            free(heads); free(next); free(rt);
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
            free(heads); free(next); free(rt);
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
    ctx.tasks = tasks;
    ctx.heads = heads;
    ctx.next = next;
    ctx.rt = rt;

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

    /* Dynamic relocation stores are binned to the region that writes the
       slot, so they land in the same task after the copy and static
       relocations instead of a separate pass over the output. The region
       list is already sorted by output address, so one binary search per
       store places it. */
    DynWrite *dw = NULL;
    size_t ndw = dyn_reloc_writes(l, &dw);
    size_t *dyn_head = xmalloc((ntasks ? ntasks : 1) * sizeof(size_t));
    for (size_t i = 0; i < ntasks; i++) dyn_head[i] = SIZE_MAX;
    size_t *dyn_next = xmalloc((ndw ? ndw : 1) * sizeof(size_t));
    for (size_t k = 0; k < ndw; k++) {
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
                continue;
            }
        }
        memcpy(l->outbuf + off, &dw[k].val, 8);
    }
    ctx.dyn_head = dyn_head;
    ctx.dyn_next = dyn_next;
    ctx.dw = dw;

    int hash_mode = 0;
    if (!l->opt.rewrite_endbr && l->file_size >= 8) {
        if (build_id_tree_hash_applies(l)) hash_mode = 1;
        else if (l->opt.build_id && l->opt.build_id_style == 2) hash_mode = 2;
    }
    ctx.hash_mode = hash_mode;
    ctx.ntasks = ntasks;
    ctx.addr_order = order;
    if (hash_mode == 2) {
        ctx.item_done = xcalloc(ntasks ? ntasks : 1, 1);
        pthread_mutex_init(&ctx.hash_mu, NULL);
        sha1_stream_init(&ctx.hash_stream);
        ctx.hash_cursor = 0;
        ctx.hash_first = 0;
    }
    if (!hash_mode) {
        pool_parallel(fused_region_task, &ctx, ntasks);
    } else {
        /* The eh_frame and eh_frame_hdr regions finish first so that
           eh_frame_finalize can run before the quarters are hashed. */
        size_t n1 = 0, n2 = 0;
        for (size_t i = 0; i < ntasks; i++) {
            CopyTask *t = &tasks[order[i]];
            int sec = t->src ? -1 : t->sec_id;
            int p1 = (sec == OS_EH_FRAME || sec == OS_EH_FRAME_HDR);
            if (p1) n1++; else n2++;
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
        if (n1) pool_parallel(fused_region_task, &ctx, n1);
        link_build_headers(l);
        eh_frame_finalize(l);

        if (hash_mode == 1) {
            size_t q = (size_t)l->file_size / 4;
            for (size_t c = 0; c < 4; c++) atomic_init(&ctx.pending[c], 0);
            for (size_t p = 0; p < n2; p++) {
                FuseItem *it = &items[order2[p]];
                if (!q || it->hi <= it->lo) continue;
                size_t c0 = (size_t)(it->lo / q), c1 = (size_t)((it->hi - 1) / q);
                if (c1 > 3) c1 = 3;
                for (size_t ch = c0; ch <= c1; ch++) ctx.pending[ch]++;
            }
            for (size_t ch = 0; ch < 4; ch++)
                if (atomic_load(&ctx.pending[ch]) == 0) hash_quarter(&ctx, ch);
        } else {
            stream_advance(&ctx);
        }
        ctx.order = order2;
        pool_parallel(overlap_task, &ctx, n2);
        free(order1);
        free(order2);
        uint8_t digest[20];
        if (hash_mode == 1) {
            build_id_tree_combine(ctx.hash_parts, digest);
        } else {
            stream_advance(&ctx);
            sha1_stream_finish(&ctx.hash_stream, digest);
            pthread_mutex_destroy(&ctx.hash_mu);
            free(ctx.item_done);
        }
        memcpy(l->build_id_precomputed, digest, 20);
        l->build_id_precomputed_ok = 1;
        l->build_tail_done = 1;
    }

    RelaTask *first_err = NULL;
    for (size_t i = 0; i < nt; i++) {
        if (!rt[i].err) continue;
        if (!first_err || rt[i].out_addr < first_err->out_addr) first_err = &rt[i];
    }
    if (first_err) die("%s", first_err->err);
    for (size_t i = 0; i < nt; i++) free(rt[i].err);
    free(rt);
    free(heads);
    free(next);
    free(order);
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
    if (!tsec->merge_map) {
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
