#include "tld.h"
#include <pthread.h>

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
        s->abs_sec = -1;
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
        Elf64_Sym *es = &f->syms[idx];
        uint8_t info = es->st_info;
        uint8_t bind = ELF64_ST_BIND(info);
        uint8_t type = ELF64_ST_TYPE(info);
        if (bind != STB_LOCAL) {
            Symbol *gs = f->symmap[idx];
            if (__builtin_expect(gs != NULL, 1)) {
                sr->gs = gs;
                sr->isec = NULL;
                sr->value = 0;
                sr->is_local = 0;
                sr->is_abs = 0;
                sr->is_zero = 0;
                sr->weak_undef = gs->state == 0 && gs->binding == STB_WEAK;
                sr->type = gs->type ? gs->type : type;
                return;
            }
        } else if (type != STT_GNU_IFUNC) {
            uint32_t shndx = es->st_shndx;
            if (__builtin_expect(shndx == SHN_XINDEX, 0)) shndx = input_sym_shndx(f, es);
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

static uint64_t local_addr(InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->discarded) return 0;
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

static pthread_mutex_t prescan_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    DynReloc *arr;
    size_t n, cap;
} LocalDyn;

static void local_dyn_add(LocalDyn *ld, const DynReloc *d) {
    if (ld->n == ld->cap) {
        ld->cap = ld->cap ? ld->cap * 2 : 8;
        ld->arr = xrealloc(ld->arr, ld->cap * sizeof(DynReloc));
    }
    ld->arr[ld->n++] = *d;
}

static void need_plt_parallel(Link *l, Symbol *gs) {
    if (__atomic_load_n(&gs->plt_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&prescan_mu);
    if (gs->plt_idx < 0) {
        gs->needs_plt = 1;
        int pi = (int)l->nplt++;
        int is_ifunc = (gs->type == STT_GNU_IFUNC && gs->state == 1);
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
        __atomic_store_n(&gs->plt_idx, pi, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&prescan_mu);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} PrescanTask;

static void prescan_task(void *arg, size_t idx) {
    PrescanTask *t = &((PrescanTask *)arg)[idx];
    Link *l = t->l;
    InputFile *f = t->f;
    Elf64_Shdr *rsh = &f->shdrs[t->si];
    uint32_t ti = rsh->sh_info;
    if (ti >= (uint32_t)f->nisec) return;
    InputSection *target = &f->isecs[ti];
    if (target->discarded || target->outsec < 0) return;
    const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
    size_t n = rsh->sh_size / sizeof(Elf64_Rela);
    int dynamic = l->opt.pie || l->opt.shared;
    LocalDyn ld = {0};

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_X86_64_NONE) continue;
        SymRef sr;
        get_symref(f, symidx, &sr);

        if (tls_reloc_prescan(l, f, target, r, sr.gs, sr.isec, sr.value,
                              sr.is_local, sr.is_abs, sr.is_zero, sr.weak_undef))
            continue;

        if (is_got_reloc(type)) {
            if (relax_site(l, f, target, r, &sr)) continue;
            if (sr.is_local) {
                int slot = __atomic_load_n(&f->local_got[symidx], __ATOMIC_ACQUIRE);
                if (slot < 0) {
                    pthread_mutex_lock(&prescan_mu);
                    slot = f->local_got[symidx];
                    if (slot < 0) {
                        slot = (int)l->ngot++;
                        f->local_got[symidx] = slot;
                        add_local_got_ref(l, f, symidx, (uint32_t)slot);
                        if (dynamic && !sr.is_abs) {
                            DynReloc *d = add_dynrel(l, 0);
                            memset(d, 0, sizeof(*d));
                            d->type = R_X86_64_RELATIVE;
                            d->is_local = 1;
                            d->local_isec = sr.isec;
                            d->local_value = sr.value;
                            d->got_kind = 1;
                            d->got_off = 8 * (uint64_t)slot;
                        }
                    }
                    pthread_mutex_unlock(&prescan_mu);
                }
            } else {
                Symbol *gs = sr.gs;
                if (__atomic_load_n(&gs->got_idx, __ATOMIC_ACQUIRE) < 0) {
                    pthread_mutex_lock(&prescan_mu);
                    if (gs->got_idx < 0) {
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
                        } else if ((gs->state == 1 || gs->state == 3 ||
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
                    pthread_mutex_unlock(&prescan_mu);
                }
            }
            continue;
        }
        switch (type) {
        case R_X86_64_PLT32:
            if (!sr.is_local && (sr.gs->state == 2 || (sr.gs->state == 1 && sr.gs->preemptible)) &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE)) {
                need_plt_parallel(l, sr.gs);
            } else if (!sr.is_local && sr.gs && sr.gs->state == 1 &&
                       sr.gs->type == STT_GNU_IFUNC) {
                need_plt_parallel(l, sr.gs);
            }
            break;
        case R_X86_64_PC32:
            if (!sr.is_local && (sr.gs->state == 2 || (sr.gs->state == 1 && sr.gs->preemptible)) &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE)) {
                if (sr.gs->type == STT_FUNC || sr.gs->type == STT_NOTYPE ||
                    sr.gs->type == STT_GNU_IFUNC) {
                    need_plt_parallel(l, sr.gs);
                } else {
                    pthread_mutex_lock(&prescan_mu);
                    ensure_copy_reloc(l, sr.gs);
                    pthread_mutex_unlock(&prescan_mu);
                }
            } else if (!sr.is_local && sr.gs && sr.gs->state == 1 &&
                       sr.gs->type == STT_GNU_IFUNC) {
                need_plt_parallel(l, sr.gs);
            }
            break;
        case R_X86_64_64:
            if (dynamic) {
                if (sr.is_local) {
                    if (!sr.is_abs) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_X86_64_RELATIVE;
                        d.is_local = 1;
                        d.local_isec = sr.isec;
                        d.local_value = sr.value;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        local_dyn_add(&ld, &d);
                    }
                } else {
                    Symbol *gs = sr.gs;
                    if (gs->state == 2 || (gs->state == 1 && gs->preemptible)) {
                        pthread_mutex_lock(&prescan_mu);
                        sym_ensure_dynsym(l, gs);
                        pthread_mutex_unlock(&prescan_mu);
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_X86_64_64;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        local_dyn_add(&ld, &d);
                    } else if (gs->state == 1 || gs->state == 3 ||
                               (gs->state == 5 && gs->start_stop)) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = (gs->type == STT_GNU_IFUNC)
                            ? ((l->machine == EM_AARCH64) ? R_AARCH64_IRELATIVE : R_X86_64_IRELATIVE)
                            : R_X86_64_RELATIVE;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        local_dyn_add(&ld, &d);
                    }
                }
            } else if (!sr.is_local && !sr.is_zero && !sr.weak_undef) {
                Symbol *gs = sr.gs;
                if (gs && gs->state == 1 && gs->type == STT_GNU_IFUNC) {
                    DynReloc d;
                    memset(&d, 0, sizeof(d));
                    d.type = (l->machine == EM_AARCH64) ? R_AARCH64_IRELATIVE : R_X86_64_IRELATIVE;
                    d.sym = gs;
                    d.isec = target;
                    d.off = r->r_offset;
                    d.addend = (uint64_t)r->r_addend;
                    local_dyn_add(&ld, &d);
                } else if (gs->state == 2 && !gs->is_copy) {
                    if (gs->type == STT_FUNC || gs->type == STT_GNU_IFUNC) {
                        need_plt_parallel(l, gs);
                    } else {
                        pthread_mutex_lock(&prescan_mu);
                        ensure_copy_reloc(l, gs);
                        pthread_mutex_unlock(&prescan_mu);
                    }
                }
            }
            break;
        case R_X86_64_32:
        case R_X86_64_32S:
            if (!sr.is_local && sr.gs->state == 2) {
                pthread_mutex_lock(&prescan_mu);
                ensure_copy_reloc(l, sr.gs);
                pthread_mutex_unlock(&prescan_mu);
            }
            break;
        default:
            break;
        }
    }
    if (ld.n) {
        pthread_mutex_lock(&prescan_mu);
        for (size_t i = 0; i < ld.n; i++) {
            DynReloc *d = add_dynrel(l, 0);
            *d = ld.arr[i];
        }
        pthread_mutex_unlock(&prescan_mu);
        free(ld.arr);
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
            tasks[ntasks++] = (PrescanTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(prescan_task, tasks, ntasks);
    free(tasks);
    if (l->nplt && (l->opt.pie || l->opt.shared)) {
        DynReloc *d = add_dynrel(l, 0);
        memset(d, 0, sizeof(*d));
        d->type = R_X86_64_RELATIVE;
        d->got_kind = 2;
        d->got_off = 0;
    }
}

static void write_at(Link *l, uint64_t vaddr, const void *p, size_t n) {
    uint64_t off = vaddr - l->base_addr;
    if (off + n > l->outbuf_size) die("internal: write past output");
    memcpy(l->outbuf + off, p, n);
}

static void write_u64(Link *l, uint64_t vaddr, uint64_t v) { write_at(l, vaddr, &v, 8); }
static void write_u32(Link *l, uint64_t vaddr, uint32_t v) { write_at(l, vaddr, &v, 4); }
static void write_u16(Link *l, uint64_t vaddr, uint16_t v) { write_at(l, vaddr, &v, 2); }
static void write_u8(Link *l, uint64_t vaddr, uint8_t v) { write_at(l, vaddr, &v, 1); }

typedef struct {
    Link *l;
    InputFile *f;
    InputSection *target;
    const Elf64_Rela *rels;
    size_t n;
    uint64_t out_addr;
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

static void reloc_apply_task(void *arg, size_t idx) {
    RelaTask *t = &((RelaTask *)arg)[idx];
    Link *l = t->l;
    InputFile *f = t->f;
    InputSection *target = t->target;
    OutSection *tos = &l->os[target->outsec];
    const Elf64_Rela *rels = t->rels;
    size_t n = t->n;
    uint64_t got_base = l->os[OS_GOT].vaddr;
    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_X86_64_NONE) continue;
        SymRef sr;
        get_symref(f, symidx, &sr);

        uint64_t P = tos->vaddr + target->out_off + r->r_offset;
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

        uint64_t val64 = 0;
        int64_t sval = 0;
        switch (type) {
        case R_X86_64_64:
            val64 = S + (uint64_t)A;
            write_u64(l, P, val64);
            break;
        case R_X86_64_PC32:
        case R_X86_64_PLT32: {
            sval = (int64_t)(S + (uint64_t)A - P);
            if (sval < INT32_MIN || sval > INT32_MAX)
                die("%s: relocation %s out of range at %s (value %lld)",
                    f->path, type == R_X86_64_PLT32 ? "PLT32" : "PC32",
                    target->name, (long long)sval);
            int32_t v32 = (int32_t)sval;
            write_u32(l, P, (uint32_t)v32);
            break;
        }
        case R_X86_64_32:
            val64 = S + (uint64_t)A;
            if (val64 > UINT32_MAX) die("%s: R_X86_64_32 overflow", f->path);
            write_u32(l, P, (uint32_t)val64);
            break;
        case R_X86_64_32S:
            sval = (int64_t)(S + (uint64_t)A);
            if (sval < INT32_MIN || sval > INT32_MAX)
                die("%s: R_X86_64_32S overflow", f->path);
            write_u32(l, P, (uint32_t)(int32_t)sval);
            break;
        case R_X86_64_16:
            write_u16(l, P, (uint16_t)(S + A));
            break;
        case R_X86_64_PC16:
            write_u16(l, P, (uint16_t)(S + A - P));
            break;
        case R_X86_64_8:
            write_u8(l, P, (uint8_t)(S + A));
            break;
        case R_X86_64_PC8:
            write_u8(l, P, (uint8_t)(S + A - P));
            break;
        case R_X86_64_PC64:
            write_u64(l, P, S + (uint64_t)A - P);
            break;
        case R_X86_64_GOTPCREL:
        case R_X86_64_GOTPCRELX:
        case R_X86_64_REX_GOTPCRELX: {
            int rk = type == R_X86_64_GOTPCREL ? 0 : relax_kind;
            if (rk == 1) {
                sval = (int64_t)(S + (uint64_t)A - P);
                if (sval < INT32_MIN || sval > INT32_MAX)
                    die("%s: relaxed LEA out of range", f->path);
                write_u8(l, P - 2, 0x8d);
                write_u32(l, P, (uint32_t)(int32_t)sval);
                break;
            }
            if (rk == 2) {
                sval = (int64_t)(S + (uint64_t)A - P) + 1;
                if (sval < INT32_MIN || sval > INT32_MAX)
                    die("%s: relaxed CALL out of range", f->path);
                write_u8(l, P - 2, 0xe8);
                write_u32(l, P - 1, (uint32_t)(int32_t)sval);
                write_u8(l, P + 3, 0x90);
                break;
            }
            sval = (int64_t)(G + (uint64_t)A - P);
            if (sval < INT32_MIN || sval > INT32_MAX)
                die("%s: GOTPCREL out of range", f->path);
            write_u32(l, P, (uint32_t)(int32_t)sval);
            break;
        }
        case R_X86_64_GOT32:
            write_u32(l, P, (uint32_t)((G - got_base) + (uint64_t)A));
            break;
        case R_X86_64_GOT64:
            write_u64(l, P, (G - got_base) + (uint64_t)A);
            break;
        case R_X86_64_GOTPC32:
            write_u32(l, P, (uint32_t)((int64_t)(got_base + (uint64_t)A - P)));
            break;
        case R_X86_64_GOTPC64:
            write_u64(l, P, got_base + (uint64_t)A - P);
            break;
        case R_X86_64_GOTOFF64:
            write_u64(l, P, S + (uint64_t)A - got_base);
            break;
        case R_X86_64_SIZE32:
            write_u32(l, P, (uint32_t)((sr.gs ? sr.gs->sym_size : 0) + A));
            break;
        case R_X86_64_SIZE64:
            write_u64(l, P, (sr.gs ? sr.gs->sym_size : 0) + (uint64_t)A);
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
            };
        }
    }
    if (ntasks) {
        tasks = bucket_rela_tasks(tasks, ntasks);
        pool_parallel(reloc_apply_task, tasks, ntasks);
    }
    free(tasks);
}


void reloc_apply_debug(Link *l, InputFile *f, InputSection *is, uint8_t *buf, size_t bufsize) {
    if (!f->shdrs) return;
    for (int si = 0; si < f->nisec; si++) {
        Elf64_Shdr *rsh = &f->shdrs[si];
        if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
        if (rsh->sh_info != (uint32_t)is->index) continue;
        if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) continue;
        const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
        size_t n = rsh->sh_size / sizeof(Elf64_Rela);
        for (size_t ri = 0; ri < n; ri++) {
            const Elf64_Rela *r = &rels[ri];
            uint32_t type = ELF64_R_TYPE(r->r_info);
            uint32_t symidx = ELF64_R_SYM(r->r_info);
            if (type == R_X86_64_NONE) continue;
            SymRef sr;
            get_symref(f, symidx, &sr);
            uint64_t P = is->out_off + r->r_offset;
            int64_t A = r->r_addend;
            uint64_t S = 0;
            if (sr.is_local) {
                if (sr.is_abs) S = sr.value;
                else if (sr.isec) S = local_addr(sr.isec, sr.value);
            } else if (sr.is_zero || sr.weak_undef) {
                S = 0;
            } else if (sr.gs) {
                S = sr.gs->final_addr;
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
                        } else if (gs && gs->abs_sec == SHN_ABS) {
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
