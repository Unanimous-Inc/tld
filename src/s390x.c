#include "tld.h"
#include <pthread.h>

/*
 * s390x (EM_S390, big-endian) support: relocation prescan and application,
 * GOT slots, PLT/GOT.PLT emission, and the final big-endian byte swap of
 * the synthesized ELF metadata. Section contents from input objects stay
 * in their original (big-endian) byte order; code and data patched by the
 * backend are written big-endian.
 */

typedef struct {
    Symbol *gs;
    InputSection *isec;
    uint64_t value;
    int is_local;
    int is_abs;
    int is_zero;
    int weak_undef;
    uint8_t type;
} S390Ref;

static void s390_put64le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (i * 8));
}

static uint16_t s390_rd16be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static uint32_t s390_rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
static void s390_wr16be(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void s390_wr32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static void s390_wr64be(uint8_t *p, uint64_t v) {
    s390_wr32be(p, (uint32_t)(v >> 32));
    s390_wr32be(p + 4, (uint32_t)v);
}

static void s390_get_symref(InputFile *f, uint32_t idx, S390Ref *sr) {
    memset(sr, 0, sizeof(*sr));
    if (idx == 0) { sr->is_zero = 1; return; }
    if (idx >= f->nsyms) die("%s: bad symbol index %u", f->path, idx);
    Elf64_Sym *es = &f->syms[idx];
    uint8_t bind = ELF64_ST_BIND(es->st_info);
    uint8_t type = ELF64_ST_TYPE(es->st_info);
    sr->type = type;
    if (bind == STB_LOCAL) {
        sr->is_local = 1;
        if (es->st_shndx == SHN_ABS) {
            sr->is_abs = 1;
            sr->value = es->st_value;
        } else if (es->st_shndx == SHN_UNDEF) {
            sr->is_abs = 1;
            sr->value = 0;
        } else if (es->st_shndx < (uint32_t)f->nisec) {
            sr->isec = &f->isecs[es->st_shndx];
            sr->value = es->st_value;
        } else {
            die("%s: local symbol in unsupported section %u", f->path, es->st_shndx);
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

static uint64_t s390_local_addr(InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->discarded)
        die("relocation against discarded section %s", isec->name);
    OutSection *os = &L->os[isec->outsec];
    return os->vaddr + isec->out_off + value;
}

static pthread_mutex_t s390_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    DynReloc *arr;
    size_t n, cap;
} S390DynList;

static void s390_dyn_add(S390DynList *ld, const DynReloc *d) {
    if (ld->n == ld->cap) {
        ld->cap = ld->cap ? ld->cap * 2 : 8;
        ld->arr = xrealloc(ld->arr, ld->cap * sizeof(DynReloc));
    }
    ld->arr[ld->n++] = *d;
}

static DynReloc *s390_add_dynrel(Link *l, int is_plt) {
    DynReloc **arr = is_plt ? &l->pltrels : &l->dynrels;
    size_t *n = is_plt ? &l->npltrels : &l->ndynrels;
    size_t *cap = is_plt ? &l->cap_pltrels : &l->cap_dynrels;
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 64;
        *arr = xrealloc(*arr, *cap * sizeof(DynReloc));
    }
    DynReloc *d = &(*arr)[(*n)++];
    memset(d, 0, sizeof(*d));
    return d;
}

static void s390_add_local_got_ref(Link *l, InputFile *f, uint32_t symidx, uint32_t slot) {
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

static void s390_ensure_copy_reloc(Link *l, Symbol *gs) {
    if (gs->is_copy) return;
    gs->is_copy = 1;
    uint64_t align = gs->dso_size >= 16 ? 16 : (gs->dso_size >= 8 ? 8 : (gs->dso_size >= 4 ? 4 : 1));
    uint64_t off;
    bss_alloc_reserved(l, gs->dso_size ? gs->dso_size : 1, align, &off);
    gs->common_off = off;
    gs->state = 4;
    sym_ensure_dynsym(l, gs);
    DynReloc *d = s390_add_dynrel(l, 0);
    d->type = R_390_COPY;
    d->sym = gs;
    d->got_kind = 3;
    d->got_off = off;
}

static void s390_need_plt(Link *l, Symbol *gs) {
    if (__atomic_load_n(&gs->plt_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&s390_mu);
    if (gs->plt_idx < 0) {
        gs->needs_plt = 1;
        int pi = (int)l->nplt++;
        sym_ensure_dynsym(l, gs);
        DynReloc *d = s390_add_dynrel(l, 1);
        d->type = R_390_JMP_SLOT;
        d->sym = gs;
        d->got_kind = 2;
        d->got_off = 24 + 8 * (uint64_t)pi;
        d->is_rela_plt = 1;
        __atomic_store_n(&gs->plt_idx, pi, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&s390_mu);
}

static int s390_is_got_reloc(uint32_t t) {
    switch (t) {
    case R_390_GOT12:
    case R_390_GOT16:
    case R_390_GOT20:
    case R_390_GOT32:
    case R_390_GOT64:
    case R_390_GOTPLT12:
    case R_390_GOTPLT16:
    case R_390_GOTPLT20:
    case R_390_GOTPLT32:
    case R_390_GOTPLT64:
    case R_390_GOTOFF16:
    case R_390_GOTOFF32:
    case R_390_GOTOFF64:
    case R_390_PLTOFF16:
    case R_390_PLTOFF32:
    case R_390_PLTOFF64:
    case R_390_GOTPC:
    case R_390_GOTPCDBL:
    case R_390_GOTENT:
        return 1;
    }
    return 0;
}

static int s390_is_plt_reloc(uint32_t t) {
    switch (t) {
    case R_390_PLT16DBL:
    case R_390_PLT32:
    case R_390_PLT32DBL:
    case R_390_PLT64:
        return 1;
    }
    return 0;
}

static void s390_ensure_got_section(Link *l) {
    pthread_mutex_lock(&s390_mu);
    if (l->ngot == 0) l->ngot = 1;
    pthread_mutex_unlock(&s390_mu);
}

static void s390_prescan_got(Link *l, InputFile *f, uint32_t symidx, S390Ref *sr, int dynamic) {
    if (sr->is_local) {
        int slot = __atomic_load_n(&f->local_got[symidx], __ATOMIC_ACQUIRE);
        if (slot >= 0) return;
        pthread_mutex_lock(&s390_mu);
        slot = f->local_got[symidx];
        if (slot < 0) {
            slot = (int)l->ngot++;
            f->local_got[symidx] = slot;
            s390_add_local_got_ref(l, f, symidx, (uint32_t)slot);
            if (dynamic && !sr->is_abs) {
                DynReloc *d = s390_add_dynrel(l, 0);
                d->type = R_390_RELATIVE;
                d->is_local = 1;
                d->local_isec = sr->isec;
                d->local_value = sr->value;
                d->got_kind = 1;
                d->got_off = 8 * (uint64_t)slot;
            }
        }
        pthread_mutex_unlock(&s390_mu);
        return;
    }
    Symbol *gs = sr->gs;
    if (__atomic_load_n(&gs->got_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&s390_mu);
    if (gs->got_idx < 0) {
        int got = (int)l->ngot++;
        gs->got_idx = got;
        if (gs->state == 2) {
            sym_ensure_dynsym(l, gs);
            DynReloc *d = s390_add_dynrel(l, 0);
            d->type = R_390_GLOB_DAT;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        } else if ((gs->state == 1 || gs->state == 3) && dynamic) {
            DynReloc *d = s390_add_dynrel(l, 0);
            d->type = R_390_RELATIVE;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        }
    }
    pthread_mutex_unlock(&s390_mu);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} S390Task;

static void s390_prescan_task(void *arg, size_t idx) {
    S390Task *t = &((S390Task *)arg)[idx];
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
    S390DynList ld = {0};

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_390_NONE) continue;
        S390Ref sr;
        s390_get_symref(f, symidx, &sr);

        if (type == R_390_GOTPC || type == R_390_GOTPCDBL) {
            s390_ensure_got_section(l);
            continue;
        }
        if (s390_is_got_reloc(type)) {
            if (!sr.is_zero) s390_prescan_got(l, f, symidx, &sr, dynamic);
            if ((type == R_390_PLTOFF16 || type == R_390_PLTOFF32 ||
                 type == R_390_PLTOFF64) && !sr.is_local && sr.gs &&
                sr.gs->state == 2 && !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE))
                s390_need_plt(l, sr.gs);
            continue;
        }
        if (s390_is_plt_reloc(type)) {
            if (!sr.is_local && sr.gs && sr.gs->state == 2 &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE))
                s390_need_plt(l, sr.gs);
            continue;
        }
        switch (type) {
        case R_390_PC32:
        case R_390_PC32DBL:
        case R_390_PC64:
        case R_390_PC16:
        case R_390_PC16DBL:
            if (!sr.is_local && sr.gs && sr.gs->state == 2 &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE)) {
                if (sr.gs->type == STT_FUNC || sr.gs->type == STT_NOTYPE) {
                    s390_need_plt(l, sr.gs);
                } else {
                    pthread_mutex_lock(&s390_mu);
                    s390_ensure_copy_reloc(l, sr.gs);
                    pthread_mutex_unlock(&s390_mu);
                }
            }
            break;
        case R_390_64:
            if (dynamic) {
                if (sr.is_local) {
                    if (!sr.is_abs) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_390_RELATIVE;
                        d.is_local = 1;
                        d.local_isec = sr.isec;
                        d.local_value = sr.value;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        s390_dyn_add(&ld, &d);
                    }
                } else {
                    Symbol *gs = sr.gs;
                    if (gs->state == 2) {
                        pthread_mutex_lock(&s390_mu);
                        sym_ensure_dynsym(l, gs);
                        pthread_mutex_unlock(&s390_mu);
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_390_64;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        s390_dyn_add(&ld, &d);
                    } else if (gs->state == 1 || gs->state == 3) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_390_RELATIVE;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        s390_dyn_add(&ld, &d);
                    }
                }
            } else if (!sr.is_local && !sr.is_zero && !sr.weak_undef) {
                Symbol *gs = sr.gs;
                if (gs->state == 2 && !gs->is_copy) {
                    if (gs->type == STT_FUNC) s390_need_plt(l, gs);
                    else {
                        pthread_mutex_lock(&s390_mu);
                        s390_ensure_copy_reloc(l, gs);
                        pthread_mutex_unlock(&s390_mu);
                    }
                }
            }
            break;
        case R_390_32:
        case R_390_16:
        case R_390_8:
        case R_390_12:
        case R_390_20:
            if (!dynamic && !sr.is_local && !sr.is_zero && sr.gs &&
                sr.gs->state == 2 && !sr.gs->is_copy) {
                pthread_mutex_lock(&s390_mu);
                s390_ensure_copy_reloc(l, sr.gs);
                pthread_mutex_unlock(&s390_mu);
            }
            break;
        default:
            break;
        }
    }
    if (ld.n) {
        pthread_mutex_lock(&s390_mu);
        for (size_t i = 0; i < ld.n; i++) {
            DynReloc *d = s390_add_dynrel(l, 0);
            *d = ld.arr[i];
        }
        pthread_mutex_unlock(&s390_mu);
        free(ld.arr);
    }
}

void s390x_prescan(Link *l) {
    size_t ntasks = 0, cap = 0;
    S390Task *tasks = NULL;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->shdrs) continue;
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nisec) continue;
            InputSection *target = &f->isecs[ti];
            if (target->discarded || target->outsec < 0) continue;
            if (ntasks == cap) {
                cap = cap ? cap * 2 : 64;
                tasks = xrealloc(tasks, cap * sizeof(S390Task));
            }
            tasks[ntasks++] = (S390Task){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(s390_prescan_task, tasks, ntasks);
    free(tasks);
    if (l->nplt && (l->opt.pie || l->opt.shared)) {
        DynReloc *d = s390_add_dynrel(l, 0);
        d->type = R_390_RELATIVE;
        d->got_kind = 2;
        d->got_off = 0;
    }
}

/* ---------- apply ---------- */

static uint8_t *s390_out_ptr(Link *l, uint64_t vaddr, size_t n) {
    if (vaddr < l->base_addr) die("internal: write before output");
    uint64_t off = vaddr - l->base_addr;
    if (off + n > l->outbuf_size) die("internal: write past output");
    return l->outbuf + off;
}

static void s390_write_at(Link *l, uint64_t vaddr, const void *p, size_t n) {
    memcpy(s390_out_ptr(l, vaddr, n), p, n);
}

static void s390_write_u8(Link *l, uint64_t vaddr, uint8_t v) {
    *s390_out_ptr(l, vaddr, 1) = v;
}

static void s390_write_u16be(Link *l, uint64_t vaddr, uint16_t v) {
    uint8_t b[2];
    s390_wr16be(b, v);
    s390_write_at(l, vaddr, b, 2);
}

static void s390_write_u32be(Link *l, uint64_t vaddr, uint32_t v) {
    uint8_t b[4];
    s390_wr32be(b, v);
    s390_write_at(l, vaddr, b, 4);
}

static void s390_write_u64be(Link *l, uint64_t vaddr, uint64_t v) {
    uint8_t b[8];
    s390_wr64be(b, v);
    s390_write_at(l, vaddr, b, 8);
}

static uint16_t s390_read_u16be(Link *l, uint64_t vaddr) {
    return s390_rd16be(s390_out_ptr(l, vaddr, 2));
}

static uint32_t s390_read_u32be(Link *l, uint64_t vaddr) {
    return s390_rd32be(s390_out_ptr(l, vaddr, 4));
}

static void s390_check_range(const char *path, const char *name,
                             int64_t val, int64_t lo, int64_t hi) {
    if (val < lo || val >= hi)
        die("%s: %s out of range (%lld)", path, name, (long long)val);
}

static void s390_check_dbl(const char *path, const char *name,
                           int64_t val, int64_t lo, int64_t hi) {
    s390_check_range(path, name, val, lo, hi);
    if (val & 1)
        die("%s: %s: misaligned symbol (value %lld)", path, name, (long long)val);
}

static void s390_write_mid20(Link *l, uint64_t P, uint32_t val) {
    uint32_t old = s390_read_u32be(l, P);
    uint32_t bitsv = ((val & 0xfffu) << 16) | (((val >> 12) & 0xffu) << 8);
    s390_write_u32be(l, P, old | bitsv);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} S390ApplyTask;

static void s390_apply_task(void *arg, size_t idx) {
    S390ApplyTask *t = &((S390ApplyTask *)arg)[idx];
    Link *l = t->l;
    InputFile *f = t->f;
    Elf64_Shdr *rsh = &f->shdrs[t->si];
    uint32_t ti = rsh->sh_info;
    if (ti >= (uint32_t)f->nisec) return;
    InputSection *target = &f->isecs[ti];
    if (target->discarded || target->outsec < 0) return;
    OutSection *tos = &l->os[target->outsec];
    const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
    size_t n = rsh->sh_size / sizeof(Elf64_Rela);
    uint64_t got_base = l->os[OS_GOT].vaddr;

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_390_NONE) continue;
        S390Ref sr;
        s390_get_symref(f, symidx, &sr);

        uint64_t P = tos->vaddr + target->out_off + r->r_offset;
        int64_t A = r->r_addend;
        uint64_t S = 0;
        if (sr.is_local) {
            if (sr.is_abs) S = sr.value;
            else S = s390_local_addr(sr.isec, sr.value);
        } else if (sr.is_zero || sr.weak_undef) {
            S = 0;
        } else {
            S = sr.gs->final_addr;
        }

        uint64_t G = got_base;
        if (s390_is_got_reloc(type) && !sr.is_zero) {
            if (sr.is_local) {
                int slot = f->local_got[symidx];
                if (slot < 0) die("internal: got slot missing for %s", f->path);
                G = got_base + 8 * (uint64_t)slot;
            } else if (sr.gs && sr.gs->got_idx >= 0) {
                G = got_base + 8 * (uint64_t)sr.gs->got_idx;
            }
        }

        int64_t val = 0;
        switch (type) {
        case R_390_64:
            s390_write_u64be(l, P, S + (uint64_t)A);
            break;
        case R_390_8:
            val = (int64_t)(S + (uint64_t)A);
            s390_check_range(f->path, "R_390_8", val, 0, 1 << 8);
            s390_write_u8(l, P, (uint8_t)val);
            break;
        case R_390_12:
            val = (int64_t)(S + (uint64_t)A);
            s390_check_range(f->path, "R_390_12", val, 0, 1 << 12);
            s390_write_u16be(l, P, (uint16_t)(s390_read_u16be(l, P) | (val & 0xfff)));
            break;
        case R_390_16:
            val = (int64_t)(S + (uint64_t)A);
            s390_check_range(f->path, "R_390_16", val, 0, 1 << 16);
            s390_write_u16be(l, P, (uint16_t)val);
            break;
        case R_390_20:
            val = (int64_t)(S + (uint64_t)A);
            s390_check_range(f->path, "R_390_20", val, 0, 1 << 20);
            s390_write_mid20(l, P, (uint32_t)val);
            break;
        case R_390_32:
        case R_390_PLT32:
            val = (int64_t)(S + (uint64_t)A);
            s390_check_range(f->path, "R_390_32", val, 0, 1LL << 32);
            s390_write_u32be(l, P, (uint32_t)val);
            break;
        case R_390_PC32:
            val = (int64_t)(S + (uint64_t)A - P);
            s390_check_range(f->path, "R_390_PC32", val, -(1LL << 31), 1LL << 31);
            s390_write_u32be(l, P, (uint32_t)(int32_t)val);
            break;
        case R_390_PC64:
        case R_390_PLT64:
            s390_write_u64be(l, P, S + (uint64_t)A - P);
            break;
        case R_390_PC16:
            val = (int64_t)(S + (uint64_t)A - P);
            s390_check_range(f->path, "R_390_PC16", val, -(1 << 15), 1 << 15);
            s390_write_u16be(l, P, (uint16_t)(int16_t)val);
            break;
        case R_390_PC16DBL:
        case R_390_PLT16DBL:
            val = (int64_t)(S + (uint64_t)A - P);
            s390_check_dbl(f->path, "R_390_PC16DBL", val, -(1 << 16), 1 << 16);
            s390_write_u16be(l, P, (uint16_t)(int16_t)(val >> 1));
            break;
        case R_390_PC32DBL:
        case R_390_PLT32DBL:
            val = (int64_t)(S + (uint64_t)A - P);
            s390_check_dbl(f->path, "R_390_PC32DBL", val, -(1LL << 32), 1LL << 32);
            s390_write_u32be(l, P, (uint32_t)(int32_t)(val >> 1));
            break;
        case R_390_GOT12:
        case R_390_GOTPLT12:
            val = (int64_t)(G + (uint64_t)A - got_base);
            s390_check_range(f->path, "R_390_GOT12", val, 0, 1 << 12);
            s390_write_u16be(l, P, (uint16_t)(s390_read_u16be(l, P) | (val & 0xfff)));
            break;
        case R_390_GOT16:
        case R_390_GOTPLT16:
            val = (int64_t)(G + (uint64_t)A - got_base);
            s390_check_range(f->path, "R_390_GOT16", val, 0, 1 << 16);
            s390_write_u16be(l, P, (uint16_t)val);
            break;
        case R_390_GOT20:
        case R_390_GOTPLT20:
            val = (int64_t)(G + (uint64_t)A - got_base);
            s390_check_range(f->path, "R_390_GOT20", val, 0, 1 << 20);
            s390_write_mid20(l, P, (uint32_t)val);
            break;
        case R_390_GOT32:
        case R_390_GOTPLT32:
            val = (int64_t)(G + (uint64_t)A - got_base);
            s390_check_range(f->path, "R_390_GOT32", val, 0, 1LL << 32);
            s390_write_u32be(l, P, (uint32_t)val);
            break;
        case R_390_GOT64:
        case R_390_GOTPLT64:
            s390_write_u64be(l, P, G + (uint64_t)A - got_base);
            break;
        case R_390_GOTOFF16:
        case R_390_PLTOFF16:
            val = (int64_t)(S + (uint64_t)A - got_base);
            s390_check_range(f->path, "R_390_GOTOFF16", val, -(1 << 15), 1 << 15);
            s390_write_u16be(l, P, (uint16_t)(int16_t)val);
            break;
        case R_390_GOTOFF32:
        case R_390_PLTOFF32:
            val = (int64_t)(S + (uint64_t)A - got_base);
            s390_check_range(f->path, "R_390_GOTOFF32", val, -(1LL << 31), 1LL << 31);
            s390_write_u32be(l, P, (uint32_t)(int32_t)val);
            break;
        case R_390_GOTOFF64:
        case R_390_PLTOFF64:
            s390_write_u64be(l, P, S + (uint64_t)A - got_base);
            break;
        case R_390_GOTPC:
            s390_write_u64be(l, P, got_base + (uint64_t)A - P);
            break;
        case R_390_GOTPCDBL:
            val = (int64_t)(got_base + (uint64_t)A - P);
            s390_check_dbl(f->path, "R_390_GOTPCDBL", val, -(1LL << 32), 1LL << 32);
            s390_write_u32be(l, P, (uint32_t)(int32_t)(val >> 1));
            break;
        case R_390_GOTENT:
            val = (int64_t)(G + (uint64_t)A - P);
            s390_check_dbl(f->path, "R_390_GOTENT", val, -(1LL << 32), 1LL << 32);
            s390_write_u32be(l, P, (uint32_t)(int32_t)(val >> 1));
            break;
        default:
            die("%s: unsupported s390x relocation type %u against %s in %s",
                f->path, type,
                sr.gs ? sr.gs->name : (sr.is_local ? "(local)" : "?"),
                target->name);
        }
    }
}

void s390x_apply(Link *l) {
    if (!l->outbuf) die("internal: outbuf not built");
    size_t ntasks = 0, cap = 0;
    S390ApplyTask *tasks = NULL;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->shdrs) continue;
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nisec) continue;
            InputSection *target = &f->isecs[ti];
            if (target->discarded || target->outsec < 0) continue;
            if (ntasks == cap) {
                cap = cap ? cap * 2 : 64;
                tasks = xrealloc(tasks, cap * sizeof(S390ApplyTask));
            }
            tasks[ntasks++] = (S390ApplyTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(s390_apply_task, tasks, ntasks);
    free(tasks);
}

/* ---------- PLT / GOT.PLT emission ---------- */

uint64_t s390x_plt_entry_addr(Link *l, int plt_idx) {
    return l->os[OS_PLT].vaddr + 48 + 16 * (uint64_t)plt_idx;
}

void s390x_dyn_prepare(Link *l) {
    OutSection *os = l->os;
    os[OS_PLT].size = l->nplt ? 48 + 16 * l->nplt : 0;
    os[OS_GOT_PLT].size = l->nplt ? (3 + l->nplt) * 8 : 0;
}

void s390x_finalize_plt(Link *l) {
    OutSection *os = l->os;

    if (os[OS_GOT_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_GOT_PLT].size);
        uint64_t dyn_addr = os[OS_DYNAMIC].vaddr;
        s390_put64le(b.p, dyn_addr);
        uint64_t plt0 = os[OS_PLT].vaddr;
        for (size_t i = 0; i < l->nplt; i++) {
            uint8_t tmp[8];
            s390_put64le(tmp, plt0);
            buf_put(&b, 24 + 8 * i, tmp, 8);
        }
        os[OS_GOT_PLT].gen = b;
    }

    if (os[OS_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_PLT].size);
        uint64_t plt = os[OS_PLT].vaddr;
        uint64_t gotplt = os[OS_GOT_PLT].vaddr;
        static const uint8_t header[48] = {
            0xb9, 0x09, 0x00, 0x01,
            0xa7, 0x0b, 0xff, 0xc2,
            0xeb, 0x10, 0x00, 0x01, 0x00, 0x0c,
            0xb9, 0x08, 0x00, 0x01,
            0xe3, 0x00, 0xf0, 0x38, 0x00, 0x24,
            0xc0, 0x10, 0x00, 0x00, 0x00, 0x00,
            0xd2, 0x07, 0xf0, 0x30, 0x10, 0x08,
            0xe3, 0x10, 0x10, 0x10, 0x00, 0x04,
            0x07, 0xf1,
            0x00, 0x00, 0x00, 0x00,
        };
        buf_put(&b, 0, header, sizeof(header));
        int64_t disp = (int64_t)(gotplt - (plt + 24)) >> 1;
        uint8_t d4[4];
        s390_wr32be(d4, (uint32_t)(int32_t)disp);
        buf_put(&b, 26, d4, 4);
        for (size_t i = 0; i < l->nplt; i++) {
            uint64_t stub = plt + 48 + 16 * i;
            uint64_t slot = gotplt + 24 + 8 * i;
            static const uint8_t entry[16] = {
                0xc0, 0x10, 0x00, 0x00, 0x00, 0x00,
                0xe3, 0x10, 0x10, 0x00, 0x00, 0x04,
                0x0d, 0x01,
                0x00, 0x00,
            };
            uint8_t code[16];
            memcpy(code, entry, 16);
            int64_t edisp = (int64_t)(slot - stub) >> 1;
            s390_wr32be(code + 2, (uint32_t)(int32_t)edisp);
            buf_put(&b, 48 + 16 * i, code, 16);
        }
        os[OS_PLT].gen = b;
    }
}

/* ---------- output byte order ---------- */

static void bs16(uint8_t *p) {
    uint8_t t = p[0]; p[0] = p[1]; p[1] = t;
}
static void bs32(uint8_t *p) {
    uint8_t a = p[0], b = p[1];
    p[0] = p[3]; p[1] = p[2]; p[2] = b; p[3] = a;
}
static void bs64(uint8_t *p) {
    for (int i = 0; i < 4; i++) {
        uint8_t t = p[i]; p[i] = p[7 - i]; p[7 - i] = t;
    }
}
static void bs_range(uint8_t *p, size_t n, size_t step) {
    for (size_t i = 0; i + step <= n; i += step) {
        if (step == 2) bs16(p + i);
        else if (step == 4) bs32(p + i);
        else bs64(p + i);
    }
}

static void s390_swap_syms(uint8_t *p, size_t size) {
    for (size_t k = 0; k + 24 <= size; k += 24) {
        bs32(p + k + 0);
        bs16(p + k + 6);
        bs64(p + k + 8);
        bs64(p + k + 16);
    }
}

static void s390_swap_relas(uint8_t *p, size_t size) {
    for (size_t k = 0; k + 24 <= size; k += 24) {
        bs64(p + k + 0);
        bs64(p + k + 8);
        bs64(p + k + 16);
    }
}

static void s390_swap_dynamic(uint8_t *p, size_t size) {
    for (size_t k = 0; k + 16 <= size; k += 16) {
        bs64(p + k + 0);
        bs64(p + k + 8);
    }
}

static uint16_t nat16(const uint8_t *p) {
    uint16_t v; memcpy(&v, p, 2); return v;
}
static uint32_t nat32(const uint8_t *p) {
    uint32_t v; memcpy(&v, p, 4); return v;
}

static void s390_swap_gnu_hash(uint8_t *p, size_t size) {
    if (size < 16) return;
    uint32_t bloom_size = nat32(p + 8);
    bs32(p + 0);
    bs32(p + 4);
    bs32(p + 8);
    bs32(p + 12);
    size_t off = 16;
    for (uint32_t k = 0; k < bloom_size && off + 8 <= size; k++, off += 8)
        bs64(p + off);
    for (; off + 4 <= size; off += 4) bs32(p + off);
}

static void s390_swap_verneed(uint8_t *p, size_t size) {
    size_t off = 0;
    while (off + 16 <= size) {
        uint16_t cnt = nat16(p + off + 2);
        uint32_t aux = nat32(p + off + 8);
        uint32_t next = nat32(p + off + 12);
        bs16(p + off);
        bs16(p + off + 2);
        bs32(p + off + 4);
        bs32(p + off + 8);
        bs32(p + off + 12);
        size_t aoff = off + aux;
        for (uint16_t k = 0; k < cnt && aoff + 16 <= size; k++) {
            uint32_t anext = nat32(p + aoff + 12);
            bs32(p + aoff);
            bs16(p + aoff + 4);
            bs16(p + aoff + 6);
            bs32(p + aoff + 8);
            bs32(p + aoff + 12);
            if (!anext) break;
            aoff += anext;
        }
        if (!next) break;
        off += next;
    }
}

static void s390_swap_verdef(uint8_t *p, size_t size) {
    size_t off = 0;
    while (off + 20 <= size) {
        uint16_t cnt = nat16(p + off + 6);
        uint32_t aux = nat32(p + off + 12);
        uint32_t next = nat32(p + off + 16);
        bs16(p + off + 0);
        bs16(p + off + 2);
        bs16(p + off + 4);
        bs16(p + off + 6);
        bs32(p + off + 8);
        bs32(p + off + 12);
        bs32(p + off + 16);
        size_t voff = off + aux;
        for (uint16_t k = 0; k < cnt && voff + 8 <= size; k++) {
            uint32_t vnext = nat32(p + voff + 4);
            bs32(p + voff + 0);
            bs32(p + voff + 4);
            if (!vnext) break;
            voff += vnext;
        }
        if (!next) break;
        off += next;
    }
}

void s390x_bswap_image(Link *l) {
    if (!l->outbuf) return;
    uint8_t *d = l->outbuf;

    bs16(d + 16);
    bs16(d + 18);
    bs32(d + 20);
    bs64(d + 24);
    bs64(d + 32);
    bs64(d + 40);
    bs32(d + 48);
    bs16(d + 52);
    bs16(d + 54);
    bs16(d + 56);
    bs16(d + 58);
    bs16(d + 60);
    bs16(d + 62);

    for (int i = 0; i < l->nphdr; i++) {
        uint8_t *p = d + sizeof(Elf64_Ehdr) + (size_t)i * sizeof(Elf64_Phdr);
        bs32(p + 0);
        bs32(p + 4);
        bs64(p + 8);
        bs64(p + 16);
        bs64(p + 24);
        bs64(p + 32);
        bs64(p + 40);
        bs64(p + 48);
    }
    for (uint64_t i = 0; i < l->shnum; i++) {
        uint8_t *s = d + l->shoff + i * sizeof(Elf64_Shdr);
        bs32(s + 0);
        bs32(s + 4);
        bs64(s + 8);
        bs64(s + 16);
        bs64(s + 24);
        bs64(s + 32);
        bs32(s + 40);
        bs32(s + 44);
        bs64(s + 48);
        bs64(s + 56);
    }

    OutSection *os = l->os;
    for (int id = 0; id < OS_COUNT; id++) {
        OutSection *o = &os[id];
        if (!o->present || o->size == 0) continue;
        uint8_t *p = d + o->offset;
        size_t n = o->size;
        switch (id) {
        case OS_SYMTAB:
        case OS_DYNSYM:
            s390_swap_syms(p, n);
            break;
        case OS_RELA_DYN:
        case OS_RELA_PLT:
            s390_swap_relas(p, n);
            break;
        case OS_DYNAMIC:
            s390_swap_dynamic(p, n);
            break;
        case OS_GOT:
        case OS_GOT_PLT:
            bs_range(p, n, 8);
            break;
        case OS_HASH:
            bs_range(p, n, 4);
            break;
        case OS_GNU_HASH:
            s390_swap_gnu_hash(p, n);
            break;
        case OS_GNU_VERSION:
            bs_range(p, n, 2);
            break;
        case OS_GNU_VERSION_D:
            s390_swap_verdef(p, n);
            break;
        case OS_GNU_VERSION_R:
            s390_swap_verneed(p, n);
            break;
        case OS_NOTE_BUILDID:
            for (size_t k = 0; k + 12 <= n;) {
                uint32_t namesz = nat32(p + k);
                uint32_t descsz = nat32(p + k + 4);
                bs32(p + k);
                bs32(p + k + 4);
                bs32(p + k + 8);
                k += 12 + ALIGN_UP(namesz, 4) + ALIGN_UP(descsz, 4);
            }
            break;
        default:
            break;
        }
    }
}
