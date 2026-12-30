#include "tld.h"
#include <pthread.h>

/*
 * SPARC64 (EM_SPARCV9) support: relocation prescan and application, GOT
 * slots, a 32-byte SPARC v9 PLT over the 128-byte reserved header, and
 * the big-endian byte-swap pipeline shared with PowerPC64.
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
} SparcRef;

static void sparc_get_symref(InputFile *f, uint32_t idx, SparcRef *sr) {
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

static uint64_t sparc_local_addr(InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->discarded)
        die("relocation against discarded section %s", isec->name);
    OutSection *os = &L->os[isec->outsec];
    return os->vaddr + isec->out_off + value;
}

static pthread_mutex_t sparc_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    DynReloc *arr;
    size_t n, cap;
} SparcDynList;

static void sparc_dyn_add(SparcDynList *ld, const DynReloc *d) {
    if (ld->n == ld->cap) {
        ld->cap = ld->cap ? ld->cap * 2 : 8;
        ld->arr = xrealloc(ld->arr, ld->cap * sizeof(DynReloc));
    }
    ld->arr[ld->n++] = *d;
}

static DynReloc *sparc_add_dynrel(Link *l, int is_plt) {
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

static void sparc_add_local_got_ref(Link *l, InputFile *f, uint32_t symidx, uint32_t slot) {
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

static void sparc_ensure_copy_reloc(Link *l, Symbol *gs) {
    if (gs->is_copy) return;
    gs->is_copy = 1;
    uint64_t align = gs->dso_size >= 16 ? 16 : (gs->dso_size >= 8 ? 8 : (gs->dso_size >= 4 ? 4 : 1));
    uint64_t off;
    bss_alloc_reserved(l, gs->dso_size ? gs->dso_size : 1, align, &off);
    gs->common_off = off;
    gs->state = 4;
    sym_ensure_dynsym(l, gs);
    DynReloc *d = sparc_add_dynrel(l, 0);
    d->type = R_SPARC_COPY;
    d->sym = gs;
    d->got_kind = 3;
    d->got_off = off;
}

static void sparc_need_plt(Link *l, Symbol *gs) {
    if (__atomic_load_n(&gs->plt_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&sparc_mu);
    if (gs->plt_idx < 0) {
        gs->needs_plt = 1;
        int pi = (int)l->nplt++;
        sym_ensure_dynsym(l, gs);
        DynReloc *d = sparc_add_dynrel(l, 1);
        d->type = R_SPARC_JMP_SLOT;
        d->sym = gs;
        d->got_kind = 2;
        d->got_off = 128 + 32 * (uint64_t)pi;
        d->is_rela_plt = 1;
        __atomic_store_n(&gs->plt_idx, pi, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&sparc_mu);
}

static int sparc_is_got_reloc(uint32_t t) {
    return t == R_SPARC_GOT10 || t == R_SPARC_GOT13 || t == R_SPARC_GOT22;
}

static int sparc_is_plt_reloc(uint32_t t) {
    switch (t) {
    case R_SPARC_WPLT30:
    case R_SPARC_PLT32:
    case R_SPARC_PLT64:
    case R_SPARC_HIPLT22:
    case R_SPARC_LOPLT10:
    case R_SPARC_PCPLT32:
    case R_SPARC_PCPLT22:
    case R_SPARC_PCPLT10:
        return 1;
    default:
        return 0;
    }
}

static void sparc_prescan_got(Link *l, InputFile *f, uint32_t symidx, SparcRef *sr, int dynamic) {
    if (sr->is_local) {
        int slot = __atomic_load_n(&f->local_got[symidx], __ATOMIC_ACQUIRE);
        if (slot >= 0) return;
        pthread_mutex_lock(&sparc_mu);
        slot = f->local_got[symidx];
        if (slot < 0) {
            slot = (int)l->ngot++;
            f->local_got[symidx] = slot;
            sparc_add_local_got_ref(l, f, symidx, (uint32_t)slot);
            if (dynamic && !sr->is_abs) {
                DynReloc *d = sparc_add_dynrel(l, 0);
                d->type = R_SPARC_RELATIVE;
                d->is_local = 1;
                d->local_isec = sr->isec;
                d->local_value = sr->value;
                d->got_kind = 1;
                d->got_off = 8 * (uint64_t)slot;
            }
        }
        pthread_mutex_unlock(&sparc_mu);
        return;
    }
    Symbol *gs = sr->gs;
    if (__atomic_load_n(&gs->got_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&sparc_mu);
    if (gs->got_idx < 0) {
        int got = (int)l->ngot++;
        gs->got_idx = got;
        if (gs->state == 2) {
            sym_ensure_dynsym(l, gs);
            DynReloc *d = sparc_add_dynrel(l, 0);
            d->type = R_SPARC_GLOB_DAT;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        } else if ((gs->state == 1 || gs->state == 3) && dynamic) {
            DynReloc *d = sparc_add_dynrel(l, 0);
            d->type = R_SPARC_RELATIVE;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        }
    }
    pthread_mutex_unlock(&sparc_mu);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} SparcTask;

static void sparc_prescan_task(void *arg, size_t idx) {
    SparcTask *t = &((SparcTask *)arg)[idx];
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
    SparcDynList ld = {0};

    for (size_t ri = 0; ri < n; ri++) {
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_SPARC_NONE) continue;
        SparcRef sr;
        sparc_get_symref(f, symidx, &sr);

        if (sparc_is_got_reloc(type)) {
            sparc_prescan_got(l, f, symidx, &sr, dynamic);
            continue;
        }
        if (sparc_is_plt_reloc(type)) {
            if (!sr.is_local && !sr.is_zero && !sr.weak_undef &&
                sr.gs->state == 2 && !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE))
                sparc_need_plt(l, sr.gs);
            continue;
        }
        switch (type) {
        case R_SPARC_64:
        case R_SPARC_UA64:
        case R_SPARC_32:
        case R_SPARC_UA32: {
            int is64 = (type == R_SPARC_64 || type == R_SPARC_UA64);
            uint32_t dt = is64 ? R_SPARC_64 : R_SPARC_32;
            if (dynamic) {
                if (sr.is_local) {
                    if (!sr.is_abs) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_SPARC_RELATIVE;
                        d.is_local = 1;
                        d.local_isec = sr.isec;
                        d.local_value = sr.value;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        sparc_dyn_add(&ld, &d);
                    }
                } else if (!sr.is_zero && !sr.weak_undef) {
                    Symbol *gs = sr.gs;
                    if (gs->state == 2) {
                        pthread_mutex_lock(&sparc_mu);
                        sym_ensure_dynsym(l, gs);
                        pthread_mutex_unlock(&sparc_mu);
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = dt;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        sparc_dyn_add(&ld, &d);
                    } else if (gs->state == 1 || gs->state == 3) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_SPARC_RELATIVE;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        sparc_dyn_add(&ld, &d);
                    }
                }
            } else if (!sr.is_local && !sr.is_zero && !sr.weak_undef) {
                Symbol *gs = sr.gs;
                if (gs->state == 2 && !gs->is_copy) {
                    pthread_mutex_lock(&sparc_mu);
                    sparc_ensure_copy_reloc(l, gs);
                    pthread_mutex_unlock(&sparc_mu);
                }
            }
            break;
        }
        default:
            break;
        }
    }
    if (ld.n) {
        pthread_mutex_lock(&sparc_mu);
        for (size_t i = 0; i < ld.n; i++) {
            DynReloc *d = sparc_add_dynrel(l, 0);
            *d = ld.arr[i];
        }
        pthread_mutex_unlock(&sparc_mu);
        free(ld.arr);
    }
}

static void sparc_prescan_copies(Link *l) {
    if (l->opt.pie || l->opt.shared) return;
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
            const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
            size_t n = rsh->sh_size / sizeof(Elf64_Rela);
            for (size_t ri = 0; ri < n; ri++) {
                uint32_t type = ELF64_R_TYPE(rels[ri].r_info);
                if (type != R_SPARC_64 && type != R_SPARC_UA64 &&
                    type != R_SPARC_32 && type != R_SPARC_UA32)
                    continue;
                SparcRef sr;
                sparc_get_symref(f, ELF64_R_SYM(rels[ri].r_info), &sr);
                if (sr.is_local || sr.is_zero || sr.weak_undef) continue;
                if (sr.gs->state == 2 && !sr.gs->is_copy)
                    sparc_ensure_copy_reloc(l, sr.gs);
            }
        }
    }
}

void sparc64_prescan(Link *l) {
    /* Slot 0 of the GOT holds the address of .dynamic in the SPARC v9 ABI. */
    l->ngot = 1;
    sparc_prescan_copies(l);
    size_t ntasks = 0, cap = 0;
    SparcTask *tasks = NULL;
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
                tasks = xrealloc(tasks, cap * sizeof(SparcTask));
            }
            tasks[ntasks++] = (SparcTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(sparc_prescan_task, tasks, ntasks);
    free(tasks);
}

/* ---------- apply ---------- */

static uint32_t sp_read_u32(Link *l, uint64_t vaddr) {
    uint64_t off = vaddr - l->base_addr;
    if (off + 4 > l->outbuf_size) die("internal: read past output");
    const uint8_t *p = l->outbuf + off;
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void sp_write_bytes(Link *l, uint64_t vaddr, const void *p, size_t n) {
    uint64_t off = vaddr - l->base_addr;
    if (off + n > l->outbuf_size) die("internal: write past output");
    memcpy(l->outbuf + off, p, n);
}

static void sp_write_u8(Link *l, uint64_t vaddr, uint8_t v) {
    sp_write_bytes(l, vaddr, &v, 1);
}

static void sp_write_u16(Link *l, uint64_t vaddr, uint16_t v) {
    uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };
    sp_write_bytes(l, vaddr, b, 2);
}

static void sp_write_u32(Link *l, uint64_t vaddr, uint32_t v) {
    uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16),
                     (uint8_t)(v >> 8), (uint8_t)v };
    sp_write_bytes(l, vaddr, b, 4);
}

static void sp_write_u64(Link *l, uint64_t vaddr, uint64_t v) {
    sp_write_u32(l, vaddr, (uint32_t)(v >> 32));
    sp_write_u32(l, vaddr + 4, (uint32_t)v);
}

static void sp_patch_field(Link *l, uint64_t P, uint32_t mask, uint32_t bits) {
    uint32_t insn = sp_read_u32(l, P);
    insn = (insn & ~mask) | (bits & mask);
    sp_write_u32(l, P, insn);
}

static void sp_patch_wdisp30(Link *l, uint64_t P, int64_t delta, const char *name) {
    if (delta < INT32_MIN || delta > INT32_MAX - 3)
        die("SPARC64 relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t insn = sp_read_u32(l, P);
    insn = (insn & 0xc0000000u) | (((uint32_t)(delta >> 2)) & 0x3fffffffu);
    sp_write_u32(l, P, insn);
}

static void sp_patch_wdisp22(Link *l, uint64_t P, int64_t delta, const char *name) {
    if (delta < -(1LL << 23) || delta > (1LL << 23) - 4)
        die("SPARC64 relocation %s out of range (delta %lld)", name, (long long)delta);
    sp_patch_field(l, P, 0x003fffffu, (uint32_t)((delta >> 2) & 0x003fffff));
}

static void sp_patch_wdisp19(Link *l, uint64_t P, int64_t delta, const char *name) {
    if (delta < -(1LL << 20) || delta > (1LL << 20) - 4)
        die("SPARC64 relocation %s out of range (delta %lld)", name, (long long)delta);
    sp_patch_field(l, P, 0x0007ffffu, (uint32_t)((delta >> 2) & 0x0007ffff));
}

static void sp_patch_wdisp16(Link *l, uint64_t P, int64_t delta, const char *name) {
    if (delta < -0x40000 || delta > 0x3ffff)
        die("SPARC64 relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t bits = (uint32_t)((((delta >> 2) & 0xc000) << 6) |
                               ((delta >> 2) & 0x3fff));
    sp_patch_field(l, P, 0x00303fffu, bits);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} SparcApplyTask;

static void sparc_apply_task(void *arg, size_t idx) {
    SparcApplyTask *t = &((SparcApplyTask *)arg)[idx];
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
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_SPARC_NONE) continue;
        SparcRef sr;
        sparc_get_symref(f, symidx, &sr);

        uint64_t P = tos->vaddr + target->out_off + r->r_offset;
        int64_t A = r->r_addend;
        uint64_t S = 0;
        if (sr.is_local) {
            if (sr.is_abs) S = sr.value;
            else S = sparc_local_addr(sr.isec, sr.value);
        } else if (sr.is_zero || sr.weak_undef) {
            S = 0;
        } else {
            S = sr.gs->final_addr;
        }

        uint64_t G = 0;
        if (sparc_is_got_reloc(type)) {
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

        uint64_t T = S;
        if (sparc_is_plt_reloc(type) && !sr.is_local && !sr.is_zero &&
            !sr.weak_undef && sr.gs && sr.gs->plt_idx >= 0)
            T = sparc64_plt_entry_addr(l, sr.gs->plt_idx);

        switch (type) {
        case R_SPARC_8:
            sp_write_u8(l, P, (uint8_t)(S + (uint64_t)A));
            break;
        case R_SPARC_16:
        case R_SPARC_UA16:
            sp_write_u16(l, P, (uint16_t)(S + (uint64_t)A));
            break;
        case R_SPARC_32:
        case R_SPARC_UA32:
            sp_write_u32(l, P, (uint32_t)(S + (uint64_t)A));
            break;
        case R_SPARC_64:
        case R_SPARC_UA64:
            sp_write_u64(l, P, S + (uint64_t)A);
            break;
        case R_SPARC_DISP8: {
            int64_t v = (int64_t)(S + (uint64_t)A) - (int64_t)P;
            if (v < INT8_MIN || v > INT8_MAX)
                die("%s: R_SPARC_DISP8 overflow", f->path);
            sp_write_u8(l, P, (uint8_t)v);
            break;
        }
        case R_SPARC_DISP16: {
            int64_t v = (int64_t)(S + (uint64_t)A) - (int64_t)P;
            if (v < INT16_MIN || v > INT16_MAX)
                die("%s: R_SPARC_DISP16 overflow", f->path);
            sp_write_u16(l, P, (uint16_t)v);
            break;
        }
        case R_SPARC_DISP32: {
            int64_t v = (int64_t)(S + (uint64_t)A) - (int64_t)P;
            if (v < INT32_MIN || v > INT32_MAX)
                die("%s: R_SPARC_DISP32 overflow", f->path);
            sp_write_u32(l, P, (uint32_t)(int32_t)v);
            break;
        }
        case R_SPARC_DISP64:
            sp_write_u64(l, P, S + (uint64_t)A - P);
            break;
        case R_SPARC_WDISP30:
            sp_patch_wdisp30(l, P, (int64_t)(S + (uint64_t)A) - (int64_t)P,
                             "R_SPARC_WDISP30");
            break;
        case R_SPARC_WPLT30:
            sp_patch_wdisp30(l, P, (int64_t)(T + (uint64_t)A) - (int64_t)P,
                             "R_SPARC_WPLT30");
            break;
        case R_SPARC_WDISP22:
            sp_patch_wdisp22(l, P, (int64_t)(S + (uint64_t)A) - (int64_t)P,
                             "R_SPARC_WDISP22");
            break;
        case R_SPARC_WDISP19:
            sp_patch_wdisp19(l, P, (int64_t)(S + (uint64_t)A) - (int64_t)P,
                             "R_SPARC_WDISP19");
            break;
        case R_SPARC_WDISP16:
            sp_patch_wdisp16(l, P, (int64_t)(S + (uint64_t)A) - (int64_t)P,
                             "R_SPARC_WDISP16");
            break;
        case R_SPARC_HI22:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)(((S + (uint64_t)A) >> 10) & 0x3fffff));
            break;
        case R_SPARC_LO10:
            sp_patch_field(l, P, 0x000003ffu,
                           (uint32_t)((S + (uint64_t)A) & 0x3ff));
            break;
        case R_SPARC_22:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)((S + (uint64_t)A) & 0x3fffff));
            break;
        case R_SPARC_13:
            sp_patch_field(l, P, 0x00001fffu,
                           (uint32_t)((S + (uint64_t)A) & 0x1fff));
            break;
        case R_SPARC_10:
            sp_patch_field(l, P, 0x000003ffu,
                           (uint32_t)((S + (uint64_t)A) & 0x3ff));
            break;
        case R_SPARC_11:
            sp_patch_field(l, P, 0x000007ffu,
                           (uint32_t)((S + (uint64_t)A) & 0x7ff));
            break;
        case R_SPARC_7:
            sp_patch_field(l, P, 0x0000007fu,
                           (uint32_t)((S + (uint64_t)A) & 0x7f));
            break;
        case R_SPARC_5:
            sp_patch_field(l, P, 0x0000001fu,
                           (uint32_t)((S + (uint64_t)A) & 0x1f));
            break;
        case R_SPARC_6:
            sp_patch_field(l, P, 0x0000003fu,
                           (uint32_t)((S + (uint64_t)A) & 0x3f));
            break;
        case R_SPARC_GOT22:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)(((G + (uint64_t)A) >> 10) & 0x3fffff));
            break;
        case R_SPARC_GOT13:
            sp_patch_field(l, P, 0x00001fffu,
                           (uint32_t)((G + (uint64_t)A) & 0x1fff));
            break;
        case R_SPARC_GOT10:
            sp_patch_field(l, P, 0x000003ffu,
                           (uint32_t)((G + (uint64_t)A) & 0x3ff));
            break;
        case R_SPARC_PC22:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)((((S + (uint64_t)A) - P) >> 10) & 0x3fffff));
            break;
        case R_SPARC_PC10:
            sp_patch_field(l, P, 0x000003ffu,
                           (uint32_t)(((S + (uint64_t)A) - P) & 0x3ff));
            break;
        case R_SPARC_PLT32:
            sp_write_u32(l, P, (uint32_t)(T + (uint64_t)A));
            break;
        case R_SPARC_PLT64:
            sp_write_u64(l, P, T + (uint64_t)A);
            break;
        case R_SPARC_HIPLT22:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)(((T + (uint64_t)A) >> 10) & 0x3fffff));
            break;
        case R_SPARC_LOPLT10:
            sp_patch_field(l, P, 0x000003ffu,
                           (uint32_t)((T + (uint64_t)A) & 0x3ff));
            break;
        case R_SPARC_PCPLT32:
            sp_write_u32(l, P, (uint32_t)(T + (uint64_t)A - P));
            break;
        case R_SPARC_PCPLT22:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)(((T + (uint64_t)A - P) >> 10) & 0x3fffff));
            break;
        case R_SPARC_PCPLT10:
            sp_patch_field(l, P, 0x000003ffu,
                           (uint32_t)((T + (uint64_t)A - P) & 0x3ff));
            break;
        case R_SPARC_HH22:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)(((S + (uint64_t)A) >> 42) & 0x3fffff));
            break;
        case R_SPARC_HM10:
            sp_patch_field(l, P, 0x000003ffu,
                           (uint32_t)(((S + (uint64_t)A) >> 32) & 0x3ff));
            break;
        case R_SPARC_LM22:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)(((S + (uint64_t)A) >> 10) & 0x3fffff));
            break;
        case R_SPARC_PC_HH22:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)((((S + (uint64_t)A) - P) >> 42) & 0x3fffff));
            break;
        case R_SPARC_PC_HM10:
            sp_patch_field(l, P, 0x000003ffu,
                           (uint32_t)((((S + (uint64_t)A) - P) >> 32) & 0x3ff));
            break;
        case R_SPARC_PC_LM22:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)((((S + (uint64_t)A) - P) >> 10) & 0x3fffff));
            break;
        case R_SPARC_H44:
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)(((S + (uint64_t)A) >> 22) & 0x3fffff));
            break;
        case R_SPARC_M44:
            sp_patch_field(l, P, 0x000003ffu,
                           (uint32_t)(((S + (uint64_t)A) >> 12) & 0x3ff));
            break;
        case R_SPARC_L44:
            sp_patch_field(l, P, 0x00000fffu,
                           (uint32_t)((S + (uint64_t)A) & 0xfff));
            break;
        case R_SPARC_HIX22: {
            uint64_t v = S + (uint64_t)A;
            sp_patch_field(l, P, 0x003fffffu,
                           (uint32_t)(((~v) >> 10) & 0x3fffff));
            break;
        }
        case R_SPARC_LOX10: {
            uint64_t v = S + (uint64_t)A;
            sp_patch_field(l, P, 0x00001fffu,
                           (uint32_t)((v & 0x3ff) | 0x1c00));
            break;
        }
        case R_SPARC_OLO10: {
            uint64_t data = (r->r_info >> 32) & 0xffffff;
            uint64_t reloc = ((S + (uint64_t)A) & 0x3ff) + data;
            sp_patch_field(l, P, 0x00001fffu, (uint32_t)reloc);
            break;
        }
        case R_SPARC_REGISTER:
            break;
        default:
            die("%s: unsupported SPARC64 relocation type %u against %s in %s",
                f->path, type,
                sr.gs ? sr.gs->name : (sr.is_local ? "(local)" : "?"),
                target->name);
        }
    }
}

void sparc64_apply(Link *l) {
    if (!l->outbuf) die("internal: outbuf not built");
    size_t ntasks = 0, cap = 0;
    SparcApplyTask *tasks = NULL;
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
                tasks = xrealloc(tasks, cap * sizeof(SparcApplyTask));
            }
            tasks[ntasks++] = (SparcApplyTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(sparc_apply_task, tasks, ntasks);
    free(tasks);
}

/* ---------- PLT / GOT emission ---------- */

uint64_t sparc64_plt_entry_addr(Link *l, int plt_idx) {
    return l->os[OS_PLT].vaddr + 128 + 32 * (uint64_t)plt_idx;
}

void sparc64_dyn_prepare(Link *l) {
    OutSection *os = l->os;
    os[OS_PLT].size = l->nplt ? 128 + 32 * (uint64_t)l->nplt : 0;
    os[OS_GOT_PLT].size = 0;
}

void sparc64_finalize_plt(Link *l) {
    OutSection *os = l->os;

    if (os[OS_GOT].size && os[OS_GOT].gen.p && os[OS_GOT].gen.len >= 8) {
        uint64_t dyn_addr = l->has_dynamic ? os[OS_DYNAMIC].vaddr : 0;
        buf_put(&os[OS_GOT].gen, 0, &dyn_addr, 8);
    }

    if (os[OS_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_PLT].size);
        for (size_t i = 0; i < l->nplt; i++) {
            uint64_t off = 128 + 32 * (uint64_t)i;
            uint32_t word0 = 0x03000000u | (uint32_t)off;
            int64_t delta = ((int64_t)28 - (int64_t)off) / 4;
            uint32_t word1 = 0x30680000u | ((uint32_t)delta & 0x7ffffu);
            uint32_t code[8];
            code[0] = word0;
            code[1] = word1;
            for (int k = 2; k < 8; k++) code[k] = 0x01000000u; /* nop */
            buf_put(&b, off, code, sizeof(code));
        }
        os[OS_PLT].gen = b;
    }
}
