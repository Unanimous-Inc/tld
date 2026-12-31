#include "tld.h"
#include <pthread.h>

/*
 * PowerPC64 (EM_PPC64, ELFv2 ABI) support for both big-endian (elf64ppc)
 * and little-endian (elf64lppc): relocation prescan and application,
 * TOC/GOT slots, PLT/GOT.PLT emission, and the byte-swap passes that let
 * big-endian objects flow through the shared little-endian pipeline.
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
} PpcRef;

static void ppc_get_symref(InputFile *f, uint32_t idx, PpcRef *sr) {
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

static uint64_t ppc_local_addr(InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->discarded)
        die("relocation against discarded section %s", isec->name);
    OutSection *os = &L->os[isec->outsec];
    return os->vaddr + isec->out_off + value;
}

static pthread_mutex_t ppc_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    DynReloc *arr;
    size_t n, cap;
} PpcDynList;

static void ppc_dyn_add(PpcDynList *ld, const DynReloc *d) {
    if (ld->n == ld->cap) {
        ld->cap = ld->cap ? ld->cap * 2 : 8;
        ld->arr = xrealloc(ld->arr, ld->cap * sizeof(DynReloc));
    }
    ld->arr[ld->n++] = *d;
}

static DynReloc *ppc_add_dynrel(Link *l, int is_plt) {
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

static void ppc_add_local_got_ref(Link *l, InputFile *f, uint32_t symidx, uint32_t slot) {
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

static void ppc_ensure_copy_reloc(Link *l, Symbol *gs) {
    if (gs->is_copy) return;
    gs->is_copy = 1;
    uint64_t align = gs->dso_size >= 16 ? 16 : (gs->dso_size >= 8 ? 8 : (gs->dso_size >= 4 ? 4 : 1));
    uint64_t off;
    bss_alloc_reserved(l, gs->dso_size ? gs->dso_size : 1, align, &off);
    gs->common_off = off;
    gs->state = 4;
    sym_ensure_dynsym(l, gs);
    DynReloc *d = ppc_add_dynrel(l, 0);
    d->type = R_PPC64_COPY;
    d->sym = gs;
    d->got_kind = 3;
    d->got_off = off;
}

static void ppc_need_plt(Link *l, Symbol *gs) {
    if (__atomic_load_n(&gs->plt_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&ppc_mu);
    if (gs->plt_idx < 0) {
        gs->needs_plt = 1;
        int pi = (int)l->nplt++;
        sym_ensure_dynsym(l, gs);
        DynReloc *d = ppc_add_dynrel(l, 1);
        d->type = R_PPC64_JMP_SLOT;
        d->sym = gs;
        d->got_kind = 2;
        d->got_off = 24 + 8 * (uint64_t)pi;
        d->is_rela_plt = 1;
        __atomic_store_n(&gs->plt_idx, pi, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&ppc_mu);
}

static int ppc_is_got_reloc(uint32_t t) {
    switch (t) {
    case R_PPC64_GOT16:
    case R_PPC64_GOT16_LO:
    case R_PPC64_GOT16_HI:
    case R_PPC64_GOT16_HA:
    case R_PPC64_GOT16_DS:
    case R_PPC64_GOT16_LO_DS:
        return 1;
    default:
        return 0;
    }
}

static void ppc_prescan_got(Link *l, InputFile *f, uint32_t symidx, PpcRef *sr, int dynamic) {
    if (sr->is_local) {
        int slot = __atomic_load_n(&f->local_got[symidx], __ATOMIC_ACQUIRE);
        if (slot >= 0) return;
        pthread_mutex_lock(&ppc_mu);
        slot = f->local_got[symidx];
        if (slot < 0) {
            slot = (int)l->ngot++;
            f->local_got[symidx] = slot;
            ppc_add_local_got_ref(l, f, symidx, (uint32_t)slot);
            if (dynamic && !sr->is_abs) {
                DynReloc *d = ppc_add_dynrel(l, 0);
                d->type = R_PPC64_RELATIVE;
                d->is_local = 1;
                d->local_isec = sr->isec;
                d->local_value = sr->value;
                d->got_kind = 1;
                d->got_off = 8 * (uint64_t)slot;
            }
        }
        pthread_mutex_unlock(&ppc_mu);
        return;
    }
    Symbol *gs = sr->gs;
    if (__atomic_load_n(&gs->got_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&ppc_mu);
    if (gs->got_idx < 0) {
        int got = (int)l->ngot++;
        gs->got_idx = got;
        if (gs->state == 2) {
            sym_ensure_dynsym(l, gs);
            DynReloc *d = ppc_add_dynrel(l, 0);
            d->type = R_PPC64_GLOB_DAT;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        } else if ((gs->state == 1 || gs->state == 3) && dynamic) {
            DynReloc *d = ppc_add_dynrel(l, 0);
            d->type = R_PPC64_RELATIVE;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        }
    }
    pthread_mutex_unlock(&ppc_mu);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} PpcTask;

static void ppc_prescan_task(void *arg, size_t idx) {
    PpcTask *t = &((PpcTask *)arg)[idx];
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
    PpcDynList ld = {0};

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_PPC64_NONE) continue;
        PpcRef sr;
        ppc_get_symref(f, symidx, &sr);

        if (ppc_is_got_reloc(type)) {
            ppc_prescan_got(l, f, symidx, &sr, dynamic);
            continue;
        }
        switch (type) {
        case R_PPC64_REL24:
        case R_PPC64_REL14:
        case R_PPC64_REL14_BRTAKEN:
        case R_PPC64_REL14_BRNTAKEN:
            if (!sr.is_local && !sr.is_zero && !sr.weak_undef &&
                sr.gs->state == 2 &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE))
                ppc_need_plt(l, sr.gs);
            break;
        case R_PPC64_ADDR64:
        case R_PPC64_UADDR64:
            if (dynamic) {
                if (sr.is_local) {
                    if (!sr.is_abs) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_PPC64_RELATIVE;
                        d.is_local = 1;
                        d.local_isec = sr.isec;
                        d.local_value = sr.value;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        ppc_dyn_add(&ld, &d);
                    }
                } else if (!sr.is_zero && !sr.weak_undef) {
                    Symbol *gs = sr.gs;
                    if (gs->state == 2) {
                        pthread_mutex_lock(&ppc_mu);
                        sym_ensure_dynsym(l, gs);
                        pthread_mutex_unlock(&ppc_mu);
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_PPC64_ADDR64;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        ppc_dyn_add(&ld, &d);
                    } else if (gs->state == 1 || gs->state == 3) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_PPC64_RELATIVE;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        ppc_dyn_add(&ld, &d);
                    }
                }
            } else if (!sr.is_local && !sr.is_zero && !sr.weak_undef) {
                Symbol *gs = sr.gs;
                if (gs->state == 2 && !gs->is_copy) {
                    pthread_mutex_lock(&ppc_mu);
                    ppc_ensure_copy_reloc(l, gs);
                    pthread_mutex_unlock(&ppc_mu);
                }
            }
            break;
        case R_PPC64_ADDR32:
            if (dynamic && !sr.is_local && !sr.is_zero && !sr.weak_undef) {
                Symbol *gs = sr.gs;
                if (gs->state == 2) {
                    pthread_mutex_lock(&ppc_mu);
                    sym_ensure_dynsym(l, gs);
                    pthread_mutex_unlock(&ppc_mu);
                    DynReloc d;
                    memset(&d, 0, sizeof(d));
                    d.type = R_PPC64_ADDR32;
                    d.sym = gs;
                    d.isec = target;
                    d.off = r->r_offset;
                    d.addend = (uint64_t)r->r_addend;
                    ppc_dyn_add(&ld, &d);
                }
            } else if (!dynamic && !sr.is_local && !sr.is_zero && !sr.weak_undef &&
                       sr.gs->state == 2 && !sr.gs->is_copy) {
                pthread_mutex_lock(&ppc_mu);
                ppc_ensure_copy_reloc(l, sr.gs);
                pthread_mutex_unlock(&ppc_mu);
            }
            break;
        default:
            break;
        }
    }
    if (ld.n) {
        pthread_mutex_lock(&ppc_mu);
        for (size_t i = 0; i < ld.n; i++) {
            DynReloc *d = ppc_add_dynrel(l, 0);
            *d = ld.arr[i];
        }
        pthread_mutex_unlock(&ppc_mu);
        free(ld.arr);
    }
}

void ppc64_prescan(Link *l) {
    size_t ntasks = 0, cap = 0;
    PpcTask *tasks = NULL;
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
                tasks = xrealloc(tasks, cap * sizeof(PpcTask));
            }
            tasks[ntasks++] = (PpcTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(ppc_prescan_task, tasks, ntasks);
    free(tasks);
    if (l->nplt && (l->opt.pie || l->opt.shared)) {
        DynReloc *d = ppc_add_dynrel(l, 0);
        d->type = R_PPC64_RELATIVE;
        d->got_kind = 2;
        d->got_off = 0;
    }
}

/* ---------- apply ---------- */

static uint32_t ppc_bswap32(uint32_t v) {
    return ((v & 0xffu) << 24) | ((v & 0xff00u) << 8) |
           ((v >> 8) & 0xff00u) | ((v >> 24) & 0xffu);
}

static uint64_t ppc_bswap64(uint64_t v) {
    return ((uint64_t)ppc_bswap32((uint32_t)v) << 32) |
           (uint64_t)ppc_bswap32((uint32_t)(v >> 32));
}

static uint32_t ppc_read_u32(Link *l, uint64_t vaddr) {
    uint64_t off = vaddr - l->base_addr;
    if (off + 4 > l->outbuf_size) die("internal: read past output");
    uint32_t v;
    memcpy(&v, l->outbuf + off, 4);
    return l->be ? ppc_bswap32(v) : v;
}

static void ppc_write_bytes(Link *l, uint64_t vaddr, const void *p, size_t n) {
    uint64_t off = vaddr - l->base_addr;
    if (off + n > l->outbuf_size) die("internal: write past output");
    memcpy(l->outbuf + off, p, n);
}

static void ppc_write_u32(Link *l, uint64_t vaddr, uint32_t v) {
    if (l->be) v = ppc_bswap32(v);
    ppc_write_bytes(l, vaddr, &v, 4);
}

static void ppc_write_u64(Link *l, uint64_t vaddr, uint64_t v) {
    if (l->be) v = ppc_bswap64(v);
    ppc_write_bytes(l, vaddr, &v, 8);
}

static void ppc_write_u16(Link *l, uint64_t vaddr, uint16_t v) {
    if (l->be) v = (uint16_t)((v >> 8) | (v << 8));
    ppc_write_bytes(l, vaddr, &v, 2);
}

/* On big-endian objects clang/gcc place half16 relocations at instruction
 * offset + 2 (the immediate halfword); LE uses the instruction offset. The
 * patch therefore targets the containing word for executable sections. */
static void ppc_patch_imm16(Link *l, uint64_t P, uint16_t imm, int is_exec) {
    if (is_exec) {
        uint64_t IP = P & ~3ULL;
        uint32_t insn = ppc_read_u32(l, IP);
        insn = (insn & 0xffff0000u) | imm;
        ppc_write_u32(l, IP, insn);
    } else {
        ppc_write_u16(l, P, imm);
    }
}

static void ppc_patch_lo16(Link *l, uint64_t P, uint64_t val, const char *name, int is_exec) {
    (void)name;
    ppc_patch_imm16(l, P, (uint16_t)(val & 0xffff), is_exec);
}

static void ppc_patch_hi16(Link *l, uint64_t P, uint64_t val, const char *name, int is_exec) {
    (void)name;
    ppc_patch_imm16(l, P, (uint16_t)((val >> 16) & 0xffff), is_exec);
}

static void ppc_patch_ha16(Link *l, uint64_t P, uint64_t val, const char *name, int is_exec) {
    (void)name;
    ppc_patch_imm16(l, P, (uint16_t)(((val + 0x8000) >> 16) & 0xffff), is_exec);
}

static void ppc_patch_ds16(Link *l, uint64_t P, uint64_t val, const char *name, int is_exec) {
    if (val & 3) die("PowerPC64 relocation %s: unaligned DS target 0x%llx",
                     name, (unsigned long long)val);
    ppc_patch_imm16(l, P, (uint16_t)(val & 0xfffc), is_exec);
}

static void ppc_patch_branch(Link *l, uint64_t P, int64_t delta, uint32_t mask,
                             int bits, const char *name) {
    if (delta & 3) die("PowerPC64 relocation %s: unaligned branch target", name);
    int64_t d = delta >> 2;
    int64_t lim = (int64_t)1 << (bits - 1);
    if (d < -lim || d > lim - 1)
        die("PowerPC64 relocation %s out of range (delta %lld)", name, (long long)delta);
    uint64_t IP = P & ~3ULL;
    uint32_t insn = ppc_read_u32(l, IP);
    insn = (insn & ~mask) | ((uint32_t)delta & mask);
    ppc_write_u32(l, IP, insn);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} PpcApplyTask;

static void ppc_apply_task(void *arg, size_t idx) {
    PpcApplyTask *t = &((PpcApplyTask *)arg)[idx];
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
    uint64_t toc = got_base;
    int is_exec = (tos->flags & SHF_EXECINSTR) != 0;

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_PPC64_NONE) continue;
        PpcRef sr;
        ppc_get_symref(f, symidx, &sr);
        if (type == R_PPC64_TLS || type == R_PPC64_TLSGD || type == R_PPC64_TLSLD ||
            type == R_PPC64_TOCSAVE)
            continue;

        uint64_t P = tos->vaddr + target->out_off + r->r_offset;
        int64_t A = r->r_addend;
        uint64_t S = 0;
        if (sr.is_local) {
            if (sr.is_abs) S = sr.value;
            else S = ppc_local_addr(sr.isec, sr.value);
        } else if (sr.is_zero || sr.weak_undef) {
            S = 0;
        } else {
            S = sr.gs->final_addr;
        }

        uint64_t G = 0;
        if (ppc_is_got_reloc(type)) {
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

        switch (type) {
        case R_PPC64_ADDR64:
        case R_PPC64_UADDR64:
        case R_PPC64_PLT64:
            ppc_write_u64(l, P, S + (uint64_t)A);
            break;
        case R_PPC64_ADDR32: {
            uint64_t v = S + (uint64_t)A;
            if (v > UINT32_MAX) die("%s: R_PPC64_ADDR32 overflow", f->path);
            ppc_write_u32(l, P, (uint32_t)v);
            break;
        }
        case R_PPC64_ADDR16:
        case R_PPC64_ADDR16_LO:
            ppc_patch_lo16(l, P, S + (uint64_t)A, "R_PPC64_ADDR16_LO", is_exec);
            break;
        case R_PPC64_ADDR16_HI:
            ppc_patch_hi16(l, P, S + (uint64_t)A, "R_PPC64_ADDR16_HI", is_exec);
            break;
        case R_PPC64_ADDR16_HA:
            ppc_patch_ha16(l, P, S + (uint64_t)A, "R_PPC64_ADDR16_HA", is_exec);
            break;
        case R_PPC64_ADDR16_HIGHER:
        case R_PPC64_ADDR16_HIGH:
            ppc_patch_lo16(l, P, (S + (uint64_t)A) >> 32, "R_PPC64_ADDR16_HIGHER", is_exec);
            break;
        case R_PPC64_ADDR16_HIGHERA:
        case R_PPC64_ADDR16_HIGHA:
            ppc_patch_lo16(l, P, ((S + (uint64_t)A) >> 32) + 0x8000,
                           "R_PPC64_ADDR16_HIGHERA", is_exec);
            break;
        case R_PPC64_ADDR16_HIGHEST:
            ppc_patch_lo16(l, P, (S + (uint64_t)A) >> 48, "R_PPC64_ADDR16_HIGHEST", is_exec);
            break;
        case R_PPC64_ADDR16_HIGHESTA:
            ppc_patch_lo16(l, P, ((S + (uint64_t)A) >> 48) + 0x8000,
                           "R_PPC64_ADDR16_HIGHESTA", is_exec);
            break;
        case R_PPC64_ADDR16_DS:
        case R_PPC64_ADDR16_LO_DS:
            ppc_patch_ds16(l, P, S + (uint64_t)A, "R_PPC64_ADDR16_LO_DS", is_exec);
            break;
        case R_PPC64_ADDR24: {
            uint64_t v = S + (uint64_t)A;
            if (v & 3) die("%s: R_PPC64_ADDR24 unaligned", f->path);
            uint32_t insn = ppc_read_u32(l, P);
            insn = (insn & ~0x03fffffcu) | ((uint32_t)v & 0x03fffffcu);
            ppc_write_u32(l, P, insn);
            break;
        }
        case R_PPC64_ADDR14:
        case R_PPC64_ADDR14_BRTAKEN:
        case R_PPC64_ADDR14_BRNTAKEN: {
            uint64_t v = S + (uint64_t)A;
            if (v & 3) die("%s: R_PPC64_ADDR14 unaligned", f->path);
            uint32_t insn = ppc_read_u32(l, P);
            insn = (insn & ~0x0000fffcu) | ((uint32_t)v & 0x0000fffcu);
            ppc_write_u32(l, P, insn);
            break;
        }
        case R_PPC64_REL24:
            ppc_patch_branch(l, P, (int64_t)((S + (uint64_t)A) - P),
                             0x03fffffcu, 26, "R_PPC64_REL24");
            break;
        case R_PPC64_REL14:
        case R_PPC64_REL14_BRTAKEN:
        case R_PPC64_REL14_BRNTAKEN:
            ppc_patch_branch(l, P, (int64_t)((S + (uint64_t)A) - P),
                             0x0000fffcu, 16, "R_PPC64_REL14");
            break;
        case R_PPC64_REL32:
        case R_PPC64_PLT32:
        case R_PPC64_PLTREL32: {
            int64_t v = (int64_t)((S + (uint64_t)A) - P);
            if (v < INT32_MIN || v > INT32_MAX)
                die("%s: R_PPC64_REL32 overflow", f->path);
            ppc_write_u32(l, P, (uint32_t)(int32_t)v);
            break;
        }
        case R_PPC64_REL64:
        case R_PPC64_PLTREL64:
            ppc_write_u64(l, P, S + (uint64_t)A - P);
            break;
        case R_PPC64_GOT16:
        case R_PPC64_GOT16_LO:
            ppc_patch_lo16(l, P, G + (uint64_t)A - toc, "R_PPC64_GOT16_LO", is_exec);
            break;
        case R_PPC64_GOT16_HI:
            ppc_patch_hi16(l, P, G + (uint64_t)A - toc, "R_PPC64_GOT16_HI", is_exec);
            break;
        case R_PPC64_GOT16_HA:
            ppc_patch_ha16(l, P, G + (uint64_t)A - toc, "R_PPC64_GOT16_HA", is_exec);
            break;
        case R_PPC64_GOT16_DS:
        case R_PPC64_GOT16_LO_DS:
            ppc_patch_ds16(l, P, G + (uint64_t)A - toc, "R_PPC64_GOT16_LO_DS", is_exec);
            break;
        case R_PPC64_TOC16:
        case R_PPC64_TOC16_LO:
            ppc_patch_lo16(l, P, S + (uint64_t)A - toc, "R_PPC64_TOC16_LO", is_exec);
            break;
        case R_PPC64_TOC16_HI:
            ppc_patch_hi16(l, P, S + (uint64_t)A - toc, "R_PPC64_TOC16_HI", is_exec);
            break;
        case R_PPC64_TOC16_HA:
            ppc_patch_ha16(l, P, S + (uint64_t)A - toc, "R_PPC64_TOC16_HA", is_exec);
            break;
        case R_PPC64_TOC16_DS:
        case R_PPC64_TOC16_LO_DS:
            ppc_patch_ds16(l, P, S + (uint64_t)A - toc, "R_PPC64_TOC16_LO_DS", is_exec);
            break;
        case R_PPC64_TOC:
            ppc_write_u64(l, P, toc + (uint64_t)A);
            break;
        case R_PPC64_PLT16_LO:
        case R_PPC64_PLT16_LO_DS:
            ppc_patch_lo16(l, P, S + (uint64_t)A, "R_PPC64_PLT16_LO", is_exec);
            break;
        case R_PPC64_PLT16_HI:
            ppc_patch_hi16(l, P, S + (uint64_t)A, "R_PPC64_PLT16_HI", is_exec);
            break;
        case R_PPC64_PLT16_HA:
            ppc_patch_ha16(l, P, S + (uint64_t)A, "R_PPC64_PLT16_HA", is_exec);
            break;
        case R_PPC64_REL16:
        case R_PPC64_REL16_LO:
            ppc_patch_lo16(l, P, S + (uint64_t)A - P, "R_PPC64_REL16_LO", is_exec);
            break;
        case R_PPC64_REL16_HI:
            ppc_patch_hi16(l, P, S + (uint64_t)A - P, "R_PPC64_REL16_HI", is_exec);
            break;
        case R_PPC64_REL16_HA:
            ppc_patch_ha16(l, P, S + (uint64_t)A - P, "R_PPC64_REL16_HA", is_exec);
            break;
        case R_PPC64_SECTOFF:
        case R_PPC64_SECTOFF_LO:
            ppc_patch_lo16(l, P, S + (uint64_t)A, "R_PPC64_SECTOFF_LO", is_exec);
            break;
        case R_PPC64_SECTOFF_HI:
            ppc_patch_hi16(l, P, S + (uint64_t)A, "R_PPC64_SECTOFF_HI", is_exec);
            break;
        case R_PPC64_SECTOFF_HA:
            ppc_patch_ha16(l, P, S + (uint64_t)A, "R_PPC64_SECTOFF_HA", is_exec);
            break;
        case R_PPC64_SECTOFF_DS:
        case R_PPC64_SECTOFF_LO_DS:
            ppc_patch_ds16(l, P, S + (uint64_t)A, "R_PPC64_SECTOFF_LO_DS", is_exec);
            break;
        default:
            die("%s: unsupported PowerPC64 relocation type %u against %s in %s",
                f->path, type,
                sr.gs ? sr.gs->name : (sr.is_local ? "(local)" : "?"),
                target->name);
        }
    }
}

void ppc64_apply(Link *l) {
    if (!l->outbuf) die("internal: outbuf not built");
    size_t ntasks = 0, cap = 0;
    PpcApplyTask *tasks = NULL;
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
                tasks = xrealloc(tasks, cap * sizeof(PpcApplyTask));
            }
            tasks[ntasks++] = (PpcApplyTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(ppc_apply_task, tasks, ntasks);
    free(tasks);
}

/* ---------- PLT / GOT.PLT emission ---------- */

static uint32_t ppc_enc_addis(uint32_t rt, uint32_t ra, uint32_t imm16) {
    return (15u << 26) | ((rt & 31) << 21) | ((ra & 31) << 16) | (imm16 & 0xffff);
}

static uint32_t ppc_enc_ld(uint32_t rt, uint32_t ra, uint32_t imm16) {
    return (58u << 26) | ((rt & 31) << 21) | ((ra & 31) << 16) | (imm16 & 0xfffc);
}

uint64_t ppc64_plt_entry_addr(Link *l, int plt_idx) {
    return l->os[OS_PLT].vaddr + 16 * (uint64_t)plt_idx;
}

void ppc64_dyn_prepare(Link *l) {
    OutSection *os = l->os;
    os[OS_PLT].size = l->nplt ? 16 * l->nplt : 0;
    os[OS_GOT_PLT].size = l->nplt ? (3 + l->nplt) * 8 : 0;
}

void ppc64_finalize_plt(Link *l) {
    OutSection *os = l->os;

    if (os[OS_GOT_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_GOT_PLT].size);
        uint64_t dyn_addr = os[OS_DYNAMIC].vaddr;
        buf_put(&b, 0, &dyn_addr, 8);
        os[OS_GOT_PLT].gen = b;
    }

    if (os[OS_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_PLT].size);
        uint64_t plt = os[OS_PLT].vaddr;
        uint64_t gotplt = os[OS_GOT_PLT].vaddr;
        uint64_t toc = os[OS_GOT].vaddr;
        for (size_t i = 0; i < l->nplt; i++) {
            uint64_t slot = gotplt + 24 + 8 * i;
            uint64_t delta = slot - toc;
            uint32_t code[4];
            code[0] = ppc_enc_addis(12, 2, (uint32_t)(((delta + 0x8000) >> 16) & 0xffff));
            code[1] = ppc_enc_ld(12, 12, (uint32_t)(delta & 0xfffc));
            code[2] = 0x7d8903a6u; /* mtctr r12 */
            code[3] = 0x4e800420u; /* bctr */
            buf_put(&b, 16 * i, code, sizeof(code));
        }
        (void)plt;
        os[OS_PLT].gen = b;
    }
}

/*
 * Big-endian input normalisation: byte-swap the ELF structural tables of a
 * big-endian EM_PPC64 object into host order in place, so the shared parser
 * and link pipeline read it as little-endian. Section payloads (code, data,
 * strings) stay in target byte order.
 */

static uint16_t raw_rd16(const uint8_t *p, int be) {
    if (be) return (uint16_t)((p[0] << 8) | p[1]);
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t raw_rd32(const uint8_t *p, int be) {
    if (be) return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                   ((uint32_t)p[2] << 8) | (uint32_t)p[3];
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t raw_rd64(const uint8_t *p, int be) {
    if (be) return ((uint64_t)raw_rd32(p, 1) << 32) | raw_rd32(p + 4, 1);
    return (uint64_t)raw_rd32(p, 0) | ((uint64_t)raw_rd32(p + 4, 0) << 32);
}

static void raw_wr16(uint8_t *p, uint16_t v, int be) {
    if (be) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
    else { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
}

static void raw_wr32(uint8_t *p, uint32_t v, int be) {
    if (be) {
        p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
        p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
    } else {
        p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
        p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
    }
}

static void raw_wr64(uint8_t *p, uint64_t v, int be) {
    if (be) {
        raw_wr32(p, (uint32_t)(v >> 32), 1);
        raw_wr32(p + 4, (uint32_t)v, 1);
    } else {
        raw_wr32(p, (uint32_t)v, 0);
        raw_wr32(p + 4, (uint32_t)(v >> 32), 0);
    }
}

static void raw_swap16(uint8_t *p) { raw_wr16(p, raw_rd16(p, 1), 0); }
static void raw_swap32(uint8_t *p) { raw_wr32(p, raw_rd32(p, 1), 0); }
static void raw_swap64(uint8_t *p) { raw_wr64(p, raw_rd64(p, 1), 0); }

static void be_swap_ehdr(uint8_t *p) {
    raw_swap16(p + 16); raw_swap16(p + 18); raw_swap32(p + 20);
    raw_swap64(p + 24); raw_swap64(p + 32); raw_swap64(p + 40);
    raw_swap32(p + 48);
    raw_swap16(p + 52); raw_swap16(p + 54); raw_swap16(p + 56);
    raw_swap16(p + 58); raw_swap16(p + 60); raw_swap16(p + 62);
}

static void be_swap_shdr(uint8_t *p) {
    raw_swap32(p); raw_swap32(p + 4);
    raw_swap64(p + 8); raw_swap64(p + 16); raw_swap64(p + 24); raw_swap64(p + 32);
    raw_swap32(p + 40); raw_swap32(p + 44);
    raw_swap64(p + 48); raw_swap64(p + 56);
}

static void be_swap_sym(uint8_t *p) {
    raw_swap32(p);
    raw_swap16(p + 6);
    raw_swap64(p + 8);
    raw_swap64(p + 16);
}

static void be_swap_rela(uint8_t *p) {
    raw_swap64(p); raw_swap64(p + 8); raw_swap64(p + 16);
}

void elf64_be_normalize(InputFile *f) {
    uint8_t *copy = xmalloc(f->size ? f->size : 1);
    memcpy(copy, f->data, f->size);
    f->data = copy;
    f->data_mmap = 0;
    uint8_t *d = copy;
    be_swap_ehdr(d);
    Elf64_Ehdr *eh = (Elf64_Ehdr *)d;
    if (eh->e_shoff == 0 || eh->e_shnum == 0) return;
    uint64_t shoff = eh->e_shoff;
    uint16_t shentsize = eh->e_shentsize ? eh->e_shentsize : 64;
    uint16_t shnum = eh->e_shnum;
    if (shoff + (uint64_t)shnum * shentsize > f->size)
        die("%s: truncated section headers", f->path);
    for (int i = 0; i < shnum; i++)
        be_swap_shdr(d + shoff + (uint64_t)i * shentsize);
    Elf64_Shdr *shdrs = (Elf64_Shdr *)(d + shoff);
    for (int i = 0; i < shnum; i++) {
        Elf64_Shdr *sh = &shdrs[i];
        if (sh->sh_type == SHT_NULL || sh->sh_size == 0) continue;
        if (sh->sh_offset + sh->sh_size > f->size) continue;
        uint8_t *p = d + sh->sh_offset;
        switch (sh->sh_type) {
        case SHT_SYMTAB:
        case SHT_DYNSYM: {
            uint64_t es = sh->sh_entsize ? sh->sh_entsize : 24;
            for (uint64_t off = 0; off + 24 <= sh->sh_size; off += es)
                be_swap_sym(p + off);
            break;
        }
        case SHT_RELA: {
            uint64_t es = sh->sh_entsize ? sh->sh_entsize : 24;
            for (uint64_t off = 0; off + 24 <= sh->sh_size; off += es)
                be_swap_rela(p + off);
            break;
        }
        case SHT_DYNAMIC: {
            uint64_t es = sh->sh_entsize ? sh->sh_entsize : 16;
            for (uint64_t off = 0; off + 16 <= sh->sh_size; off += es) {
                raw_swap64(p + off);
                raw_swap64(p + off + 8);
            }
            break;
        }
        case SHT_HASH:
            for (uint64_t off = 0; off + 4 <= sh->sh_size; off += 4)
                raw_swap32(p + off);
            break;
        case SHT_GNU_HASH: {
            if (sh->sh_size < 16) break;
            uint32_t nbuckets = raw_rd32(p, 1);
            uint32_t maskwords = raw_rd32(p + 8, 1);
            for (int k = 0; k < 4; k++) raw_swap32(p + 4 * k);
            uint64_t off = 16;
            for (uint32_t k = 0; k < maskwords && off + 8 <= sh->sh_size; k++, off += 8)
                raw_swap64(p + off);
            for (uint32_t k = 0; k < nbuckets && off + 4 <= sh->sh_size; k++, off += 4)
                raw_swap32(p + off);
            for (; off + 4 <= sh->sh_size; off += 4)
                raw_swap32(p + off);
            break;
        }
        case SHT_GNU_versym:
            for (uint64_t off = 0; off + 2 <= sh->sh_size; off += 2)
                raw_swap16(p + off);
            break;
        case SHT_GNU_verdef: {
            uint64_t off = 0;
            while (off + 20 <= sh->sh_size) {
                uint8_t *q = p + off;
                uint32_t cnt = raw_rd16(q + 6, 1);
                uint32_t aux = raw_rd32(q + 12, 1);
                uint32_t next = raw_rd32(q + 16, 1);
                raw_swap16(q); raw_swap16(q + 2); raw_swap16(q + 4); raw_swap16(q + 6);
                raw_swap32(q + 8); raw_swap32(q + 12); raw_swap32(q + 16);
                uint64_t aoff = off + aux;
                for (uint32_t k = 0; k < cnt && aoff + 8 <= sh->sh_size; k++) {
                    uint8_t *a = p + aoff;
                    uint32_t anext = raw_rd32(a + 4, 1);
                    raw_swap32(a); raw_swap32(a + 4);
                    if (!anext) break;
                    aoff += anext;
                }
                if (!next) break;
                off += next;
            }
            break;
        }
        case SHT_GROUP:
            for (uint64_t off = 0; off + 4 <= sh->sh_size; off += 4)
                raw_swap32(p + off);
            break;
        default:
            break;
        }
    }
}

void ppc64_normalize_be(InputFile *f) {
    elf64_be_normalize(f);
}

/*
 * Big-endian output fix-up: convert all machine-independent ELF structures
 * and generated tables in the output image from host order to big-endian.
 * Target code and data were written byte-ordered by the PPC64 backend.
 */

static void be_out_syms(uint8_t *p, uint64_t size) {
    for (uint64_t off = 0; off + 24 <= size; off += 24)
        be_swap_sym(p + off);
}

static void be_out_relas(uint8_t *p, uint64_t size) {
    for (uint64_t off = 0; off + 24 <= size; off += 24)
        be_swap_rela(p + off);
}

void elf64_be_endian_fixup(Link *l) {
    if (!l || !l->be || !l->outbuf) return;
    uint8_t *buf = l->outbuf;
    uint64_t fsz = l->outbuf_size;
    if (fsz >= sizeof(Elf64_Ehdr)) be_swap_ehdr(buf);
    uint64_t phoff = sizeof(Elf64_Ehdr);
    for (int i = 0; i < l->nphdr; i++) {
        uint64_t off = phoff + (uint64_t)i * sizeof(Elf64_Phdr);
        if (off + sizeof(Elf64_Phdr) > fsz) break;
        uint8_t *p = buf + off;
        raw_swap32(p); raw_swap32(p + 4);
        raw_swap64(p + 8); raw_swap64(p + 16); raw_swap64(p + 24);
        raw_swap64(p + 32); raw_swap64(p + 40); raw_swap64(p + 48);
    }
    if (l->shoff && l->shoff + l->shnum * sizeof(Elf64_Shdr) <= fsz) {
        for (uint64_t i = 0; i < l->shnum; i++)
            be_swap_shdr(buf + l->shoff + i * sizeof(Elf64_Shdr));
    }
    OutSection *os = l->os;
    for (int id = 0; id < OS_COUNT; id++) {
        OutSection *o = &os[id];
        if (!o->present || o->size == 0) continue;
        if (o->offset + o->size > fsz) continue;
        uint8_t *p = buf + o->offset;
        uint64_t sz = o->size;
        switch (id) {
        case OS_NOTE_BUILDID:
            if (sz >= 12) { raw_swap32(p); raw_swap32(p + 4); raw_swap32(p + 8); }
            break;
        case OS_HASH:
            for (uint64_t off = 0; off + 4 <= sz; off += 4) raw_swap32(p + off);
            break;
        case OS_GNU_HASH: {
            if (sz < 16) break;
            uint32_t nbuckets = raw_rd32(p, 0);
            uint32_t maskwords = raw_rd32(p + 8, 0);
            for (int k = 0; k < 4; k++) raw_swap32(p + 4 * k);
            uint64_t off = 16;
            for (uint32_t k = 0; k < maskwords && off + 8 <= sz; k++, off += 8)
                raw_swap64(p + off);
            for (uint32_t k = 0; k < nbuckets && off + 4 <= sz; k++, off += 4)
                raw_swap32(p + off);
            for (; off + 4 <= sz; off += 4) raw_swap32(p + off);
            break;
        }
        case OS_DYNSYM:
        case OS_SYMTAB:
            be_out_syms(p, sz);
            break;
        case OS_GNU_VERSION:
            for (uint64_t off = 0; off + 2 <= sz; off += 2) raw_swap16(p + off);
            break;
        case OS_GNU_VERSION_D: {
            uint64_t off = 0;
            while (off + 20 <= sz) {
                uint8_t *q = p + off;
                uint32_t cnt = raw_rd16(q + 6, 0);
                uint32_t aux = raw_rd32(q + 12, 0);
                uint32_t next = raw_rd32(q + 16, 0);
                raw_swap16(q); raw_swap16(q + 2); raw_swap16(q + 4); raw_swap16(q + 6);
                raw_swap32(q + 8); raw_swap32(q + 12); raw_swap32(q + 16);
                uint64_t aoff = off + aux;
                for (uint32_t k = 0; k < cnt && aoff + 8 <= sz; k++) {
                    uint8_t *a = p + aoff;
                    uint32_t anext = raw_rd32(a + 4, 0);
                    raw_swap32(a); raw_swap32(a + 4);
                    if (!anext) break;
                    aoff += anext;
                }
                if (!next) break;
                off += next;
            }
            break;
        }
        case OS_GNU_VERSION_R: {
            uint64_t off = 0;
            while (off + 16 <= sz) {
                uint8_t *q = p + off;
                uint32_t cnt = raw_rd16(q + 2, 0);
                uint32_t aux = raw_rd32(q + 8, 0);
                uint32_t next = raw_rd32(q + 12, 0);
                raw_swap16(q); raw_swap16(q + 2);
                raw_swap32(q + 4); raw_swap32(q + 8); raw_swap32(q + 12);
                uint64_t aoff = off + aux;
                for (uint32_t k = 0; k < cnt && aoff + 16 <= sz; k++) {
                    uint8_t *a = p + aoff;
                    uint32_t anext = raw_rd32(a + 12, 0);
                    raw_swap32(a);
                    raw_swap16(a + 4); raw_swap16(a + 6);
                    raw_swap32(a + 8); raw_swap32(a + 12);
                    if (!anext) break;
                    aoff += anext;
                }
                if (!next) break;
                off += next;
            }
            break;
        }
        case OS_RELA_DYN:
        case OS_RELA_PLT:
            be_out_relas(p, sz);
            break;
        case OS_DYNAMIC:
            for (uint64_t off = 0; off + 16 <= sz; off += 16) {
                raw_swap64(p + off);
                raw_swap64(p + off + 8);
            }
            break;
        case OS_GOT: {
            uint64_t slots = (uint64_t)l->ngot * 8;
            if (slots > sz) slots = sz;
            for (uint64_t off = 0; off + 8 <= slots; off += 8) raw_swap64(p + off);
            break;
        }
        case OS_GOT_PLT:
            for (uint64_t off = 0; off + 8 <= sz; off += 8) raw_swap64(p + off);
            break;
        case OS_PLT:
            for (uint64_t off = 0; off + 4 <= sz; off += 4) raw_swap32(p + off);
            break;
        default:
            break;
        }
    }
}

void ppc64_endian_fixup(Link *l) {
    if (!l || l->machine != EM_PPC64) return;
    elf64_be_endian_fixup(l);
}
