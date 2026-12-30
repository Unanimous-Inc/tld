#include "tld.h"
#include <pthread.h>

/*
 * LoongArch (EM_LOONGARCH, 64-bit little-endian) support: relocation prescan
 * and application, GOT slots, PLT/GOT.PLT emission. The relocation formulas
 * follow the LoongArch ELF psABI: pcalau12i reaches the rounded page of the
 * target, addi/ld/st add the low 12 bits, lu32i.d/lu52i.d add bits 51:32 and
 * 63:52 of the page delta.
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
} LaRef;

static void la_get_symref(InputFile *f, uint32_t idx, LaRef *sr) {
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

static uint64_t la_local_addr(InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->discarded)
        die("relocation against discarded section %s", isec->name);
    OutSection *os = &L->os[isec->outsec];
    return os->vaddr + isec->out_off + value;
}

static pthread_mutex_t la_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    DynReloc *arr;
    size_t n, cap;
} LaDynList;

static void la_dyn_add(LaDynList *ld, const DynReloc *d) {
    if (ld->n == ld->cap) {
        ld->cap = ld->cap ? ld->cap * 2 : 8;
        ld->arr = xrealloc(ld->arr, ld->cap * sizeof(DynReloc));
    }
    ld->arr[ld->n++] = *d;
}

static DynReloc *la_add_dynrel(Link *l, int is_plt) {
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

static void la_add_local_got_ref(Link *l, InputFile *f, uint32_t symidx, uint32_t slot) {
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

static void la_ensure_copy_reloc(Link *l, Symbol *gs) {
    if (gs->is_copy) return;
    gs->is_copy = 1;
    uint64_t align = gs->dso_size >= 16 ? 16 : (gs->dso_size >= 8 ? 8 : (gs->dso_size >= 4 ? 4 : 1));
    uint64_t off;
    bss_alloc_reserved(l, gs->dso_size ? gs->dso_size : 1, align, &off);
    gs->common_off = off;
    gs->state = 4;
    sym_ensure_dynsym(l, gs);
    DynReloc *d = la_add_dynrel(l, 0);
    d->type = R_LARCH_COPY;
    d->sym = gs;
    d->got_kind = 3;
    d->got_off = off;
}

static void la_need_plt(Link *l, Symbol *gs) {
    if (__atomic_load_n(&gs->plt_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&la_mu);
    if (gs->plt_idx < 0) {
        gs->needs_plt = 1;
        int pi = (int)l->nplt++;
        sym_ensure_dynsym(l, gs);
        DynReloc *d = la_add_dynrel(l, 1);
        d->type = R_LARCH_JUMP_SLOT;
        d->sym = gs;
        d->got_kind = 2;
        d->got_off = 16 + 8 * (uint64_t)pi;
        d->is_rela_plt = 1;
        __atomic_store_n(&gs->plt_idx, pi, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&la_mu);
}

static int la_is_got_reloc(uint32_t t) {
    return t == R_LARCH_GOT_PC_HI20 || t == R_LARCH_GOT_PC_LO12 ||
           t == R_LARCH_GOT64_PC_LO20 || t == R_LARCH_GOT64_PC_HI12 ||
           t == R_LARCH_GOT_HI20 || t == R_LARCH_GOT_LO12 ||
           t == R_LARCH_GOT64_LO20 || t == R_LARCH_GOT64_HI12;
}

static void la_prescan_got(Link *l, InputFile *f, uint32_t symidx, LaRef *sr, int dynamic) {
    if (sr->is_local) {
        int slot = __atomic_load_n(&f->local_got[symidx], __ATOMIC_ACQUIRE);
        if (slot >= 0) return;
        pthread_mutex_lock(&la_mu);
        slot = f->local_got[symidx];
        if (slot < 0) {
            slot = (int)l->ngot++;
            f->local_got[symidx] = slot;
            la_add_local_got_ref(l, f, symidx, (uint32_t)slot);
            if (dynamic && !sr->is_abs) {
                DynReloc *d = la_add_dynrel(l, 0);
                d->type = R_LARCH_RELATIVE;
                d->is_local = 1;
                d->local_isec = sr->isec;
                d->local_value = sr->value;
                d->got_kind = 1;
                d->got_off = 8 * (uint64_t)slot;
            }
        }
        pthread_mutex_unlock(&la_mu);
        return;
    }
    Symbol *gs = sr->gs;
    if (__atomic_load_n(&gs->got_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&la_mu);
    if (gs->got_idx < 0) {
        int got = (int)l->ngot++;
        gs->got_idx = got;
        if (gs->state == 2) {
            sym_ensure_dynsym(l, gs);
            DynReloc *d = la_add_dynrel(l, 0);
            d->type = R_LARCH_64;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        } else if ((gs->state == 1 || gs->state == 3) && dynamic) {
            DynReloc *d = la_add_dynrel(l, 0);
            d->type = R_LARCH_RELATIVE;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        }
    }
    pthread_mutex_unlock(&la_mu);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} LaTask;

static void la_add_data_dynrel(LaDynList *ld, uint32_t type, Symbol *sym, InputSection *target,
                              uint64_t off, int64_t addend, int is_local, InputSection *lisec,
                              uint64_t lvalue) {
    DynReloc d;
    memset(&d, 0, sizeof(d));
    d.type = type;
    d.sym = sym;
    d.isec = target;
    d.off = off;
    d.addend = (uint64_t)addend;
    d.is_local = is_local;
    d.local_isec = lisec;
    d.local_value = lvalue;
    la_dyn_add(ld, &d);
}

static void la_prescan_task(void *arg, size_t idx) {
    LaTask *t = &((LaTask *)arg)[idx];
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
    LaDynList ld = {0};

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_LARCH_NONE || type == R_LARCH_RELAX ||
            type == R_LARCH_MARK_LA || type == R_LARCH_MARK_PCREL ||
            type == R_LARCH_ALIGN)
            continue;
        LaRef sr;
        la_get_symref(f, symidx, &sr);

        if (la_is_got_reloc(type)) {
            la_prescan_got(l, f, symidx, &sr, dynamic);
            continue;
        }
        switch (type) {
        case R_LARCH_B16:
        case R_LARCH_B21:
        case R_LARCH_B26:
        case R_LARCH_CALL36:
            if (!sr.is_local && sr.gs->state == 2 &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE))
                la_need_plt(l, sr.gs);
            break;
        case R_LARCH_PCALA_HI20:
        case R_LARCH_PCALA_LO12:
            if (!sr.is_local && sr.gs->state == 2 &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE)) {
                if (sr.gs->type == STT_FUNC || sr.gs->type == STT_NOTYPE) {
                    la_need_plt(l, sr.gs);
                } else {
                    pthread_mutex_lock(&la_mu);
                    la_ensure_copy_reloc(l, sr.gs);
                    pthread_mutex_unlock(&la_mu);
                }
            }
            break;
        case R_LARCH_64:
            if (dynamic) {
                if (sr.is_local) {
                    if (!sr.is_abs)
                        la_add_data_dynrel(&ld, R_LARCH_RELATIVE, NULL, target, r->r_offset,
                                           r->r_addend, 1, sr.isec, sr.value);
                } else {
                    Symbol *gs = sr.gs;
                    if (gs->state == 2) {
                        pthread_mutex_lock(&la_mu);
                        sym_ensure_dynsym(l, gs);
                        pthread_mutex_unlock(&la_mu);
                        la_add_data_dynrel(&ld, R_LARCH_64, gs, target, r->r_offset,
                                           r->r_addend, 0, NULL, 0);
                    } else if (gs->state == 1 || gs->state == 3) {
                        la_add_data_dynrel(&ld, R_LARCH_RELATIVE, gs, target, r->r_offset,
                                           r->r_addend, 0, NULL, 0);
                    }
                }
            }
            break;
        case R_LARCH_32:
            if (dynamic) {
                if (sr.is_local) {
                    if (!sr.is_abs)
                        la_add_data_dynrel(&ld, R_LARCH_RELATIVE, NULL, target, r->r_offset,
                                           r->r_addend, 1, sr.isec, sr.value);
                } else {
                    Symbol *gs = sr.gs;
                    if (gs->state == 2) {
                        pthread_mutex_lock(&la_mu);
                        sym_ensure_dynsym(l, gs);
                        pthread_mutex_unlock(&la_mu);
                        la_add_data_dynrel(&ld, R_LARCH_32, gs, target, r->r_offset,
                                           r->r_addend, 0, NULL, 0);
                    } else if (gs->state == 1 || gs->state == 3) {
                        la_add_data_dynrel(&ld, R_LARCH_RELATIVE, gs, target, r->r_offset,
                                           r->r_addend, 0, NULL, 0);
                    }
                }
            }
            break;
        default:
            break;
        }
    }
    if (ld.n) {
        pthread_mutex_lock(&la_mu);
        for (size_t i = 0; i < ld.n; i++) {
            DynReloc *d = la_add_dynrel(l, 0);
            *d = ld.arr[i];
        }
        pthread_mutex_unlock(&la_mu);
        free(ld.arr);
    }
}

void loongarch_prescan(Link *l) {
    size_t ntasks = 0, cap = 0;
    LaTask *tasks = NULL;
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
                tasks = xrealloc(tasks, cap * sizeof(LaTask));
            }
            tasks[ntasks++] = (LaTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(la_prescan_task, tasks, ntasks);
    free(tasks);
}

/* ---------- apply ---------- */

static uint32_t la_read_u32(Link *l, uint64_t vaddr) {
    uint64_t off = vaddr - l->base_addr;
    if (off + 4 > l->outbuf_size) die("internal: read past output");
    uint32_t v;
    memcpy(&v, l->outbuf + off, 4);
    return v;
}

static void la_write_at(Link *l, uint64_t vaddr, const void *p, size_t n) {
    uint64_t off = vaddr - l->base_addr;
    if (off + n > l->outbuf_size) die("internal: write past output");
    memcpy(l->outbuf + off, p, n);
}

static void la_write_u32(Link *l, uint64_t vaddr, uint32_t v) { la_write_at(l, vaddr, &v, 4); }
static void la_write_u64(Link *l, uint64_t vaddr, uint64_t v) { la_write_at(l, vaddr, &v, 8); }

static uint32_t la_set_j20(uint32_t insn, uint32_t imm) {
    return (insn & 0xfe00001fu) | ((imm & 0xfffffu) << 5);
}

static uint32_t la_set_k12(uint32_t insn, uint32_t imm) {
    return (insn & 0xffc003ffu) | ((imm & 0xfffu) << 10);
}

static uint32_t la_set_k16(uint32_t insn, uint32_t imm) {
    return (insn & 0xfc0003ffu) | ((imm & 0xffffu) << 10);
}

static uint32_t la_set_d5k16(uint32_t insn, uint32_t imm) {
    uint32_t lo = imm & 0xffffu;
    uint32_t hi = (imm >> 16) & 0x1fu;
    return (insn & 0xfc0003e0u) | (lo << 10) | hi;
}

static uint32_t la_set_d10k16(uint32_t insn, uint32_t imm) {
    uint32_t lo = imm & 0xffffu;
    uint32_t hi = (imm >> 16) & 0x3ffu;
    return (insn & 0xfc000000u) | (lo << 10) | hi;
}

static int la_is_jirl(uint32_t insn) { return (insn & 0xfc000000u) == 0x4c000000u; }

static uint64_t la_page(uint64_t x) { return x & ~0xfffULL; }

/* psABI page delta for pcalau12i and the lu32i.d/lu52i.d follow-ups. */
static uint64_t la_page_delta(uint64_t dest, uint64_t pcal_pc) {
    uint64_t result = la_page(dest) - la_page(pcal_pc);
    if (dest & 0x800) result += 0x1000 - 0x100000000ULL;
    if (result & 0x80000000ULL) result += 0x100000000ULL;
    return result;
}

static uint32_t la_hi20_imm(uint64_t dest, uint64_t pcal_pc, const char *name) {
    int64_t d = (int64_t)(dest - la_page(pcal_pc));
    if (dest & 0x800) d += 0x800;
    int64_t pages = d >> 12;
    if (pages < -(1 << 19) || pages > (1 << 19) - 1)
        die("LoongArch relocation %s out of range (page delta %lld)", name, (long long)pages);
    return (uint32_t)pages & 0xfffffu;
}

static void la_check_align(InputFile *f, uint64_t val, const char *name) {
    if (val & 3) die("%s: LoongArch relocation %s: unaligned target 0x%llx",
                     f->path, name, (unsigned long long)val);
}

static uint64_t la_sign_extend(uint64_t val, int bits) {
    uint64_t m = 1ULL << (bits - 1);
    return (val ^ m) - m;
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} LaApplyTask;

static void la_apply_task(void *arg, size_t idx) {
    LaApplyTask *t = &((LaApplyTask *)arg)[idx];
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
        if (type == R_LARCH_NONE || type == R_LARCH_RELAX ||
            type == R_LARCH_MARK_LA || type == R_LARCH_MARK_PCREL)
            continue;
        if (type == R_LARCH_ALIGN) continue;
        LaRef sr;
        la_get_symref(f, symidx, &sr);

        uint64_t P = tos->vaddr + target->out_off + r->r_offset;
        int64_t A = r->r_addend;
        uint64_t SA = 0;
        if (sr.is_local) {
            if (sr.is_abs) SA = sr.value;
            else SA = la_local_addr(sr.isec, sr.value);
        } else if (sr.is_zero || sr.weak_undef) {
            SA = 0;
        } else {
            SA = sr.gs->final_addr;
        }
        SA += (uint64_t)A;

        uint64_t GA = 0;
        if (la_is_got_reloc(type)) {
            if (sr.is_local) {
                int slot = f->local_got[symidx];
                if (slot < 0) die("internal: got slot missing for %s", f->path);
                GA = got_base + 8 * (uint64_t)slot;
            } else if (sr.gs && sr.gs->got_idx >= 0) {
                GA = got_base + 8 * (uint64_t)sr.gs->got_idx;
            } else {
                GA = got_base;
            }
            GA += (uint64_t)A;
        }

        uint32_t insn = la_read_u32(l, P);
        switch (type) {
        case R_LARCH_32:
            la_write_u32(l, P, (uint32_t)SA);
            break;
        case R_LARCH_64:
            la_write_u64(l, P, SA);
            break;
        case R_LARCH_32_PCREL: {
            int64_t v = (int64_t)(SA - P);
            if (v < INT32_MIN || v > INT32_MAX)
                die("%s: R_LARCH_32_PCREL overflow", f->path);
            la_write_u32(l, P, (uint32_t)(int32_t)v);
            break;
        }
        case R_LARCH_64_PCREL:
            la_write_u64(l, P, SA - P);
            break;
        case R_LARCH_PCREL20_S2: {
            int64_t v = (int64_t)(SA - P);
            if (v < -(1 << 21) || v > (1 << 21) - 1)
                die("%s: R_LARCH_PCREL20_S2 out of range", f->path);
            la_check_align(f, (uint64_t)v, "R_LARCH_PCREL20_S2");
            la_write_u32(l, P, la_set_j20(insn, (uint32_t)(v >> 2)));
            break;
        }
        case R_LARCH_B16: {
            int64_t v = (int64_t)(SA - P);
            la_check_align(f, (uint64_t)v, "R_LARCH_B16");
            if (v < -(1 << 17) || v > (1 << 17) - 1)
                die("%s: R_LARCH_B16 out of range (delta %lld)", f->path, (long long)v);
            la_write_u32(l, P, la_set_k16(insn, (uint32_t)(v >> 2)));
            break;
        }
        case R_LARCH_B21: {
            int64_t v = (int64_t)(SA - P);
            la_check_align(f, (uint64_t)v, "R_LARCH_B21");
            if (v < -(1 << 22) || v > (1 << 22) - 1)
                die("%s: R_LARCH_B21 out of range (delta %lld)", f->path, (long long)v);
            la_write_u32(l, P, la_set_d5k16(insn, (uint32_t)(v >> 2)));
            break;
        }
        case R_LARCH_B26: {
            int64_t v = (int64_t)(SA - P);
            la_check_align(f, (uint64_t)v, "R_LARCH_B26");
            if (v < -(1 << 27) || v > (1 << 27) - 1)
                die("%s: R_LARCH_B26 out of range (delta %lld)", f->path, (long long)v);
            la_write_u32(l, P, la_set_d10k16(insn, (uint32_t)(v >> 2)));
            break;
        }
        case R_LARCH_CALL36: {
            uint64_t v = SA - P;
            la_check_align(f, v, "R_LARCH_CALL36");
            uint64_t adj = v + 0x20000;
            if ((uint64_t)la_sign_extend(adj, 38) != adj)
                die("%s: R_LARCH_CALL36 out of range", f->path);
            uint32_t hi20 = (uint32_t)((v + (1ULL << 17)) >> 18) & 0xfffffu;
            uint32_t lo16 = (uint32_t)(v >> 2) & 0xffffu;
            la_write_u32(l, P, la_set_j20(insn, hi20));
            la_write_u32(l, P + 4, la_set_k16(la_read_u32(l, P + 4), lo16));
            break;
        }
        case R_LARCH_ABS_HI20:
            la_write_u32(l, P, la_set_j20(insn, (uint32_t)(SA >> 12) & 0xfffffu));
            break;
        case R_LARCH_ABS_LO12:
            la_write_u32(l, P, la_set_k12(insn, (uint32_t)(SA & 0xfffu)));
            break;
        case R_LARCH_ABS64_LO20:
            la_write_u32(l, P, la_set_j20(insn, (uint32_t)(SA >> 32) & 0xfffffu));
            break;
        case R_LARCH_ABS64_HI12:
            la_write_u32(l, P, la_set_k12(insn, (uint32_t)(SA >> 52) & 0xfffu));
            break;
        case R_LARCH_PCALA_HI20: {
            uint32_t imm = la_hi20_imm(SA, P, "R_LARCH_PCALA_HI20");
            la_write_u32(l, P, la_set_j20(insn, imm));
            break;
        }
        case R_LARCH_PCALA_LO12:
            if (la_is_jirl(insn)) {
                la_check_align(f, SA, "R_LARCH_PCALA_LO12");
                int64_t sv = (int64_t)la_sign_extend(SA, 12);
                la_write_u32(l, P, la_set_k16(insn, (uint32_t)(sv >> 2)));
            } else {
                la_write_u32(l, P, la_set_k12(insn, (uint32_t)(SA & 0xfffu)));
            }
            break;
        case R_LARCH_PCALA64_LO20: {
            uint64_t d = la_page_delta(SA, P - 8);
            la_write_u32(l, P, la_set_j20(insn, (uint32_t)(d >> 32) & 0xfffffu));
            break;
        }
        case R_LARCH_PCALA64_HI12: {
            uint64_t d = la_page_delta(SA, P - 12);
            la_write_u32(l, P, la_set_k12(insn, (uint32_t)(d >> 52) & 0xfffu));
            break;
        }
        case R_LARCH_GOT_PC_HI20: {
            uint32_t imm = la_hi20_imm(GA, P, "R_LARCH_GOT_PC_HI20");
            la_write_u32(l, P, la_set_j20(insn, imm));
            break;
        }
        case R_LARCH_GOT_PC_LO12:
            la_write_u32(l, P, la_set_k12(insn, (uint32_t)(GA & 0xfffu)));
            break;
        case R_LARCH_GOT64_PC_LO20: {
            uint64_t d = la_page_delta(GA, P - 8);
            la_write_u32(l, P, la_set_j20(insn, (uint32_t)(d >> 32) & 0xfffffu));
            break;
        }
        case R_LARCH_GOT64_PC_HI12: {
            uint64_t d = la_page_delta(GA, P - 12);
            la_write_u32(l, P, la_set_k12(insn, (uint32_t)(d >> 52) & 0xfffu));
            break;
        }
        case R_LARCH_GOT_HI20:
            la_write_u32(l, P, la_set_j20(insn, (uint32_t)(GA >> 12) & 0xfffffu));
            break;
        case R_LARCH_GOT_LO12:
            la_write_u32(l, P, la_set_k12(insn, (uint32_t)(GA & 0xfffu)));
            break;
        case R_LARCH_GOT64_LO20:
            la_write_u32(l, P, la_set_j20(insn, (uint32_t)(GA >> 32) & 0xfffffu));
            break;
        case R_LARCH_GOT64_HI12:
            la_write_u32(l, P, la_set_k12(insn, (uint32_t)(GA >> 52) & 0xfffu));
            break;
        case R_LARCH_ADD8: {
            uint64_t off = P - l->base_addr;
            l->outbuf[off] = (uint8_t)(l->outbuf[off] + SA);
            break;
        }
        case R_LARCH_ADD16: {
            uint16_t cur;
            memcpy(&cur, l->outbuf + (P - l->base_addr), 2);
            cur = (uint16_t)(cur + SA);
            la_write_at(l, P, &cur, 2);
            break;
        }
        case R_LARCH_ADD32: {
            uint32_t cur = la_read_u32(l, P);
            la_write_u32(l, P, cur + (uint32_t)SA);
            break;
        }
        case R_LARCH_ADD64: {
            uint64_t cur;
            memcpy(&cur, l->outbuf + (P - l->base_addr), 8);
            la_write_u64(l, P, cur + SA);
            break;
        }
        case R_LARCH_SUB8: {
            uint64_t off = P - l->base_addr;
            l->outbuf[off] = (uint8_t)(l->outbuf[off] - SA);
            break;
        }
        case R_LARCH_SUB16: {
            uint16_t cur;
            memcpy(&cur, l->outbuf + (P - l->base_addr), 2);
            cur = (uint16_t)(cur - SA);
            la_write_at(l, P, &cur, 2);
            break;
        }
        case R_LARCH_SUB32: {
            uint32_t cur = la_read_u32(l, P);
            la_write_u32(l, P, cur - (uint32_t)SA);
            break;
        }
        case R_LARCH_SUB64: {
            uint64_t cur;
            memcpy(&cur, l->outbuf + (P - l->base_addr), 8);
            la_write_u64(l, P, cur - SA);
            break;
        }
        default:
            die("%s: unsupported LoongArch relocation type %u against %s in %s",
                f->path, type,
                sr.gs ? sr.gs->name : (sr.is_local ? "(local)" : "?"),
                target->name);
        }
    }
}

void loongarch_apply(Link *l) {
    if (!l->outbuf) die("internal: outbuf not built");
    size_t ntasks = 0, cap = 0;
    LaApplyTask *tasks = NULL;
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
                tasks = xrealloc(tasks, cap * sizeof(LaApplyTask));
            }
            tasks[ntasks++] = (LaApplyTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(la_apply_task, tasks, ntasks);
    free(tasks);
}

/* ---------- PLT / GOT.PLT emission ---------- */

enum {
    LA_SUB_D = 0x00118000u,
    LA_SRLI_D = 0x00450000u,
    LA_ADDI_D = 0x02c00000u,
    LA_ANDI = 0x03400000u,
    LA_LD_D = 0x28c00000u,
    LA_PCADDU12I = 0x1c000000u,
    LA_JIRL = 0x4c000000u
};

static uint32_t la_enc_2ri12(uint32_t op, uint32_t rd, uint32_t rj, uint32_t imm) {
    return op | ((imm & 0xfffu) << 10) | ((rj & 31u) << 5) | (rd & 31u);
}

static uint32_t la_enc_1ri21(uint32_t op, uint32_t rd, uint32_t imm20) {
    return op | ((imm20 & 0xfffffu) << 5) | (rd & 31u);
}

static uint32_t la_enc_jirl(uint32_t rd, uint32_t rj, uint32_t imm) {
    return LA_JIRL | ((imm & 0xffffu) << 10) | ((rj & 31u) << 5) | (rd & 31u);
}

static uint32_t la_enc_3r(uint32_t op, uint32_t rd, uint32_t rj, uint32_t rk) {
    return op | ((rk & 31u) << 10) | ((rj & 31u) << 5) | (rd & 31u);
}

static uint32_t la_hi20_of(int64_t v) { return (uint32_t)((v + 0x800) >> 12) & 0xfffffu; }
static uint32_t la_lo12_of(int64_t v) { return (uint32_t)v & 0xfffu; }

uint64_t loongarch_plt_entry_addr(Link *l, int plt_idx) {
    return l->os[OS_PLT].vaddr + 32 + 16 * (uint64_t)plt_idx;
}

uint32_t loongarch_relative_type(void) { return R_LARCH_RELATIVE; }

void loongarch_dyn_prepare(Link *l) {
    OutSection *os = l->os;
    os[OS_PLT].size = l->nplt ? 32 + 16 * l->nplt : 0;
    os[OS_GOT_PLT].size = l->nplt ? (2 + l->nplt) * 8 : 0;
}

void loongarch_finalize_plt(Link *l) {
    OutSection *os = l->os;

    if (os[OS_GOT_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_GOT_PLT].size);
        uint64_t plt0 = os[OS_PLT].vaddr;
        for (size_t i = 0; i < l->nplt; i++)
            buf_put(&b, 16 + 8 * i, &plt0, 8);
        os[OS_GOT_PLT].gen = b;
    }

    if (os[OS_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_PLT].size);
        uint64_t plt = os[OS_PLT].vaddr;
        uint64_t gotplt = os[OS_GOT_PLT].vaddr;
        int64_t hoff = (int64_t)(gotplt - plt);
        uint32_t hdr[8];
        hdr[0] = la_enc_1ri21(LA_PCADDU12I, 14 /* t2 */, la_hi20_of(hoff));
        hdr[1] = la_enc_3r(LA_SUB_D, 13 /* t1 */, 13, 15 /* t3 */);
        hdr[2] = la_enc_2ri12(LA_LD_D, 15 /* t3 */, 14, la_lo12_of(hoff));
        hdr[3] = la_enc_2ri12(LA_ADDI_D, 13 /* t1 */, 13, (uint32_t)(int32_t)(-32 - 12) & 0xfffu);
        hdr[4] = la_enc_2ri12(LA_ADDI_D, 12 /* t0 */, 14, la_lo12_of(hoff));
        hdr[5] = la_enc_2ri12(LA_SRLI_D, 13 /* t1 */, 13, 1);
        hdr[6] = la_enc_2ri12(LA_LD_D, 12 /* t0 */, 12, 8);
        hdr[7] = la_enc_jirl(0, 15 /* t3 */, 0);
        buf_put(&b, 0, hdr, sizeof(hdr));
        for (size_t i = 0; i < l->nplt; i++) {
            uint64_t stub = plt + 32 + 16 * i;
            uint64_t slot = gotplt + 16 + 8 * i;
            int64_t off = (int64_t)(slot - stub);
            uint32_t code[4];
            code[0] = la_enc_1ri21(LA_PCADDU12I, 15 /* t3 */, la_hi20_of(off));
            code[1] = la_enc_2ri12(LA_LD_D, 15 /* t3 */, 15, la_lo12_of(off));
            code[2] = la_enc_jirl(13 /* t1 */, 15 /* t3 */, 0);
            code[3] = la_enc_2ri12(LA_ANDI, 0, 0, 0);
            buf_put(&b, 32 + 16 * i, code, sizeof(code));
        }
        os[OS_PLT].gen = b;
    }
}
