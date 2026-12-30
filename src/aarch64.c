#include "tld.h"
#include <pthread.h>

/*
 * AArch64 (EM_AARCH64, little-endian) support: relocation prescan and
 * application, GOT slots, PLT/GOT.PLT emission. Everything architecture
 * specific lives here; the shared pipeline dispatches on L->machine.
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
} A64Ref;

static void a64_get_symref(InputFile *f, uint32_t idx, A64Ref *sr) {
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

static uint64_t a64_local_addr(InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->discarded)
        die("relocation against discarded section %s", isec->name);
    return isec_addr(L, isec, value);
}

static pthread_mutex_t a64_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    DynReloc *arr;
    size_t n, cap;
} A64DynList;

static void a64_dyn_add(A64DynList *ld, const DynReloc *d) {
    if (ld->n == ld->cap) {
        ld->cap = ld->cap ? ld->cap * 2 : 8;
        ld->arr = xrealloc(ld->arr, ld->cap * sizeof(DynReloc));
    }
    ld->arr[ld->n++] = *d;
}

static DynReloc *a64_add_dynrel(Link *l, int is_plt) {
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

static void a64_add_local_got_ref(Link *l, InputFile *f, uint32_t symidx, uint32_t slot) {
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

static void a64_ensure_copy_reloc(Link *l, Symbol *gs) {
    if (gs->is_copy) return;
    gs->is_copy = 1;
    uint64_t align = gs->dso_size >= 16 ? 16 : (gs->dso_size >= 8 ? 8 : (gs->dso_size >= 4 ? 4 : 1));
    uint64_t off;
    bss_alloc_reserved(l, gs->dso_size ? gs->dso_size : 1, align, &off);
    gs->common_off = off;
    gs->state = 4;
    sym_ensure_dynsym(l, gs);
    DynReloc *d = a64_add_dynrel(l, 0);
    d->type = R_AARCH64_COPY;
    d->sym = gs;
    d->got_kind = 3;
    d->got_off = off;
}

static void a64_need_plt(Link *l, Symbol *gs) {
    if (__atomic_load_n(&gs->plt_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&a64_mu);
    if (gs->plt_idx < 0) {
        gs->needs_plt = 1;
        int pi = (int)l->nplt++;
        sym_ensure_dynsym(l, gs);
        DynReloc *d = a64_add_dynrel(l, 1);
        d->type = R_AARCH64_JUMP_SLOT;
        d->sym = gs;
        d->got_kind = 2;
        d->got_off = 24 + 8 * (uint64_t)pi;
        d->is_rela_plt = 1;
        __atomic_store_n(&gs->plt_idx, pi, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&a64_mu);
}

static int a64_is_got_reloc(uint32_t t) {
    return t == R_AARCH64_ADR_GOT_PAGE || t == R_AARCH64_LD64_GOT_LO12_NC ||
           t == R_AARCH64_LD64_GOTPAGE_LO15 || t == R_AARCH64_LD64_GOTOFF_LO15 ||
           t == R_AARCH64_GOT_LD_PREL19 || t == R_AARCH64_GOTREL64 ||
           t == R_AARCH64_GOTREL32;
}

static void a64_prescan_got(Link *l, InputFile *f, uint32_t symidx, A64Ref *sr, int dynamic) {
    if (sr->is_local) {
        int slot = __atomic_load_n(&f->local_got[symidx], __ATOMIC_ACQUIRE);
        if (slot >= 0) return;
        pthread_mutex_lock(&a64_mu);
        slot = f->local_got[symidx];
        if (slot < 0) {
            slot = (int)l->ngot++;
            f->local_got[symidx] = slot;
            a64_add_local_got_ref(l, f, symidx, (uint32_t)slot);
            if (dynamic && !sr->is_abs) {
                DynReloc *d = a64_add_dynrel(l, 0);
                d->type = R_AARCH64_RELATIVE;
                d->is_local = 1;
                d->local_isec = sr->isec;
                d->local_value = sr->value;
                d->got_kind = 1;
                d->got_off = 8 * (uint64_t)slot;
            }
        }
        pthread_mutex_unlock(&a64_mu);
        return;
    }
    Symbol *gs = sr->gs;
    if (__atomic_load_n(&gs->got_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&a64_mu);
    if (gs->got_idx < 0) {
        int got = (int)l->ngot++;
        gs->got_idx = got;
        if (gs->state == 2) {
            sym_ensure_dynsym(l, gs);
            DynReloc *d = a64_add_dynrel(l, 0);
            d->type = R_AARCH64_GLOB_DAT;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        } else if ((gs->state == 1 || gs->state == 3) && dynamic) {
            DynReloc *d = a64_add_dynrel(l, 0);
            d->type = R_AARCH64_RELATIVE;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        }
    }
    pthread_mutex_unlock(&a64_mu);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} A64Task;

static void a64_prescan_task(void *arg, size_t idx) {
    A64Task *t = &((A64Task *)arg)[idx];
    Link *l = t->l;
    InputFile *f = t->f;
    Elf64_Shdr *rsh = &f->shdrs[t->si];
    uint32_t ti = rsh->sh_info;
    if (ti >= (uint32_t)f->nisec) return;
    InputSection *target = &f->isecs[ti];
    if (target->discarded || target->outsec < 0) return;
    if (!(target->flags & SHF_ALLOC)) return;
    const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
    size_t n = rsh->sh_size / sizeof(Elf64_Rela);
    int dynamic = l->opt.pie || l->opt.shared;
    A64DynList ld = {0};

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_AARCH64_NONE) continue;
        A64Ref sr;
        a64_get_symref(f, symidx, &sr);

        if (a64_is_got_reloc(type)) {
            a64_prescan_got(l, f, symidx, &sr, dynamic);
            continue;
        }
        switch (type) {
        case R_AARCH64_CALL26:
        case R_AARCH64_JUMP26:
            if (!sr.is_local && sr.gs->state == 2 &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE))
                a64_need_plt(l, sr.gs);
            break;
        case R_AARCH64_ADR_PREL_LO21:
        case R_AARCH64_ADR_PREL_PG_HI21:
        case R_AARCH64_ADR_PREL_PG_HI21_NC:
        case R_AARCH64_ADD_ABS_LO12_NC:
        case R_AARCH64_LDST8_ABS_LO12_NC:
        case R_AARCH64_LDST16_ABS_LO12_NC:
        case R_AARCH64_LDST32_ABS_LO12_NC:
        case R_AARCH64_LDST64_ABS_LO12_NC:
        case R_AARCH64_LDST128_ABS_LO12_NC:
        case R_AARCH64_LD_PREL_LO19:
            if (!sr.is_local && sr.gs->state == 2 &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE)) {
                if (sr.gs->type == STT_FUNC || sr.gs->type == STT_NOTYPE) {
                    a64_need_plt(l, sr.gs);
                } else {
                    pthread_mutex_lock(&a64_mu);
                    a64_ensure_copy_reloc(l, sr.gs);
                    pthread_mutex_unlock(&a64_mu);
                }
            }
            break;
        case R_AARCH64_ABS64:
            if (dynamic) {
                if (sr.is_local) {
                    if (!sr.is_abs) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_AARCH64_RELATIVE;
                        d.is_local = 1;
                        d.local_isec = sr.isec;
                        d.local_value = sr.value;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        a64_dyn_add(&ld, &d);
                    }
                } else {
                    Symbol *gs = sr.gs;
                    if (gs->state == 2) {
                        pthread_mutex_lock(&a64_mu);
                        sym_ensure_dynsym(l, gs);
                        pthread_mutex_unlock(&a64_mu);
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_AARCH64_ABS64;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        a64_dyn_add(&ld, &d);
                    } else if (gs->state == 1 || gs->state == 3) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_AARCH64_RELATIVE;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        a64_dyn_add(&ld, &d);
                    }
                }
            }
            break;
        default:
            break;
        }
    }
    if (ld.n) {
        pthread_mutex_lock(&a64_mu);
        for (size_t i = 0; i < ld.n; i++) {
            DynReloc *d = a64_add_dynrel(l, 0);
            *d = ld.arr[i];
        }
        pthread_mutex_unlock(&a64_mu);
        free(ld.arr);
    }
}

void aarch64_prescan(Link *l) {
    size_t ntasks = 0, cap = 0;
    A64Task *tasks = NULL;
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
            if (!(target->flags & SHF_ALLOC)) continue;
            if (ntasks == cap) {
                cap = cap ? cap * 2 : 64;
                tasks = xrealloc(tasks, cap * sizeof(A64Task));
            }
            tasks[ntasks++] = (A64Task){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(a64_prescan_task, tasks, ntasks);
    free(tasks);
    if (l->nplt && (l->opt.pie || l->opt.shared)) {
        DynReloc *d = a64_add_dynrel(l, 0);
        d->type = R_AARCH64_RELATIVE;
        d->got_kind = 2;
        d->got_off = 0;
    }
}

/* ---------- apply ---------- */

static uint32_t a64_read_u32(Link *l, uint64_t vaddr) {
    uint64_t off = vaddr - l->base_addr;
    if (off + 4 > l->outbuf_size) die("internal: read past output");
    uint32_t v;
    memcpy(&v, l->outbuf + off, 4);
    return v;
}

static void a64_write_u32(Link *l, uint64_t vaddr, uint32_t v) {
    uint64_t off = vaddr - l->base_addr;
    if (off + 4 > l->outbuf_size) die("internal: write past output");
    memcpy(l->outbuf + off, &v, 4);
}

static void a64_write_at(Link *l, uint64_t vaddr, const void *p, size_t n) {
    uint64_t off = vaddr - l->base_addr;
    if (off + n > l->outbuf_size) die("internal: write past output");
    memcpy(l->outbuf + off, p, n);
}

static void a64_write_u64(Link *l, uint64_t vaddr, uint64_t v) { a64_write_at(l, vaddr, &v, 8); }
static void a64_write_u16(Link *l, uint64_t vaddr, uint16_t v) { a64_write_at(l, vaddr, &v, 2); }

static uint64_t a64_page(uint64_t x) { return x & ~0xfffULL; }

static void a64_patch_adrp(Link *l, uint64_t P, uint64_t target, const char *name) {
    int64_t d = (int64_t)(a64_page(target) - a64_page(P));
    int64_t pages = d >> 12;
    if (pages < -(1 << 20) || pages > (1 << 20) - 1)
        die("AArch64 relocation %s out of range (page delta %lld)", name, (long long)pages);
    uint32_t insn = a64_read_u32(l, P);
    insn &= ~0x60FFFFE0u;
    insn |= ((uint32_t)(pages & 3) << 29) | (((uint32_t)(pages >> 2) & 0x7ffffu) << 5);
    a64_write_u32(l, P, insn);
}

static void a64_patch_adr(Link *l, uint64_t P, int64_t delta, const char *name) {
    if (delta < -(1 << 20) || delta > (1 << 20) - 1)
        die("AArch64 relocation %s out of range (offset %lld)", name, (long long)delta);
    uint32_t insn = a64_read_u32(l, P);
    insn &= ~0x60FFFFE0u;
    insn |= ((uint32_t)(delta & 3) << 29) | (((uint32_t)(delta >> 2) & 0x7ffffu) << 5);
    a64_write_u32(l, P, insn);
}

static void a64_patch_imm12(Link *l, uint64_t P, uint32_t imm12) {
    uint32_t insn = a64_read_u32(l, P);
    insn &= ~0x003FFC00u;
    insn |= (imm12 & 0xfff) << 10;
    a64_write_u32(l, P, insn);
}

static void a64_patch_ldst_lo12(Link *l, uint64_t P, uint64_t X, int shift, const char *name) {
    if (X & ((1ULL << shift) - 1))
        die("AArch64 relocation %s: unaligned target 0x%llx", name, (unsigned long long)X);
    a64_patch_imm12(l, P, (uint32_t)((X & 0xfff) >> shift));
}

static void a64_patch_branch26(Link *l, uint64_t P, int64_t delta, const char *name) {
    if (delta & 3)
        die("AArch64 relocation %s: unaligned branch target", name);
    int64_t imm = delta >> 2;
    if (imm < -(1 << 25) || imm > (1 << 25) - 1)
        die("AArch64 relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t insn = a64_read_u32(l, P);
    insn = (insn & ~0x03FFFFFFu) | ((uint32_t)imm & 0x03FFFFFFu);
    a64_write_u32(l, P, insn);
}

static void a64_patch_condbr19(Link *l, uint64_t P, int64_t delta, const char *name) {
    if (delta & 3)
        die("AArch64 relocation %s: unaligned branch target", name);
    int64_t imm = delta >> 2;
    if (imm < -(1 << 18) || imm > (1 << 18) - 1)
        die("AArch64 relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t insn = a64_read_u32(l, P);
    insn = (insn & ~0x00FFFFE0u) | (((uint32_t)imm & 0x7ffffu) << 5);
    a64_write_u32(l, P, insn);
}

static void a64_patch_tstbr14(Link *l, uint64_t P, int64_t delta, const char *name) {
    if (delta & 3)
        die("AArch64 relocation %s: unaligned branch target", name);
    int64_t imm = delta >> 2;
    if (imm < -(1 << 13) || imm > (1 << 13) - 1)
        die("AArch64 relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t insn = a64_read_u32(l, P);
    insn = (insn & ~0x0007FFE0u) | (((uint32_t)imm & 0x3fffu) << 5);
    a64_write_u32(l, P, insn);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} A64ApplyTask;

static void a64_apply_task(void *arg, size_t idx) {
    A64ApplyTask *t = &((A64ApplyTask *)arg)[idx];
    Link *l = t->l;
    InputFile *f = t->f;
    Elf64_Shdr *rsh = &f->shdrs[t->si];
    uint32_t ti = rsh->sh_info;
    if (ti >= (uint32_t)f->nisec) return;
    InputSection *target = &f->isecs[ti];
    if (target->discarded || target->outsec < 0) return;
    if (!(target->flags & SHF_ALLOC)) return;
    OutSection *tos = &l->os[target->outsec];
    const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
    size_t n = rsh->sh_size / sizeof(Elf64_Rela);
    uint64_t got_base = l->os[OS_GOT].vaddr;

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_AARCH64_NONE) continue;
        A64Ref sr;
        a64_get_symref(f, symidx, &sr);

        uint64_t P = tos->vaddr + target->out_off + r->r_offset;
        int64_t A = r->r_addend;
        uint64_t S = 0;
        if (sr.is_local) {
            if (sr.is_abs) S = sr.value;
            else if (sr.isec && sr.isec->merge_map && A >= 0) {
                S = isec_addr(l, sr.isec, sr.value + (uint64_t)A);
                A = 0;
            } else S = a64_local_addr(sr.isec, sr.value);
        } else if (sr.is_zero || sr.weak_undef) {
            S = 0;
        } else {
            S = sr.gs->final_addr;
        }

        uint64_t G = 0;
        if (a64_is_got_reloc(type)) {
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
        case R_AARCH64_ABS64:
            a64_write_u64(l, P, S + (uint64_t)A);
            break;
        case R_AARCH64_ABS32: {
            uint64_t v = S + (uint64_t)A;
            if (v > UINT32_MAX) die("%s: R_AARCH64_ABS32 overflow", f->path);
            uint32_t v32 = (uint32_t)v;
            a64_write_at(l, P, &v32, 4);
            break;
        }
        case R_AARCH64_ABS16: {
            uint64_t v = S + (uint64_t)A;
            if (v > UINT16_MAX) die("%s: R_AARCH64_ABS16 overflow", f->path);
            a64_write_u16(l, P, (uint16_t)v);
            break;
        }
        case R_AARCH64_PREL64:
            a64_write_u64(l, P, S + (uint64_t)A - P);
            break;
        case R_AARCH64_PREL32: {
            int64_t v = (int64_t)(S + (uint64_t)A - P);
            if (v < INT32_MIN || v > INT32_MAX)
                die("%s: R_AARCH64_PREL32 overflow", f->path);
            uint32_t v32 = (uint32_t)(int32_t)v;
            a64_write_at(l, P, &v32, 4);
            break;
        }
        case R_AARCH64_PREL16: {
            int64_t v = (int64_t)(S + (uint64_t)A - P);
            if (v < INT16_MIN || v > INT16_MAX)
                die("%s: R_AARCH64_PREL16 overflow", f->path);
            a64_write_u16(l, P, (uint16_t)(int16_t)v);
            break;
        }
        case R_AARCH64_ADR_PREL_LO21:
            a64_patch_adr(l, P, (int64_t)(S + (uint64_t)A - P), "R_AARCH64_ADR_PREL_LO21");
            break;
        case R_AARCH64_ADR_PREL_PG_HI21:
            a64_patch_adrp(l, P, S + (uint64_t)A, "R_AARCH64_ADR_PREL_PG_HI21");
            break;
        case R_AARCH64_ADR_PREL_PG_HI21_NC: {
            int64_t d = (int64_t)(a64_page(S + (uint64_t)A) - a64_page(P));
            int64_t pages = d >> 12;
            uint32_t insn = a64_read_u32(l, P);
            insn &= ~0x60FFFFE0u;
            insn |= ((uint32_t)(pages & 3) << 29) | (((uint32_t)(pages >> 2) & 0x7ffffu) << 5);
            a64_write_u32(l, P, insn);
            break;
        }
        case R_AARCH64_ADD_ABS_LO12_NC:
            a64_patch_imm12(l, P, (uint32_t)((S + (uint64_t)A) & 0xfff));
            break;
        case R_AARCH64_LDST8_ABS_LO12_NC:
            a64_patch_ldst_lo12(l, P, S + (uint64_t)A, 0, "R_AARCH64_LDST8_ABS_LO12_NC");
            break;
        case R_AARCH64_LDST16_ABS_LO12_NC:
            a64_patch_ldst_lo12(l, P, S + (uint64_t)A, 1, "R_AARCH64_LDST16_ABS_LO12_NC");
            break;
        case R_AARCH64_LDST32_ABS_LO12_NC:
            a64_patch_ldst_lo12(l, P, S + (uint64_t)A, 2, "R_AARCH64_LDST32_ABS_LO12_NC");
            break;
        case R_AARCH64_LDST64_ABS_LO12_NC:
            a64_patch_ldst_lo12(l, P, S + (uint64_t)A, 3, "R_AARCH64_LDST64_ABS_LO12_NC");
            break;
        case R_AARCH64_LDST128_ABS_LO12_NC:
            a64_patch_ldst_lo12(l, P, S + (uint64_t)A, 4, "R_AARCH64_LDST128_ABS_LO12_NC");
            break;
        case R_AARCH64_LD_PREL_LO19: {
            int64_t delta = (int64_t)(S + (uint64_t)A - P);
            if (delta & 3) die("%s: R_AARCH64_LD_PREL_LO19 unaligned target", f->path);
            int64_t imm = delta >> 2;
            if (imm < -(1 << 18) || imm > (1 << 18) - 1)
                die("%s: R_AARCH64_LD_PREL_LO19 out of range", f->path);
            uint32_t insn = a64_read_u32(l, P);
            insn = (insn & ~0x00FFFFE0u) | (((uint32_t)imm & 0x7ffffu) << 5);
            a64_write_u32(l, P, insn);
            break;
        }
        case R_AARCH64_CALL26:
        case R_AARCH64_JUMP26:
            a64_patch_branch26(l, P, (int64_t)(S + (uint64_t)A - P),
                               type == R_AARCH64_CALL26 ? "R_AARCH64_CALL26" : "R_AARCH64_JUMP26");
            break;
        case R_AARCH64_CONDBR19:
            a64_patch_condbr19(l, P, (int64_t)(S + (uint64_t)A - P), "R_AARCH64_CONDBR19");
            break;
        case R_AARCH64_TSTBR14:
            a64_patch_tstbr14(l, P, (int64_t)(S + (uint64_t)A - P), "R_AARCH64_TSTBR14");
            break;
        case R_AARCH64_ADR_GOT_PAGE:
            a64_patch_adrp(l, P, G + (uint64_t)A, "R_AARCH64_ADR_GOT_PAGE");
            break;
        case R_AARCH64_LD64_GOT_LO12_NC: {
            uint64_t X = G + (uint64_t)A;
            if (X & 7) die("%s: R_AARCH64_LD64_GOT_LO12_NC: unaligned GOT entry", f->path);
            a64_patch_imm12(l, P, (uint32_t)((X & 0xfff) >> 3));
            break;
        }
        case R_AARCH64_LD64_GOTPAGE_LO15: {
            uint64_t X = G + (uint64_t)A - a64_page(got_base);
            if ((X & 7) || X >= (1ULL << 15))
                die("%s: R_AARCH64_LD64_GOTPAGE_LO15 out of range", f->path);
            a64_patch_imm12(l, P, (uint32_t)((X >> 3) & 0xfff));
            break;
        }
        case R_AARCH64_LD64_GOTOFF_LO15: {
            uint64_t X = G + (uint64_t)A - got_base;
            if ((X & 7) || X >= (1ULL << 15))
                die("%s: R_AARCH64_LD64_GOTOFF_LO15 out of range", f->path);
            a64_patch_imm12(l, P, (uint32_t)((X >> 3) & 0xfff));
            break;
        }
        case R_AARCH64_GOT_LD_PREL19: {
            int64_t delta = (int64_t)(G + (uint64_t)A - P);
            if (delta & 3) die("%s: R_AARCH64_GOT_LD_PREL19 unaligned target", f->path);
            int64_t imm = delta >> 2;
            if (imm < -(1 << 18) || imm > (1 << 18) - 1)
                die("%s: R_AARCH64_GOT_LD_PREL19 out of range", f->path);
            uint32_t insn = a64_read_u32(l, P);
            insn = (insn & ~0x00FFFFE0u) | (((uint32_t)imm & 0x7ffffu) << 5);
            a64_write_u32(l, P, insn);
            break;
        }
        case R_AARCH64_GOTREL64:
            a64_write_u64(l, P, G + (uint64_t)A - got_base);
            break;
        case R_AARCH64_GOTREL32: {
            int64_t v = (int64_t)(G + (uint64_t)A - got_base);
            if (v < INT32_MIN || v > INT32_MAX)
                die("%s: R_AARCH64_GOTREL32 overflow", f->path);
            uint32_t v32 = (uint32_t)(int32_t)v;
            a64_write_at(l, P, &v32, 4);
            break;
        }
        default:
            die("%s: unsupported AArch64 relocation type %u against %s in %s",
                f->path, type,
                sr.gs ? sr.gs->name : (sr.is_local ? "(local)" : "?"),
                target->name);
        }
    }
}

void aarch64_apply(Link *l) {
    if (!l->outbuf) die("internal: outbuf not built");
    size_t ntasks = 0, cap = 0;
    A64ApplyTask *tasks = NULL;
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
            if (!(target->flags & SHF_ALLOC)) continue;
            if (ntasks == cap) {
                cap = cap ? cap * 2 : 64;
                tasks = xrealloc(tasks, cap * sizeof(A64ApplyTask));
            }
            tasks[ntasks++] = (A64ApplyTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(a64_apply_task, tasks, ntasks);
    free(tasks);
}

/* ---------- PLT / GOT.PLT emission ---------- */

static uint32_t a64_enc_adrp(uint32_t rd, uint64_t target, uint64_t pc) {
    int64_t d = (int64_t)(a64_page(target) - a64_page(pc));
    int64_t pages = d >> 12;
    if (pages < -(1 << 20) || pages > (1 << 20) - 1)
        die("AArch64 PLT adrp out of range");
    return 0x90000000u | (rd & 31) |
           (((uint32_t)pages & 3) << 29) |
           ((((uint32_t)pages >> 2) & 0x7ffffu) << 5);
}

static uint32_t a64_enc_ldr64(uint32_t rt, uint32_t rn, uint32_t imm12) {
    return 0xF9400000u | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rt & 31);
}

static uint32_t a64_enc_add_imm(uint32_t rd, uint32_t rn, uint32_t imm12) {
    return 0x91000000u | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31);
}

uint64_t aarch64_plt_entry_addr(Link *l, int plt_idx) {
    return l->os[OS_PLT].vaddr + 32 + 16 * (uint64_t)plt_idx;
}

void aarch64_dyn_prepare(Link *l) {
    OutSection *os = l->os;
    os[OS_PLT].size = l->nplt ? 32 + 16 * l->nplt : 0;
    os[OS_GOT_PLT].size = l->nplt ? (3 + l->nplt) * 8 : 0;
}

void aarch64_finalize_plt(Link *l) {
    OutSection *os = l->os;

    if (os[OS_GOT_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_GOT_PLT].size);
        uint64_t dyn_addr = os[OS_DYNAMIC].vaddr;
        buf_put(&b, 0, &dyn_addr, 8);
        uint64_t plt0 = os[OS_PLT].vaddr;
        for (size_t i = 0; i < l->nplt; i++)
            buf_put(&b, 24 + 8 * i, &plt0, 8);
        os[OS_GOT_PLT].gen = b;
    }

    if (os[OS_PLT].size) {
        Buf b = {0};
        buf_zero(&b, os[OS_PLT].size);
        uint64_t plt = os[OS_PLT].vaddr;
        uint64_t gotplt = os[OS_GOT_PLT].vaddr;
        uint32_t code0[8];
        uint64_t slot2 = gotplt + 16;
        uint32_t lo12 = (uint32_t)(slot2 & 0xfff);
        code0[0] = 0xa9bf7bf0u; /* stp x16, x30, [sp, #-16]! */
        code0[1] = a64_enc_adrp(16, slot2, plt + 4);
        code0[2] = a64_enc_ldr64(17, 16, lo12 >> 3);
        code0[3] = a64_enc_add_imm(16, 16, lo12);
        code0[4] = 0xd61f0220u; /* br x17 */
        code0[5] = 0xd503201fu; /* nop */
        code0[6] = 0xd503201fu;
        code0[7] = 0xd503201fu;
        buf_put(&b, 0, code0, sizeof(code0));
        for (size_t i = 0; i < l->nplt; i++) {
            uint64_t stub = plt + 32 + 16 * i;
            uint64_t slot = gotplt + 24 + 8 * i;
            uint32_t lo = (uint32_t)(slot & 0xfff);
            uint32_t code[4];
            code[0] = a64_enc_adrp(16, slot, stub);
            code[1] = a64_enc_ldr64(17, 16, lo >> 3);
            code[2] = a64_enc_add_imm(16, 16, lo);
            code[3] = 0xd61f0220u; /* br x17 */
            buf_put(&b, 32 + 16 * i, code, sizeof(code));
        }
        os[OS_PLT].gen = b;
    }
}
