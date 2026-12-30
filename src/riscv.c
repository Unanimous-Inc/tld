#include "tld.h"
#include <pthread.h>

#ifndef R_RISCV_GNU_VTINHERIT
#define R_RISCV_GNU_VTINHERIT 41
#define R_RISCV_GNU_VTENTRY 42
#endif

/*
 * RISC-V (EM_RISCV, little-endian, RV64) support: relocation prescan and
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
} RvRef;

static void rv_get_symref(InputFile *f, uint32_t idx, RvRef *sr) {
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

static uint64_t rv_local_addr(InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->discarded)
        die("relocation against discarded section %s", isec->name);
    OutSection *os = &L->os[isec->outsec];
    return os->vaddr + isec->out_off + value;
}

static pthread_mutex_t rv_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    DynReloc *arr;
    size_t n, cap;
} RvDynList;

static void rv_dyn_add(RvDynList *ld, const DynReloc *d) {
    if (ld->n == ld->cap) {
        ld->cap = ld->cap ? ld->cap * 2 : 8;
        ld->arr = xrealloc(ld->arr, ld->cap * sizeof(DynReloc));
    }
    ld->arr[ld->n++] = *d;
}

static DynReloc *rv_add_dynrel(Link *l, int is_plt) {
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

static void rv_add_local_got_ref(Link *l, InputFile *f, uint32_t symidx, uint32_t slot) {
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

static void rv_ensure_copy_reloc(Link *l, Symbol *gs) {
    if (gs->is_copy) return;
    gs->is_copy = 1;
    uint64_t align = gs->dso_size >= 16 ? 16 : (gs->dso_size >= 8 ? 8 : (gs->dso_size >= 4 ? 4 : 1));
    uint64_t off;
    bss_alloc_reserved(l, gs->dso_size ? gs->dso_size : 1, align, &off);
    gs->common_off = off;
    gs->state = 4;
    sym_ensure_dynsym(l, gs);
    DynReloc *d = rv_add_dynrel(l, 0);
    d->type = R_RISCV_COPY;
    d->sym = gs;
    d->got_kind = 3;
    d->got_off = off;
}

static void rv_need_plt(Link *l, Symbol *gs) {
    if (__atomic_load_n(&gs->plt_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&rv_mu);
    if (gs->plt_idx < 0) {
        gs->needs_plt = 1;
        int pi = (int)l->nplt++;
        sym_ensure_dynsym(l, gs);
        DynReloc *d = rv_add_dynrel(l, 1);
        d->type = R_RISCV_JUMP_SLOT;
        d->sym = gs;
        d->got_kind = 2;
        d->got_off = 24 + 8 * (uint64_t)pi;
        d->is_rela_plt = 1;
        __atomic_store_n(&gs->plt_idx, pi, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&rv_mu);
}

static int rv_is_got_reloc(uint32_t t) {
    return t == R_RISCV_GOT_HI20;
}

static void rv_prescan_got(Link *l, InputFile *f, uint32_t symidx, RvRef *sr, int dynamic) {
    if (sr->is_local) {
        int slot = __atomic_load_n(&f->local_got[symidx], __ATOMIC_ACQUIRE);
        if (slot >= 0) return;
        pthread_mutex_lock(&rv_mu);
        slot = f->local_got[symidx];
        if (slot < 0) {
            slot = (int)l->ngot++;
            f->local_got[symidx] = slot;
            rv_add_local_got_ref(l, f, symidx, (uint32_t)slot);
            if (dynamic && !sr->is_abs) {
                DynReloc *d = rv_add_dynrel(l, 0);
                d->type = R_RISCV_RELATIVE;
                d->is_local = 1;
                d->local_isec = sr->isec;
                d->local_value = sr->value;
                d->got_kind = 1;
                d->got_off = 8 * (uint64_t)slot;
            }
        }
        pthread_mutex_unlock(&rv_mu);
        return;
    }
    Symbol *gs = sr->gs;
    if (__atomic_load_n(&gs->got_idx, __ATOMIC_ACQUIRE) >= 0) return;
    pthread_mutex_lock(&rv_mu);
    if (gs->got_idx < 0) {
        int got = (int)l->ngot++;
        gs->got_idx = got;
        if (gs->state == 2) {
            sym_ensure_dynsym(l, gs);
            DynReloc *d = rv_add_dynrel(l, 0);
            d->type = R_RISCV_64;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        } else if ((gs->state == 1 || gs->state == 3) && dynamic) {
            DynReloc *d = rv_add_dynrel(l, 0);
            d->type = R_RISCV_RELATIVE;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)got;
        }
    }
    pthread_mutex_unlock(&rv_mu);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} RvTask;

static void rv_prescan_task(void *arg, size_t idx) {
    RvTask *t = &((RvTask *)arg)[idx];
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
    RvDynList ld = {0};

    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
        const Elf64_Rela *r = &rels[ri];
        uint32_t type = ELF64_R_TYPE(r->r_info);
        uint32_t symidx = ELF64_R_SYM(r->r_info);
        if (type == R_RISCV_NONE || type == R_RISCV_RELAX || type == R_RISCV_ALIGN) continue;
        RvRef sr;
        rv_get_symref(f, symidx, &sr);

        if (rv_is_got_reloc(type)) {
            rv_prescan_got(l, f, symidx, &sr, dynamic);
            continue;
        }
        switch (type) {
        case R_RISCV_CALL:
        case R_RISCV_CALL_PLT:
            if (!sr.is_local && sr.gs->state == 2 &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE))
                rv_need_plt(l, sr.gs);
            break;
        case R_RISCV_PCREL_HI20:
        case R_RISCV_HI20:
            if (!sr.is_local && sr.gs->state == 2 &&
                !__atomic_load_n(&sr.gs->is_copy, __ATOMIC_ACQUIRE)) {
                if (sr.gs->type == STT_FUNC || sr.gs->type == STT_NOTYPE) {
                    rv_need_plt(l, sr.gs);
                } else {
                    pthread_mutex_lock(&rv_mu);
                    rv_ensure_copy_reloc(l, sr.gs);
                    pthread_mutex_unlock(&rv_mu);
                }
            }
            break;
        case R_RISCV_64:
        case R_RISCV_32:
            if (dynamic) {
                if (sr.is_local) {
                    if (!sr.is_abs) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_RISCV_RELATIVE;
                        d.is_local = 1;
                        d.local_isec = sr.isec;
                        d.local_value = sr.value;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        rv_dyn_add(&ld, &d);
                    }
                } else {
                    Symbol *gs = sr.gs;
                    if (gs->state == 2) {
                        pthread_mutex_lock(&rv_mu);
                        sym_ensure_dynsym(l, gs);
                        pthread_mutex_unlock(&rv_mu);
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = type;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        rv_dyn_add(&ld, &d);
                    } else if (gs->state == 1 || gs->state == 3) {
                        DynReloc d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_RISCV_RELATIVE;
                        d.sym = gs;
                        d.isec = target;
                        d.off = r->r_offset;
                        d.addend = (uint64_t)r->r_addend;
                        rv_dyn_add(&ld, &d);
                    }
                }
            }
            break;
        default:
            break;
        }
    }
    if (ld.n) {
        pthread_mutex_lock(&rv_mu);
        for (size_t i = 0; i < ld.n; i++) {
            DynReloc *d = rv_add_dynrel(l, 0);
            *d = ld.arr[i];
        }
        pthread_mutex_unlock(&rv_mu);
        free(ld.arr);
    }
}

void riscv_prescan(Link *l) {
    size_t ntasks = 0, cap = 0;
    RvTask *tasks = NULL;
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
                tasks = xrealloc(tasks, cap * sizeof(RvTask));
            }
            tasks[ntasks++] = (RvTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(rv_prescan_task, tasks, ntasks);
    free(tasks);
    if (l->nplt && (l->opt.pie || l->opt.shared)) {
        DynReloc *d = rv_add_dynrel(l, 0);
        d->type = R_RISCV_RELATIVE;
        d->got_kind = 2;
        d->got_off = 0;
    }
}

/* ---------- apply ---------- */

static uint32_t rv_read_u32(Link *l, uint64_t vaddr) {
    uint64_t off = vaddr - l->base_addr;
    if (off + 4 > l->outbuf_size) die("internal: read past output");
    uint32_t v;
    memcpy(&v, l->outbuf + off, 4);
    return v;
}

static void rv_write_u32(Link *l, uint64_t vaddr, uint32_t v) {
    uint64_t off = vaddr - l->base_addr;
    if (off + 4 > l->outbuf_size) die("internal: write past output");
    memcpy(l->outbuf + off, &v, 4);
}

static void rv_write_at(Link *l, uint64_t vaddr, const void *p, size_t n) {
    uint64_t off = vaddr - l->base_addr;
    if (off + n > l->outbuf_size) die("internal: write past output");
    memcpy(l->outbuf + off, p, n);
}

static void rv_write_u64(Link *l, uint64_t vaddr, uint64_t v) { rv_write_at(l, vaddr, &v, 8); }
static void rv_write_u16(Link *l, uint64_t vaddr, uint16_t v) { rv_write_at(l, vaddr, &v, 2); }

static uint16_t rv_read_u16(Link *l, uint64_t vaddr) {
    uint64_t off = vaddr - l->base_addr;
    if (off + 2 > l->outbuf_size) die("internal: read past output");
    uint16_t v;
    memcpy(&v, l->outbuf + off, 2);
    return v;
}

static int32_t rv_hi20(int64_t delta, const char *name) {
    int64_t hi = (delta + 0x800) >> 12;
    if (hi < -(1LL << 19) || hi > (1LL << 19) - 1)
        die("RISC-V relocation %s out of range (delta %lld)", name, (long long)delta);
    return (int32_t)hi;
}

static void rv_patch_u(Link *l, uint64_t P, int32_t imm20) {
    uint32_t insn = rv_read_u32(l, P);
    insn = (insn & 0xfff) | ((uint32_t)imm20 & 0xfffffu) << 12;
    rv_write_u32(l, P, insn);
}

static void rv_patch_i(Link *l, uint64_t P, uint32_t imm12) {
    uint32_t insn = rv_read_u32(l, P);
    insn = (insn & 0x000fffffu) | ((imm12 & 0xfffu) << 20);
    rv_write_u32(l, P, insn);
}

static void rv_patch_s(Link *l, uint64_t P, uint32_t imm12) {
    uint32_t insn = rv_read_u32(l, P);
    insn &= ~0xfe000f80u;
    insn |= ((imm12 & 0xfe0u) << 20) | ((imm12 & 0x1fu) << 7);
    rv_write_u32(l, P, insn);
}

static void rv_patch_branch(Link *l, uint64_t P, int64_t delta, const char *name) {
    if (delta & 1) die("RISC-V relocation %s: unaligned branch target", name);
    if (delta < -4096 || delta > 4094)
        die("RISC-V relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t u = ((uint32_t)(delta >> 12) & 1) << 31;
    u |= ((uint32_t)(delta >> 5) & 0x3f) << 25;
    u |= ((uint32_t)(delta >> 1) & 0xf) << 8;
    u |= ((uint32_t)(delta >> 11) & 1) << 7;
    uint32_t insn = rv_read_u32(l, P);
    insn = (insn & 0x01fff07fu) | u;
    rv_write_u32(l, P, insn);
}

static void rv_patch_jal(Link *l, uint64_t P, int64_t delta, const char *name) {
    if (delta & 1) die("RISC-V relocation %s: unaligned branch target", name);
    if (delta < -(1 << 20) || delta > (1 << 20) - 2)
        die("RISC-V relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t u = ((uint32_t)(delta >> 20) & 1) << 31;
    u |= ((uint32_t)(delta >> 1) & 0x3ff) << 21;
    u |= ((uint32_t)(delta >> 11) & 1) << 20;
    u |= ((uint32_t)(delta >> 12) & 0xff) << 12;
    uint32_t insn = rv_read_u32(l, P);
    insn = (insn & 0xfff) | u;
    rv_write_u32(l, P, insn);
}

static void rv_patch_rvc_jump(Link *l, uint64_t P, int64_t delta, const char *name) {
    if ((delta & 1) || delta < -2048 || delta > 2046)
        die("RISC-V relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t u = ((uint32_t)(delta >> 11) & 1) << 12;
    u |= ((uint32_t)(delta >> 4) & 1) << 11;
    u |= ((uint32_t)(delta >> 8) & 3) << 9;
    u |= ((uint32_t)(delta >> 10) & 1) << 8;
    u |= ((uint32_t)(delta >> 6) & 1) << 7;
    u |= ((uint32_t)(delta >> 7) & 1) << 6;
    u |= ((uint32_t)(delta >> 1) & 7) << 3;
    u |= ((uint32_t)(delta >> 5) & 1) << 2;
    uint16_t insn = rv_read_u16(l, P);
    insn = (uint16_t)((insn & 0xe003u) | u);
    rv_write_u16(l, P, insn);
}

static void rv_patch_rvc_branch(Link *l, uint64_t P, int64_t delta, const char *name) {
    if ((delta & 1) || delta < -256 || delta > 254)
        die("RISC-V relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t u = ((uint32_t)(delta >> 8) & 1) << 12;
    u |= ((uint32_t)(delta >> 3) & 3) << 10;
    u |= ((uint32_t)(delta >> 6) & 3) << 5;
    u |= ((uint32_t)(delta >> 1) & 3) << 3;
    u |= ((uint32_t)(delta >> 5) & 1) << 2;
    uint16_t insn = rv_read_u16(l, P);
    insn = (uint16_t)((insn & 0xe383u) | u);
    rv_write_u16(l, P, insn);
}

typedef struct {
    Link *l;
    InputFile *f;
    int si;
} RvApplyTask;

static void rv_apply_task(void *arg, size_t idx) {
    RvApplyTask *t = &((RvApplyTask *)arg)[idx];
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
    int64_t *hi_vals = xmalloc((n ? n : 1) * sizeof(int64_t));
    unsigned char *hi_ok = xcalloc(n ? n : 1, 1);

    for (int pass = 0; pass < 2; pass++) {
        for (size_t ri = 0; ri < n; ri++) {
            if (pass == 0 && ri + 1 < n) __builtin_prefetch(&rels[ri + 1], 0, 1);
            const Elf64_Rela *r = &rels[ri];
            uint32_t type = ELF64_R_TYPE(r->r_info);
            uint32_t symidx = ELF64_R_SYM(r->r_info);
            if (type == R_RISCV_NONE || type == R_RISCV_RELAX ||
                type == R_RISCV_ALIGN || type == R_RISCV_GNU_VTINHERIT ||
                type == R_RISCV_GNU_VTENTRY)
                continue;
            RvRef sr;
            rv_get_symref(f, symidx, &sr);

            uint64_t P = tos->vaddr + target->out_off + r->r_offset;
            int64_t A = r->r_addend;
            uint64_t S = 0;
            if (sr.is_local) {
                if (sr.is_abs) S = sr.value;
                else S = rv_local_addr(sr.isec, sr.value);
            } else if (sr.is_zero || sr.weak_undef) {
                S = 0;
            } else {
                S = sr.gs->final_addr;
            }

            uint64_t G = 0;
            if (rv_is_got_reloc(type)) {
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

            if (pass == 0) {
                if (type == R_RISCV_PCREL_HI20) {
                    hi_vals[ri] = (int64_t)(S + (uint64_t)A - P);
                    hi_ok[ri] = 1;
                } else if (type == R_RISCV_GOT_HI20) {
                    hi_vals[ri] = (int64_t)(G + (uint64_t)A - P);
                    hi_ok[ri] = 1;
                }
                continue;
            }

            switch (type) {
            case R_RISCV_32: {
                uint64_t v = S + (uint64_t)A;
                if (v > UINT32_MAX) die("%s: R_RISCV_32 overflow", f->path);
                uint32_t v32 = (uint32_t)v;
                rv_write_at(l, P, &v32, 4);
                break;
            }
            case R_RISCV_64:
                rv_write_u64(l, P, S + (uint64_t)A);
                break;
            case R_RISCV_BRANCH:
                rv_patch_branch(l, P, (int64_t)(S + (uint64_t)A - P), "R_RISCV_BRANCH");
                break;
            case R_RISCV_JAL:
                rv_patch_jal(l, P, (int64_t)(S + (uint64_t)A - P), "R_RISCV_JAL");
                break;
            case R_RISCV_CALL:
            case R_RISCV_CALL_PLT: {
                int64_t delta = (int64_t)(S + (uint64_t)A - P);
                int32_t hi = rv_hi20(delta, type == R_RISCV_CALL ? "R_RISCV_CALL" : "R_RISCV_CALL_PLT");
                rv_patch_u(l, P, hi);
                rv_patch_i(l, P + 4, (uint32_t)delta & 0xfffu);
                break;
            }
            case R_RISCV_GOT_HI20: {
                int64_t delta = (int64_t)(G + (uint64_t)A - P);
                rv_patch_u(l, P, rv_hi20(delta, "R_RISCV_GOT_HI20"));
                break;
            }
            case R_RISCV_PCREL_HI20:
                rv_patch_u(l, P, rv_hi20((int64_t)(S + (uint64_t)A - P), "R_RISCV_PCREL_HI20"));
                break;
            case R_RISCV_PCREL_LO12_I:
            case R_RISCV_PCREL_LO12_S: {
                int64_t anchor = 0;
                int found = 0;
                if (sr.is_local && sr.isec) {
                    for (size_t j = 0; j < n; j++) {
                        uint32_t jt = ELF64_R_TYPE(rels[j].r_info);
                        if ((jt == R_RISCV_PCREL_HI20 || jt == R_RISCV_GOT_HI20) &&
                            rels[j].r_offset == sr.value && hi_ok[j]) {
                            anchor = hi_vals[j];
                            found = 1;
                            break;
                        }
                    }
                }
                if (!found)
                    die("%s: R_RISCV_PCREL_LO12 without matching HI20 at 0x%llx",
                        f->path, (unsigned long long)P);
                int64_t val = anchor + A;
                if (type == R_RISCV_PCREL_LO12_I)
                    rv_patch_i(l, P, (uint32_t)val & 0xfffu);
                else
                    rv_patch_s(l, P, (uint32_t)val & 0xfffu);
                break;
            }
            case R_RISCV_HI20: {
                int64_t val = (int64_t)(S + (uint64_t)A);
                if (val < INT32_MIN || val > INT32_MAX)
                    die("%s: R_RISCV_HI20 out of range", f->path);
                rv_patch_u(l, P, rv_hi20(val, "R_RISCV_HI20"));
                break;
            }
            case R_RISCV_LO12_I:
                rv_patch_i(l, P, (uint32_t)(S + (uint64_t)A) & 0xfffu);
                break;
            case R_RISCV_LO12_S:
                rv_patch_s(l, P, (uint32_t)(S + (uint64_t)A) & 0xfffu);
                break;
            case R_RISCV_RVC_BRANCH:
                rv_patch_rvc_branch(l, P, (int64_t)(S + (uint64_t)A - P), "R_RISCV_RVC_BRANCH");
                break;
            case R_RISCV_RVC_JUMP:
                rv_patch_rvc_jump(l, P, (int64_t)(S + (uint64_t)A - P), "R_RISCV_RVC_JUMP");
                break;
            case R_RISCV_32_PCREL: {
                int64_t v = (int64_t)(S + (uint64_t)A - P);
                if (v < INT32_MIN || v > INT32_MAX)
                    die("%s: R_RISCV_32_PCREL overflow", f->path);
                uint32_t v32 = (uint32_t)(int32_t)v;
                rv_write_at(l, P, &v32, 4);
                break;
            }
            default:
                die("%s: unsupported RISC-V relocation type %u against %s in %s",
                    f->path, type,
                    sr.gs ? sr.gs->name : (sr.is_local ? "(local)" : "?"),
                    target->name);
            }
        }
    }
    free(hi_vals);
    free(hi_ok);
}

void riscv_apply(Link *l) {
    if (!l->outbuf) die("internal: outbuf not built");
    size_t ntasks = 0, cap = 0;
    RvApplyTask *tasks = NULL;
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
                tasks = xrealloc(tasks, cap * sizeof(RvApplyTask));
            }
            tasks[ntasks++] = (RvApplyTask){ .l = l, .f = f, .si = si };
        }
    }
    if (ntasks) pool_parallel(rv_apply_task, tasks, ntasks);
    free(tasks);
}

/* ---------- PLT / GOT.PLT emission ---------- */

#define RV_AUIPC 0x17u
#define RV_LUI   0x37u
#define RV_ADDI  0x13u
#define RV_LD    0x03u
#define RV_JALR  0x67u
#define RV_NOP   0x00000013u

static uint32_t rv_enc_u(uint32_t op, uint32_t rd, int64_t delta) {
    int32_t hi = rv_hi20(delta, "PLT");
    return ((uint32_t)hi & 0xfffffu) << 12 | (rd & 31) << 7 | op;
}

static uint32_t rv_enc_i(uint32_t op, uint32_t funct3, uint32_t rd, uint32_t rs1,
                         int64_t delta) {
    return ((uint32_t)delta & 0xfffu) << 20 | (rs1 & 31) << 15 |
           (funct3 & 7) << 12 | (rd & 31) << 7 | op;
}

uint64_t riscv_plt_entry_addr(Link *l, int plt_idx) {
    return l->os[OS_PLT].vaddr + 32 + 16 * (uint64_t)plt_idx;
}

void riscv_dyn_prepare(Link *l) {
    OutSection *os = l->os;
    os[OS_PLT].size = l->nplt ? 32 + 16 * l->nplt : 0;
    os[OS_GOT_PLT].size = l->nplt ? (3 + l->nplt) * 8 : 0;
}

void riscv_finalize_plt(Link *l) {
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
        int64_t d0 = (int64_t)(gotplt + 16) - (int64_t)plt;
        code0[0] = rv_enc_u(RV_AUIPC, 7, d0);              /* auipc t2, hi(&gotplt[2]) */
        code0[1] = rv_enc_i(RV_ADDI, 0, 7, 7, d0);         /* addi t2, t2, lo */
        code0[2] = rv_enc_i(RV_LD, 3, 28, 7, 0);           /* ld t3, 0(t2) */
        code0[3] = rv_enc_i(RV_ADDI, 0, 5, 7, -8);         /* addi t0, t2, -8 */
        code0[4] = rv_enc_i(RV_JALR, 0, 0, 28, 0);         /* jr t3 */
        code0[5] = RV_NOP;
        code0[6] = RV_NOP;
        code0[7] = RV_NOP;
        buf_put(&b, 0, code0, sizeof(code0));
        for (size_t i = 0; i < l->nplt; i++) {
            uint64_t stub = plt + 32 + 16 * i;
            uint64_t slot = gotplt + 24 + 8 * i;
            int64_t ds = (int64_t)slot - (int64_t)stub;
            uint32_t code[4];
            code[0] = rv_enc_u(RV_AUIPC, 28, ds);          /* auipc t3, hi(slot) */
            code[1] = rv_enc_i(RV_LD, 3, 28, 28, ds);      /* ld t3, lo(slot)(t3) */
            code[2] = rv_enc_i(RV_JALR, 0, 6, 28, 0);      /* jalr t1, t3 */
            code[3] = RV_NOP;
            buf_put(&b, 32 + 16 * i, code, sizeof(code));
        }
        os[OS_PLT].gen = b;
    }
}
