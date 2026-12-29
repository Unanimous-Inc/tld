#include "tld.h"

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

static void get_symref(InputFile *f, uint32_t idx, SymRef *sr) {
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

uint64_t sym_addr(Symbol *s) {
    return s->final_addr;
}

static uint64_t local_addr(InputSection *isec, uint64_t value) {
    if (!isec) return 0;
    if (isec->discarded)
        die("relocation against discarded section %s", isec->name);
    OutSection *os = &L->os[isec->outsec];
    return os->vaddr + isec->out_off + value;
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

static uint32_t alloc_got_slot(Link *l, InputFile *f, uint32_t symidx, SymRef *sr) {
    if (sr->is_local) {
        int *slot = &f->local_got[symidx];
        if (*slot < 0) {
            *slot = (int)l->ngot++;
            add_local_got_ref(l, f, symidx, (uint32_t)*slot);
        }
        return (uint32_t)*slot;
    }
    Symbol *gs = sr->gs;
    if (gs->got_idx < 0) gs->got_idx = (int)l->ngot++;
    return (uint32_t)gs->got_idx;
}

static void ensure_copy_reloc(Link *l, Symbol *gs) {
    if (gs->is_copy) return;
    gs->is_copy = 1;
    uint64_t align = gs->dso_size >= 16 ? 16 : (gs->dso_size >= 8 ? 8 : (gs->dso_size >= 4 ? 4 : 1));
    uint64_t off;
    bss_alloc_reserved(l, gs->dso_size ? gs->dso_size : 1, align, &off);
    gs->common_off = off;
    gs->state = 4;
    sym_ensure_dynsym(l, gs);
    DynReloc *d = add_dynrel(l, 0);
    d->type = R_X86_64_COPY;
    d->sym = gs;
    d->got_kind = 3;
    d->got_off = off;
}

static void ensure_plt(Link *l, Symbol *gs) {
    if (gs->plt_idx >= 0) return;
    gs->needs_plt = 1;
    gs->plt_idx = (int)l->nplt++;
    sym_ensure_dynsym(l, gs);
    DynReloc *d = add_dynrel(l, 1);
    d->type = R_X86_64_JUMP_SLOT;
    d->sym = gs;
    d->got_kind = 2;
    d->got_off = 24 + 8 * (uint64_t)gs->plt_idx;
    d->is_rela_plt = 1;
}

static void note_dynrel_got(Link *l, Symbol *gs, int dynamic) {
    /* called once per symbol GOT slot when dynamic */
    if (gs->state == 2) {
        /* check not already added via got_reloc_done? mark with copy_got_idx */
        if (gs->copy_got_idx) return;
        gs->copy_got_idx = 1;
        sym_ensure_dynsym(l, gs);
        DynReloc *d = add_dynrel(l, 0);
        d->type = R_X86_64_GLOB_DAT;
        d->sym = gs;
        d->got_kind = 1;
        d->got_off = 8 * (uint64_t)gs->got_idx;
    } else if ((gs->state == 1 || gs->state == 3) && dynamic) {
        if (gs->copy_got_idx) return;
        gs->copy_got_idx = 1;
        DynReloc *d = add_dynrel(l, 0);
        d->type = R_X86_64_RELATIVE;
        d->sym = gs;
        d->got_kind = 1;
        d->got_off = 8 * (uint64_t)gs->got_idx;
    }
}

static int is_got_reloc(uint32_t t) {
    return t == R_X86_64_GOTPCREL || t == R_X86_64_GOTPCRELX ||
           t == R_X86_64_REX_GOTPCRELX || t == R_X86_64_GOT32 ||
           t == R_X86_64_GOT64 || t == R_X86_64_GOTPC32 ||
           t == R_X86_64_GOTPC64 || t == R_X86_64_GOTOFF64;
}

void reloc_prescan(Link *l) {
    int dynamic = l->opt.pie || l->opt.shared;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->shdrs) continue;
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA) continue;
            if (rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nisec) continue;
            InputSection *target = &f->isecs[ti];
            if (target->discarded || target->outsec < 0) continue;
            const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
            size_t n = rsh->sh_size / sizeof(Elf64_Rela);
            for (size_t ri = 0; ri < n; ri++) {
                const Elf64_Rela *r = &rels[ri];
                uint32_t type = ELF64_R_TYPE(r->r_info);
                uint32_t symidx = ELF64_R_SYM(r->r_info);
                if (type == R_X86_64_NONE) continue;
                SymRef sr;
                get_symref(f, symidx, &sr);

                if (is_got_reloc(type)) {
                    uint32_t slot = alloc_got_slot(l, f, symidx, &sr);
                    if (sr.is_local) {
                        if (dynamic && !sr.is_abs) {
                            DynReloc *d = add_dynrel(l, 0);
                            d->type = R_X86_64_RELATIVE;
                            d->is_local = 1;
                            d->local_isec = sr.isec;
                            d->local_value = sr.value;
                            d->got_kind = 1;
                            d->got_off = 8 * (uint64_t)slot;
                        }
                    } else {
                        note_dynrel_got(l, sr.gs, dynamic);
                    }
                    continue;
                }
                switch (type) {
                case R_X86_64_PLT32:
                    if (!sr.is_local && sr.gs->state == 2 && !sr.gs->is_copy) {
                        ensure_plt(l, sr.gs);
                    }
                    break;
                case R_X86_64_PC32:
                    if (!sr.is_local && sr.gs->state == 2 && !sr.gs->is_copy) {
                        if (sr.gs->type == STT_FUNC || sr.gs->type == STT_NOTYPE)
                            ensure_plt(l, sr.gs);
                        else
                            ensure_copy_reloc(l, sr.gs);
                    }
                    break;
                case R_X86_64_64:
                    if (dynamic) {
                        if (sr.is_local) {
                            if (!sr.is_abs) {
                                DynReloc *d = add_dynrel(l, 0);
                                d->type = R_X86_64_RELATIVE;
                                d->is_local = 1;
                                d->local_isec = sr.isec;
                                d->local_value = sr.value;
                                d->isec = target;
                                d->off = r->r_offset;
                                d->addend = (uint64_t)r->r_addend;
                            }
                        } else {
                            Symbol *gs = sr.gs;
                            if (gs->state == 2) {
                                sym_ensure_dynsym(l, gs);
                                DynReloc *d = add_dynrel(l, 0);
                                d->type = R_X86_64_64;
                                d->sym = gs;
                                d->isec = target;
                                d->off = r->r_offset;
                                d->addend = (uint64_t)r->r_addend;
                            } else if (gs->state == 1 || gs->state == 3) {
                                DynReloc *d = add_dynrel(l, 0);
                                d->type = R_X86_64_RELATIVE;
                                d->sym = gs;
                                d->isec = target;
                                d->off = r->r_offset;
                                d->addend = (uint64_t)r->r_addend;
                            }
                        }
                    }
                    break;
                case R_X86_64_32:
                case R_X86_64_32S:
                    if (!sr.is_local && sr.gs->state == 2)
                        ensure_copy_reloc(l, sr.gs);
                    break;
                default:
                    break;
                }
            }
        }
    }
    if (l->nplt && (l->opt.pie || l->opt.shared)) {
        /* GOTPLT[0] must hold &_DYNAMIC at runtime */
        DynReloc *d = add_dynrel(l, 0);
        d->type = R_X86_64_RELATIVE;
        d->got_kind = 2;
        d->got_off = 0;
        d->addend = 0;
        d->sym = NULL;
        /* mark as special: handled in dyn_finalize via got_kind==2 && sym==NULL */
        d->is_local = 0;
        d->local_isec = NULL;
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

void reloc_apply(Link *l) {
    if (!l->outbuf) die("internal: outbuf not built");
    uint64_t got_base = l->os[OS_GOT].vaddr;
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
            OutSection *tos = &l->os[target->outsec];
            const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
            size_t n = rsh->sh_size / sizeof(Elf64_Rela);
            for (size_t ri = 0; ri < n; ri++) {
                const Elf64_Rela *r = &rels[ri];
                uint32_t type = ELF64_R_TYPE(r->r_info);
                uint32_t symidx = ELF64_R_SYM(r->r_info);
                if (type == R_X86_64_NONE) continue;
                SymRef sr;
                get_symref(f, symidx, &sr);

                uint64_t P = tos->vaddr + target->out_off + r->r_offset;
                int64_t A = r->r_addend;
                uint64_t S = 0;
                uint64_t G = 0;
                int has_got = 0;

                if (sr.is_local) {
                    if (sr.is_abs) S = sr.value;
                    else S = local_addr(sr.isec, sr.value);
                } else if (sr.is_zero || sr.weak_undef) {
                    S = 0;
                } else {
                    Symbol *gs = sr.gs;
                    S = gs->final_addr;
                    if (gs->state == 2 && !gs->is_copy && gs->type == STT_NOTYPE)
                        S = gs->final_addr;
                }

                if (is_got_reloc(type)) {
                    has_got = 1;
                    if (sr.is_local) {
                        int slot = f->local_got[symidx];
                        if (slot < 0) die("internal: got slot missing for %s", f->path);
                        G = got_base + 8 * (uint64_t)slot;
                    } else if (sr.weak_undef || sr.is_zero) {
                        /* still allocated in prescan, but find index fallback */
                        if (sr.gs && sr.gs->got_idx >= 0)
                            G = got_base + 8 * (uint64_t)sr.gs->got_idx;
                        else
                            G = got_base;
                    } else {
                        int slot = sr.gs->got_idx;
                        if (slot < 0) die("internal: got slot missing for %s", sr.gs->name);
                        G = got_base + 8 * (uint64_t)slot;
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
                (void)has_got;
            }
        }
    }
}
