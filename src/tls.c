#include "tld.h"
#include <pthread.h>

typedef struct {
    int has_tls;
    uint64_t tls_begin;
    uint64_t tls_memsz;
    uint64_t tls_align;
    uint64_t dtp_addr;
    uint64_t tp_addr;
} TlsState;

static TlsState TS;
static pthread_mutex_t tls_mu = PTHREAD_MUTEX_INITIALIZER;
static int is_tls_reloc(uint32_t type);

int tls_reloc_type(uint32_t type) { return is_tls_reloc(type); }

static int is_tls_reloc(uint32_t type) {
    switch (type) {
    case R_X86_64_GOTTPOFF:
    case R_X86_64_TPOFF32:
    case R_X86_64_TPOFF64:
    case R_X86_64_DTPMOD64:
    case R_X86_64_DTPOFF32:
    case R_X86_64_DTPOFF64:
    case R_X86_64_TLSGD:
    case R_X86_64_TLSLD:
        return 1;
    default:
        return 0;
    }
}

static int is_tls_section(int outsec) {
    return outsec == OS_TDATA || outsec == OS_TBSS;
}

void tls_pre_layout(Link *l) {
    OutSection *os = l->os;
    memset(&TS, 0, sizeof(TS));
    if (!os[OS_TDATA].present && !os[OS_TBSS].present) return;
    uint64_t align = MAX(os[OS_TDATA].align, os[OS_TBSS].align);
    if (align < 1) align = 1;
    if (os[OS_TDATA].present) os[OS_TDATA].align = align;
    if (os[OS_TBSS].present) os[OS_TBSS].align = align;
}

void tls_prepare(Link *l) {
    OutSection *os = l->os;
    memset(&TS, 0, sizeof(TS));
    TS.has_tls = os[OS_TDATA].present || os[OS_TBSS].present;
    if (!TS.has_tls) return;
    uint64_t begin = os[OS_TDATA].present ? os[OS_TDATA].vaddr : os[OS_TBSS].vaddr;
    uint64_t end = begin;
    if (os[OS_TDATA].present) end = os[OS_TDATA].vaddr + os[OS_TDATA].size;
    if (os[OS_TBSS].present) {
        uint64_t tb_end = os[OS_TBSS].vaddr + os[OS_TBSS].size;
        if (tb_end > end) end = tb_end;
    }
    TS.tls_begin = begin;
    TS.tls_memsz = end - begin;
    TS.tls_align = MAX(os[OS_TDATA].align, os[OS_TBSS].align);
    if (TS.tls_align < 1) TS.tls_align = 1;
    TS.dtp_addr = begin;
    TS.tp_addr = ALIGN_UP(end, TS.tls_align);

    for (size_t i = 0; i < l->ndynrels; i++) {
        DynReloc *d = &l->dynrels[i];
        if (!d->is_local || !d->local_isec) continue;
        if (d->type != R_X86_64_TPOFF64 && d->type != R_X86_64_DTPOFF64) continue;
        OutSection *o = &l->os[d->local_isec->outsec];
        uint64_t vaddr = o->vaddr + d->local_isec->out_off + d->local_value;
        d->addend = vaddr - TS.tls_begin;
    }
}

void tls_write_phdr(Link *l, Elf64_Phdr *p) {
    OutSection *os = l->os;
    memset(p, 0, sizeof(*p));
    p->p_type = PT_TLS;
    p->p_flags = PF_R;
    int use_tdata = os[OS_TDATA].present;
    p->p_offset = use_tdata ? os[OS_TDATA].offset : os[OS_TBSS].offset;
    p->p_vaddr = use_tdata ? os[OS_TDATA].vaddr : os[OS_TBSS].vaddr;
    p->p_paddr = p->p_vaddr;
    p->p_filesz = os[OS_TDATA].size;
    p->p_memsz = TS.tls_memsz;
    p->p_align = TS.tls_align ? TS.tls_align : 1;
}

uint64_t tls_sym_st_value(Link *l, Symbol *s) {
    if (s->state == 1 && s->final_sec >= 0 && is_tls_section(s->final_sec) && TS.has_tls)
        return s->final_addr - TS.tls_begin;
    return s->final_addr;
}

int tls_got_value_symbol(Link *l, Symbol *s, uint64_t *out) {
    if (!TS.has_tls || s->state != 1) return 0;
    int tls = s->type == STT_TLS || (s->final_sec >= 0 && is_tls_section(s->final_sec));
    if (!tls) return 0;
    *out = l->opt.shared ? s->final_addr - TS.tls_begin : s->final_addr - TS.tp_addr;
    return 1;
}

int tls_got_value_local(Link *l, InputFile *f, uint32_t symidx, uint64_t *out) {
    if (!TS.has_tls || !f->syms || symidx >= f->nsyms) return 0;
    Elf64_Sym *es = &f->syms[symidx];
    uint32_t shndx = input_sym_shndx(f, es);
    int tls = ELF64_ST_TYPE(es->st_info) == STT_TLS;
    if (!tls && shndx < (uint32_t)f->nisec) {
        InputSection *is = &f->isecs[shndx];
        if (is_tls_section(is->outsec)) tls = 1;
    }
    if (!tls) return 0;
    if (shndx == SHN_ABS) {
        *out = es->st_value;
        return 1;
    }
    if (shndx >= (uint32_t)f->nisec) {
        *out = 0;
        return 1;
    }
    InputSection *is = &f->isecs[shndx];
    OutSection *o = &l->os[is->outsec];
    uint64_t vaddr = o->vaddr + is->out_off + es->st_value;
    *out = l->opt.shared ? vaddr - TS.tls_begin : vaddr - TS.tp_addr;
    return 1;
}

static DynReloc *tls_add_dynrel(Link *l) {
    if (l->ndynrels == l->cap_dynrels) {
        l->cap_dynrels = l->cap_dynrels ? l->cap_dynrels * 2 : 64;
        l->dynrels = xrealloc(l->dynrels, l->cap_dynrels * sizeof(DynReloc));
    }
    DynReloc *d = &l->dynrels[l->ndynrels++];
    memset(d, 0, sizeof(*d));
    return d;
}

static int get_tls_vaddr(Link *l, InputSection *sym_isec, uint64_t sym_value, int is_local,
                         int is_zero, int weak_undef, Symbol *gs, uint64_t *out) {
    if (is_zero || weak_undef) return 0;
    if (is_local) {
        if (!sym_isec || !is_tls_section(sym_isec->outsec)) return 0;
        OutSection *o = &l->os[sym_isec->outsec];
        *out = o->vaddr + sym_isec->out_off + sym_value;
        return 1;
    }
    if (!gs || gs->state != 1) return 0;
    if (gs->type == STT_TLS || (gs->final_sec >= 0 && is_tls_section(gs->final_sec))) {
        *out = gs->final_addr;
        return 1;
    }
    return 0;
}

static int tls_sym_defined(InputSection *sym_isec, Symbol *gs, int is_local,
                           int is_abs, int is_zero) {
    if (is_zero || is_abs) return 0;
    if (is_local) return sym_isec && is_tls_section(sym_isec->outsec);
    return gs && gs->state == 1 &&
           (gs->type == STT_TLS || (gs->final_sec >= 0 && is_tls_section(gs->final_sec)));
}

static void tls_gd_got_pair(Link *l, InputFile *f, uint32_t symidx, Symbol *gs,
                            InputSection *sym_isec, uint64_t sym_value,
                            int is_local, int need_offset, int *slot_out) {
    int slot;
    if (is_local) {
        slot = __atomic_load_n(&f->local_got[symidx], __ATOMIC_ACQUIRE);
        if (slot < 0) {
            pthread_mutex_lock(&tls_mu);
            slot = f->local_got[symidx];
            if (slot < 0) {
                slot = (int)l->ngot;
                l->ngot += 2;
                f->local_got[symidx] = slot;
                DynReloc *d = tls_add_dynrel(l);
                d->type = R_X86_64_DTPMOD64;
                d->is_local = 1;
                d->local_isec = sym_isec;
                d->local_value = sym_value;
                d->got_kind = 1;
                d->got_off = 8 * (uint64_t)slot;
                if (need_offset) {
                    DynReloc *d2 = tls_add_dynrel(l);
                    d2->type = R_X86_64_DTPOFF64;
                    d2->is_local = 1;
                    d2->local_isec = sym_isec;
                    d2->local_value = sym_value;
                    d2->got_kind = 1;
                    d2->got_off = 8 * (uint64_t)(slot + 1);
                }
            }
            pthread_mutex_unlock(&tls_mu);
        }
    } else {
        pthread_mutex_lock(&tls_mu);
        slot = gs->got_idx;
        if (slot < 0) {
            slot = (int)l->ngot;
            l->ngot += 2;
            gs->got_idx = slot;
            if (gs->state == 2) sym_ensure_dynsym(l, gs);
            else if (gs->state == 1 && l->opt.shared) sym_ensure_dynsym(l, gs);
            DynReloc *d = tls_add_dynrel(l);
            d->type = R_X86_64_DTPMOD64;
            d->sym = gs;
            d->got_kind = 1;
            d->got_off = 8 * (uint64_t)slot;
            if (need_offset) {
                DynReloc *d2 = tls_add_dynrel(l);
                d2->type = R_X86_64_DTPOFF64;
                d2->sym = gs;
                d2->got_kind = 1;
                d2->got_off = 8 * (uint64_t)(slot + 1);
            }
        }
        pthread_mutex_unlock(&tls_mu);
    }
    *slot_out = slot;
}

int tls_reloc_prescan(Link *l, InputFile *f, InputSection *target, const Elf64_Rela *r,
                      Symbol *gs, InputSection *sym_isec, uint64_t sym_value,
                      int is_local, int is_abs, int is_zero, int weak_undef) {
    uint32_t type = ELF64_R_TYPE(r->r_info);
    uint32_t symidx = ELF64_R_SYM(r->r_info);
    if (!is_tls_reloc(type)) return 0;
    if (type == R_X86_64_TPOFF32 || type == R_X86_64_TPOFF64 || type == R_X86_64_DTPOFF32)
        return 1;
    if (type == R_X86_64_TLSGD || type == R_X86_64_TLSLD) {
        int defined = tls_sym_defined(sym_isec, gs, is_local, is_abs, is_zero);
        int relaxable = !l->opt.shared && defined && !weak_undef;
        if (relaxable && type == R_X86_64_TLSLD) {
            const uint8_t *p = target && target->data && r->r_offset >= 4 &&
                               r->r_offset + 8 <= target->size
                                   ? target->data + r->r_offset : NULL;
            relaxable = p && p[-4] == 0x66 && p[-3] == 0x48 && p[-2] == 0x8d &&
                        p[4] == 0x66 && p[5] == 0x66 && p[6] == 0x48 && p[7] == 0xe8;
        }
        if (relaxable) return 1;
        int slot;
        tls_gd_got_pair(l, f, symidx, gs, sym_isec, sym_value, is_local,
                        type == R_X86_64_TLSGD, &slot);
        (void)slot;
        return 1;
    }
    if (type == R_X86_64_GOTTPOFF) {
        if (is_zero || weak_undef) return 1;
        if (is_local) {
            int slot = __atomic_load_n(&f->local_got[symidx], __ATOMIC_ACQUIRE);
            if (slot < 0) {
                pthread_mutex_lock(&tls_mu);
                slot = f->local_got[symidx];
                if (slot < 0) {
                    slot = (int)l->ngot++;
                    f->local_got[symidx] = slot;
                    if (l->nlocal_got_refs == l->cap_local_got_refs) {
                        l->cap_local_got_refs = l->cap_local_got_refs ? l->cap_local_got_refs * 2 : 32;
                        l->local_got_refs = xrealloc(l->local_got_refs,
                                                     l->cap_local_got_refs * sizeof(LocalGotRef));
                    }
                    LocalGotRef *lr = &l->local_got_refs[l->nlocal_got_refs++];
                    lr->f = f;
                    lr->symidx = symidx;
                    lr->slot = (uint32_t)slot;
                    if (l->opt.shared) {
                        DynReloc *d = tls_add_dynrel(l);
                        d->type = R_X86_64_TPOFF64;
                        d->is_local = 1;
                        d->local_isec = sym_isec;
                        d->local_value = sym_value;
                        d->got_kind = 1;
                        d->got_off = 8 * (uint64_t)slot;
                    }
                }
                pthread_mutex_unlock(&tls_mu);
            }
        } else if (gs) {
            if (__atomic_load_n(&gs->got_idx, __ATOMIC_ACQUIRE) < 0) {
                pthread_mutex_lock(&tls_mu);
                if (gs->got_idx < 0) {
                    int slot = (int)l->ngot++;
                    gs->got_idx = slot;
                    if (gs->state == 2) {
                        sym_ensure_dynsym(l, gs);
                        DynReloc *d = tls_add_dynrel(l);
                        d->type = R_X86_64_TPOFF64;
                        d->sym = gs;
                        d->got_kind = 1;
                        d->got_off = 8 * (uint64_t)slot;
                    } else if (l->opt.shared && gs->state == 1) {
                        DynReloc *d = tls_add_dynrel(l);
                        d->type = R_X86_64_TPOFF64;
                        d->is_local = 1;
                        d->local_isec = gs->isec;
                        d->local_value = gs->value;
                        d->got_kind = 1;
                        d->got_off = 8 * (uint64_t)slot;
                    }
                }
                pthread_mutex_unlock(&tls_mu);
            }
        }
        return 1;
    }
    if (type == R_X86_64_DTPMOD64) {
        if (is_zero || weak_undef) return 1;
        if (!is_local && gs && gs->state == 2) {
            pthread_mutex_lock(&tls_mu);
            sym_ensure_dynsym(l, gs);
            DynReloc *d = tls_add_dynrel(l);
            d->type = R_X86_64_DTPMOD64;
            d->sym = gs;
            d->isec = target;
            d->off = r->r_offset;
            pthread_mutex_unlock(&tls_mu);
        } else if (l->opt.shared) {
            pthread_mutex_lock(&tls_mu);
            DynReloc *d = tls_add_dynrel(l);
            d->type = R_X86_64_DTPMOD64;
            d->is_local = 1;
            d->isec = target;
            d->off = r->r_offset;
            pthread_mutex_unlock(&tls_mu);
        }
        return 1;
    }
    if (type == R_X86_64_DTPOFF64) {
        if (is_zero || weak_undef) return 1;
        if (!is_local && gs && gs->state == 2) {
            pthread_mutex_lock(&tls_mu);
            sym_ensure_dynsym(l, gs);
            DynReloc *d = tls_add_dynrel(l);
            d->type = R_X86_64_DTPOFF64;
            d->sym = gs;
            d->isec = target;
            d->off = r->r_offset;
            d->addend = (uint64_t)r->r_addend;
            pthread_mutex_unlock(&tls_mu);
        }
        return 1;
    }
    return 1;
}

static void tls_write_bytes(Link *l, uint64_t vaddr, const void *p, size_t n) {
    uint64_t off = vaddr - l->base_addr;
    if (off + n > l->outbuf_size) die("internal: TLS write past output");
    memcpy(l->outbuf + off, p, n);
}

int tls_reloc_apply(Link *l, InputFile *f, InputSection *target, const Elf64_Rela *r,
                    Symbol *gs, InputSection *sym_isec, uint64_t sym_value,
                    int is_local, int is_abs, int is_zero, int weak_undef,
                    uint64_t P, int64_t A) {
    uint32_t type = ELF64_R_TYPE(r->r_info);
    uint32_t symidx = ELF64_R_SYM(r->r_info);
    if (!is_tls_reloc(type)) return 0;

    uint64_t svaddr = 0;
    int defined = get_tls_vaddr(l, sym_isec, sym_value, is_local, is_zero, weak_undef, gs, &svaddr);
    uint64_t undef_val = is_zero || weak_undef ? (uint64_t)A : 0;

    switch (type) {
    case R_X86_64_GOTTPOFF: {
        if (is_zero || weak_undef) {
            tls_write_bytes(l, P, &undef_val, 4);
            break;
        }
        uint64_t slot;
        if (is_local) {
            int s = f->local_got[symidx];
            if (s < 0) die("%s: internal: TLS GOT slot missing", f->path);
            slot = (uint64_t)s;
        } else if (gs && gs->got_idx >= 0) {
            slot = (uint64_t)gs->got_idx;
        } else {
            slot = 0;
        }
        uint64_t G = l->os[OS_GOT].vaddr + 8 * slot;
        int64_t v = (int64_t)(G + (uint64_t)A - P);
        if (v < INT32_MIN || v > INT32_MAX) die("%s: GOTTPOFF out of range", f->path);
        int32_t v32 = (int32_t)v;
        tls_write_bytes(l, P, &v32, 4);
        break;
    }
    case R_X86_64_TPOFF32:
    case R_X86_64_TPOFF64: {
        if (!defined) {
            if (is_zero || weak_undef) {
                tls_write_bytes(l, P, &undef_val, type == R_X86_64_TPOFF32 ? 4 : 8);
                break;
            }
            die("%s: %s relocation against imported TLS symbol '%s'", f->path,
                type == R_X86_64_TPOFF32 ? "TPOFF32" : "TPOFF64",
                gs ? gs->name : "(local)");
        }
        if (l->opt.shared)
            die("%s: %s relocation against TLS symbol '%s' in shared object", f->path,
                type == R_X86_64_TPOFF32 ? "TPOFF32" : "TPOFF64",
                gs ? gs->name : "(local)");
        if (!TS.has_tls) die("%s: TLS relocation without TLS sections", f->path);
        int64_t off = (int64_t)(svaddr - TS.tp_addr) + A;
        if (type == R_X86_64_TPOFF32) {
            if (off < INT32_MIN || off > INT32_MAX)
                die("%s: TPOFF32 overflow", f->path);
            int32_t v = (int32_t)off;
            tls_write_bytes(l, P, &v, 4);
        } else {
            uint64_t v = (uint64_t)off;
            tls_write_bytes(l, P, &v, 8);
        }
        break;
    }
    case R_X86_64_DTPMOD64: {
        uint64_t v = 0;
        if (defined && !l->opt.shared) v = 1 + (uint64_t)A;
        else if (!defined && (is_zero || weak_undef)) v = (uint64_t)A;
        tls_write_bytes(l, P, &v, 8);
        break;
    }
    case R_X86_64_DTPOFF32:
    case R_X86_64_DTPOFF64: {
        if (defined) {
            uint64_t off = (svaddr - TS.tls_begin) + (uint64_t)A;
            if (type == R_X86_64_DTPOFF32) {
                uint32_t v = (uint32_t)off;
                tls_write_bytes(l, P, &v, 4);
            } else {
                tls_write_bytes(l, P, &off, 8);
            }
            break;
        }
        if (is_zero || weak_undef) {
            uint64_t v = (uint64_t)A;
            tls_write_bytes(l, P, &v, type == R_X86_64_DTPOFF32 ? 4 : 8);
            break;
        }
        if (type == R_X86_64_DTPOFF32)
            die("%s: DTPOFF32 relocation against imported TLS symbol '%s'", f->path,
                gs ? gs->name : "(local)");
        uint64_t zero = 0;
        tls_write_bytes(l, P, &zero, 8);
        break;
    }
    case R_X86_64_TLSGD: {
        if (!l->opt.shared && defined && !weak_undef) {
            if (!TS.has_tls) die("%s: TLS relocation without TLS sections", f->path);
            uint64_t start = P - 4;
            if (start < l->base_addr) die("%s: TLSGD relocation at start of section", f->path);
            uint64_t off = start - l->base_addr;
            if (off + 16 > l->outbuf_size) die("%s: TLSGD out of range", f->path);
            const uint8_t *cur = l->outbuf + off;
            if (cur[0] != 0x66 || cur[1] != 0x48 || cur[2] != 0x8d ||
                cur[8] != 0x66 || cur[9] != 0x66 || cur[10] != 0x48 || cur[11] != 0xe8)
                die("%s: unsupported TLS GD sequence", f->path);
            int64_t tpoff = (int64_t)(svaddr - TS.tp_addr);
            if (tpoff < INT32_MIN || tpoff > INT32_MAX) die("%s: TLS offset overflow", f->path);
            uint8_t seq[16] = { 0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0,
                                0x48, 0x8d, 0x80, 0, 0, 0, 0 };
            int32_t v32 = (int32_t)tpoff;
            memcpy(seq + 12, &v32, 4);
            tls_write_bytes(l, start, seq, 16);
            break;
        }
        uint64_t slot;
        if (is_local) {
            int s = f->local_got[symidx];
            if (s < 0) die("%s: internal: TLS GD slot missing", f->path);
            slot = (uint64_t)s;
        } else if (gs && gs->got_idx >= 0) {
            slot = (uint64_t)gs->got_idx;
        } else {
            die("%s: internal: TLS GD pair missing", f->path);
        }
        uint64_t G = l->os[OS_GOT].vaddr + 8 * slot;
        int64_t v = (int64_t)(G + (uint64_t)A - P);
        if (v < INT32_MIN || v > INT32_MAX) die("%s: TLSGD out of range", f->path);
        int32_t v32 = (int32_t)v;
        tls_write_bytes(l, P, &v32, 4);
        break;
    }
    case R_X86_64_TLSLD: {
        if (!l->opt.shared && TS.has_tls) {
            uint64_t off = P - l->base_addr;
            const uint8_t *cur = l->outbuf + off;
            if (off >= 4 && cur[-4] == 0x66 && cur[-3] == 0x48 && cur[-2] == 0x8d &&
                cur[4] == 0x66 && cur[5] == 0x66 && cur[6] == 0x48 && cur[7] == 0xe8) {
                if (TS.tp_addr > INT32_MAX) die("%s: TLS offset overflow", f->path);
                uint8_t seq[16] = { 0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0,
                                    0x48, 0x2d, 0, 0, 0, 0, 0x90 };
                int32_t tp32 = (int32_t)TS.tp_addr;
                memcpy(seq + 11, &tp32, 4);
                tls_write_bytes(l, P - 4, seq, 16);
                break;
            }
        }
        int s = f->local_got[symidx];
        if (s < 0 && gs && gs->got_idx >= 0) s = gs->got_idx;
        if (s < 0) die("%s: internal: TLS LD pair missing", f->path);
        uint64_t G = l->os[OS_GOT].vaddr + 8 * (uint64_t)s;
        int64_t v = (int64_t)(G + (uint64_t)A - P);
        if (v < INT32_MIN || v > INT32_MAX) die("%s: TLSLD out of range", f->path);
        int32_t v32 = (int32_t)v;
        tls_write_bytes(l, P, &v32, 4);
        break;
    }
    default:
        return 0;
    }
    return 1;
}
