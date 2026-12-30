#include "tld.h"

static int retain_has(Link *l, const char *name) {
    for (size_t i = 0; i < l->nretain_syms; i++)
        if (strcmp(l->retain_syms[i], name) == 0) return 1;
    return 0;
}

static int global_sym_eligible(Link *l, Symbol *s) {
    if (s->state == 5 || s->state == 6) return 0;
    if (s->state == 0 && s->binding != STB_WEAK) return 0;
    if (s->visibility == STV_HIDDEN && s->state == 1) return 0;
    if (l->nretain_syms && !retain_has(l, s->name)) return 0;
    return 1;
}

static int local_sym_eligible(Link *l, const char *name, size_t len, uint8_t type) {
    if (l->nretain_syms) return 0;
    if (l->opt.discard_all) return 0;
    if (type == STT_SECTION) return 0;
    if (!l->opt.discard_none && len >= 2 && name[0] == '.' && name[1] == 'L') return 0;
    return 1;
}

static int outsec_present_for_symtab(Link *l, int id) {
    if (id == OS_COMMENT) return 0;
    if (id == OS_SHSTRTAB) return 1;
    OutSection *o = &l->os[id];
    if (o->size > 0 || o->nins > 0 || o->gen.len > 0) return 1;
    if (id == OS_INTERP && l->has_dynamic && l->opt.dynamic_linker &&
        !l->opt.shared && !l->opt.no_dynamic_linker)
        return 1;
    return 0;
}

void symtab_prepare(Link *l) {
    if (!l->opt.emit_symtab) return;
    int nsyms_sec = 0;
    if (l->opt.emit_relocs) {
        for (int id = 0; id < OS_COUNT; id++) {
            if (!outsec_present_for_symtab(l, id)) continue;
            l->os_secsym[id] = ++nsyms_sec;
        }
    }
    l->nsymtab_secsyms = nsyms_sec;
    size_t strsize = 1;
    size_t count = 0;

    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (!global_sym_eligible(l, s)) continue;
        strsize += (size_t)s->name_len + 1;
        count++;
    }
    if (!l->nretain_syms && !l->opt.discard_all) {
        for (size_t oi = 0; oi < l->nordered; oi++) {
            InputFile *f = l->ordered[oi];
            if (!f->is_obj || !f->syms || !f->strtab) continue;
            size_t nlocal = f->nsyms - f->nglobal_entries;
            for (size_t i = 1; i < nlocal; i++) {
                Elf64_Sym *es = &f->syms[i];
                if (es->st_name == 0) continue;
                const char *name = f->strtab + es->st_name;
                size_t nlen = strlen(name);
                if (!nlen) continue;
                uint8_t type = ELF64_ST_TYPE(es->st_info);
                if (!local_sym_eligible(l, name, nlen, type)) continue;
                uint32_t shndx = input_sym_shndx(f, es);
                if (shndx != SHN_ABS) {
                    if (shndx == SHN_UNDEF || shndx == SHN_COMMON) continue;
                    if (shndx >= (uint32_t)f->nisec) continue;
                    InputSection *is = &f->isecs[shndx];
                    if (is->discarded || is->outsec < 0) continue;
                }
                strsize += nlen + 1;
                count++;
            }
        }
    }

    uint8_t *strp = thread_alloc(strsize);
    strp[0] = 0;
    size_t pos = 1;
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (!global_sym_eligible(l, s)) continue;
        if (l->nout_syms == l->cap_out_syms) {
            l->cap_out_syms = l->cap_out_syms ? l->cap_out_syms * 2 : 256;
            l->out_syms = xrealloc(l->out_syms, l->cap_out_syms * sizeof(Symbol *));
        }
        l->out_syms[l->nout_syms++] = s;
        s->symtab_off = (uint32_t)pos;
        memcpy(strp + pos, s->name, s->name_len);
        pos += (size_t)s->name_len + 1;
    }
    if (!l->nretain_syms && !l->opt.discard_all) {
        for (size_t oi = 0; oi < l->nordered; oi++) {
            InputFile *f = l->ordered[oi];
            if (!f->is_obj || !f->syms || !f->strtab) continue;
            size_t nlocal = f->nsyms - f->nglobal_entries;
            for (size_t i = 1; i < nlocal; i++) {
                Elf64_Sym *es = &f->syms[i];
                if (es->st_name == 0) continue;
                const char *name = f->strtab + es->st_name;
                size_t nlen = strlen(name);
                if (!nlen) continue;
                uint8_t type = ELF64_ST_TYPE(es->st_info);
                if (!local_sym_eligible(l, name, nlen, type)) continue;
                InputSection *is = NULL;
                uint32_t shndx = input_sym_shndx(f, es);
                if (shndx != SHN_ABS) {
                    if (shndx == SHN_UNDEF || shndx == SHN_COMMON) continue;
                    if (shndx >= (uint32_t)f->nisec) continue;
                    is = &f->isecs[shndx];
                    if (is->discarded || is->outsec < 0) continue;
                }
                if (l->nlocal_out_syms == l->cap_local_out_syms) {
                    l->cap_local_out_syms = l->cap_local_out_syms ? l->cap_local_out_syms * 2 : 128;
                    l->local_out_syms = xrealloc(l->local_out_syms, l->cap_local_out_syms * sizeof(LocalSymOut));
                }
                LocalSymOut *lo = &l->local_out_syms[l->nlocal_out_syms++];
                memset(lo, 0, sizeof(*lo));
                lo->name = name;
                lo->name_len = (uint32_t)nlen;
                lo->symtab_off = (uint32_t)pos;
                lo->file = f;
                lo->isec = is;
                lo->value = es->st_value;
                lo->size = es->st_size;
                lo->type = type;
                lo->other = es->st_other;
                lo->is_abs = input_sym_shndx(f, es) == SHN_ABS;
                memcpy(strp + pos, name, nlen);
                pos += nlen + 1;
            }
        }
    }

    Buf str = { .p = strp, .len = strsize, .cap = strsize };
    l->os[OS_STRTAB].gen = str;
    l->os[OS_STRTAB].size = strsize;
    l->os[OS_SYMTAB].size = (size_t)(nsyms_sec + 1 + count) * 24;
    l->symtab_first_global = 1 + nsyms_sec + l->nlocal_out_syms;
}

void symtab_finalize(Link *l) {
    if (!l->opt.emit_symtab) return;
    if (!l->os[OS_SYMTAB].size) return;
    size_t tabsize = l->os[OS_SYMTAB].size;
    uint8_t *tabp = thread_alloc(tabsize);
    for (int id = 0; id < OS_COUNT; id++) {
        int idx = l->os_secsym[id];
        if (!idx) continue;
        Elf64_Sym es;
        memset(&es, 0, sizeof(es));
        es.st_info = ELF64_ST_INFO(STB_LOCAL, STT_SECTION);
        es.st_shndx = (uint16_t)l->os[id].shndx;
        memcpy(tabp + (size_t)idx * 24, &es, 24);
    }
    size_t idx = 1 + (size_t)l->nsymtab_secsyms;
    for (size_t i = 0; i < l->nlocal_out_syms; i++) {
        LocalSymOut *lo = &l->local_out_syms[i];
        Elf64_Sym es;
        memset(&es, 0, sizeof(es));
        es.st_name = lo->symtab_off;
        es.st_info = ELF64_ST_INFO(STB_LOCAL, lo->type ? lo->type : STT_NOTYPE);
        es.st_other = lo->other;
        es.st_size = lo->size;
        if (lo->is_abs) {
            es.st_shndx = SHN_ABS;
            es.st_value = lo->value;
        } else if (lo->isec) {
            OutSection *o = &l->os[lo->isec->outsec];
            es.st_shndx = o->shndx > 0 ? (uint16_t)o->shndx : SHN_ABS;
            es.st_value = o->vaddr + lo->isec->out_off + lo->value;
        } else {
            es.st_shndx = SHN_ABS;
            es.st_value = lo->value;
        }
        memcpy(tabp + idx * 24, &es, 24);
        idx++;
    }
    l->symtab_first_global = (int)idx;
    for (size_t i = 0; i < l->nout_syms; i++) {
        Symbol *s = l->out_syms[i];
        Elf64_Sym es;
        memset(&es, 0, sizeof(es));
        es.st_name = s->symtab_off;
        uint8_t bind = s->binding ? s->binding : STB_GLOBAL;
        uint8_t type = s->type ? s->type : STT_NOTYPE;
        if (s->state == 2 && !s->is_copy) {
            es.st_shndx = SHN_UNDEF;
            es.st_info = ELF64_ST_INFO(bind, type);
        } else if (s->state == 3 || s->state == 4 || s->is_copy) {
            es.st_shndx = (uint16_t)l->os[OS_BSS].shndx;
            es.st_value = tls_sym_st_value(l, s);
            es.st_size = s->state == 3 ? s->common_size : s->dso_size;
            es.st_info = ELF64_ST_INFO(bind, type);
        } else if (s->state == 1) {
            if (s->abs_sec == SHN_ABS) es.st_shndx = SHN_ABS;
            else if (s->final_sec >= 0 && l->os[s->final_sec].shndx > 0)
                es.st_shndx = (uint16_t)l->os[s->final_sec].shndx;
            else es.st_shndx = SHN_ABS;
            es.st_value = (s->type == STT_GNU_IFUNC)
                            ? s->resolver_addr : tls_sym_st_value(l, s);
            es.st_size = s->sym_size;
            es.st_info = ELF64_ST_INFO(bind, type);
        } else {
            es.st_shndx = SHN_UNDEF;
            es.st_info = ELF64_ST_INFO(STB_WEAK, type);
        }
        es.st_other = s->visibility;
        s->out_sym_idx = (int)idx;
        memcpy(tabp + idx * 24, &es, 24);
        idx++;
    }
    Buf b = { .p = tabp, .len = tabsize, .cap = tabsize };
    l->os[OS_SYMTAB].gen = b;
}
