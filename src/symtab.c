#include "tld.h"

void symtab_prepare(Link *l) {
    if (!l->opt.emit_symtab) return;
    size_t strsize = 1;
    size_t count = 0;
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s->state == 5 || s->state == 6) continue;
        if (s->state == 0 && s->binding != STB_WEAK) continue;
        if (s->visibility == STV_HIDDEN && s->state == 1) continue;
        strsize += (size_t)s->name_len + 1;
        count++;
    }
    uint8_t *strp = thread_alloc(strsize);
    size_t pos = 1;
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s->state == 5 || s->state == 6) continue;
        if (s->state == 0 && s->binding != STB_WEAK) continue;
        if (s->visibility == STV_HIDDEN && s->state == 1) continue;
        if (l->nout_syms == l->cap_out_syms) {
            l->cap_out_syms = l->cap_out_syms ? l->cap_out_syms * 2 : 256;
            l->out_syms = xrealloc(l->out_syms, l->cap_out_syms * sizeof(Symbol *));
        }
        l->out_syms[l->nout_syms++] = s;
        s->symtab_off = (uint32_t)pos;
        memcpy(strp + pos, s->name, s->name_len);
        pos += (size_t)s->name_len + 1;
    }
    Buf str = { .p = strp, .len = strsize, .cap = strsize };
    l->os[OS_STRTAB].gen = str;
    l->os[OS_STRTAB].size = strsize;
    l->os[OS_SYMTAB].size = (count + 1) * 24;
}

void symtab_finalize(Link *l) {
    if (!l->opt.emit_symtab) return;
    if (!l->os[OS_SYMTAB].size) return;
    size_t tabsize = l->os[OS_SYMTAB].size;
    uint8_t *tabp = thread_alloc(tabsize);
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
        memcpy(tabp + (i + 1) * 24, &es, 24);
    }
    Buf b = { .p = tabp, .len = tabsize, .cap = tabsize };
    l->os[OS_SYMTAB].gen = b;
}
