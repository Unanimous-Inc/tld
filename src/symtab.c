#include "tld.h"

void symtab_prepare(Link *l) {
    if (!l->opt.emit_symtab) return;
    Buf str = {0};
    buf_append_u8(&str, 0);
    size_t count = 0;
    for (size_t b = 0; b < l->sym_buckets_size; b++) {
        for (Symbol *s = l->sym_buckets[b]; s; s = s->next) {
            if (s->state == 5) continue;
            if (s->state == 0 && s->binding != STB_WEAK) continue;
            if (s->visibility == STV_HIDDEN && s->state == 1) continue;
            if (l->nout_syms == l->cap_out_syms) {
                l->cap_out_syms = l->cap_out_syms ? l->cap_out_syms * 2 : 256;
                l->out_syms = xrealloc(l->out_syms, l->cap_out_syms * sizeof(Symbol *));
            }
            l->out_syms[l->nout_syms++] = s;
            s->symtab_off = (uint32_t)str.len;
            buf_append_str(&str, s->name);
            buf_append_u8(&str, 0);
            count++;
        }
    }
    l->os[OS_STRTAB].gen = str;
    l->os[OS_STRTAB].size = str.len;
    l->os[OS_SYMTAB].size = (count + 1) * 24;
}

void symtab_finalize(Link *l) {
    if (!l->opt.emit_symtab) return;
    if (!l->os[OS_SYMTAB].size) return;
    Buf b = {0};
    buf_zero(&b, l->os[OS_SYMTAB].size);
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
            es.st_value = s->final_addr;
            es.st_size = s->state == 3 ? s->common_size : s->dso_size;
            es.st_info = ELF64_ST_INFO(bind, type);
        } else if (s->state == 1) {
            if (s->abs_sec == SHN_ABS) es.st_shndx = SHN_ABS;
            else if (s->final_sec >= 0 && l->os[s->final_sec].shndx > 0)
                es.st_shndx = (uint16_t)l->os[s->final_sec].shndx;
            else es.st_shndx = SHN_ABS;
            es.st_value = s->final_addr;
            es.st_size = s->sym_size;
            es.st_info = ELF64_ST_INFO(bind, type);
        } else {
            es.st_shndx = SHN_UNDEF;
            es.st_info = ELF64_ST_INFO(STB_WEAK, type);
        }
        es.st_other = s->visibility;
        buf_put(&b, (i + 1) * 24, &es, 24);
    }
    l->os[OS_SYMTAB].gen = b;
}
