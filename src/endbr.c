#include "tld.h"

static void endbr_restore(Link *l, InputSection *is, uint64_t val) {
    if (!l->outbuf || !is || is->discarded || is->folded || is->outsec < 0) return;
    if (!(is->flags & SHF_EXECINSTR) || is->type == SHT_NOBITS || !is->data) return;
    if (val + 4 > is->size || val + 4 > is->copy_size) return;
    static const uint8_t landing[4] = { 0xf3, 0x0f, 0x1e, 0xfa };
    if (memcmp(is->data + val, landing, 4) != 0) return;
    OutSection *o = &l->os[is->outsec];
    uint64_t off = o->offset + is->out_off + val;
    if (off + 4 > l->file_size) return;
    memcpy(l->outbuf + off, landing, 4);
}

void rewrite_endbr(Link *l) {
    if (l->machine != EM_X86_64 || !l->outbuf) return;
    static const uint8_t landing[4] = { 0xf3, 0x0f, 0x1e, 0xfa };
    static const uint8_t nop[4] = { 0x0f, 0x1f, 0x40, 0x00 };
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s->state != 1 || s->type != STT_FUNC || s->binding == STB_LOCAL) continue;
        InputSection *is = s->isec;
        if (!is || is->discarded || is->folded || is->outsec < 0) continue;
        if (!(is->flags & SHF_EXECINSTR) || is->type == SHT_NOBITS || !is->data) continue;
        if (s->value + 4 > is->copy_size) continue;
        OutSection *o = &l->os[is->outsec];
        uint64_t off = o->offset + is->out_off + s->value;
        if (off + 4 > l->file_size) continue;
        if (memcmp(l->outbuf + off, landing, 4) == 0)
            memcpy(l->outbuf + off, nop, 4);
    }
    /* Restore landing pads where an address is taken or the loader sees it. */
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->shdrs) continue;
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nisec) continue;
            InputSection *target = &f->isecs[ti];
            if (target->discarded || target->folded || target->outsec < 0) continue;
            const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
            size_t n = rsh->sh_size / sizeof(Elf64_Rela);
            for (size_t ri = 0; ri < n; ri++) {
                const Elf64_Rela *r = &rels[ri];
                uint32_t type = ELF64_R_TYPE(r->r_info);
                if (type == R_X86_64_NONE || type == R_X86_64_PLT32 || type == R_X86_64_PC32)
                    continue;
                uint32_t symidx = ELF64_R_SYM(r->r_info);
                if (symidx == 0 || symidx >= f->nsyms) continue;
                Elf64_Sym *es = &f->syms[symidx];
                if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) {
                    if (es->st_shndx == SHN_ABS || es->st_shndx >= (uint32_t)f->nisec) continue;
                    InputSection *is = &f->isecs[es->st_shndx];
                    uint64_t val = es->st_value;
                    if (ELF64_ST_TYPE(es->st_info) == STT_SECTION) val += (uint64_t)r->r_addend;
                    endbr_restore(l, is, val);
                } else {
                    Symbol *gs = f->symmap[symidx];
                    if (!gs) gs = sym_find(f->strtab + es->st_name);
                    if (gs && gs->isec) endbr_restore(l, gs->isec, gs->value);
                }
            }
        }
    }
    const char *entry = l->opt.entry ? l->opt.entry : "_start";
    Symbol *es = sym_find(entry);
    if (es) endbr_restore(l, es->isec, es->value);
    if (l->opt.init_sym) {
        Symbol *s = sym_find(l->opt.init_sym);
        if (s) endbr_restore(l, s->isec, s->value);
    }
    if (l->opt.fini_sym) {
        Symbol *s = sym_find(l->opt.fini_sym);
        if (s) endbr_restore(l, s->isec, s->value);
    }
    for (size_t i = 0; i < l->ndynsyms; i++) {
        Symbol *s = l->dynsyms[i];
        if (s->is_exported) endbr_restore(l, s->isec, s->value);
    }
}
