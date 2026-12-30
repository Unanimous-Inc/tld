#include "tld.h"

/* Relocatable output (-r / -i / --relocatable).
 *
 * Combines input object files into one ET_REL object: sections of the same
 * name are merged, symbols are rewritten into the output symbol table, and
 * relocations are copied with adjusted offsets and symbol indices.  No
 * relocations are applied (merge, do not relocate).
 */

typedef struct {
    const char *name;
    uint32_t type;
    uint64_t flags;
    uint64_t align;
    uint64_t entsize;
    uint64_t size;
    uint64_t foff;
    uint64_t rela_foff;
    int shndx;
    int rela_shndx;
    int secsym_idx;
    int has_rela;
    int eh_term;
    InputSection **mem;
    size_t nmem, cap;
    Buf data;
    Buf rela;
} MSec;

typedef struct {
    InputFile *f;
    int *sec_map;   /* per input section -> MSec index, or -1 */
    int *loc_sym;   /* per input symbol -> output symtab index, or -1 */
} FileMap;

typedef struct {
    Symbol **keys;
    int *vals;
    size_t cap;
    size_t count;
} SymMap;

typedef struct {
    MSec *secs;
    size_t nsec, cap;
    FileMap *fmaps;
    size_t nfiles;
    SymMap symmap;
    Buf symtab;
    Buf strtab;
    int first_global;
} RCtx;

static int is_mergeable_section(const InputSection *is) {
    if (!is || is->discarded) return 0;
    if (is->type == SHT_NULL || is->type == SHT_SYMTAB || is->type == SHT_STRTAB ||
        is->type == SHT_RELA || is->type == SHT_REL || is->type == SHT_GROUP ||
        is->type == SHT_SYMTAB_SHNDX)
        return 0;
    if (!is->name || !is->name[0]) return 0;
    return 1;
}

static MSec *msec_find(RCtx *c, const char *name, uint32_t type, uint64_t flags) {
    for (size_t i = 0; i < c->nsec; i++) {
        MSec *m = &c->secs[i];
        if (m->type == type && m->flags == flags && strcmp(m->name, name) == 0)
            return m;
    }
    return NULL;
}

static MSec *msec_add(RCtx *c, InputSection *is) {
    MSec *m = msec_find(c, is->name, is->type, is->flags);
    if (!m) {
        if (c->nsec == c->cap) {
            c->cap = c->cap ? c->cap * 2 : 32;
            c->secs = xrealloc(c->secs, c->cap * sizeof(MSec));
        }
        m = &c->secs[c->nsec++];
        memset(m, 0, sizeof(*m));
        m->name = xstrdup(is->name);
        m->type = is->type;
        m->flags = is->flags;
        m->align = is->align ? is->align : 1;
        m->entsize = is->entsize;
        m->shndx = -1;
        m->rela_shndx = -1;
    }
    if (m->nmem == m->cap) {
        m->cap = m->cap ? m->cap * 2 : 8;
        m->mem = xrealloc(m->mem, m->cap * sizeof(InputSection *));
    }
    m->mem[m->nmem++] = is;
    return m;
}

static int find_msec_idx(RCtx *c, MSec *m) {
    return (int)(m - c->secs);
}

static void build_section_list(RCtx *c, Link *l) {
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs) continue;
        c->fmaps = xrealloc(c->fmaps, (c->nfiles + 1) * sizeof(FileMap));
        FileMap *fm = &c->fmaps[c->nfiles++];
        memset(fm, 0, sizeof(*fm));
        fm->f = f;
        fm->sec_map = xmalloc((size_t)f->nisec * sizeof(int));
        for (int i = 0; i < f->nisec; i++) fm->sec_map[i] = -1;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (!is_mergeable_section(is)) continue;
            MSec *m = msec_add(c, is);
            fm->sec_map[i] = find_msec_idx(c, m);
        }
    }

    for (size_t i = 0; i < c->nsec; i++) {
        MSec *m = &c->secs[i];
        uint64_t off = 0;
        for (size_t j = 0; j < m->nmem; j++) {
            InputSection *is = m->mem[j];
            uint64_t a = is->align ? is->align : 1;
            if (a > m->align) m->align = a;
            off = ALIGN_UP(off, a);
            is->out_off = off;
            if (is->type == SHT_NOBITS) {
                off += is->size;
            } else {
                uint64_t n = is->size;
                if (strcmp(m->name, ".eh_frame") == 0 && n >= 4 && is->data &&
                    is->data[n - 4] == 0 && is->data[n - 3] == 0 &&
                    is->data[n - 2] == 0 && is->data[n - 1] == 0) {
                    n -= 4;
                    m->eh_term = 1;
                }
                off += n;
            }
        }
        if (m->eh_term) off += 4;
        m->size = off;
    }

    for (size_t i = 0; i < c->nsec; i++) {
        MSec *m = &c->secs[i];
        if (m->type == SHT_NOBITS) continue;
        buf_zero(&m->data, m->size);
        for (size_t j = 0; j < m->nmem; j++) {
            InputSection *is = m->mem[j];
            if (!is->data || is->size == 0) continue;
            uint64_t n = is->size;
            if (m->eh_term && n >= 4 && is->data[n - 4] == 0 &&
                is->data[n - 3] == 0 && is->data[n - 2] == 0 && is->data[n - 1] == 0)
                n -= 4;
            memcpy(m->data.p + is->out_off, is->data, n);
        }
    }
}

static void symmap_init(SymMap *sm, size_t hint) {
    size_t cap = 64;
    while (cap < hint * 2 + 16) cap <<= 1;
    sm->cap = cap;
    sm->keys = xcalloc(cap, sizeof(Symbol *));
    sm->vals = xmalloc(cap * sizeof(int));
    sm->count = 0;
}

static size_t symmap_hash(Symbol *s) {
    return (size_t)(((uintptr_t)s >> 4) * 2654435761u) & 0xffffffffu;
}

static void symmap_put(SymMap *sm, Symbol *s, int idx) {
    size_t mask = sm->cap - 1;
    size_t i = symmap_hash(s) & mask;
    while (sm->keys[i]) i = (i + 1) & mask;
    sm->keys[i] = s;
    sm->vals[i] = idx;
    sm->count++;
}

static int symmap_get(SymMap *sm, Symbol *s) {
    if (!sm->cap) return -1;
    size_t mask = sm->cap - 1;
    size_t i = symmap_hash(s) & mask;
    while (sm->keys[i]) {
        if (sm->keys[i] == s) return sm->vals[i];
        i = (i + 1) & mask;
    }
    return -1;
}

static uint32_t strtab_add(Buf *strtab, const char *name) {
    if (!name || !name[0]) return 0;
    uint32_t off = (uint32_t)strtab->len;
    buf_append_str(strtab, name);
    buf_append_u8(strtab, 0);
    return off;
}

static void symtab_append(Buf *b, Elf64_Sym *es) {
    buf_append(b, es, sizeof(*es));
}

static int find_filemap(RCtx *c, InputFile *f, FileMap **out) {
    for (size_t i = 0; i < c->nfiles; i++) {
        if (c->fmaps[i].f == f) {
            *out = &c->fmaps[i];
            return 1;
        }
    }
    return 0;
}

static void build_symbols(RCtx *c, Link *l, int nrela) {
    Buf *st = &c->symtab;
    Buf *str = &c->strtab;
    buf_zero(st, sizeof(Elf64_Sym));
    buf_append_u8(str, 0);

    /* section symbols (local) */
    for (size_t i = 0; i < c->nsec; i++) {
        MSec *m = &c->secs[i];
        Elf64_Sym es;
        memset(&es, 0, sizeof(es));
        es.st_info = ELF64_ST_INFO(STB_LOCAL, STT_SECTION);
        es.st_shndx = (uint16_t)m->shndx;
        es.st_value = 0;
        es.st_size = 0;
        m->secsym_idx = (int)(st->len / sizeof(Elf64_Sym));
        symtab_append(st, &es);
    }

    /* local symbols from every input object */
    for (size_t fi = 0; fi < c->nfiles; fi++) {
        FileMap *fm = &c->fmaps[fi];
        InputFile *f = fm->f;
        if (!f->syms || f->nsyms == 0) continue;
        fm->loc_sym = xmalloc(f->nsyms * sizeof(int));
        for (size_t i = 0; i < f->nsyms; i++) fm->loc_sym[i] = -1;
        for (size_t i = 1; i < f->nsyms; i++) {
            Elf64_Sym *es = &f->syms[i];
            uint8_t bind = ELF64_ST_BIND(es->st_info);
            uint8_t type = ELF64_ST_TYPE(es->st_info);
            if (bind != STB_LOCAL) continue;
            if (es->st_shndx == SHN_UNDEF) continue;
            Elf64_Sym os;
            memset(&os, 0, sizeof(os));
            if (type == STT_SECTION) {
                if (es->st_shndx < (uint32_t)f->nisec &&
                    fm->sec_map[es->st_shndx] >= 0) {
                    MSec *m = &c->secs[fm->sec_map[es->st_shndx]];
                    fm->loc_sym[i] = m->secsym_idx;
                    continue;
                }
                if (es->st_shndx == SHN_ABS) {
                    os.st_shndx = SHN_ABS;
                    os.st_value = es->st_value;
                } else {
                    continue;
                }
            } else if (es->st_shndx == SHN_ABS) {
                os.st_shndx = SHN_ABS;
                os.st_value = es->st_value;
            } else if (es->st_shndx < (uint32_t)f->nisec &&
                       fm->sec_map[es->st_shndx] >= 0) {
                InputSection *is = &f->isecs[es->st_shndx];
                MSec *m = &c->secs[fm->sec_map[es->st_shndx]];
                os.st_shndx = (uint16_t)m->shndx;
                os.st_value = is->out_off + es->st_value;
            } else {
                continue;
            }
            os.st_name = strtab_add(str, es->st_name ? f->strtab + es->st_name : "");
            os.st_info = ELF64_ST_INFO(STB_LOCAL, type);
            os.st_other = es->st_other;
            os.st_size = es->st_size;
            fm->loc_sym[i] = (int)(st->len / sizeof(Elf64_Sym));
            symtab_append(st, &os);
        }
    }

    c->first_global = (int)(st->len / sizeof(Elf64_Sym));

    /* global and weak symbols, deduplicated through the linker's symbol table */
    size_t nsyms_hint = l->nsym_all;
    symmap_init(&c->symmap, nsyms_hint ? nsyms_hint : 16);

    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        uint8_t bind = s->binding ? s->binding : STB_GLOBAL;
        if (bind == STB_LOCAL) bind = STB_GLOBAL;
        uint8_t type = s->type ? s->type : STT_NOTYPE;
        Elf64_Sym os;
        memset(&os, 0, sizeof(os));
        os.st_name = strtab_add(str, s->name);
        os.st_other = s->visibility;
        os.st_info = ELF64_ST_INFO(bind, type);
        os.st_size = s->sym_size;
        if (s->state == 1) {
            if (s->abs_sec == SHN_ABS) {
                os.st_shndx = SHN_ABS;
                os.st_value = s->value;
            } else if (s->isec) {
                FileMap *fm = NULL;
                if (s->file && find_filemap(c, s->file, &fm) && s->isec->index >= 0 &&
                    s->isec->index < fm->f->nisec &&
                    fm->sec_map[s->isec->index] >= 0) {
                    MSec *m = &c->secs[fm->sec_map[s->isec->index]];
                    os.st_shndx = (uint16_t)m->shndx;
                    os.st_value = s->isec->out_off + s->value;
                } else {
                    os.st_shndx = SHN_UNDEF;
                    os.st_value = 0;
                }
            } else {
                os.st_shndx = SHN_UNDEF;
                os.st_value = 0;
            }
        } else if (s->state == 3) {
            os.st_shndx = SHN_COMMON;
            os.st_value = s->common_align ? s->common_align : 1;
            os.st_size = s->common_size;
            os.st_info = ELF64_ST_INFO(bind, type ? type : STT_OBJECT);
        } else {
            os.st_shndx = SHN_UNDEF;
            os.st_value = 0;
            os.st_size = 0;
        }
        int idx = (int)(st->len / sizeof(Elf64_Sym));
        symtab_append(st, &os);
        symmap_put(&c->symmap, s, idx);
    }
    (void)nrela;
}

static void build_relas(RCtx *c, Link *l) {
    /* find which output sections carry relocations */
    for (size_t fi = 0; fi < c->nfiles; fi++) {
        FileMap *fm = &c->fmaps[fi];
        InputFile *f = fm->f;
        if (!f->shdrs) continue;
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nisec) continue;
            int mi = fm->sec_map[ti];
            if (mi < 0) continue;
            if (rsh->sh_size == 0) continue;
            c->secs[mi].has_rela = 1;
        }
    }

    for (size_t fi = 0; fi < c->nfiles; fi++) {
        FileMap *fm = &c->fmaps[fi];
        InputFile *f = fm->f;
        if (!f->shdrs) continue;
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nisec) continue;
            int mi = fm->sec_map[ti];
            if (mi < 0) continue;
            MSec *m = &c->secs[mi];
            InputSection *target = &f->isecs[ti];
            const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
            size_t n = rsh->sh_size / sizeof(Elf64_Rela);
            for (size_t ri = 0; ri < n; ri++) {
                const Elf64_Rela *r = &rels[ri];
                uint32_t symidx = ELF64_R_SYM(r->r_info);
                uint64_t out_sym = 0;
                int64_t addend = r->r_addend;
                if (symidx != 0) {
                    if (symidx >= f->nsyms)
                        die("%s: relocation references bad symbol index %u", f->path, symidx);
                    Elf64_Sym *es = &f->syms[symidx];
                    if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) {
                        if (fm->loc_sym && fm->loc_sym[symidx] >= 0)
                            out_sym = (uint64_t)fm->loc_sym[symidx];
                        if (ELF64_ST_TYPE(es->st_info) == STT_SECTION &&
                            es->st_shndx < (uint32_t)f->nisec &&
                            fm->sec_map[es->st_shndx] >= 0) {
                            /* section symbols merge into one per output section */
                            addend += (int64_t)f->isecs[es->st_shndx].out_off;
                        }
                    } else {
                        Symbol *gs = f->symmap ? f->symmap[symidx] : NULL;
                        if (!gs && es->st_name && f->strtab)
                            gs = sym_find(f->strtab + es->st_name);
                        if (gs) {
                            int oi = symmap_get(&c->symmap, gs);
                            if (oi >= 0) out_sym = (uint64_t)oi;
                        }
                    }
                }
                Elf64_Rela nr;
                nr.r_offset = target->out_off + r->r_offset;
                nr.r_info = (out_sym << 32) | (uint64_t)ELF64_R_TYPE(r->r_info);
                nr.r_addend = addend;
                buf_append(&m->rela, &nr, sizeof(nr));
            }
        }
    }
}

int relocout_run(Link *l) {
    RCtx c;
    memset(&c, 0, sizeof(c));
    build_section_list(&c, l);

    /* Assign section indices: data sections first, then relocation sections. */
    int shndx = 1;
    for (size_t i = 0; i < c.nsec; i++) c.secs[i].shndx = shndx++;

    /* Pre-scan to reserve relocation section indices. */
    int nrela = 0;
    for (size_t i = 0; i < c.nsec; i++) {
        MSec *m = &c.secs[i];
        /* detect whether any relocation section targets this output section */
        int has = 0;
        for (size_t fi = 0; fi < c.nfiles && !has; fi++) {
            FileMap *fm = &c.fmaps[fi];
            InputFile *f = fm->f;
            if (!f->shdrs) continue;
            for (int si = 0; si < f->nisec; si++) {
                Elf64_Shdr *rsh = &f->shdrs[si];
                if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
                if (rsh->sh_size == 0) continue;
                if (rsh->sh_info >= (uint32_t)f->nisec) continue;
                if (fm->sec_map[rsh->sh_info] == (int)i) { has = 1; break; }
            }
        }
        m->has_rela = has;
    }
    for (size_t i = 0; i < c.nsec; i++)
        if (c.secs[i].has_rela) c.secs[i].rela_shndx = shndx++, nrela++;
    int symtab_shndx = shndx++;
    int strtab_shndx = shndx++;
    int shstrtab_shndx = shndx++;
    int shnum = shndx;

    build_symbols(&c, l, nrela);
    build_relas(&c, l);

    /* section-name string table */
    Buf shstr = {0};
    buf_append_u8(&shstr, 0);
    uint32_t *name_off = xcalloc(c.nsec ? c.nsec : 1, sizeof(uint32_t));
    uint32_t *rela_name_off = xcalloc(c.nsec ? c.nsec : 1, sizeof(uint32_t));
    for (size_t i = 0; i < c.nsec; i++) {
        name_off[i] = (uint32_t)shstr.len;
        buf_append_str(&shstr, c.secs[i].name);
        buf_append_u8(&shstr, 0);
    }
    for (size_t i = 0; i < c.nsec; i++) {
        if (!c.secs[i].has_rela) continue;
        char *rn = xmalloc(strlen(c.secs[i].name) + 7);
        sprintf(rn, ".rela%s", c.secs[i].name);
        rela_name_off[i] = (uint32_t)shstr.len;
        buf_append_str(&shstr, rn);
        buf_append_u8(&shstr, 0);
        free(rn);
    }
    uint32_t off_symtab_name = (uint32_t)shstr.len;
    buf_append_str(&shstr, ".symtab");
    buf_append_u8(&shstr, 0);
    uint32_t off_strtab_name = (uint32_t)shstr.len;
    buf_append_str(&shstr, ".strtab");
    buf_append_u8(&shstr, 0);
    uint32_t off_shstrtab_name = (uint32_t)shstr.len;
    buf_append_str(&shstr, ".shstrtab");
    buf_append_u8(&shstr, 0);

    /* layout file offsets */
    uint64_t off = sizeof(Elf64_Ehdr);
    for (size_t i = 0; i < c.nsec; i++) {
        MSec *m = &c.secs[i];
        uint64_t a = m->align ? m->align : 1;
        off = ALIGN_UP(off, a);
        m->foff = off;
        if (m->type != SHT_NOBITS) off += m->size;
    }
    for (size_t i = 0; i < c.nsec; i++) {
        MSec *m = &c.secs[i];
        if (!m->has_rela) continue;
        off = ALIGN_UP(off, 8);
        m->rela_foff = off;
        off += m->rela.len;
    }
    off = ALIGN_UP(off, 8);
    uint64_t symtab_off = off;
    off += c.symtab.len;
    uint64_t strtab_off = off;
    off += c.strtab.len;
    uint64_t shstrtab_off = off;
    off += shstr.len;
    uint64_t shoff = ALIGN_UP(off, 8);
    uint64_t total = shoff + (uint64_t)shnum * sizeof(Elf64_Shdr);

    size_t total_sz = total ? (size_t)total : 1;
    int fd = open(l->opt.output, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) die("cannot open %s: %s", l->opt.output, strerror(errno));
    if (ftruncate(fd, (off_t)total_sz) < 0)
        die("cannot size %s: %s", l->opt.output, strerror(errno));
    uint8_t *buf = mmap(NULL, total_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (buf == MAP_FAILED) die("cannot map output %s: %s", l->opt.output, strerror(errno));

    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0;
    eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2;
    eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_ident[EI_OSABI] = ELFOSABI_GNU;
    eh.e_type = ET_REL;
    eh.e_machine = EM_X86_64;
    eh.e_version = EV_CURRENT;
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_shentsize = sizeof(Elf64_Shdr);
    eh.e_shnum = (uint16_t)shnum;
    eh.e_shstrndx = (uint16_t)shstrtab_shndx;
    eh.e_shoff = shoff;
    memcpy(buf, &eh, sizeof(eh));

    for (size_t i = 0; i < c.nsec; i++) {
        MSec *m = &c.secs[i];
        if (m->type != SHT_NOBITS && m->size && m->data.p)
            memcpy(buf + m->foff, m->data.p, m->size);
        if (m->has_rela && m->rela.len)
            memcpy(buf + m->rela_foff, m->rela.p, m->rela.len);
    }
    if (c.symtab.len) memcpy(buf + symtab_off, c.symtab.p, c.symtab.len);
    if (c.strtab.len) memcpy(buf + strtab_off, c.strtab.p, c.strtab.len);
    if (shstr.len) memcpy(buf + shstrtab_off, shstr.p, shstr.len);

    Elf64_Shdr *sh = (Elf64_Shdr *)(buf + shoff);
    for (size_t i = 0; i < c.nsec; i++) {
        MSec *m = &c.secs[i];
        Elf64_Shdr *s = &sh[m->shndx];
        s->sh_name = name_off[i];
        s->sh_type = m->type;
        s->sh_flags = m->flags & ~(uint64_t)SHF_GROUP;
        s->sh_addr = 0;
        s->sh_offset = m->foff;
        s->sh_size = m->size;
        s->sh_addralign = m->align;
        s->sh_entsize = m->entsize;
    }
    for (size_t i = 0; i < c.nsec; i++) {
        MSec *m = &c.secs[i];
        if (!m->has_rela) continue;
        Elf64_Shdr *s = &sh[m->rela_shndx];
        s->sh_name = rela_name_off[i];
        s->sh_type = SHT_RELA;
        s->sh_flags = SHF_INFO_LINK;
        s->sh_addr = 0;
        s->sh_offset = m->rela_foff;
        s->sh_size = m->rela.len;
        s->sh_link = (uint32_t)symtab_shndx;
        s->sh_info = (uint32_t)m->shndx;
        s->sh_addralign = 8;
        s->sh_entsize = sizeof(Elf64_Rela);
    }
    {
        Elf64_Shdr *s = &sh[symtab_shndx];
        s->sh_name = off_symtab_name;
        s->sh_type = SHT_SYMTAB;
        s->sh_offset = symtab_off;
        s->sh_size = c.symtab.len;
        s->sh_link = (uint32_t)strtab_shndx;
        s->sh_info = (uint32_t)c.first_global;
        s->sh_addralign = 8;
        s->sh_entsize = sizeof(Elf64_Sym);
    }
    {
        Elf64_Shdr *s = &sh[strtab_shndx];
        s->sh_name = off_strtab_name;
        s->sh_type = SHT_STRTAB;
        s->sh_offset = strtab_off;
        s->sh_size = c.strtab.len;
        s->sh_addralign = 1;
    }
    {
        Elf64_Shdr *s = &sh[shstrtab_shndx];
        s->sh_name = off_shstrtab_name;
        s->sh_type = SHT_STRTAB;
        s->sh_offset = shstrtab_off;
        s->sh_size = shstr.len;
        s->sh_addralign = 1;
    }

    munmap(buf, total_sz);
    close(fd);
    return 0;
}

/* Mark every input section as linkable so symbol registration accepts symbols
 * defined in non-SHF_ALLOC sections (they are merged again by relocout_run). */
void relocout_mark_sections(InputFile *f) {
    if (!f || !f->is_obj || !f->isecs) return;
    for (int i = 0; i < f->nisec; i++) {
        InputSection *is = &f->isecs[i];
        if (is->outsec >= 0 || is->discarded) continue;
        if (is->type == SHT_NULL || is->type == SHT_SYMTAB || is->type == SHT_STRTAB ||
            is->type == SHT_RELA || is->type == SHT_REL || is->type == SHT_GROUP ||
            is->type == SHT_SYMTAB_SHNDX)
            continue;
        is->outsec = 0;
    }
}
