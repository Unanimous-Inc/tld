#include "tld.h"

/*
 * Self-contained ELF32 little-endian backend for m68k (-m m68kelf) and
 * SuperH (-m shlelf_linux).  Handles relocatable object input, symbol
 * resolution, core static relocations, and ET_EXEC / ET_DYN output with
 * GOT, GOT.PLT, PLT stubs and REL-style dynamic relocations.
 */

int elf32_target_requested(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        const char *m = NULL;
        if (strcmp(argv[i], "-m") == 0 && i + 1 < argc) m = argv[i + 1];
        else if (strncmp(argv[i], "-m", 2) == 0 && argv[i][2]) m = argv[i] + 2;
        if (!m) continue;
        if (!strcmp(m, "m68kelf") || !strcmp(m, "m68k") || !strcmp(m, "elf_m68k"))
            return 1;
        if (!strcmp(m, "shlelf_linux") || !strcmp(m, "sh4le") ||
            !strcmp(m, "sh4") || !strcmp(m, "sh"))
            return 1;
        if (!strcmp(m, "elf32ppc") || !strcmp(m, "ppc32"))
            return 1;
        if (!strcmp(m, "elf32loongarch") || !strcmp(m, "loongarch32"))
            return 1;
    }
    return 0;
}

enum {
    O_HASH, O_DYNSYM, O_DYNSTR, O_REL_DYN, O_REL_PLT, O_PLT,
    O_TEXT, O_RODATA, O_DATA, O_BSS, O_GOT, O_GOT_PLT, O_DYNAMIC,
    O_SYMTAB, O_STRTAB, O_SHSTRTAB, O_COUNT
};

#define ARCH_M68K 0
#define ARCH_SH   1
#define ARCH_PPC  2
#define ARCH_LOONGARCH 3

typedef struct {
    const char *name;
    uint32_t type;
    uint64_t flags, align, entsize;
    uint64_t size, offset, vaddr;
    int present, shndx;
    uint32_t name_off;
    uint8_t *gen;
    size_t genlen;
    void *ins;
    size_t nins, capins;
} OSec;

typedef struct {
    const char *name;
    uint32_t type, flags;
    uint64_t size, align, entsize, off;
    uint32_t link, info;
    const uint8_t *data;
    int outsec;
    uint64_t out_off;
} ISec;

typedef struct {
    char *path;
    uint8_t *data;
    size_t size;
    Elf32_Shdr *sh;
    int nsec;
    const char *shstr;
    ISec *isecs;
    Elf32_Sym *syms;
    size_t nsyms;
    const char *strtab;
    int *symmap;
    int *local_got;
} Obj;

typedef struct {
    const char *name;
    size_t len;
    int state;          /* 0 undef, 1 def, 2 common */
    uint8_t type, binding, visibility;
    int is_abs;
    int obj, sec;
    uint64_t value, size;
    uint64_t final_addr;
    int final_sec;
    int got_idx, plt_idx, dynsym_idx;
    uint32_t dynstr_off;
    uint32_t strtab_off;
} Sym;

typedef struct {
    uint32_t type;
    int sym;            /* global sym index, or -1 */
    int kind;           /* 0 isec-relative, 1 got, 2 gotplt, 3 direct vaddr, 4 plt literal */
    int obj, sec;
    uint64_t off;
    int slot;
    int64_t addend;
    int ref_local, ref_abs, ref_obj, ref_sec;
    uint64_t ref_value;
    int ref_sym;
} DRel;

typedef struct {
    int obj;
    uint32_t symidx;
    int slot;
} LocalGot;

typedef struct {
    const char *output;
    const char *entry;
    int shared, pie, emit_symtab, export_dynamic;
    int machine;
    int arch;
    int be;
    const char *files[256];
    int nfiles;
} Opt;

static Opt opt;

static int rela_target(void) {
    return opt.arch == ARCH_PPC || opt.arch == ARCH_LOONGARCH;
}

static uint32_t arch_relative_type(void) {
    switch (opt.arch) {
    case ARCH_M68K: return R_68K_RELATIVE;
    case ARCH_SH: return R_SH_RELATIVE;
    case ARCH_PPC: return R_PPC_RELATIVE;
    default: return R_LARCH_RELATIVE;
    }
}

static uint32_t arch_glob_dat_type(void) {
    switch (opt.arch) {
    case ARCH_M68K: return R_68K_GLOB_DAT;
    case ARCH_SH: return R_SH_GLOB_DAT;
    case ARCH_PPC: return R_PPC_GLOB_DAT;
    default: return R_LARCH_32;
    }
}

static OSec osec[O_COUNT];
static Obj *objs;
static int nobjs;
static int ordered[256];
static int nordered;
static Sym *syms;
static size_t nsyms, capsyms;
static uint32_t *symbuckets;
static size_t symcap;
static int *dynlist;
static size_t ndyn, capdyn;
static DRel *dynrels, *pltrels;
static size_t ndynrels, capdynrels, npltrels, cap_pltrels;
static LocalGot *local_gots;
static size_t nlocal_gots, cap_local_gots;
static int nplt, got_slots, gotplt_slots;
static int has_dynamic, output_type;
static uint64_t base_addr, bss_used, entry_addr;
static int nphdr;
static uint64_t shoff, shnum, file_size;
static uint8_t *outbuf;
static size_t outbuf_size;
static uint64_t seg_off[3], seg_vaddr[3], seg_filesz[3], seg_memsz[3];
static int nbuckets;

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

static uint32_t bswap32(uint32_t v) {
    return ((v & 0xffu) << 24) | ((v & 0xff00u) << 8) |
           ((v >> 8) & 0xff00u) | (v >> 24);
}
static uint16_t bswap16(uint16_t v) { return (uint16_t)((v >> 8) | (v << 8)); }

static uint32_t rd32e(const uint8_t *p) { uint32_t v = rd32(p); return opt.be ? bswap32(v) : v; }
static void wr32e(uint8_t *p, uint32_t v) { wr32(p, opt.be ? bswap32(v) : v); }
static uint16_t rd16e(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return opt.be ? bswap16(v) : v; }
static void wr16e(uint8_t *p, uint16_t v) { if (opt.be) v = bswap16(v); memcpy(p, &v, 2); }

static void be_sw16(uint8_t *p) { uint16_t v; memcpy(&v, p, 2); v = bswap16(v); memcpy(p, &v, 2); }
static void be_sw32(uint8_t *p) { uint32_t v; memcpy(&v, p, 4); v = bswap32(v); memcpy(p, &v, 4); }

static uint32_t elf_hash(const char *s) {
    uint32_t h = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h = (h << 4) + *p;
        uint32_t g = h & 0xf0000000u;
        if (g) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

static void osec_init(void) {
    struct { int id; const char *name; uint32_t type; uint64_t flags, align, entsize; int input; } defs[] = {
        { O_HASH,      ".hash",      SHT_HASH,       SHF_ALLOC, 4, 4, 0 },
        { O_DYNSYM,    ".dynsym",    SHT_DYNSYM,     SHF_ALLOC, 4, 16, 0 },
        { O_DYNSTR,    ".dynstr",    SHT_STRTAB,     SHF_ALLOC, 1, 0, 0 },
        { O_REL_DYN,   ".rel.dyn",   SHT_REL,        SHF_ALLOC, 4, 8, 0 },
        { O_REL_PLT,   ".rel.plt",   SHT_REL,        SHF_ALLOC, 4, 8, 0 },
        { O_PLT,       ".plt",       SHT_PROGBITS,   SHF_ALLOC | SHF_EXECINSTR, 4, 0, 0 },
        { O_TEXT,      ".text",      SHT_PROGBITS,   SHF_ALLOC | SHF_EXECINSTR, 4, 0, 1 },
        { O_RODATA,    ".rodata",    SHT_PROGBITS,   SHF_ALLOC, 4, 0, 1 },
        { O_DATA,      ".data",      SHT_PROGBITS,   SHF_ALLOC | SHF_WRITE, 4, 0, 1 },
        { O_GOT,       ".got",       SHT_PROGBITS,   SHF_ALLOC | SHF_WRITE, 4, 0, 0 },
        { O_GOT_PLT,   ".got.plt",   SHT_PROGBITS,   SHF_ALLOC | SHF_WRITE, 4, 0, 0 },
        { O_DYNAMIC,   ".dynamic",   SHT_DYNAMIC,    SHF_ALLOC | SHF_WRITE, 4, 8, 0 },
        { O_BSS,       ".bss",       SHT_NOBITS,     SHF_ALLOC | SHF_WRITE, 4, 0, 1 },
        { O_SYMTAB,    ".symtab",    SHT_SYMTAB,     0, 4, 16, 0 },
        { O_STRTAB,    ".strtab",    SHT_STRTAB,     0, 1, 0, 0 },
        { O_SHSTRTAB,  ".shstrtab",  SHT_STRTAB,     0, 1, 0, 0 },
    };
    for (size_t i = 0; i < ARRAY_SIZE(defs); i++) {
        OSec *o = &osec[defs[i].id];
        o->name = defs[i].name;
        o->type = defs[i].type;
        o->flags = defs[i].flags;
        o->align = defs[i].align;
        o->entsize = defs[i].entsize;
        o->shndx = -1;
    }
    if (rela_target()) {
        osec[O_REL_DYN].name = ".rela.dyn";
        osec[O_REL_DYN].type = SHT_RELA;
        osec[O_REL_DYN].entsize = 12;
        osec[O_REL_PLT].name = ".rela.plt";
        osec[O_REL_PLT].type = SHT_RELA;
        osec[O_REL_PLT].entsize = 12;
    }
}

static void add_insec(OSec *o, ISec *is) {
    if (o->nins == o->capins) {
        o->capins = o->capins ? o->capins * 2 : 16;
        o->ins = xrealloc(o->ins, o->capins * sizeof(ISec *));
    }
    ((ISec **)o->ins)[o->nins++] = is;
}

static int map_os(const char *name, uint32_t flags, uint32_t type) {
    if (!(flags & SHF_ALLOC)) return -1;
    if (type == SHT_NOBITS) return O_BSS;
    if (strncmp(name, ".text", 5) == 0) return O_TEXT;
    if (strncmp(name, ".rodata", 7) == 0 || strncmp(name, ".srodata", 8) == 0) return O_RODATA;
    if (strncmp(name, ".data", 5) == 0 || strncmp(name, ".sdata", 6) == 0) return O_DATA;
    if (strncmp(name, ".bss", 4) == 0 || strncmp(name, ".sbss", 5) == 0) return O_BSS;
    if (strncmp(name, ".init_array", 11) == 0 || strncmp(name, ".fini_array", 11) == 0) return O_DATA;
    if (flags & SHF_EXECINSTR) return O_TEXT;
    if (flags & SHF_WRITE) return O_DATA;
    return O_RODATA;
}

static uint32_t add_sym(const char *name, size_t len) {
    if (nsyms == capsyms) {
        capsyms = capsyms ? capsyms * 2 : 128;
        syms = xrealloc(syms, capsyms * sizeof(Sym));
    }
    Sym *s = &syms[nsyms];
    memset(s, 0, sizeof(*s));
    s->name = xstrndup(name, len);
    s->len = len;
    s->got_idx = s->plt_idx = s->dynsym_idx = -1;
    return (uint32_t)nsyms++;
}

static void rehash(size_t ncap) {
    uint32_t *nb = xcalloc(ncap, sizeof(uint32_t));
    for (size_t i = 0; i < nsyms; i++) {
        uint32_t h = elf_hash(syms[i].name) & (uint32_t)(ncap - 1);
        while (nb[h]) h = (h + 1) & (uint32_t)(ncap - 1);
        nb[h] = (uint32_t)i + 1;
    }
    free(symbuckets);
    symbuckets = nb;
    symcap = ncap;
}

static int sym_lookup(const char *name, size_t len, int create) {
    if (!symcap) rehash(256);
    if (create && nsyms * 2 >= symcap) rehash(symcap * 2);
    uint32_t mask = (uint32_t)(symcap - 1);
    uint32_t h = elf_hash(name) & mask;
    while (symbuckets[h]) {
        Sym *s = &syms[symbuckets[h] - 1];
        if (s->len == len && memcmp(s->name, name, len) == 0) return (int)(symbuckets[h] - 1);
        h = (h + 1) & mask;
    }
    if (!create) return -1;
    uint32_t gi = add_sym(name, len);
    symbuckets[h] = gi + 1;
    return (int)gi;
}

static void be_swap_ehdr32(uint8_t *p) {
    be_sw16(p + 16); be_sw16(p + 18); be_sw32(p + 20);
    be_sw32(p + 24); be_sw32(p + 28); be_sw32(p + 32);
    be_sw32(p + 36); be_sw16(p + 40); be_sw16(p + 42);
    be_sw16(p + 44); be_sw16(p + 46); be_sw16(p + 48); be_sw16(p + 50);
}

static void be_swap_shdr32(uint8_t *p) {
    for (int k = 0; k < 10; k++) be_sw32(p + 4 * k);
}

static void be_swap_sym32(uint8_t *p) {
    be_sw32(p); be_sw32(p + 4); be_sw32(p + 8); be_sw16(p + 14);
}

static void be_swap_rel32(uint8_t *p) { be_sw32(p); be_sw32(p + 4); }
static void be_swap_rela32(uint8_t *p) { be_sw32(p); be_sw32(p + 4); be_sw32(p + 8); }

static void parse_elf32(Obj *f) {
    if (f->size < sizeof(Elf32_Ehdr)) die("%s: file too small", f->path);
    Elf32_Ehdr *eh = (Elf32_Ehdr *)f->data;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) die("%s: not an ELF file", f->path);
    if (eh->e_ident[EI_CLASS] != ELFCLASS32)
        die("%s: expected ELFCLASS32 for target %d", f->path, opt.machine);
    uint8_t want_data = opt.be ? ELFDATA2MSB : ELFDATA2LSB;
    if (eh->e_ident[EI_DATA] != want_data)
        die("%s: endianness does not match target %s", f->path,
            opt.be ? "big-endian" : "little-endian");
    if (opt.be) be_swap_ehdr32(f->data);
    if (eh->e_machine != opt.machine)
        die("%s: ELF machine %u does not match target %u", f->path, eh->e_machine, opt.machine);
    if (eh->e_type != ET_REL)
        die("%s: only relocatable objects are supported for this target", f->path);
    if (eh->e_shoff == 0 || eh->e_shnum == 0) die("%s: object without section headers", f->path);
    f->sh = (Elf32_Shdr *)(f->data + eh->e_shoff);
    f->nsec = eh->e_shnum;
    if (opt.be) {
        for (int i = 0; i < f->nsec; i++)
            be_swap_shdr32((uint8_t *)&f->sh[i]);
        for (int i = 0; i < f->nsec; i++) {
            Elf32_Shdr *sh = &f->sh[i];
            if (sh->sh_size == 0 || sh->sh_offset + sh->sh_size > f->size) continue;
            if (sh->sh_type == SHT_SYMTAB || sh->sh_type == SHT_DYNSYM) {
                uint64_t es = sh->sh_entsize ? sh->sh_entsize : 16;
                for (uint64_t off = 0; off + 16 <= sh->sh_size; off += es)
                    be_swap_sym32(f->data + sh->sh_offset + off);
            } else if (sh->sh_type == SHT_REL) {
                uint64_t es = sh->sh_entsize ? sh->sh_entsize : 8;
                for (uint64_t off = 0; off + 8 <= sh->sh_size; off += es)
                    be_swap_rel32(f->data + sh->sh_offset + off);
            } else if (sh->sh_type == SHT_RELA) {
                uint64_t es = sh->sh_entsize ? sh->sh_entsize : 12;
                for (uint64_t off = 0; off + 12 <= sh->sh_size; off += es)
                    be_swap_rela32(f->data + sh->sh_offset + off);
            }
        }
    }
    f->shstr = eh->e_shstrndx < eh->e_shnum
                 ? (const char *)(f->data + f->sh[eh->e_shstrndx].sh_offset) : "";
    f->isecs = xcalloc(f->nsec ? (size_t)f->nsec : 1, sizeof(ISec));
    for (int i = 0; i < f->nsec; i++) {
        Elf32_Shdr *sh = &f->sh[i];
        ISec *is = &f->isecs[i];
        is->name = sh->sh_name && f->shstr ? f->shstr + sh->sh_name : "";
        is->type = sh->sh_type;
        is->flags = sh->sh_flags;
        is->size = sh->sh_size;
        is->align = sh->sh_addralign ? sh->sh_addralign : 1;
        is->entsize = sh->sh_entsize;
        is->off = sh->sh_offset;
        is->link = sh->sh_link;
        is->info = sh->sh_info;
        is->outsec = -1;
        is->data = sh->sh_type == SHT_NOBITS ? NULL : f->data + sh->sh_offset;
        if (sh->sh_type == SHT_SYMTAB) {
            f->syms = (Elf32_Sym *)is->data;
            f->nsyms = sh->sh_entsize ? sh->sh_size / sh->sh_entsize : 0;
            if (sh->sh_link < (uint32_t)f->nsec)
                f->strtab = (const char *)(f->data + f->sh[sh->sh_link].sh_offset);
        }
    }
    if (f->nsyms) {
        f->symmap = xmalloc(f->nsyms * sizeof(int));
        f->local_got = xmalloc(f->nsyms * sizeof(int));
        for (size_t i = 0; i < f->nsyms; i++) {
            f->symmap[i] = -1;
            f->local_got[i] = -1;
        }
    }
    for (int i = 0; i < f->nsec; i++) {
        Elf32_Shdr *sh = &f->sh[i];
        if (sh->sh_type == SHT_NULL || sh->sh_type == SHT_SYMTAB ||
            sh->sh_type == SHT_STRTAB || sh->sh_type == SHT_REL ||
            sh->sh_type == SHT_RELA || sh->sh_type == SHT_GROUP)
            continue;
        if (!(sh->sh_flags & SHF_ALLOC)) continue;
        f->isecs[i].outsec = map_os(f->isecs[i].name, sh->sh_flags, sh->sh_type);
    }
}

static void register_object(Obj *f) {
    for (size_t i = 1; i < f->nsyms; i++) {
        Elf32_Sym *es = &f->syms[i];
        uint8_t bind = ELF32_ST_BIND(es->st_info);
        if (bind == STB_LOCAL) continue;
        const char *name = f->strtab + es->st_name;
        int gi = sym_lookup(name, strlen(name), 1);
        f->symmap[i] = gi;
        Sym *s = &syms[gi];
        uint8_t type = ELF32_ST_TYPE(es->st_info);
        if (es->st_shndx == SHN_UNDEF) {
            if (s->state == 0) {
                s->binding = bind;
                if (!s->type) s->type = type;
            } else if (s->binding == STB_WEAK && bind != STB_WEAK) {
                s->binding = bind;
            }
        } else if (es->st_shndx == SHN_COMMON) {
            if (s->state == 0) {
                s->state = 2;
                s->type = type;
                s->binding = bind;
                s->value = es->st_value;      /* alignment */
                s->size = es->st_size;
            }
        } else {
            if (s->state == 1 && bind != STB_WEAK) {
                die("%s: multiple definition of %s", f->path, name);
            }
            if (s->state != 1 || bind != STB_WEAK) {
                s->state = 1;
                s->binding = bind;
                s->type = type;
                s->visibility = ELF32_ST_VISIBILITY(es->st_other);
                s->is_abs = (es->st_shndx == SHN_ABS);
                s->obj = (int)(f - objs);
                s->sec = es->st_shndx < f->nsec ? (int)es->st_shndx : -1;
                s->value = es->st_value;
                s->size = es->st_size;
            }
        }
    }
}

typedef struct {
    int gi, local, zero, abs, obj, sec;
    uint64_t value;
    uint8_t type;
} Ref;

static void resolve_ref(Obj *f, uint32_t symidx, Ref *sr) {
    memset(sr, 0, sizeof(*sr));
    sr->gi = -1;
    if (symidx == 0) { sr->zero = 1; return; }
    if (symidx >= f->nsyms) die("%s: bad symbol index %u", f->path, symidx);
    Elf32_Sym *es = &f->syms[symidx];
    uint8_t bind = ELF32_ST_BIND(es->st_info);
    if (bind == STB_LOCAL) {
        sr->local = 1;
        sr->type = ELF32_ST_TYPE(es->st_info);
        sr->value = es->st_value;
        if (es->st_shndx == SHN_ABS) { sr->abs = 1; return; }
        if (es->st_shndx == SHN_UNDEF) { sr->abs = 1; sr->value = 0; return; }
        sr->obj = (int)(f - objs);
        sr->sec = (int)es->st_shndx;
        return;
    }
    int gi = f->symmap[symidx];
    if (gi < 0) die("%s: internal: unregistered symbol %s", f->path, f->strtab + es->st_name);
    sr->gi = gi;
    sr->type = syms[gi].type ? syms[gi].type : ELF32_ST_TYPE(es->st_info);
}

static uint64_t sym_final(int gi) {
    return syms[gi].final_addr;
}

static const char *sym_name_for(Obj *f, uint32_t symidx) {
    if (symidx && symidx < f->nsyms) return f->strtab + f->syms[symidx].st_name;
    return "?";
}

static void add_drel(DRel **arr, size_t *n, size_t *cap, const DRel *d) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 16;
        *arr = xrealloc(*arr, *cap * sizeof(DRel));
    }
    (*arr)[(*n)++] = *d;
}

static void ensure_dynsym(int gi) {
    Sym *s = &syms[gi];
    if (s->dynsym_idx >= 0) return;
    if (ndyn == capdyn) {
        capdyn = capdyn ? capdyn * 2 : 32;
        dynlist = xrealloc(dynlist, capdyn * sizeof(int));
    }
    dynlist[ndyn++] = gi;
    s->dynsym_idx = (int)ndyn;   /* 1-based */
}

static void add_local_got(int oi, uint32_t symidx, int slot) {
    if (nlocal_gots == cap_local_gots) {
        cap_local_gots = cap_local_gots ? cap_local_gots * 2 : 16;
        local_gots = xrealloc(local_gots, cap_local_gots * sizeof(LocalGot));
    }
    local_gots[nlocal_gots++] = (LocalGot){ oi, symidx, slot };
}

static void fill_ref_fields(DRel *d, Ref *sr) {
    if (!sr) return;
    d->ref_local = sr->local;
    d->ref_abs = sr->abs;
    d->ref_obj = sr->obj;
    d->ref_sec = sr->sec;
    d->ref_value = sr->value;
    d->ref_sym = sr->local ? -1 : sr->gi;
}

static void relative_slot_reloc(int kind, int slot, Ref *sr) {
    DRel d;
    memset(&d, 0, sizeof(d));
    d.type = arch_relative_type();
    d.sym = -1;
    d.kind = kind;
    d.slot = slot;
    fill_ref_fields(&d, sr);
    add_drel(&dynrels, &ndynrels, &capdynrels, &d);
}

static int get_got_slot(Obj *f, uint32_t symidx, Ref *sr, int dynout) {
    if (sr->local) {
        int slot = f->local_got[symidx];
        if (slot < 0) {
            slot = got_slots++;
            f->local_got[symidx] = slot;
            add_local_got((int)(f - objs), symidx, slot);
            if (dynout && !sr->abs) relative_slot_reloc(1, slot, sr);
        }
        return slot;
    }
    Sym *s = &syms[sr->gi];
    if (s->got_idx < 0) {
        int slot = got_slots++;
        s->got_idx = slot;
        if (dynout) {
            DRel d;
            memset(&d, 0, sizeof(d));
            if (s->state == 0) {
                ensure_dynsym(sr->gi);
                d.type = arch_glob_dat_type();
                d.sym = sr->gi;
                d.ref_sym = sr->gi;
            } else {
                d.type = arch_relative_type();
                d.sym = -1;
                d.ref_sym = sr->gi;
            }
            d.kind = 1;
            d.slot = slot;
            add_drel(&dynrels, &ndynrels, &capdynrels, &d);
        }
    }
    return s->got_idx;
}

static void ensure_plt(int gi, int dynout) {
    Sym *s = &syms[gi];
    if (s->plt_idx >= 0) return;
    int pi = nplt++;
    s->plt_idx = pi;
    ensure_dynsym(gi);
    DRel d;
    memset(&d, 0, sizeof(d));
    d.type = opt.arch == ARCH_M68K ? R_68K_JMP_SLOT :
             opt.arch == ARCH_SH ? R_SH_JMP_SLOT :
             opt.arch == ARCH_PPC ? R_PPC_JMP_SLOT : R_LARCH_JUMP_SLOT;
    d.sym = gi;
    d.kind = 2;
    d.slot = pi;
    add_drel(&pltrels, &npltrels, &cap_pltrels, &d);
    if (dynout && opt.arch == ARCH_SH) relative_slot_reloc(4, pi, NULL);
}

typedef struct {
    uint32_t off, type, symidx;
    int64_t addend;
} InRel;

static int relsec_ok(const Elf32_Shdr *rsh) {
    if (rela_target())
        return rsh->sh_type == SHT_RELA &&
               (!rsh->sh_entsize || rsh->sh_entsize == sizeof(Elf32_Rela));
    return rsh->sh_type == SHT_REL &&
           (!rsh->sh_entsize || rsh->sh_entsize == sizeof(Elf32_Rel));
}

static size_t relsec_count(const Elf32_Shdr *rsh) {
    size_t es = rsh->sh_type == SHT_RELA ? sizeof(Elf32_Rela) : sizeof(Elf32_Rel);
    return rsh->sh_size / es;
}

static InRel get_inrel(Obj *f, const Elf32_Shdr *rsh, size_t i) {
    InRel r;
    if (rsh->sh_type == SHT_RELA) {
        const Elf32_Rela *e = (const Elf32_Rela *)(f->data + rsh->sh_offset) + i;
        r.off = e->r_offset;
        r.type = ELF32_R_TYPE(e->r_info);
        r.symidx = ELF32_R_SYM(e->r_info);
        r.addend = (int64_t)(int32_t)e->r_addend;
    } else {
        const Elf32_Rel *e = (const Elf32_Rel *)(f->data + rsh->sh_offset) + i;
        r.off = e->r_offset;
        r.type = ELF32_R_TYPE(e->r_info);
        r.symidx = ELF32_R_SYM(e->r_info);
        r.addend = 0;
    }
    return r;
}

static void add_rel_abs(Obj *f, uint32_t ti, InRel *rr, Ref *sr, int dynout) {
    if (!dynout) return;
    DRel d;
    memset(&d, 0, sizeof(d));
    d.obj = (int)(f - objs);
    d.sec = (int)ti;
    d.off = rr->off;
    d.addend = rr->addend;
    fill_ref_fields(&d, sr);
    if (sr->local) {
        if (sr->abs) return;
        d.type = arch_relative_type();
        d.sym = -1;
        d.ref_sym = -1;
    } else if (sr->gi >= 0) {
        Sym *s = &syms[sr->gi];
        if (s->state == 0) {
            ensure_dynsym(sr->gi);
            d.type = rr->type;
            d.sym = sr->gi;
            d.ref_sym = sr->gi;
        } else {
            if (s->is_abs) return;
            d.type = arch_relative_type();
            d.sym = -1;
            d.ref_sym = sr->gi;
        }
    } else {
        return;
    }
    add_drel(&dynrels, &ndynrels, &capdynrels, &d);
}

static void prescan(void) {
    int dynout = opt.shared || opt.pie;
    for (int oi = 0; oi < nordered; oi++) {
        Obj *f = &objs[ordered[oi]];
        for (int si = 0; si < f->nsec; si++) {
            Elf32_Shdr *rsh = &f->sh[si];
            if (!relsec_ok(rsh)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nsec) continue;
            ISec *target = &f->isecs[ti];
            if (target->outsec < 0) continue;
            size_t n = relsec_count(rsh);
            for (size_t ri = 0; ri < n; ri++) {
                InRel rr = get_inrel(f, rsh, ri);
                uint32_t type = rr.type;
                if (type == 0) continue;
                Ref sr;
                resolve_ref(f, rr.symidx, &sr);
                if (sr.type == STT_SECTION || sr.zero) sr.zero = 1;
                if (opt.arch == ARCH_M68K) {
                    switch (type) {
                    case R_68K_32:
                        add_rel_abs(f, ti, &rr, &sr, dynout);
                        break;
                    case R_68K_GOT32:
                    case R_68K_GOT32O:
                        get_got_slot(f, rr.symidx, &sr, dynout);
                        break;
                    case R_68K_PLT32:
                    case R_68K_PLT32O:
                        if (!sr.local && sr.gi >= 0 && syms[sr.gi].state == 0)
                            ensure_plt(sr.gi, dynout);
                        break;
                    case R_68K_PC32:
                    case R_68K_16:
                    case R_68K_8:
                    case R_68K_PC16:
                    case R_68K_PC8:
                        break;
                    default:
                        die("%s: unsupported m68k relocation type %u against %s",
                            f->path, type, sym_name_for(f, rr.symidx));
                    }
                } else if (opt.arch == ARCH_SH) {
                    switch (type) {
                    case R_SH_DIR32:
                        add_rel_abs(f, ti, &rr, &sr, dynout);
                        break;
                    case R_SH_REL32:
                        break;
                    case R_SH_GOT32:
                        get_got_slot(f, rr.symidx, &sr, dynout);
                        break;
                    case R_SH_PLT32:
                        if (!sr.local && sr.gi >= 0 && syms[sr.gi].state == 0)
                            ensure_plt(sr.gi, dynout);
                        break;
                    case R_SH_GOTOFF:
                        break;
                    case R_SH_GOTPC:
                        if (got_slots == 0) got_slots = 1;
                        break;
                    default:
                        die("%s: unsupported SH relocation type %u against %s",
                            f->path, type, sym_name_for(f, rr.symidx));
                    }
                } else if (opt.arch == ARCH_PPC) {
                    switch (type) {
                    case R_PPC_ADDR32:
                    case R_PPC_UADDR32:
                    case R_PPC_REL32:
                        add_rel_abs(f, ti, &rr, &sr, dynout);
                        break;
                    case R_PPC_GOT16:
                    case R_PPC_GOT16_LO:
                    case R_PPC_GOT16_HI:
                    case R_PPC_GOT16_HA:
                        get_got_slot(f, rr.symidx, &sr, dynout);
                        break;
                    case R_PPC_PLTREL24:
                    case R_PPC_PLT32:
                    case R_PPC_PLTREL32:
                    case R_PPC_PLT16_LO:
                    case R_PPC_PLT16_HI:
                    case R_PPC_PLT16_HA:
                        if (!sr.local && sr.gi >= 0 && syms[sr.gi].state == 0)
                            ensure_plt(sr.gi, dynout);
                        break;
                    case R_PPC_ADDR24:
                    case R_PPC_ADDR14:
                    case R_PPC_ADDR14_BRTAKEN:
                    case R_PPC_ADDR14_BRNTAKEN:
                    case R_PPC_REL24:
                    case R_PPC_REL14:
                    case R_PPC_REL14_BRTAKEN:
                    case R_PPC_REL14_BRNTAKEN:
                    case R_PPC_ADDR16:
                    case R_PPC_ADDR16_LO:
                    case R_PPC_ADDR16_HI:
                    case R_PPC_ADDR16_HA:
                    case R_PPC_REL16:
                    case R_PPC_REL16_LO:
                    case R_PPC_REL16_HI:
                    case R_PPC_REL16_HA:
                    case R_PPC_TOC16:
                    case R_PPC_SECTOFF:
                    case R_PPC_SECTOFF_LO:
                    case R_PPC_SECTOFF_HI:
                    case R_PPC_SECTOFF_HA:
                    case R_PPC_SDAREL16:
                    case R_PPC_LOCAL24PC:
                        break;
                    default:
                        die("%s: unsupported PowerPC relocation type %u against %s",
                            f->path, type, sym_name_for(f, rr.symidx));
                    }
                } else if (opt.arch == ARCH_LOONGARCH) {
                    if (type == R_LARCH_NONE || type == R_LARCH_RELAX ||
                        type == R_LARCH_MARK_LA || type == R_LARCH_MARK_PCREL ||
                        type == R_LARCH_ALIGN)
                        continue;
                    switch (type) {
                    case R_LARCH_GOT_PC_HI20:
                    case R_LARCH_GOT_PC_LO12:
                    case R_LARCH_GOT64_PC_LO20:
                    case R_LARCH_GOT64_PC_HI12:
                    case R_LARCH_GOT_HI20:
                    case R_LARCH_GOT_LO12:
                    case R_LARCH_GOT64_LO20:
                    case R_LARCH_GOT64_HI12:
                        get_got_slot(f, rr.symidx, &sr, dynout);
                        break;
                    case R_LARCH_B16:
                    case R_LARCH_B21:
                    case R_LARCH_B26:
                    case R_LARCH_CALL36:
                    case R_LARCH_PCALA_HI20:
                    case R_LARCH_PCALA_LO12:
                        if (!sr.local && sr.gi >= 0 && syms[sr.gi].state == 0)
                            ensure_plt(sr.gi, dynout);
                        break;
                    case R_LARCH_32:
                    case R_LARCH_64:
                    case R_LARCH_32_PCREL:
                    case R_LARCH_64_PCREL:
                        add_rel_abs(f, ti, &rr, &sr, dynout);
                        break;
                    case R_LARCH_PCREL20_S2:
                    case R_LARCH_ABS_HI20:
                    case R_LARCH_ABS_LO12:
                    case R_LARCH_ABS64_LO20:
                    case R_LARCH_ABS64_HI12:
                    case R_LARCH_PCALA64_LO20:
                    case R_LARCH_PCALA64_HI12:
                    case R_LARCH_ADD8:
                    case R_LARCH_ADD16:
                    case R_LARCH_ADD24:
                    case R_LARCH_ADD32:
                    case R_LARCH_ADD64:
                    case R_LARCH_SUB8:
                    case R_LARCH_SUB16:
                    case R_LARCH_SUB24:
                    case R_LARCH_SUB32:
                    case R_LARCH_SUB64:
                        break;
                    default:
                        die("%s: unsupported LoongArch relocation type %u against %s",
                            f->path, type, sym_name_for(f, rr.symidx));
                    }
                }
            }
        }
    }
    has_dynamic = dynout;
    gotplt_slots = 3 + nplt;
}

static int symtab_include(const Sym *s) {
    if (s->name[0] == 0) return 0;
    if (!opt.emit_symtab) return 0;
    return 1;
}

static size_t count_dyn_entries(void) {
    size_t n = 0;
    n += 8; /* STRTAB SYMTAB STRSZ SYMENT HASH REL RELSZ RELENT */
    if (nplt) n += 4; /* PLTGOT PLTRELSZ PLTREL JMPREL */
    n += 2; /* FLAGS_1 NULL */
    return n;
}

static void prepare_tables(void) {
    /* local commons become .bss allocations */
    for (size_t i = 0; i < nsyms; i++) {
        Sym *s = &syms[i];
        if (s->state != 2) continue;
        uint64_t align = s->value ? s->value : 4;
        uint64_t off = ALIGN_UP(bss_used, align);
        s->value = off;
        s->state = 1;
        s->is_abs = 1;
        s->final_sec = O_BSS;
        bss_used = off + s->size;
    }
    /* dynamic symbol table */
    if (has_dynamic) {
        for (size_t i = 0; i < nsyms; i++) {
            Sym *s = &syms[i];
            if (s->state == 0 && s->binding != STB_WEAK) {
                /* unresolved strong symbol in a dynamic link may be a DSO */
                ensure_dynsym((int)i);
            }
        }
        if (opt.shared || opt.export_dynamic) {
            for (size_t i = 0; i < nsyms; i++) {
                Sym *s = &syms[i];
                if (s->state == 1 && !s->is_abs && s->binding != STB_WEAK)
                    ensure_dynsym((int)i);
            }
        }
    }
    /* names and sizes */
    uint64_t strsz = 1;
    for (size_t i = 0; i < ndyn; i++) {
        Sym *s = &syms[dynlist[i]];
        s->dynstr_off = (uint32_t)strsz;
        strsz += s->len + 1;
    }
    if (has_dynamic) {
        osec[O_DYNSTR].size = strsz;
        osec[O_DYNSYM].size = (ndyn + 1) * 16;
    }
    if (has_dynamic) {
        nbuckets = 1;
        while ((size_t)nbuckets < ndyn + 1) nbuckets <<= 1;
        osec[O_HASH].size = 8 + ((size_t)nbuckets + ndyn + 1) * 4;
        osec[O_REL_DYN].size = ndynrels * (rela_target() ? 12 : 8);
        osec[O_REL_PLT].size = npltrels * (rela_target() ? 12 : 8);
        osec[O_DYNAMIC].size = count_dyn_entries() * 8;
    }
    osec[O_GOT].size = (uint64_t)got_slots * 4;
    osec[O_GOT_PLT].size = nplt ? (uint64_t)gotplt_slots * 4 : 0;
    if (opt.arch == ARCH_M68K)
        osec[O_PLT].size = nplt ? 12 + 12 * (uint64_t)nplt : 0;
    else if (opt.arch == ARCH_LOONGARCH)
        osec[O_PLT].size = nplt ? 32 + 16 * (uint64_t)nplt : 0;
    else
        osec[O_PLT].size = nplt ? 16 + 16 * (uint64_t)nplt : 0;
    if (nplt) osec[O_GOT_PLT].size = (uint64_t)gotplt_slots * 4;
    /* strtab + symtab */
    size_t symc = 0;
    uint64_t sstrsz = 1;
    if (opt.emit_symtab) {
        for (size_t i = 0; i < nsyms; i++) {
            Sym *s = &syms[i];
            if (s->state == 0 && s->binding != STB_WEAK) continue;
            s->strtab_off = (uint32_t)sstrsz;
            sstrsz += s->len + 1;
            symc++;
        }
    }
    osec[O_STRTAB].size = opt.emit_symtab ? sstrsz : 0;
    osec[O_SYMTAB].size = opt.emit_symtab ? (symc + 1) * 16 : 0;
}

static void size_inputs(void) {
    for (int oi = 0; oi < nordered; oi++) {
        Obj *f = &objs[ordered[oi]];
        for (int i = 0; i < f->nsec; i++) {
            ISec *is = &f->isecs[i];
            if (is->outsec < 0) continue;
            add_insec(&osec[is->outsec], is);
        }
    }
    for (int id = 0; id < O_COUNT; id++) {
        OSec *o = &osec[id];
        if (id == O_BSS) {
            uint64_t off = bss_used;
            for (size_t i = 0; i < o->nins; i++) {
                ISec *is = ((ISec **)o->ins)[i];
                uint64_t align = is->align ? is->align : 1;
                off = ALIGN_UP(off, align);
                is->out_off = off;
                off += is->size;
                if (is->align > o->align) o->align = is->align;
            }
            if (o->nins) { o->size = off - bss_used; o->present = 1; }
            bss_used = off;
            continue;
        }
        if (!o->nins) continue;
        uint64_t off = 0;
        for (size_t i = 0; i < o->nins; i++) {
            ISec *is = ((ISec **)o->ins)[i];
            uint64_t align = is->align ? is->align : 1;
            if (align > PAGE_SIZE) align = PAGE_SIZE;
            off = ALIGN_UP(off, align);
            is->out_off = off;
            off += is->size;
            if (is->align > o->align) o->align = is->align;
        }
        o->size = off;
        o->present = 1;
    }
}

static void layout_all(void) {
    for (int id = 0; id < O_COUNT; id++)
        if (osec[id].size > 0 || osec[id].genlen > 0) osec[id].present = 1;
    output_type = (opt.shared || opt.pie) ? ET_DYN : ET_EXEC;
    base_addr = (output_type == ET_EXEC) ? 0x00010000 : 0;
    int nph = 4;
    if (has_dynamic) nph++;
    nph++;
    nphdr = nph;
    static const int seg_order[3][16] = {
        { O_HASH, O_DYNSYM, O_DYNSTR, O_REL_DYN, O_REL_PLT, O_RODATA, -1 },
        { O_PLT, O_TEXT, -1 },
        { O_DYNAMIC, O_GOT, O_GOT_PLT, O_DATA, O_BSS, -1 }
    };
    uint64_t hdr_end = ALIGN_UP(sizeof(Elf32_Ehdr) + (uint64_t)nphdr * sizeof(Elf32_Phdr), 4);
    uint64_t off = 0;
    for (int s = 0; s < 3; s++) {
        if (s > 0) off = ALIGN_UP(off, PAGE_SIZE);
        seg_off[s] = off;
        seg_vaddr[s] = base_addr + off;
        if (s == 0) off = hdr_end;
        uint64_t file_end = off, mem_end = off;
        for (int k = 0; seg_order[s][k] >= 0; k++) {
            int id = seg_order[s][k];
            OSec *o = &osec[id];
            if (!o->present) continue;
            uint64_t align = o->align ? o->align : 1;
            if (align > PAGE_SIZE) align = PAGE_SIZE;
            off = ALIGN_UP(off, align);
            o->offset = off;
            o->vaddr = base_addr + off;
            off += o->size;
            if (id == O_BSS) mem_end = off;
            else { file_end = off; mem_end = off; }
        }
        seg_filesz[s] = file_end - seg_off[s];
        seg_memsz[s] = mem_end - seg_off[s];
        off = mem_end;
    }
    uint64_t end_all = ALIGN_UP(seg_off[2] + seg_filesz[2], 4);
    osec[O_SHSTRTAB].present = 1;
    Buf shstr = {0};
    buf_append_u8(&shstr, 0);
    int shndx = 1;
    for (int id = 0; id < O_COUNT; id++) {
        OSec *o = &osec[id];
        if (!o->present) { o->name_off = 0; continue; }
        o->name_off = (uint32_t)shstr.len;
        buf_append_str(&shstr, o->name);
        buf_append_u8(&shstr, 0);
        o->shndx = shndx++;
    }
    osec[O_SHSTRTAB].gen = shstr.p;
    osec[O_SHSTRTAB].genlen = osec[O_SHSTRTAB].size = shstr.len;
    osec[O_SHSTRTAB].present = 1;
    uint64_t noff = end_all;
    int nonalloc[] = { O_SYMTAB, O_STRTAB, O_SHSTRTAB };
    for (size_t i = 0; i < ARRAY_SIZE(nonalloc); i++) {
        int id = nonalloc[i];
        OSec *o = &osec[id];
        if (!o->present) continue;
        noff = ALIGN_UP(noff, o->align ? o->align : 1);
        o->offset = noff;
        o->vaddr = 0;
        noff += o->size;
    }
    shoff = ALIGN_UP(noff, 4);
    shnum = (uint64_t)shndx;
    file_size = shoff + shnum * sizeof(Elf32_Shdr);
}

static void finalize_addrs(void) {
    for (size_t i = 0; i < nsyms; i++) {
        Sym *s = &syms[i];
        if (s->state != 1) continue;
        if (s->is_abs) {
            if (s->final_sec == O_BSS) s->final_addr = osec[O_BSS].vaddr + s->value;
            else s->final_addr = s->value;
            continue;
        }
        Obj *f = &objs[s->obj];
        if (s->sec < 0 || s->sec >= f->nsec) { s->final_addr = s->value; continue; }
        ISec *is = &f->isecs[s->sec];
        int os = is->outsec;
        if (os < 0) die("%s: symbol %s in non-allocated section", f->path, s->name);
        s->final_addr = osec[os].vaddr + is->out_off + s->value;
        s->final_sec = os;
    }
}

static uint64_t local_addr(Ref *sr) {
    Obj *f = &objs[sr->obj];
    ISec *is = &f->isecs[sr->sec];
    if (is->outsec < 0) die("%s: relocation against non-allocated section", f->path);
    return osec[is->outsec].vaddr + is->out_off + sr->value;
}

static uint64_t got_slot_addr(int slot) { return osec[O_GOT].vaddr + 4 * (uint64_t)slot; }
static uint64_t plt_entry_addr(int pi) {
    if (opt.arch == ARCH_M68K) return osec[O_PLT].vaddr + 12 + 12 * (uint64_t)pi;
    if (opt.arch == ARCH_LOONGARCH) return osec[O_PLT].vaddr + 32 + 16 * (uint64_t)pi;
    return osec[O_PLT].vaddr + 16 + 16 * (uint64_t)pi;
}

static uint64_t ref_value(Obj *f, Ref *sr) {
    if (sr->zero) return 0;
    if (sr->local) return sr->abs ? sr->value : local_addr(sr);
    Sym *s = &syms[sr->gi];
    if (s->state == 0) return 0;
    return s->final_addr;
}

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
    uint32_t lo = imm & 0xffffu, hi = (imm >> 16) & 0x1fu;
    return (insn & 0xfc0003e0u) | (lo << 10) | hi;
}
static uint32_t la_set_d10k16(uint32_t insn, uint32_t imm) {
    uint32_t lo = imm & 0xffffu, hi = (imm >> 16) & 0x3ffu;
    return (insn & 0xfc000000u) | (lo << 10) | hi;
}
static int la_is_jirl(uint32_t insn) { return (insn & 0xfc000000u) == 0x4c000000u; }
static uint64_t la_page(uint64_t x) { return x & ~0xfffULL; }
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
static uint64_t la_sign_extend(uint64_t val, int bits) {
    uint64_t m = 1ULL << (bits - 1);
    return (val ^ m) - m;
}
static void la_check_align(Obj *f, uint64_t val, const char *name) {
    if (val & 3) die("%s: LoongArch relocation %s: unaligned target 0x%llx",
                     f->path, name, (unsigned long long)val);
}

static int ppc_is_plt_reloc(uint32_t type) {
    return type == R_PPC_PLTREL24 || type == R_PPC_PLT32 ||
           type == R_PPC_PLTREL32 || type == R_PPC_PLT16_LO ||
           type == R_PPC_PLT16_HI || type == R_PPC_PLT16_HA;
}

static void ppc_patch16(uint8_t *at, uint64_t P, int exec, uint16_t imm) {
    if (exec) {
        uint8_t *w = at - (P & 3);
        uint32_t insn = rd32e(w);
        insn = (insn & 0xffff0000u) | imm;
        wr32e(w, insn);
    } else {
        wr16e(at, imm);
    }
}

static void ppc_patch_hi(uint8_t *at, uint64_t P, int exec, uint64_t val, int mode) {
    uint16_t imm;
    if (mode == 0) imm = (uint16_t)(val & 0xffff);
    else if (mode == 1) imm = (uint16_t)((val >> 16) & 0xffff);
    else imm = (uint16_t)(((val + 0x8000) >> 16) & 0xffff);
    ppc_patch16(at, P, exec, imm);
}

static void ppc_patch_branch(uint8_t *at, uint64_t P, int64_t delta, uint32_t mask,
                             int bits, const char *name, Obj *f) {
    if (delta & 3) die("%s: PowerPC relocation %s: unaligned branch target", f->path, name);
    int64_t d = delta >> 2;
    int64_t lim = (int64_t)1 << (bits - 1);
    if (d < -lim || d > lim - 1)
        die("%s: PowerPC relocation %s out of range (delta %lld)", f->path, name, (long long)delta);
    uint8_t *w = at - (P & 3);
    uint32_t insn = rd32e(w);
    insn = (insn & ~mask) | ((uint32_t)delta & mask);
    wr32e(w, insn);
}

static void apply_relocs(void) {
    for (int oi = 0; oi < nordered; oi++) {
        Obj *f = &objs[ordered[oi]];
        for (int si = 0; si < f->nsec; si++) {
            Elf32_Shdr *rsh = &f->sh[si];
            if (!relsec_ok(rsh)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nsec) continue;
            ISec *target = &f->isecs[ti];
            if (target->outsec < 0) continue;
            size_t n = relsec_count(rsh);
            int is_exec = (osec[target->outsec].flags & SHF_EXECINSTR) != 0;
            for (size_t ri = 0; ri < n; ri++) {
                InRel rr = get_inrel(f, rsh, ri);
                uint32_t type = rr.type;
                if (type == 0) continue;
                if (opt.arch == ARCH_LOONGARCH) {
                    if (type == R_LARCH_NONE || type == R_LARCH_RELAX ||
                        type == R_LARCH_MARK_LA || type == R_LARCH_MARK_PCREL ||
                        type == R_LARCH_ALIGN)
                        continue;
                }
                Ref sr;
                resolve_ref(f, rr.symidx, &sr);
                if (sr.type == STT_SECTION || sr.zero) sr.zero = 1;
                uint64_t P = osec[target->outsec].vaddr + target->out_off + rr.off;
                uint8_t *at = outbuf + osec[target->outsec].offset + target->out_off + rr.off;
                int64_t A = rela_target() ? rr.addend : (int32_t)rd32(at);
                uint64_t S = ref_value(f, &sr);
                int64_t val;
                if (opt.arch == ARCH_M68K) {
                    switch (type) {
                    case R_68K_32: val = (int64_t)(int32_t)(S + (uint64_t)A); wr32(at, (uint32_t)val); break;
                    case R_68K_16: wr32(at, (rd32(at) & 0xffff0000u) | ((S + A) & 0xffff)); break;
                    case R_68K_8: at[0] = (uint8_t)(S + A); break;
                    case R_68K_PC32: val = (int64_t)(S + (uint64_t)A - P); wr32(at, (uint32_t)val); break;
                    case R_68K_PC16: wr32(at, (rd32(at) & 0xffff0000u) | ((S + A - P) & 0xffff)); break;
                    case R_68K_PC8: at[0] = (uint8_t)(S + A - P); break;
                    case R_68K_GOT32: {
                        int slot = sr.local ? f->local_got[rr.symidx] : syms[sr.gi].got_idx;
                        if (slot < 0) die("internal: m68k GOT slot missing");
                        val = (int64_t)(got_slot_addr(slot) + (uint64_t)A - P);
                        wr32(at, (uint32_t)val);
                        break;
                    }
                    case R_68K_GOT32O: {
                        int slot = sr.local ? f->local_got[rr.symidx] : syms[sr.gi].got_idx;
                        if (slot < 0) die("internal: m68k GOT slot missing");
                        val = (int64_t)(got_slot_addr(slot) + (uint64_t)A);
                        wr32(at, (uint32_t)val);
                        break;
                    }
                    case R_68K_PLT32: {
                        uint64_t LX = S;
                        if (!sr.local && sr.gi >= 0 && syms[sr.gi].state == 0) {
                            int pi = syms[sr.gi].plt_idx;
                            if (pi < 0) die("%s: missing PLT entry for %s", f->path, sym_name_for(f, rr.symidx));
                            LX = plt_entry_addr(pi);
                        }
                        val = (int64_t)(LX + (uint64_t)A - P);
                        wr32(at, (uint32_t)val);
                        break;
                    }
                    case R_68K_PLT32O: {
                        uint64_t LX = S;
                        if (!sr.local && sr.gi >= 0 && syms[sr.gi].state == 0) {
                            int pi = syms[sr.gi].plt_idx;
                            if (pi < 0) die("%s: missing PLT entry for %s", f->path, sym_name_for(f, rr.symidx));
                            LX = plt_entry_addr(pi);
                        }
                        val = (int64_t)(LX + (uint64_t)A);
                        wr32(at, (uint32_t)val);
                        break;
                    }
                    default:
                        die("%s: unsupported m68k relocation type %u", f->path, type);
                    }
                } else if (opt.arch == ARCH_SH) {
                    switch (type) {
                    case R_SH_DIR32: val = (int64_t)(int32_t)(S + (uint64_t)A); wr32(at, (uint32_t)val); break;
                    case R_SH_REL32: val = (int64_t)(S + (uint64_t)A - P); wr32(at, (uint32_t)val); break;
                    case R_SH_GOT32: {
                        int slot = sr.local ? f->local_got[rr.symidx] : syms[sr.gi].got_idx;
                        if (slot < 0) die("internal: SH GOT slot missing");
                        wr32(at, (uint32_t)(4 * (uint64_t)slot + (uint64_t)A));
                        break;
                    }
                    case R_SH_PLT32: {
                        uint64_t LX = S;
                        if (!sr.local && sr.gi >= 0 && syms[sr.gi].state == 0) {
                            int pi = syms[sr.gi].plt_idx;
                            if (pi < 0) die("%s: missing PLT entry for %s", f->path, sym_name_for(f, rr.symidx));
                            LX = plt_entry_addr(pi);
                        }
                        val = (int64_t)(LX + (uint64_t)A - P);
                        wr32(at, (uint32_t)val);
                        break;
                    }
                    case R_SH_GOTOFF: val = (int64_t)(S + (uint64_t)A - osec[O_GOT].vaddr); wr32(at, (uint32_t)val); break;
                    case R_SH_GOTPC: val = (int64_t)(osec[O_GOT].vaddr + (uint64_t)A - P); wr32(at, (uint32_t)val); break;
                    default:
                        die("%s: unsupported SH relocation type %u", f->path, type);
                    }
                } else if (opt.arch == ARCH_PPC) {
                    int64_t SA = (int64_t)(S + (uint64_t)A);
                    uint64_t LX = S;
                    if (ppc_is_plt_reloc(type) && !sr.local && sr.gi >= 0 && syms[sr.gi].state == 0) {
                        int pi = syms[sr.gi].plt_idx;
                        if (pi < 0) die("%s: missing PLT entry for %s", f->path, sym_name_for(f, rr.symidx));
                        LX = plt_entry_addr(pi);
                    }
                    switch (type) {
                    case R_PPC_ADDR32:
                    case R_PPC_UADDR32:
                        wr32e(at, (uint32_t)SA);
                        break;
                    case R_PPC_REL32:
                        val = (int64_t)(LX + (uint64_t)A - P);
                        wr32e(at, (uint32_t)val);
                        break;
                    case R_PPC_ADDR24: {
                        uint64_t v = (uint64_t)SA;
                        uint8_t *w = at - (P & 3);
                        uint32_t insn = rd32e(w);
                        insn = (insn & ~0x03fffffcu) | ((uint32_t)v & 0x03fffffcu);
                        wr32e(w, insn);
                        break;
                    }
                    case R_PPC_REL24:
                    case R_PPC_LOCAL24PC:
                    case R_PPC_PLTREL24:
                        ppc_patch_branch(at, P, (int64_t)(LX + (uint64_t)A - P),
                                         0x03fffffcu, 26, "REL24", f);
                        break;
                    case R_PPC_ADDR14:
                    case R_PPC_ADDR14_BRTAKEN:
                    case R_PPC_ADDR14_BRNTAKEN: {
                        uint8_t *w = at - (P & 3);
                        uint32_t insn = rd32e(w);
                        insn = (insn & ~0x0000fffcu) | ((uint32_t)SA & 0x0000fffcu);
                        wr32e(w, insn);
                        break;
                    }
                    case R_PPC_REL14:
                    case R_PPC_REL14_BRTAKEN:
                    case R_PPC_REL14_BRNTAKEN: {
                        int64_t delta = (int64_t)(S + (uint64_t)A - P);
                        if (delta & 3) die("%s: R_PPC_REL14 unaligned", f->path);
                        if (delta < -(1 << 15) || delta > (1 << 15) - 4)
                            die("%s: R_PPC_REL14 out of range", f->path);
                        uint8_t *w = at - (P & 3);
                        uint32_t insn = rd32e(w);
                        insn = (insn & ~0x0000fffcu) | ((uint32_t)delta & 0x0000fffcu);
                        wr32e(w, insn);
                        break;
                    }
                    case R_PPC_ADDR16:
                    case R_PPC_ADDR16_LO:
                        ppc_patch_hi(at, P, is_exec, (uint64_t)SA, 0);
                        break;
                    case R_PPC_ADDR16_HI:
                        ppc_patch_hi(at, P, is_exec, (uint64_t)SA, 1);
                        break;
                    case R_PPC_ADDR16_HA:
                        ppc_patch_hi(at, P, is_exec, (uint64_t)SA, 2);
                        break;
                    case R_PPC_REL16:
                    case R_PPC_REL16_LO: {
                        int64_t v = (int64_t)(S + (uint64_t)A - P);
                        ppc_patch16(at, P, is_exec, (uint16_t)(v & 0xffff));
                        break;
                    }
                    case R_PPC_REL16_HI: {
                        int64_t v = (int64_t)(S + (uint64_t)A - P);
                        ppc_patch16(at, P, is_exec, (uint16_t)((v >> 16) & 0xffff));
                        break;
                    }
                    case R_PPC_REL16_HA: {
                        int64_t v = (int64_t)(S + (uint64_t)A - P);
                        ppc_patch16(at, P, is_exec, (uint16_t)(((v + 0x8000) >> 16) & 0xffff));
                        break;
                    }
                    case R_PPC_PLT32:
                        wr32e(at, (uint32_t)(LX + (uint64_t)A));
                        break;
                    case R_PPC_PLTREL32:
                        wr32e(at, (uint32_t)(LX + (uint64_t)A - P));
                        break;
                    case R_PPC_PLT16_LO: {
                        uint64_t v = LX + (uint64_t)A;
                        ppc_patch16(at, P, is_exec, (uint16_t)(v & 0xffff));
                        break;
                    }
                    case R_PPC_PLT16_HI: {
                        uint64_t v = LX + (uint64_t)A;
                        ppc_patch16(at, P, is_exec, (uint16_t)((v >> 16) & 0xffff));
                        break;
                    }
                    case R_PPC_PLT16_HA: {
                        uint64_t v = LX + (uint64_t)A;
                        ppc_patch16(at, P, is_exec, (uint16_t)(((v + 0x8000) >> 16) & 0xffff));
                        break;
                    }
                    case R_PPC_GOT16:
                    case R_PPC_GOT16_LO:
                    case R_PPC_GOT16_HI:
                    case R_PPC_GOT16_HA: {
                        int slot = sr.local ? f->local_got[rr.symidx] : syms[sr.gi].got_idx;
                        if (slot < 0) die("internal: PowerPC GOT slot missing");
                        uint64_t G = got_slot_addr(slot) + (uint64_t)A;
                        int mode = (type == R_PPC_GOT16_HI) ? 1 :
                                   (type == R_PPC_GOT16_HA) ? 2 : 0;
                        ppc_patch_hi(at, P, is_exec, G, mode);
                        break;
                    }
                    case R_PPC_TOC16: {
                        uint64_t v = S + (uint64_t)A - osec[O_GOT].vaddr;
                        ppc_patch16(at, P, is_exec, (uint16_t)(v & 0xffff));
                        break;
                    }
                    case R_PPC_SECTOFF:
                    case R_PPC_SECTOFF_LO:
                    case R_PPC_SECTOFF_HI:
                    case R_PPC_SECTOFF_HA: {
                        uint64_t base = osec[target->outsec].vaddr;
                        uint64_t v = S + (uint64_t)A - base;
                        int mode = (type == R_PPC_SECTOFF_HI) ? 1 :
                                   (type == R_PPC_SECTOFF_HA) ? 2 : 0;
                        ppc_patch_hi(at, P, is_exec, v, mode);
                        break;
                    }
                    case R_PPC_SDAREL16: {
                        uint64_t v = S + (uint64_t)A - osec[O_DATA].vaddr;
                        ppc_patch16(at, P, is_exec, (uint16_t)(v & 0xffff));
                        break;
                    }
                    default:
                        die("%s: unsupported PowerPC relocation type %u", f->path, type);
                    }
                } else if (opt.arch == ARCH_LOONGARCH) {
                    int64_t SA = (int64_t)(S + (uint64_t)A);
                    uint64_t LX = S;
                    if (!sr.local && sr.gi >= 0 && syms[sr.gi].state == 0) {
                        int pi = syms[sr.gi].plt_idx;
                        if (pi >= 0 &&
                            (type == R_LARCH_B16 || type == R_LARCH_B21 ||
                             type == R_LARCH_B26 || type == R_LARCH_CALL36 ||
                             type == R_LARCH_PCALA_HI20 || type == R_LARCH_PCALA_LO12))
                            LX = plt_entry_addr(pi);
                    }
                    uint64_t GA = 0;
                    int is_got = type == R_LARCH_GOT_PC_HI20 || type == R_LARCH_GOT_PC_LO12 ||
                                 type == R_LARCH_GOT64_PC_LO20 || type == R_LARCH_GOT64_PC_HI12 ||
                                 type == R_LARCH_GOT_HI20 || type == R_LARCH_GOT_LO12 ||
                                 type == R_LARCH_GOT64_LO20 || type == R_LARCH_GOT64_HI12;
                    if (is_got) {
                        int slot = sr.local ? f->local_got[rr.symidx] : syms[sr.gi].got_idx;
                        if (slot < 0) die("internal: LoongArch GOT slot missing");
                        GA = got_slot_addr(slot) + (uint64_t)A;
                    }
                    uint32_t insn = rd32e(at);
                    switch (type) {
                    case R_LARCH_32:
                        wr32e(at, (uint32_t)SA);
                        break;
                    case R_LARCH_64:
                        wr32(at, (uint32_t)SA);
                        wr32(at + 4, (uint32_t)((uint64_t)SA >> 32));
                        break;
                    case R_LARCH_32_PCREL: {
                        int64_t v = SA - (int64_t)P;
                        if (v < INT32_MIN || v > INT32_MAX)
                            die("%s: R_LARCH_32_PCREL overflow", f->path);
                        wr32e(at, (uint32_t)(int32_t)v);
                        break;
                    }
                    case R_LARCH_64_PCREL: {
                        uint64_t v = (uint64_t)(SA - (int64_t)P);
                        wr32(at, (uint32_t)v);
                        wr32(at + 4, (uint32_t)(v >> 32));
                        break;
                    }
                    case R_LARCH_PCREL20_S2: {
                        int64_t v = (int64_t)((int64_t)LX + A - (int64_t)P);
                        if (v < -(1 << 21) || v > (1 << 21) - 1)
                            die("%s: R_LARCH_PCREL20_S2 out of range", f->path);
                        la_check_align(f, (uint64_t)v, "R_LARCH_PCREL20_S2");
                        wr32e(at, la_set_j20(insn, (uint32_t)(v >> 2)));
                        break;
                    }
                    case R_LARCH_B16: {
                        int64_t v = (int64_t)(LX + A - P);
                        la_check_align(f, (uint64_t)v, "R_LARCH_B16");
                        if (v < -(1 << 17) || v > (1 << 17) - 1)
                            die("%s: R_LARCH_B16 out of range (delta %lld)", f->path, (long long)v);
                        wr32e(at, la_set_k16(insn, (uint32_t)(v >> 2)));
                        break;
                    }
                    case R_LARCH_B21: {
                        int64_t v = (int64_t)(LX + A - P);
                        la_check_align(f, (uint64_t)v, "R_LARCH_B21");
                        if (v < -(1 << 22) || v > (1 << 22) - 1)
                            die("%s: R_LARCH_B21 out of range (delta %lld)", f->path, (long long)v);
                        wr32e(at, la_set_d5k16(insn, (uint32_t)(v >> 2)));
                        break;
                    }
                    case R_LARCH_B26: {
                        int64_t v = (int64_t)(LX + A - P);
                        la_check_align(f, (uint64_t)v, "R_LARCH_B26");
                        if (v < -(1 << 27) || v > (1 << 27) - 1)
                            die("%s: R_LARCH_B26 out of range (delta %lld)", f->path, (long long)v);
                        wr32e(at, la_set_d10k16(insn, (uint32_t)(v >> 2)));
                        break;
                    }
                    case R_LARCH_CALL36: {
                        uint64_t v = (uint64_t)(LX + A - (int64_t)P);
                        la_check_align(f, v, "R_LARCH_CALL36");
                        uint64_t adj = v + 0x20000;
                        if ((uint64_t)la_sign_extend(adj, 38) != adj)
                            die("%s: R_LARCH_CALL36 out of range", f->path);
                        uint32_t hi20 = (uint32_t)((v + (1ULL << 17)) >> 18) & 0xfffffu;
                        uint32_t lo16 = (uint32_t)(v >> 2) & 0xffffu;
                        wr32e(at, la_set_j20(insn, hi20));
                        wr32e(at + 4, la_set_k16(rd32e(at + 4), lo16));
                        break;
                    }
                    case R_LARCH_ABS_HI20:
                        wr32e(at, la_set_j20(insn, (uint32_t)((uint64_t)SA >> 12) & 0xfffffu));
                        break;
                    case R_LARCH_ABS_LO12:
                        wr32e(at, la_set_k12(insn, (uint32_t)((uint64_t)SA & 0xfffu)));
                        break;
                    case R_LARCH_ABS64_LO20:
                        wr32e(at, la_set_j20(insn, (uint32_t)((uint64_t)SA >> 32) & 0xfffffu));
                        break;
                    case R_LARCH_ABS64_HI12:
                        wr32e(at, la_set_k12(insn, (uint32_t)((uint64_t)SA >> 52) & 0xfffu));
                        break;
                    case R_LARCH_PCALA_HI20: {
                        uint32_t imm = la_hi20_imm((uint64_t)LX + A, P, "R_LARCH_PCALA_HI20");
                        wr32e(at, la_set_j20(insn, imm));
                        break;
                    }
                    case R_LARCH_PCALA_LO12:
                        if (la_is_jirl(insn)) {
                            la_check_align(f, (uint64_t)((int64_t)LX + A), "R_LARCH_PCALA_LO12");
                            int64_t sv = (int64_t)la_sign_extend((uint64_t)((int64_t)LX + A), 12);
                            wr32e(at, la_set_k16(insn, (uint32_t)(sv >> 2)));
                        } else {
                            wr32e(at, la_set_k12(insn, (uint32_t)((uint64_t)((int64_t)LX + A) & 0xfffu)));
                        }
                        break;
                    case R_LARCH_PCALA64_LO20: {
                        uint64_t d = la_page_delta((uint64_t)SA, P - 8);
                        wr32e(at, la_set_j20(insn, (uint32_t)(d >> 32) & 0xfffffu));
                        break;
                    }
                    case R_LARCH_PCALA64_HI12: {
                        uint64_t d = la_page_delta((uint64_t)SA, P - 12);
                        wr32e(at, la_set_k12(insn, (uint32_t)(d >> 52) & 0xfffu));
                        break;
                    }
                    case R_LARCH_GOT_PC_HI20: {
                        uint32_t imm = la_hi20_imm(GA, P, "R_LARCH_GOT_PC_HI20");
                        wr32e(at, la_set_j20(insn, imm));
                        break;
                    }
                    case R_LARCH_GOT_PC_LO12:
                        wr32e(at, la_set_k12(insn, (uint32_t)(GA & 0xfffu)));
                        break;
                    case R_LARCH_GOT64_PC_LO20: {
                        uint64_t d = la_page_delta(GA, P - 8);
                        wr32e(at, la_set_j20(insn, (uint32_t)(d >> 32) & 0xfffffu));
                        break;
                    }
                    case R_LARCH_GOT64_PC_HI12: {
                        uint64_t d = la_page_delta(GA, P - 12);
                        wr32e(at, la_set_k12(insn, (uint32_t)(d >> 52) & 0xfffu));
                        break;
                    }
                    case R_LARCH_GOT_HI20:
                        wr32e(at, la_set_j20(insn, (uint32_t)(GA >> 12) & 0xfffffu));
                        break;
                    case R_LARCH_GOT_LO12:
                        wr32e(at, la_set_k12(insn, (uint32_t)(GA & 0xfffu)));
                        break;
                    case R_LARCH_GOT64_LO20:
                        wr32e(at, la_set_j20(insn, (uint32_t)(GA >> 32) & 0xfffffu));
                        break;
                    case R_LARCH_GOT64_HI12:
                        wr32e(at, la_set_k12(insn, (uint32_t)(GA >> 52) & 0xfffu));
                        break;
                    case R_LARCH_ADD8:
                        at[0] = (uint8_t)(at[0] + SA);
                        break;
                    case R_LARCH_ADD16:
                        wr16e(at, (uint16_t)(rd16e(at) + SA));
                        break;
                    case R_LARCH_ADD24: {
                        uint32_t v = rd32e(at);
                        v += (uint32_t)SA;
                        wr32e(at, (v & 0x00ffffffu) | (rd32e(at) & 0xff000000u));
                        break;
                    }
                    case R_LARCH_ADD32:
                        wr32e(at, rd32e(at) + (uint32_t)SA);
                        break;
                    case R_LARCH_ADD64: {
                        uint64_t v = rd32(at) | ((uint64_t)rd32(at + 4) << 32);
                        v += (uint64_t)SA;
                        wr32(at, (uint32_t)v);
                        wr32(at + 4, (uint32_t)(v >> 32));
                        break;
                    }
                    case R_LARCH_SUB8:
                        at[0] = (uint8_t)(at[0] - SA);
                        break;
                    case R_LARCH_SUB16:
                        wr16e(at, (uint16_t)(rd16e(at) - SA));
                        break;
                    case R_LARCH_SUB24: {
                        uint32_t v = rd32e(at);
                        v -= (uint32_t)SA;
                        wr32e(at, (v & 0x00ffffffu) | (rd32e(at) & 0xff000000u));
                        break;
                    }
                    case R_LARCH_SUB32:
                        wr32e(at, rd32e(at) - (uint32_t)SA);
                        break;
                    case R_LARCH_SUB64: {
                        uint64_t v = rd32(at) | ((uint64_t)rd32(at + 4) << 32);
                        v -= (uint64_t)SA;
                        wr32(at, (uint32_t)v);
                        wr32(at + 4, (uint32_t)(v >> 32));
                        break;
                    }
                    default:
                        die("%s: unsupported LoongArch relocation type %u", f->path, type);
                    }
                }
            }
        }
    }
}

static void put32(uint8_t *b, size_t off, uint32_t v) { wr32(b + off, v); }
static void put16(uint8_t *b, size_t off, uint16_t v) { memcpy(b + off, &v, 2); }
static void put8(uint8_t *b, size_t off, uint8_t v) { b[off] = v; }

static uint64_t drel_ref_addr(DRel *d) {
    if (d->ref_local) {
        if (d->ref_abs) return d->ref_value;
        Obj *f = &objs[d->ref_obj];
        ISec *is = &f->isecs[d->ref_sec];
        return osec[is->outsec].vaddr + is->out_off + d->ref_value;
    }
    if (d->ref_sym >= 0 && syms[d->ref_sym].state == 1 && !syms[d->ref_sym].is_abs)
        return syms[d->ref_sym].final_addr;
    return 0;
}

static int64_t drel_addend_value(DRel *d) {
    int is_data_abs = (opt.arch == ARCH_PPC &&
                       (d->type == R_PPC_ADDR32 || d->type == R_PPC_UADDR32)) ||
                      (opt.arch == ARCH_LOONGARCH &&
                       (d->type == R_LARCH_32 || d->type == R_LARCH_64));
    if (d->type == arch_relative_type() || is_data_abs)
        return (int64_t)drel_ref_addr(d) + d->addend;
    return 0;
}

static void build_got(void) {
    /* .got */
    if (osec[O_GOT].size) {
        uint8_t *gb = xcalloc(1, osec[O_GOT].size);
        for (size_t i = 0; i < nsyms; i++) {
            Sym *s = &syms[i];
            if (s->got_idx < 0 || s->state == 0) continue;
            put32(gb, (size_t)s->got_idx * 4, (uint32_t)s->final_addr);
        }
        for (size_t i = 0; i < nlocal_gots; i++) {
            LocalGot *lg = &local_gots[i];
            Obj *f = &objs[lg->obj];
            Elf32_Sym *es = &f->syms[lg->symidx];
            uint64_t v;
            if (es->st_shndx == SHN_ABS) v = es->st_value;
            else {
                ISec *is = &f->isecs[es->st_shndx];
                v = osec[is->outsec].vaddr + is->out_off + es->st_value;
            }
            put32(gb, (size_t)lg->slot * 4, (uint32_t)v);
        }
        osec[O_GOT].gen = gb;
    }
}

static void build_dynamic_tables(void) {
    if (!has_dynamic) return;

    /* .dynstr */
    uint8_t *ds = xcalloc(1, osec[O_DYNSTR].size);
    for (size_t i = 0; i < ndyn; i++) {
        Sym *s = &syms[dynlist[i]];
        memcpy(ds + s->dynstr_off, s->name, s->len);
    }
    osec[O_DYNSTR].gen = ds;

    /* .dynsym */
    uint8_t *dy = xcalloc(1, osec[O_DYNSYM].size);
    for (size_t i = 0; i < ndyn; i++) {
        Sym *s = &syms[dynlist[i]];
        uint8_t *e = dy + (i + 1) * 16;
        put32(e, 0, s->dynstr_off);
        put32(e, 4, (uint32_t)(s->state == 1 && !s->is_abs ? s->final_addr : 0));
        put32(e, 8, (uint32_t)s->size);
        uint8_t bind = s->binding ? s->binding : STB_GLOBAL;
        put8(e, 12, ELF32_ST_INFO(bind, s->type ? s->type : STT_NOTYPE));
        put8(e, 13, s->visibility);
        if (s->state == 1 && !s->is_abs && s->final_sec >= 0 && osec[s->final_sec].shndx > 0)
            put16(e, 14, (uint16_t)osec[s->final_sec].shndx);
        else
            put16(e, 14, SHN_UNDEF);
    }
    osec[O_DYNSYM].gen = dy;

    /* .hash */
    uint8_t *hb = xcalloc(1, osec[O_HASH].size);
    put32(hb, 0, (uint32_t)nbuckets);
    put32(hb, 4, (uint32_t)(ndyn + 1));
    for (size_t i = 0; i < ndyn; i++) {
        Sym *s = &syms[dynlist[i]];
        uint32_t h = elf_hash(s->name) % (uint32_t)nbuckets;
        put32(hb, 8 + 4 * h, (uint32_t)(i + 1));
        uint32_t chain_off = 8 + 4 * (nbuckets + (int)(i + 1));
        (void)chain_off;
    }
    /* chain entries built by walking bucket lists backward for simplicity */
    for (int b = 0; b < nbuckets; b++) {
        uint32_t head = 0;
        for (size_t i = 0; i < ndyn; i++) {
            Sym *s = &syms[dynlist[i]];
            if ((int)(elf_hash(s->name) % (uint32_t)nbuckets) != b) continue;
            put32(hb, 8 + 4 * (uint32_t)(nbuckets + 1 + i), head);
            head = (uint32_t)(i + 1);
        }
        put32(hb, 8 + 4 * b, head);
    }
    osec[O_HASH].gen = hb;

    /* .rel(a).dyn and .rel(a).plt */
    uint64_t rs = rela_target() ? 12 : 8;
    uint8_t *rb = xcalloc(1, osec[O_REL_DYN].size ? osec[O_REL_DYN].size : 1);
    for (size_t i = 0; i < ndynrels; i++) {
        DRel *d = &dynrels[i];
        uint64_t off = 0;
        if (d->kind == 0) {
            Obj *f = &objs[d->obj];
            ISec *is = &f->isecs[d->sec];
            off = osec[is->outsec].vaddr + is->out_off + d->off;
        } else if (d->kind == 1) {
            off = got_slot_addr(d->slot);
        } else if (d->kind == 2) {
            off = osec[O_GOT_PLT].vaddr + 4 * (uint64_t)(3 + d->slot);
        } else if (d->kind == 4) {
            off = plt_entry_addr(d->slot) + 12;
        }
        uint32_t symi = 0;
        if (d->sym >= 0) symi = (uint32_t)syms[d->sym].dynsym_idx;
        put32(rb, i * rs, (uint32_t)off);
        put32(rb, i * rs + 4, ELF32_R_INFO(symi, d->type));
        if (rela_target()) put32(rb, i * rs + 8, (uint32_t)drel_addend_value(d));
    }
    osec[O_REL_DYN].gen = rb;
    if (osec[O_REL_PLT].size) {
        uint8_t *pb = xcalloc(1, osec[O_REL_PLT].size);
        for (size_t i = 0; i < npltrels; i++) {
            DRel *d = &pltrels[i];
            uint64_t off = osec[O_GOT_PLT].vaddr + 4 * (uint64_t)(3 + d->slot);
            uint32_t symi = (uint32_t)syms[d->sym].dynsym_idx;
            put32(pb, i * rs, (uint32_t)off);
            put32(pb, i * rs + 4, ELF32_R_INFO(symi, d->type));
            if (rela_target()) put32(pb, i * rs + 8, 0);
        }
        osec[O_REL_PLT].gen = pb;
    }

    /* .dynamic */
    uint8_t *db = xcalloc(1, osec[O_DYNAMIC].size);
    size_t n = 0;
#define DYN(tag, val) do { put32(db, n * 8, (uint32_t)(tag)); put32(db, n * 8 + 4, (uint32_t)(val)); n++; } while (0)
    DYN(DT_HASH, osec[O_HASH].vaddr);
    DYN(DT_STRTAB, osec[O_DYNSTR].vaddr);
    DYN(DT_SYMTAB, osec[O_DYNSYM].vaddr);
    DYN(DT_STRSZ, osec[O_DYNSTR].size);
    DYN(DT_SYMENT, 16);
    if (rela_target()) {
        DYN(DT_RELA, osec[O_REL_DYN].vaddr);
        DYN(DT_RELASZ, osec[O_REL_DYN].size);
        DYN(DT_RELAENT, 12);
    } else {
        DYN(DT_REL, osec[O_REL_DYN].vaddr);
        DYN(DT_RELSZ, osec[O_REL_DYN].size);
        DYN(DT_RELENT, 8);
    }
    if (nplt) {
        DYN(DT_PLTGOT, osec[O_GOT_PLT].vaddr);
        DYN(DT_PLTRELSZ, osec[O_REL_PLT].size);
        DYN(DT_PLTREL, rela_target() ? DT_RELA : DT_REL);
        DYN(DT_JMPREL, osec[O_REL_PLT].vaddr);
    }
    DYN(DT_FLAGS_1, opt.shared ? 0 : DF_1_PIE);
    DYN(DT_NULL, 0);
#undef DYN
    if (n != count_dyn_entries()) die("internal: dynamic entry count mismatch");
    osec[O_DYNAMIC].gen = db;

    /* .got.plt and .plt */
    if (nplt) {
        uint8_t *gpb = xcalloc(1, osec[O_GOT_PLT].size);
        put32(gpb, 0, (uint32_t)osec[O_DYNAMIC].vaddr);
        for (int i = 0; i < nplt; i++)
            put32(gpb, (size_t)(3 + i) * 4, (uint32_t)plt_entry_addr(i));
        osec[O_GOT_PLT].gen = gpb;

        uint8_t *plb = xcalloc(1, osec[O_PLT].size);
        if (opt.arch == ARCH_M68K) {
            for (int i = 0; i < nplt; i++) {
                uint64_t e = plt_entry_addr(i);
                uint64_t slot = osec[O_GOT_PLT].vaddr + 4 * (uint64_t)(3 + i);
                int64_t disp = (int64_t)(slot - (e + 2));
                if (disp < INT16_MIN || disp > INT16_MAX)
                    die("m68k PLT stub out of lea range");
                uint8_t *p = plb + 12 + 12 * (size_t)i;
                put16(p, 0, 0x41FA);
                put16(p, 2, (uint16_t)(int16_t)disp);
                put16(p, 4, 0x2050); /* move.l (%a0), %a0 */
                put16(p, 6, 0x4ED0); /* jmp (%a0) */
                put16(p, 8, 0x4E71);
                put16(p, 10, 0x4E71);
            }
        } else if (opt.arch == ARCH_PPC) {
            /* 16-byte header + 16-byte stubs: lis r11,ha; lwz r11,lo(r11); mtctr r11; bctr */
            uint64_t hdrslot = osec[O_GOT_PLT].vaddr + 4;
            uint32_t hi = (uint32_t)(((hdrslot + 0x8000) >> 16) & 0xffff);
            uint32_t lo = (uint32_t)(hdrslot & 0xffff);
            put32(plb, 0, 0x3D600000u | hi);
            put32(plb, 4, 0x816B0000u | lo);
            put32(plb, 8, 0x7D6903A6u);
            put32(plb, 12, 0x4E800420u);
            for (int i = 0; i < nplt; i++) {
                uint64_t slot = osec[O_GOT_PLT].vaddr + 4 * (uint64_t)(3 + i);
                uint32_t phi = (uint32_t)(((slot + 0x8000) >> 16) & 0xffff);
                uint32_t plo = (uint32_t)(slot & 0xffff);
                uint8_t *p = plb + 16 + 16 * (size_t)i;
                put32(p, 0, 0x3D600000u | phi);
                put32(p, 4, 0x816B0000u | plo);
                put32(p, 8, 0x7D6903A6u);
                put32(p, 12, 0x4E800420u);
            }
        } else if (opt.arch == ARCH_LOONGARCH) {
            /* LoongArch32: 32-byte header + 16-byte stubs using pcaddu12i/ld.w/jirl */
            const uint32_t LA_PCADDU12I = 0x1c000000u;
            const uint32_t LA_LD_W = 0x20000000u;
            const uint32_t LA_JIRL = 0x4c000000u;
            const uint32_t LA_ANDI = 0x03400000u;
            const uint32_t LA_SUB_W = 0x00110000u;
            const uint32_t LA_ADDI_W = 0x02800000u;
            const uint32_t LA_SRLI_W = 0x00408000u;
            #define LA_ENC_2RI12(op, rd, rj, imm) ((op) | (((imm) & 0xfffu) << 10) | (((rj) & 31u) << 5) | ((rd) & 31u))
            #define LA_ENC_1RI21(op, rd, imm) ((op) | (((imm) & 0xfffffu) << 5) | ((rd) & 31u))
            #define LA_ENC_3R(op, rd, rj, rk) ((op) | (((rk) & 31u) << 10) | (((rj) & 31u) << 5) | ((rd) & 31u))
            #define LA_ENC_JIRL(rd, rj, imm) (LA_JIRL | (((imm) & 0xffffu) << 10) | (((rj) & 31u) << 5) | ((rd) & 31u))
            #define LA_HI20(v) ((uint32_t)(((int64_t)(v) + 0x800) >> 12) & 0xfffffu)
            #define LA_LO12(v) ((uint32_t)(v) & 0xfffu)
            uint64_t plt = osec[O_PLT].vaddr;
            uint64_t gp = osec[O_GOT_PLT].vaddr;
            int64_t hoff = (int64_t)(gp - plt);
            put32(plb, 0, LA_ENC_1RI21(LA_PCADDU12I, 14, LA_HI20(hoff)));
            put32(plb, 4, LA_ENC_3R(LA_SUB_W, 13, 13, 15));
            put32(plb, 8, LA_ENC_2RI12(LA_LD_W, 15, 14, LA_LO12(hoff)));
            put32(plb, 12, LA_ENC_2RI12(LA_ADDI_W, 13, 13, (uint32_t)(-44) & 0xfffu));
            put32(plb, 16, LA_ENC_2RI12(LA_ADDI_W, 12, 14, LA_LO12(hoff)));
            put32(plb, 20, LA_ENC_2RI12(LA_SRLI_W, 13, 13, 1));
            put32(plb, 24, LA_ENC_2RI12(LA_LD_W, 12, 12, 8));
            put32(plb, 28, LA_ENC_JIRL(0, 15, 0));
            for (int i = 0; i < nplt; i++) {
                uint64_t stub = plt + 32 + 16 * (uint64_t)i;
                uint64_t slot = gp + 4 * (uint64_t)(3 + i);
                int64_t off = (int64_t)(slot - stub);
                uint8_t *p = plb + 32 + 16 * (size_t)i;
                put32(p, 0, LA_ENC_1RI21(LA_PCADDU12I, 15, LA_HI20(off)));
                put32(p, 4, LA_ENC_2RI12(LA_LD_W, 15, 15, LA_LO12(off)));
                put32(p, 8, LA_ENC_JIRL(13, 15, 0));
                put32(p, 12, LA_ENC_2RI12(LA_ANDI, 0, 0, 0));
            }
            #undef LA_ENC_2RI12
            #undef LA_ENC_1RI21
            #undef LA_ENC_3R
            #undef LA_ENC_JIRL
            #undef LA_HI20
            #undef LA_LO12
        } else {
            for (int i = 0; i < 16; i++) put16(plb, (size_t)i * 2, 0x0009);
            for (int i = 0; i < nplt; i++) {
                uint64_t slot = osec[O_GOT_PLT].vaddr + 4 * (uint64_t)(3 + i);
                uint8_t *p = plb + 16 + 16 * (size_t)i;
                put16(p, 0, 0xDC02); /* mov.l @(8, pc), r12 */
                put16(p, 2, 0x4C2B); /* jmp @r12 */
                put16(p, 4, 0x0009);
                put16(p, 6, 0x0009);
                put16(p, 8, 0x0009);
                put16(p, 10, 0x0009);
                put32(p, 12, (uint32_t)slot);
            }
        }
        osec[O_PLT].gen = plb;
    }
}

static void build_symtab(void) {
    if (!opt.emit_symtab) return;
    uint8_t *st = xcalloc(1, osec[O_STRTAB].size);
    uint8_t *sb = xcalloc(1, osec[O_SYMTAB].size);
    size_t idx = 1;
    for (size_t i = 0; i < nsyms; i++) {
        Sym *s = &syms[i];
        if (s->state == 0 && s->binding != STB_WEAK) continue;
        memcpy(st + s->strtab_off, s->name, s->len);
        uint8_t *e = sb + idx * 16;
        put32(e, 0, s->strtab_off);
        put32(e, 4, (uint32_t)(s->state == 1 ? s->final_addr : 0));
        put32(e, 8, (uint32_t)s->size);
        uint8_t bind = s->binding ? s->binding : STB_GLOBAL;
        put8(e, 12, ELF32_ST_INFO(bind, s->type ? s->type : STT_NOTYPE));
        put8(e, 13, s->visibility);
        if (s->state == 1 && s->is_abs) put16(e, 14, SHN_ABS);
        else if (s->state == 1 && s->final_sec >= 0 && osec[s->final_sec].shndx > 0)
            put16(e, 14, (uint16_t)osec[s->final_sec].shndx);
        else put16(e, 14, SHN_UNDEF);
        idx++;
    }
    osec[O_STRTAB].gen = st;
    osec[O_SYMTAB].gen = sb;
}

static void be_swap_sym_out(uint8_t *p) {
    be_sw32(p); be_sw32(p + 4); be_sw32(p + 8); be_sw16(p + 14);
}

static void be_fixup_output(void) {
    if (!opt.be) return;
    be_swap_ehdr32(outbuf);
    for (int i = 0; i < nphdr; i++) {
        uint8_t *p = outbuf + sizeof(Elf32_Ehdr) + (size_t)i * sizeof(Elf32_Phdr);
        for (int k = 0; k < 8; k++) be_sw32(p + 4 * k);
    }
    for (uint64_t i = 0; i < shnum; i++) {
        uint8_t *p = outbuf + shoff + (size_t)i * sizeof(Elf32_Shdr);
        for (int k = 0; k < 10; k++) be_sw32(p + 4 * k);
    }
    for (int id = 0; id < O_COUNT; id++) {
        OSec *o = &osec[id];
        if (!o->present || o->size == 0) continue;
        uint8_t *p = outbuf + o->offset;
        uint64_t sz = o->size;
        switch (id) {
        case O_DYNSYM:
        case O_SYMTAB:
            for (uint64_t off = 0; off + 16 <= sz; off += 16)
                be_swap_sym_out(p + off);
            break;
        case O_HASH:
        case O_GOT:
        case O_GOT_PLT:
        case O_PLT:
            for (uint64_t off = 0; off + 4 <= sz; off += 4) be_sw32(p + off);
            break;
        case O_REL_DYN:
        case O_REL_PLT:
            for (uint64_t off = 0; off + 12 <= sz; off += 12) {
                be_sw32(p + off); be_sw32(p + off + 4); be_sw32(p + off + 8);
            }
            break;
        case O_DYNAMIC:
            for (uint64_t off = 0; off + 8 <= sz; off += 8) {
                be_sw32(p + off); be_sw32(p + off + 4);
            }
            break;
        default:
            break;
        }
    }
}

static void emit_headers(void) {
    Elf32_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0;
    eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2;
    eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS32;
    eh.e_ident[EI_DATA] = opt.be ? ELFDATA2MSB : ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_ident[EI_OSABI] = ELFOSABI_NONE;
    eh.e_type = (uint16_t)output_type;
    eh.e_machine = (uint16_t)opt.machine;
    eh.e_version = EV_CURRENT;
    eh.e_entry = (uint32_t)entry_addr;
    eh.e_phoff = sizeof(Elf32_Ehdr);
    eh.e_shoff = (uint32_t)shoff;
    eh.e_ehsize = sizeof(Elf32_Ehdr);
    eh.e_phentsize = sizeof(Elf32_Phdr);
    eh.e_phnum = (uint16_t)nphdr;
    eh.e_shentsize = sizeof(Elf32_Shdr);
    eh.e_shnum = (uint16_t)shnum;
    eh.e_shstrndx = (uint16_t)osec[O_SHSTRTAB].shndx;
    memcpy(outbuf, &eh, sizeof(eh));

    Elf32_Phdr ph[8];
    int np = 0;
    memset(ph, 0, sizeof(ph));
    ph[np].p_type = PT_PHDR;
    ph[np].p_flags = PF_R;
    ph[np].p_offset = sizeof(Elf32_Ehdr);
    ph[np].p_vaddr = (uint32_t)(base_addr + sizeof(Elf32_Ehdr));
    ph[np].p_paddr = ph[np].p_vaddr;
    ph[np].p_filesz = (uint32_t)nphdr * sizeof(Elf32_Phdr);
    ph[np].p_memsz = ph[np].p_filesz;
    ph[np].p_align = 4;
    np++;
    static const uint32_t fl[3] = { PF_R, PF_R | PF_X, PF_R | PF_W };
    for (int s = 0; s < 3; s++) {
        Elf32_Phdr *p = &ph[np++];
        p->p_type = PT_LOAD;
        p->p_flags = fl[s];
        p->p_offset = (uint32_t)seg_off[s];
        p->p_vaddr = (uint32_t)seg_vaddr[s];
        p->p_paddr = (uint32_t)seg_vaddr[s];
        p->p_filesz = (uint32_t)seg_filesz[s];
        p->p_memsz = (uint32_t)seg_memsz[s];
        p->p_align = PAGE_SIZE;
    }
    if (has_dynamic) {
        Elf32_Phdr *p = &ph[np++];
        p->p_type = PT_DYNAMIC;
        p->p_flags = PF_R | PF_W;
        p->p_offset = (uint32_t)osec[O_DYNAMIC].offset;
        p->p_vaddr = (uint32_t)osec[O_DYNAMIC].vaddr;
        p->p_paddr = p->p_vaddr;
        p->p_filesz = (uint32_t)osec[O_DYNAMIC].size;
        p->p_memsz = p->p_filesz;
        p->p_align = 4;
    }
    {
        Elf32_Phdr *p = &ph[np++];
        p->p_type = PT_GNU_STACK;
        p->p_flags = PF_R | PF_W;
        p->p_align = 16;
    }
    if (np != nphdr) die("internal: phdr count mismatch");
    memcpy(outbuf + sizeof(Elf32_Ehdr), ph, (size_t)np * sizeof(Elf32_Phdr));

    Elf32_Shdr *sh = (Elf32_Shdr *)(outbuf + shoff);
    memset(sh, 0, shnum * sizeof(Elf32_Shdr));
    for (int id = 0; id < O_COUNT; id++) {
        OSec *o = &osec[id];
        if (o->shndx <= 0) continue;
        Elf32_Shdr *s = &sh[o->shndx];
        s->sh_name = o->name_off;
        s->sh_type = o->type;
        s->sh_flags = (uint32_t)o->flags;
        s->sh_addr = (uint32_t)o->vaddr;
        s->sh_offset = (uint32_t)o->offset;
        s->sh_size = (uint32_t)o->size;
        s->sh_addralign = (uint32_t)(o->align ? o->align : 1);
        s->sh_entsize = (uint32_t)o->entsize;
        if (id == O_DYNSYM) { s->sh_link = (uint32_t)osec[O_DYNSTR].shndx; s->sh_info = 1; }
        else if (id == O_HASH || id == O_REL_DYN || id == O_REL_PLT)
            s->sh_link = (uint32_t)osec[O_DYNSYM].shndx;
        else if (id == O_DYNAMIC) s->sh_link = (uint32_t)osec[O_DYNSTR].shndx;
        else if (id == O_SYMTAB) { s->sh_link = (uint32_t)osec[O_STRTAB].shndx; s->sh_info = 1; }
    }
}

static void write_file(void) {
    if (!opt.output) die("no output file specified (-o)");
    int fd = open(opt.output, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (fd < 0) die("cannot open %s: %s", opt.output, strerror(errno));
    size_t off = 0;
    while (off < file_size) {
        ssize_t w = write(fd, outbuf + off, file_size - off);
        if (w < 0) { if (errno == EINTR) continue; die("cannot write %s: %s", opt.output, strerror(errno)); }
        off += (size_t)w;
    }
    close(fd);
}

static void parse_args(int argc, char **argv) {
    opt.emit_symtab = 1;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-o") && i + 1 < argc) opt.output = argv[++i];
        else if (!strncmp(a, "-o", 2) && a[2]) opt.output = a + 2;
        else if ((!strcmp(a, "-e") || !strcmp(a, "--entry")) && i + 1 < argc) opt.entry = argv[++i];
        else if (!strncmp(a, "--entry=", 8)) opt.entry = a + 8;
        else if (!strcmp(a, "-shared") || !strcmp(a, "--Bshareable")) opt.shared = 1;
        else if (!strcmp(a, "-pie") || !strcmp(a, "--pic-executable")) opt.pie = 1;
        else if (!strcmp(a, "-static")) {}
        else if (!strcmp(a, "-s") || !strcmp(a, "--strip-all")) opt.emit_symtab = 0;
        else if (!strcmp(a, "-E") || !strcmp(a, "--export-dynamic")) opt.export_dynamic = 1;
        else if (!strcmp(a, "-m") && i + 1 < argc) {
            const char *m = argv[++i];
            if (!strcmp(m, "m68kelf") || !strcmp(m, "m68k") || !strcmp(m, "elf_m68k")) {
                opt.machine = EM_68K; opt.arch = ARCH_M68K;
            } else if (!strcmp(m, "shlelf_linux") || !strcmp(m, "sh4le") ||
                       !strcmp(m, "sh4") || !strcmp(m, "sh")) {
                opt.machine = EM_SH; opt.arch = ARCH_SH;
            } else if (!strcmp(m, "elf32ppc") || !strcmp(m, "ppc32")) {
                opt.machine = EM_PPC; opt.arch = ARCH_PPC; opt.be = 1;
            } else if (!strcmp(m, "elf32loongarch") || !strcmp(m, "loongarch32")) {
                opt.machine = EM_LOONGARCH; opt.arch = ARCH_LOONGARCH;
            }
        } else if (!strncmp(a, "-m", 2) && a[2]) {
            const char *m = a + 2;
            if (!strcmp(m, "m68kelf") || !strcmp(m, "m68k") || !strcmp(m, "elf_m68k")) {
                opt.machine = EM_68K; opt.arch = ARCH_M68K;
            } else if (!strcmp(m, "shlelf_linux") || !strcmp(m, "sh4le") ||
                       !strcmp(m, "sh4") || !strcmp(m, "sh")) {
                opt.machine = EM_SH; opt.arch = ARCH_SH;
            } else if (!strcmp(m, "elf32ppc") || !strcmp(m, "ppc32")) {
                opt.machine = EM_PPC; opt.arch = ARCH_PPC; opt.be = 1;
            } else if (!strcmp(m, "elf32loongarch") || !strcmp(m, "loongarch32")) {
                opt.machine = EM_LOONGARCH; opt.arch = ARCH_LOONGARCH;
            }
        } else if (a[0] == '-') {
            /* ignore options handled by the driver */
        } else if (opt.nfiles < 256) {
            opt.files[opt.nfiles++] = a;
        }
    }
    if (!opt.machine) die("missing -m target for ELF32 backend");
}

static uint8_t *read_whole(const char *path, size_t *size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) die("cannot open %s: %s", path, strerror(errno));
    struct stat st;
    if (fstat(fd, &st) < 0) die("cannot stat %s", path);
    size_t sz = (size_t)st.st_size;
    if (S_ISREG(st.st_mode) && sz > 0) {
        uint8_t *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        if (p != MAP_FAILED) {
            madvise(p, sz, MADV_WILLNEED);
            close(fd);
            *size = sz;
            return p;
        }
    }
    uint8_t *buf = xmalloc(sz ? sz : 1);
    size_t done = 0;
    while (done < sz) {
        ssize_t r = read(fd, buf + done, sz - done);
        if (r < 0) { if (errno == EINTR) continue; close(fd); die("cannot read %s", path); }
        if (r == 0) break;
        done += (size_t)r;
    }
    close(fd);
    *size = done;
    return buf;
}

int elf32_target_main(int argc, char **argv) {
    parse_args(argc, argv);
    osec_init();
    if (opt.nfiles == 0) die("no input files");
    objs = xcalloc((size_t)opt.nfiles, sizeof(Obj));
    for (int i = 0; i < opt.nfiles; i++) {
        Obj *f = &objs[nobjs];
        memset(f, 0, sizeof(*f));
        f->path = xstrdup(opt.files[i]);
        f->data = read_whole(f->path, &f->size);
        parse_elf32(f);
        nobjs++;
    }
    for (int i = 0; i < nobjs; i++) {
        ordered[nordered++] = i;
        register_object(&objs[i]);
    }
    /* unresolved strong symbols */
    for (size_t i = 0; i < nsyms; i++) {
        Sym *s = &syms[i];
        if (s->state == 0 && s->binding != STB_WEAK && !has_dynamic) {
            /* reported later if static; dynamic outputs allow external refs */
        }
    }
    int dynout = opt.shared || opt.pie;
    prescan();
    (void)dynout;
    for (size_t i = 0; i < nsyms; i++) {
        Sym *s = &syms[i];
        if (s->state == 0 && s->binding != STB_WEAK && !has_dynamic)
            die("undefined symbol %s", s->name);
    }
    if (opt.entry) {
        int gi = sym_lookup(opt.entry, strlen(opt.entry), 0);
        if (gi >= 0 && syms[gi].state == 1) { /* resolved after finalize */ }
    }
    prepare_tables();
    size_inputs();
    layout_all();
    finalize_addrs();
    if (opt.entry) {
        int gi = sym_lookup(opt.entry, strlen(opt.entry), 0);
        if (gi >= 0 && syms[gi].state == 1) entry_addr = syms[gi].final_addr;
    } else {
        int gi = sym_lookup("_start", 6, 0);
        if (gi >= 0 && syms[gi].state == 1) entry_addr = syms[gi].final_addr;
        else if (!opt.shared) warn("no entry symbol '_start' found");
    }
    build_got();
    build_dynamic_tables();
    build_symtab();
    outbuf = xcalloc(1, file_size ? file_size : 1);
    outbuf_size = file_size;
    /* copy input sections */
    for (int oi = 0; oi < nordered; oi++) {
        Obj *f = &objs[ordered[oi]];
        for (int i = 0; i < f->nsec; i++) {
            ISec *is = &f->isecs[i];
            if (is->outsec < 0 || is->type == SHT_NOBITS || !is->data) continue;
            OSec *o = &osec[is->outsec];
            memcpy(outbuf + o->offset + is->out_off, is->data, is->size);
        }
    }
    for (int id = 0; id < O_COUNT; id++) {
        OSec *o = &osec[id];
        if (o->gen && o->genlen) memcpy(outbuf + o->offset, o->gen, o->genlen);
        else if (o->gen && o->size) memcpy(outbuf + o->offset, o->gen, o->size);
    }
    apply_relocs();
    emit_headers();
    be_fixup_output();
    write_file();
    return 0;
}
