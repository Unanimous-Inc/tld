#include "tld.h"

#ifndef R_RISCV_CALL
#define R_RISCV_CALL 18
#endif
#ifndef R_RISCV_PCREL_HI20
#define R_RISCV_PCREL_HI20 23
#endif
#ifndef R_RISCV_PCREL_LO12_I
#define R_RISCV_PCREL_LO12_I 24
#define R_RISCV_PCREL_LO12_S 25
#endif
#ifndef R_RISCV_GOT_HI20
#define R_RISCV_GOT_HI20 20
#endif
#ifndef R_RISCV_PLT32
#define R_RISCV_PLT32 59
#endif
#ifndef R_RISCV_RELAX
#define R_RISCV_RELAX 51
#define R_RISCV_ALIGN 43
#endif
#ifndef R_RISCV_RVC_BRANCH
#define R_RISCV_RVC_BRANCH 44
#define R_RISCV_RVC_JUMP 45
#endif
#ifndef R_RISCV_32_PCREL
#define R_RISCV_32_PCREL 57
#endif
#ifndef R_RISCV_GNU_VTINHERIT
#define R_RISCV_GNU_VTINHERIT 41
#define R_RISCV_GNU_VTENTRY 42
#endif

/* 32-bit x86 (riscv32) linker backend, selected with -m elf_riscv32.
 * Self-contained: ELFCLASS32 parsing, symbol resolution, SHT_REL
 * relocation types, and the riscv32 executable / PIE / shared layouts. */

int riscv32_target_requested(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-m") == 0 && i + 1 < argc) {
            const char *m = argv[i + 1];
            if (!strcmp(m, "elf32lriscv") || !strcmp(m, "elf32riscv") ||
                !strcmp(m, "riscv32") || !strcmp(m, "riscv32linux")) return 1;
        } else if (strncmp(argv[i], "-melf32lriscv", 13) == 0 ||
                   strncmp(argv[i], "-melf32riscv", 12) == 0) {
            return 1;
        }
    }
    return 0;
}

enum {
    O_INTERP, O_HASH, O_DYNSYM, O_DYNSTR, O_REL_DYN, O_REL_PLT,
    O_INIT, O_PLT, O_TEXT, O_FINI, O_RODATA, O_EH_FRAME, O_DATA_REL_RO,
    O_PREINIT_ARRAY, O_INIT_ARRAY, O_FINI_ARRAY, O_DYNAMIC, O_GOT,
    O_DATA, O_BSS, O_SYMTAB, O_STRTAB, O_SHSTRTAB, O_COUNT
};

typedef struct {
    const char *name;
    uint32_t type;
    uint32_t flags;
    uint64_t align, entsize;
    uint64_t size, offset, vaddr;
    int present;
    int shndx;
    int is_input;
    uint32_t name_off;
    uint8_t *gen;
    size_t genlen;
    void *ins;
    size_t nins, capins;
} OSec;

typedef struct {
    const char *name;
    uint32_t type;
    uint32_t flags;
    uint64_t size, align, entsize, off;
    uint32_t link, info;
    const uint8_t *data;
    int outsec;
    uint64_t out_off;
    int discarded;
} ISec;

typedef struct {
    char *path;
    const uint8_t *data;
    size_t size;
    int is_obj, is_dso;
    int is_archive_member;
    Elf32_Shdr *sh;
    int nsec;
    const char *shstr;
    ISec *isecs;
    Elf32_Sym *syms;
    size_t nsyms;
    const char *strtab;
    size_t strtab_size;
    int *symmap;
    int *local_got;
    Elf32_Sym *dynsyms;
    size_t ndynsyms;
    const char *dynstr;
    const char *soname;
} IFile;

typedef struct ISym {
    const char *name;
    size_t len;
    int state;      /* 0 undef, 1 def, 2 dso, 3 common, 4 copy, 5 linker */
    uint8_t type, binding, visibility;
    int is_abs;
    int file;
    int sec;
    uint64_t value;
    uint64_t size;
    uint64_t final_addr;
    int final_sec;
    uint64_t common_size, common_align, common_off;
    int dso_file;
    uint64_t dso_size;
    int dynsym_idx;   /* 1-based dynsym index, -1 unset */
    int got_idx;
    int plt_idx;
    int is_copy;
    uint32_t dynstr_off;
    uint32_t strtab_off;
} ISym;

typedef struct {
    int gi;         /* global symbol index, or -1 */
    int local;
    int zero;
    int abs;
    int sec;
    uint64_t value;
    uint64_t size;
    uint8_t type;
} SymRes;

enum { PLACE_GOT = 0, PLACE_ISEC = 1, PLACE_COPY = 2, PLACE_GOT0 = 3 };

typedef struct {
    uint32_t type;
    int sym;          /* global symbol index (for symbol relocs), -1 relative */
    int place_kind;
    int slot;         /* GOT slot for PLACE_GOT */
    int file, sec;    /* for PLACE_ISEC */
    uint64_t off;     /* section offset or bss copy offset */
    uint64_t place;   /* resolved output vaddr */
    int64_t addend;   /* input addend, or local value for RELATIVE */
    int local_sec;    /* referenced local section for RELATIVE addend, -1 none */
    uint32_t local_val;
    int has_local;
} DRel;

typedef struct {
    int file;
    uint32_t symidx;
    int slot;
} LocalGot;

typedef struct {
    const char *output;
    const char *dynamic_linker;
    const char *entry;
    const char *soname;
    int shared, pie, static_link, now, export_dynamic, trace, emit_symtab;
    int allow_multiple_defs;
    char **libdirs;
    size_t nlibdirs;
} Opt;

static Opt opt;
static OSec osec[O_COUNT];

static IFile *files;
static size_t nfiles, capfiles;
static int *ordered;
static size_t nordered, capordered;
static int *dsos;
static size_t ndsos, capdsos;
static char **needed;
static size_t nneeded, capneeded;

static ISym *syms;
static size_t nsyms, capsyms;
static uint32_t *symbuckets;
static size_t symcap, symcount;

static int *dynsym_list;
static size_t ndynsyms, capdynsyms;

static DRel *dynrels;
static size_t ndynrels, capdynrels;
static DRel *pltrels;
static size_t npltrels, cap_pltrels;

static LocalGot *local_gots;
static size_t nlocal_gots, cap_local_gots;

static uint64_t *needed_off;
static uint32_t soname_off;

static int nplt;
static int got_slots;
static int got_base_words;
static int has_dynamic;
static int need_got;
static int output_type;
static uint64_t base_addr;
static uint64_t bss_used;
static int nphdr;
static uint64_t file_size, shoff;
static uint64_t shnum;
static uint8_t *outbuf;
static size_t outbuf_size;
static uint64_t seg_off[3], seg_vaddr[3], seg_filesz[3], seg_memsz[3];
static uint64_t entry_addr;
static int hash_nbucket;

/* ---------- helpers ---------- */

static uint8_t *read_whole(const char *path, size_t *size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) die("cannot open %s: %s", path, strerror(errno));
    struct stat st;
    if (fstat(fd, &st) < 0) die("%s: %s", path, strerror(errno));
    size_t sz = (size_t)st.st_size;
    if (S_ISREG(st.st_mode) && sz > 0) {
        uint8_t *p = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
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
        if (r < 0) { if (errno == EINTR) continue; close(fd); die("read %s: %s", path, strerror(errno)); }
        if (r == 0) break;
        done += (size_t)r;
    }
    close(fd);
    *size = done;
    return buf;
}

static uint32_t read32le(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static void put32le(uint8_t *p, uint32_t v) {
    memcpy(p, &v, 4);
}

static uint32_t my_elf_hash(const char *s) {
    uint32_t h = 0, g;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h = (h << 4) + *p;
        g = h & 0xf0000000u;
        if (g) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

/* ---------- output sections ---------- */

static void osec_init(void) {
    memset(osec, 0, sizeof(osec));
    struct { int id; const char *name; uint32_t type; uint32_t flags; uint64_t align, entsize; int is_input; } defs[] = {
        {O_INTERP, ".interp", SHT_PROGBITS, SHF_ALLOC, 1, 0, 0},
        {O_HASH, ".hash", SHT_HASH, SHF_ALLOC, 4, 4, 0},
        {O_DYNSYM, ".dynsym", SHT_DYNSYM, SHF_ALLOC, 4, 16, 0},
        {O_DYNSTR, ".dynstr", SHT_STRTAB, SHF_ALLOC, 1, 0, 0},
        {O_REL_DYN, ".rela.dyn", SHT_RELA, SHF_ALLOC, 4, 12, 0},
        {O_REL_PLT, ".rela.plt", SHT_RELA, SHF_ALLOC, 4, 12, 0},
        {O_INIT, ".init", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 4, 0, 1},
        {O_PLT, ".plt", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 16, 16, 0},
        {O_TEXT, ".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 16, 0, 1},
        {O_FINI, ".fini", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 4, 0, 1},
        {O_RODATA, ".rodata", SHT_PROGBITS, SHF_ALLOC, 16, 0, 1},
        {O_EH_FRAME, ".eh_frame", SHT_PROGBITS, SHF_ALLOC, 4, 0, 1},
        {O_DATA_REL_RO, ".data.rel.ro", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 4, 0, 1},
        {O_PREINIT_ARRAY, ".preinit_array", SHT_PREINIT_ARRAY, SHF_ALLOC | SHF_WRITE, 4, 4, 1},
        {O_INIT_ARRAY, ".init_array", SHT_INIT_ARRAY, SHF_ALLOC | SHF_WRITE, 4, 4, 1},
        {O_FINI_ARRAY, ".fini_array", SHT_FINI_ARRAY, SHF_ALLOC | SHF_WRITE, 4, 4, 1},
        {O_DYNAMIC, ".dynamic", SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, 4, 8, 0},
        {O_GOT, ".got", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 4, 4, 0},
        {O_DATA, ".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 16, 0, 1},
        {O_BSS, ".bss", SHT_NOBITS, SHF_ALLOC | SHF_WRITE, 16, 0, 1},
        {O_SYMTAB, ".symtab", SHT_SYMTAB, 0, 4, 16, 0},
        {O_STRTAB, ".strtab", SHT_STRTAB, 0, 1, 0, 0},
        {O_SHSTRTAB, ".shstrtab", SHT_STRTAB, 0, 1, 0, 0},
    };
    for (size_t i = 0; i < ARRAY_SIZE(defs); i++) {
        OSec *o = &osec[defs[i].id];
        o->name = defs[i].name;
        o->type = defs[i].type;
        o->flags = defs[i].flags;
        o->align = defs[i].align;
        o->entsize = defs[i].entsize;
        o->is_input = defs[i].is_input;
        o->shndx = -1;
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
    if (flags & SHF_TLS) return -1;
    if (type == SHT_NOBITS) return O_BSS;
    if (type == SHT_INIT_ARRAY) return O_INIT_ARRAY;
    if (type == SHT_FINI_ARRAY) return O_FINI_ARRAY;
    if (type == SHT_PREINIT_ARRAY) return O_PREINIT_ARRAY;
    if (!strcmp(name, ".init")) return O_INIT;
    if (!strcmp(name, ".fini")) return O_FINI;
    if (!strncmp(name, ".text", 5) && (name[5] == 0 || name[5] == '.')) return O_TEXT;
    if (!strncmp(name, ".gnu.linkonce.t.", 16)) return O_TEXT;
    if (!strncmp(name, ".rodata", 7) && (name[7] == 0 || name[7] == '.')) return O_RODATA;
    if (!strncmp(name, ".gcc_except_table", 17)) return O_RODATA;
    if (!strcmp(name, ".eh_frame")) return O_EH_FRAME;
    if (!strncmp(name, ".eh_frame", 9)) return -1;
    if (!strncmp(name, ".data.rel.ro", 12)) return O_DATA_REL_RO;
    if (!strncmp(name, ".data.rel", 9)) return O_DATA_REL_RO;
    if (!strncmp(name, ".data", 5) && (name[5] == 0 || name[5] == '.')) return O_DATA;
    if (!strncmp(name, ".sdata", 6)) return O_DATA;
    if (!strncmp(name, ".bss", 4) && (name[4] == 0 || name[4] == '.')) return O_BSS;
    if (!strncmp(name, ".sbss", 5)) return O_BSS;
    if (!strncmp(name, ".init_array", 11)) return O_INIT_ARRAY;
    if (!strncmp(name, ".fini_array", 11)) return O_FINI_ARRAY;
    if (!strncmp(name, ".preinit_array", 14)) return O_PREINIT_ARRAY;
    if (!strncmp(name, ".ctors", 6)) return O_INIT_ARRAY;
    if (!strncmp(name, ".dtors", 6)) return O_FINI_ARRAY;
    if (!strncmp(name, ".tm_clone_table", 15)) return O_DATA;
    if (!strncmp(name, ".note", 5)) return O_RODATA;
    if (flags & SHF_EXECINSTR) return O_TEXT;
    if (flags & SHF_WRITE) return O_DATA;
    return O_RODATA;
}

/* ---------- ELF32 input parsing ---------- */

static void parse_elf32(IFile *f) {
    if (f->size < sizeof(Elf32_Ehdr)) die("%s: file too small", f->path);
    const Elf32_Ehdr *eh = (const Elf32_Ehdr *)f->data;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) die("%s: not an ELF file", f->path);
    if (eh->e_ident[EI_CLASS] != ELFCLASS32)
        die("%s: expected ELFCLASS32 for -m elf32lriscv", f->path);
    if (eh->e_ident[EI_DATA] != ELFDATA2LSB)
        die("%s: only little-endian ELF is supported", f->path);
    if (eh->e_machine != EM_RISCV)
        die("%s: expected EM_RISCV for -m elf32lriscv (got %u)", f->path, eh->e_machine);
    if (eh->e_type == ET_REL) f->is_obj = 1;
    else if (eh->e_type == ET_DYN) f->is_dso = 1;
    else die("%s: unsupported ELF type %u", f->path, eh->e_type);

    if (eh->e_shoff == 0 || eh->e_shnum == 0) {
        if (f->is_dso) return;
        die("%s: object without section headers", f->path);
    }
    f->sh = (Elf32_Shdr *)(f->data + eh->e_shoff);
    f->nsec = eh->e_shnum;
    f->shstr = eh->e_shstrndx < eh->e_shnum
                 ? (const char *)(f->data + f->sh[eh->e_shstrndx].sh_offset)
                 : "";
    if (f->is_obj) {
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
                if (sh->sh_link < (uint32_t)f->nsec) {
                    f->strtab = (const char *)(f->data + f->sh[sh->sh_link].sh_offset);
                    f->strtab_size = f->sh[sh->sh_link].sh_size;
                }
            }
        }
        if (f->nsyms && !f->strtab) die("%s: symbol table without string table", f->path);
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
    } else {
        for (int i = 0; i < f->nsec; i++) {
            Elf32_Shdr *sh = &f->sh[i];
            if (sh->sh_type == SHT_DYNSYM) {
                f->dynsyms = (Elf32_Sym *)(f->data + sh->sh_offset);
                f->ndynsyms = sh->sh_entsize ? sh->sh_size / sh->sh_entsize : 0;
                if (sh->sh_link < (uint32_t)f->nsec)
                    f->dynstr = (const char *)(f->data + f->sh[sh->sh_link].sh_offset);
            }
        }
        for (int i = 0; i < f->nsec; i++) {
            Elf32_Shdr *sh = &f->sh[i];
            if (sh->sh_type == SHT_DYNAMIC && f->dynstr) {
                Elf32_Dyn *d = (Elf32_Dyn *)(f->data + sh->sh_offset);
                size_t n = sh->sh_entsize ? sh->sh_size / sh->sh_entsize : 0;
                for (size_t j = 0; j < n; j++) {
                    if (d[j].d_tag == DT_SONAME) f->soname = f->dynstr + d[j].d_un.d_val;
                    else if (d[j].d_tag == DT_NULL) break;
                }
            }
        }
    }
}

static int add_loaded_file(IFile *f) {
    if (nfiles == capfiles) {
        capfiles = capfiles ? capfiles * 2 : 64;
        files = xrealloc(files, capfiles * sizeof(IFile));
    }
    files[nfiles] = *f;
    return (int)nfiles++;
}

static void ordered_add_idx(int fi) {
    if (nordered == capordered) {
        capordered = capordered ? capordered * 2 : 64;
        ordered = xrealloc(ordered, capordered * sizeof(int));
    }
    ordered[nordered++] = fi;
}

static int add_needed(const char *name) {
    for (size_t i = 0; i < nneeded; i++)
        if (!strcmp(needed[i], name)) return 0;
    if (nneeded == capneeded) {
        capneeded = capneeded ? capneeded * 2 : 8;
        needed = xrealloc(needed, capneeded * sizeof(char *));
    }
    needed[nneeded++] = xstrdup(name);
    return 1;
}

/* ---------- symbol table ---------- */

static void sym_rehash(size_t ncap) {
    uint32_t *nb = xcalloc(ncap, sizeof(uint32_t));
    for (size_t i = 0; i < symcap; i++) {
        uint32_t v = symbuckets[i];
        if (!v) continue;
        ISym *s = &syms[v - 1];
        uint32_t h = hash_bytes(s->name, s->len);
        size_t j = h & (ncap - 1);
        while (nb[j]) j = (j + 1) & (ncap - 1);
        nb[j] = v;
    }
    free(symbuckets);
    symbuckets = nb;
    symcap = ncap;
}

static int sym_lookup(const char *name, size_t len) {
    if (!symcap) return -1;
    uint32_t h = hash_bytes(name, len);
    size_t i = h & (symcap - 1);
    while (symbuckets[i]) {
        int gi = (int)symbuckets[i] - 1;
        if (syms[gi].len == len && memcmp(syms[gi].name, name, len) == 0) return gi;
        i = (i + 1) & (symcap - 1);
    }
    return -1;
}

static int riscv32_sym_get(const char *name, size_t len) {
    int found = sym_lookup(name, len);
    if (found >= 0) return found;
    if (!symcap) {
        symcap = 1024;
        symbuckets = xcalloc(symcap, sizeof(uint32_t));
    } else if ((symcount + 1) * 10 >= symcap * 7) {
        sym_rehash(symcap * 2);
    }
    if (nsyms == capsyms) {
        capsyms = capsyms ? capsyms * 2 : 1024;
        syms = xrealloc(syms, capsyms * sizeof(ISym));
    }
    int gi = (int)nsyms++;
    ISym *s = &syms[gi];
    memset(s, 0, sizeof(*s));
    s->name = name;
    s->len = len;
    s->file = -1;
    s->sec = -1;
    s->final_sec = -1;
    s->dynsym_idx = -1;
    s->got_idx = -1;
    s->plt_idx = -1;
    uint32_t h = hash_bytes(name, len);
    size_t i = h & (symcap - 1);
    while (symbuckets[i]) i = (i + 1) & (symcap - 1);
    symbuckets[i] = (uint32_t)(gi + 1);
    symcount++;
    return gi;
}

/* COMDAT signature table */
static const char **comdat_names;
static size_t ncomdat, capcomdat;

static void comdat_process(int fi) {
    IFile *f = &files[fi];
    for (int i = 0; i < f->nsec; i++) {
        Elf32_Shdr *sh = &f->sh[i];
        if (sh->sh_type != SHT_GROUP) continue;
        if (sh->sh_size < 4) continue;
        const uint8_t *gd = f->data + sh->sh_offset;
        uint32_t flags = read32le(gd);
        if (!(flags & GRP_COMDAT)) continue;
        if (sh->sh_info >= f->nsyms) continue;
        Elf32_Sym *sig = &f->syms[sh->sh_info];
        const char *sname = f->strtab + sig->st_name;
        int seen = 0;
        for (size_t k = 0; k < ncomdat; k++) {
            if (!strcmp(comdat_names[k], sname)) { seen = 1; break; }
        }
        if (!seen) {
            if (ncomdat == capcomdat) {
                capcomdat = capcomdat ? capcomdat * 2 : 64;
                comdat_names = xrealloc(comdat_names, capcomdat * sizeof(char *));
            }
            comdat_names[ncomdat++] = sname;
        } else {
            size_t members = (sh->sh_size - 4) / 4;
            for (size_t m = 0; m < members; m++) {
                uint32_t midx = read32le(gd + 4 + 4 * m);
                if (midx < (uint32_t)f->nsec) f->isecs[midx].discarded = 1;
            }
        }
    }
}

static void register_object(int fi) {
    IFile *f = &files[fi];
    if (!f->syms) return;
    for (size_t i = 1; i < f->nsyms; i++) {
        Elf32_Sym *es = &f->syms[i];
        uint8_t bind = ELF32_ST_BIND(es->st_info);
        if (bind == STB_LOCAL) continue;
        if (!es->st_name) continue;
        const char *name = f->strtab + es->st_name;
        if (!name[0]) continue;
        uint8_t type = ELF32_ST_TYPE(es->st_info);
        uint8_t vis = ELF32_ST_VISIBILITY(es->st_other);
        int gi = riscv32_sym_get(name, strlen(name));
        ISym *s = &syms[gi];
        f->symmap[i] = gi;
        if (es->st_shndx == SHN_UNDEF) {
            if (s->state == 0) {
                if (bind == STB_GLOBAL) s->binding = STB_GLOBAL;
                else if (!s->binding) s->binding = STB_WEAK;
            }
            if (type != STT_NOTYPE && s->type == STT_NOTYPE) s->type = type;
            continue;
        }
        if (es->st_shndx == SHN_COMMON) {
            uint64_t align = es->st_value ? es->st_value : 1;
            if (s->state == 3) {
                if (es->st_size > s->common_size) s->common_size = es->st_size;
                if (align > s->common_align) s->common_align = align;
                if (bind == STB_GLOBAL) s->binding = STB_GLOBAL;
            } else if (s->state == 0 || s->state == 2) {
                s->state = 3;
                s->file = fi;
                s->common_size = es->st_size;
                s->common_align = align;
                s->type = type;
                s->binding = bind;
                s->visibility = vis;
            }
            continue;
        }
        if (es->st_shndx == SHN_ABS) {
            if (s->state == 0 || s->state == 2 || s->state == 3) {
                s->state = 1;
                s->file = fi;
                s->sec = -1;
                s->value = es->st_value;
                s->is_abs = 1;
                s->type = type;
                s->binding = bind;
                s->visibility = vis;
                s->size = es->st_size;
            }
            continue;
        }
        if (es->st_shndx >= (uint16_t)f->nsec) continue;
        ISec *is = &f->isecs[es->st_shndx];
        if (is->discarded || is->outsec < 0) continue;
        if (s->state == 1) {
            int old_weak = s->binding == STB_WEAK;
            int new_weak = bind == STB_WEAK;
            if (old_weak && !new_weak) {
                /* strong replaces weak */
            } else if (!old_weak && new_weak) {
                continue;
            } else if (!opt.allow_multiple_defs) {
                die("multiple definition of '%s' (first in %s, again in %s)",
                    s->name, files[s->file].path, f->path);
            } else {
                continue;
            }
        }
        s->state = 1;
        s->file = fi;
        s->sec = es->st_shndx;
        s->value = es->st_value;
        s->is_abs = 0;
        s->size = es->st_size;
        s->type = type;
        s->binding = bind;
        s->visibility = vis;
    }
}

static int archive_member_needed(IFile *mf) {
    if (!mf->syms) return 0;
    for (size_t i = 1; i < mf->nsyms; i++) {
        Elf32_Sym *es = &mf->syms[i];
        if (es->st_shndx == SHN_UNDEF) continue;
        if (ELF32_ST_BIND(es->st_info) == STB_LOCAL) continue;
        if (!es->st_name) continue;
        const char *name = mf->strtab + es->st_name;
        int gi = sym_lookup(name, strlen(name));
        if (gi >= 0 && syms[gi].state == 0) return 1;
    }
    return 0;
}

/* ---------- input loading ---------- */

typedef struct {
    const char *name;
    const uint8_t *data;
    size_t size;
    int pulled;
    IFile *cand;
} ArMem;

static void load_item(const char *path, int whole);

static void process_archive(const uint8_t *data, size_t size, const char *path, int whole) {
    ArMem *mems = NULL;
    size_t nmem = 0, capmem = 0;
    size_t off = 8;
    const char *longnames = NULL;
    size_t longnames_size = 0;
    while (off + 60 <= size) {
        const char *hdr = (const char *)(data + off);
        char raw[17];
        memcpy(raw, hdr, 16);
        raw[16] = 0;
        for (int i = 15; i >= 0 && raw[i] == ' '; i--) raw[i] = 0;
        char szbuf[11];
        memcpy(szbuf, hdr + 48, 10);
        szbuf[10] = 0;
        unsigned long long msz = strtoull(szbuf, NULL, 10);
        off += 60;
        if (off + msz > size) die("%s: truncated archive member", path);
        if (!strcmp(raw, "/") || !strcmp(raw, "/SYM64/")) {
            /* symbol index ignored */
        } else if (!strcmp(raw, "//")) {
            longnames = (const char *)(data + off);
            longnames_size = msz;
        } else {
            char *mname;
            if (raw[0] == '/' && raw[1] >= '0' && raw[1] <= '9') {
                size_t loff = strtoull(raw + 1, NULL, 10);
                const char *p = longnames + loff;
                size_t n = 0;
                while (loff + n < longnames_size && p[n] != '/' && p[n] != '\n') n++;
                mname = xstrndup(p, n);
            } else {
                size_t n = strlen(raw);
                if (n && raw[n - 1] == '/') n--;
                mname = xstrndup(raw, n);
            }
            if (nmem == capmem) {
                capmem = capmem ? capmem * 2 : 16;
                mems = xrealloc(mems, capmem * sizeof(ArMem));
            }
            ArMem *m = &mems[nmem++];
            memset(m, 0, sizeof(*m));
            m->name = mname;
            m->data = data + off;
            m->size = (size_t)msz;
        }
        off += (size_t)msz;
        if (off & 1) off++;
    }
    int changed = 1;
    while (changed) {
        changed = 0;
        for (size_t k = 0; k < nmem; k++) {
            ArMem *m = &mems[k];
            if (m->pulled) continue;
            if (!m->cand) {
                if (m->size < sizeof(Elf32_Ehdr) || memcmp(m->data, ELFMAG, 4) != 0) continue;
                IFile *cf = xcalloc(1, sizeof(IFile));
                cf->path = xstrdup(m->name);
                cf->data = m->data;
                cf->size = m->size;
                cf->is_archive_member = 1;
                parse_elf32(cf);
                if (!cf->is_obj) continue;
                m->cand = cf;
            }
            if (whole || archive_member_needed(m->cand)) {
                m->pulled = 1;
                if (opt.trace) fprintf(stderr, "%s(%s)\n", path, m->name);
                int fi = add_loaded_file(m->cand);
                ordered_add_idx(fi);
                comdat_process(fi);
                register_object(fi);
                changed = 1;
            }
        }
    }
    free(mems);
}

static int is_elf32_magic(const uint8_t *d, size_t n) {
    return n >= 4 && memcmp(d, ELFMAG, 4) == 0;
}

static int is_archive_magic(const uint8_t *d, size_t n) {
    return n >= 8 && memcmp(d, "!<arch>\n", 8) == 0;
}

static void process_elf_bytes(const uint8_t *data, size_t size, char *path) {
    IFile *f = xcalloc(1, sizeof(IFile));
    f->path = path;
    f->data = data;
    f->size = size;
    parse_elf32(f);
    int fi = add_loaded_file(f);
    if (f->is_obj) {
        if (opt.trace) fprintf(stderr, "%s\n", path);
        ordered_add_idx(fi);
        comdat_process(fi);
        register_object(fi);
    } else {
        if (opt.trace) fprintf(stderr, "%s\n", path);
        if (ndsos == capdsos) {
            capdsos = capdsos ? capdsos * 2 : 8;
            dsos = xrealloc(dsos, capdsos * sizeof(int));
        }
        dsos[ndsos++] = fi;
        const char *nm = f->soname;
        char *basec = NULL;
        if (!nm) {
            const char *slash = strrchr(path, '/');
            basec = xstrdup(slash ? slash + 1 : path);
            nm = basec;
        }
        add_needed(nm);
        free(basec);
    }
}

static char *path_dirname(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash) return xstrdup(".");
    return xstrndup(path, (size_t)(slash - path));
}

/* linker-script expansion (GROUP / INPUT, AS_NEEDED skipped) */
static void script_tokens(const char *text, size_t len, char ***toks, int **kinds, size_t *nt, size_t *ct) {
    size_t i = 0;
    while (i < len) {
        char c = text[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',') { i++; continue; }
        if (c == '/' && i + 1 < len && text[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(text[i] == '*' && text[i + 1] == '/')) i++;
            i = MIN(i + 2, len);
            continue;
        }
        if (c == '/' && i + 1 < len && text[i + 1] == '/') {
            while (i < len && text[i] != '\n') i++;
            continue;
        }
        if (c == '#') { while (i < len && text[i] != '\n') i++; continue; }
        if (c == '(' || c == ')') {
            if (*nt == *ct) {
                *ct = *ct ? *ct * 2 : 64;
                *toks = xrealloc(*toks, *ct * sizeof(char *));
                *kinds = xrealloc(*kinds, *ct * sizeof(int));
            }
            (*toks)[*nt] = NULL;
            (*kinds)[*nt] = c == '(' ? 1 : 2;
            (*nt)++;
            i++;
            continue;
        }
        size_t j = i;
        while (j < len && text[j] != ' ' && text[j] != '\t' && text[j] != '\n' &&
               text[j] != '\r' && text[j] != '(' && text[j] != ')' && text[j] != ',')
            j++;
        if (*nt == *ct) {
            *ct = *ct ? *ct * 2 : 64;
            *toks = xrealloc(*toks, *ct * sizeof(char *));
            *kinds = xrealloc(*kinds, *ct * sizeof(int));
        }
        (*toks)[*nt] = xstrndup(text + i, j - i);
        (*kinds)[*nt] = 0;
        (*nt)++;
        i = j;
    }
}

static char *resolve_library(const char *spec);

static void skip_parens(char **tok, int *kind, size_t nt, size_t *pos) {
    (void)tok;
    if (*pos < nt && kind[*pos] == 1) {
        int d = 0;
        do {
            if (kind[*pos] == 1) d++;
            else if (kind[*pos] == 2) d--;
            (*pos)++;
        } while (*pos < nt && d > 0);
    }
}

static void script_process_group(char **tok, int *kind, size_t nt, size_t *pos,
                                 const char *basedir, int whole) {
    while (*pos < nt) {
        int k = kind[*pos];
        if (k == 2) { (*pos)++; return; }
        if (k == 1) { (*pos)++; script_process_group(tok, kind, nt, pos, basedir, whole); continue; }
        const char *w = tok[*pos];
        (*pos)++;
        if (!strcmp(w, "AS_NEEDED")) { skip_parens(tok, kind, nt, pos); continue; }
        if (!strcmp(w, "GROUP") || !strcmp(w, "INPUT")) continue;
        if (w[0] == '-') {
            if (w[1] == 'l') {
                char *p = resolve_library(w + 2);
                load_item(p, whole);
                free(p);
            }
            continue;
        }
        char *full = NULL;
        if (w[0] != '/' && basedir) {
            size_t n = strlen(basedir) + 1 + strlen(w) + 1;
            full = xmalloc(n);
            snprintf(full, n, "%s/%s", basedir, w);
            if (access(full, R_OK) != 0) { free(full); full = NULL; }
        }
        load_item(full ? full : w, whole);
        free(full);
    }
}

static void parse_script_and_load(const char *text, size_t len, const char *basedir, int whole) {
    char **tok = NULL;
    int *kind = NULL;
    size_t nt = 0, ct = 0;
    script_tokens(text, len, &tok, &kind, &nt, &ct);
    size_t pos = 0;
    while (pos < nt) {
        int k = kind[pos];
        if (k != 0) { pos++; continue; }
        const char *w = tok[pos];
        if (!strcmp(w, "GROUP") || !strcmp(w, "INPUT")) {
            pos++;
            if (pos < nt && kind[pos] == 1) {
                pos++;
                script_process_group(tok, kind, nt, &pos, basedir, whole);
            }
        } else if (!strcmp(w, "AS_NEEDED")) {
            pos++;
            skip_parens(tok, kind, nt, &pos);
        } else {
            pos++;
            skip_parens(tok, kind, nt, &pos);
        }
    }
    for (size_t i = 0; i < nt; i++) free(tok[i]);
    free(tok);
    free(kind);
}

static void load_item(const char *path, int whole) {
    size_t size = 0;
    uint8_t *data = read_whole(path, &size);
    if (is_archive_magic(data, size)) {
        process_archive(data, size, path, whole);
    } else if (is_elf32_magic(data, size)) {
        process_elf_bytes(data, size, xstrdup(path));
    } else {
        char *dir = path_dirname(path);
        parse_script_and_load((const char *)data, size, dir, whole);
        free(dir);
    }
}

static char *resolve_library(const char *spec) {
    const char *libname;
    char mbuf[512];
    if (spec[0] == ':') {
        libname = spec + 1;
    } else {
        snprintf(mbuf, sizeof(mbuf), "lib%s", spec);
        libname = mbuf;
    }
    char cands[4][600];
    int nc = 0;
    if (spec[0] == ':') {
        snprintf(cands[nc], sizeof(cands[0]), "%s", libname);
        nc++;
    } else {
        snprintf(cands[nc], sizeof(cands[0]), "%s.so", libname); nc++;
        snprintf(cands[nc], sizeof(cands[0]), "%s.a", libname); nc++;
    }
    const char *defdirs[] = {
        "/usr/lib32", "/lib32", "/usr/lib/riscv32-linux-gnu", "/lib/riscv32-linux-gnu",
        "/usr/lib", "/lib", "/usr/local/lib"
    };
    for (size_t i = 0; i < opt.nlibdirs; i++) {
        for (int c = 0; c < nc; c++) {
            char p[1024];
            snprintf(p, sizeof(p), "%s/%s", opt.libdirs[i], cands[c]);
            if (access(p, R_OK) == 0) return xstrdup(p);
        }
    }
    for (size_t i = 0; i < ARRAY_SIZE(defdirs); i++) {
        for (int c = 0; c < nc; c++) {
            char p[1024];
            snprintf(p, sizeof(p), "%s/%s", defdirs[i], cands[c]);
            if (access(p, R_OK) == 0) return xstrdup(p);
        }
    }
    die("cannot find library %s", spec);
}

/* ---------- symbol resolution ---------- */

static int is_linker_defined(const char *name) {
    static const char *names[] = {
        "_GLOBAL_OFFSET_TABLE_", "_DYNAMIC", "__bss_start", "_edata", "edata",
        "_end", "end", "__executable_start", "_etext", "etext",
        "__init_array_start", "__init_array_end", "__fini_array_start",
        "__fini_array_end", "__preinit_array_start", "__preinit_array_end",
        "__ehdr_start", "__data_start", "data_start", "__TMC_END__",
        NULL
    };
    for (int i = 0; names[i]; i++)
        if (!strcmp(name, names[i])) return 1;
    return 0;
}

static int dso_lookup(const char *name, size_t len, int *out_file, Elf32_Sym **out_sym) {
    for (size_t di = 0; di < ndsos; di++) {
        IFile *dso = &files[dsos[di]];
        if (!dso->dynsyms || !dso->dynstr) continue;
        for (size_t i = 1; i < dso->ndynsyms; i++) {
            Elf32_Sym *ds = &dso->dynsyms[i];
            if (ds->st_shndx == SHN_UNDEF || !ds->st_name) continue;
            const char *dn = dso->dynstr + ds->st_name;
            if (strlen(dn) == len && memcmp(dn, name, len) == 0) {
                *out_file = dsos[di];
                *out_sym = ds;
                return 1;
            }
        }
    }
    return 0;
}

static void ensure_dynsym(int gi) {
    ISym *s = &syms[gi];
    if (s->dynsym_idx >= 0) return;
    if (ndynsyms == capdynsyms) {
        capdynsyms = capdynsyms ? capdynsyms * 2 : 64;
        dynsym_list = xrealloc(dynsym_list, capdynsyms * sizeof(int));
    }
    dynsym_list[ndynsyms++] = gi;
    s->dynsym_idx = (int)ndynsyms; /* 1-based */
}

static void sym_resolve(void) {
    for (size_t i = 0; i < nsyms; i++) {
        ISym *s = &syms[i];
        if (s->state != 0) continue;
        if (is_linker_defined(s->name)) {
            s->state = 5;
            continue;
        }
        int df = -1;
        Elf32_Sym *ds = NULL;
        if (dso_lookup(s->name, s->len, &df, &ds)) {
            s->state = 2;
            s->dso_file = df;
            s->dso_size = ds->st_size;
            s->type = ELF32_ST_TYPE(ds->st_info);
            s->binding = ELF32_ST_BIND(ds->st_info);
        } else if (s->binding != STB_WEAK) {
            die("undefined reference to '%s'", s->name);
        }
    }
    for (size_t i = 0; i < nsyms; i++) {
        ISym *s = &syms[i];
        if (s->state == 3) {
            uint64_t align = s->common_align ? s->common_align : 1;
            uint64_t off = ALIGN_UP(bss_used, align);
            s->common_off = off;
            bss_used = off + (s->common_size ? s->common_size : 1);
        }
    }
    if (opt.shared) {
        for (size_t i = 0; i < nsyms; i++) {
            ISym *s = &syms[i];
            if (s->state == 1 && !s->is_abs && s->visibility != STV_HIDDEN &&
                (s->binding == STB_GLOBAL || s->binding == STB_WEAK))
                ensure_dynsym((int)i);
        }
    }
}

/* ---------- relocation prescan ---------- */

static int dynamic_output(void) {
    return opt.pie || opt.shared;
}

static void resolve_rel_sym(IFile *f, uint32_t symidx, SymRes *sr) {
    memset(sr, 0, sizeof(*sr));
    sr->gi = -1;
    if (symidx == 0) { sr->zero = 1; return; }
    if (symidx >= f->nsyms) die("%s: bad symbol index %u", f->path, symidx);
    Elf32_Sym *es = &f->syms[symidx];
    uint8_t bind = ELF32_ST_BIND(es->st_info);
    uint8_t type = ELF32_ST_TYPE(es->st_info);
    sr->type = type;
    if (bind == STB_LOCAL) {
        sr->local = 1;
        sr->size = es->st_size;
        if (es->st_shndx == SHN_ABS) { sr->abs = 1; sr->value = es->st_value; }
        else if (es->st_shndx == SHN_UNDEF) { sr->zero = 1; }
        else if (es->st_shndx < (uint16_t)f->nsec) { sr->sec = es->st_shndx; sr->value = es->st_value; }
        else { sr->zero = 1; }
        return;
    }
    int gi = f->symmap[symidx];
    if (gi < 0) {
        const char *name = f->strtab + es->st_name;
        gi = sym_lookup(name, strlen(name));
        if (gi < 0) die("%s: internal: missing symbol %s", f->path, name);
        f->symmap[symidx] = gi;
    }
    sr->gi = gi;
    ISym *gs = &syms[gi];
    sr->type = gs->type ? gs->type : type;
    sr->size = gs->size;
    if (gs->state == 0) sr->zero = 1;
}

static void add_drel(DRel **arr, size_t *n, size_t *cap, const DRel *d) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 64;
        *arr = xrealloc(*arr, *cap * sizeof(DRel));
    }
    (*arr)[(*n)++] = *d;
}

static void add_local_got(int fi, uint32_t symidx, int slot) {
    if (nlocal_gots == cap_local_gots) {
        cap_local_gots = cap_local_gots ? cap_local_gots * 2 : 32;
        local_gots = xrealloc(local_gots, cap_local_gots * sizeof(LocalGot));
    }
    local_gots[nlocal_gots++] = (LocalGot){ .file = fi, .symidx = symidx, .slot = slot };
}

static void ensure_copy(int gi) {
    ISym *s = &syms[gi];
    if (s->is_copy) return;
    s->is_copy = 1;
    s->state = 4;
    uint64_t size = s->dso_size ? s->dso_size : (s->size ? s->size : 1);
    uint64_t align = size >= 16 ? 16 : (size >= 8 ? 8 : (size >= 4 ? 4 : 1));
    uint64_t off = ALIGN_UP(bss_used, align);
    s->common_off = off;
    bss_used = off + size;
    ensure_dynsym(gi);
    DRel d;
    memset(&d, 0, sizeof(d));
    d.type = R_RISCV_COPY;
    d.sym = gi;
    d.place_kind = PLACE_COPY;
    d.off = off;
    add_drel(&dynrels, &ndynrels, &capdynrels, &d);
}

static void ensure_plt(int gi) {
    ISym *gs = &syms[gi];
    if (gs->plt_idx >= 0) return;
    int pi = nplt++;
    gs->plt_idx = pi;
    ensure_dynsym(gi);
    DRel d;
    memset(&d, 0, sizeof(d));
    d.type = R_RISCV_JUMP_SLOT;
    d.sym = gi;
    d.place_kind = PLACE_GOT;
    d.slot = -1;
    d.off = (uint64_t)pi;
    add_drel(&pltrels, &npltrels, &cap_pltrels, &d);
}

static void prescan_relocs(void) {
    int dynout = dynamic_output();
    for (size_t oi = 0; oi < nordered; oi++) {
        int fi = ordered[oi];
        IFile *f = &files[fi];
        if (!f->sh) continue;
        for (int si = 0; si < f->nsec; si++) {
            Elf32_Shdr *rsh = &f->sh[si];
            if (rsh->sh_type != SHT_RELA) continue;
            if (rsh->sh_entsize && rsh->sh_entsize != sizeof(Elf32_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nsec) continue;
            ISec *target = &f->isecs[ti];
            if (target->discarded || target->outsec < 0) continue;
            const Elf32_Rela *rels = (const Elf32_Rela *)(f->data + rsh->sh_offset);
            size_t n = rsh->sh_size / sizeof(Elf32_Rela);
            for (size_t ri = 0; ri < n; ri++) {
                uint32_t type = ELF32_R_TYPE(rels[ri].r_info);
                uint32_t symidx = ELF32_R_SYM(rels[ri].r_info);
                int64_t A = (int32_t)rels[ri].r_addend;
                if (type == R_RISCV_NONE || type == R_RISCV_RELAX || type == R_RISCV_ALIGN ||
                    type == R_RISCV_GNU_VTINHERIT || type == R_RISCV_GNU_VTENTRY)
                    continue;
                SymRes sr;
                resolve_rel_sym(f, symidx, &sr);
                switch (type) {
                case R_RISCV_GOT_HI20: {
                    if (sr.local) {
                        if (f->local_got[symidx] < 0) {
                            int slot = got_slots++;
                            f->local_got[symidx] = slot;
                            add_local_got(fi, symidx, slot);
                            if (dynout && !sr.abs && !sr.zero) {
                                DRel d;
                                memset(&d, 0, sizeof(d));
                                d.type = R_RISCV_RELATIVE;
                                d.sym = -1;
                                d.place_kind = PLACE_GOT;
                                d.slot = slot;
                                d.file = fi;
                                d.addend = 0;
                                d.has_local = 1;
                                d.local_sec = sr.sec;
                                d.local_val = (uint32_t)sr.value;
                                add_drel(&dynrels, &ndynrels, &capdynrels, &d);
                            }
                        }
                    } else if (sr.gi >= 0) {
                        ISym *gs = &syms[sr.gi];
                        if (gs->state == 0) {
                            if (gs->got_idx < 0) gs->got_idx = got_slots++;
                        } else if (gs->got_idx < 0) {
                            int slot = got_slots++;
                            gs->got_idx = slot;
                            if (gs->state == 2) {
                                ensure_dynsym(sr.gi);
                                DRel d;
                                memset(&d, 0, sizeof(d));
                                d.type = R_RISCV_32;
                                d.sym = sr.gi;
                                d.place_kind = PLACE_GOT;
                                d.slot = slot;
                                d.addend = A;
                                add_drel(&dynrels, &ndynrels, &capdynrels, &d);
                            } else if ((gs->state == 1 || gs->state == 3) && dynout) {
                                DRel d;
                                memset(&d, 0, sizeof(d));
                                d.type = R_RISCV_RELATIVE;
                                d.sym = sr.gi;
                                d.place_kind = PLACE_GOT;
                                d.slot = slot;
                                d.addend = 0;
                                add_drel(&dynrels, &ndynrels, &capdynrels, &d);
                            }
                        }
                    }
                    break;
                }
                case R_RISCV_CALL:
                case R_RISCV_CALL_PLT: {
                    if (sr.local || sr.gi < 0) break;
                    ISym *gs = &syms[sr.gi];
                    if (gs->state == 2 && !gs->is_copy) ensure_plt(sr.gi);
                    break;
                }
                case R_RISCV_HI20:
                case R_RISCV_PCREL_HI20: {
                    if (sr.local || sr.gi < 0) break;
                    ISym *gs = &syms[sr.gi];
                    if (gs->state == 2 && !gs->is_copy) {
                        if (sr.type == STT_FUNC || sr.type == STT_NOTYPE)
                            ensure_plt(sr.gi);
                        else
                            ensure_copy(sr.gi);
                    }
                    break;
                }
                case R_RISCV_32:
                case R_RISCV_64: {
                    if (sr.local) {
                        if (dynout && !sr.abs && !sr.zero) {
                            DRel d;
                            memset(&d, 0, sizeof(d));
                            d.type = R_RISCV_RELATIVE;
                            d.sym = -1;
                            d.place_kind = PLACE_ISEC;
                            d.file = fi;
                            d.sec = (int)ti;
                            d.off = rels[ri].r_offset;
                            d.addend = A;
                            d.has_local = 1;
                            d.local_sec = sr.sec;
                            d.local_val = (uint32_t)sr.value;
                            add_drel(&dynrels, &ndynrels, &capdynrels, &d);
                        }
                        break;
                    }
                    ISym *gs = &syms[sr.gi];
                    if (gs->state == 2) {
                        if (dynout) {
                            ensure_dynsym(sr.gi);
                            DRel d;
                            memset(&d, 0, sizeof(d));
                            d.type = type;
                            d.sym = sr.gi;
                            d.place_kind = PLACE_ISEC;
                            d.file = fi;
                            d.sec = (int)ti;
                            d.off = rels[ri].r_offset;
                            d.addend = A;
                            add_drel(&dynrels, &ndynrels, &capdynrels, &d);
                        } else if (sr.type == STT_FUNC) {
                            ensure_plt(sr.gi);
                        } else {
                            ensure_copy(sr.gi);
                        }
                    } else if ((gs->state == 1 || gs->state == 3) && dynout) {
                        DRel d;
                        memset(&d, 0, sizeof(d));
                        d.type = R_RISCV_RELATIVE;
                        d.sym = sr.gi;
                        d.place_kind = PLACE_ISEC;
                        d.file = fi;
                        d.sec = (int)ti;
                        d.off = rels[ri].r_offset;
                        d.addend = A;
                        add_drel(&dynrels, &ndynrels, &capdynrels, &d);
                    }
                    break;
                }
                case R_RISCV_LO12_I:
                case R_RISCV_LO12_S:
                case R_RISCV_PCREL_LO12_I:
                case R_RISCV_PCREL_LO12_S:
                case R_RISCV_BRANCH:
                case R_RISCV_JAL:
                case R_RISCV_RVC_BRANCH:
                case R_RISCV_RVC_JUMP:
                case R_RISCV_32_PCREL:
                case R_RISCV_PLT32:
                    break;
                default:
                    die("%s: unsupported RISC-V relocation type %u", f->path, type);
                }
            }
        }
    }
    if (nplt > 0 && dynamic_output()) {
        DRel d;
        memset(&d, 0, sizeof(d));
        d.type = R_RISCV_RELATIVE;
        d.sym = -1;
        d.place_kind = PLACE_GOT0;
        add_drel(&dynrels, &ndynrels, &capdynrels, &d);
    }
}

/* ---------- table preparation (sizes and generated names) ---------- */

static int symtab_include(const ISym *s) {
    if (s->state == 5) return 0;
    if (s->state == 0 && s->binding != STB_WEAK) return 0;
    if (s->visibility == STV_HIDDEN && s->state == 1) return 0;
    return 1;
}

static size_t count_dyn_entries(void) {
    size_t n = 0;
    n += nneeded;
    if (opt.soname) n++;
    n += 1; /* HASH */
    n += 4; /* STRTAB SYMTAB STRSZ SYMENT */
    if (ndynrels) n += 3;
    if (npltrels) n += 4;
    if (osec[O_INIT].present) n++;
    if (osec[O_FINI].present) n++;
    if (osec[O_INIT_ARRAY].present) n += 2;
    if (osec[O_FINI_ARRAY].present) n += 2;
    if (osec[O_PREINIT_ARRAY].present) n += 2;
    if (opt.pie || opt.shared) n++;
    if (opt.now) n++;
    n += 1; /* NULL */
    return n;
}

static void prepare_tables(void) {
    has_dynamic = (ndsos > 0) || opt.shared || (ndynrels > 0) || (nplt > 0);
    got_base_words = has_dynamic ? 3 : 0;
    if (!has_dynamic) {
        /* still need dynsyms? only for dynamic output */
    }
    /* .dynstr */
    if (has_dynamic) {
        Buf str = {0};
        buf_append_u8(&str, 0);
        if (opt.soname) {
            soname_off = (uint32_t)str.len;
            buf_append_str(&str, opt.soname);
            buf_append_u8(&str, 0);
        }
        needed_off = xcalloc(nneeded ? nneeded : 1, sizeof(uint64_t));
        for (size_t i = 0; i < nneeded; i++) {
            needed_off[i] = str.len;
            buf_append_str(&str, needed[i]);
            buf_append_u8(&str, 0);
        }
        for (size_t i = 0; i < ndynsyms; i++) {
            ISym *s = &syms[dynsym_list[i]];
            s->dynstr_off = (uint32_t)str.len;
            buf_append_str(&str, s->name);
            buf_append_u8(&str, 0);
        }
        osec[O_DYNSTR].gen = str.p;
        osec[O_DYNSTR].genlen = str.len;
        osec[O_DYNSTR].size = str.len;
        osec[O_DYNSTR].present = 1;

        osec[O_DYNSYM].size = (ndynsyms + 1) * 16;
        osec[O_DYNSYM].present = 1;

        size_t nbuckets = 2;
        while (nbuckets < ndynsyms + 1) nbuckets <<= 1;
        hash_nbucket = (int)nbuckets;
        osec[O_HASH].size = (2 + nbuckets + ndynsyms + 1) * 4;
        osec[O_HASH].present = 1;
    }
    if (ndynrels) {
        osec[O_REL_DYN].size = ndynrels * 12;
        osec[O_REL_DYN].present = 1;
    }
    if (npltrels) {
        osec[O_REL_PLT].size = npltrels * 12;
        osec[O_REL_PLT].present = 1;
    }
    if (has_dynamic) {
        osec[O_DYNAMIC].size = count_dyn_entries() * 8;
        osec[O_DYNAMIC].present = 1;
    }
    if (need_got || got_slots > 0 || nplt > 0) {
        osec[O_GOT].size = (uint64_t)(got_base_words + got_slots + nplt) * 4;
        if (!osec[O_GOT].size) osec[O_GOT].size = 4;
        osec[O_GOT].present = 1;
    }
    if (nplt) {
        osec[O_PLT].size = 32 + (uint64_t)nplt * 16;
        osec[O_PLT].present = 1;
    }
    if (has_dynamic && opt.dynamic_linker && !opt.shared) {
        size_t n = strlen(opt.dynamic_linker) + 1;
        uint8_t *p = xmalloc(n);
        memcpy(p, opt.dynamic_linker, n);
        osec[O_INTERP].gen = p;
        osec[O_INTERP].genlen = n;
        osec[O_INTERP].size = n;
        osec[O_INTERP].present = 1;
    }
    /* .symtab/.strtab */
    if (opt.emit_symtab) {
        size_t strsize = 1, count = 0;
        for (size_t i = 0; i < nsyms; i++) {
            ISym *s = &syms[i];
            if (!symtab_include(s)) continue;
            strsize += s->len + 1;
            count++;
        }
        uint8_t *strp = xcalloc(strsize ? strsize : 1, 1);
        size_t pos = 1;
        for (size_t i = 0; i < nsyms; i++) {
            ISym *s = &syms[i];
            if (!symtab_include(s)) continue;
            s->strtab_off = (uint32_t)pos;
            memcpy(strp + pos, s->name, s->len);
            pos += s->len + 1;
        }
        osec[O_STRTAB].gen = strp;
        osec[O_STRTAB].genlen = strsize;
        osec[O_STRTAB].size = strsize;
        osec[O_STRTAB].present = 1;
        osec[O_SYMTAB].size = (count + 1) * 16;
        osec[O_SYMTAB].present = count ? 1 : 0;
    }
}

/* ---------- layout ---------- */

static void size_inputs(void) {
    for (size_t oi = 0; oi < nordered; oi++) {
        IFile *f = &files[ordered[oi]];
        if (!f->isecs) continue;
        for (int i = 0; i < f->nsec; i++) {
            ISec *is = &f->isecs[i];
            if (is->discarded || is->outsec < 0) continue;
            add_insec(&osec[is->outsec], is);
        }
    }
    for (int id = 0; id < O_COUNT; id++) {
        OSec *o = &osec[id];
        if (!o->is_input) continue;
        uint64_t off = 0;
        if (id == O_BSS) off = bss_used;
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
        if (o->nins) o->present = 1;
    }
}

static void layout_all(void) {
    for (int id = 0; id < O_COUNT; id++) {
        if (osec[id].size > 0 || osec[id].genlen > 0) osec[id].present = 1;
    }
    if (opt.shared || opt.pie) output_type = ET_DYN;
    else output_type = ET_EXEC;
    base_addr = (output_type == ET_EXEC) ? 0x08048000 : 0;

    int nph = 4; /* PHDR + 3 LOAD */
    if (osec[O_INTERP].present) nph++;
    if (has_dynamic) nph++;
    nph++; /* GNU_STACK */
    nphdr = nph;

    static const int seg_order[3][24] = {
        { O_INTERP, O_HASH, O_DYNSYM, O_DYNSTR, O_REL_DYN, O_REL_PLT,
          O_RODATA, O_EH_FRAME, -1 },
        { O_INIT, O_PLT, O_TEXT, O_FINI, -1 },
        { O_DATA_REL_RO, O_PREINIT_ARRAY, O_INIT_ARRAY, O_FINI_ARRAY,
          O_DYNAMIC, O_GOT, O_DATA, O_BSS, -1 }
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
            if (id == O_BSS) {
                off += o->size;
                mem_end = off;
            } else {
                off += o->size;
                file_end = off;
                mem_end = off;
            }
        }
        seg_filesz[s] = file_end - seg_off[s];
        seg_memsz[s] = mem_end - seg_off[s];
        off = mem_end;
    }
    uint64_t end_all = ALIGN_UP(seg_off[2] + seg_filesz[2], 4);

    /* shstrtab */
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
    osec[O_SHSTRTAB].genlen = shstr.len;
    osec[O_SHSTRTAB].size = shstr.len;

    /* non-alloc sections after segments */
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

/* ---------- symbol address finalization ---------- */

static void finalize_addrs(void) {
    for (size_t i = 0; i < nsyms; i++) {
        ISym *s = &syms[i];
        switch (s->state) {
        case 1:
            if (s->is_abs) {
                s->final_addr = s->value;
                s->final_sec = -1;
            } else if (s->sec >= 0 && s->file >= 0) {
                IFile *f = &files[s->file];
                ISec *is = &f->isecs[s->sec];
                if (is->outsec >= 0) {
                    OSec *o = &osec[is->outsec];
                    s->final_addr = o->vaddr + is->out_off + s->value;
                    s->final_sec = is->outsec;
                }
            }
            break;
        case 3:
            s->final_addr = osec[O_BSS].vaddr + s->common_off;
            s->final_sec = O_BSS;
            break;
        case 4:
            s->final_addr = osec[O_BSS].vaddr + s->common_off;
            s->final_sec = O_BSS;
            break;
        case 2:
            if (s->is_copy) {
                s->final_addr = osec[O_BSS].vaddr + s->common_off;
                s->final_sec = O_BSS;
            } else if (s->plt_idx >= 0) {
                s->final_addr = osec[O_PLT].vaddr + 32 + 16 * (uint64_t)s->plt_idx;
                s->final_sec = O_PLT;
            } else {
                s->final_addr = 0;
                s->final_sec = -1;
            }
            break;
        case 5: {
            uint64_t gotbase = osec[O_GOT].present ? osec[O_GOT].vaddr : 0;
            if (!strcmp(s->name, "_GLOBAL_OFFSET_TABLE_")) s->final_addr = gotbase;
            else if (!strcmp(s->name, "_DYNAMIC")) s->final_addr = osec[O_DYNAMIC].vaddr;
            else if (!strcmp(s->name, "__bss_start") || !strcmp(s->name, "_edata") ||
                     !strcmp(s->name, "edata") || !strcmp(s->name, "data_start") ||
                     !strcmp(s->name, "__data_start") || !strcmp(s->name, "__TMC_END__"))
                s->final_addr = osec[O_BSS].vaddr;
            else if (!strcmp(s->name, "_end") || !strcmp(s->name, "end"))
                s->final_addr = osec[O_BSS].vaddr + osec[O_BSS].size;
            else if (!strcmp(s->name, "__executable_start") || !strcmp(s->name, "__ehdr_start"))
                s->final_addr = base_addr;
            else if (!strcmp(s->name, "_etext") || !strcmp(s->name, "etext"))
                s->final_addr = osec[O_TEXT].vaddr + osec[O_TEXT].size;
            else if (!strcmp(s->name, "__init_array_start")) s->final_addr = osec[O_INIT_ARRAY].vaddr;
            else if (!strcmp(s->name, "__init_array_end")) s->final_addr = osec[O_INIT_ARRAY].vaddr + osec[O_INIT_ARRAY].size;
            else if (!strcmp(s->name, "__fini_array_start")) s->final_addr = osec[O_FINI_ARRAY].vaddr;
            else if (!strcmp(s->name, "__fini_array_end")) s->final_addr = osec[O_FINI_ARRAY].vaddr + osec[O_FINI_ARRAY].size;
            else if (!strcmp(s->name, "__preinit_array_start")) s->final_addr = osec[O_PREINIT_ARRAY].vaddr;
            else if (!strcmp(s->name, "__preinit_array_end")) s->final_addr = osec[O_PREINIT_ARRAY].vaddr + osec[O_PREINIT_ARRAY].size;
            else s->final_addr = 0;
            break;
        }
        default:
            s->final_addr = 0;
            break;
        }
    }
}

/* ---------- finalization of contents ---------- */

static uint64_t got_slot_vaddr(int slot) {
    return osec[O_GOT].vaddr + (uint64_t)(got_base_words + slot) * 4;
}

static uint64_t place_vaddr(const DRel *d) {
    switch (d->place_kind) {
    case PLACE_GOT0:
        return osec[O_GOT].vaddr;
    case PLACE_GOT:
        if (d->type == R_RISCV_JUMP_SLOT) {
            /* slot recorded in d->off for pltrel */
            return got_slot_vaddr(got_slots + (int)d->off);
        }
        return got_slot_vaddr(d->slot);
    case PLACE_COPY:
        return osec[O_BSS].vaddr + d->off;
    case PLACE_ISEC: {
        IFile *f = &files[d->file];
        ISec *is = &f->isecs[d->sec];
        OSec *o = &osec[is->outsec];
        return o->vaddr + is->out_off + d->off;
    }
    }
    return 0;
}

static int32_t rv32_hi20(int64_t delta, const char *name) {
    int64_t hi = (delta + 0x800) >> 12;
    if (hi < -(1LL << 19) || hi > (1LL << 19) - 1)
        die("RISC-V relocation %s out of range (delta %lld)", name, (long long)delta);
    return (int32_t)hi;
}

static uint32_t rv32_enc_u(uint32_t rd, int64_t delta) {
    int32_t hi = rv32_hi20(delta, "PLT");
    return ((uint32_t)hi & 0xfffffu) << 12 | (rd & 31) << 7 | 0x17u;
}

static uint32_t rv32_enc_i(uint32_t op, uint32_t funct3, uint32_t rd, uint32_t rs1,
                           int64_t delta) {
    return ((uint32_t)delta & 0xfffu) << 20 | (rs1 & 31) << 15 |
           (funct3 & 7) << 12 | (rd & 31) << 7 | op;
}

static void build_got_plt(void) {
    if (osec[O_GOT].present) {
        size_t sz = (size_t)osec[O_GOT].size;
        uint8_t *p = xcalloc(1, sz);
        if (has_dynamic)
            put32le(p, (uint32_t)osec[O_DYNAMIC].vaddr);
        for (size_t i = 0; i < nsyms; i++) {
            ISym *s = &syms[i];
            if (s->got_idx < 0) continue;
            if (s->state == 2 && !s->is_copy) continue;
            if (s->state == 0) continue;
            size_t off = (size_t)(got_base_words + s->got_idx) * 4;
            put32le(p + off, (uint32_t)s->final_addr);
        }
        for (size_t i = 0; i < nlocal_gots; i++) {
            LocalGot *r = &local_gots[i];
            IFile *f = &files[r->file];
            Elf32_Sym *es = &f->syms[r->symidx];
            uint64_t addr = 0;
            if (es->st_shndx == SHN_ABS) addr = es->st_value;
            else if (es->st_shndx < (uint16_t)f->nsec) {
                ISec *is = &f->isecs[es->st_shndx];
                if (is->outsec >= 0 && !is->discarded)
                    addr = osec[is->outsec].vaddr + is->out_off + es->st_value;
            }
            size_t off = (size_t)(got_base_words + r->slot) * 4;
            put32le(p + off, (uint32_t)addr);
        }
        if (nplt) {
            uint64_t pltbase = osec[O_PLT].vaddr;
            for (int i = 0; i < nplt; i++) {
                size_t off = (size_t)(got_base_words + got_slots + i) * 4;
                put32le(p + off, (uint32_t)pltbase);
            }
        }
        osec[O_GOT].gen = p;
        osec[O_GOT].genlen = sz;
    }
    if (osec[O_PLT].present) {
        size_t sz = (size_t)osec[O_PLT].size;
        uint8_t *p = xcalloc(1, sz);
        uint64_t pltbase = osec[O_PLT].vaddr;
        uint64_t gotbase = osec[O_GOT].vaddr;
        int64_t d0 = (int64_t)(gotbase + 8) - (int64_t)pltbase;
        uint32_t code0[8];
        code0[0] = rv32_enc_u(7, d0);
        code0[1] = rv32_enc_i(0x13u, 0, 7, 7, d0);
        code0[2] = rv32_enc_i(0x03u, 2, 28, 7, 0);
        code0[3] = rv32_enc_i(0x13u, 0, 5, 7, -4);
        code0[4] = rv32_enc_i(0x67u, 0, 0, 28, 0);
        code0[5] = 0x00000013u;
        code0[6] = 0x00000013u;
        code0[7] = 0x00000013u;
        for (int i = 0; i < 8; i++)
            put32le(p + 4 * i, code0[i]);
        for (int i = 0; i < nplt; i++) {
            uint64_t stub = pltbase + 32 + 16 * (uint64_t)i;
            uint64_t slot = gotbase + (uint64_t)(got_base_words + got_slots + i) * 4;
            int64_t ds = (int64_t)slot - (int64_t)stub;
            uint8_t *e = p + 32 + 16 * i;
            put32le(e, rv32_enc_u(28, ds));
            put32le(e + 4, rv32_enc_i(0x03u, 2, 28, 28, ds));
            put32le(e + 8, rv32_enc_i(0x67u, 0, 6, 28, 0));
            put32le(e + 12, 0x00000013u);
        }
        osec[O_PLT].gen = p;
        osec[O_PLT].genlen = sz;
    }
}

static void build_dynsym_hash_rel(void) {
    if (!has_dynamic) return;
    /* .dynsym */
    size_t dynsz = (size_t)osec[O_DYNSYM].size;
    uint8_t *dp = xcalloc(1, dynsz);
    for (size_t i = 0; i < ndynsyms; i++) {
        ISym *s = &syms[dynsym_list[i]];
        Elf32_Sym es;
        memset(&es, 0, sizeof(es));
        es.st_name = s->dynstr_off;
        if (s->state == 2 && !s->is_copy) {
            es.st_info = ELF32_ST_INFO(STB_GLOBAL, s->type ? s->type : STT_NOTYPE);
            es.st_shndx = SHN_UNDEF;
        } else if (s->is_copy || s->state == 4) {
            es.st_info = ELF32_ST_INFO(STB_GLOBAL, s->type ? s->type : STT_OBJECT);
            es.st_shndx = (uint16_t)osec[O_BSS].shndx;
            es.st_value = (uint32_t)s->final_addr;
            es.st_size = (uint32_t)(s->dso_size ? s->dso_size : s->size);
        } else {
            es.st_info = ELF32_ST_INFO(s->binding ? s->binding : STB_GLOBAL,
                                       s->type ? s->type : STT_NOTYPE);
            es.st_shndx = (s->final_sec >= 0 && osec[s->final_sec].shndx > 0)
                            ? (uint16_t)osec[s->final_sec].shndx
                            : SHN_ABS;
            es.st_value = (uint32_t)s->final_addr;
            es.st_size = (uint32_t)s->size;
        }
        es.st_other = s->visibility;
        memcpy(dp + (i + 1) * 16, &es, 16);
    }
    osec[O_DYNSYM].gen = dp;
    osec[O_DYNSYM].genlen = dynsz;

    /* .hash (SysV) */
    size_t nb = (size_t)hash_nbucket;
    size_t nc = ndynsyms + 1;
    size_t hsz = (2 + nb + nc) * 4;
    uint8_t *hp = xcalloc(1, hsz);
    put32le(hp, (uint32_t)nb);
    put32le(hp + 4, (uint32_t)nc);
    uint8_t *buckets = hp + 8;
    uint8_t *chains = buckets + nb * 4;
    for (size_t i = 0; i < ndynsyms; i++) {
        ISym *s = &syms[dynsym_list[i]];
        uint32_t h = my_elf_hash(s->name) % (uint32_t)nb;
        uint32_t prev = read32le(buckets + h * 4);
        put32le(chains + (i + 1) * 4, prev);
        put32le(buckets + h * 4, (uint32_t)(i + 1));
    }
    osec[O_HASH].gen = hp;
    osec[O_HASH].genlen = hsz;

    /* .rela.dyn and .rela.plt */
    if (ndynrels) {
        size_t sz = ndynrels * 12;
        uint8_t *rp = xcalloc(1, sz);
        for (size_t i = 0; i < ndynrels; i++) {
            DRel *d = &dynrels[i];
            uint32_t off = (uint32_t)place_vaddr(d);
            uint32_t symidx = 0;
            int64_t addend = d->addend;
            if (d->type == R_RISCV_RELATIVE) {
                uint64_t S = 0;
                if (d->sym >= 0) {
                    S = syms[d->sym].final_addr;
                } else if (d->has_local) {
                    IFile *f = &files[d->file];
                    if (d->local_sec >= 0 && d->local_sec < f->nsec) {
                        ISec *is = &f->isecs[d->local_sec];
                        if (is->outsec >= 0 && !is->discarded)
                            S = osec[is->outsec].vaddr + is->out_off + d->local_val;
                    }
                } else if (d->place_kind == PLACE_GOT0) {
                    S = osec[O_DYNAMIC].vaddr;
                }
                addend = (int64_t)(S + (uint64_t)addend);
            } else if (d->sym >= 0) {
                symidx = (uint32_t)syms[d->sym].dynsym_idx;
            }
            uint32_t info = (symidx << 8) | d->type;
            put32le(rp + i * 12, off);
            put32le(rp + i * 12 + 4, info);
            put32le(rp + i * 12 + 8, (uint32_t)(int32_t)addend);
        }
        osec[O_REL_DYN].gen = rp;
        osec[O_REL_DYN].genlen = sz;
    }
    if (npltrels) {
        size_t sz = npltrels * 12;
        uint8_t *rp = xcalloc(1, sz);
        for (size_t i = 0; i < npltrels; i++) {
            DRel *d = &pltrels[i];
            uint32_t off = (uint32_t)place_vaddr(d);
            uint32_t symidx = d->sym >= 0 ? (uint32_t)syms[d->sym].dynsym_idx : 0;
            uint32_t info = (symidx << 8) | d->type;
            put32le(rp + i * 12, off);
            put32le(rp + i * 12 + 4, info);
            put32le(rp + i * 12 + 8, 0);
        }
        osec[O_REL_PLT].gen = rp;
        osec[O_REL_PLT].genlen = sz;
    }

    /* .dynamic */
    Buf dyn = {0};
#define DYN_EMIT(tag, val) do { buf_append_u32(&dyn, (uint32_t)(tag)); buf_append_u32(&dyn, (uint32_t)(val)); } while (0)
    if (opt.soname) DYN_EMIT(DT_SONAME, soname_off);
    for (size_t i = 0; i < nneeded; i++) DYN_EMIT(DT_NEEDED, needed_off[i]);
    DYN_EMIT(DT_HASH, osec[O_HASH].vaddr);
    DYN_EMIT(DT_STRTAB, osec[O_DYNSTR].vaddr);
    DYN_EMIT(DT_SYMTAB, osec[O_DYNSYM].vaddr);
    DYN_EMIT(DT_STRSZ, osec[O_DYNSTR].size);
    DYN_EMIT(DT_SYMENT, 16);
    if (ndynrels) {
        DYN_EMIT(DT_RELA, osec[O_REL_DYN].vaddr);
        DYN_EMIT(DT_RELASZ, osec[O_REL_DYN].size);
        DYN_EMIT(DT_RELAENT, 12);
    }
    if (npltrels) {
        DYN_EMIT(DT_PLTGOT, osec[O_GOT].vaddr);
        DYN_EMIT(DT_PLTRELSZ, osec[O_REL_PLT].size);
        DYN_EMIT(DT_PLTREL, DT_RELA);
        DYN_EMIT(DT_JMPREL, osec[O_REL_PLT].vaddr);
    }
    if (osec[O_INIT].present) DYN_EMIT(DT_INIT, osec[O_INIT].vaddr);
    if (osec[O_FINI].present) DYN_EMIT(DT_FINI, osec[O_FINI].vaddr);
    if (osec[O_INIT_ARRAY].present) {
        DYN_EMIT(DT_INIT_ARRAY, osec[O_INIT_ARRAY].vaddr);
        DYN_EMIT(DT_INIT_ARRAYSZ, osec[O_INIT_ARRAY].size);
    }
    if (osec[O_FINI_ARRAY].present) {
        DYN_EMIT(DT_FINI_ARRAY, osec[O_FINI_ARRAY].vaddr);
        DYN_EMIT(DT_FINI_ARRAYSZ, osec[O_FINI_ARRAY].size);
    }
    if (osec[O_PREINIT_ARRAY].present) {
        DYN_EMIT(DT_PREINIT_ARRAY, osec[O_PREINIT_ARRAY].vaddr);
        DYN_EMIT(DT_PREINIT_ARRAYSZ, osec[O_PREINIT_ARRAY].size);
    }
    if (opt.now) DYN_EMIT(DT_FLAGS, DF_BIND_NOW);
    if (opt.pie || opt.shared) {
        uint32_t f1 = 0;
        if (opt.now) f1 |= DF_1_NOW;
        if (output_type == ET_DYN && !opt.shared) f1 |= DF_1_PIE;
        DYN_EMIT(DT_FLAGS_1, f1);
    }
    DYN_EMIT(DT_NULL, 0);
#undef DYN_EMIT
    if (dyn.len != osec[O_DYNAMIC].size)
        die("internal: dynamic size mismatch (%zu vs %llu)", dyn.len,
            (unsigned long long)osec[O_DYNAMIC].size);
    osec[O_DYNAMIC].gen = dyn.p;
    osec[O_DYNAMIC].genlen = dyn.len;
}

static void build_symtab(void) {
    if (!opt.emit_symtab || !osec[O_SYMTAB].present) return;
    size_t sz = (size_t)osec[O_SYMTAB].size;
    uint8_t *p = xcalloc(1, sz);
    size_t slot = 1;
    for (size_t i = 0; i < nsyms; i++) {
        ISym *s = &syms[i];
        if (!symtab_include(s)) continue;
        Elf32_Sym es;
        memset(&es, 0, sizeof(es));
        es.st_name = s->strtab_off;
        uint8_t bind = s->binding ? s->binding : STB_GLOBAL;
        uint8_t type = s->type ? s->type : STT_NOTYPE;
        if (s->state == 2 && !s->is_copy) {
            es.st_shndx = SHN_UNDEF;
            es.st_info = ELF32_ST_INFO(bind, type);
        } else if (s->state == 3 || s->state == 4 || s->is_copy) {
            es.st_shndx = (uint16_t)osec[O_BSS].shndx;
            es.st_value = (uint32_t)s->final_addr;
            es.st_size = (uint32_t)(s->state == 3 ? s->common_size : s->dso_size);
            es.st_info = ELF32_ST_INFO(bind, type);
        } else if (s->state == 1) {
            if (s->is_abs) es.st_shndx = SHN_ABS;
            else if (s->final_sec >= 0 && osec[s->final_sec].shndx > 0)
                es.st_shndx = (uint16_t)osec[s->final_sec].shndx;
            else es.st_shndx = SHN_ABS;
            es.st_value = (uint32_t)s->final_addr;
            es.st_size = (uint32_t)s->size;
            es.st_info = ELF32_ST_INFO(bind, type);
        } else {
            es.st_shndx = SHN_UNDEF;
            es.st_info = ELF32_ST_INFO(STB_WEAK, type);
        }
        es.st_other = s->visibility;
        memcpy(p + slot * 16, &es, 16);
        slot++;
    }
    osec[O_SYMTAB].gen = p;
    osec[O_SYMTAB].genlen = sz;
}

/* ---------- copy input data and apply relocations ---------- */

static void riscv32_build_outbuf(void) {
    outbuf = xcalloc(file_size ? (size_t)file_size : 1, 1);
    outbuf_size = (size_t)file_size;
    for (size_t oi = 0; oi < nordered; oi++) {
        IFile *f = &files[ordered[oi]];
        if (!f->isecs) continue;
        for (int i = 0; i < f->nsec; i++) {
            ISec *is = &f->isecs[i];
            if (is->discarded || is->outsec < 0) continue;
            if (is->type == SHT_NOBITS || !is->data || !is->size) continue;
            OSec *o = &osec[is->outsec];
            if (!o->present) continue;
            if (o->offset + is->out_off + is->size > outbuf_size)
                die("internal: copy past output");
            memcpy(outbuf + o->offset + is->out_off, is->data, is->size);
        }
    }
    for (int id = 0; id < O_COUNT; id++) {
        OSec *o = &osec[id];
        if (!o->present || !o->gen || !o->genlen) continue;
        if (o->genlen > o->size) die("internal: generated section %s too large", o->name);
        memcpy(outbuf + o->offset, o->gen, o->genlen);
    }
}

static uint64_t sym_S(IFile *f, const SymRes *sr) {
    if (sr->local) {
        if (sr->abs) return sr->value;
        if (sr->zero) return 0;
        if (sr->sec < 0 || sr->sec >= f->nsec) return 0;
        ISec *is = &f->isecs[sr->sec];
        if (is->discarded || is->outsec < 0) return 0;
        OSec *o = &osec[is->outsec];
        return o->vaddr + is->out_off + sr->value;
    }
    if (sr->gi >= 0) {
        ISym *gs = &syms[sr->gi];
        if (gs->state != 0) return gs->final_addr;
        return 0;
    }
    return 0;
}

static uint16_t read16_at(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, 2);
    return v;
}

static void put16_at(uint8_t *p, uint16_t v) {
    memcpy(p, &v, 2);
}

static void rv32_patch_u(uint8_t *p, int32_t hi) {
    put32le(p, (read32le(p) & 0xfffu) | ((uint32_t)hi & 0xfffffu) << 12);
}

static void rv32_patch_i(uint8_t *p, uint32_t imm) {
    put32le(p, (read32le(p) & 0x000fffffu) | ((imm & 0xfffu) << 20));
}

static void rv32_patch_s(uint8_t *p, uint32_t imm) {
    uint32_t v = read32le(p);
    v &= ~0xfe000f80u;
    v |= ((imm & 0xfe0u) << 20) | ((imm & 0x1fu) << 7);
    put32le(p, v);
}

static void rv32_patch_branch(uint8_t *p, int64_t delta, const char *name) {
    if ((delta & 1) || delta < -4096 || delta > 4094)
        die("RISC-V relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t u = ((uint32_t)(delta >> 12) & 1) << 31;
    u |= ((uint32_t)(delta >> 5) & 0x3f) << 25;
    u |= ((uint32_t)(delta >> 1) & 0xf) << 8;
    u |= ((uint32_t)(delta >> 11) & 1) << 7;
    put32le(p, (read32le(p) & 0x01fff07fu) | u);
}

static void rv32_patch_jal(uint8_t *p, int64_t delta, const char *name) {
    if ((delta & 1) || delta < -(1 << 20) || delta > (1 << 20) - 2)
        die("RISC-V relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t u = ((uint32_t)(delta >> 20) & 1) << 31;
    u |= ((uint32_t)(delta >> 1) & 0x3ff) << 21;
    u |= ((uint32_t)(delta >> 11) & 1) << 20;
    u |= ((uint32_t)(delta >> 12) & 0xff) << 12;
    put32le(p, (read32le(p) & 0xfffu) | u);
}

static void rv32_patch_rvc_jump(uint8_t *p, int64_t delta, const char *name) {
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
    uint16_t v = read16_at(p);
    put16_at(p, (uint16_t)((v & 0xe003u) | u));
}

static void rv32_patch_rvc_branch(uint8_t *p, int64_t delta, const char *name) {
    if ((delta & 1) || delta < -256 || delta > 254)
        die("RISC-V relocation %s out of range (delta %lld)", name, (long long)delta);
    uint32_t u = ((uint32_t)(delta >> 8) & 1) << 12;
    u |= ((uint32_t)(delta >> 3) & 3) << 10;
    u |= ((uint32_t)(delta >> 6) & 3) << 5;
    u |= ((uint32_t)(delta >> 1) & 3) << 3;
    u |= ((uint32_t)(delta >> 5) & 1) << 2;
    uint16_t v = read16_at(p);
    put16_at(p, (uint16_t)((v & 0xe383u) | u));
}

static void apply_relocs(void) {
    for (size_t oi = 0; oi < nordered; oi++) {
        int fi = ordered[oi];
        IFile *f = &files[fi];
        if (!f->sh) continue;
        for (int si = 0; si < f->nsec; si++) {
            Elf32_Shdr *rsh = &f->sh[si];
            if (rsh->sh_type != SHT_RELA) continue;
            if (rsh->sh_entsize && rsh->sh_entsize != sizeof(Elf32_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nsec) continue;
            ISec *target = &f->isecs[ti];
            if (target->discarded || target->outsec < 0) continue;
            OSec *tos = &osec[target->outsec];
            const Elf32_Rela *rels = (const Elf32_Rela *)(f->data + rsh->sh_offset);
            size_t n = rsh->sh_size / sizeof(Elf32_Rela);
            int64_t *hi_vals = xmalloc((n ? n : 1) * sizeof(int64_t));
            unsigned char *hi_ok = xcalloc(n ? n : 1, 1);
            for (int pass = 0; pass < 2; pass++) {
                for (size_t ri = 0; ri < n; ri++) {
                    uint32_t type = ELF32_R_TYPE(rels[ri].r_info);
                    uint32_t symidx = ELF32_R_SYM(rels[ri].r_info);
                    if (type == R_RISCV_NONE || type == R_RISCV_RELAX ||
                        type == R_RISCV_ALIGN || type == R_RISCV_GNU_VTINHERIT ||
                        type == R_RISCV_GNU_VTENTRY)
                        continue;
                    SymRes sr;
                    resolve_rel_sym(f, symidx, &sr);
                    uint64_t P = tos->vaddr + target->out_off + rels[ri].r_offset;
                    size_t foff = (size_t)(P - base_addr);
                    int64_t A = (int32_t)rels[ri].r_addend;
                    uint64_t S = sym_S(f, &sr);
                    uint64_t G = 0;
                    if (type == R_RISCV_GOT_HI20) {
                        int slot = -1;
                        if (sr.local) {
                            if (!sr.zero && !sr.abs) slot = f->local_got[symidx];
                        } else if (sr.gi >= 0) {
                            slot = syms[sr.gi].got_idx;
                        }
                        if (slot < 0)
                            die("%s: internal: missing GOT slot in %s", f->path, target->name);
                        G = got_slot_vaddr(slot);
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
                    if (foff + 4 > outbuf_size)
                        die("%s: relocation offset out of range in %s", f->path, target->name);
                    switch (type) {
                    case R_RISCV_32: {
                        uint64_t v = S + (uint64_t)A;
                        put32le(outbuf + foff, (uint32_t)v);
                        break;
                    }
                    case R_RISCV_64: {
                        uint64_t v = S + (uint64_t)A;
                        if (foff + 8 > outbuf_size) die("relocation past output");
                        memcpy(outbuf + foff, &v, 8);
                        break;
                    }
                    case R_RISCV_BRANCH:
                        rv32_patch_branch(outbuf + foff, (int64_t)(S + (uint64_t)A - P),
                                          "R_RISCV_BRANCH");
                        break;
                    case R_RISCV_JAL:
                        rv32_patch_jal(outbuf + foff, (int64_t)(S + (uint64_t)A - P),
                                       "R_RISCV_JAL");
                        break;
                    case R_RISCV_RVC_BRANCH:
                        rv32_patch_rvc_branch(outbuf + foff, (int64_t)(S + (uint64_t)A - P),
                                              "R_RISCV_RVC_BRANCH");
                        break;
                    case R_RISCV_RVC_JUMP:
                        rv32_patch_rvc_jump(outbuf + foff, (int64_t)(S + (uint64_t)A - P),
                                            "R_RISCV_RVC_JUMP");
                        break;
                    case R_RISCV_CALL:
                    case R_RISCV_CALL_PLT: {
                        int64_t delta = (int64_t)(S + (uint64_t)A - P);
                        rv32_patch_u(outbuf + foff, rv32_hi20(delta, type == R_RISCV_CALL
                                                              ? "R_RISCV_CALL" : "R_RISCV_CALL_PLT"));
                        if (foff + 8 > outbuf_size) die("relocation past output");
                        rv32_patch_i(outbuf + foff + 4, (uint32_t)delta & 0xfffu);
                        break;
                    }
                    case R_RISCV_GOT_HI20:
                        rv32_patch_u(outbuf + foff,
                                     rv32_hi20((int64_t)(G + (uint64_t)A - P), "R_RISCV_GOT_HI20"));
                        break;
                    case R_RISCV_PCREL_HI20:
                        rv32_patch_u(outbuf + foff,
                                     rv32_hi20((int64_t)(S + (uint64_t)A - P), "R_RISCV_PCREL_HI20"));
                        break;
                    case R_RISCV_PCREL_LO12_I:
                    case R_RISCV_PCREL_LO12_S: {
                        int64_t anchor = 0;
                        int found = 0;
                        if (sr.local && !sr.abs && !sr.zero) {
                            for (size_t j = 0; j < n; j++) {
                                uint32_t jt = ELF32_R_TYPE(rels[j].r_info);
                                if ((jt == R_RISCV_PCREL_HI20 || jt == R_RISCV_GOT_HI20) &&
                                    rels[j].r_offset == sr.value && hi_ok[j]) {
                                    anchor = hi_vals[j];
                                    found = 1;
                                    break;
                                }
                            }
                        }
                        if (!found)
                            die("%s: R_RISCV_PCREL_LO12 without matching HI20 in %s",
                                f->path, target->name);
                        int64_t val = anchor + A;
                        if (type == R_RISCV_PCREL_LO12_I)
                            rv32_patch_i(outbuf + foff, (uint32_t)val & 0xfffu);
                        else
                            rv32_patch_s(outbuf + foff, (uint32_t)val & 0xfffu);
                        break;
                    }
                    case R_RISCV_HI20: {
                        int64_t val = (int64_t)(S + (uint64_t)A);
                        if (val < INT32_MIN || val > INT32_MAX)
                            die("%s: R_RISCV_HI20 out of range", f->path);
                        rv32_patch_u(outbuf + foff, rv32_hi20(val, "R_RISCV_HI20"));
                        break;
                    }
                    case R_RISCV_LO12_I:
                        rv32_patch_i(outbuf + foff, (uint32_t)(S + (uint64_t)A) & 0xfffu);
                        break;
                    case R_RISCV_LO12_S:
                        rv32_patch_s(outbuf + foff, (uint32_t)(S + (uint64_t)A) & 0xfffu);
                        break;
                    case R_RISCV_32_PCREL: {
                        int64_t v = (int64_t)(S + (uint64_t)A - P);
                        put32le(outbuf + foff, (uint32_t)(int32_t)v);
                        break;
                    }
                    default:
                        die("%s: unsupported RISC-V relocation type %u in %s",
                            f->path, type, target->name);
                    }
                }
            }
            free(hi_vals);
            free(hi_ok);
        }
    }
}

/* ---------- output writer ---------- */

static void write_output(void) {
    Elf32_Phdr ph[12];
    int np = 0;
    uint64_t ehsz = sizeof(Elf32_Ehdr);
    uint64_t phsz = sizeof(Elf32_Phdr);
    {
        Elf32_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_PHDR;
        p->p_flags = PF_R;
        p->p_offset = ehsz;
        p->p_vaddr = (uint32_t)(base_addr + ehsz);
        p->p_paddr = p->p_vaddr;
        p->p_filesz = (uint32_t)(nphdr * phsz);
        p->p_memsz = p->p_filesz;
        p->p_align = 4;
    }
    for (int s = 0; s < 3; s++) {
        Elf32_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_LOAD;
        p->p_flags = (uint32_t)(s == 0 ? PF_R : (s == 1 ? (PF_R | PF_X) : (PF_R | PF_W)));
        p->p_offset = (uint32_t)seg_off[s];
        p->p_vaddr = (uint32_t)seg_vaddr[s];
        p->p_paddr = (uint32_t)seg_vaddr[s];
        p->p_filesz = (uint32_t)seg_filesz[s];
        p->p_memsz = (uint32_t)seg_memsz[s];
        p->p_align = PAGE_SIZE;
    }
    if (osec[O_INTERP].present) {
        Elf32_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_INTERP;
        p->p_flags = PF_R;
        p->p_offset = (uint32_t)osec[O_INTERP].offset;
        p->p_vaddr = (uint32_t)osec[O_INTERP].vaddr;
        p->p_paddr = p->p_vaddr;
        p->p_filesz = (uint32_t)osec[O_INTERP].size;
        p->p_memsz = (uint32_t)osec[O_INTERP].size;
        p->p_align = 1;
    }
    if (has_dynamic) {
        Elf32_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_DYNAMIC;
        p->p_flags = PF_R | PF_W;
        p->p_offset = (uint32_t)osec[O_DYNAMIC].offset;
        p->p_vaddr = (uint32_t)osec[O_DYNAMIC].vaddr;
        p->p_paddr = p->p_vaddr;
        p->p_filesz = (uint32_t)osec[O_DYNAMIC].size;
        p->p_memsz = (uint32_t)osec[O_DYNAMIC].size;
        p->p_align = 4;
    }
    {
        Elf32_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_GNU_STACK;
        p->p_flags = PF_R | PF_W;
        p->p_align = 16;
    }
    if (np != nphdr) die("internal: riscv32 phdr count mismatch %d vs %d", np, nphdr);

    Elf32_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0;
    eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2;
    eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS32;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_ident[EI_OSABI] = ELFOSABI_GNU;
    eh.e_type = (uint16_t)output_type;
    eh.e_machine = EM_RISCV;
    eh.e_version = EV_CURRENT;
    eh.e_entry = (uint32_t)entry_addr;
    eh.e_phoff = ehsz;
    eh.e_shoff = (uint32_t)shoff;
    eh.e_flags = 0;
    eh.e_ehsize = sizeof(Elf32_Ehdr);
    eh.e_phentsize = sizeof(Elf32_Phdr);
    eh.e_phnum = (uint16_t)nphdr;
    eh.e_shentsize = sizeof(Elf32_Shdr);
    eh.e_shnum = (uint16_t)shnum;
    eh.e_shstrndx = (uint16_t)osec[O_SHSTRTAB].shndx;

    memcpy(outbuf, &eh, sizeof(eh));
    memcpy(outbuf + ehsz, ph, (size_t)np * sizeof(Elf32_Phdr));

    Elf32_Shdr *sh = (Elf32_Shdr *)(outbuf + shoff);
    memset(sh, 0, (size_t)shnum * sizeof(Elf32_Shdr));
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
        s->sh_addralign = (uint32_t)o->align;
        s->sh_entsize = (uint32_t)o->entsize;
        s->sh_link = 0;
        s->sh_info = 0;
        if (id == O_DYNSYM) { s->sh_link = (uint32_t)osec[O_DYNSTR].shndx; s->sh_info = 1; }
        else if (id == O_HASH) s->sh_link = (uint32_t)osec[O_DYNSYM].shndx;
        else if (id == O_REL_DYN || id == O_REL_PLT) s->sh_link = (uint32_t)osec[O_DYNSYM].shndx;
        else if (id == O_DYNAMIC) s->sh_link = (uint32_t)osec[O_DYNSTR].shndx;
        else if (id == O_SYMTAB) { s->sh_link = (uint32_t)osec[O_STRTAB].shndx; s->sh_info = 1; }
    }

    int fd = open(opt.output, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (fd < 0) die("cannot open %s: %s", opt.output, strerror(errno));
    uint8_t *p = outbuf;
    size_t left = outbuf_size;
    while (left) {
        ssize_t w = write(fd, p, left);
        if (w < 0) { if (errno == EINTR) continue; die("write %s: %s", opt.output, strerror(errno)); }
        p += w;
        left -= (size_t)w;
    }
    close(fd);
}

/* ---------- driver ---------- */

int riscv32_main(int argc, char **argv) {
    memset(&opt, 0, sizeof(opt));
    opt.output = "a.out";
    opt.dynamic_linker = "/lib/ld-linux-riscv32-ilp32d.so.1";
    opt.emit_symtab = 1;
    osec_init();

    int whole_archive = 0;
    int i = 1;
    while (i < argc) {
        const char *a = argv[i];
        if (!strcmp(a, "-o") && i + 1 < argc) { opt.output = argv[++i]; }
        else if (!strcmp(a, "-L") && i + 1 < argc) {
            opt.libdirs = xrealloc(opt.libdirs, (opt.nlibdirs + 1) * sizeof(char *));
            opt.libdirs[opt.nlibdirs++] = argv[++i];
        } else if (!strncmp(a, "-L", 2) && a[2]) {
            opt.libdirs = xrealloc(opt.libdirs, (opt.nlibdirs + 1) * sizeof(char *));
            opt.libdirs[opt.nlibdirs++] = (char *)a + 2;
        } else if (!strcmp(a, "-l") && i + 1 < argc) {
            char *p = resolve_library(argv[++i]);
            load_item(p, whole_archive);
            free(p);
        } else if (!strncmp(a, "-l", 2) && a[2]) {
            char *p = resolve_library(a + 2);
            load_item(p, whole_archive);
            free(p);
        } else if (!strcmp(a, "-shared") || !strcmp(a, "--Bshareable")) { opt.shared = 1; opt.pie = 1; }
        else if (!strcmp(a, "-pie") || !strcmp(a, "--pic-executable")) opt.pie = 1;
        else if (!strcmp(a, "-no-pie") || !strcmp(a, "-nopie") || !strcmp(a, "--no-pic-executable")) opt.pie = 0;
        else if (!strcmp(a, "-r") || !strcmp(a, "-i") || !strcmp(a, "--relocatable")) {
            die("riscv32 backend does not support relocatable output");
        }
        else if (!strcmp(a, "-static")) { opt.static_link = 1; opt.pie = 0; }
        else if ((!strcmp(a, "-e") || !strcmp(a, "--entry")) && i + 1 < argc) opt.entry = argv[++i];
        else if (!strcmp(a, "-dynamic-linker") || !strcmp(a, "--dynamic-linker")) {
            if (i + 1 < argc) opt.dynamic_linker = argv[++i];
        } else if (!strncmp(a, "--dynamic-linker=", 17)) opt.dynamic_linker = a + 17;
        else if (!strcmp(a, "-h") || !strcmp(a, "-soname") || !strcmp(a, "--soname")) {
            if (i + 1 < argc) opt.soname = argv[++i];
        } else if (!strncmp(a, "--soname=", 9)) opt.soname = a + 9;
        else if (!strncmp(a, "-soname=", 8)) opt.soname = a + 8;
        else if (!strcmp(a, "-E") || !strcmp(a, "--export-dynamic")) opt.export_dynamic = 1;
        else if (!strcmp(a, "-z") && i + 1 < argc) {
            const char *z = argv[++i];
            if (!strcmp(z, "now")) opt.now = 1;
            else if (!strcmp(z, "lazy")) opt.now = 0;
        } else if (!strcmp(a, "-t") || !strcmp(a, "--trace")) opt.trace = 1;
        else if (!strcmp(a, "-s") || !strcmp(a, "--strip-all")) opt.emit_symtab = 0;
        else if (!strcmp(a, "--allow-multiple-definition")) opt.allow_multiple_defs = 1;
        else if (!strcmp(a, "--whole-archive")) whole_archive = 1;
        else if (!strcmp(a, "--no-whole-archive")) whole_archive = 0;
        else if (!strcmp(a, "--help")) {
            fprintf(stdout, "Usage: tld -m elf32lriscv [options] file...\n");
            return 0;
        } else if (!strcmp(a, "--version") || !strcmp(a, "-V")) {
            printf("tld %s (compatible with GNU ld, x86_64-linux, riscv32-linux)\n", TLD_VERSION);
            return 0;
        } else if (!strcmp(a, "-m") && i + 1 < argc) {
            i++;
        } else if (!strncmp(a, "-m", 2)) {
            /* other -m targets not handled here */
        } else if (a[0] == '-') {
            /* accepted/ignored unknown flags */
        } else {
            load_item(a, whole_archive);
        }
        i++;
    }

    sym_resolve();
    prescan_relocs();
    size_inputs();
    prepare_tables();
    layout_all();
    finalize_addrs();

    if (opt.entry) {
        int gi = sym_lookup(opt.entry, strlen(opt.entry));
        if (gi >= 0) entry_addr = syms[gi].final_addr;
        else {
            char *end = NULL;
            uint64_t v = strtoull(opt.entry, &end, 0);
            if (end && *end == 0) entry_addr = v;
            else warn("entry symbol '%s' not found", opt.entry);
        }
    } else {
        int gi = sym_lookup("_start", 6);
        if (gi >= 0) entry_addr = syms[gi].final_addr;
        else if (!opt.shared) warn("no entry symbol '_start' found");
    }

    build_got_plt();
    build_dynsym_hash_rel();
    build_symtab();
    riscv32_build_outbuf();
    apply_relocs();
    write_output();
    return 0;
}
