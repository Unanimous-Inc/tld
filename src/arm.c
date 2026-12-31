#include "tld.h"

/* 32-bit ARM EABI linker backend, selected with -m armelf_linux_eabi.
 * Self-contained: ELFCLASS32 parsing, symbol resolution, ARM REL/RELA
 * relocations (ABS32, REL32, PC24/CALL/JUMP24, MOVW/MOVT, PREL31, GOT),
 * ARM EABI PLT layout and .ARM.attributes merging. */

int arm32_target_requested(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-m") == 0 && i + 1 < argc) {
            const char *m = argv[i + 1];
            if (!strcmp(m, "armelf_linux_eabi") || !strcmp(m, "armelf") ||
                !strcmp(m, "arm") || !strcmp(m, "armlinux") ||
                !strcmp(m, "armelf_linux"))
                return 1;
            if (!strcmp(m, "armeb") || !strcmp(m, "armebelf") ||
                !strcmp(m, "armeb_linux_eabi"))
                die("big-endian ARM output is not supported yet");
        } else if (strncmp(argv[i], "-marmelf_linux_eabi", 20) == 0) {
            return 1;
        }
    }
    return 0;
}

enum {
    O_INTERP, O_HASH, O_DYNSYM, O_DYNSTR, O_REL_DYN, O_REL_PLT,
    O_INIT, O_PLT, O_TEXT, O_FINI, O_RODATA, O_EH_FRAME, O_ARM_EXIDX,
    O_DATA_REL_RO,
    O_PREINIT_ARRAY, O_INIT_ARRAY, O_FINI_ARRAY, O_DYNAMIC, O_GOT,
    O_DATA, O_BSS, O_SYMTAB, O_STRTAB, O_ARM_ATTRS, O_SHSTRTAB, O_COUNT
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
    const uint8_t *attrs;   /* .ARM.attributes contents */
    size_t attrs_size;
    uint32_t e_flags;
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

enum { PLACE_GOT = 0, PLACE_ISEC = 1, PLACE_COPY = 2 };

typedef struct {
    uint32_t type;
    int sym;          /* global symbol index (for symbol relocs), -1 relative */
    int place_kind;
    int slot;         /* GOT slot for PLACE_GOT */
    int file, sec;    /* for PLACE_ISEC */
    uint64_t off;     /* section offset or bss copy offset */
    uint64_t place;   /* resolved output vaddr */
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
        {O_REL_DYN, ".rel.dyn", SHT_REL, SHF_ALLOC, 4, 8, 0},
        {O_REL_PLT, ".rel.plt", SHT_REL, SHF_ALLOC, 4, 8, 0},
        {O_INIT, ".init", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 4, 0, 1},
        {O_PLT, ".plt", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 16, 16, 0},
        {O_TEXT, ".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 16, 0, 1},
        {O_FINI, ".fini", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 4, 0, 1},
        {O_RODATA, ".rodata", SHT_PROGBITS, SHF_ALLOC, 16, 0, 1},
        {O_EH_FRAME, ".eh_frame", SHT_PROGBITS, SHF_ALLOC, 4, 0, 1},
        {O_ARM_EXIDX, ".ARM.exidx", SHT_ARM_EXIDX, SHF_ALLOC, 4, 8, 1},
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
        {O_ARM_ATTRS, ".ARM.attributes", SHT_ARM_ATTRIBUTES, 0, 1, 0, 0},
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
    if (!strcmp(name, ".ARM.exidx")) return O_ARM_EXIDX;
    if (!strncmp(name, ".ARM.exidx", 10)) return -1;
    if (!strcmp(name, ".ARM.extab")) return O_RODATA;
    if (!strncmp(name, ".ARM.extab", 10)) return O_RODATA;
    if (!strncmp(name, "arm_exidx", 9)) return O_ARM_EXIDX;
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
        die("%s: expected ELFCLASS32 for -m armelf_linux_eabi", f->path);
    if (eh->e_ident[EI_DATA] != ELFDATA2LSB)
        die("%s: big-endian ARM input is not supported", f->path);
    if (eh->e_machine != EM_ARM)
        die("%s: expected EM_ARM for -m armelf_linux_eabi (got %u)", f->path, eh->e_machine);
    uint32_t eabi = eh->e_flags & EF_ARM_EABIMASK;
    if (eabi != EF_ARM_EABI_VER5 && eabi != EF_ARM_EABI_VER4)
        die("%s: object is not ARM EABI (e_flags 0x%x); only EABI v4/v5 is supported",
            f->path, eh->e_flags);
    if (eh->e_flags & EF_ARM_BE8)
        die("%s: big-endian ARM (BE8) input is not supported", f->path);
    f->e_flags = eh->e_flags;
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
            if (sh->sh_type == SHT_ARM_ATTRIBUTES) {
                if (!f->attrs) {
                    f->attrs = f->data + sh->sh_offset;
                    f->attrs_size = sh->sh_size;
                }
                continue;
            }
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

static int arm32_sym_get(const char *name, size_t len) {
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
        int gi = arm32_sym_get(name, strlen(name));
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
        "/usr/lib/arm-linux-gnueabihf", "/lib/arm-linux-gnueabihf",
        "/usr/lib/arm-linux-gnueabi", "/lib/arm-linux-gnueabi",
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
    d.type = R_ARM_COPY;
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
    d.type = R_ARM_JUMP_SLOT;
    d.sym = gi;
    d.place_kind = PLACE_GOT;
    d.slot = -1;
    d.off = (uint64_t)pi;
    add_drel(&pltrels, &npltrels, &cap_pltrels, &d);
}

static void prescan_got_slot(int fi, uint32_t symidx, SymRes *sr, int dynout, IFile *f) {
    if (sr->local) {
        if (sr->abs || sr->zero) return;
        if (f->local_got[symidx] < 0) {
            int slot = got_slots++;
            f->local_got[symidx] = slot;
            add_local_got(fi, symidx, slot);
            if (dynout) {
                DRel d;
                memset(&d, 0, sizeof(d));
                d.type = R_ARM_RELATIVE;
                d.sym = -1;
                d.place_kind = PLACE_GOT;
                d.slot = slot;
                add_drel(&dynrels, &ndynrels, &capdynrels, &d);
            }
        }
        return;
    }
    if (sr->gi < 0) return;
    ISym *gs = &syms[sr->gi];
    if (gs->state == 0) {
        if (gs->got_idx < 0) gs->got_idx = got_slots++;
        return;
    }
    if (gs->got_idx >= 0) return;
    int slot = got_slots++;
    gs->got_idx = slot;
    if (gs->state == 2) {
        ensure_dynsym(sr->gi);
        DRel d;
        memset(&d, 0, sizeof(d));
        d.type = R_ARM_GLOB_DAT;
        d.sym = sr->gi;
        d.place_kind = PLACE_GOT;
        d.slot = slot;
        add_drel(&dynrels, &ndynrels, &capdynrels, &d);
    } else if ((gs->state == 1 || gs->state == 3) && dynout) {
        DRel d;
        memset(&d, 0, sizeof(d));
        d.type = R_ARM_RELATIVE;
        d.sym = -1;
        d.place_kind = PLACE_GOT;
        d.slot = slot;
        add_drel(&dynrels, &ndynrels, &capdynrels, &d);
    }
}

static void add_dyn_isec(uint32_t type, int sym, int fi, int ti, uint32_t off) {
    DRel d;
    memset(&d, 0, sizeof(d));
    d.type = type;
    d.sym = sym;
    d.place_kind = PLACE_ISEC;
    d.file = fi;
    d.sec = ti;
    d.off = off;
    add_drel(&dynrels, &ndynrels, &capdynrels, &d);
}

static void prescan_relocs(void) {
    int dynout = dynamic_output();
    for (size_t oi = 0; oi < nordered; oi++) {
        int fi = ordered[oi];
        IFile *f = &files[fi];
        if (!f->sh) continue;
        for (int si = 0; si < f->nsec; si++) {
            Elf32_Shdr *rsh = &f->sh[si];
            int is_rel = rsh->sh_type == SHT_REL;
            int is_rela = rsh->sh_type == SHT_RELA;
            if (!is_rel && !is_rela) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nsec) continue;
            ISec *target = &f->isecs[ti];
            if (target->discarded || target->outsec < 0) continue;
            size_t entsz = is_rel ? sizeof(Elf32_Rel) : sizeof(Elf32_Rela);
            if (rsh->sh_entsize && rsh->sh_entsize != entsz) continue;
            const uint8_t *rp = f->data + rsh->sh_offset;
            size_t n = rsh->sh_size / entsz;
            for (size_t ri = 0; ri < n; ri++) {
                const Elf32_Rel *rr = (const Elf32_Rel *)(rp + ri * entsz);
                uint32_t type = ELF32_R_TYPE(rr->r_info);
                uint32_t symidx = ELF32_R_SYM(rr->r_info);
                if (type == R_ARM_NONE) continue;
                SymRes sr;
                resolve_rel_sym(f, symidx, &sr);
                switch (type) {
                case R_ARM_GOT_PREL:
                case R_ARM_GOT32:
                    need_got = 1;
                    prescan_got_slot(fi, symidx, &sr, dynout, f);
                    break;
                case R_ARM_GOTOFF:
                case R_ARM_GOTPC:
                    need_got = 1;
                    break;
                case R_ARM_CALL:
                case R_ARM_JUMP24:
                case R_ARM_PC24:
                case R_ARM_PLT32:
                    if (!sr.local && sr.gi >= 0) {
                        ISym *gs = &syms[sr.gi];
                        if (gs->state == 2) ensure_plt(sr.gi);
                    }
                    break;
                case R_ARM_MOVW_ABS_NC:
                case R_ARM_MOVT_ABS:
                case R_ARM_MOVW_PREL_NC:
                case R_ARM_MOVT_PREL:
                    if (!sr.local && sr.gi >= 0) {
                        ISym *gs = &syms[sr.gi];
                        if (gs->state == 2 && !gs->is_copy) {
                            if (sr.type == STT_FUNC || sr.type == STT_GNU_IFUNC)
                                ensure_plt(sr.gi);
                            else
                                ensure_copy(sr.gi);
                        }
                    }
                    break;
                case R_ARM_REL32:
                    if (!sr.local && sr.gi >= 0) {
                        ISym *gs = &syms[sr.gi];
                        if (gs->state == 2) {
                            if (dynout) {
                                ensure_dynsym(sr.gi);
                                add_dyn_isec(R_ARM_REL32, sr.gi, fi, (int)ti, rr->r_offset);
                            } else if (sr.type == STT_FUNC || sr.type == STT_GNU_IFUNC) {
                                ensure_plt(sr.gi);
                            } else {
                                ensure_copy(sr.gi);
                            }
                        }
                    }
                    break;
                case R_ARM_ABS32:
                case R_ARM_TARGET1:
                case R_ARM_ABS16:
                case R_ARM_ABS8:
                case R_ARM_ABS12:
                case R_ARM_PREL31: {
                    if (sr.local) {
                        if (dynout && (type == R_ARM_ABS32 || type == R_ARM_TARGET1) &&
                            !sr.abs && !sr.zero)
                            add_dyn_isec(R_ARM_RELATIVE, -1, fi, (int)ti, rr->r_offset);
                        break;
                    }
                    if (sr.gi < 0) break;
                    ISym *gs = &syms[sr.gi];
                    if (gs->state == 2) {
                        if (dynout && type != R_ARM_PREL31) {
                            ensure_dynsym(sr.gi);
                            add_dyn_isec(R_ARM_ABS32, sr.gi, fi, (int)ti, rr->r_offset);
                        } else if (type == R_ARM_PREL31) {
                            if (sr.type == STT_FUNC || sr.type == STT_GNU_IFUNC)
                                ensure_plt(sr.gi);
                        } else if (sr.type == STT_FUNC || sr.type == STT_GNU_IFUNC) {
                            ensure_plt(sr.gi);
                        } else {
                            ensure_copy(sr.gi);
                        }
                    } else if ((gs->state == 1 || gs->state == 3) && dynout &&
                               (type == R_ARM_ABS32 || type == R_ARM_TARGET1)) {
                        add_dyn_isec(R_ARM_RELATIVE, -1, fi, (int)ti, rr->r_offset);
                    }
                    break;
                }
                case R_ARM_V4BX:
                    break;
                default:
                    die("%s: unsupported ARM relocation type %u", f->path, type);
                }
            }
        }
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
        osec[O_REL_DYN].size = ndynrels * 8;
        osec[O_REL_DYN].present = 1;
    }
    if (npltrels) {
        osec[O_REL_PLT].size = npltrels * 8;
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

/* ---------- .ARM.attributes merging ---------- */

static uint32_t out_e_flags;

typedef struct {
    uint32_t tag;
    int is_str;
    uint64_t num;
    char *str;
} ArmAttr;

typedef struct {
    ArmAttr *a;
    size_t n, cap;
} ArmAttrList;

static uint64_t arm_uleb_read(const uint8_t *p, size_t *pos, size_t len) {
    uint64_t v = 0;
    int shift = 0;
    while (*pos < len) {
        uint8_t b = p[(*pos)++];
        v |= (uint64_t)(b & 0x7fu) << shift;
        if (!(b & 0x80)) break;
        shift += 7;
    }
    return v;
}

static void arm_uleb_write(Buf *b, uint64_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7fu);
        v >>= 7;
        if (v) byte |= 0x80u;
        buf_append_u8(b, byte);
    } while (v);
}

static void arm_attr_set(ArmAttrList *list, uint32_t tag, int is_str,
                         uint64_t num, const char *str) {
    for (size_t i = 0; i < list->n; i++) {
        if (list->a[i].tag != tag) continue;
        if (is_str) return;
        if (num > list->a[i].num) list->a[i].num = num;
        return;
    }
    if (list->n == list->cap) {
        list->cap = list->cap ? list->cap * 2 : 32;
        list->a = xrealloc(list->a, list->cap * sizeof(ArmAttr));
    }
    ArmAttr *a = &list->a[list->n++];
    memset(a, 0, sizeof(*a));
    a->tag = tag;
    a->is_str = is_str;
    a->num = num;
    if (is_str) a->str = xstrdup(str);
}

static int arm_attr_find(ArmAttrList *list, uint32_t tag, ArmAttr **out) {
    for (size_t i = 0; i < list->n; i++)
        if (list->a[i].tag == tag) { *out = &list->a[i]; return 1; }
    return 0;
}

/* Parse the "aeabi" file-scope attributes of one input section.
 * Layout: 'A', uint32 length, then vendors: ntbs name, subsections:
 * uleb tag, uint32 size (counting tag+size+payload), payload. */
static void arm_attrs_parse(const uint8_t *data, size_t len, ArmAttrList *out,
                            const char *path) {
    if (len < 5 || data[0] != 'A') return;
    uint32_t total_len = read32le(data + 1);
    size_t end_all = 5 + (size_t)total_len;
    if (end_all > len) end_all = len;
    size_t pos = 5;
    while (pos < end_all) {
        if (data[pos] == 0) { pos++; continue; }
        const char *vendor = (const char *)data + pos;
        size_t vlen = strnlen(vendor, end_all - pos);
        pos += vlen;
        if (pos >= end_all) break;
        pos++; /* NUL */
        int aeabi = !strcmp(vendor, "aeabi");
        while (pos < end_all && data[pos] != 0) {
            size_t sub_start = pos;
            uint64_t stag = arm_uleb_read(data, &pos, end_all);
            if (pos + 4 > end_all) return;
            uint32_t ssize = read32le(data + pos);
            pos += 4;
            if (ssize < pos - sub_start) return;
            size_t send = sub_start + ssize;
            if (send > end_all) send = end_all;
            if (stag == 1 && aeabi) {
                while (pos < send) {
                    uint64_t tag = arm_uleb_read(data, &pos, send);
                    if (tag == 4 || tag == 5 || tag == 65 || tag == 67) {
                        const char *sv = (const char *)data + pos;
                        size_t sl = strnlen(sv, send - pos);
                        arm_attr_set(out, (uint32_t)tag, 1, 0, sv);
                        pos += sl + 1;
                    } else if (tag == 32) {
                        arm_uleb_read(data, &pos, send);
                        const char *sv = (const char *)data + pos;
                        size_t sl = strnlen(sv, send - pos);
                        pos += sl + 1;
                    } else {
                        uint64_t v = arm_uleb_read(data, &pos, send);
                        ArmAttr *cur = NULL;
                        if (tag == 28 && arm_attr_find(out, 28, &cur) && cur->num != v)
                            die("%s: incompatible ARM EABI attributes "
                                "(Tag_ABI_VFP_args %llu vs %llu); "
                                "all inputs must use the same float ABI",
                                path, (unsigned long long)cur->num,
                                (unsigned long long)v);
                        arm_attr_set(out, (uint32_t)tag, 0, v, NULL);
                    }
                }
            }
            pos = send;
        }
    }
}

static void arm_attributes_merge_and_emit(void) {
    ArmAttrList merged;
    memset(&merged, 0, sizeof(merged));
    int have = 0;
    int vfp_state = -1;
    uint32_t float_bits = 0;
    uint32_t other_bits = 0;
    for (size_t i = 0; i < nfiles; i++) {
        IFile *f = &files[i];
        if (!f->attrs) continue;
        have = 1;
        ArmAttrList tmp;
        memset(&tmp, 0, sizeof(tmp));
        arm_attrs_parse(f->attrs, f->attrs_size, &tmp, f->path);
        int file_vfp = -1;
        ArmAttr *va = NULL;
        if (arm_attr_find(&tmp, 28, &va)) file_vfp = va->num ? 1 : 0;
        if (file_vfp >= 0) {
            if (vfp_state < 0) vfp_state = file_vfp;
            else if (vfp_state != file_vfp)
                die("%s: incompatible ARM EABI attributes: this object uses "
                    "%sregister arguments, previous inputs use %sregister arguments",
                    f->path, file_vfp ? "VFP " : "core ",
                    vfp_state ? "VFP " : "core ");
        }
        for (size_t k = 0; k < tmp.n; k++)
            arm_attr_set(&merged, tmp.a[k].tag, tmp.a[k].is_str,
                         tmp.a[k].num, tmp.a[k].str);
        for (size_t k = 0; k < tmp.n; k++) free(tmp.a[k].str);
        free(tmp.a);
        uint32_t fb = f->e_flags & (EF_ARM_ABI_FLOAT_HARD | EF_ARM_ABI_FLOAT_SOFT);
        if (fb) {
            if (float_bits && float_bits != fb)
                die("%s: incompatible ARM float ABI flags (hard-float vs soft-float)", f->path);
            float_bits = fb;
        }
        other_bits |= f->e_flags &
            ~(EF_ARM_EABIMASK | EF_ARM_ABI_FLOAT_HARD | EF_ARM_ABI_FLOAT_SOFT |
              EF_ARM_BE8 | EF_ARM_LE8);
    }
    out_e_flags = EF_ARM_EABI_VER5 | float_bits | other_bits;
    if (!have) return;
    /* Tag_ABI_VFP_args conflicts with float flags */
    ArmAttr *vfp = NULL;
    if (arm_attr_find(&merged, 28, &vfp)) {
        if (float_bits == EF_ARM_ABI_FLOAT_SOFT && vfp->num == 1)
            die("incompatible ARM EABI attributes: soft-float object has hard-float VFP args");
        if (float_bits == EF_ARM_ABI_FLOAT_HARD && vfp->num == 0)
            die("incompatible ARM EABI attributes: hard-float object has soft-float VFP args");
    }
    Buf entries = {0};
    for (size_t i = 0; i < merged.n; i++) {
        ArmAttr *a = &merged.a[i];
        arm_uleb_write(&entries, a->tag);
        if (a->is_str) {
            buf_append_str(&entries, a->str);
            buf_append_u8(&entries, 0);
        } else {
            arm_uleb_write(&entries, a->num);
        }
    }
    Buf sub = {0};
    arm_uleb_write(&sub, 1); /* Tag_File */
    uint32_t subsize = (uint32_t)(5 + entries.len);
    buf_append_u32(&sub, subsize);
    buf_append(&sub, entries.p, entries.len);
    free(entries.p);
    Buf body = {0};
    buf_append_str(&body, "aeabi");
    buf_append_u8(&body, 0);
    buf_append(&body, sub.p, sub.len);
    free(sub.p);
    Buf sec = {0};
    buf_append_u8(&sec, 'A');
    buf_append_u32(&sec, (uint32_t)(4 + body.len));
    buf_append(&sec, body.p, body.len);
    free(body.p);
    for (size_t i = 0; i < merged.n; i++) free(merged.a[i].str);
    free(merged.a);
    osec[O_ARM_ATTRS].gen = sec.p;
    osec[O_ARM_ATTRS].genlen = sec.len;
    osec[O_ARM_ATTRS].size = sec.len;
    osec[O_ARM_ATTRS].present = 1;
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
    base_addr = (output_type == ET_EXEC) ? 0x00010000 : 0;

    int nph = 4; /* PHDR + 3 LOAD */
    if (osec[O_INTERP].present) nph++;
    if (has_dynamic) nph++;
    nph++; /* GNU_STACK */
    nphdr = nph;

    static const int seg_order[3][24] = {
        { O_INTERP, O_HASH, O_DYNSYM, O_DYNSTR, O_REL_DYN, O_REL_PLT,
          O_RODATA, O_EH_FRAME, O_ARM_EXIDX, -1 },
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
    int nonalloc[] = { O_SYMTAB, O_STRTAB, O_ARM_ATTRS, O_SHSTRTAB };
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

static uint32_t got_slot_off(int slot) {
    return (uint32_t)(got_base_words + slot) * 4;
}

static uint64_t place_vaddr(const DRel *d) {
    switch (d->place_kind) {
    case PLACE_GOT:
        if (d->type == R_ARM_JUMP_SLOT) {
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

static uint32_t arm_add_imm(uint32_t base, uint64_t v, int rot) {
    return base | ((uint32_t)((v >> (32 - 2 * rot)) & 0xff));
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
            if (s->state == 2 && !s->is_copy) continue; /* GLOB_DAT */
            if (s->state == 0) continue; /* weak undefined: zero */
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
                uint64_t stub = pltbase + 32 + 16 * (uint64_t)i;
                put32le(p + off, (uint32_t)stub);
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
        /* PLT0 (32-byte header): str lr,[sp,#-4]!; add lr,pc,#hi; add lr,lr,#mid;
         * ldr pc,[lr,#lo]; four trap words pad to 32 bytes. */
        uint64_t hoff = gotbase - pltbase - 4;
        if (hoff > 0x7ffffff)
            die("ARM PLT header: .got.plt out of range from .plt");
        put32le(p + 0, 0xe52de004u);
        put32le(p + 4, arm_add_imm(0xe28fe600u, hoff, 6));
        put32le(p + 8, arm_add_imm(0xe28eea00u, hoff, 10));
        put32le(p + 12, 0xe5bef000u | (uint32_t)(hoff & 0xfff));
        for (int k = 16; k < 32; k += 4) put32le(p + k, 0xe7f000f0u);
        for (int i = 0; i < nplt; i++) {
            uint64_t stub = pltbase + 32 + 16 * (uint64_t)i;
            uint64_t slot = gotbase + got_slot_off(got_slots + i);
            uint64_t off = slot - stub - 8;
            if (off > 0x7ffffff)
                die("ARM PLT stub: .got out of range from .plt");
            uint8_t *e = p + 32 + 16 * (size_t)i;
            put32le(e + 0, arm_add_imm(0xe28fc600u, off, 6));
            put32le(e + 4, arm_add_imm(0xe28cca00u, off, 10));
            put32le(e + 8, 0xe5bcf000u | (uint32_t)(off & 0xfff));
            put32le(e + 12, 0xe7f000f0u);
            /* initial GOT slot already holds stub address for lazy binding */
            (void)slot;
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

    /* .rel.dyn and .rel.plt */
    if (ndynrels) {
        size_t sz = ndynrels * 8;
        uint8_t *rp = xcalloc(1, sz);
        for (size_t i = 0; i < ndynrels; i++) {
            DRel *d = &dynrels[i];
            uint32_t off = (uint32_t)place_vaddr(d);
            uint32_t symidx = 0;
            if (d->sym >= 0) symidx = (uint32_t)syms[d->sym].dynsym_idx;
            uint32_t info = (symidx << 8) | d->type;
            put32le(rp + i * 8, off);
            put32le(rp + i * 8 + 4, info);
        }
        osec[O_REL_DYN].gen = rp;
        osec[O_REL_DYN].genlen = sz;
    }
    if (npltrels) {
        size_t sz = npltrels * 8;
        uint8_t *rp = xcalloc(1, sz);
        for (size_t i = 0; i < npltrels; i++) {
            DRel *d = &pltrels[i];
            uint32_t off = (uint32_t)place_vaddr(d);
            uint32_t symidx = d->sym >= 0 ? (uint32_t)syms[d->sym].dynsym_idx : 0;
            uint32_t info = (symidx << 8) | d->type;
            put32le(rp + i * 8, off);
            put32le(rp + i * 8 + 4, info);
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
        DYN_EMIT(DT_REL, osec[O_REL_DYN].vaddr);
        DYN_EMIT(DT_RELSZ, osec[O_REL_DYN].size);
        DYN_EMIT(DT_RELENT, 8);
    }
    if (npltrels) {
        DYN_EMIT(DT_PLTGOT, osec[O_GOT].vaddr);
        DYN_EMIT(DT_PLTRELSZ, osec[O_REL_PLT].size);
        DYN_EMIT(DT_PLTREL, DT_REL);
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

static void arm32_build_outbuf(void) {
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

static uint32_t arm_rd32(size_t foff) {
    uint32_t v;
    memcpy(&v, outbuf + foff, 4);
    return v;
}

static void arm_wr32(size_t foff, uint32_t v) { memcpy(outbuf + foff, &v, 4); }

static int64_t arm_sext(uint64_t v, int bits) {
    uint64_t m = 1ULL << (bits - 1);
    return (int64_t)((v ^ m) - m);
}

static uint32_t arm_mov_imm16(uint32_t insn) {
    return ((insn >> 4) & 0xf000u) | (insn & 0xfffu);
}

static uint32_t arm_mov_patch(uint32_t insn, uint32_t imm16) {
    insn &= ~0x000f0fffu;
    insn |= ((imm16 & 0xf000u) << 4) | (imm16 & 0x0fffu);
    return insn;
}

static uint32_t arm_got_slot_of(IFile *f, uint32_t symidx, const SymRes *sr) {
    int slot = -1;
    if (sr->local) slot = f->local_got[symidx];
    else if (sr->gi >= 0) slot = syms[sr->gi].got_idx;
    if (slot < 0) die("%s: internal: missing ARM GOT slot", f->path);
    return slot;
}

static void apply_relocs(void) {
    uint64_t gotbase = osec[O_GOT].present ? osec[O_GOT].vaddr : 0;
    for (size_t oi = 0; oi < nordered; oi++) {
        int fi = ordered[oi];
        IFile *f = &files[fi];
        if (!f->sh) continue;
        for (int si = 0; si < f->nsec; si++) {
            Elf32_Shdr *rsh = &f->sh[si];
            int is_rel = rsh->sh_type == SHT_REL;
            int is_rela = rsh->sh_type == SHT_RELA;
            if (!is_rel && !is_rela) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nsec) continue;
            ISec *target = &f->isecs[ti];
            if (target->discarded || target->outsec < 0) continue;
            OSec *tos = &osec[target->outsec];
            size_t entsz = is_rel ? sizeof(Elf32_Rel) : sizeof(Elf32_Rela);
            if (rsh->sh_entsize && rsh->sh_entsize != entsz) continue;
            const uint8_t *rp = f->data + rsh->sh_offset;
            size_t n = rsh->sh_size / entsz;
            for (size_t ri = 0; ri < n; ri++) {
                const Elf32_Rel *rr = (const Elf32_Rel *)(rp + ri * entsz);
                const Elf32_Rela *ra = is_rela ? (const Elf32_Rela *)(rp + ri * entsz) : NULL;
                uint32_t type = ELF32_R_TYPE(rr->r_info);
                uint32_t symidx = ELF32_R_SYM(rr->r_info);
                if (type == R_ARM_NONE) continue;
                SymRes sr;
                resolve_rel_sym(f, symidx, &sr);
                uint64_t P = tos->vaddr + target->out_off + rr->r_offset;
                size_t foff = (size_t)(P - base_addr);
                if (foff + 4 > outbuf_size)
                    die("%s: relocation offset out of range in %s", f->path, target->name);
                uint32_t insn = arm_rd32(foff);
                uint64_t S = sym_S(f, &sr);
                int64_t A;
                if (ra) {
                    A = (int64_t)ra->r_addend;
                } else {
                    switch (type) {
                    case R_ARM_PC24:
                    case R_ARM_CALL:
                    case R_ARM_JUMP24:
                    case R_ARM_PLT32:
                        A = arm_sext(insn & 0x00ffffffu, 24) * 4;
                        break;
                    case R_ARM_MOVW_ABS_NC:
                    case R_ARM_MOVT_ABS:
                    case R_ARM_MOVW_PREL_NC:
                    case R_ARM_MOVT_PREL:
                        A = arm_mov_imm16(insn);
                        break;
                    case R_ARM_ABS12:
                        A = insn & 0xfffu;
                        break;
                    case R_ARM_PREL31:
                        A = arm_sext((uint64_t)(insn & 0x7fffffffu), 31);
                        break;
                    case R_ARM_GOT32:
                        A = insn & 0xfffu;
                        break;
                    default:
                        A = (int64_t)(int32_t)insn;
                        break;
                    }
                }
                switch (type) {
                case R_ARM_ABS32:
                case R_ARM_TARGET1:
                    arm_wr32(foff, (uint32_t)(S + (uint64_t)A));
                    break;
                case R_ARM_REL32:
                    arm_wr32(foff, (uint32_t)(int32_t)((int64_t)S + A - (int64_t)P));
                    break;
                case R_ARM_ABS16: {
                    uint64_t v = S + (uint64_t)A;
                    if (v > 0xffff) die("%s: R_ARM_ABS16 overflow in %s", f->path, target->name);
                    uint16_t v16 = (uint16_t)v;
                    memcpy(outbuf + foff, &v16, 2);
                    break;
                }
                case R_ARM_ABS8: {
                    uint64_t v = S + (uint64_t)A;
                    if (v > 0xff) die("%s: R_ARM_ABS8 overflow in %s", f->path, target->name);
                    outbuf[foff] = (uint8_t)v;
                    break;
                }
                case R_ARM_ABS12: {
                    uint64_t v = S + (uint64_t)A;
                    arm_wr32(foff, (insn & 0xfffff000u) | (uint32_t)(v & 0xfffu));
                    break;
                }
                case R_ARM_PREL31: {
                    int64_t X = (int64_t)S + A - (int64_t)P;
                    if (X < -(1LL << 30) || X >= (1LL << 30))
                        die("%s: R_ARM_PREL31 out of range in %s", f->path, target->name);
                    uint32_t hi = insn & 0x80000000u;
                    arm_wr32(foff, hi | ((uint32_t)X & 0x7fffffffu));
                    break;
                }
                case R_ARM_PC24:
                case R_ARM_PLT32:
                case R_ARM_CALL:
                case R_ARM_JUMP24: {
                    int64_t X = (int64_t)S + A - (int64_t)P;
                    if (S & 1) {
                        if (type != R_ARM_CALL)
                            die("%s: Thumb target for ARM %s in %s",
                                f->path, type == R_ARM_JUMP24 ? "JUMP24" : "PC24", target->name);
                        /* BLX immediate: bit24 = H = (X >> 1) & 1 */
                        if (X & 1) die("%s: misaligned Thumb branch target in %s", f->path, target->name);
                        if (X < -0x2000000LL || X > 0x1ffffffLL)
                            die("%s: R_ARM_CALL out of range in %s", f->path, target->name);
                        uint32_t H = (uint32_t)((X >> 1) & 1);
                        uint32_t imm24 = (uint32_t)((X >> 2) & 0x00ffffffu);
                        arm_wr32(foff, (insn & 0xf0000000u) | 0x0a000000u | (H << 24) | imm24);
                    } else {
                        if (X & 3)
                            die("%s: unaligned ARM branch target in %s", f->path, target->name);
                        if (X < -(1LL << 25) || X > (1LL << 25) - 4)
                            die("%s: ARM branch out of range in %s (%lld)", f->path,
                                target->name, (long long)X);
                        arm_wr32(foff, (insn & 0xff000000u) | ((uint32_t)(X >> 2) & 0x00ffffffu));
                    }
                    break;
                }
                case R_ARM_MOVW_ABS_NC:
                case R_ARM_MOVW_PREL_NC: {
                    int64_t X = (int64_t)S + A;
                    if (type == R_ARM_MOVW_PREL_NC) X -= (int64_t)P;
                    arm_wr32(foff, arm_mov_patch(insn, (uint32_t)X & 0xffffu));
                    break;
                }
                case R_ARM_MOVT_ABS:
                case R_ARM_MOVT_PREL: {
                    int64_t X = (int64_t)S + A;
                    if (type == R_ARM_MOVT_PREL) X -= (int64_t)P;
                    arm_wr32(foff, arm_mov_patch(insn, ((uint64_t)X >> 16) & 0xffffu));
                    break;
                }
                case R_ARM_GOT_PREL: {
                    uint32_t slot = arm_got_slot_of(f, symidx, &sr);
                    uint64_t G = got_slot_vaddr((int)slot);
                    int64_t X = (int64_t)G + A - (int64_t)P;
                    arm_wr32(foff, (uint32_t)(int32_t)X);
                    break;
                }
                case R_ARM_GOTOFF: {
                    int64_t X = (int64_t)S + A - (int64_t)gotbase;
                    arm_wr32(foff, (uint32_t)(int32_t)X);
                    break;
                }
                case R_ARM_GOTPC: {
                    int64_t X = (int64_t)gotbase + A - (int64_t)P;
                    arm_wr32(foff, (uint32_t)(int32_t)X);
                    break;
                }
                case R_ARM_GOT32: {
                    uint32_t slot = arm_got_slot_of(f, symidx, &sr);
                    uint64_t X = got_slot_vaddr((int)slot) - gotbase + (uint64_t)A;
                    if (X > 0xfffu)
                        die("%s: R_ARM_GOT32 out of range in %s", f->path, target->name);
                    arm_wr32(foff, (insn & 0xfffff000u) | (uint32_t)X);
                    break;
                }
                case R_ARM_V4BX:
                    if ((insn & 0x0ffffff0u) == 0x012fff10u)
                        arm_wr32(foff, (insn & 0xf0000000u) | 0x01a0f000u | (insn & 0xf));
                    break;
                default:
                    die("%s: unsupported ARM relocation type %u in %s", f->path, type, target->name);
                }
            }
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
    if (np != nphdr) die("internal: arm phdr count mismatch %d vs %d", np, nphdr);

    Elf32_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0;
    eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2;
    eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS32;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_ident[EI_OSABI] = ELFOSABI_NONE;
    eh.e_type = (uint16_t)output_type;
    eh.e_machine = EM_ARM;
    eh.e_version = EV_CURRENT;
    eh.e_entry = (uint32_t)entry_addr;
    eh.e_phoff = ehsz;
    eh.e_shoff = (uint32_t)shoff;
    eh.e_flags = out_e_flags ? out_e_flags : EF_ARM_EABI_VER5;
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

int arm32_main(int argc, char **argv) {
    memset(&opt, 0, sizeof(opt));
    opt.output = "a.out";
    opt.dynamic_linker = "/lib/ld-linux-armhf.so.3";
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
            die("ARM backend does not support relocatable output");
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
            fprintf(stdout, "Usage: tld -m armelf_linux_eabi [options] file...\n");
            return 0;
        } else if (!strcmp(a, "--version") || !strcmp(a, "-V")) {
            printf("tld %s (compatible with GNU ld, x86_64-linux, aarch64-linux, arm-linux)\n", TLD_VERSION);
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
    arm_attributes_merge_and_emit();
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
    arm32_build_outbuf();
    apply_relocs();
    write_output();
    return 0;
}
