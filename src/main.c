#include "tld.h"
#include <time.h>
#include <sys/resource.h>

typedef struct {
    int kind; /* 0=path, 1=lib */
    char *s;
    int whole;
} InputSpec;

typedef struct {
    int kind; /* 0=obj, 1=archive, 2=dso */
    InputFile *f;
    Archive *ar;
    char *path;
} Pending;

typedef struct {
    Pending *items;
    size_t n, cap;
} PendingList;

static void pl_add(PendingList *pl, Pending p) {
    if (pl->n == pl->cap) {
        pl->cap = pl->cap ? pl->cap * 2 : 32;
        pl->items = xrealloc(pl->items, pl->cap * sizeof(Pending));
    }
    pl->items[pl->n++] = p;
}

static double prof_last;
static long prof_flt_last;
static int prof_on;
static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}
static long minflt_now(void) {
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_minflt;
}
static void prof_mark(const char *name) {
    if (!prof_on) return;
    double t = now_ms();
    long f = minflt_now();
    fprintf(stderr, "tld-phase %-10s %8.3f ms  flt %ld\n", name, t - prof_last, f - prof_flt_last);
    prof_last = t;
    prof_flt_last = f;
}


static char *path_join(const char *dir, const char *file) {
    if (file[0] == '/') return xstrdup(file);
    size_t n = strlen(dir) + 1 + strlen(file) + 1;
    char *p = xmalloc(n);
    snprintf(p, n, "%s/%s", dir, file);
    return p;
}

static char *resolve_lib(Link *l, const char *spec) {
    const char *libname;
    char buf[512];
    if (spec[0] == ':') {
        libname = spec + 1;
        buf[0] = 0;
    } else {
        snprintf(buf, sizeof(buf), "lib%s", spec);
        libname = buf;
    }
    char *cands[3];
    int nc = 0;
    static char c1[600], c2[600], c3[600];
    if (spec[0] == ':') {
        snprintf(c1, sizeof(c1), "%s", libname);
        cands[nc++] = c1;
    } else {
        snprintf(c1, sizeof(c1), "%s.so", libname);
        snprintf(c2, sizeof(c2), "%s.a", libname);
        snprintf(c3, sizeof(c3), "%s.so.0", libname);
        cands[nc++] = c1;
        cands[nc++] = c2;
    }
    char **dirs = NULL;
    size_t ndirs = 0;
    size_t capdirs = 0;
    for (size_t i = 0; i < l->opt.nlibdirs; i++) {
        if (ndirs == capdirs) { capdirs = capdirs ? capdirs * 2 : 16; dirs = xrealloc(dirs, capdirs * sizeof(char *)); }
        dirs[ndirs++] = l->opt.libdirs[i];
    }
    const char *env = getenv("LIBRARY_PATH");
    if (env && *env) {
        char *copy = xstrdup(env);
        char *save = NULL;
        for (char *tok = strtok_r(copy, ":", &save); tok; tok = strtok_r(NULL, ":", &save)) {
            if (!*tok) continue;
            if (ndirs == capdirs) { capdirs = capdirs ? capdirs * 2 : 16; dirs = xrealloc(dirs, capdirs * sizeof(char *)); }
            dirs[ndirs++] = tok;
        }
    }
    static char *defdirs[] = { "/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/local/lib" };
    for (size_t i = 0; i < ARRAY_SIZE(defdirs); i++) {
        if (ndirs == capdirs) { capdirs = capdirs ? capdirs * 2 : 16; dirs = xrealloc(dirs, capdirs * sizeof(char *)); }
        dirs[ndirs++] = defdirs[i];
    }
    for (size_t d = 0; d < ndirs; d++) {
        for (int c = 0; c < nc; c++) {
            char *p = path_join(dirs[d], cands[c]);
            if (access(p, R_OK) == 0) {
                free(dirs);
                return p;
            }
            free(p);
        }
    }
    free(dirs);
    die("cannot find library %s", spec);
}

static void add_path_pending(Link *l, PendingList *pl, const char *path, int as_needed, const char *basedir);

static void parse_script_text(Link *l, PendingList *pl, const char *text, size_t len,
                              const char *basedir, int as_needed);


static int map_raw(const char *path, uint8_t **data, size_t *size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); return -1; }
    size_t sz = (size_t)st.st_size;
    uint8_t *p = mmap(NULL, sz ? sz : 1, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return -1;
    madvise(p, sz, MADV_WILLNEED);
    *data = p;
    *size = sz;
    return 0;
}

typedef struct {
    char *path;
    uint8_t *data;
    size_t size;
    int ok;
    int err;
    int fd;
    int whole;
} MapItem;

static void map_item_task(void *arg, size_t idx) {
    MapItem *it = &((MapItem *)arg)[idx];
    int fd = open(it->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { it->ok = 0; it->err = errno; return; }
    struct stat st;
    if (fstat(fd, &st) < 0) { it->err = errno; close(fd); it->ok = 0; return; }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = thread_alloc(sz ? sz : 1);
    size_t done = 0;
    while (done < sz) {
        ssize_t r = read(fd, buf + done, sz - done);
        if (r < 0) { if (errno == EINTR) continue; it->err = errno; close(fd); it->ok = 0; return; }
        if (r == 0) break;
        done += (size_t)r;
    }
    close(fd);
    if (done != sz) { it->ok = 0; it->err = EIO; return; }
    it->data = buf;
    it->size = sz;
    it->ok = 1;
}

static void add_mapped_pending(Link *l, PendingList *pl, const char *path,
                               uint8_t *data, size_t size, int whole) {
    if (size >= 8 && memcmp(data, "!<arch>\n", 8) == 0) {
        Archive *ar = archive_load(path);
        ar->whole = whole;
        Pending p = { .kind = 1, .ar = ar, .path = xstrdup(path) };
        pl_add(pl, p);
    } else if (size >= 4 && memcmp(data, ELFMAG, 4) == 0) {
        InputFile *f = xcalloc(1, sizeof(InputFile));
        f->path = xstrdup(path);
        f->data = data;
        f->size = size;
        Pending p = { .kind = 0, .f = f, .path = xstrdup(path) };
        pl_add(pl, p);
    } else {
        parse_script_text(l, pl, (const char *)data, size, ".", 0);
    }
}

static void add_path_pending(Link *l, PendingList *pl, const char *path, int as_needed, const char *basedir) {
    char *full = NULL;
    if (path[0] != '/' && basedir) {
        full = path_join(basedir, path);
        if (access(full, R_OK) == 0) path = full;
        else { free(full); full = NULL; }
    }
    uint8_t *data = NULL;
    size_t size = 0;
    if (map_raw(path, &data, &size) < 0) {
        if (as_needed) { free(full); return; }
        die("cannot open %s: %s", path, strerror(errno));
    }
    if (size >= 8 && memcmp(data, "!<arch>\n", 8) == 0) {
        Archive *ar = archive_load(path);
        Pending p = { .kind = 1, .ar = ar, .path = xstrdup(path) };
        pl_add(pl, p);
    } else if (size >= 4 && memcmp(data, ELFMAG, 4) == 0) {
        InputFile *f = xcalloc(1, sizeof(InputFile));
        f->path = xstrdup(path);
        f->data = data;
        f->size = size;
        Pending p = { .kind = 0, .f = f, .path = xstrdup(path) };
        pl_add(pl, p);
    } else {
        parse_script_text(l, pl, (const char *)data, size,
                          basedir ? basedir : ".", as_needed);
    }
    free(full);
}

typedef struct {
    char **tok;
    int *kind; /* 0=word, 1='(', 2=')', 3=',' */
    size_t n, cap;
} Toks;

static void tok_add(Toks *t, char *s, int kind) {
    if (t->n == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 64;
        t->tok = xrealloc(t->tok, t->cap * sizeof(char *));
        t->kind = xrealloc(t->kind, t->cap * sizeof(int));
    }
    t->tok[t->n] = s;
    t->kind[t->n] = kind;
    t->n++;
}

static void tokenize_script(const char *text, size_t len, Toks *t) {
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
        if (c == '(') { tok_add(t, NULL, 1); i++; continue; }
        if (c == ')') { tok_add(t, NULL, 2); i++; continue; }
        if (c == ',') { i++; continue; }
        size_t j = i;
        while (j < len && text[j] != ' ' && text[j] != '\t' && text[j] != '\n' &&
               text[j] != '\r' && text[j] != '(' && text[j] != ')' && text[j] != ',') j++;
        char *w = xstrndup(text + i, j - i);
        tok_add(t, w, 0);
        i = j;
    }
}

static void parse_script_list(Link *l, PendingList *pl, Toks *t, size_t *pos,
                              const char *basedir, int as_needed);

static void parse_script_list(Link *l, PendingList *pl, Toks *t, size_t *pos,
                              const char *basedir, int as_needed) {
    while (*pos < t->n) {
        int k = t->kind[*pos];
        if (k == 2) { (*pos)++; return; }
        if (k == 1) { (*pos)++; parse_script_list(l, pl, t, pos, basedir, as_needed); continue; }
        const char *w = t->tok[*pos];
        (*pos)++;
        if (strcmp(w, "AS_NEEDED") == 0 || strcmp(w, "--as-needed") == 0) {
            if (*pos < t->n && t->kind[*pos] == 1) {
                (*pos)++;
                parse_script_list(l, pl, t, pos, basedir, 1);
            }
            continue;
        }
        if (w[0] == '-' && w[1] == 'l') {
            if (as_needed) continue;
            char *p = resolve_lib(l, w + 2);
            add_path_pending(l, pl, p, 0, basedir);
            free(p);
            continue;
        }
        if (w[0] == '-') continue;
        if (as_needed) continue;
        add_path_pending(l, pl, w, 0, basedir);
    }
}

static void parse_script_text(Link *l, PendingList *pl, const char *text, size_t len,
                              const char *basedir, int as_needed) {
    Toks t = {0};
    tokenize_script(text, len, &t);
    size_t pos = 0;
    while (pos < t.n) {
        int k = t.kind[pos];
        if (k != 0) { pos++; continue; }
        const char *w = t.tok[pos];
        if (strcmp(w, "GROUP") == 0 || strcmp(w, "INPUT") == 0) {
            pos++;
            if (pos < t.n && t.kind[pos] == 1) {
                pos++;
                parse_script_list(l, pl, &t, &pos, basedir, as_needed);
            }
            continue;
        }
        if (strcmp(w, "AS_NEEDED") == 0) {
            pos++;
            if (pos < t.n && t.kind[pos] == 1) {
                pos++;
                parse_script_list(l, pl, &t, &pos, basedir, 1);
            }
            continue;
        }
        pos++;
    }
    for (size_t i = 0; i < t.n; i++) free(t.tok[i]);
    free(t.tok);
    free(t.kind);
}

static void ordered_add(Link *l, InputFile *f) {
    if (l->nordered == l->capordered) {
        l->capordered = l->capordered ? l->capordered * 2 : 64;
        l->ordered = xrealloc(l->ordered, l->capordered * sizeof(InputFile *));
    }
    l->ordered[l->nordered++] = f;
    f->loaded = 1;
}

static void add_dso(Link *l, InputFile *f) {
    l->dsos = xrealloc(l->dsos, (l->ndsos + 1) * sizeof(InputFile *));
    f->lib_idx = (int)l->ndsos;
    l->dsos[l->ndsos++] = f;
    const char *nm = f->soname;
    char *basecopy = NULL;
    if (!nm) {
        const char *slash = strrchr(f->path, '/');
        basecopy = xstrdup(slash ? slash + 1 : f->path);
        nm = basecopy;
    }
    for (size_t i = 0; i < l->nneeded; i++) {
        if (strcmp(l->needed[i], nm) == 0) { free(basecopy); return; }
    }
    l->needed = xrealloc(l->needed, (l->nneeded + 1) * sizeof(char *));
    l->needed[l->nneeded++] = xstrdup(nm);
    free(basecopy);
}

static void process_object(Link *l, InputFile *f) {
    ordered_add(l, f);
    comdat_dedup(l);
    sym_register_object(f);
}

static void process_archive(Link *l, Archive *ar) {
    if (ar->whole) {
        for (int i = 0; i < ar->nmembers; i++) {
            ArchiveMember *m = &ar->members[i];
            if (m->pulled) continue;
            if (m->size < 4 || memcmp(m->data, ELFMAG, 4) != 0) continue;
            InputFile *mf = input_load_member(m->data, m->size, m->name);
            if (!mf->is_obj) continue;
            m->pulled = 1;
            if (l->opt.trace) fprintf(stderr, "%s(%s)\n", ar->path, m->name);
            process_object(l, mf);
        }
        return;
    }
    int changed = 1;
    while (changed) {
        changed = 0;
        for (int i = 0; i < ar->nmembers; i++) {
            ArchiveMember *m = &ar->members[i];
            if (m->pulled) continue;
            if (m->size < 4 || memcmp(m->data, ELFMAG, 4) != 0) continue;
            InputFile *mf = input_load_member(m->data, m->size, m->name);
            if (!mf->is_obj) { continue; }
            if (sym_archive_member_needed(mf)) {
                if (getenv("TLD_DEBUG")) fprintf(stderr, "pull %s from %s\n", m->name, ar->path);
                m->pulled = 1;
                process_object(l, mf);
                changed = 1;
            }
        }
    }
}

static uint64_t parse_entry(Link *l, const char *entry) {
    Symbol *s = sym_find(entry);
    if (s) return s->final_addr;
    char *end = NULL;
    uint64_t v = strtoull(entry, &end, 0);
    if (end && *end == 0) return v;
    warn("entry symbol '%s' not found", entry);
    return 0;
}


int link_write(Link *l) {
    OutSection *os = l->os;

    if (l->opt.entry) l->entry_addr = parse_entry(l, l->opt.entry);
    else {
        Symbol *s = sym_find("_start");
        if (s) l->entry_addr = s->final_addr;
        else if (l->opt.shared) l->entry_addr = 0;
        else warn("no entry symbol '_start' found");
    }

    /* program headers */
    Elf64_Phdr ph[16];
    int np = 0;
    {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_PHDR;
        p->p_flags = PF_R;
        p->p_offset = sizeof(Elf64_Ehdr);
        p->p_vaddr = l->base_addr + sizeof(Elf64_Ehdr);
        p->p_paddr = p->p_vaddr;
        p->p_filesz = (uint64_t)l->nphdr * sizeof(Elf64_Phdr);
        p->p_memsz = p->p_filesz;
        p->p_align = 8;
    }
    for (int s = 0; s < 3; s++) {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_LOAD;
        p->p_flags = (uint32_t)l->seg_flags[s];
        p->p_offset = l->seg_off[s];
        p->p_vaddr = l->seg_vaddr[s];
        p->p_paddr = l->seg_vaddr[s];
        p->p_filesz = l->seg_filesz[s];
        p->p_memsz = l->seg_memsz[s];
        p->p_align = PAGE_SIZE;
    }
    if (os[OS_INTERP].present) {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_INTERP;
        p->p_flags = PF_R;
        p->p_offset = os[OS_INTERP].offset;
        p->p_vaddr = os[OS_INTERP].vaddr;
        p->p_paddr = os[OS_INTERP].vaddr;
        p->p_filesz = os[OS_INTERP].size;
        p->p_memsz = os[OS_INTERP].size;
        p->p_align = 1;
    }
    if (os[OS_DYNAMIC].present) {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_DYNAMIC;
        p->p_flags = PF_R | PF_W;
        p->p_offset = os[OS_DYNAMIC].offset;
        p->p_vaddr = os[OS_DYNAMIC].vaddr;
        p->p_paddr = os[OS_DYNAMIC].vaddr;
        p->p_filesz = os[OS_DYNAMIC].size;
        p->p_memsz = os[OS_DYNAMIC].size;
        p->p_align = 8;
    }
    if (os[OS_EH_FRAME_HDR].present) {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_GNU_EH_FRAME;
        p->p_flags = PF_R;
        p->p_offset = os[OS_EH_FRAME_HDR].offset;
        p->p_vaddr = os[OS_EH_FRAME_HDR].vaddr;
        p->p_paddr = os[OS_EH_FRAME_HDR].vaddr;
        p->p_filesz = os[OS_EH_FRAME_HDR].size;
        p->p_memsz = os[OS_EH_FRAME_HDR].size;
        p->p_align = 4;
    }
    if (os[OS_TDATA].present || os[OS_TBSS].present) {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_TLS;
        p->p_flags = PF_R;
        p->p_offset = os[OS_TDATA].present ? os[OS_TDATA].offset : os[OS_TBSS].offset;
        p->p_vaddr = os[OS_TDATA].present ? os[OS_TDATA].vaddr : os[OS_TBSS].vaddr;
        p->p_paddr = p->p_vaddr;
        p->p_filesz = os[OS_TDATA].size;
        p->p_memsz = os[OS_TDATA].size + os[OS_TBSS].size;
        p->p_align = MAX(os[OS_TDATA].align, os[OS_TBSS].align);
    }
    if (l->opt.relro) {
        uint64_t start = l->seg_vaddr[2];
        uint64_t end = l->base_addr + (os[OS_DATA].present ? os[OS_DATA].offset
                        : (os[OS_BSS].present ? os[OS_BSS].offset
                           : l->seg_off[2] + l->seg_filesz[2]));
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_GNU_RELRO;
        p->p_flags = PF_R;
        p->p_offset = start - l->base_addr;
        p->p_vaddr = start;
        p->p_paddr = start;
        p->p_filesz = end > start ? end - start : 0;
        p->p_memsz = p->p_filesz;
        p->p_align = 1;
    }
    {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_GNU_STACK;
        p->p_flags = PF_R | PF_W;
        p->p_align = 16;
    }
    if (np != l->nphdr) die("internal: phdr count mismatch %d vs %d", np, l->nphdr);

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
    eh.e_type = (uint16_t)l->output_type;
    eh.e_machine = EM_X86_64;
    eh.e_version = EV_CURRENT;
    eh.e_entry = l->entry_addr;
    eh.e_phoff = sizeof(Elf64_Ehdr);
    eh.e_shoff = l->shoff;
    eh.e_flags = 0;
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = (uint16_t)l->nphdr;
    eh.e_shentsize = sizeof(Elf64_Shdr);
    eh.e_shnum = (uint16_t)l->shnum;
    eh.e_shstrndx = (uint16_t)os[OS_SHSTRTAB].shndx;

    memcpy(l->outbuf, &eh, sizeof(eh));
    memcpy(l->outbuf + sizeof(eh), ph, (size_t)np * sizeof(Elf64_Phdr));

    /* section headers */
    Elf64_Shdr *sh = (Elf64_Shdr *)(l->outbuf + l->shoff);
    memset(sh, 0, l->shnum * sizeof(Elf64_Shdr));
    for (int id = 0; id < OS_COUNT; id++) {
        OutSection *o = &os[id];
        if (o->shndx <= 0) continue;
        Elf64_Shdr *s = &sh[o->shndx];
        s->sh_name = o->name_off;
        s->sh_type = o->type;
        s->sh_flags = o->flags;
        s->sh_addr = o->vaddr;
        s->sh_offset = o->offset;
        s->sh_size = o->size;
        s->sh_link = o->sh_link;
        s->sh_info = o->sh_info;
        s->sh_addralign = o->align;
        s->sh_entsize = o->entsize;
        if (id == OS_DYNSYM) { s->sh_link = (uint32_t)os[OS_DYNSTR].shndx; s->sh_info = 1; }
        else if (id == OS_HASH || id == OS_GNU_HASH) { s->sh_link = (uint32_t)os[OS_DYNSYM].shndx; }
        else if (id == OS_RELA_DYN || id == OS_RELA_PLT) { s->sh_link = (uint32_t)os[OS_DYNSYM].shndx; }
        else if (id == OS_DYNAMIC) { s->sh_link = (uint32_t)os[OS_DYNSTR].shndx; }
        else if (id == OS_SYMTAB) { s->sh_link = (uint32_t)os[OS_STRTAB].shndx; s->sh_info = 1; }
    }

    int fd = open(l->opt.output, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (fd < 0) die("cannot open %s: %s", l->opt.output, strerror(errno));
    uint8_t *p = l->outbuf;
    size_t left = l->outbuf_size;
    while (left) {
        ssize_t w = write(fd, p, left);
        if (w < 0) { if (errno == EINTR) continue; die("write %s: %s", l->opt.output, strerror(errno)); }
        p += w;
        left -= (size_t)w;
    }
    close(fd);
    return 0;
}

static void register_sym_task(void *arg, size_t idx) {
    sym_register_object(((InputFile **)arg)[idx]);
}

static void expand_response_files(int argc, char **argv, int *out_argc, char ***out_argv) {
    size_t cap = 64, n = 0;
    char **args = xmalloc(cap * sizeof(char *));
    for (int i = 0; i < argc; i++) {
        if (argv[i][0] != '@' || !argv[i][1]) {
            if (n == cap) { cap *= 2; args = xrealloc(args, cap * sizeof(char *)); }
            args[n++] = argv[i];
            continue;
        }
        int fd = open(argv[i] + 1, O_RDONLY | O_CLOEXEC);
        if (fd < 0) die("cannot open response file %s: %s", argv[i] + 1, strerror(errno));
        struct stat st;
        fstat(fd, &st);
        size_t sz = (size_t)st.st_size;
        char *buf = xmalloc(sz + 1);
        ssize_t rd = read(fd, buf, sz);
        close(fd);
        if (rd < 0) rd = 0;
        buf[rd] = 0;
        char *p = buf;
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
            if (!*p) break;
            char *start = p;
            char quote = 0;
            if (*p == '"' || *p == '\'') { quote = *p++; start = p; }
            while (*p && (quote ? *p != quote : !(*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))) p++;
            char saved = *p;
            *p = 0;
            if (n == cap) { cap *= 2; args = xrealloc(args, cap * sizeof(char *)); }
            args[n++] = xstrdup(start);
            *p = saved;
            if (*p) p++;
        }
    }
    *out_argc = (int)n;
    *out_argv = args;
}

static void print_link_map(Link *l, FILE *out) {
    fprintf(out, "Sections:\n");
    for (int id = 0; id < OS_COUNT; id++) {
        OutSection *o = &l->os[id];
        if (!o->present) continue;
        fprintf(out, " %-18s 0x%016llx 0x%08llx 0x%08llx\n", o->name,
                (unsigned long long)o->vaddr, (unsigned long long)o->size,
                (unsigned long long)o->offset);
    }
}

static void print_usage(FILE *out) {
    fprintf(out,
        "Usage: tld [options] file...\n"
        "Options:\n"
        "  -o FILE, --output FILE        Set output filename\n"
        "  -L DIR, --library-path DIR    Add DIR to library search path\n"
        "  -l LIB, --library LIB         Search for library\n"
        "  -shared, --Bshareable         Create a shared library\n"
        "  -pie, --pic-executable        Create a PIE executable\n"
        "  -e SYMBOL, --entry SYMBOL     Set entry point\n"
        "  -h NAME, --soname NAME        Set shared library name\n"
        "  -E, --export-dynamic          Export dynamic symbols\n"
        "  --hash-style=<gnu|sysv|both|none>\n"
        "  --build-id[=STYLE]            Emit .note.gnu.build-id\n"
        "  -z now, -z relro, -z norelro  Dynamic linking flags\n"
        "  -t, --trace                   Trace input files\n"
        "  -M, --print-map, --Map FILE   Print section map\n"
        "  -u SYMBOL, --undefined SYMBOL Force unresolved symbol\n"
        "  --require-defined SYMBOL      Require symbol to be defined\n"
        "  --whole-archive / --no-whole-archive\n"
        "  --version, -V                 Print version\n");
}

static void parse_pending_task(void *arg, size_t idx) {
    PendingList *pl = arg;
    Pending *p = &pl->items[idx];
    if (!p->f || p->f->ehdr) return;
    parse_elf_file(p->f);
    p->kind = p->f->is_obj ? 0 : 2;
}

int main(int argc, char **argv) {
    Link *l = xcalloc(1, sizeof(Link));
    int nw = getenv("TLD_WORKERS") ? atoi(getenv("TLD_WORKERS")) : 3;
    pool_init(nw);
    sym_init(l);
    outsec_init(l);
    l->opt.output = "a.out";
    l->opt.dynamic_linker = "/lib64/ld-linux-x86-64.so.2";
    l->opt.pie = 0;
    l->opt.emit_symtab = 1;
    l->opt.hash_gnu = 1;
    l->opt.hash_sysv = 0;
    l->opt.relro = 1;

    InputSpec *specs = NULL;
    size_t nspecs = 0, capspecs = 0;
    int whole_archive = 0;
    int exp_argc = 0;
    char **exp_argv = NULL;
    expand_response_files(argc, argv, &exp_argc, &exp_argv);
    argc = exp_argc;
    argv = exp_argv;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-o") == 0 && i + 1 < argc) {
            l->opt.output = argv[++i];
        } else if (strcmp(a, "-L") == 0 && i + 1 < argc) {
            l->opt.libdirs = xrealloc(l->opt.libdirs, (l->opt.nlibdirs + 1) * sizeof(char *));
            l->opt.libdirs[l->opt.nlibdirs++] = argv[++i];
        } else if (strncmp(a, "-L", 2) == 0 && a[2]) {
            l->opt.libdirs = xrealloc(l->opt.libdirs, (l->opt.nlibdirs + 1) * sizeof(char *));
            l->opt.libdirs[l->opt.nlibdirs++] = (char *)a + 2;
        } else if (strcmp(a, "-l") == 0 && i + 1 < argc) {
            if (nspecs == capspecs) { capspecs = capspecs ? capspecs * 2 : 32; specs = xrealloc(specs, capspecs * sizeof(InputSpec)); }
            specs[nspecs].kind = 1;
            specs[nspecs].s = argv[++i];
            specs[nspecs].whole = whole_archive;
            nspecs++;
        } else if (strncmp(a, "-l", 2) == 0 && a[2]) {
            if (nspecs == capspecs) { capspecs = capspecs ? capspecs * 2 : 32; specs = xrealloc(specs, capspecs * sizeof(InputSpec)); }
            specs[nspecs].kind = 1;
            specs[nspecs].s = (char *)a + 2;
            specs[nspecs].whole = whole_archive;
            nspecs++;
        } else if (strcmp(a, "-shared") == 0) {
            l->opt.shared = 1;
            l->opt.pie = 1;
        } else if (strcmp(a, "-pie") == 0) {
            l->opt.pie = 1;
        } else if (strcmp(a, "-no-pie") == 0 || strcmp(a, "-nopie") == 0) {
            l->opt.pie = 0;
        } else if (strcmp(a, "-static") == 0) {
            l->opt.static_link = 1;
            l->opt.pie = 0;
        } else if ((strcmp(a, "-e") == 0 || strcmp(a, "--entry") == 0) && i + 1 < argc) {
            l->opt.entry = argv[++i];
        } else if (strcmp(a, "-dynamic-linker") == 0 || strcmp(a, "--dynamic-linker") == 0) {
            if (i + 1 < argc) l->opt.dynamic_linker = argv[++i];
        } else if (strncmp(a, "--dynamic-linker=", 17) == 0) {
            l->opt.dynamic_linker = (char *)a + 17;
        } else if (strncmp(a, "--build-id", 10) == 0) {
            l->opt.build_id = 1;
        } else if (strcmp(a, "--gc-sections") == 0) {
            l->opt.gc_sections = 1;
        } else if (strcmp(a, "--help") == 0) {
            print_usage(stdout);
            return 0;
        } else if (strcmp(a, "--version") == 0 || strcmp(a, "-V") == 0) {
            printf("tld %s (compatible with GNU ld, x86_64-linux)\n", TLD_VERSION);
            return 0;
        } else if ((strcmp(a, "-h") == 0 || strcmp(a, "--soname") == 0 || strcmp(a, "-soname") == 0) && i + 1 < argc) {
            l->opt.soname = argv[++i];
        } else if (strncmp(a, "--soname=", 9) == 0) {
            l->opt.soname = (char *)a + 9;
        } else if (strncmp(a, "-soname=", 8) == 0) {
            l->opt.soname = (char *)a + 8;
        } else if (strcmp(a, "-E") == 0 || strcmp(a, "--export-dynamic") == 0) {
            l->opt.export_dynamic = 1;
        } else if (strcmp(a, "--no-export-dynamic") == 0) {
            l->opt.export_dynamic = 0;
        } else if (strcmp(a, "--export-dynamic-symbol") == 0 && i + 1 < argc) {
            l->export_patterns = xrealloc(l->export_patterns, (l->nexport_patterns + 1) * sizeof(char *));
            l->export_patterns[l->nexport_patterns++] = argv[++i];
        } else if (strncmp(a, "--export-dynamic-symbol=", 24) == 0) {
            l->export_patterns = xrealloc(l->export_patterns, (l->nexport_patterns + 1) * sizeof(char *));
            l->export_patterns[l->nexport_patterns++] = (char *)a + 24;
        } else if (strncmp(a, "--build-id", 10) == 0 && (a[10] == 0 || a[10] == '=')) {
            if (a[10] == '=') {
                const char *v = a + 11;
                if (strcmp(v, "none") == 0) l->opt.build_id = 0;
                else {
                    l->opt.build_id = 1;
                    if (strcmp(v, "md5") == 0) l->opt.build_id_style = 1;
                    else if (strcmp(v, "sha1") == 0) l->opt.build_id_style = 2;
                    else if (strcmp(v, "sha256") == 0) l->opt.build_id_style = 3;
                    else if (strcmp(v, "uuid") == 0) l->opt.build_id_style = 4;
                    else l->opt.build_id_style = 0;
                }
            } else {
                l->opt.build_id = 1;
                l->opt.build_id_style = 0;
            }
        } else if (strcmp(a, "--no-build-id") == 0) {
            l->opt.build_id = 0;
        } else if (strcmp(a, "-t") == 0 || strcmp(a, "--trace") == 0) {
            l->opt.trace = 1;
        } else if (strcmp(a, "-M") == 0 || strcmp(a, "--print-map") == 0) {
            l->opt.print_map = 1;
        } else if (strcmp(a, "--Map") == 0 && i + 1 < argc) {
            l->opt.map_file = argv[++i];
        } else if (strncmp(a, "--Map=", 6) == 0) {
            l->opt.map_file = (char *)a + 6;
        } else if (strcmp(a, "--stats") == 0 || strcmp(a, "--perf") == 0) {
            l->opt.stats = 1;
        } else if ((strcmp(a, "-u") == 0 || strcmp(a, "--undefined") == 0) && i + 1 < argc) {
            l->undefined_syms = xrealloc(l->undefined_syms, (l->nundefined_syms + 1) * sizeof(char *));
            l->undefined_syms[l->nundefined_syms++] = argv[++i];
        } else if (strcmp(a, "--require-defined") == 0 && i + 1 < argc) {
            l->require_defined = xrealloc(l->require_defined, (l->nrequire_defined + 1) * sizeof(char *));
            l->require_defined[l->nrequire_defined++] = argv[++i];
        } else if (strcmp(a, "--whole-archive") == 0) {
            whole_archive = 1;
        } else if (strcmp(a, "--no-whole-archive") == 0) {
            whole_archive = 0;
        } else if (strcmp(a, "-s") == 0 || strcmp(a, "--strip-all") == 0) {
            l->opt.emit_symtab = 1;
        } else if (strcmp(a, "--allow-multiple-definition") == 0) {
            l->opt.allow_multiple_defs = 1;
        } else if (strcmp(a, "-z") == 0 && i + 1 < argc) {
            const char *z = argv[++i];
            if (strcmp(z, "now") == 0) l->opt.now = 1;
            else if (strcmp(z, "relro") == 0) l->opt.relro = 1;
            else if (strcmp(z, "norelro") == 0) l->opt.relro = 0;
            else if (strcmp(z, "lazy") == 0) l->opt.now = 0;
        } else if (strcmp(a, "-m") == 0 && i + 1 < argc) {
            i++;
        } else if (strcmp(a, "-plugin") == 0 && i + 1 < argc) {
            i++;
        } else if (strncmp(a, "-plugin-opt=", 11) == 0) {
            /* ignore */
        } else if (strncmp(a, "--hash-style=", 13) == 0) {
            const char *v = a + 13;
            l->opt.hash_gnu = (strcmp(v, "gnu") == 0 || strcmp(v, "both") == 0);
            l->opt.hash_sysv = (strcmp(v, "sysv") == 0 || strcmp(v, "both") == 0);
        } else if (strcmp(a, "--eh-frame-hdr") == 0 || strcmp(a, "--as-needed") == 0 ||
                   strcmp(a, "--no-as-needed") == 0 || strcmp(a, "-Bstatic") == 0 ||
                   strcmp(a, "-Bdynamic") == 0 ||
                   strcmp(a, "-v") == 0 || strcmp(a, "--verbose") == 0) {
            /* accepted, ignored */
        } else if (strncmp(a, "-", 1) == 0) {
            /* unknown option: ignore to stay compatible with driver invocations */
        } else {
            if (nspecs == capspecs) { capspecs = capspecs ? capspecs * 2 : 32; specs = xrealloc(specs, capspecs * sizeof(InputSpec)); }
            specs[nspecs].kind = 0;
            specs[nspecs].s = (char *)a;
            specs[nspecs].whole = whole_archive;
            nspecs++;
        }
    }

    prof_on = getenv("TLD_PROFILE") != NULL;
    prof_last = now_ms();
    prof_flt_last = minflt_now();
    double prof_start = prof_last;
    PendingList pl = {0};
    MapItem *mapitems = xcalloc(nspecs ? nspecs : 1, sizeof(MapItem));
    for (size_t i = 0; i < nspecs; i++) {
        mapitems[i].whole = specs[i].whole;
        if (specs[i].kind == 0) {
            mapitems[i].path = specs[i].s;
        } else {
            mapitems[i].path = resolve_lib(l, specs[i].s);
        }
    }
    pool_parallel(map_item_task, mapitems, nspecs);
    for (size_t i = 0; i < nspecs; i++) {
        if (!mapitems[i].ok)
            die("cannot open %s: %s", mapitems[i].path, strerror(mapitems[i].err));
        add_mapped_pending(l, &pl, mapitems[i].path, mapitems[i].data, mapitems[i].size, mapitems[i].whole);
    }

    prof_mark("map");
    pool_parallel(parse_pending_task, &pl, pl.n);
    prof_mark("parse");
    size_t total_syms = 0;
    for (size_t i = 0; i < pl.n; i++) {
        if (pl.items[i].f && pl.items[i].f->is_obj) total_syms += pl.items[i].f->nsyms;
    }
    sym_reserve(l, total_syms);

    InputFile **batch = NULL;
    size_t nbatch = 0, capbatch = 0;
    for (size_t i = 0; i < pl.n; i++) {
        Pending *p = &pl.items[i];
        if (p->kind == 0) {
            if (l->opt.trace) fprintf(stderr, "%s\n", p->path);
            ordered_add(l, p->f);
            comdat_dedup(l);
            if (nbatch == capbatch) {
                capbatch = capbatch ? capbatch * 2 : 64;
                batch = xrealloc(batch, capbatch * sizeof(InputFile *));
            }
            batch[nbatch++] = p->f;
        } else {
            if (nbatch) {
                pool_parallel(register_sym_task, batch, nbatch);
                nbatch = 0;
            }
            if (p->kind == 1) process_archive(l, p->ar);
            else { if (l->opt.trace) fprintf(stderr, "%s\n", p->path); add_dso(l, p->f); }
        }
    }
    if (nbatch) {
        pool_parallel(register_sym_task, batch, nbatch);
        nbatch = 0;
    }
    free(batch);

    prof_mark("register");
    sym_finalize(l);
    for (size_t i = 0; i < l->nrequire_defined; i++) {
        Symbol *s = sym_find(l->require_defined[i]);
        if (!s || s->state != 1)
            die("required symbol '%s' is not defined", l->require_defined[i]);
    }
    prof_mark("resolve");
    reloc_prescan(l);
    prof_mark("prescan");

    layout_size_inputs(l);
    l->has_dynamic = (l->ndsos > 0) || l->opt.shared || (l->ndynrels > 0) || (l->nplt > 0);
    if (l->has_dynamic) dyn_prepare(l);
    symtab_prepare(l);
    build_id_prepare(l);
    prof_mark("prepare");

    layout_sections(l);
    prof_mark("layout");
    sym_finalize_addrs(l);
    symtab_finalize(l);
    dyn_finalize(l);
    prof_mark("finalize");
    build_outbuf(l);
    prof_mark("copy");
    reloc_apply(l);
    prof_mark("relocate");
    build_id_finalize(l);
    link_write(l);
    if (l->opt.print_map) print_link_map(l, stdout);
    if (l->opt.map_file) {
        FILE *mf = fopen(l->opt.map_file, "w");
        if (mf) { print_link_map(l, mf); fclose(mf); }
    }
    if (l->opt.stats || prof_on) {
        fprintf(stderr, "tld-stats objects=%zu symbols=%zu sections=%llu size=%llu\n",
                l->nordered, l->nglobal_syms, (unsigned long long)l->shnum,
                (unsigned long long)l->file_size);
    }
    prof_mark("write");
    if (prof_on) fprintf(stderr, "tld-phase total      %8.3f ms\n", now_ms() - prof_start);
    pool_shutdown();

    if (l->opt.verbose) {
        fprintf(stderr, "tld: wrote %s (%llu bytes)\n", l->opt.output,
                (unsigned long long)l->file_size);
    }
    return 0;
}
