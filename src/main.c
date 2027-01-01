#include "tld.h"
#include "script.h"
#include <time.h>
#include <dirent.h>
#include <sys/resource.h>
#include <sys/wait.h>

typedef struct {
    int kind; /* 0=path, 1=lib, 2=start-group, 3=end-group, 4=start-lib, 5=end-lib */
    char *s;
    int whole;
    int as_needed;
    int bstatic;
} InputSpec;

typedef struct PendingGroup PendingGroup;

typedef struct {
    int kind; /* 0=obj, 1=archive, 2=dso, 3=group, 4=lib-group */
    InputFile *f;
    Archive *ar;
    char *path;
    int as_needed;
    PendingGroup *grp;
} Pending;

typedef struct {
    Pending *items;
    size_t n, cap;
} PendingList;

struct PendingGroup {
    Pending *items;
    size_t n, cap;
};

static void gather_group_files(PendingGroup *g, Pending ***arr, size_t *n,
                               size_t *cap) {
    for (size_t i = 0; i < g->n; i++) {
        Pending *p = &g->items[i];
        if (p->kind == 0 && p->f) {
            if (*n == *cap) {
                *cap = *cap ? *cap * 2 : 64;
                *arr = xrealloc(*arr, *cap * sizeof(**arr));
            }
            (*arr)[(*n)++] = p;
        } else if (p->grp) {
            gather_group_files(p->grp, arr, n, cap);
        }
    }
}

static void parse_group_task(void *arg, size_t idx) {
    Pending *p = ((Pending **)arg)[idx];
    if (!p->f || p->f->ehdr) return;
    parse_elf_file(p->f);
    if (p->f->is_dso) p->kind = 2;
}

static void count_group_syms(PendingGroup *g, size_t *ts, size_t *tg) {
    for (size_t i = 0; i < g->n; i++) {
        Pending *p = &g->items[i];
        if (p->kind == 0 && p->f && p->f->is_obj) {
            *ts += p->f->nsyms;
            *tg += p->f->nglobal_entries;
        } else if (p->grp) count_group_syms(p->grp, ts, tg);
    }
}

static void gather_groups_pending(Pending *p, PendingGroup ***arr, int **libs,
                                  size_t *n, size_t *cap) {
    if (p->grp) {
        if (*n == *cap) {
            *cap = *cap ? *cap * 2 : 16;
            *arr = xrealloc(*arr, *cap * sizeof(PendingGroup *));
            *libs = xrealloc(*libs, *cap * sizeof(int));
        }
        (*arr)[(*n)] = p->grp;
        (*libs)[(*n)] = p->kind == 4;
        (*n)++;
        for (size_t i = 0; i < p->grp->n; i++)
            if (p->grp->items[i].grp)
                gather_groups_pending(&p->grp->items[i], arr, libs, n, cap);
    }
}

static void gather_archives_pending(Pending *p, Archive ***arr, size_t *n, size_t *cap) {
    if (p->kind == 1 && p->ar) {
        if (*n == *cap) {
            *cap = *cap ? *cap * 2 : 32;
            *arr = xrealloc(*arr, *cap * sizeof(Archive *));
        }
        (*arr)[(*n)++] = p->ar;
    } else if (p->grp) {
        for (size_t i = 0; i < p->grp->n; i++)
            gather_archives_pending(&p->grp->items[i], arr, n, cap);
    }
}

static PendingGroup *pg_new(void) {
    return xcalloc(1, sizeof(PendingGroup));
}

static void pg_add(PendingGroup *g, Pending p) {
    if (g->n == g->cap) {
        g->cap = g->cap ? g->cap * 2 : 8;
        g->items = xrealloc(g->items, g->cap * sizeof(Pending));
    }
    g->items[g->n++] = p;
}

static void pl_add(PendingList *pl, Pending p) {
    if (pl->n == pl->cap) {
        pl->cap = pl->cap ? pl->cap * 2 : 32;
        pl->items = xrealloc(pl->items, pl->cap * sizeof(Pending));
    }
    pl->items[pl->n++] = p;
}

static double prof_last;
static double prof_start;
static long prof_flt_last;
static long prof_flt_start;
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
static void prof_init(void) {
    const char *v = getenv("TLD_PROFILE");
    prof_on = v && *v && strcmp(v, "0") != 0;
    if (!prof_on) return;
    prof_start = prof_last = now_ms();
    prof_flt_start = prof_flt_last = minflt_now();
}
static long rss_now_kib(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[256];
    long kb = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) { kb = strtol(line + 6, NULL, 10); break; }
    }
    fclose(f);
    return kb;
}
static void prof_mark(const char *name) {
    if (!prof_on) return;
    double t = now_ms();
    long f = minflt_now();
    fprintf(stderr, "tld-phase %-10s %8.3f ms  flt %ld  rss %ld kib\n", name, t - prof_last, f - prof_flt_last, rss_now_kib());
    prof_last = t;
    prof_flt_last = f;
}
static void prof_committed(void) {
    if (!prof_on) return;
    fprintf(stderr, "tld-phase %-10s %8.3f ms  flt %ld\n", "committed",
            prof_last - prof_start, prof_flt_last - prof_flt_start);
}


static char *path_join(const char *dir, const char *file) {
    if (file[0] == '/') return xstrdup(file);
    size_t n = strlen(dir) + 1 + strlen(file) + 1;
    char *p = xmalloc(n);
    snprintf(p, n, "%s/%s", dir, file);
    return p;
}

static char *path_dironly(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash) return xstrdup(".");
    if (slash == path) return xstrdup("/");
    return xstrndup(path, (size_t)(slash - path));
}

static char *sysroot_prefix(Link *l, const char *path) {
    if (!l->opt.sysroot || !path || path[0] != '/') return NULL;
    size_t n = strlen(l->opt.sysroot) + strlen(path) + 1;
    char *p = xmalloc(n);
    snprintf(p, n, "%s%s", l->opt.sysroot, path);
    if (access(p, R_OK) != 0) { free(p); return NULL; }
    return p;
}


/* One directory of the library search path with its names read once.  A link
   line names hundreds of libraries against hundreds of -L directories, so the
   search used to spend a stat per candidate per directory. */
typedef struct {
    char *path;
    char *blob;      /* entry names, each NUL terminated */
    uint32_t *slots; /* 1-based offset into blob, 0 empty */
    uint64_t *hashes;
    size_t nslots;
    int loaded;
    int no_index;    /* the directory could not be listed: check candidates directly */
} LibDir;

static LibDir *lib_dirs;
static size_t nlib_dirs;

static void lib_dir_load(LibDir *d) {
    d->loaded = 1;
    DIR *dp = opendir(d->path);
    if (!dp) {
        d->no_index = 1;
        return;
    }
    char *blob = NULL;
    size_t len = 0, cap = 0, nent = 0;
    for (;;) {
        errno = 0;
        struct dirent *de = readdir(dp);
        if (!de) {
            if (errno) d->no_index = 1;
            break;
        }
        const char *nm = de->d_name;
        if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0'))) continue;
        size_t l = strlen(nm) + 1;
        if (len + l > cap) {
            cap = cap ? cap * 2 : 8192;
            while (cap < len + l) cap *= 2;
            blob = xrealloc(blob, cap);
        }
        memcpy(blob + len, nm, l);
        len += l;
        nent++;
    }
    closedir(dp);
    d->blob = blob;
    if (!nent) return;
    size_t ns = 16;
    while (ns < nent * 2) ns <<= 1;
    d->nslots = ns;
    d->slots = xcalloc(ns, sizeof(uint32_t));
    d->hashes = xcalloc(ns, sizeof(uint64_t));
    for (size_t off = 0; off < len;) {
        const char *nm = blob + off;
        size_t l = strlen(nm);
        uint64_t h = hash_bytes(nm, l);
        size_t j = (size_t)h & (ns - 1);
        while (d->slots[j]) j = (j + 1) & (ns - 1);
        d->slots[j] = (uint32_t)(off + 1);
        d->hashes[j] = h;
        off += l + 1;
    }
}

static int lib_dir_has(LibDir *d, const char *name) {
    if (!d->loaded) lib_dir_load(d);
    if (d->no_index) return 1;
    /* a candidate with a path separator is not a bare directory entry */
    if (strchr(name, '/')) return 1;
    if (!d->slots) return 0;
    uint64_t h = hash_bytes(name, strlen(name));
    size_t mask = d->nslots - 1;
    for (size_t j = (size_t)h & mask; d->slots[j]; j = (j + 1) & mask)
        if (d->hashes[j] == h && strcmp(d->blob + (d->slots[j] - 1), name) == 0) return 1;
    return 0;
}

static void lib_dir_add(size_t *cap, char *path) {
    if (nlib_dirs == *cap) {
        *cap = *cap ? *cap * 2 : 16;
        lib_dirs = xrealloc(lib_dirs, *cap * sizeof(LibDir));
    }
    memset(&lib_dirs[nlib_dirs], 0, sizeof(LibDir));
    lib_dirs[nlib_dirs++].path = path;
}

static void lib_dirs_build(Link *l) {
    if (lib_dirs) return;
    size_t cap = 0;
    for (size_t i = 0; i < l->opt.nlibdirs; i++) {
        char *sr = sysroot_prefix(l, l->opt.libdirs[i]);
        lib_dir_add(&cap, sr ? sr : xstrdup(l->opt.libdirs[i]));
    }
    const char *env = getenv("LIBRARY_PATH");
    if (env && *env) {
        char *copy = xstrdup(env);
        char *save = NULL;
        for (char *tok = strtok_r(copy, ":", &save); tok; tok = strtok_r(NULL, ":", &save)) {
            if (!*tok) continue;
            lib_dir_add(&cap, tok);
        }
    }
    static char *defdirs[] = { "/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu", "/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/local/lib" };
    for (size_t i = 0; i < ARRAY_SIZE(defdirs); i++) {
        char *sr = sysroot_prefix(l, defdirs[i]);
        lib_dir_add(&cap, sr ? sr : (char *)defdirs[i]);
    }
}

static char *resolve_lib(Link *l, const char *spec, int bstatic) {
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
    } else if (l->opt.static_link || bstatic) {
        snprintf(c2, sizeof(c2), "%s.a", libname);
        cands[nc++] = c2;
    } else {
        snprintf(c1, sizeof(c1), "%s.so", libname);
        snprintf(c2, sizeof(c2), "%s.a", libname);
        snprintf(c3, sizeof(c3), "%s.so.0", libname);
        cands[nc++] = c1;
        cands[nc++] = c2;
    }
    lib_dirs_build(l);
    for (size_t d = 0; d < nlib_dirs; d++) {
        for (int c = 0; c < nc; c++) {
            if (!lib_dir_has(&lib_dirs[d], cands[c])) continue;
            char *p = path_join(lib_dirs[d].path, cands[c]);
            if (access(p, R_OK) == 0) return p;
            free(p);
        }
    }
    die("cannot find library %s", spec);
}

static void add_path_pending(Link *l, PendingList *pl, const char *path, int as_needed, const char *basedir);

static char *find_in_libdirs(Link *l, const char *name) {
    char **dirs = NULL;
    size_t ndirs = 0, capdirs = 0;
    for (size_t i = 0; i < l->opt.nlibdirs; i++) {
        char *sr = sysroot_prefix(l, l->opt.libdirs[i]);
        if (ndirs == capdirs) { capdirs = capdirs ? capdirs * 2 : 16; dirs = xrealloc(dirs, capdirs * sizeof(char *)); }
        dirs[ndirs++] = sr ? sr : l->opt.libdirs[i];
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
    static char *defdirs[] = { "/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu", "/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/local/lib" };
    for (size_t i = 0; i < ARRAY_SIZE(defdirs); i++) {
        if (ndirs == capdirs) { capdirs = capdirs ? capdirs * 2 : 16; dirs = xrealloc(dirs, capdirs * sizeof(char *)); }
        dirs[ndirs++] = defdirs[i];
    }
    char *found = NULL;
    for (size_t d = 0; d < ndirs && !found; d++) {
        char *p = path_join(dirs[d], name);
        if (access(p, R_OK) == 0) found = p;
        else free(p);
    }
    free(dirs);
    return found;
}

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
    int is_lto;
    int is_mmap;
    int map_shared;
    uint64_t map_dev;
    uint64_t map_ino;
    int64_t map_mtime_ns;
} MapItem;

static dev_t map_output_dev;
static ino_t map_output_ino;
static int map_output_stat_ok;

typedef struct {
    const char *path;
    size_t idx;
} MapPathIdx;

static int cmp_map_path(const void *a, const void *b) {
    const MapPathIdx *x = a, *y = b;
    if (!x->path) return y->path ? 1 : 0;
    if (!y->path) return -1;
    return strcmp(x->path, y->path);
}

static void map_item_task(void *arg, size_t idx) {
    MapItem *it = &((MapItem *)arg)[idx];
    if (!it->path) { it->ok = 1; return; }
    int fd = open(it->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { it->ok = 0; it->err = errno; return; }
    struct stat st;
    if (fstat(fd, &st) < 0) { it->err = errno; close(fd); it->ok = 0; return; }
    size_t sz = (size_t)st.st_size;
    int same_as_output = map_output_stat_ok && st.st_dev == map_output_dev &&
                         st.st_ino == map_output_ino;
    if (sz && !same_as_output) {
        void *m = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        if (m != MAP_FAILED) {
            close(fd);
            it->data = m;
            it->size = sz;
            it->is_lto = lto_is_lto_data(m, sz);
            it->is_mmap = 1;
            it->map_dev = (uint64_t)st.st_dev;
            it->map_ino = (uint64_t)st.st_ino;
            it->map_mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000 +
                               (int64_t)st.st_mtim.tv_nsec;
            it->ok = 1;
            return;
        }
    }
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
    it->is_lto = lto_is_lto_data(buf, sz);
    it->ok = 1;
}

static void pending_add_any(PendingList *pl, PendingGroup *grp, Pending p) {
    if (grp) pg_add(grp, p);
    else pl_add(pl, p);
}

/* An archive's symbol index or an object's InputFile, built off the pending
   list so the per-file work can run across the pool; the list itself is
   filled in input order afterwards. */
typedef struct {
    int kind;                 /* 1 = archive, 2 = object, 0 = serial path */
    Archive *ar;
    InputFile *f;
    char *path;
} PendingPrep;

typedef struct {
    MapItem *mi;
    LtoItem *litems;
    PendingPrep *res;
} PendingPrepCtx;

static void pending_prep_item(PendingPrep *r, const char *path, uint8_t *data,
                              size_t size, int whole, MapItem *ident) {
    r->path = arena_strdup(path);
    if (archive_magic(data, size)) {
        r->kind = 1;
        r->ar = archive_load_data(path, data, size, whole);
    } else if (size >= 4 && memcmp(data, ELFMAG, 4) == 0) {
        InputFile *f = arena_calloc(1, sizeof(InputFile));
        f->path = arena_strdup(path);
        f->data = data;
        f->size = size;
        if (ident && ident->is_mmap) {
            f->data_mmap = 1;
            f->map_dev = ident->map_dev;
            f->map_ino = ident->map_ino;
            f->map_mtime_ns = ident->map_mtime_ns;
            f->map_shared = ident->map_shared;
        }
        r->kind = 2;
        r->f = f;
    }
}

static void pending_prep_task(void *arg, size_t idx) {
    PendingPrepCtx *c = arg;
    if (c->litems[idx].drop || c->litems[idx].replacement) return;
    MapItem *mi = &c->mi[idx];
    if (!mi->path) return;
    pending_prep_item(&c->res[idx], mi->path, mi->data, mi->size, mi->whole, mi);
}

static void add_mapped_pending(Link *l, PendingList *pl, PendingGroup *grp, const char *path,
                               uint8_t *data, size_t size, int whole, int as_needed,
                               MapItem *ident) {
    PendingPrep r = {0};
    pending_prep_item(&r, path, data, size, whole, ident);
    if (r.kind) {
        Pending p = { .kind = r.kind == 1 ? 1 : 0, .ar = r.ar, .f = r.f,
                      .path = r.path, .as_needed = as_needed };
        pending_add_any(pl, grp, p);
    } else {
        PendingList sub = {0};
        char *sdir = path_dironly(path);
        parse_script_text(l, &sub, (const char *)data, size, sdir, 0);
        free(sdir);
        for (size_t i = 0; i < sub.n; i++) pending_add_any(pl, grp, sub.items[i]);
    }
}

static void add_path_pending(Link *l, PendingList *pl, const char *path, int as_needed, const char *basedir) {
    char *full = NULL;
    if (path[0] != '/' && basedir) {
        full = path_join(basedir, path);
        if (access(full, R_OK) == 0) path = full;
        else { free(full); full = NULL; }
    }
    if (path[0] == '/' && !full) {
        char *sr = sysroot_prefix(l, path);
        if (sr) { full = sr; path = sr; }
    }
    uint8_t *data = NULL;
    size_t size = 0;
    if (map_raw(path, &data, &size) < 0) {
        if (as_needed) { free(full); return; }
        die("cannot open %s: %s", path, strerror(errno));
    }
    if (archive_magic(data, size)) {
        Archive *ar = archive_load_data(path, data, size, 0);
        Pending p = { .kind = 1, .ar = ar, .path = arena_strdup(path) };
        pl_add(pl, p);
    } else if (size >= 4 && memcmp(data, ELFMAG, 4) == 0) {
        InputFile *f = arena_calloc(1, sizeof(InputFile));
        f->path = arena_strdup(path);
        f->data = data;
        f->size = size;
        Pending p = { .kind = 0, .f = f, .path = arena_strdup(path), .as_needed = as_needed };
        pl_add(pl, p);
    } else {
        char *sdir = path_dironly(path);
        parse_script_text(l, pl, (const char *)data, size, sdir, as_needed);
        free(sdir);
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
            char *p = resolve_lib(l, w + 2, 0);
            add_path_pending(l, pl, p, as_needed, basedir);
            free(p);
            continue;
        }
        if (w[0] == '-') continue;
        if (w[0] != '/' && !strchr(w, '/')) {
            char *found = NULL;
            if (basedir && *basedir && strcmp(basedir, ".") != 0) {
                char *rel = path_join(basedir, w);
                if (access(rel, R_OK) == 0) found = rel;
                else free(rel);
            }
            if (!found) found = find_in_libdirs(l, w);
            if (found) {
                add_path_pending(l, pl, found, as_needed, basedir);
                free(found);
                continue;
            }
        }
        add_path_pending(l, pl, w, as_needed, basedir);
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
    f->sym_rank = (uint32_t)l->nordered;
    f->ord = (int)l->nordered;
    l->ordered[l->nordered++] = f;
    f->loaded = 1;
}

static void add_dso(Link *l, InputFile *f) {
    for (size_t i = 0; i < l->ndsos; i++) {
        InputFile *g = l->dsos[i];
        int same;
        if (f->soname && g->soname) same = strcmp(f->soname, g->soname) == 0;
        else if (!f->soname && !g->soname) same = strcmp(f->path, g->path) == 0;
        else same = 0;
        if (same) {
            if (!f->as_needed) g->as_needed = 0;
            return;
        }
    }
    l->dsos = xrealloc(l->dsos, (l->ndsos + 1) * sizeof(InputFile *));
    f->lib_idx = (int)l->ndsos;
    l->dsos[l->ndsos++] = f;
}

static void register_sym_task(void *arg, size_t idx);
static void flush_registered(Link *l, InputFile **batch, size_t n);

typedef struct {
    const char *name;
    uint32_t len;
    uint64_t hash;
    int32_t state;
    int32_t strong;
} ShadowEnt;

typedef struct {
    ShadowEnt *ents;
    uint32_t *slots;
    size_t n, nslots, cap;
    /* Indexes of entries that are or became demanding (a strong undefined
       reference or a common definition). An entry can become demanding
       without being appended: a later object may strengthen a weak
       reference already recorded, so demands are tracked here rather than
       inferred from the append cursor. */
    uint32_t *dem;
    size_t ndem, capdem;
} ShadowTable;

static void shadow_demand_add(ShadowTable *t, ShadowEnt *e) {
    if (t->ndem == t->capdem) {
        t->capdem = t->capdem ? t->capdem * 2 : 256;
        t->dem = xrealloc(t->dem, t->capdem * sizeof(uint32_t));
    }
    t->dem[t->ndem++] = (uint32_t)(e - t->ents);
}

static void shadow_reset(ShadowTable *t) {
    if (t->slots) memset(t->slots, 0, t->nslots * sizeof(uint32_t));
    t->n = 0;
    t->ndem = 0;
}

static void shadow_init(ShadowTable *t) {
    t->nslots = 4096;
    t->slots = xcalloc(t->nslots, sizeof(uint32_t));
    t->ents = NULL;
    t->n = 0;
    t->cap = 0;
    t->dem = NULL;
    t->ndem = 0;
    t->capdem = 0;
}

static void shadow_free(ShadowTable *t) {
    free(t->slots);
    free(t->ents);
    free(t->dem);
    t->slots = NULL;
    t->ents = NULL;
    t->dem = NULL;
    t->n = t->nslots = t->cap = 0;
    t->ndem = t->capdem = 0;
}

static ShadowEnt *shadow_lookup(ShadowTable *t, const char *name, uint32_t len, uint64_t h) {
    if (!t->nslots) return NULL;
    size_t j = h & (t->nslots - 1);
    while (t->slots[j]) {
        ShadowEnt *e = &t->ents[t->slots[j] - 1];
        if (e->hash == h && e->len == len && memcmp(e->name, name, len) == 0)
            return e;
        j = (j + 1) & (t->nslots - 1);
    }
    return NULL;
}

static void shadow_grow(ShadowTable *t) {
    size_t ns = t->nslots ? t->nslots * 2 : 4096;
    uint32_t *sl = xcalloc(ns, sizeof(uint32_t));
    for (size_t i = 0; i < t->n; i++) {
        ShadowEnt *e = &t->ents[i];
        size_t j = e->hash & (ns - 1);
        while (sl[j]) j = (j + 1) & (ns - 1);
        sl[j] = (uint32_t)(i + 1);
    }
    free(t->slots);
    t->slots = sl;
    t->nslots = ns;
}

/* Record a name the caller already found absent from the table. */
static ShadowEnt *shadow_put_new(ShadowTable *t, const char *name, uint32_t len, uint64_t h) {
    if (!t->nslots) shadow_init(t);
    if ((t->n + 1) * 4 >= t->nslots * 3) shadow_grow(t);
    if (t->n == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 256;
        t->ents = xrealloc(t->ents, t->cap * sizeof(ShadowEnt));
    }
    ShadowEnt *ne = &t->ents[t->n];
    ne->name = name; ne->len = len; ne->hash = h;
    ne->state = 0; ne->strong = 0;
    size_t j = h & (t->nslots - 1);
    while (t->slots[j]) j = (j + 1) & (t->nslots - 1);
    t->slots[j] = (uint32_t)(t->n + 1);
    t->n++;
    return ne;
}

/* Find a name's entry, probing once and inserting a blank one when it is not
   there.  *added says which happened. */
static ShadowEnt *shadow_find_or_add(ShadowTable *t, const char *name, uint32_t len,
                                     uint64_t h, int *added) {
    if (!t->nslots) shadow_init(t);
    for (;;) {
        size_t j = h & (t->nslots - 1);
        while (t->slots[j]) {
            ShadowEnt *e = &t->ents[t->slots[j] - 1];
            if (e->hash == h && e->len == len && memcmp(e->name, name, len) == 0) {
                *added = 0;
                return e;
            }
            j = (j + 1) & (t->nslots - 1);
        }
        if ((t->n + 1) * 4 >= t->nslots * 3) {
            shadow_grow(t);
            continue;
        }
        if (t->n == t->cap) {
            t->cap = t->cap ? t->cap * 2 : 256;
            t->ents = xrealloc(t->ents, t->cap * sizeof(ShadowEnt));
        }
        ShadowEnt *ne = &t->ents[t->n];
        ne->name = name; ne->len = len; ne->hash = h;
        ne->state = 0; ne->strong = 0;
        t->slots[j] = (uint32_t)(t->n + 1);
        t->n++;
        *added = 1;
        return ne;
    }
}

static int object_needed_shadow(InputFile *mf, ShadowTable *sh) {
    if (!mf->syms) return 0;
    for (size_t i = 1; i < mf->nsyms; i++) {
        Elf64_Sym *es = &mf->syms[i];
        if (es->st_name == 0) continue;
        uint8_t bind = ELF64_ST_BIND(es->st_info);
        if (bind == STB_LOCAL) continue;
        uint32_t shndx = input_sym_shndx(mf, es);
        if (shndx == SHN_UNDEF) continue;
        const char *name = mf->strtab + es->st_name;
        size_t len;
        uint64_t h;
        if (mf->sym_lens && mf->sym_lens[i]) {
            len = (size_t)mf->sym_lens[i] - 1;
            h = mf->sym_hashes[i];
        } else {
            len = strlen(name);
            h = hash_bytes(name, len);
        }
        ShadowEnt *e = shadow_lookup(sh, name, (uint32_t)len, h);
        if (e) {
            if (e->state == 1) continue;
            if (e->state == 3) {
                if (shndx != SHN_COMMON && bind != STB_WEAK) return 1;
                continue;
            }
            if (e->strong) return 1;
            continue;
        }
        Symbol *s = sym_find_hashed(name, len, h);
        if (!s) continue;
        if (s->state == 0) {
            if (s->binding == STB_WEAK) continue;
            return 1;
        }
        if (s->state == 3) {
            if (shndx != SHN_COMMON && bind != STB_WEAK) return 1;
        }
    }
    return 0;
}

static const char *shadow_undef_name(Link *l, const char *name) {
    if (!l || !l->nwrap_syms) return name;
    for (size_t i = 0; i < l->nwrap_syms; i++) {
        if (strcmp(name, l->wrap_syms[i]) == 0)
            return l->wrap_names[i];
    }
    if (strncmp(name, "__real_", 7) == 0) {
        const char *base = name + 7;
        for (size_t i = 0; i < l->nwrap_syms; i++) {
            if (strcmp(base, l->wrap_syms[i]) == 0)
                return base;
        }
    }
    return name;
}

static void object_shadow_add(Link *l, InputFile *mf, ShadowTable *sh) {
    if (!mf->syms) return;
    for (size_t i = 1; i < mf->nsyms; i++) {
        Elf64_Sym *es = &mf->syms[i];
        if (es->st_name == 0) continue;
        uint8_t bind = ELF64_ST_BIND(es->st_info);
        if (bind == STB_LOCAL) continue;
        const char *name = mf->strtab + es->st_name;
        if (!name[0]) continue;
        uint32_t shndx = input_sym_shndx(mf, es);
        if (shndx == SHN_UNDEF) {
            const char *orig = name;
            name = shadow_undef_name(l, name);
            size_t len;
            uint64_t h;
            if (name == orig && mf->sym_lens && mf->sym_lens[i]) {
                len = (size_t)mf->sym_lens[i] - 1;
                h = mf->sym_hashes[i];
            } else {
                len = strlen(name);
                h = hash_bytes(name, len);
            }
            ShadowEnt *e = shadow_lookup(sh, name, (uint32_t)len, h);
            if (e) {
                if (e->state == 0 && bind == STB_GLOBAL && !e->strong) {
                    e->strong = 1;
                    shadow_demand_add(sh, e);
                }
                continue;
            }
            Symbol *s = sym_find_hashed(name, len, h);
            if (s && s->state != 0) continue;
            e = shadow_put_new(sh, name, (uint32_t)len, h);
            e->state = 0;
            e->strong = (bind == STB_GLOBAL) ||
                        (s && s->binding != STB_WEAK);
            if (e->strong) shadow_demand_add(sh, e);
            continue;
        }
        if (shndx < (uint32_t)mf->nisec) {
            InputSection *is = &mf->isecs[shndx];
            if (is->discarded || is->outsec < 0) continue;
        }
        size_t len;
        uint64_t h;
        if (mf->sym_lens && mf->sym_lens[i]) {
            len = (size_t)mf->sym_lens[i] - 1;
            h = mf->sym_hashes[i];
        } else {
            len = strlen(name);
            h = hash_bytes(name, len);
        }
        int common = (shndx == SHN_COMMON);
        int added;
        /* A plain definition is recorded as defined whether or not the global
           table already carries it, which is all a later demand reads from
           the entry, so the lookup that used to precede it is gone.  A common
           one still asks: a strong definition the table already holds wins
           over it and needs no demand. */
        ShadowEnt *e = shadow_find_or_add(sh, name, (uint32_t)len, h, &added);
        if (added) {
            if (!common) {
                e->state = 1;
                continue;
            }
            Symbol *s = sym_find_hashed(name, len, h);
            if (s && s->state == 1) {
                e->state = 1;
                continue;
            }
            e->state = 3;
            shadow_demand_add(sh, e);
            continue;
        }
        if (e->state == 1) continue;
        if (common) {
            if (e->state != 3) {
                e->state = 3;
                shadow_demand_add(sh, e);
            }
            continue;
        }
        e->state = 1;
    }
}

static int archive_member_by_off(Archive *ar, uint64_t hdr_off) {
    int lo = 0, hi = ar->nmembers - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (ar->members[mid].hdr_off == hdr_off) return mid;
        if (ar->members[mid].hdr_off < hdr_off) lo = mid + 1;
        else hi = mid - 1;
    }
    return -1;
}

static void archive_member_ready(Archive *ar, ArchiveMember *m) {
    if (archive_member_map(ar, m) < 0)
        die("%s: cannot open thin archive member %s: %s", ar->path, m->name, strerror(errno));
}

/* True when the file backing a member is the output file, which is truncated
   before sections are copied, so the member bytes must not alias it. */
static int archive_member_aliases_output(Archive *ar, ArchiveMember *m) {
    if (!map_output_stat_ok) return 0;
    char *tmp = NULL;
    const char *path = ar->path;
    if (ar->thin) {
        tmp = thin_member_path(ar->path, m->name);
        path = tmp;
    } else if (ar->out_checked) {
        return ar->out_is_output;
    }
    struct stat st;
    int same = stat(path, &st) == 0 && st.st_dev == map_output_dev &&
               st.st_ino == map_output_ino;
    free(tmp);
    if (!ar->thin) {
        ar->out_checked = 1;
        ar->out_is_output = same;
    }
    return same;
}

/* Resolve a member to its parsed ELF object once and cache it on the member.
   Non-thin member bytes stay in the mapped archive (no copy), including
   members that start at an unaligned offset on a host that tolerates
   unaligned ELF struct loads; big-endian inputs and members whose backing
   file is the output are copied. */
#if defined(__x86_64__) || defined(__aarch64__)
#define HOST_UNALIGNED_OK 1
#else
#define HOST_UNALIGNED_OK 0
#endif

static InputFile *archive_member_build(Archive *ar, ArchiveMember *m) {
    archive_member_ready(ar, m);
    if (m->size < 4 || memcmp(m->data, ELFMAG, 4) != 0) return NULL;
    int be = m->size >= EI_NIDENT && m->data[EI_DATA] == ELFDATA2MSB;
    int misaligned = ((uintptr_t)m->data & 7) != 0;
    InputFile *f = xcalloc(1, sizeof(InputFile));
    f->path = xstrdup(m->name);
    if (be || (misaligned && !HOST_UNALIGNED_OK) || archive_member_aliases_output(ar, m)) {
        f->data = xmalloc(m->size);
        memcpy(f->data, m->data, m->size);
    } else {
        f->data = m->data;
        if (ar->thin && m->map_stat_ok) {
            f->map_path = thin_member_path(ar->path, m->name);
            f->data_mmap = 1;
            f->map_dev = m->map_dev;
            f->map_ino = m->map_ino;
            f->map_mtime_ns = m->map_mtime_ns;
        }
    }
    f->size = m->size;
    f->is_archive_member = 1;
    f->archive_path = ar->path;
    parse_elf_file(f);
    if (!f->is_obj) return NULL;
    return f;
}

static InputFile *archive_member_file(Archive *ar, ArchiveMember *m) {
    if (m->parsed) {
        if (m->parse_err) die("%s", m->parse_err);
        return m->file;
    }
    m->parsed = 1;
    m->file = archive_member_build(ar, m);
    return m->file;
}

/* Whole-archive members are all linked, so their ELF parse does not depend on
   symbol resolution and runs in the parallel parse phase instead of serially
   at the archive's position in the link order. */
typedef struct {
    Archive *ar;
    ArchiveMember *m;
} WholeMember;

static void preparse_member_task(void *arg, size_t idx) {
    WholeMember *wm = &((WholeMember *)arg)[idx];
    ArchiveMember *m = wm->m;
    if (m->parsed) return;
    /* A candidate found by the archive prepass may never be selected (a
       duplicate definition, or a thin archive whose member file is gone), so
       a failure here is kept until the serial scan actually takes the member. */
    jmp_buf jb;
    jmp_buf *prev = tld_die_jmp;
    tld_die_jmp = &jb;
    if (setjmp(jb) == 0) {
        m->parsed = 1;
        m->file = archive_member_build(wm->ar, m);
        tld_die_jmp = prev;
        return;
    }
    tld_die_jmp = prev;
    m->parsed = 1;
    m->parse_err = xstrdup(tld_die_msg);
}

static void gather_whole_members(PendingGroup *g, WholeMember **arr, size_t *n,
                                 size_t *cap) {
    for (size_t i = 0; i < g->n; i++) {
        Pending *p = &g->items[i];
        if (p->grp) {
            gather_whole_members(p->grp, arr, n, cap);
            continue;
        }
        if (p->kind != 1 || !p->ar || !p->ar->whole) continue;
        Archive *ar = p->ar;
        if (!ar->thin)
            archive_member_aliases_output(ar, ar->nmembers > 0 ? &ar->members[0] : NULL);
        for (int j = 0; j < ar->nmembers; j++) {
            if (*n == *cap) {
                *cap = *cap ? *cap * 2 : 64;
                *arr = xrealloc(*arr, *cap * sizeof(WholeMember));
            }
            (*arr)[(*n)++] = (WholeMember){ .ar = ar, .m = &ar->members[j] };
        }
    }
}

/* Archives without a symbol index are scanned member by member, so every
   member is parsed on the first pass whether or not it ends up pulled. Parse
   them in the parallel pool up front instead of serially inside the scan. */
static void preparse_indexless_archive(Archive *ar) {
    if (ar->whole || (ar->nsyms && ar->sym_names) || !ar->nmembers) return;
    WholeMember *arr = xmalloc((size_t)ar->nmembers * sizeof(WholeMember));
    size_t n = 0;
    for (int j = 0; j < ar->nmembers; j++) {
        ArchiveMember *m = &ar->members[j];
        if (m->parsed) continue;
        arr[n++] = (WholeMember){ .ar = ar, .m = m };
    }
    if (!ar->thin)
        archive_member_aliases_output(ar, ar->nmembers > 0 ? &ar->members[0] : NULL);
    if (n <= 8) {
        for (size_t k = 0; k < n; k++) preparse_member_task(arr, k);
    } else if (n) {
        pool_parallel(preparse_member_task, arr, n);
    }
    free(arr);
}

static void gather_indexless(PendingGroup *g, WholeMember **arr, size_t *n, size_t *cap) {
    for (size_t i = 0; i < g->n; i++) {
        Pending *p = &g->items[i];
        if (p->grp) { gather_indexless(p->grp, arr, n, cap); continue; }
        if (p->kind != 1 || !p->ar) continue;
        Archive *ar = p->ar;
        if (ar->whole || (ar->nsyms && ar->sym_names) || !ar->nmembers) continue;
        if (!ar->thin)
            archive_member_aliases_output(ar, &ar->members[0]);
        for (int j = 0; j < ar->nmembers; j++) {
            ArchiveMember *m = &ar->members[j];
            if (m->parsed) continue;
            if (*n == *cap) {
                *cap = *cap ? *cap * 2 : 64;
                *arr = xrealloc(*arr, *cap * sizeof(WholeMember));
            }
            (*arr)[(*n)++] = (WholeMember){ .ar = ar, .m = m };
        }
    }
}

static void preparse_group_indexless(PendingGroup *g) {
    WholeMember *arr = NULL;
    size_t n = 0, cap = 0;
    gather_indexless(g, &arr, &n, &cap);
    if (n <= 8) {
        for (size_t k = 0; k < n; k++) preparse_member_task(arr, k);
    } else if (n) {
        pool_parallel(preparse_member_task, arr, n);
    }
    free(arr);
}

static void preparse_whole_archives(PendingList *pl) {
    WholeMember *arr = NULL;
    size_t n = 0, cap = 0;
    for (size_t i = 0; i < pl->n; i++) {
        Pending *p = &pl->items[i];
        if (p->grp) {
            gather_whole_members(p->grp, &arr, &n, &cap);
        } else if (p->kind == 1 && p->ar && p->ar->whole) {
            Archive *ar = p->ar;
            if (!ar->thin)
                archive_member_aliases_output(ar, ar->nmembers > 0 ? &ar->members[0] : NULL);
            for (int j = 0; j < ar->nmembers; j++) {
                if (n == cap) {
                    cap = cap ? cap * 2 : 64;
                    arr = xrealloc(arr, cap * sizeof(WholeMember));
                }
                arr[n++] = (WholeMember){ .ar = ar, .m = &ar->members[j] };
            }
        }
    }
    if (n) pool_parallel(preparse_member_task, arr, n);
    free(arr);
}

static void archive_index_members(Archive *ar) {
    if (ar->sym_member || !ar->nsyms) return;
    ar->sym_member = xmalloc(ar->nsyms * sizeof(int));
    ar->sym_hashes = xmalloc(ar->nsyms * sizeof(uint64_t));
    ar->sym_lens = xmalloc(ar->nsyms * sizeof(uint32_t));
    for (size_t j = 0; j < ar->nsyms; j++) {
        ar->sym_member[j] = archive_member_by_off(ar, ar->sym_offs[j]);
        const char *nm = ar->sym_names[j];
        size_t len = nm ? strlen(nm) : 0;
        ar->sym_lens[j] = (uint32_t)len;
        ar->sym_hashes[j] = len ? hash_bytes(nm, len) : 0;
    }
}

static void select_registered(Link *l, InputFile *f) {
    if (l->opt.relocatable) relocout_mark_sections(f);
    ordered_add(l, f);
    comdat_dedup(l);
}

static void flush_registered(Link *l, InputFile **batch, size_t n) {
    if (!n) return;
    sym_assign_batch(batch, n);
    if (n <= 8) {
        for (size_t i = 0; i < n; i++) sym_register_object(batch[i]);
        return;
    }
    pool_parallel(register_sym_task, batch, n);
}

/* One archive scan checks the same index entry against the global table twice:
   once while planning the parallel member parse and once while pulling members.
   The global table does not change until the batch flushes, so cache the lookup
   per index entry.  Pointer bit 0 marks an entry as resolved. */
static Symbol *archive_global_sym(Symbol **cache, const char *name, uint32_t len,
                                  uint64_t h, size_t j) {
    uintptr_t v = (uintptr_t)cache[j];
    if (v) return (Symbol *)(v & ~(uintptr_t)1);
    Symbol *s = sym_find_hashed(name, len, h);
    cache[j] = (Symbol *)((uintptr_t)s | 1);
    return s;
}

static int archive_shadow_common(ShadowTable *sh, Symbol *s, const char *name,
                                 uint32_t len, uint64_t h) {
    ShadowEnt *e = shadow_lookup(sh, name, len, h);
    if (e) return e->state == 3;
    return s && s->state == 3;
}

static int archive_shadow_need(ShadowTable *sh, Symbol *s, const char *name,
                               uint32_t len, uint64_t h) {
    ShadowEnt *e = shadow_lookup(sh, name, len, h);
    if (e) {
        if (e->state == 1) return 0;
        if (e->state == 3) return 1;
        return e->strong;
    }
    if (!s) return 0;
    if (s->state == 0) return s->binding != STB_WEAK;
    return s->state == 3;
}

static void batch_add(InputFile ***batch, size_t *n, size_t *cap, InputFile *f) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 64;
        *batch = xrealloc(*batch, *cap * sizeof(InputFile *));
    }
    (*batch)[(*n)++] = f;
}

typedef struct {
    int32_t *a;
    size_t n, cap;
} JHeap;

static void jheap_push(JHeap *h, int32_t v) {
    if (h->n == h->cap) {
        h->cap = h->cap ? h->cap * 2 : 64;
        h->a = xrealloc(h->a, h->cap * sizeof(int32_t));
    }
    size_t i = h->n++;
    h->a[i] = v;
    while (i) {
        size_t pr = (i - 1) / 2;
        if (h->a[pr] <= h->a[i]) break;
        int32_t t = h->a[pr]; h->a[pr] = h->a[i]; h->a[i] = t;
        i = pr;
    }
}

static int32_t jheap_pop(JHeap *h) {
    int32_t top = h->a[0];
    h->a[0] = h->a[--h->n];
    size_t i = 0;
    for (;;) {
        size_t l = 2 * i + 1, r = l + 1, m = i;
        if (l < h->n && h->a[l] < h->a[m]) m = l;
        if (r < h->n && h->a[r] < h->a[m]) m = r;
        if (m == i) break;
        int32_t t = h->a[m]; h->a[m] = h->a[i]; h->a[i] = t;
        i = m;
    }
    return top;
}

/* Push every index entry that matches a demanding shadow entry (a strong
   undefined reference or a common definition) for names in sh[e0..sh->n - 1].
   Entries with j > last_j go to cur; ones already passed go to nxt so the
   next pass picks them up, which keeps every pass in ascending index order. */
static void archive_push_demands(Archive *ar, ShadowTable *sh, size_t *expanded,
                                 int32_t *map_buckets, int32_t *map_next, size_t map_nb,
                                 JHeap *cur, JHeap *nxt, int32_t last_j) {
    for (; *expanded < sh->ndem; (*expanded)++) {
        ShadowEnt *se = &sh->ents[sh->dem[*expanded]];
        if (!(se->state == 3 || (se->state == 0 && se->strong))) continue;
        size_t b = (size_t)se->hash & (map_nb - 1);
        for (int32_t v = map_buckets[b]; v; v = map_next[v - 1]) {
            size_t j = (size_t)(v - 1);
            if (ar->sym_hashes[j] != se->hash) continue;
            if (ar->sym_lens[j] != se->len) continue;
            const char *nm = ar->sym_names[j];
            if (!nm || memcmp(nm, se->name, se->len) != 0) continue;
            if ((int32_t)j <= last_j) jheap_push(nxt, (int32_t)j);
            else jheap_push(cur, (int32_t)j);
        }
    }
}

typedef struct {
    Archive *ar;
    Symbol **gcache;
    size_t start, end;
    uint32_t *live;
    size_t nlive, caplive;
    WholeMember *cand;
    size_t ncand, capcand;
} ArchiveScanChunk;

static void archive_scan_task(void *arg, size_t idx) {
    ArchiveScanChunk *c = &((ArchiveScanChunk *)arg)[idx];
    Archive *ar = c->ar;
    ShadowTable sh = {0};
    for (size_t j = c->start; j < c->end; j++) {
        if (j + 8 < ar->nsyms) sym_prefetch_hash(ar->sym_hashes[j + 8]);
        if (j + 16 < ar->nsyms) {
            __builtin_prefetch(&ar->sym_member[j + 16], 0, 0);
            __builtin_prefetch(&ar->sym_names[j + 16], 0, 0);
        }
        int mi = ar->sym_member[j];
        if (mi < 0) continue;
        ArchiveMember *m = &ar->members[mi];
        if (m->pulled) continue;
        const char *nm = ar->sym_names[j];
        if (!nm || !*nm) continue;
        Symbol *gs = archive_global_sym(c->gcache, nm, ar->sym_lens[j],
                                        ar->sym_hashes[j], j);
        if (gs && gs->state == 1) continue;
        if (c->nlive == c->caplive) {
            c->caplive = c->caplive ? c->caplive * 2 : 256;
            c->live = xrealloc(c->live, c->caplive * sizeof(uint32_t));
        }
        c->live[c->nlive++] = (uint32_t)j;
        if (m->parsed) continue;
        if (!archive_shadow_need(&sh, gs, nm, ar->sym_lens[j], ar->sym_hashes[j])) continue;
        if (c->ncand == c->capcand) {
            c->capcand = c->capcand ? c->capcand * 2 : 64;
            c->cand = xrealloc(c->cand, c->capcand * sizeof(WholeMember));
        }
        c->cand[c->ncand++] = (WholeMember){ .ar = ar, .m = m };
    }
}

static void archive_preparse_heap(Archive *ar, JHeap *h, int32_t extra,
                                  unsigned char *seen, WholeMember **buf,
                                  size_t *cap) {
    size_t n = 0;
    memset(seen, 0, ((size_t)ar->nmembers + 7) / 8);
    for (size_t q = 0; q <= h->n; q++) {
        int32_t j = q < h->n ? h->a[q] : extra;
        if (j < 0) continue;
        int mi = ar->sym_member[(size_t)j];
        if (mi < 0) continue;
        ArchiveMember *m = &ar->members[mi];
        if (m->parsed) continue;
        if (seen[mi >> 3] & (1u << (mi & 7))) continue;
        seen[mi >> 3] |= (unsigned char)(1u << (mi & 7));
        if (n == *cap) {
            *cap = *cap ? *cap * 2 : 64;
            *buf = xrealloc(*buf, *cap * sizeof(WholeMember));
        }
        (*buf)[n++] = (WholeMember){ .ar = ar, .m = m };
    }
    if (n <= 8) {
        for (size_t k = 0; k < n; k++) preparse_member_task(*buf, k);
    } else if (n) {
        pool_parallel(preparse_member_task, *buf, n);
    }
}

static void archive_preparse_live(Archive *ar, const uint32_t *live, size_t nscan,
                                  size_t from, unsigned char *seen,
                                  WholeMember **buf, size_t *cap, size_t maxn) {
    size_t n = 0;
    memset(seen, 0, ((size_t)ar->nmembers + 7) / 8);
    for (size_t q = from; q < nscan && n < maxn; q++) {
        size_t j = live[q];
        int mi = ar->sym_member[j];
        if (mi < 0) continue;
        ArchiveMember *m = &ar->members[mi];
        if (m->parsed) continue;
        if (seen[mi >> 3] & (1u << (mi & 7))) continue;
        seen[mi >> 3] |= (unsigned char)(1u << (mi & 7));
        if (n == *cap) {
            *cap = *cap ? *cap * 2 : 64;
            *buf = xrealloc(*buf, *cap * sizeof(WholeMember));
        }
        (*buf)[n++] = (WholeMember){ .ar = ar, .m = m };
    }
    if (n <= 8) {
        for (size_t k = 0; k < n; k++) preparse_member_task(*buf, k);
    } else if (n) {
        pool_parallel(preparse_member_task, *buf, n);
    }
}

static int process_archive_once(Link *l, Archive *ar) {
    if (ar->scanned && ar->last_scan_epoch == l->sym_epoch) return 0;
    ar->scanned = 1;
    ar->last_scan_epoch = l->sym_epoch;
    int pulled = 0;
    InputFile **batch = NULL;
    size_t nbatch = 0, capbatch = 0;
    ShadowTable sh = {0};
    if (ar->whole) {
        for (int i = 0; i < ar->nmembers; i++) {
            ArchiveMember *m = &ar->members[i];
            if (m->pulled) continue;
            InputFile *mf = archive_member_file(ar, m);
            if (!mf) continue;
            m->pulled = 1;
            if (l->opt.trace) fprintf(stderr, "%s(%s)\n", ar->path, m->name);
            select_registered(l, mf);
            batch_add(&batch, &nbatch, &capbatch, mf);
            pulled = 1;
        }
        flush_registered(l, batch, nbatch);
        free(batch);
        return pulled;
    }
    if (ar->nsyms && ar->sym_names) {
        archive_index_members(ar);
        Symbol **gcache = xcalloc(ar->nsyms, sizeof(Symbol *));
        uint32_t *live = NULL;
        size_t nlive = 0, caplive = 0;
        if (ar->nmembers > 1) {
            /* Parsing a member is pure, and symbol resolution below needs
               most of the members the index can pull, so parse the candidates
               in the parallel pool while the main thread is still scanning.
               This scan also drops entries whose symbol is already strongly
               defined: that state never changes and no shadow entry can be
               created for it, so the pull loop below can walk the short list
               instead of the whole index again. */
            WholeMember *cand = NULL;
            size_t ncand = 0, capcand = 0;
            size_t nchunks = (size_t)pool_workers() * 4;
            if (ar->nsyms < 1024 || pool_workers() <= 1) nchunks = 1;
            if (nchunks > ar->nsyms) nchunks = ar->nsyms ? ar->nsyms : 1;
            size_t per = (ar->nsyms + nchunks - 1) / nchunks;
            if (!per) per = 1;
            ArchiveScanChunk *chunks = xcalloc(nchunks, sizeof(ArchiveScanChunk));
            for (size_t c = 0; c < nchunks; c++) {
                chunks[c].ar = ar;
                chunks[c].gcache = gcache;
                chunks[c].start = c * per;
                chunks[c].end = MIN(ar->nsyms, (c + 1) * per);
            }
            if (nchunks > 1)
                pool_parallel(archive_scan_task, chunks, nchunks);
            else if (chunks[0].end > chunks[0].start)
                archive_scan_task(chunks, 0);
            size_t seen_bytes = ((size_t)ar->nmembers + 7) / 8;
            unsigned char *seen = xcalloc(seen_bytes ? seen_bytes : 1, 1);
            for (size_t c = 0; c < nchunks; c++) {
                ArchiveScanChunk *ck = &chunks[c];
                if (ck->nlive) {
                    size_t need = nlive + ck->nlive;
                    if (need > caplive) {
                        while (caplive < need) caplive = caplive ? caplive * 2 : 256;
                        live = xrealloc(live, caplive * sizeof(uint32_t));
                    }
                    memcpy(live + nlive, ck->live, ck->nlive * sizeof(uint32_t));
                    nlive += ck->nlive;
                }
                for (size_t k = 0; k < ck->ncand; k++) {
                    ArchiveMember *m = ck->cand[k].m;
                    size_t mi = (size_t)(m - ar->members);
                    if (seen[mi >> 3] & (1u << (mi & 7))) continue;
                    seen[mi >> 3] |= (unsigned char)(1u << (mi & 7));
                    if (ncand == capcand) {
                        capcand = capcand ? capcand * 2 : 64;
                        cand = xrealloc(cand, capcand * sizeof(WholeMember));
                    }
                    cand[ncand++] = (WholeMember){ .ar = ar, .m = m };
                }
                free(ck->live);
                free(ck->cand);
            }
            free(seen);
            free(chunks);
            if (!ar->thin)
                archive_member_aliases_output(ar, ar->nmembers > 0 ? &ar->members[0] : NULL);
            if (ncand <= 8) {
                for (size_t k = 0; k < ncand; k++) preparse_member_task(cand, k);
            } else if (ncand) {
                pool_parallel(preparse_member_task, cand, ncand);
            }
            free(cand);
        }
        size_t nscan = live ? nlive : ar->nsyms;
        size_t pseen_bytes0 = ((size_t)ar->nmembers + 7) / 8;
        unsigned char *pset0 = live ? xcalloc(pseen_bytes0 ? pseen_bytes0 : 1, 1) : NULL;
        WholeMember *pbuf0 = NULL;
        size_t pcap0 = 0;
        for (size_t q = 0; q < nscan; q++) {
            size_t j = live ? live[q] : q;
            if (j + 8 < ar->nsyms && !gcache[j + 8])
                sym_prefetch_hash(ar->sym_hashes[j + 8]);
            if (j + 16 < ar->nsyms) {
                __builtin_prefetch(&ar->sym_member[j + 16], 0, 0);
                __builtin_prefetch(&ar->sym_names[j + 16], 0, 0);
                __builtin_prefetch(ar->sym_names[j + 16], 0, 0);
            }
            int mi = ar->sym_member[j];
            if (mi < 0) continue;
            ArchiveMember *m = &ar->members[mi];
            if (m->pulled) continue;
            const char *nm = ar->sym_names[j];
            if (!nm || !*nm) continue;
            Symbol *gs = archive_global_sym(gcache, nm, ar->sym_lens[j],
                                            ar->sym_hashes[j], j);
            if (!archive_shadow_need(&sh, gs, nm, ar->sym_lens[j], ar->sym_hashes[j])) continue;
            if (live && !m->parsed)
                archive_preparse_live(ar, live, nscan, q, pset0, &pbuf0, &pcap0, 32);
            InputFile *mf = archive_member_file(ar, m);
            if (!mf) continue;
            if (archive_shadow_common(&sh, gs, nm, ar->sym_lens[j], ar->sym_hashes[j]) &&
                !object_needed_shadow(mf, &sh)) continue;
            if (getenv("TLD_DEBUG")) fprintf(stderr, "pull %s from %s\n", m->name, ar->path);
            m->pulled = 1;
            select_registered(l, mf);
            object_shadow_add(l, mf, &sh);
            batch_add(&batch, &nbatch, &capbatch, mf);
            pulled = 1;
        }
        free(pset0);
        free(pbuf0);
        free(live);
        int any_pulled = pulled;
        flush_registered(l, batch, nbatch);
        nbatch = 0;
        /* A rescan only needs index entries whose name a pulled member made
           demanding: the shadow table already carries every symbol the flush
           put in the global table, so every other entry's answer is unchanged.
           Later passes walk those entries in ascending index order through a
           min-heap, which keeps the order members become visible identical to
           a full rescan. */
        int32_t *map_buckets = NULL, *map_next = NULL;
        size_t map_nb = 0;
        JHeap cur = {0}, nxt = {0};
        size_t expanded = 0;
        size_t pseen_bytes = ((size_t)ar->nmembers + 7) / 8;
        unsigned char *pset = xcalloc(pseen_bytes ? pseen_bytes : 1, 1);
        WholeMember *pbuf = NULL;
        size_t pcap = 0;
        while (pulled) {
            if (!map_buckets) {
                map_nb = 16;
                while (map_nb < ar->nsyms * 2) map_nb <<= 1;
                map_buckets = xcalloc(map_nb, sizeof(int32_t));
                map_next = xmalloc(ar->nsyms * sizeof(int32_t));
                for (size_t j = 0; j < ar->nsyms; j++) {
                    size_t b = (size_t)ar->sym_hashes[j] & (map_nb - 1);
                    map_next[j] = map_buckets[b];
                    map_buckets[b] = (int32_t)(j + 1);
                }
            }
            archive_push_demands(ar, &sh, &expanded, map_buckets, map_next, map_nb,
                                 &cur, &nxt, -1);
            while (nxt.n) jheap_push(&cur, jheap_pop(&nxt));
            int pass_pulled = 0;
            int32_t last_j = -1;
            while (cur.n) {
                int32_t j32 = jheap_pop(&cur);
                if (j32 <= last_j) continue;
                last_j = j32;
                size_t j = (size_t)j32;
                int mi = ar->sym_member[j];
                if (mi < 0) continue;
                ArchiveMember *m = &ar->members[mi];
                if (m->pulled) continue;
                const char *nm = ar->sym_names[j];
                if (!nm || !*nm) continue;
                Symbol *gs = sym_find_hashed(nm, ar->sym_lens[j], ar->sym_hashes[j]);
                if (!archive_shadow_need(&sh, gs, nm, ar->sym_lens[j], ar->sym_hashes[j])) continue;
                if (!m->parsed)
                    archive_preparse_heap(ar, &cur, j32, pset, &pbuf, &pcap);
                InputFile *mf = archive_member_file(ar, m);
                if (!mf) continue;
                if (archive_shadow_common(&sh, gs, nm, ar->sym_lens[j], ar->sym_hashes[j]) &&
                    !object_needed_shadow(mf, &sh)) continue;
                if (getenv("TLD_DEBUG")) fprintf(stderr, "pull %s from %s\n", m->name, ar->path);
                m->pulled = 1;
                select_registered(l, mf);
                object_shadow_add(l, mf, &sh);
                archive_push_demands(ar, &sh, &expanded, map_buckets, map_next, map_nb,
                                     &cur, &nxt, last_j);
                batch_add(&batch, &nbatch, &capbatch, mf);
                pass_pulled = 1;
            }
            pulled = pass_pulled;
            if (pass_pulled) any_pulled = 1;
            flush_registered(l, batch, nbatch);
            nbatch = 0;
        }
        ar->last_scan_epoch = l->sym_epoch;
        free(cur.a);
        free(nxt.a);
        free(pset);
        free(pbuf);
        free(map_buckets);
        free(map_next);
        free(batch);
        free(gcache);
        shadow_free(&sh);
        return any_pulled;
    }
    for (int i = 0; i < ar->nmembers; i++) {
        ArchiveMember *m = &ar->members[i];
        if (m->pulled) continue;
        InputFile *mf = archive_member_file(ar, m);
        if (!mf) continue;
        if (object_needed_shadow(mf, &sh)) {
            if (getenv("TLD_DEBUG")) fprintf(stderr, "pull %s from %s\n", m->name, ar->path);
            m->pulled = 1;
            select_registered(l, mf);
            object_shadow_add(l, mf, &sh);
            batch_add(&batch, &nbatch, &capbatch, mf);
            pulled = 1;
        }
    }
    flush_registered(l, batch, nbatch);
    free(batch);
    shadow_free(&sh);
    return pulled;
}

static void process_archive(Link *l, Archive *ar) {
    preparse_indexless_archive(ar);
    while (process_archive_once(l, ar)) {}
}

static int process_group(Link *l, PendingGroup *g, int lib_mode) {
    int changed = 1, any = 0;
    preparse_group_indexless(g);
    InputFile **batch = NULL;
    size_t nbatch = 0, capbatch = 0;
    ShadowTable sh = {0};
    while (changed) {
        changed = 0;
        shadow_reset(&sh);
        for (size_t i = 0; i < g->n; i++) {
            Pending *p = &g->items[i];
            if (p->kind == 0) {
                InputFile *mf = p->f;
                if (mf->loaded) continue;
                if (lib_mode && !object_needed_shadow(mf, &sh)) continue;
                if (l->opt.trace) fprintf(stderr, "%s\n", p->path);
                select_registered(l, mf);
                object_shadow_add(l, mf, &sh);
                batch_add(&batch, &nbatch, &capbatch, mf);
                changed = 1;
                any = 1;
            } else if (p->kind == 1) {
                if (nbatch) {
                    flush_registered(l, batch, nbatch);
                    nbatch = 0;
                    shadow_reset(&sh);
                }
                if (process_archive_once(l, p->ar)) { changed = 1; any = 1; }
            } else if (p->kind == 2) {
                if (p->f->loaded) continue;
                p->f->loaded = 1;
                if (l->opt.trace) fprintf(stderr, "%s\n", p->path);
                p->f->as_needed = p->as_needed;
                add_dso(l, p->f);
                any = 1;
            }
        }
        if (nbatch) {
            flush_registered(l, batch, nbatch);
            nbatch = 0;
        }
    }
    free(batch);
    shadow_free(&sh);
    return any;
}

int link_write(Link *l) {
    if (l->opt.oformat_binary) return 0;
    link_build_image(l);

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
            args[n++] = arena_strdup(start);
            *p = saved;
            if (*p) p++;
        }
    }
    *out_argc = (int)n;
    *out_argv = args;
}


static void opt_join(char **dst, const char *val) {
    if (!*dst || !**dst) {
        *dst = xstrdup(val);
        return;
    }
    size_t a = strlen(*dst), b = strlen(val);
    char *n = xmalloc(a + 1 + b + 1);
    memcpy(n, *dst, a);
    n[a] = ':';
    memcpy(n + a + 1, val, b + 1);
    free(*dst);
    *dst = n;
}

static void opt_add_str(char ***arr, size_t *n, const char *val) {
    *arr = xrealloc(*arr, (*n + 1) * sizeof(char *));
    (*arr)[(*n)++] = xstrdup(val);
}

static char *read_text_file(const char *path, size_t *len_out) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) die("cannot open %s: %s", path, strerror(errno));
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); die("cannot stat %s: %s", path, strerror(errno)); }
    size_t len = (size_t)st.st_size;
    char *buf = xmalloc(len + 1);
    size_t done = 0;
    while (done < len) {
        ssize_t r = read(fd, buf + done, len - done);
        if (r < 0) { if (errno == EINTR) continue; close(fd); free(buf); die("cannot read %s: %s", path, strerror(errno)); }
        if (r == 0) break;
        done += (size_t)r;
    }
    close(fd);
    buf[done] = 0;
    *len_out = done;
    return buf;
}

static void strlist_add(char ***arr, size_t *n, const char *s, size_t len) {
    if (len == 0) return;
    *arr = xrealloc(*arr, (*n + 1) * sizeof(char *));
    (*arr)[*n] = xstrndup(s, len);
    (*n)++;
}

/* Read a symbol-pattern list (plain list or dynamic-list version-script syntax). */
static void load_symbol_patterns(char ***arr, size_t *n, const char *path, int dynamic_list) {
    size_t len;
    char *src = read_text_file(path, &len);
    size_t i = 0;
    int after_extern = 0;
    while (i < len) {
        unsigned char c = (unsigned char)src[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v') { i++; continue; }
        if (c == '#') { while (i < len && src[i] != '\n') i++; continue; }
        if (c == '/' && i + 1 < len && src[i + 1] == '/') { while (i < len && src[i] != '\n') i++; continue; }
        if (c == '/' && i + 1 < len && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(src[i] == '*' && src[i + 1] == '/')) i++;
            i = MIN(i + 2, len);
            continue;
        }
        if (c == '{' || c == '}' || c == ';' || c == ':' || c == ',') { i++; continue; }
        if (c == '"' || c == '\'') {
            char q = (char)c;
            i++;
            size_t start = i;
            while (i < len && src[i] != q) i++;
            size_t wlen = i - start;
            if (i < len) i++;
            if (after_extern) { after_extern = 0; continue; }
            strlist_add(arr, n, src + start, wlen);
            continue;
        }
        size_t start = i;
        while (i < len) {
            unsigned char ch = (unsigned char)src[i];
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v' ||
                ch == '{' || ch == '}' || ch == ';' || ch == ':' || ch == ',' ||
                ch == '#' || ch == '"' || ch == '\'') break;
            if (ch == '/' && i + 1 < len && (src[i + 1] == '/' || src[i + 1] == '*')) break;
            i++;
        }
        size_t wlen = i - start;
        if (wlen == 0) { i++; continue; }
        if (dynamic_list) {
            if (wlen == 6 && strncmp(src + start, "extern", 6) == 0) { after_extern = 1; continue; }
            if (after_extern) { after_extern = 0; continue; }
            if (wlen == 6 && strncmp(src + start, "global", 6) == 0) continue;
            if (wlen == 5 && strncmp(src + start, "local", 5) == 0) continue;
        }
        strlist_add(arr, n, src + start, wlen);
    }
    free(src);
}

/* Read one symbol name per line, as mold's --retain-symbols-file does. */
static void load_retain_symbols(char ***arr, size_t *n, const char *path) {
    size_t len;
    char *src = read_text_file(path, &len);
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && src[i] != '\n') i++;
        size_t end = i;
        if (i < len) i++;
        while (start < end && (src[start] == ' ' || src[start] == '\t')) start++;
        while (end > start && (src[end - 1] == ' ' || src[end - 1] == '\t')) end--;
        strlist_add(arr, n, src + start, end - start);
    }
    free(src);
}

static void add_exclude_libs(Link *l, const char *arg) {
    const char *p = arg;
    while (*p) {
        const char *q = p;
        while (*q && *q != ',' && *q != ':') q++;
        if (q > p) strlist_add(&l->exclude_libs, &l->nexclude_libs, p, (size_t)(q - p));
        p = *q ? q + 1 : q;
    }
}

static void print_link_map(Link *l, FILE *out) {
    fprintf(out, "Sections:\n");
    for (int id = 0; id < l->nos; id++) {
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
        "  -static-pie                   Create a static PIE executable\n"
        "  -r, -i, --relocatable         Generate relocatable output\n"
        "  -e SYMBOL, --entry SYMBOL     Set entry point\n"
        "  -h NAME, --soname NAME        Set shared library name\n"
        "  -E, --export-dynamic          Export dynamic symbols\n"
        "  --hash-style=<gnu|sysv|both|none>\n"
        "  --build-id[=STYLE]            Emit .note.gnu.build-id; STYLE\n"
        "                                md5/sha1/sha256/fast select the width\n"
        "                                of an opaque digest, not the literal hash\n"
        "  -z now, -z relro, -z norelro  Dynamic linking flags\n"
        "  -z execstack, -z noexecstack, -z execstack-if-needed\n"
        "                                Stack executability (also -z execstack-noerror)\n"
        "  -z sectionheader / -z nosectionheader\n"
        "  -z keep-text-section-prefix   Keep .text.* output sections separate\n"
        "  -t, --trace                   Trace input files\n"
        "  -M, --print-map, --Map FILE   Print section map\n"
        "  -u SYMBOL, --undefined SYMBOL Add an undefined symbol root\n"
        "  --gc-sections / --no-gc-sections\n"
        "  --shuffle-sections[=SEED]     Shuffle input sections\n"
        "  --reverse-sections            Reverse input sections\n"
        "  --sort-section=name|alignment Sort input sections\n"
        "  --sort-common / --no-sort-common  Sort common symbols by alignment\n"
        "  --gc-keep-exported            Keep sections with exported symbols\n"
        "  --print-gc-sections[=FILE]    Print removed sections\n"
        "  --require-defined SYMBOL      Require symbol to be defined\n"
        "  --whole-archive / --no-whole-archive\n"
        "  -run COMMAND [ARG...]         Run COMMAND with tld as the linker\n"
        "  -B DIR, --wrapper-dir DIR     Create a linker wrapper directory in DIR\n"
        "  --oformat=binary              Emit a flat binary without headers\n"
        "  --dependency-file=FILE        Write a Make dependency rule\n"
        "  --icf=<all|safe|none>         Fold identical sections\n"
        "  --ignore-data-address-equality  Allow folding data sections\n"
        "  --version-script FILE         Control symbol versioning\n"
        "  --relax, --no-relax           Relax GOTPCRELX relocations (default on)\n"
        "  --warn-rwx-segments, --no-warn-rwx-segments\n"
        "  --error-rwx-segments, --no-error-rwx-segments\n"
        "                                RWX loadable segment diagnostics\n"
        "  -z text, -z notext            Error on / allow text relocations\n"
        "  --warn-textrel, --warn-shared-textrel\n"
        "                                Warn when the output has text relocations\n"
        "  -T FILE, --script FILE, --default-script FILE\n"
        "  --threads N, --thread-count N, --no-threads\n"
        "  --fork / --no-fork            Run the link in a forked child\n"
        "  --fatal-warnings / --no-fatal-warnings\n"
        "  --color-diagnostics[=always|never|auto], --no-color-diagnostics\n"
        "  --demangle / --no-demangle    Demangle C++ names in diagnostics\n"
        "  --noinhibit-exec              Write output even when errors occurred\n"
        "  --quick-exit / --no-quick-exit\n"
        "  --print-icf-sections[=FILE]   Print folded sections\n"
        "  --fat-lto-objects             Use native code in fat LTO objects\n"
        "  -y SYMBOL, --trace-symbol SYMBOL\n"
        "  --chroot DIR, --sysroot DIR\n"
        "  --version, -V                 Print version\n");
}

static int is_traced_symbol(Link *l, const char *name) {
    for (size_t i = 0; i < l->opt.ntrace_syms; i++)
        if (strcmp(l->opt.trace_syms[i], name) == 0) return 1;
    return 0;
}

static void trace_one(Link *l, InputFile *f) {
    if (f->syms && f->strtab) {
        for (size_t i = 1; i < f->nsyms; i++) {
            Elf64_Sym *es = &f->syms[i];
            if (!es->st_name) continue;
            if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) continue;
            const char *nm = f->strtab + es->st_name;
            if (!is_traced_symbol(l, nm)) continue;
            const char *disp = nm;
            char *dem = NULL;
            if (l->opt.demangle) disp = dem = tld_demangle(nm);
            fprintf(stderr, "tld: trace: %s: %s %s\n", f->path,
                    input_sym_shndx(f, es) == SHN_UNDEF ? "reference to" : "definition of", disp);
            free(dem);
        }
    }
    if (f->dynsyms && f->dynstr) {
        for (size_t i = 1; i < f->ndynsyms; i++) {
            Elf64_Sym *es = &f->dynsyms[i];
            if (!es->st_name) continue;
            const char *nm = f->dynstr + es->st_name;
            if (!is_traced_symbol(l, nm)) continue;
            const char *disp = nm;
            char *dem = NULL;
            if (l->opt.demangle) disp = dem = tld_demangle(nm);
            fprintf(stderr, "tld: trace: %s: %s %s\n", f->path,
                    input_sym_shndx(f, es) == SHN_UNDEF ? "reference to" : "definition of", disp);
            free(dem);
        }
    }
}

static void trace_symbols(Link *l) {
    if (!l->opt.ntrace_syms) return;
    for (size_t i = 0; i < l->nordered; i++) trace_one(l, l->ordered[i]);
    for (size_t i = 0; i < l->ndsos; i++) trace_one(l, l->dsos[i]);
}

static void parse_pending_task(void *arg, size_t idx) {
    PendingList *pl = arg;
    Pending *p = &pl->items[idx];
    if (!p->f || p->f->ehdr) return;
    parse_elf_file(p->f);
    p->kind = p->f->is_obj ? 0 : 2;
}

static void defsym_add(Link *l, const char *arg) {
    const char *eq = strchr(arg, '=');
    if (!eq || eq == arg || !eq[1]) die("bad --defsym argument: %s", arg);
    l->defsym_args = xrealloc(l->defsym_args, (l->ndefsym_args + 1) * sizeof(char *));
    l->defsym_args[l->ndefsym_args++] = xstrdup(arg);
}

static void process_defsyms(Link *l) {
    for (size_t i = 0; i < l->ndefsym_args; i++) {
        const char *arg = l->defsym_args[i];
        const char *eq = strchr(arg, '=');
        char *name = xstrndup(arg, (size_t)(eq - arg));
        const char *val = eq + 1;
        Symbol *s = sym_find(name);
        if (s && s->state == 1)
            die("--defsym: symbol '%s' is already defined", name);
        if (!s) s = sym_get(name);
        s->state = 1;
        s->is_abs = 1;
        s->binding = STB_GLOBAL;
        s->type = STT_NOTYPE;
        s->isec = NULL;
        s->file = NULL;
        char *end = NULL;
        errno = 0;
        unsigned long long v = strtoull(val, &end, 0);
        if (end != val && *end == 0) {
            s->value = v;
            free(name);
            continue;
        }
        const char *p = val;
        if (*p == '+') p++;
        const char *tstart = p;
        while ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
               (*p >= '0' && *p <= '9') || *p == '_' || *p == '.' || *p == '$')
            p++;
        if (p == tstart) die("--defsym: invalid expression '%s'", val);
        char *target = xstrndup(tstart, (size_t)(p - tstart));
        int64_t addend = 0;
        if (*p) {
            if (*p != '+' && *p != '-') die("--defsym: invalid expression '%s'", val);
            char *aend = NULL;
            long long off = strtoll(p, &aend, 0);
            if (aend == p || *aend) die("--defsym: invalid expression '%s'", val);
            addend = off;
        }
        l->defsym_aliases = xrealloc(l->defsym_aliases,
                                     (l->ndefsym_aliases + 1) * sizeof(DefsymAlias));
        DefsymAlias *al = &l->defsym_aliases[l->ndefsym_aliases++];
        al->sym = s;
        al->target = target;
        al->addend = addend;
        s->value = 0;
        free(name);
    }
}

typedef struct {
    int whole;
    int as_needed;
    int bstatic;
} ArgSave;

static void spec_add(InputSpec **sp, size_t *n, size_t *cap, int kind, char *s,
                     int whole, int as_needed, int bstatic) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 32;
        *sp = xrealloc(*sp, *cap * sizeof(InputSpec));
    }
    InputSpec *it = &(*sp)[(*n)++];
    it->kind = kind;
    it->s = s;
    it->whole = whole;
    it->as_needed = as_needed;
    it->bstatic = bstatic;
}

static char *abs_dup(const char *path) {
    if (path[0] == '/') return xstrdup(path);
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) return xstrdup(path);
    return path_join(cwd, path);
}

static void absolutize_before_chdir(Link *l, InputSpec *specs, size_t nspecs,
                                    const char **script_path) {
    for (size_t i = 0; i < nspecs; i++) {
        if (specs[i].kind != 0 || !specs[i].s) continue;
        if (specs[i].s[0] != '/') specs[i].s = abs_dup(specs[i].s);
    }
    for (size_t i = 0; i < l->opt.nlibdirs; i++) {
        if (l->opt.libdirs[i][0] != '/')
            l->opt.libdirs[i] = abs_dup(l->opt.libdirs[i]);
    }
    if (script_path && *script_path && (*script_path)[0] != '/')
        *script_path = abs_dup(*script_path);
}
static uint64_t parse_addr_value(const char *v, const char *opt) {
    if (!v || !*v) die("%s: missing address", opt);
    char *end = NULL;
    errno = 0;
    uint64_t x = strtoull(v, &end, 0);
    if (errno || !end || *end != 0) die("%s: invalid address '%s'", opt, v);
    return x;
}

static int outsec_id_by_name(Link *l, const char *name) {
    for (int id = 0; id < OS_COUNT; id++)
        if (l->os[id].name && strcmp(l->os[id].name, name) == 0) return id;
    return -1;
}

static void set_section_start(Link *l, const char *name, uint64_t addr, const char *opt) {
    int id = outsec_id_by_name(l, name);
    if (id < 0) die("%s: unknown output section '%s'", opt, name);
    l->sec_start[id] = addr;
}

static void parse_section_start(Link *l, const char *spec, const char *opt) {
    const char *eq = strchr(spec, '=');
    if (!eq) die("%s: expected SECTION=ADDR", opt);
    char *name = xstrndup(spec, (size_t)(eq - spec));
    uint64_t addr = parse_addr_value(eq + 1, opt);
    set_section_start(l, name, addr, opt);
    free(name);
}

static void parse_compress_debug(Link *l, const char *v) {
    l->opt.compress_level = 0;
    if (strcmp(v, "none") == 0) { l->opt.compress_debug = 0; return; }
    if (strcmp(v, "zlib") == 0 || strcmp(v, "zlib-gabi") == 0) {
        l->opt.compress_debug = 1;
        l->opt.compress_level = 1;
        return;
    }
    if (strncmp(v, "zlib:", 5) == 0) {
        int lv = atoi(v + 5);
        if (lv < 0 || lv > 9) die("invalid zlib compression level: %s", v);
        l->opt.compress_debug = lv == 0 ? 0 : 1;
        l->opt.compress_level = lv;
        return;
    }
    if (strcmp(v, "zstd") == 0) {
        l->opt.compress_debug = 2;
        l->opt.compress_level = 3;
        return;
    }
    if (strncmp(v, "zstd:", 5) == 0) {
        int lv = atoi(v + 5);
        if (lv < 1 || lv > 22) die("invalid zstd compression level: %s", v);
        l->opt.compress_debug = 2;
        l->opt.compress_level = lv;
        return;
    }
    die("unknown --compress-debug-sections argument: %s", v);
}

int main(int argc, char **argv) {
    if (elf32_target_requested(argc, argv)) return elf32_target_main(argc, argv);
    int drv_status = 0;
    if (tld_driver_try(argc, argv, &drv_status)) return drv_status;
    if (i386_target_requested(argc, argv)) return i386_main(argc, argv);
    if (riscv32_target_requested(argc, argv)) return riscv32_main(argc, argv);
    if (arm32_target_requested(argc, argv)) return arm32_main(argc, argv);
    Link *l = xcalloc(1, sizeof(Link));
    int req_threads = 0;
    sym_init(l);
    outsec_init(l);
    l->opt.output = "a.out";
    l->opt.dynamic_linker = "/lib64/ld-linux-x86-64.so.2";
    l->opt.pie = 0;
    l->opt.emit_symtab = 1;
    l->opt.hash_gnu = 1;
    l->opt.hash_sysv = 0;
    l->opt.relro = 1;
    l->opt.undefined_version = 1;
    l->opt.eh_frame_hdr = 1;
    l->opt.detach = 1;
    l->debuglink_id = -1;
    l->gdb_index_id = -1;
    l->opt.enable_new_dtags = 1;
    l->opt.apply_dynamic_relocs = 1;
    l->opt.relax = 1;
    l->opt.rwx_warn = 1;
    if (getenv("TLD_REPRO") && *getenv("TLD_REPRO")) l->opt.repro = 1;
    l->opt.warn_textrel = 1;

    l->opt.sectionheader = 1;
    l->opt.sort_common = 1;

    InputSpec *specs = NULL;
    size_t nspecs = 0, capspecs = 0;
    int whole_archive = 0;
    int as_needed_state = 0;
    int bstatic_state = 0;
    int group_depth = 0, lib_depth = 0;
    ArgSave arg_stack[64];
    int arg_sp = 0;
    const char *script_path = NULL;
    int script_is_default = 0;
    int exp_argc = 0;
    char **exp_argv = NULL;
    expand_response_files(argc, argv, &exp_argc, &exp_argv);
    argc = exp_argc;
    argv = exp_argv;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-o") == 0 && i + 1 < argc) {
            l->opt.output = argv[++i];
        } else if ((strcmp(a, "-I") == 0 || strcmp(a, "--dynamic-linker") == 0 || strcmp(a, "-dynamic-linker") == 0) && i + 1 < argc) {
            l->opt.dynamic_linker = argv[++i];
            l->opt.no_dynamic_linker = 0;
        } else if (strncmp(a, "-I", 2) == 0 && a[2] && strcmp(a, "-I") != 0) {
            l->opt.dynamic_linker = (char *)a + 2;
            l->opt.no_dynamic_linker = 0;
        } else if ((strcmp(a, "--init") == 0) && i + 1 < argc) {
            l->opt.init_sym = argv[++i];
        } else if (strncmp(a, "--init=", 7) == 0) {
            l->opt.init_sym = (char *)a + 7;
        } else if ((strcmp(a, "--fini") == 0) && i + 1 < argc) {
            l->opt.fini_sym = argv[++i];
        } else if (strncmp(a, "--fini=", 7) == 0) {
            l->opt.fini_sym = (char *)a + 7;
        } else if ((strcmp(a, "-F") == 0 || strcmp(a, "--filter") == 0) && i + 1 < argc) {
            opt_add_str(&l->opt.filters, &l->opt.nfilters, argv[++i]);
        } else if (strncmp(a, "--filter=", 9) == 0) {
            opt_add_str(&l->opt.filters, &l->opt.nfilters, (char *)a + 9);
        } else if ((strcmp(a, "-f") == 0 || strcmp(a, "--auxiliary") == 0) && i + 1 < argc) {
            opt_add_str(&l->opt.auxiliaries, &l->opt.nauxiliaries, argv[++i]);
        } else if (strncmp(a, "--auxiliary=", 12) == 0) {
            opt_add_str(&l->opt.auxiliaries, &l->opt.nauxiliaries, (char *)a + 12);
        } else if ((strcmp(a, "-P") == 0 || strcmp(a, "--depaudit") == 0 || strcmp(a, "--patchelf") == 0) && i + 1 < argc) {
            opt_join(&l->opt.depaudit, argv[++i]);
        } else if (strncmp(a, "--depaudit=", 11) == 0) {
            opt_join(&l->opt.depaudit, (char *)a + 11);
        } else if (strncmp(a, "--patchelf=", 11) == 0) {
            opt_join(&l->opt.depaudit, (char *)a + 11);
        } else if (strcmp(a, "--audit") == 0 && i + 1 < argc) {
            opt_join(&l->opt.audit, argv[++i]);
        } else if (strncmp(a, "--audit=", 8) == 0) {
            opt_join(&l->opt.audit, (char *)a + 8);
        } else if ((strcmp(a, "--rpath") == 0 || strcmp(a, "-rpath") == 0 || strcmp(a, "-R") == 0) && i + 1 < argc) {
            opt_join(&l->opt.rpath, argv[++i]);
        } else if (strncmp(a, "--rpath=", 8) == 0 || strncmp(a, "-rpath=", 7) == 0) {
            opt_join(&l->opt.rpath, (char *)a + (a[1] == 'r' ? 7 : 8));
        } else if ((strcmp(a, "--rpath-link") == 0 || strcmp(a, "-rpath-link") == 0) && i + 1 < argc) {
            i++;
        } else if (strncmp(a, "--rpath-link=", 13) == 0 || strncmp(a, "-rpath-link=", 12) == 0) {
            /* accepted for compatibility; search path for indirect deps */
        } else if (strcmp(a, "--enable-new-dtags") == 0) {
            l->opt.enable_new_dtags = 1;
        } else if (strcmp(a, "--disable-new-dtags") == 0) {
            l->opt.enable_new_dtags = 0;
        } else if (strcmp(a, "--execute-only") == 0) {
            l->opt.execute_only = 1;
        } else if (strcmp(a, "--apply-dynamic-relocs") == 0) {
            l->opt.apply_dynamic_relocs = 1;
        } else if (strcmp(a, "--no-apply-dynamic-relocs") == 0) {
            l->opt.apply_dynamic_relocs = 0;
        } else if (strcmp(a, "--Bsymbolic") == 0) {
            l->opt.symbolic_kind = 1;
        } else if (strcmp(a, "--Bsymbolic-functions") == 0 ||
                   strcmp(a, "-Bsymbolic-functions") == 0) {
            l->opt.symbolic_kind = 2;
        } else if (strcmp(a, "--Bsymbolic-non-weak") == 0) {
            l->opt.symbolic_kind = 3;
        } else if (strcmp(a, "--Bsymbolic-non-weak-functions") == 0) {
            l->opt.symbolic_kind = 4;
        } else if (strcmp(a, "--Bno-symbolic") == 0) {
            l->opt.symbolic_kind = 0;
        } else if (strcmp(a, "-L") == 0 && i + 1 < argc) {
            l->opt.libdirs = xrealloc(l->opt.libdirs, (l->opt.nlibdirs + 1) * sizeof(char *));
            l->opt.libdirs[l->opt.nlibdirs++] = argv[++i];
        } else if (strncmp(a, "-L", 2) == 0 && a[2]) {
            l->opt.libdirs = xrealloc(l->opt.libdirs, (l->opt.nlibdirs + 1) * sizeof(char *));
            l->opt.libdirs[l->opt.nlibdirs++] = (char *)a + 2;
        } else if (strcmp(a, "-l") == 0 && i + 1 < argc) {
            spec_add(&specs, &nspecs, &capspecs, 1, argv[++i], whole_archive,
                     as_needed_state, bstatic_state);
        } else if (strncmp(a, "-l", 2) == 0 && a[2]) {
            spec_add(&specs, &nspecs, &capspecs, 1, (char *)a + 2, whole_archive,
                     as_needed_state, bstatic_state);
        } else if (strcmp(a, "-C") == 0 && i + 1 < argc) {
            const char *dir = argv[++i];
            absolutize_before_chdir(l, specs, nspecs, &script_path);
            if (chdir(dir) != 0) die("cannot change directory to %s: %s", dir, strerror(errno));
        } else if (strcmp(a, "--directory") == 0 && i + 1 < argc) {
            const char *dir = argv[++i];
            absolutize_before_chdir(l, specs, nspecs, &script_path);
            if (chdir(dir) != 0) die("cannot change directory to %s: %s", dir, strerror(errno));
        } else if (strncmp(a, "--directory=", 12) == 0) {
            const char *dir = a + 12;
            absolutize_before_chdir(l, specs, nspecs, &script_path);
            if (chdir(dir) != 0) die("cannot change directory to %s: %s", dir, strerror(errno));
        } else if (strcmp(a, "-(") == 0 || strcmp(a, "--start-group") == 0) {
            spec_add(&specs, &nspecs, &capspecs, 2, NULL, 0, 0, 0);
            group_depth++;
        } else if (strcmp(a, "-)") == 0 || strcmp(a, "--end-group") == 0) {
            if (!group_depth) die("unmatched --end-group");
            spec_add(&specs, &nspecs, &capspecs, 3, NULL, 0, 0, 0);
            group_depth--;
        } else if (strcmp(a, "--start-lib") == 0) {
            spec_add(&specs, &nspecs, &capspecs, 4, NULL, 0, 0, 0);
            lib_depth++;
        } else if (strcmp(a, "--end-lib") == 0) {
            if (!lib_depth) die("unmatched --end-lib");
            spec_add(&specs, &nspecs, &capspecs, 5, NULL, 0, 0, 0);
            lib_depth--;
        } else if (strcmp(a, "--push-state") == 0) {
            if (arg_sp >= (int)ARRAY_SIZE(arg_stack)) die("--push-state nested too deeply");
            arg_stack[arg_sp].whole = whole_archive;
            arg_stack[arg_sp].as_needed = as_needed_state;
            arg_stack[arg_sp].bstatic = bstatic_state;
            arg_sp++;
        } else if (strcmp(a, "--pop-state") == 0) {
            if (arg_sp <= 0) die("--pop-state without --push-state");
            arg_sp--;
            whole_archive = arg_stack[arg_sp].whole;
            as_needed_state = arg_stack[arg_sp].as_needed;
            bstatic_state = arg_stack[arg_sp].bstatic;
        } else if (strcmp(a, "--as-needed") == 0) {
            as_needed_state = 1;
        } else if (strcmp(a, "--no-as-needed") == 0) {
            as_needed_state = 0;
        } else if (strcmp(a, "-Bstatic") == 0 || strcmp(a, "-dn") == 0) {
            bstatic_state = (a[1] == 'B') ? 1 : 0;
        } else if (strcmp(a, "-Bdynamic") == 0 || strcmp(a, "-dy") == 0) {
            bstatic_state = 0;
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
        } else if (strcmp(a, "-static-pie") == 0 || strcmp(a, "--static-pie") == 0) {
            l->opt.static_link = 1;
            l->opt.static_pie = 1;
            l->opt.pie = 1;
            l->opt.no_dynamic_linker = 1;
        } else if (strcmp(a, "--no-dynamic-linker") == 0) {
            l->opt.no_dynamic_linker = 1;
        } else if (strcmp(a, "-r") == 0 || strcmp(a, "-i") == 0 ||
                   strcmp(a, "--relocatable") == 0) {
            l->opt.relocatable = 1;
        } else if ((strcmp(a, "-e") == 0 || strcmp(a, "--entry") == 0 || strcmp(a, "--entry-symbol") == 0) && i + 1 < argc) {
            l->opt.entry = argv[++i];
        } else if (strcmp(a, "-dynamic-linker") == 0 || strcmp(a, "--dynamic-linker") == 0) {
            if (i + 1 < argc) l->opt.dynamic_linker = argv[++i];
        } else if (strncmp(a, "--dynamic-linker=", 17) == 0) {
            l->opt.dynamic_linker = (char *)a + 17;
        } else if (strcmp(a, "--gc-sections") == 0) {
            l->opt.gc_sections = 1;
        } else if (strcmp(a, "--no-gc-sections") == 0) {
            l->opt.gc_sections = 0;
        } else if (strcmp(a, "--gc-keep-exported") == 0) {
            l->opt.gc_keep_exported = 1;
        } else if (strcmp(a, "--print-gc-sections") == 0) {
            l->opt.print_gc_sections = 1;
        } else if (strncmp(a, "--print-gc-sections=", 20) == 0) {
            l->opt.print_gc_sections = 1;
            l->opt.gc_file = (char *)a + 20;
        } else if (strncmp(a, "--icf=", 6) == 0 || strcmp(a, "--icf") == 0) {
            const char *v = a[5] == '=' ? a + 6 : (i + 1 < argc ? argv[++i] : "");
            if (strcmp(v, "all") == 0) l->opt.icf = 2;
            else if (strcmp(v, "safe") == 0) l->opt.icf = 1;
            else if (strcmp(v, "none") == 0) l->opt.icf = 0;
            else die("unknown --icf argument: %s", v);
        } else if (strcmp(a, "--strip-sections") == 0) {
            l->opt.sectionheader = 0;
        } else if (strcmp(a, "--sectionheader") == 0) {
            l->opt.sectionheader = 1;
        } else if (strcmp(a, "--keep-text-section-prefix") == 0) {
            l->opt.keep_text_section_prefix = 1;
        } else if (strcmp(a, "--no-keep-text-section-prefix") == 0) {
            l->opt.keep_text_section_prefix = 0;
        } else if (strcmp(a, "--shuffle-sections") == 0 ||
                   strncmp(a, "--shuffle-sections=", 19) == 0) {
            uint64_t seed = 0;
            if (a[18] == '=') {
                char *end = NULL;
                seed = strtoull(a + 19, &end, 0);
                if (!end || *end != 0) die("invalid --shuffle-sections seed: %s", a + 19);
            } else {
                seed = hash_u64((uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32));
                if (!seed) seed = 1;
            }
            l->opt.shuffle_sections = seed != 0;
            l->opt.shuffle_seed = seed;
        } else if (strcmp(a, "--reverse-sections") == 0) {
            l->opt.reverse_sections = 1;
        } else if (strncmp(a, "--sort-section=", 15) == 0 ||
                   strcmp(a, "--sort-section") == 0) {
            const char *v = a[14] == '=' ? a + 15 : (i + 1 < argc ? argv[++i] : "");
            if (strcmp(v, "name") == 0) l->opt.sort_section = 1;
            else if (strcmp(v, "alignment") == 0) l->opt.sort_section = 2;
            else if (strcmp(v, "none") == 0) l->opt.sort_section = 0;
            else die("unknown --sort-section argument: %s", v);
        } else if (strcmp(a, "--sort-common") == 0) {
            l->opt.sort_common = 1;
        } else if (strcmp(a, "--no-sort-common") == 0) {
            l->opt.sort_common = 0;
        } else if (strcmp(a, "--no-icf") == 0) {
            l->opt.icf = 0;
        } else if (strcmp(a, "--ignore-data-address-equality") == 0) {
            l->opt.ignore_data_address_equality = 1;
        } else if (strcmp(a, "--help") == 0) {
            print_usage(stdout);
            return 0;
        } else if (strcmp(a, "--version") == 0 || strcmp(a, "-V") == 0) {
            printf("tld %s (compatible with GNU ld, x86_64-linux, aarch64-linux, s390x-linux, riscv64-linux, ppc64-linux, loongarch64-linux, sparc64-linux)\n", TLD_VERSION);
            return 0;
        } else if ((strcmp(a, "-h") == 0 || strcmp(a, "--soname") == 0 || strcmp(a, "-soname") == 0) && i + 1 < argc) {
            l->opt.soname = argv[++i];
        } else if (strncmp(a, "--soname=", 9) == 0) {
            l->opt.soname = (char *)a + 9;
        } else if (strncmp(a, "-soname=", 8) == 0) {
            l->opt.soname = (char *)a + 8;
        } else if (strcmp(a, "-E") == 0 || strcmp(a, "--export-dynamic") == 0 ||
                   strcmp(a, "-export-dynamic") == 0) {
            l->opt.export_dynamic = 1;
        } else if (strcmp(a, "--no-export-dynamic") == 0) {
            l->opt.export_dynamic = 0;
        } else if (strcmp(a, "--export-dynamic-symbol") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            strlist_add(&l->export_patterns, &l->nexport_patterns, v, strlen(v));
        } else if (strncmp(a, "--export-dynamic-symbol=", 24) == 0) {
            strlist_add(&l->export_patterns, &l->nexport_patterns, a + 24, strlen(a + 24));
        } else if (strcmp(a, "--export-dynamic-symbol-list") == 0 && i + 1 < argc) {
            load_symbol_patterns(&l->export_patterns, &l->nexport_patterns, argv[++i], 0);
        } else if (strncmp(a, "--export-dynamic-symbol-list=", 29) == 0) {
            load_symbol_patterns(&l->export_patterns, &l->nexport_patterns, a + 29, 0);
        } else if (strcmp(a, "--dynamic-list") == 0 && i + 1 < argc) {
            l->opt.symbolic_kind = 1;
            load_symbol_patterns(&l->export_patterns, &l->nexport_patterns, argv[++i], 1);
        } else if (strncmp(a, "--dynamic-list=", 15) == 0) {
            l->opt.symbolic_kind = 1;
            load_symbol_patterns(&l->export_patterns, &l->nexport_patterns, a + 15, 1);
        } else if (strcmp(a, "--dynamic-list-data") == 0) {
            l->opt.dynamic_list_data = 1;
        } else if (strcmp(a, "--exclude-libs") == 0 && i + 1 < argc) {
            add_exclude_libs(l, argv[++i]);
        } else if (strncmp(a, "--exclude-libs=", 15) == 0) {
            add_exclude_libs(l, a + 15);
        } else if (strcmp(a, "--retain-symbols-file") == 0 && i + 1 < argc) {
            load_retain_symbols(&l->retain_syms, &l->nretain_syms, argv[++i]);
        } else if (strncmp(a, "--retain-symbols-file=", 22) == 0) {
            load_retain_symbols(&l->retain_syms, &l->nretain_syms, a + 22);
        } else if (strcmp(a, "--unique") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            strlist_add(&l->unique_patterns, &l->nunique_patterns, v, strlen(v));
        } else if (strncmp(a, "--unique=", 9) == 0) {
            strlist_add(&l->unique_patterns, &l->nunique_patterns, a + 9, strlen(a + 9));
        } else if (strncmp(a, "--build-id", 10) == 0 && (a[10] == 0 || a[10] == '=')) {
            if (a[10] == '=') {
                const char *v = a + 11;
                if (strcmp(v, "none") == 0) {
                    l->opt.build_id = 0;
                } else {
                    l->opt.build_id = 1;
                    if (strcmp(v, "md5") == 0) l->opt.build_id_style = 1;
                    else if (strcmp(v, "sha1") == 0) l->opt.build_id_style = 2;
                    else if (strcmp(v, "sha256") == 0) l->opt.build_id_style = 3;
                    else if (strcmp(v, "uuid") == 0) l->opt.build_id_style = 4;
                    else if (strcmp(v, "fast") == 0) l->opt.build_id_style = 5;
                    else if ((v[0] == '0') && (v[1] == 'x' || v[1] == 'X') &&
                             v[2] && (strlen(v + 2) % 2) == 0) {
                        const char *h = v + 2;
                        size_t n = strlen(h) / 2;
                        int ok = 1;
                        for (size_t k = 0; k < strlen(h); k++) {
                            char c = h[k];
                            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                                  (c >= 'A' && c <= 'F'))) { ok = 0; break; }
                        }
                        if (!ok) die("invalid --build-id argument: %s", v);
                        uint8_t *bytes = xmalloc(n ? n : 1);
                        for (size_t k = 0; k < n; k++) {
                            char hi = h[2 * k], lo = h[2 * k + 1];
                            unsigned hv = (hi <= '9') ? (unsigned)(hi - '0') :
                                          (unsigned)((hi | 32) - 'a' + 10);
                            unsigned lv = (lo <= '9') ? (unsigned)(lo - '0') :
                                          (unsigned)((lo | 32) - 'a' + 10);
                            bytes[k] = (uint8_t)((hv << 4) | lv);
                        }
                        l->opt.build_id_style = 6;
                        l->opt.build_id_hex = bytes;
                        l->opt.build_id_hex_len = n;
                    } else {
                        die("invalid --build-id argument: %s", v);
                    }
                }
            } else {
                l->opt.build_id = 1;
                l->opt.build_id_style = 0;
            }
        } else if (strcmp(a, "--no-build-id") == 0) {
            l->opt.build_id = 0;
        } else if (strcmp(a, "--compress-debug-sections") == 0 && i + 1 < argc) {
            parse_compress_debug(l, argv[++i]);
        } else if (strncmp(a, "--compress-debug-sections=", 26) == 0) {
            parse_compress_debug(l, a + 26);
        } else if (strcmp(a, "--separate-debug-file") == 0) {
            l->opt.separate_debug_file = 1;
        } else if (strncmp(a, "--separate-debug-file=", 22) == 0) {
            l->opt.separate_debug_file = 1;
            l->opt.debug_file = a + 22;
        } else if (strcmp(a, "--no-separate-debug-file") == 0) {
            l->opt.separate_debug_file = 0;
        } else if (strcmp(a, "--detach") == 0) {
            l->opt.detach = 1;
        } else if (strcmp(a, "--no-detach") == 0) {
            l->opt.detach = 0;
        } else if (strcmp(a, "--gdb-index") == 0) {
            l->opt.gdb_index = 1;
        } else if (strcmp(a, "--compact-debug") == 0) {
            l->opt.compact_debug = 1;
        } else if (strcmp(a, "--version-script") == 0 && i + 1 < argc) {
            l->opt.version_script = argv[++i];
        } else if (strncmp(a, "--version-script=", 17) == 0) {
            l->opt.version_script = (char *)a + 17;
        } else if (strcmp(a, "--undefined-version") == 0) {
            l->opt.undefined_version = 1;
        } else if (strcmp(a, "--no-undefined-version") == 0) {
            l->opt.undefined_version = 0;
        } else if (strcmp(a, "-t") == 0 || strcmp(a, "--trace") == 0) {
            l->opt.trace = 1;
        } else if (strcmp(a, "-y") == 0 || strcmp(a, "--trace-symbol") == 0) {
            if (i + 1 < argc) {
                l->opt.trace_syms = xrealloc(l->opt.trace_syms, (l->opt.ntrace_syms + 1) * sizeof(char *));
                l->opt.trace_syms[l->opt.ntrace_syms++] = argv[++i];
            }
        } else if (strncmp(a, "--trace-symbol=", 15) == 0) {
            l->opt.trace_syms = xrealloc(l->opt.trace_syms, (l->opt.ntrace_syms + 1) * sizeof(char *));
            l->opt.trace_syms[l->opt.ntrace_syms++] = (char *)a + 15;
        } else if (strncmp(a, "-y", 2) == 0 && a[2]) {
            l->opt.trace_syms = xrealloc(l->opt.trace_syms, (l->opt.ntrace_syms + 1) * sizeof(char *));
            l->opt.trace_syms[l->opt.ntrace_syms++] = (char *)a + 2;
        } else if (strcmp(a, "--no-threads") == 0) {
            l->opt.thread_count = 1;
        } else if (strncmp(a, "--threads=", 10) == 0 || strncmp(a, "--thread-count=", 15) == 0) {
            const char *v = a[9] == '=' ? a + 10 : a + 15;
            int n = atoi(v);
            if (n < 1) die("invalid thread count: %s", v);
            l->opt.thread_count = n;
        } else if (strcmp(a, "--threads") == 0 || strcmp(a, "--thread-count") == 0) {
            if (i + 1 >= argc) die("%s needs an argument", a);
            int n = atoi(argv[++i]);
            if (n < 1) die("invalid thread count: %s", argv[i]);
            l->opt.thread_count = n;
        } else if (strcmp(a, "--fork") == 0) {
            l->opt.fork = 1;
        } else if (strcmp(a, "--no-fork") == 0) {
            l->opt.fork = 0;
        } else if (strcmp(a, "--noinhibit-exec") == 0) {
            l->opt.noinhibit_exec = 1;
        } else if (strcmp(a, "--fatal-warnings") == 0) {
            l->opt.fatal_warnings = 1;
        } else if (strcmp(a, "--no-fatal-warnings") == 0) {
            l->opt.fatal_warnings = 0;
        } else if (strcmp(a, "-w") == 0 || strcmp(a, "--no-warnings") == 0) {
            l->opt.no_warnings = 1;
        } else if (strcmp(a, "--warn-common") == 0) {
            l->opt.warn_common = 1;
        } else if (strcmp(a, "--no-warn-common") == 0) {
            l->opt.warn_common = 0;
        } else if (strcmp(a, "--warn-once") == 0) {
            /* accepted and ignored, matching mold 3.1.0 */
        } else if (strcmp(a, "--color-diagnostics") == 0) {
            l->opt.has_color = 1;
            l->opt.color = -1;
        } else if (strncmp(a, "--color-diagnostics=", 20) == 0) {
            const char *v = a + 20;
            l->opt.has_color = 1;
            if (strcmp(v, "always") == 0) l->opt.color = 1;
            else if (strcmp(v, "never") == 0) l->opt.color = 0;
            else if (strcmp(v, "auto") == 0) l->opt.color = -1;
            else die("invalid --color-diagnostics argument: %s", v);
        } else if (strcmp(a, "--no-color-diagnostics") == 0) {
            l->opt.has_color = 1;
            l->opt.color = 0;
        } else if (strcmp(a, "--demangle") == 0) {
            l->opt.demangle = 1;
        } else if (strcmp(a, "--no-demangle") == 0) {
            l->opt.demangle = 0;
        } else if (strcmp(a, "--quick-exit") == 0) {
            l->opt.quick_exit = 1;
        } else if (strcmp(a, "--no-quick-exit") == 0) {
            l->opt.quick_exit = 0;
        } else if (strcmp(a, "--print-icf-sections") == 0) {
            l->opt.print_icf_sections = 1;
        } else if (strncmp(a, "--print-icf-sections=", 21) == 0) {
            l->opt.print_icf_sections = 1;
            l->opt.icf_file = (char *)a + 21;
        } else if (strcmp(a, "--fat-lto-objects") == 0) {
            l->opt.fat_lto_objects = 1;
        } else if (strcmp(a, "--no-fat-lto-objects") == 0) {
            l->opt.fat_lto_objects = 0;
        } else if (strcmp(a, "--chroot") == 0) {
            if (i + 1 >= argc) die("--chroot needs an argument");
            l->opt.chroot_dir = argv[++i];
        } else if (strncmp(a, "--chroot=", 9) == 0) {
            l->opt.chroot_dir = a + 9;
        } else if (strcmp(a, "--sysroot") == 0) {
            if (i + 1 >= argc) die("--sysroot needs an argument");
            l->opt.sysroot = argv[++i];
        } else if (strncmp(a, "--sysroot=", 10) == 0) {
            l->opt.sysroot = a + 10;
        } else if (strcmp(a, "-M") == 0 || strcmp(a, "--print-map") == 0) {
            l->opt.print_map = 1;
        } else if (strcmp(a, "--Map") == 0 && i + 1 < argc) {
            l->opt.map_file = argv[++i];
        } else if (strncmp(a, "--Map=", 6) == 0) {
            l->opt.map_file = (char *)a + 6;
        } else if (strcmp(a, "--dependency-file") == 0 && i + 1 < argc) {
            l->opt.dependency_file = argv[++i];
        } else if (strncmp(a, "--dependency-file=", 18) == 0) {
            l->opt.dependency_file = (char *)a + 18;
        } else if (strcmp(a, "--oformat") == 0 && i + 1 < argc) {
            const char *fmt = argv[++i];
            if (strcmp(fmt, "binary") != 0) die("--oformat: %s is not supported", fmt);
            l->opt.oformat_binary = 1;
        } else if (strncmp(a, "--oformat=", 10) == 0) {
            const char *fmt = a + 10;
            if (strcmp(fmt, "binary") != 0) die("--oformat: %s is not supported", fmt);
            l->opt.oformat_binary = 1;
        } else if (strcmp(a, "--stats") == 0 || strcmp(a, "--perf") == 0) {
            l->opt.stats = 1;
        } else if ((strcmp(a, "-u") == 0 || strcmp(a, "--undefined") == 0) && i + 1 < argc) {
            l->undefined_syms = xrealloc(l->undefined_syms, (l->nundefined_syms + 1) * sizeof(char *));
            l->undefined_syms[l->nundefined_syms++] = argv[++i];
        } else if (strncmp(a, "--undefined=", 12) == 0) {
            l->undefined_syms = xrealloc(l->undefined_syms, (l->nundefined_syms + 1) * sizeof(char *));
            l->undefined_syms[l->nundefined_syms++] = (char *)a + 12;
        } else if (strncmp(a, "-u", 2) == 0 && a[2]) {
            l->undefined_syms = xrealloc(l->undefined_syms, (l->nundefined_syms + 1) * sizeof(char *));
            l->undefined_syms[l->nundefined_syms++] = (char *)a + 2;
        } else if (strcmp(a, "--require-defined") == 0 && i + 1 < argc) {
            l->require_defined = xrealloc(l->require_defined, (l->nrequire_defined + 1) * sizeof(char *));
            l->require_defined[l->nrequire_defined++] = argv[++i];
        } else if (strncmp(a, "--require-defined=", 18) == 0) {
            l->require_defined = xrealloc(l->require_defined, (l->nrequire_defined + 1) * sizeof(char *));
            l->require_defined[l->nrequire_defined++] = (char *)a + 18;
        } else if (strcmp(a, "--no-undefined") == 0) {
            l->opt.undefined_ok = 0;
        } else if (strcmp(a, "--unresolved-symbols=ignore-all") == 0 ||
                   strcmp(a, "--unresolved-symbols=ignore-in-object-files") == 0 ||
                   strcmp(a, "--unresolved-symbols=ignore-in-shared-libs") == 0) {
            l->opt.undefined_ok = 1;
        } else if (strncmp(a, "--unresolved-symbols=", 22) == 0) {
            l->opt.undefined_ok = 0;
        } else if (strcmp(a, "--wrap") == 0 && i + 1 < argc) {
            const char *w = argv[++i];
            l->wrap_syms = xrealloc(l->wrap_syms, (l->nwrap_syms + 1) * sizeof(char *));
            l->wrap_names = xrealloc(l->wrap_names, (l->nwrap_syms + 1) * sizeof(char *));
            size_t wl = strlen(w);
            char *wn = xmalloc(wl + 8);
            snprintf(wn, wl + 8, "__wrap_%s", w);
            l->wrap_syms[l->nwrap_syms] = (char *)w;
            l->wrap_names[l->nwrap_syms] = wn;
            l->nwrap_syms++;
        } else if (strncmp(a, "--wrap=", 7) == 0) {
            const char *w = a + 7;
            l->wrap_syms = xrealloc(l->wrap_syms, (l->nwrap_syms + 1) * sizeof(char *));
            l->wrap_names = xrealloc(l->wrap_names, (l->nwrap_syms + 1) * sizeof(char *));
            size_t wl = strlen(w);
            char *wn = xmalloc(wl + 8);
            snprintf(wn, wl + 8, "__wrap_%s", w);
            l->wrap_syms[l->nwrap_syms] = (char *)w;
            l->wrap_names[l->nwrap_syms] = wn;
            l->nwrap_syms++;
        } else if (strcmp(a, "--defsym") == 0 && i + 1 < argc) {
            defsym_add(l, argv[++i]);
        } else if (strncmp(a, "--defsym=", 9) == 0) {
            defsym_add(l, a + 9);
        } else if (strcmp(a, "--whole-archive") == 0 || strcmp(a, "-whole-archive") == 0) {
            whole_archive = 1;
        } else if (strcmp(a, "--no-whole-archive") == 0 || strcmp(a, "-no-whole-archive") == 0) {
            whole_archive = 0;
        } else if (strcmp(a, "-n") == 0 || strcmp(a, "--nmagic") == 0) {
            l->opt.nmagic = 1;
        } else if (strcmp(a, "--no-nmagic") == 0) {
            l->opt.nmagic = 0;
        } else if (strcmp(a, "-N") == 0 || strcmp(a, "--omagic") == 0) {
            l->opt.omagic = 1;
        } else if (strcmp(a, "--no-omagic") == 0) {
            l->opt.omagic = 0;
        } else if (strcmp(a, "--mmap-output-file") == 0) {
            l->opt.mmap_output_mode = 1;
        } else if (strcmp(a, "--no-mmap-output-file") == 0) {
            l->opt.mmap_output_mode = 2;
        } else if (strcmp(a, "--repro") == 0) {
            l->opt.repro = 1;
        } else if (strcmp(a, "--image-base") == 0 && i + 1 < argc) {
            l->opt.image_base = parse_addr_value(argv[++i], "--image-base");
            l->opt.image_base_set = 1;
        } else if (strncmp(a, "--image-base=", 13) == 0) {
            l->opt.image_base = parse_addr_value(a + 13, "--image-base");
            l->opt.image_base_set = 1;
        } else if ((strcmp(a, "--section-start") == 0) && i + 1 < argc) {
            parse_section_start(l, argv[++i], "--section-start");
        } else if (strncmp(a, "--section-start=", 16) == 0) {
            parse_section_start(l, a + 16, "--section-start");
        } else if (strcmp(a, "--Ttext") == 0 && i + 1 < argc) {
            set_section_start(l, ".text", parse_addr_value(argv[++i], "--Ttext"), "--Ttext");
        } else if (strncmp(a, "--Ttext=", 8) == 0) {
            set_section_start(l, ".text", parse_addr_value(a + 8, "--Ttext"), "--Ttext");
        } else if (strcmp(a, "--Tdata") == 0 && i + 1 < argc) {
            set_section_start(l, ".data", parse_addr_value(argv[++i], "--Tdata"), "--Tdata");
        } else if (strncmp(a, "--Tdata=", 8) == 0) {
            set_section_start(l, ".data", parse_addr_value(a + 8, "--Tdata"), "--Tdata");
        } else if (strcmp(a, "--Tbss") == 0 && i + 1 < argc) {
            set_section_start(l, ".bss", parse_addr_value(argv[++i], "--Tbss"), "--Tbss");
        } else if (strncmp(a, "--Tbss=", 7) == 0) {
            set_section_start(l, ".bss", parse_addr_value(a + 7, "--Tbss"), "--Tbss");
        } else if (strcmp(a, "--Ttext-segment") == 0 && i + 1 < argc) {
            l->opt.image_base = parse_addr_value(argv[++i], "--Ttext-segment");
            l->opt.image_base_set = 1;
        } else if (strncmp(a, "--Ttext-segment=", 16) == 0) {
            l->opt.image_base = parse_addr_value(a + 16, "--Ttext-segment");
            l->opt.image_base_set = 1;
        } else if (strcmp(a, "--spare-dynamic-tags") == 0 && i + 1 < argc) {
            l->opt.spare_dynamic_tags = (size_t)parse_addr_value(argv[++i], "--spare-dynamic-tags");
        } else if (strncmp(a, "--spare-dynamic-tags=", 21) == 0) {
            l->opt.spare_dynamic_tags = (size_t)parse_addr_value(a + 21, "--spare-dynamic-tags");
        } else if (strcmp(a, "--spare-program-headers") == 0 && i + 1 < argc) {
            l->opt.spare_program_headers = (size_t)parse_addr_value(argv[++i], "--spare-program-headers");
        } else if (strncmp(a, "--spare-program-headers=", 24) == 0) {
            l->opt.spare_program_headers = (size_t)parse_addr_value(a + 24, "--spare-program-headers");
        } else if (strcmp(a, "--rosegment") == 0) {
            l->opt.noseparate_code = 0;
        } else if (strcmp(a, "--no-rosegment") == 0) {
            l->opt.noseparate_code = 1;
        } else if (strcmp(a, "--package-metadata") == 0 && i + 1 < argc) {
            l->opt.package_metadata = argv[++i];
        } else if (strncmp(a, "--package-metadata=", 19) == 0) {
            l->opt.package_metadata = a + 19;
        } else if (strcmp(a, "-T") == 0 && i + 1 < argc) {
            script_path = argv[++i];
        } else if (strncmp(a, "-T", 2) == 0 && a[2]) {
            script_path = (char *)a + 2;
        } else if (strcmp(a, "--script") == 0 && i + 1 < argc) {
            script_path = argv[++i];
        } else if (strncmp(a, "--script=", 9) == 0) {
            script_path = (char *)a + 9;
        } else if (strcmp(a, "--default-script") == 0 && i + 1 < argc) {
            script_is_default = 1;
            script_path = argv[++i];
        } else if (strncmp(a, "--default-script=", 17) == 0) {
            script_is_default = 1;
            script_path = (char *)a + 17;
        } else if (strcmp(a, "-r") == 0 || strcmp(a, "--relocatable") == 0) {
            /* accepted; not implemented */
        } else if (strcmp(a, "-s") == 0 || strcmp(a, "--strip-all") == 0) {
            l->opt.emit_symtab = 0;
            l->opt.strip_debug = 1;
        } else if (strcmp(a, "-S") == 0 || strcmp(a, "--strip-debug") == 0) {
            l->opt.strip_debug = 1;
        } else if (strcmp(a, "-x") == 0 || strcmp(a, "--discard-all") == 0) {
            l->opt.discard_all = 1;
            l->opt.discard_none = 0;
        } else if (strcmp(a, "-X") == 0 || strcmp(a, "--discard-locals") == 0) {
            l->opt.discard_locals = 1;
            l->opt.discard_none = 0;
        } else if (strcmp(a, "--discard-none") == 0) {
            l->opt.discard_all = 0;
            l->opt.discard_locals = 0;
            l->opt.discard_none = 1;
        } else if (strcmp(a, "--strip-discarded") == 0) {
            l->opt.strip_discarded = 1;
        } else if (strcmp(a, "--no-strip-discarded") == 0) {
            l->opt.strip_discarded = 0;
        } else if (strcmp(a, "--allow-multiple-definition") == 0) {
            l->opt.allow_multiple_defs = 1;
        } else if (strncmp(a, "--pack-dyn-relocs=", 18) == 0) {
            const char *v = a + 18;
            if (strcmp(v, "relr") == 0) l->opt.pack_dyn_relocs = 1;
            else if (strcmp(v, "none") == 0) l->opt.pack_dyn_relocs = 0;
            else die("--pack-dyn-relocs=%s is not supported (only relr and none)", v);
        } else if (strcmp(a, "--pack-dyn-relocs") == 0) {
            l->opt.pack_dyn_relocs = 1;
        } else if (strcmp(a, "--emit-relocs") == 0 || strcmp(a, "-q") == 0) {
            l->opt.emit_relocs = 1;
        } else if (strcmp(a, "--zero-to-bss") == 0) {
            l->opt.zero_to_bss = 1;
        } else if (strcmp(a, "--no-zero-to-bss") == 0) {
            l->opt.zero_to_bss = 0;
        } else if ((strcmp(a, "-z") == 0 && i + 1 < argc) ||
                   (strncmp(a, "-z", 2) == 0 && a[2])) {
            const char *z = a[2] ? a + 2 : argv[++i];
            if (strcmp(z, "now") == 0) l->opt.now = 1;
            else if (strcmp(z, "relro") == 0) l->opt.relro = 1;
            else if (strcmp(z, "norelro") == 0) l->opt.relro = 0;
            else if (strcmp(z, "lazy") == 0) l->opt.now = 0;
            else if (strncmp(z, "compress-debug-sections=", 24) == 0)
                parse_compress_debug(l, z + 24);
            else if (strcmp(z, "rodynamic") == 0) l->opt.rodynamic = 1;
            else if (strcmp(z, "global") == 0) l->opt.flags1_extra |= 0x00000002u;
            else if (strcmp(z, "initfirst") == 0) l->opt.flags1_extra |= 0x00000020u;
            else if (strcmp(z, "interpose") == 0) l->opt.flags1_extra |= 0x00000400u;
            else if (strcmp(z, "nodelete") == 0) l->opt.flags1_extra |= 0x00000008u;
            else if (strcmp(z, "nodlopen") == 0) l->opt.flags1_extra |= 0x00000040u;
            else if (strcmp(z, "nodump") == 0) l->opt.flags1_extra |= 0x00001000u;
            else if (strcmp(z, "origin") == 0) l->opt.z_origin = 1;
            else if (strcmp(z, "nodefaultlib") == 0) l->opt.z_nodefaultlib = 1;
            else if (strcmp(z, "nocopyreloc") == 0) l->opt.nocopyreloc = 1;
            else if (strcmp(z, "rewrite-endbr") == 0) l->opt.rewrite_endbr = 1;
            else if (strcmp(z, "norewrite-endbr") == 0) l->opt.rewrite_endbr = 0;
            else if (strcmp(z, "start-stop-visibility=protected") == 0) l->opt.start_stop_protected = 1;
            else if (strcmp(z, "start-stop-visibility=hidden") == 0) l->opt.start_stop_protected = 0;
            else if (strcmp(z, "pack-relative-relocs") == 0) l->opt.pack_dyn_relocs = 1;
            else if (strcmp(z, "nopack-relative-relocs") == 0) l->opt.pack_dyn_relocs = 0;
            else if (strcmp(z, "execstack") == 0 ||
                     strcmp(z, "execstack-noerror") == 0) l->opt.execstack = 1;
            else if (strcmp(z, "noexecstack") == 0) l->opt.execstack = 0;
            else if (strcmp(z, "execstack-if-needed") == 0) l->opt.execstack = 2;
            else if (strcmp(z, "defs") == 0) l->opt.undefined_ok = 0;
            else if (strcmp(z, "undefs") == 0) l->opt.undefined_ok = 1;
            else if (strcmp(z, "separate-loadable-segments") == 0 ||
                     strcmp(z, "separate-code") == 0) l->opt.noseparate_code = 0;
            else if (strcmp(z, "noseparate-code") == 0) l->opt.noseparate_code = 1;
            else if (strncmp(z, "max-page-size=", 14) == 0) {
                uint64_t v = parse_addr_value(z + 14, "-z max-page-size");
                if (!v || (v & (v - 1))) die("-z max-page-size: not a power of two");
                l->opt.max_page_size = v;
            } else if (strncmp(z, "common-page-size=", 17) == 0) {
                uint64_t v = parse_addr_value(z + 17, "-z common-page-size");
                if (!v || (v & (v - 1))) die("-z common-page-size: not a power of two");
                l->opt.common_page_size = v;
            } else if (strncmp(z, "stack-size=", 11) == 0) {
                l->opt.stack_size = parse_addr_value(z + 11, "-z stack-size");
            } else if (strcmp(z, "text") == 0) l->opt.text_mode = 1;
            else if (strcmp(z, "notext") == 0 || strcmp(z, "textoff") == 0) l->opt.text_mode = 0;
            else if (strcmp(z, "sectionheader") == 0) l->opt.sectionheader = 1;
            else if (strcmp(z, "nosectionheader") == 0) l->opt.sectionheader = 0;
            else if (strcmp(z, "keep-text-section-prefix") == 0) l->opt.keep_text_section_prefix = 1;
            else if (strcmp(z, "nokeep-text-section-prefix") == 0) l->opt.keep_text_section_prefix = 0;
        } else if (strcmp(a, "-m") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "aarch64linux") == 0 || strcmp(m, "aarch64elf") == 0 ||
                strcmp(m, "arm64") == 0) {
                l->machine = EM_AARCH64;
            } else if (strcmp(m, "aarch64elfb") == 0) {
                die("big-endian AArch64 output is not supported yet");
            } else if (strcmp(m, "elf64lriscv") == 0 || strcmp(m, "elf64riscv") == 0 ||
                       strcmp(m, "riscv64") == 0 || strcmp(m, "riscv64linux") == 0) {
                l->machine = EM_RISCV;
            } else if (strcmp(m, "elf64briscv") == 0 || strcmp(m, "riscv64be") == 0) {
                die("big-endian RISC-V output is not supported yet");
            } else if (strcmp(m, "elf32lriscv") == 0 || strcmp(m, "elf32riscv") == 0 ||
                       strcmp(m, "riscv32") == 0 || strcmp(m, "riscv32linux") == 0) {
                die("32-bit RISC-V output is not supported yet");
            } else if (strcmp(m, "elf32briscv") == 0 || strcmp(m, "riscv32be") == 0) {
                die("big-endian RISC-V output is not supported yet");            } else if (strcmp(m, "elf64ppc") == 0 || strcmp(m, "ppc64") == 0) {
                l->machine = EM_PPC64;
                l->be = 1;
                l->be_set = 1;
            } else if (strcmp(m, "elf64lppc") == 0 || strcmp(m, "ppc64le") == 0) {
                l->machine = EM_PPC64;
                l->be = 0;
                l->be_set = 1;
            } else if (strcmp(m, "elf32ppc") == 0) {
                die("32-bit PowerPC (elf32ppc) target is not supported yet");            } else if (strcmp(m, "elf64_sparc") == 0 || strcmp(m, "sparc64") == 0 || strcmp(m, "sparcv9") == 0) {
                l->machine = EM_SPARCV9;
                l->be = 1;
                l->be_set = 1;
            } else if (strcmp(m, "elf32_sparc") == 0) {
                die("32-bit SPARC (elf32_sparc) target is not supported yet");            } else if (strcmp(m, "elf_x86_64") == 0 || strcmp(m, "x86_64linux") == 0) {
                l->machine = EM_X86_64;
            } else if (strcmp(m, "elf64_s390") == 0 || strcmp(m, "s390xlinux") == 0) {
                l->machine = EM_S390;
            } else if (strcmp(m, "elf64loongarch") == 0 || strcmp(m, "loongarch64") == 0) {
                l->machine = EM_LOONGARCH;
            } else if (strcmp(m, "elf32loongarch") == 0) {
                die("32-bit LoongArch output is not supported yet");
            } else {
                die("unsupported target '%s'", m);
            }
        } else if (strncmp(a, "-m", 2) == 0 && a[2]) {
            const char *m = a + 2;
            if (strcmp(m, "aarch64linux") == 0 || strcmp(m, "aarch64elf") == 0 ||
                strcmp(m, "arm64") == 0) {
                l->machine = EM_AARCH64;
            } else if (strcmp(m, "aarch64elfb") == 0) {
                die("big-endian AArch64 output is not supported yet");
            } else if (strcmp(m, "elf64lriscv") == 0 || strcmp(m, "elf64riscv") == 0 ||
                       strcmp(m, "riscv64") == 0 || strcmp(m, "riscv64linux") == 0) {
                l->machine = EM_RISCV;
            } else if (strcmp(m, "elf64briscv") == 0 || strcmp(m, "riscv64be") == 0) {
                die("big-endian RISC-V output is not supported yet");
            } else if (strcmp(m, "elf32lriscv") == 0 || strcmp(m, "elf32riscv") == 0 ||
                       strcmp(m, "riscv32") == 0 || strcmp(m, "riscv32linux") == 0) {
                die("32-bit RISC-V output is not supported yet");
            } else if (strcmp(m, "elf32briscv") == 0 || strcmp(m, "riscv32be") == 0) {
                die("big-endian RISC-V output is not supported yet");            } else if (strcmp(m, "elf64ppc") == 0 || strcmp(m, "ppc64") == 0) {
                l->machine = EM_PPC64;
                l->be = 1;
                l->be_set = 1;
            } else if (strcmp(m, "elf64lppc") == 0 || strcmp(m, "ppc64le") == 0) {
                l->machine = EM_PPC64;
                l->be = 0;
                l->be_set = 1;
            } else if (strcmp(m, "elf32ppc") == 0) {
                die("32-bit PowerPC (elf32ppc) target is not supported yet");            } else if (strcmp(m, "elf64_sparc") == 0 || strcmp(m, "sparc64") == 0 || strcmp(m, "sparcv9") == 0) {
                l->machine = EM_SPARCV9;
                l->be = 1;
                l->be_set = 1;
            } else if (strcmp(m, "elf32_sparc") == 0) {
                die("32-bit SPARC (elf32_sparc) target is not supported yet");            } else if (strcmp(m, "elf_x86_64") == 0 || strcmp(m, "x86_64linux") == 0) {
                l->machine = EM_X86_64;
            } else if (strcmp(m, "elf64_s390") == 0 || strcmp(m, "s390xlinux") == 0) {
                l->machine = EM_S390;
            } else if (strcmp(m, "elf64loongarch") == 0 || strcmp(m, "loongarch64") == 0) {
                l->machine = EM_LOONGARCH;
            } else if (strcmp(m, "elf32loongarch") == 0) {
                die("32-bit LoongArch output is not supported yet");
            } else {
                die("unsupported target '%s'", m);
            }
        } else if (strcmp(a, "-plugin") == 0 && i + 1 < argc) {
            l->opt.lto_plugin = argv[++i];
        } else if (strncmp(a, "-plugin=", 8) == 0) {
            l->opt.lto_plugin = (char *)a + 8;
        } else if (strncmp(a, "-plugin-opt=", 11) == 0) {
            /* ignore */
        } else if (strncmp(a, "--hash-style=", 13) == 0) {
            const char *v = a + 13;
            l->opt.hash_gnu = (strcmp(v, "gnu") == 0 || strcmp(v, "both") == 0);
            l->opt.hash_sysv = (strcmp(v, "sysv") == 0 || strcmp(v, "both") == 0);
        } else if (strcmp(a, "--relax") == 0) {
            l->opt.relax = 1;
        } else if (strcmp(a, "--no-relax") == 0) {
            l->opt.relax = 0;
        } else if (strcmp(a, "--warn-rwx-segments") == 0) {
            l->opt.rwx_warn = 1;
        } else if (strcmp(a, "--no-warn-rwx-segments") == 0) {
            l->opt.rwx_warn = 0;
        } else if (strcmp(a, "--error-rwx-segments") == 0) {
            l->opt.rwx_error = 1;
        } else if (strcmp(a, "--no-error-rwx-segments") == 0) {
            l->opt.rwx_error = 0;
        } else if (strcmp(a, "--warn-textrel") == 0) {
            l->opt.warn_textrel = 1;
        } else if (strcmp(a, "--no-warn-textrel") == 0 ||
                   strcmp(a, "--no-warn-shared-textrel") == 0) {
            l->opt.warn_textrel = 0;
        } else if (strcmp(a, "--warn-shared-textrel") == 0) {
            l->opt.warn_textrel = 2;
        } else if (strcmp(a, "--eh-frame-hdr") == 0) {
            l->opt.eh_frame_hdr = 1;
        } else if (strcmp(a, "--no-eh-frame-hdr") == 0) {
            l->opt.eh_frame_hdr = 0;
        } else if (strcmp(a, "-v") == 0 || strcmp(a, "--verbose") == 0) {
            /* accepted, ignored */
        } else if (strncmp(a, "-", 1) == 0) {
            /* unknown option: ignore to stay compatible with driver invocations */
        } else {
            spec_add(&specs, &nspecs, &capspecs, 0, (char *)a, whole_archive,
                     as_needed_state, bstatic_state);
        }
    }
    if (group_depth) die("unterminated --start-group");
    if (lib_depth) die("unterminated --start-lib");
    if (l->nretain_syms) {
        l->opt.emit_symtab = 1;
        l->opt.discard_all = 0;
    }

    if (l->opt.has_color) {
        tld_color_diagnostics = l->opt.color;
    }
    tld_fatal_warnings = l->opt.fatal_warnings;
    tld_no_warnings = l->opt.no_warnings;
    if (l->opt.thread_count > 0) req_threads = l->opt.thread_count;
    const char *tw = getenv("TLD_WORKERS");
    if (tw && *tw) {
        int cap = atoi(tw);
        if (cap < 1) cap = 1;
        if (req_threads == 0 || req_threads > cap) req_threads = cap;
    }
    if (l->opt.fork) {
        fflush(NULL);
        pid_t pid = fork();
        if (pid < 0) die("fork: %s", strerror(errno));
        if (pid > 0) {
            sym_stats_disable();
            int st = 0;
            while (waitpid(pid, &st, 0) < 0) {
                if (errno != EINTR) break;
            }
            if (WIFEXITED(st)) return WEXITSTATUS(st);
            if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
            return 1;
        }
    }
    if (l->opt.chroot_dir) {
        if (chroot(l->opt.chroot_dir) != 0)
            die("chroot %s: %s", l->opt.chroot_dir, strerror(errno));
        if (chdir("/") != 0) die("chdir /: %s", strerror(errno));
    }
    pool_init(pool_resolve_threads(req_threads) - 1);

    if (l->opt.version_script)
        version_parse_script(l, l->opt.version_script);

    if (script_path && (nspecs == capspecs)) {
        capspecs = capspecs ? capspecs * 2 : 32;
        specs = xrealloc(specs, capspecs * sizeof(InputSpec));
    }
    if (script_path) {
        l->script = script_load(l, script_path, script_is_default);
        Script *sc = l->script;
        for (size_t si = 0; si < script_ninputs(sc); si++) {
            ScriptInput *in = script_input(sc, si);
            if (nspecs == capspecs) {
                capspecs = capspecs ? capspecs * 2 : 32;
                specs = xrealloc(specs, capspecs * sizeof(InputSpec));
            }
            if (in->is_lib) {
                specs[nspecs].kind = 1;
                specs[nspecs].s = in->spec;
            } else {
                char *p;
                if (in->spec[0] == '/') p = xstrdup(in->spec);
                else p = path_join(script_input_dir(sc), in->spec);
                if (access(p, R_OK) != 0 && access(in->spec, R_OK) == 0) {
                    free(p);
                    p = xstrdup(in->spec);
                }
                specs[nspecs].kind = 0;
                specs[nspecs].s = p;
            }
            specs[nspecs].whole = 0;
            specs[nspecs].as_needed = 0;
            specs[nspecs].bstatic = 0;
            nspecs++;
        }
    }

    prof_init();
    PendingList pl = {0};
    MapItem *mapitems = xcalloc(nspecs ? nspecs : 1, sizeof(MapItem));
    for (size_t i = 0; i < nspecs; i++) {
        mapitems[i].whole = specs[i].whole;
        if (specs[i].kind == 0) {
            char *sr = sysroot_prefix(l, specs[i].s);
            mapitems[i].path = sr ? sr : specs[i].s;
        } else if (specs[i].kind == 1) {
            mapitems[i].path = resolve_lib(l, specs[i].s, specs[i].bstatic);
        } else {
            mapitems[i].path = NULL;
        }
    }
    map_output_stat_ok = 0;
    if (l->opt.output) {
        struct stat ost;
        if (stat(l->opt.output, &ost) == 0) {
            map_output_dev = ost.st_dev;
            map_output_ino = ost.st_ino;
            map_output_stat_ok = 1;
        }
    }
    {
        /* A path listed more than once (an archive repeated in a --start-group
           or a library named twice) is mapped once and every occurrence shares
           the bytes. Each occurrence keeps its own InputFile/Archive so link
           order semantics stay the same. */
        MapPathIdx *bypath = xmalloc((nspecs ? nspecs : 1) * sizeof(MapPathIdx));
        for (size_t i = 0; i < nspecs; i++) {
            bypath[i].path = mapitems[i].path;
            bypath[i].idx = i;
        }
        qsort(bypath, nspecs, sizeof(MapPathIdx), cmp_map_path);
        size_t *canon = xcalloc(nspecs ? nspecs : 1, sizeof(size_t));
        MapItem *uitems = xcalloc(nspecs ? nspecs : 1, sizeof(MapItem));
        size_t nuniq = 0;
        for (size_t k = 0; k < nspecs; k++) {
            size_t i = bypath[k].idx;
            if (mapitems[i].path && k > 0 && bypath[k - 1].path &&
                strcmp(bypath[k - 1].path, mapitems[i].path) == 0) {
                canon[i] = canon[bypath[k - 1].idx];
                continue;
            }
            canon[i] = nuniq;
            uitems[nuniq].path = mapitems[i].path;
            uitems[nuniq].whole = mapitems[i].whole;
            nuniq++;
        }
        free(bypath);
        pool_parallel(map_item_task, uitems, nuniq);
        for (size_t i = 0; i < nspecs; i++) {
            MapItem *u = &uitems[canon[i]];
            mapitems[i].data = u->data;
            mapitems[i].size = u->size;
            mapitems[i].is_lto = u->is_lto;
            mapitems[i].is_mmap = u->is_mmap;
            mapitems[i].map_shared = u->map_shared;
            mapitems[i].map_dev = u->map_dev;
            mapitems[i].map_ino = u->map_ino;
            mapitems[i].map_mtime_ns = u->map_mtime_ns;
            mapitems[i].ok = u->ok;
            mapitems[i].err = u->err;
        }
        /* repeated paths share one mapping; flag them so it is released only
           after every input that still points at it has been expanded */
        if (nuniq) {
            size_t *uses = xcalloc(nuniq, sizeof(size_t));
            for (size_t k = 0; k < nspecs; k++) uses[canon[k]]++;
            for (size_t k = 0; k < nspecs; k++)
                if (uses[canon[k]] > 1) mapitems[k].map_shared = 1;
            free(uses);
        }
        free(canon);
        free(uitems);
    }
    for (size_t i = 0; i < nspecs; i++) {
        if (!mapitems[i].ok)
            die("cannot open %s: %s", mapitems[i].path, strerror(mapitems[i].err));
    }
    if (l->opt.repro) {
        l->repro_inputs = xcalloc(nspecs ? nspecs : 1, sizeof(char *));
        for (size_t i = 0; i < nspecs; i++) {
            if (!mapitems[i].path) continue;
            l->repro_inputs[l->nrepro_inputs++] = xstrdup(mapitems[i].path);
        }
        l->repro_argc = exp_argc;
        l->repro_argv = xmalloc((size_t)exp_argc * sizeof(char *));
        for (int i = 0; i < exp_argc; i++) l->repro_argv[i] = xstrdup(exp_argv[i]);
    }
    if (l->opt.dependency_file) {
        for (size_t i = 0; i < nspecs; i++)
            if (mapitems[i].path) dep_add_file(l, mapitems[i].path);
    }
    LtoItem *litems = xcalloc(nspecs ? nspecs : 1, sizeof(LtoItem));
    for (size_t i = 0; i < nspecs; i++) {
        litems[i].path = mapitems[i].path;
        litems[i].data = mapitems[i].data;
        litems[i].size = mapitems[i].size;
        litems[i].is_lto = mapitems[i].is_lto;
    }
    char **lto_extra = NULL;
    size_t nlto_extra = 0;
    lto_process(l, litems, nspecs, &lto_extra, &nlto_extra);
    int lto_extra_done = 0;
    PendingPrep *prep = xcalloc(nspecs ? nspecs : 1, sizeof(PendingPrep));
    {
        PendingPrepCtx pc = { .mi = mapitems, .litems = litems, .res = prep };
        pool_parallel(pending_prep_task, &pc, nspecs);
    }
    PendingGroup *gstack[64];
    int gkind[64];
    int gsp = 0;
    for (size_t i = 0; i < nspecs; i++) {
        if (specs[i].kind == 2 || specs[i].kind == 4) {
            if (gsp >= (int)ARRAY_SIZE(gstack)) die("input groups nested too deeply");
            gstack[gsp] = pg_new();
            gkind[gsp] = specs[i].kind;
            gsp++;
            continue;
        }
        if (specs[i].kind == 3 || specs[i].kind == 5) {
            if (gsp <= 0) die("unmatched --end-group/--end-lib");
            gsp--;
            PendingGroup *g = gstack[gsp];
            int want = (gkind[gsp] == 2) ? 3 : 4;
            if ((specs[i].kind == 3 && want != 3) || (specs[i].kind == 5 && want != 4))
                die("mismatched group markers");
            Pending p = { .kind = want, .grp = g };
            pending_add_any(&pl, gsp > 0 ? gstack[gsp - 1] : NULL, p);
            continue;
        }
        if (litems[i].drop) continue;
        if (litems[i].replacement) {
            uint8_t *nd = NULL;
            size_t nsz = 0;
            if (map_raw(litems[i].replacement, &nd, &nsz) < 0)
                die("cannot open LTO output %s: %s", litems[i].replacement,
                    strerror(errno));
            mapitems[i].path = litems[i].replacement;
            mapitems[i].data = nd;
            mapitems[i].size = nsz;
        }
        if (prep[i].kind) {
            Pending p = { .kind = prep[i].kind == 1 ? 1 : 0, .ar = prep[i].ar,
                          .f = prep[i].f, .path = prep[i].path,
                          .as_needed = specs[i].as_needed };
            pending_add_any(&pl, gsp > 0 ? gstack[gsp - 1] : NULL, p);
        } else {
            add_mapped_pending(l, &pl, gsp > 0 ? gstack[gsp - 1] : NULL,
                               mapitems[i].path, mapitems[i].data,
                               mapitems[i].size, mapitems[i].whole, specs[i].as_needed,
                               litems[i].replacement ? NULL : &mapitems[i]);
        }
        if (litems[i].replacement && !lto_extra_done) {
            lto_extra_done = 1;
            for (size_t k = 0; k < nlto_extra; k++) {
                uint8_t *nd = NULL;
                size_t nsz = 0;
                if (map_raw(lto_extra[k], &nd, &nsz) < 0)
                    die("cannot open LTO output %s: %s", lto_extra[k],
                        strerror(errno));
                add_mapped_pending(l, &pl, gsp > 0 ? gstack[gsp - 1] : NULL,
                                   lto_extra[k], nd, nsz, 0, 0, NULL);
            }
        }
    }
    free(litems);
    free(prep);
    if (l->opt.dependency_file) {
        for (size_t i = 0; i < pl.n; i++) dep_add_file(l, pl.items[i].path);
    }

    prof_mark("map");
    pool_parallel(parse_pending_task, &pl, pl.n);
    {
        Pending **gfiles = NULL;
        size_t ngfiles = 0, capgfiles = 0;
        for (size_t i = 0; i < pl.n; i++)
            if (pl.items[i].grp)
                gather_group_files(pl.items[i].grp, &gfiles, &ngfiles, &capgfiles);
        if (ngfiles) pool_parallel(parse_group_task, gfiles, ngfiles);
        free(gfiles);
    }
    preparse_whole_archives(&pl);
    {
        int machine = l->machine;
        for (size_t i = 0; i < pl.n; i++) {
            InputFile *f = pl.items[i].f;
            if (!f || !f->ehdr) continue;
            if (!machine) machine = f->ehdr->e_machine;
            else if (f->ehdr->e_machine != machine)
                die("%s: ELF machine %u does not match target %u",
                    f->path, f->ehdr->e_machine, machine);
            if (f->ehdr->e_machine == EM_PPC64 || f->ehdr->e_machine == EM_SPARCV9) {
                if (l->be_set && f->be != l->be)
                    die("%s: ELF endianness does not match the target", f->path);
                if (!l->be_set) { l->be = f->be; l->be_set = 1; }
            }
        }
        if (!machine) machine = EM_X86_64;
        if (machine != EM_X86_64 && machine != EM_AARCH64 &&
            machine != EM_LOONGARCH && machine != EM_S390 && machine != EM_RISCV &&
            machine != EM_PPC64 && machine != EM_SPARCV9)
            die("unsupported ELF machine %d", machine);
        l->machine = machine;
    }
    input_release_old_maps();
    prof_mark("parse");
    size_t total_syms = 0, total_globals = 0;
    for (size_t i = 0; i < pl.n; i++) {
        if (pl.items[i].f && pl.items[i].f->is_obj) {
            total_syms += pl.items[i].f->nsyms;
            total_globals += pl.items[i].f->nglobal_entries;
        } else if (pl.items[i].grp) {
            count_group_syms(pl.items[i].grp, &total_syms, &total_globals);
        }
    }
    sym_reserve(l, total_syms, total_globals);
    for (size_t i = 0; i < l->nundefined_syms; i++) sym_get(l->undefined_syms[i]);
    for (size_t i = 0; i < l->nrequire_defined; i++) sym_get(l->require_defined[i]);

    InputFile **batch = NULL;
    size_t nbatch = 0, capbatch = 0;
    for (size_t i = 0; i < pl.n; i++) {
        Pending *p = &pl.items[i];
        if (p->kind == 0) {
            if (l->opt.trace) fprintf(stderr, "%s\n", p->path);
            if (l->opt.relocatable) relocout_mark_sections(p->f);
            ordered_add(l, p->f);
            comdat_dedup(l);
            if (nbatch == capbatch) {
                capbatch = capbatch ? capbatch * 2 : 64;
                batch = xrealloc(batch, capbatch * sizeof(InputFile *));
            }
            batch[nbatch++] = p->f;
        } else {
            if (nbatch) {
                sym_assign_batch(batch, nbatch);
                pool_parallel(register_sym_task, batch, nbatch);
                nbatch = 0;
            }
            if (p->kind == 1) process_archive(l, p->ar);
            else if (p->kind == 3 || p->kind == 4) process_group(l, p->grp, p->kind == 4);
            else { if (l->opt.trace) fprintf(stderr, "%s\n", p->path); p->f->as_needed = p->as_needed; add_dso(l, p->f); }
        }
    }
    if (nbatch) {
        sym_assign_batch(batch, nbatch);
        pool_parallel(register_sym_task, batch, nbatch);
        nbatch = 0;
    }
    free(batch);
    for (;;) {
        Archive **ars = NULL;
        size_t nar = 0, capar = 0;
        PendingGroup **grps = NULL;
        int *gllib = NULL;
        size_t ngrp = 0, capgrp = 0;
        for (size_t i = 0; i < pl.n; i++) {
            gather_archives_pending(&pl.items[i], &ars, &nar, &capar);
            gather_groups_pending(&pl.items[i], &grps, &gllib, &ngrp, &capgrp);
        }
        int changed = 0;
        for (size_t i = 0; i < nar; i++)
            if (process_archive_once(l, ars[i])) changed = 1;
        for (size_t i = 0; i < ngrp; i++)
            if (process_group(l, grps[i], gllib[i])) changed = 1;
        free(ars);
        free(grps);
        free(gllib);
        if (!changed) break;
    }
    sym_serial_begin();
    trace_symbols(l);

    extra_sections_prepare(l);
    process_defsyms(l);
    if (l->script) script_assign_inputs(l, l->script);
    if (l->script) script_prepare_symbols(l, l->script);
    sym_finalize(l);
    if (l->opt.relocatable) {
        if (l->machine == EM_PPC64)
            die("relocatable (-r) output is not supported for PowerPC64");
        if (l->machine == EM_SPARCV9)
            die("relocatable (-r) output is not supported for SPARC64");
        for (size_t i = 0; i < l->nrequire_defined; i++) {
            Symbol *s = sym_find(l->require_defined[i]);
            if (!s || s->state != 1)
                die("required symbol '%s' is not defined", l->require_defined[i]);
        }
        prof_mark("resolve");
        prof_mark("gc");
        prof_mark("merge");
        relocout_run(l);
        prof_mark("reloc");
        prof_mark("write");
        if (l->opt.repro) repro_write(l);
        prof_mark("close");
        prof_committed();
        pool_shutdown();
        if (l->opt.quick_exit) { sym_stats_finish(); fflush(NULL); _exit(l->opt.had_errors ? 1 : 0); }
        return l->opt.had_errors ? 1 : 0;
    }
    for (size_t i = 0; i < l->nrequire_defined; i++) {
        Symbol *s = sym_find(l->require_defined[i]);
        if (!s || s->state != 1)
            die("required symbol '%s' is not defined", l->require_defined[i]);
    }
    prof_mark("resolve");
    gc_sections(l);
    zero_to_bss_sections(l);
    sym_check_undefined(l);
    prof_mark("gc");
    merge_sections(l);
    prof_mark("merge");
    reloc_prescan(l);

    icf_fold(l);
    layout_size_inputs(l);
    eh_frame_prepare(l);
    tls_pre_layout(l);
    l->has_dynamic = (l->ndsos > 0) || l->opt.shared || (l->ndynrels > 0) || (l->nplt > 0) ||
                     l->opt.static_pie;
    textrel_check(l);
    if (l->has_dynamic) dyn_prepare(l);
    build_id_prepare(l);
    package_metadata_prepare(l);
    symtab_prepare(l);
    emit_relocs_prepare(l);

    layout_sections(l);
    if (!l->opt.oformat_binary) rwx_segment_check(l);
    if (l->script) script_finalize(l, l->script);
    sym_finalize_addrs(l);
    if (l->opt.pack_dyn_relocs && l->os[OS_RELR].present) {
        for (int pass = 0; pass < 4; pass++) {
            uint64_t prev = l->os[OS_RELR].size;
            relr_build(l);
            if (l->os[OS_RELR].size == prev) break;
            layout_sections(l);
            if (l->script) script_finalize(l, l->script);
            sym_finalize_addrs(l);
        }
    }
    tls_prepare(l);
    symtab_finalize(l);
    dyn_finalize(l);
    debug_finalize(l);
    emit_relocs_finalize(l);
    build_outbuf_and_reloc(l);
    if (!l->build_tail_done) {
        eh_frame_finalize(l);
        dyn_apply_relocs(l);
        if (l->opt.rewrite_endbr) rewrite_endbr(l);
    }
    prof_mark("reloc");
    link_write(l);
    prof_mark("write");
    flush_outbuf(l);
    if (l->opt.repro) repro_write(l);
    lto_cleanup();
    if (l->opt.dependency_file) write_dependency_file(l);
    if (l->opt.print_map) print_link_map(l, stdout);
    if (l->opt.map_file) {
        FILE *mf = fopen(l->opt.map_file, "w");
        if (mf) { print_link_map(l, mf); fclose(mf); }
    }
    if (l->opt.stats || prof_on) {
        fprintf(stderr, "tld-stats objects=%zu symbols=%zu sections=%llu size=%llu gc_removed_sections=%zu gc_removed_bytes=%llu\n",
                l->nordered, l->nglobal_syms, (unsigned long long)l->shnum,
                (unsigned long long)l->file_size,
                l->gc_removed_sections, (unsigned long long)l->gc_removed_bytes);
    }
    prof_mark("close");
    prof_committed();

    if (l->opt.verbose) {
        fprintf(stderr, "tld: wrote %s (%llu bytes)\n", l->opt.output,
                (unsigned long long)l->file_size);
    }
    if (l->opt.quick_exit) { sym_stats_finish(); fflush(NULL); _exit(l->opt.had_errors ? 1 : 0); }
    return l->opt.had_errors ? 1 : 0;
}
