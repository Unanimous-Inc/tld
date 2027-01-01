#include "tld.h"
#include <sys/vfs.h>
#include <sys/uio.h>
#include <fnmatch.h>

#define BTRFS_SUPER_MAGIC 0x9123683E

#ifdef __linux__
#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE 23
#endif
#endif

static void add_insec(OutSection *os, InputSection *is) {
    if (os->nins == os->capins) {
        os->capins = os->capins ? os->capins * 2 : 16;
        os->ins = xrealloc(os->ins, os->capins * sizeof(InputSection *));
    }
    os->ins[os->nins++] = is;
}

void outsec_init(Link *l) {
    l->os_cap = OS_COUNT + 32;
    l->os = xcalloc((size_t)l->os_cap, sizeof(OutSection));
    l->nos = OS_COUNT;
    OutSection *os = l->os;
    memset(os, 0, (size_t)l->os_cap * sizeof(OutSection));
    memset(os, 0, sizeof(l->os));
    l->nos = OS_COUNT;
    struct { int id; const char *name; uint32_t type; uint64_t flags; uint64_t align; uint64_t entsize; } defs[] = {
        { OS_INTERP,          ".interp",             SHT_PROGBITS,    SHF_ALLOC,                       1,  0 },
        { OS_NOTE_BUILDID,    ".note.gnu.build-id",  SHT_NOTE,        SHF_ALLOC,                       4,  0 },
        { OS_NOTE_PACKAGE,    ".note.package",       SHT_NOTE,        SHF_ALLOC,                       4,  0 },
        { OS_NOTE_PROPERTY,   ".note.gnu.property",  SHT_NOTE,        SHF_ALLOC,                       8,  0 },
        { OS_HASH,            ".hash",               SHT_HASH,        SHF_ALLOC,                       4,  4 },
        { OS_GNU_HASH,        ".gnu.hash",           SHT_GNU_HASH,    SHF_ALLOC,                       8,  0 },
        { OS_DYNSYM,          ".dynsym",             SHT_DYNSYM,      SHF_ALLOC,                       8,  24 },
        { OS_DYNSTR,          ".dynstr",             SHT_STRTAB,      SHF_ALLOC,                       1,  0 },
        { OS_GNU_VERSION,     ".gnu.version",        SHT_GNU_versym,  SHF_ALLOC,                       2,  2 },
        { OS_GNU_VERSION_D,   ".gnu.version_d",      SHT_GNU_verdef,  SHF_ALLOC,                       4,  0 },
        { OS_GNU_VERSION_R,   ".gnu.version_r",      SHT_GNU_verneed, SHF_ALLOC,                       4,  0 },
        { OS_RELA_DYN,        ".rela.dyn",           SHT_RELA,        SHF_ALLOC,                       8,  24 },
        { OS_RELA_PLT,        ".rela.plt",           SHT_RELA,        SHF_ALLOC,                       8,  24 },
        { OS_RELR,            ".relr.dyn",           SHT_RELR,        SHF_ALLOC,                       8,  8 },
        { OS_INIT,            ".init",               SHT_PROGBITS,    SHF_ALLOC | SHF_EXECINSTR,       4,  0 },
        { OS_PLT,             ".plt",                SHT_PROGBITS,    SHF_ALLOC | SHF_EXECINSTR,       16, 16 },
        { OS_TEXT,            ".text",               SHT_PROGBITS,    SHF_ALLOC | SHF_EXECINSTR,       16, 0 },
        { OS_FINI,            ".fini",               SHT_PROGBITS,    SHF_ALLOC | SHF_EXECINSTR,       4,  0 },
        { OS_RODATA,          ".rodata",             SHT_PROGBITS,    SHF_ALLOC,                       16, 0 },
        { OS_EH_FRAME_HDR,    ".eh_frame_hdr",       SHT_PROGBITS,    SHF_ALLOC,                       4,  0 },
        { OS_EH_FRAME,        ".eh_frame",           SHT_PROGBITS,    SHF_ALLOC,                       8,  0 },
        { OS_DATA_REL_RO,     ".data.rel.ro",        SHT_PROGBITS,    SHF_ALLOC | SHF_WRITE,           8,  0 },
        { OS_PREINIT_ARRAY,   ".preinit_array",      SHT_PREINIT_ARRAY, SHF_ALLOC | SHF_WRITE,         8,  8 },
        { OS_INIT_ARRAY,      ".init_array",         SHT_INIT_ARRAY,  SHF_ALLOC | SHF_WRITE,           8,  8 },
        { OS_FINI_ARRAY,      ".fini_array",         SHT_FINI_ARRAY,  SHF_ALLOC | SHF_WRITE,           8,  8 },
        { OS_TDATA,           ".tdata",              SHT_PROGBITS,    SHF_ALLOC | SHF_WRITE | SHF_TLS, 8,  0 },
        { OS_TBSS,            ".tbss",               SHT_NOBITS,      SHF_ALLOC | SHF_WRITE | SHF_TLS, 8,  0 },
        { OS_DYNAMIC,         ".dynamic",            SHT_DYNAMIC,     SHF_ALLOC | SHF_WRITE,           8,  16 },
        { OS_GOT,             ".got",                SHT_PROGBITS,    SHF_ALLOC | SHF_WRITE,           8,  8 },
        { OS_GOT_PLT,         ".got.plt",            SHT_PROGBITS,    SHF_ALLOC | SHF_WRITE,           8,  8 },
        { OS_DATA,            ".data",               SHT_PROGBITS,    SHF_ALLOC | SHF_WRITE,           16, 0 },
        { OS_BSS,             ".bss",                SHT_NOBITS,      SHF_ALLOC | SHF_WRITE,           16, 0 },
        { OS_RWX,             ".rwx",                SHT_PROGBITS,    SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR, 16, 0 },
        { OS_COMMENT,         ".comment",            SHT_PROGBITS,    0,                               1,  0 },
        { OS_SYMTAB,          ".symtab",             SHT_SYMTAB,      0,                               8,  24 },
        { OS_STRTAB,          ".strtab",             SHT_STRTAB,      0,                               1,  0 },
        { OS_SHSTRTAB,        ".shstrtab",           SHT_STRTAB,      0,                               1,  0 },
    };
    for (size_t i = 0; i < ARRAY_SIZE(defs); i++) {
        OutSection *o = &os[defs[i].id];
        o->name = defs[i].name;
        o->type = defs[i].type;
        o->flags = defs[i].flags;
        o->align = defs[i].align;
        o->entsize = defs[i].entsize;
        o->shndx = -1;
        o->is_input = 1;
    }
    int generated[] = { OS_INTERP, OS_NOTE_BUILDID, OS_HASH, OS_GNU_HASH, OS_DYNSYM, OS_DYNSTR,
                        OS_GNU_VERSION, OS_GNU_VERSION_D, OS_GNU_VERSION_R, OS_RELA_DYN,
                        OS_RELA_PLT, OS_RELR, OS_PLT, OS_EH_FRAME_HDR, OS_DYNAMIC,
                        OS_GOT_PLT, OS_SYMTAB, OS_STRTAB, OS_SHSTRTAB };
    for (size_t i = 0; i < ARRAY_SIZE(generated); i++) os[generated[i]].is_input = 0;
    l->nos = OS_COUNT;
}

static int unique_matches(Link *l, const char *name) {
    for (size_t i = 0; i < l->nunique_patterns; i++)
        if (fnmatch(l->unique_patterns[i], name, 0) == 0) return 1;
    return 0;
}

static int add_unique_outsec(Link *l, InputSection *is) {
    if (l->nos >= OS_MAX_OUTSEC)
        die("too many unique output sections (limit %d)", OS_MAX_OUTSEC);
    if (l->nos == l->os_cap) {
        int ncap = l->os_cap * 2;
        l->os = xrealloc(l->os, (size_t)ncap * sizeof(OutSection));
        memset(&l->os[l->os_cap], 0, (size_t)(ncap - l->os_cap) * sizeof(OutSection));
        l->os_cap = ncap;
    }
    int id = l->nos++;
    OutSection *o = &l->os[id];
    memset(o, 0, sizeof(*o));
    o->name = is->name;
    o->type = is->type;
    o->flags = is->flags;
    o->align = is->align;
    o->entsize = is->entsize;
    o->shndx = -1;
    o->is_input = 1;
    o->detached = 0;
    return id;
}

static int init_fini_priority(const InputSection *is) {
    const char *name = is->name;
    const char *dot = strrchr(name, '.');
    if (dot && dot[1]) {
        const char *p = dot + 1;
        while (*p >= '0' && *p <= '9') p++;
        if (*p == 0) {
            unsigned long long v = strtoull(dot + 1, NULL, 10);
            return v > 65535 ? 65535 : (int)v;
        }
    }
    return 65536;
}

typedef struct {
    int pri;
    size_t pos;
    InputSection *is;
} InitFiniKey;

static int init_fini_cmp(const void *pa, const void *pb) {
    const InitFiniKey *a = pa;
    const InitFiniKey *b = pb;
    if (a->pri != b->pri) return a->pri < b->pri ? -1 : 1;
    if (a->pos != b->pos) return a->pos < b->pos ? -1 : 1;
    return 0;
}

static void sort_init_fini(OutSection *o) {
    size_t n = o->nins;
    if (n < 2) return;
    if (n <= 64) {
        for (size_t i = 1; i < n; i++) {
            InputSection *key = o->ins[i];
            int kp = init_fini_priority(key);
            size_t j = i;
            while (j > 0 && init_fini_priority(o->ins[j - 1]) > kp) {
                o->ins[j] = o->ins[j - 1];
                j--;
            }
            o->ins[j] = key;
        }
        return;
    }
    InitFiniKey *keys = xmalloc(n * sizeof(InitFiniKey));
    for (size_t i = 0; i < n; i++) {
        keys[i].pri = init_fini_priority(o->ins[i]);
        keys[i].pos = i;
        keys[i].is = o->ins[i];
    }
    qsort(keys, n, sizeof(InitFiniKey), init_fini_cmp);
    for (size_t i = 0; i < n; i++) o->ins[i] = keys[i].is;
    free(keys);
}

static int text_prefix_section(Link *l, const char *name) {
    for (int id = OS_COUNT; id < l->nos; id++) {
        if (strcmp(l->os[id].name, name) == 0) return id;
    }
    if (l->nos >= OS_MAX_OUTSEC) die("too many text sections");
    int id = l->nos++;
    OutSection *o = &l->os[id];
    memset(o, 0, sizeof(*o));
    o->name = xstrdup(name);
    o->type = SHT_PROGBITS;
    o->flags = SHF_ALLOC | SHF_EXECINSTR;
    o->align = 1;
    o->shndx = -1;
    o->is_input = 1;
    return id;
}

static int sec_sort_mode;

static int sec_order_cmp(const void *pa, const void *pb) {
    InputSection *a = *(InputSection *const *)pa;
    InputSection *b = *(InputSection *const *)pb;
    if (sec_sort_mode == 2 && a->align != b->align)
        return a->align > b->align ? -1 : 1;
    int c = strcmp(a->name, b->name);
    if (c) return c;
    c = strcmp(a->file->path, b->file->path);
    if (c) return c;
    return a->index - b->index;
}

static uint64_t shuffle_rng(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static int order_section_fixed(int id) {
    return id == OS_EH_FRAME || id == OS_EH_FRAME_HDR ||
           id == OS_INIT || id == OS_FINI ||
           id == OS_INIT_ARRAY || id == OS_FINI_ARRAY || id == OS_PREINIT_ARRAY;
}

static void order_sections(Link *l, OutSection *o, int id) {
    if (o->nins < 2 || order_section_fixed(id)) return;
    if (l->opt.sort_section) {
        sec_sort_mode = l->opt.sort_section;
        qsort(o->ins, o->nins, sizeof(InputSection *), sec_order_cmp);
    }
    if (l->opt.reverse_sections) {
        for (size_t i = 0; i < o->nins / 2; i++) {
            InputSection *t = o->ins[i];
            o->ins[i] = o->ins[o->nins - 1 - i];
            o->ins[o->nins - 1 - i] = t;
        }
    }
    if (l->opt.shuffle_sections) {
        uint64_t st = l->opt.shuffle_seed ^ (uint64_t)id * 0x9E3779B97F4A7C15ULL;
        if (!st) st = 0x9E3779B97F4A7C15ULL;
        for (size_t i = o->nins - 1; i > 0; i--) {
            size_t j = (size_t)(shuffle_rng(&st) % (i + 1));
            InputSection *t = o->ins[i];
            o->ins[i] = o->ins[j];
            o->ins[j] = t;
        }
    }
}


/* The per-section collection in size_inputs is independent per input file, so
   it runs across the pool: each chunk appends into its own per-section bucket
   and the buckets are concatenated in chunk order, which keeps the section
   order of the serial loop. The rare unique-pattern and .text.*-prefix
   options still take the serial loop, which can create output sections. */
#define SIZE_COLLECT_MAX_BUCKETS 8192

typedef struct {
    InputSection **v;
    size_t n, cap;
} InsecVec;

typedef struct {
    Link *l;
    size_t nos;
    size_t nchunks;
    InsecVec *buckets;
    InputSection ***folded;
    size_t *nfold;
} SizeCollect;

static void insec_push(InsecVec *b, InputSection *is) {
    if (b->n == b->cap) {
        b->cap = b->cap ? b->cap * 2 : 16;
        b->v = xrealloc(b->v, b->cap * sizeof(*b->v));
    }
    b->v[b->n++] = is;
}

static size_t size_lo(size_t n, size_t nchunks, size_t ci) {
    return n * ci / nchunks;
}

static int size_collect_eligible(InputSection *is) {
    if (is->outsec < 0) return 0;
    if (is->folded) return 0;
    if (is->discarded) return 0;
    if (is->outsec == OS_COMMENT || is->outsec == OS_SYMTAB) return 0;
    if (is->merge && is->merge->carrier != is) return 0;
    return 1;
}

static void size_collect_task(void *arg, size_t ci) {
    SizeCollect *c = arg;
    Link *l = c->l;
    size_t lo = size_lo(l->nordered, c->nchunks, ci);
    size_t hi = size_lo(l->nordered, c->nchunks, ci + 1);
    InsecVec *b = c->buckets + ci * c->nos;
    InputSection **fold = NULL;
    size_t nfold = 0, capfold = 0;
    for (size_t oi = lo; oi < hi; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs) continue;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->outsec < 0) continue;
            if (is->folded) {
                if (!is->folded_into) continue;
                if (nfold == capfold) {
                    capfold = capfold ? capfold * 2 : 64;
                    fold = xrealloc(fold, capfold * sizeof(*fold));
                }
                fold[nfold++] = is;
                continue;
            }
            if (!size_collect_eligible(is)) continue;
            insec_push(&b[is->outsec], is);
        }
    }
    c->folded[ci] = fold;
    c->nfold[ci] = nfold;
}

/* Returns 0 when the bucket table would be larger than a few hundred KiB,
   which happens with many custom output sections; the caller then takes the
   serial collector instead. */
static int collect_sections_parallel(Link *l, OutSection *os, size_t nos,
                                     InputSection ***folded_out,
                                     size_t *nfolded_out) {
    size_t nchunks = (size_t)pool_workers() * 4;
    if (nchunks < 1) nchunks = 1;
    if (nchunks > l->nordered) nchunks = l->nordered;
    if (!nchunks) { *folded_out = NULL; *nfolded_out = 0; return 0; }
    if (nos && nchunks > SIZE_COLLECT_MAX_BUCKETS / nos) return 0;
    SizeCollect c = {0};
    c.l = l;
    c.nos = nos;
    c.nchunks = nchunks;
    c.buckets = xcalloc(nchunks * nos, sizeof(InsecVec));
    c.folded = xcalloc(nchunks, sizeof(*c.folded));
    c.nfold = xcalloc(nchunks, sizeof(size_t));
    pool_parallel(size_collect_task, &c, nchunks);

    for (size_t id = 0; id < nos; id++) {
        size_t add = 0;
        for (size_t ci = 0; ci < nchunks; ci++)
            add += c.buckets[ci * nos + id].n;
        if (!add) continue;
        OutSection *o = &os[id];
        size_t need = o->nins + add;
        if (need > o->capins) {
            o->ins = xrealloc(o->ins, need * sizeof(InputSection *));
            o->capins = need;
        }
        for (size_t ci = 0; ci < nchunks; ci++) {
            InsecVec *b = &c.buckets[ci * nos + id];
            if (!b->n) continue;
            memcpy(o->ins + o->nins, b->v, b->n * sizeof(*b->v));
            o->nins += b->n;
        }
    }
    for (size_t i = 0; i < nchunks * nos; i++) free(c.buckets[i].v);
    free(c.buckets);

    size_t nfolded = 0;
    for (size_t ci = 0; ci < nchunks; ci++) nfolded += c.nfold[ci];
    InputSection **folded = NULL;
    if (nfolded) {
        folded = xmalloc(nfolded * sizeof(*folded));
        size_t at = 0;
        for (size_t ci = 0; ci < nchunks; ci++) {
            if (c.nfold[ci]) {
                memcpy(folded + at, c.folded[ci], c.nfold[ci] * sizeof(*folded));
                at += c.nfold[ci];
            }
        }
    }
    for (size_t ci = 0; ci < nchunks; ci++) free(c.folded[ci]);
    free(c.folded);
    free(c.nfold);
    *folded_out = folded;
    *nfolded_out = nfolded;
    return 1;
}

static void size_inputs(Link *l) {
    OutSection *os = l->os;
    int order_opts = l->opt.sort_section || l->opt.reverse_sections ||
                     l->opt.shuffle_sections;
    InputSection **folded = NULL;
    size_t nfolded = 0, capfolded = 0;
    if (!l->nunique_patterns && !l->opt.keep_text_section_prefix &&
        collect_sections_parallel(l, os, (size_t)l->nos, &folded, &nfolded)) {
    } else {
        for (size_t oi = 0; oi < l->nordered; oi++) {
            InputFile *f = l->ordered[oi];
            if (!f->is_obj || !f->isecs) continue;
            for (int i = 0; i < f->nisec; i++) {
                InputSection *is = &f->isecs[i];
                if (is->outsec < 0) continue;
                if (is->folded) {
                    if (!is->folded_into) continue;
                    if (nfolded == capfolded) {
                        capfolded = capfolded ? capfolded * 2 : 64;
                        folded = xrealloc(folded, capfolded * sizeof(*folded));
                    }
                    folded[nfolded++] = is;
                    continue;
                }
                if (is->discarded) continue;
                if (is->outsec == OS_COMMENT || is->outsec == OS_SYMTAB) continue;
                if (is->merge && is->merge->carrier != is) continue;
                if (l->nunique_patterns && unique_matches(l, is->name))
                    is->outsec = add_unique_outsec(l, is);
                if (l->opt.keep_text_section_prefix && is->outsec == OS_TEXT &&
                    strncmp(is->name, ".text.", 6) == 0) {
                    is->outsec = text_prefix_section(l, is->name);
                }
                os = l->os;
                add_insec(&os[is->outsec], is);
            }
        }
    }
    for (int id = 0; id < l->nos; id++) {
        OutSection *o = &os[id];
        if (!o->is_input) continue;
        if (id == OS_INIT_ARRAY || id == OS_FINI_ARRAY || id == OS_PREINIT_ARRAY)
            sort_init_fini(o);
        if (order_opts) order_sections(l, o, id);
        uint64_t off = 0;
        uint64_t oalign = o->align;
        uint64_t copy_total = 0;
        if (id == OS_BSS) off = l->bss_used;
        else if (id == OS_GOT) off = l->ngot * 8;
        for (size_t i = 0; i < o->nins; i++) {
            InputSection *is = o->ins[i];
            uint64_t align = is->align ? is->align : 1;
            if (align > PAGE_SIZE) align = PAGE_SIZE;
            uint64_t n = is->size;
            if (id == OS_EH_FRAME && n >= 4 && is->data &&
                is->data[n - 4] == 0 && is->data[n - 3] == 0 &&
                is->data[n - 2] == 0 && is->data[n - 1] == 0) {
                n -= 4;
            }
            is->copy_size = n;
            off = ALIGN_UP(off, align);
            is->out_off = off;
            off += n;
            if (is->type != SHT_NOBITS && is->data) copy_total += n;
            if (is->align > oalign) oalign = is->align;
        }
        o->size = off;
        o->copy_total = copy_total;
        o->present = o->nins > 0;
        o->align = oalign;
    }
    /* .eh_frame gets a trailing zero terminator */
    if (os[OS_EH_FRAME].present) os[OS_EH_FRAME].size = os[OS_EH_FRAME].size + 4;

    /* folded sections alias the address of their leader */
    for (size_t i = 0; i < nfolded; i++) {
        InputSection *is = folded[i];
        InputSection *rep = is->folded_into;
        is->outsec = rep->outsec;
        is->out_off = rep->out_off;
        is->copy_size = rep->copy_size;
    }
    free(folded);
}

static void finalize_present(Link *l) {
    OutSection *os = l->os;
    for (int id = 0; id < l->nos; id++) {
        if (os[id].size > 0 || os[id].nins > 0 || os[id].gen.len > 0) os[id].present = 1;
    }
    if (l->has_dynamic && l->opt.dynamic_linker && !l->opt.shared &&
        !l->opt.no_dynamic_linker) {
        Buf b = {0};
        buf_append_str(&b, l->opt.dynamic_linker);
        buf_append_u8(&b, 0);
        os[OS_INTERP].gen = b;
        os[OS_INTERP].size = b.len;
        os[OS_INTERP].present = 1;
    }
}

static int is_nobits(int id) {
    return id == OS_BSS || id == OS_TBSS;
}

void layout_sections(Link *l) {
    if (l->opt.oformat_binary) {
        layout_binary(l);
        return;
    }
    if (l->script && script_layout(l, l->script)) return;
    OutSection *os = l->os;
    if (l->ngot || os[OS_GOT].nins) {
        if (!os[OS_GOT].nins) os[OS_GOT].size = l->ngot * 8;
        os[OS_GOT].present = 1;
    }
    if (l->machine == EM_PPC64) {
        os[OS_GOT].present = 1;
        if (os[OS_GOT].align < 8) os[OS_GOT].align = 8;
    }
    finalize_present(l);

    if (l->opt.shared || l->opt.pie) l->output_type = ET_DYN;
    else l->output_type = ET_EXEC;
    l->base_addr = l->opt.image_base_set ? l->opt.image_base
                    : ((l->output_type == ET_EXEC) ? 0x400000 : 0);

    int single = (l->opt.nmagic || l->opt.omagic) != 0;
    int merged = !single && l->opt.noseparate_code;
    uint64_t pmax = single ? 1
                    : (l->opt.max_page_size ? l->opt.max_page_size : PAGE_SIZE);
    uint64_t pcommon = single ? 1
                    : (l->opt.common_page_size ? l->opt.common_page_size : PAGE_SIZE);
    if (pcommon > pmax) pcommon = pmax;
    if (pcommon < 1) pcommon = 1;

    int has_rwx = os[OS_RWX].present;
    /* how many program headers */
    int nbase = single ? 1 : (merged ? 2 : 3);
    int nload = nbase + (has_rwx ? 1 : 0);
    int nph = 1 + nload;                      /* PHDR + LOAD segments */
    int has_interp = os[OS_INTERP].present;
    int has_dyn = l->has_dynamic;
    int has_eh_hdr = os[OS_EH_FRAME_HDR].present;
    int has_tls = os[OS_TDATA].present || os[OS_TBSS].present;
    if (has_interp) nph++;
    if (has_dyn) nph++;
    if (has_eh_hdr) nph++;
    if (has_tls) nph++;
    if (l->opt.relro) nph++;                  /* PT_GNU_RELRO */
    nph++;                                    /* PT_GNU_STACK */
    nph += (int)l->opt.spare_program_headers;
    l->nphdr = nph;
    l->phdr_size = (uint64_t)sizeof(Elf64_Phdr);
    l->ehdr_size = sizeof(Elf64_Ehdr);

    int seg_order[4][OS_MAX_OUTSEC];
    int seg_n[4] = { 0, 0, 0, 0 };
    {
        static const int s0[] = {
            OS_INTERP, OS_NOTE_BUILDID, OS_NOTE_PACKAGE, OS_NOTE_PROPERTY, OS_HASH, OS_GNU_HASH, OS_DYNSYM,
            OS_DYNSTR, OS_GNU_VERSION, OS_GNU_VERSION_D, OS_GNU_VERSION_R, OS_RELA_DYN, OS_RELA_PLT,
            OS_RELR, OS_RODATA, OS_EH_FRAME_HDR, OS_EH_FRAME, -1 };
        static const int s2[] = {
            OS_DATA_REL_RO, OS_PREINIT_ARRAY, OS_INIT_ARRAY, OS_FINI_ARRAY,
            OS_DYNAMIC, OS_GOT, OS_GOT_PLT, OS_DATA, OS_BSS, OS_TDATA, OS_TBSS, -1 };
        for (int k = 0; s0[k] >= 0; k++) seg_order[0][seg_n[0]++] = s0[k];
        seg_order[0][seg_n[0]++] = -1;
        seg_order[1][seg_n[1]++] = OS_INIT;
        seg_order[1][seg_n[1]++] = OS_PLT;
        seg_order[1][seg_n[1]++] = OS_TEXT;
        seg_order[1][seg_n[1]++] = OS_FINI;
        seg_order[1][seg_n[1]++] = -1;
        for (int k = 0; s2[k] >= 0; k++) seg_order[2][seg_n[2]++] = s2[k];
        seg_order[2][seg_n[2]++] = -1;
        seg_order[3][seg_n[3]++] = OS_RWX;
        seg_order[3][seg_n[3]++] = -1;
    }
    uint64_t seg_flags[4] = { PF_R, l->opt.execute_only ? PF_X : (PF_R | PF_X),
                              PF_R | PF_W, PF_R | PF_W | PF_X };
    if (single) seg_flags[0] = PF_R | PF_W | PF_X;
    else if (merged) seg_flags[0] = l->opt.execute_only ? PF_X : (PF_R | PF_X);

    uint64_t hdr_end = ALIGN_UP(l->ehdr_size + (uint64_t)l->nphdr * l->phdr_size, 8);

    uint64_t off = 0;
    int nslots = nbase + (has_rwx ? 1 : 0);
    for (int slot = 0; slot < nslots; slot++) {
        int s;
        if (has_rwx && slot == nbase) s = 3;
        else s = (merged && slot == 1) ? 2 : slot;
        if (s > 0) off = ALIGN_UP(off, pcommon);
        l->seg_off[s] = off;
        l->seg_vaddr[s] = l->base_addr + off;
        l->seg_flags[s] = seg_flags[s];
        if (s == 0) off = hdr_end;
        uint64_t file_end = off;
        uint64_t mem_end = off;
        int ids[OS_MAX_OUTSEC];
        int nids = 0;
        int orders[3];
        int norders = 0;
        if (s == 3) orders[norders++] = 3;
        else if (single) { orders[norders++] = 0; orders[norders++] = 1; orders[norders++] = 2; }
        else if (merged && s == 0) { orders[norders++] = 0; orders[norders++] = 1; }
        else orders[norders++] = s;
        for (int oi = 0; oi < norders; oi++) {
            for (int k = 0; seg_order[orders[oi]][k] >= 0; k++) {
                int id = seg_order[orders[oi]][k];
                if (nids < OS_MAX_OUTSEC) ids[nids++] = id;
            }
        }
        int extra_at = -1;
        for (int i = 0; i < nids; i++)
            if (is_nobits(ids[i])) { extra_at = i; break; }
        if (extra_at < 0) extra_at = nids;
        if (s != 3) {
            int extras[OS_MAX_OUTSEC];
            int nextra = 0;
            for (int id = OS_COUNT; id < l->nos; id++) {
                OutSection *o = &os[id];
                if (!o->present || o->detached) continue;
                int logseg = (o->flags & SHF_WRITE) ? 2 :
                             ((o->flags & SHF_EXECINSTR) ? 1 : 0);
                int target = single ? 0 : (merged ? (logseg == 2 ? 2 : 0) : logseg);
                if (target != s) continue;
                if (nids + nextra >= OS_MAX_OUTSEC) break;
                extras[nextra++] = id;
            }
            if (nextra > 0) {
                int tail = nids - extra_at;
                memmove(&ids[extra_at + nextra], &ids[extra_at],
                        (size_t)tail * sizeof(int));
                memcpy(&ids[extra_at], extras, (size_t)nextra * sizeof(int));
                nids += nextra;
            }
        }
        for (int k = 0; k < nids; k++) {
            int id = ids[k];
            OutSection *o = &os[id];
            if (!o->present) continue;
            uint64_t align = o->align ? o->align : 1;
            if (align > PAGE_SIZE) align = PAGE_SIZE;
            if (id < OS_COUNT && l->sec_start[id]) {
                if (l->sec_start[id] < l->base_addr ||
                    l->sec_start[id] - l->base_addr < l->seg_off[s])
                    die("--section-start address for %s overlaps an earlier section", o->name);
                uint64_t want = l->sec_start[id] - l->base_addr;
                if (want < off) want = off;
                off = want;
            } else {
                off = ALIGN_UP(off, align);
            }
            o->offset = off;
            o->vaddr = l->base_addr + off;
            if (is_nobits(id)) {
                off += o->size;
                mem_end = off;
            } else {
                off += o->size;
                file_end = off;
                mem_end = off;
            }
        }
        l->seg_filesz[s] = file_end - l->seg_off[s];
        l->seg_memsz[s] = mem_end - l->seg_off[s];
        off = mem_end;
    }
    if (merged || single) {
        l->seg_off[1] = 0;
        l->seg_vaddr[1] = l->base_addr;
        l->seg_filesz[1] = l->seg_memsz[1] = 0;
        l->seg_flags[1] = PF_R;
    }
    if (single) {
        l->seg_off[2] = 0;
        l->seg_vaddr[2] = l->base_addr;
        l->seg_filesz[2] = l->seg_memsz[2] = 0;
        l->seg_flags[2] = PF_R;
    }
    l->nsegs = has_rwx ? 4 : 3;
    /* end of the last segment */
    uint64_t file_end = 0;
    for (int s = 0; s < l->nsegs; s++) {
        uint64_t e = l->seg_off[s] + l->seg_filesz[s];
        if (e > file_end) file_end = e;
    }
    file_end = ALIGN_UP(file_end, 8);

    if (!l->opt.sectionheader) {
        os[OS_COMMENT].present = 0;
        os[OS_SYMTAB].present = 0;
        os[OS_STRTAB].present = 0;
        os[OS_SHSTRTAB].present = 0;
        l->shoff = 0;
        l->shnum = 0;
        l->file_size = file_end;
        return;
    }

    /* Build shstrtab and assign shndx for present sections. */
    os[OS_SHSTRTAB].present = 1;
    Buf shstr = {0};
    buf_append_u8(&shstr, 0);
    int shndx = 1;
    for (int id = 0; id < l->nos; id++) {
        OutSection *o = &os[id];
        if (!o->present || o->detached) continue;
        if (id == OS_COMMENT) continue;
        o->name_off = (uint32_t)shstr.len;
        buf_append_str(&shstr, o->name);
        buf_append_u8(&shstr, 0);
        o->shndx = shndx++;
    }
    for (size_t i = 0; i < l->nerels; i++) {
        EmitRelSec *e = &l->erels[i];
        e->name_off = (uint32_t)shstr.len;
        buf_append_str(&shstr, e->name);
        buf_append_u8(&shstr, 0);
        e->shndx = shndx++;
    }
    os[OS_SHSTRTAB].gen = shstr;
    os[OS_SHSTRTAB].size = shstr.len;
    l->shnum = (uint64_t)shndx; /* includes null section */
    (void)file_end;
    layout_nonalloc_tail(l);
}

void layout_nonalloc_tail(Link *l) {
    OutSection *os = l->os;
    uint64_t file_end = 0;
    for (int s = 0; s < l->nsegs; s++) {
        uint64_t e = l->seg_off[s] + l->seg_filesz[s];
        if (e > file_end) file_end = e;
    }
    file_end = ALIGN_UP(file_end, 8);
    uint64_t noff = file_end;
    for (int phase = 0; phase < 4; phase++) {
        int lo = 0, hi = 0;
        if (phase == 0) { lo = OS_SYMTAB; hi = OS_SYMTAB + 1; }
        else if (phase == 1) { lo = OS_STRTAB; hi = OS_STRTAB + 1; }
        else if (phase == 2) { lo = OS_COUNT; hi = l->nos; }
        else { lo = OS_SHSTRTAB; hi = OS_SHSTRTAB + 1; }
        for (int id = lo; id < hi; id++) {
            OutSection *o = &os[id];
            if (!o->present || o->detached) continue;
            if (o->flags & SHF_ALLOC) continue;
            noff = ALIGN_UP(noff, o->align ? o->align : 1);
            o->offset = noff;
            o->vaddr = 0;
            noff += o->size;
        }
    }
    for (size_t i = 0; i < l->nerels; i++) {
        EmitRelSec *e = &l->erels[i];
        noff = ALIGN_UP(noff, 8);
        e->offset = noff;
        noff += e->size;
    }
    l->shoff = ALIGN_UP(noff, 8);
    l->file_size = l->shoff + l->shnum * sizeof(Elf64_Shdr);
}

/* --zero-to-bss: turn allocatable, writable, relocation-free input data
 * sections whose contents are all zero into BSS so they take no file space. */
void zero_to_bss_sections(Link *l) {
    if (!l->opt.zero_to_bss) return;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs || !f->shdrs) continue;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->discarded || is->folded || is->outsec < 0) continue;
            if (is->type == SHT_NOBITS || is->type == SHT_NULL) continue;
            if (!(is->flags & SHF_ALLOC) || !(is->flags & SHF_WRITE)) continue;
            if (is->flags & (SHF_EXECINSTR | SHF_TLS)) continue;
            if (is->outsec != OS_DATA && is->outsec != OS_DATA_REL_RO) continue;
            if (!is->data || !is->size) continue;
            int all_zero = 1;
            for (uint64_t k = 0; k < is->size; k++) {
                if (is->data[k]) { all_zero = 0; break; }
            }
            if (!all_zero) continue;
            int relocated = 0;
            for (int si = 0; si < f->nisec && !relocated; si++) {
                Elf64_Shdr *rsh = &f->shdrs[si];
                if (rsh->sh_type != SHT_RELA) continue;
                if (rsh->sh_info != (uint32_t)i) continue;
                if (rsh->sh_size) relocated = 1;
            }
            if (relocated) continue;
            is->type = SHT_NOBITS;
            is->data = NULL;
            is->outsec = OS_BSS;
        }
    }
}

void layout_size_inputs(Link *l) { size_inputs(l); }

void rwx_segment_check(Link *l) {
    int n = 0;
    for (int s = 0; s < l->nsegs; s++) {
        uint64_t f = l->seg_flags[s];
        if ((f & (PF_R | PF_W | PF_X)) == (PF_R | PF_W | PF_X)) n++;
    }
    if (!n) return;
    if (l->opt.rwx_error)
        die("%s: loadable segment%s with RWX permissions", l->opt.output ? l->opt.output : "output",
            n == 1 ? "" : "s");
    if (l->opt.rwx_warn)
        warn("%s: has %d loadable segment%s with RWX permissions",
             l->opt.output ? l->opt.output : "output", n, n == 1 ? "" : "s");
}

int outsec_add(Link *l, const char *name, uint32_t type, uint64_t flags,
               uint64_t align, uint64_t entsize) {
    if (l->nos == l->os_cap) {
        int ncap = l->os_cap * 2;
        l->os = xrealloc(l->os, (size_t)ncap * sizeof(OutSection));
        memset(&l->os[l->os_cap], 0, (size_t)(ncap - l->os_cap) * sizeof(OutSection));
        l->os_cap = ncap;
    }
    int id = l->nos++;
    OutSection *o = &l->os[id];
    memset(o, 0, sizeof(*o));
    o->name = name;
    o->type = type;
    o->flags = flags;
    o->align = align ? align : 1;
    o->entsize = entsize;
    o->shndx = -1;
    o->is_input = 1;
    o->detached = 0;
    return id;
}

static int drop_debug_sections(const Link *l) {
    return l->opt.strip_debug || !l->opt.sectionheader;
}

static int is_debug_section(const char *name) {
    return strncmp(name, ".debug", 6) == 0 || strncmp(name, ".zdebug", 7) == 0;
}

typedef struct {
    int *ids;
    size_t cap;
    size_t n;
} OutSecHash;

static uint64_t outsec_key_flags(uint64_t flags) {
    if (!(flags & SHF_ALLOC)) return 0;
    return flags & ~(uint64_t)(SHF_GROUP | SHF_MERGE | SHF_STRINGS);
}

static uint32_t outsec_hash_key(const char *name, uint32_t type, uint64_t flags) {
    uint32_t h = hash_bytes(name, strlen(name));
    h ^= type * 0x9e3779b1u;
    h ^= (uint32_t)(flags ^ (flags >> 32)) * 0x85ebca6bu;
    return h;
}

static int outsec_hash_find(const OutSecHash *h, const Link *l, const char *name,
                            uint32_t type, uint64_t flags) {
    size_t mask = h->cap - 1;
    size_t idx = outsec_hash_key(name, type, flags) & mask;
    while (h->ids[idx] >= 0) {
        const OutSection *o = &l->os[h->ids[idx]];
        if (o->type == type && outsec_key_flags(o->flags) == flags &&
            strcmp(o->name, name) == 0)
            return h->ids[idx];
        idx = (idx + 1) & mask;
    }
    return -1;
}

static void outsec_hash_insert(OutSecHash *h, const Link *l, int id) {
    if ((h->n + 1) * 2 > h->cap) {
        size_t ncap = h->cap * 2;
        int *nids = xmalloc(ncap * sizeof(int));
        for (size_t i = 0; i < ncap; i++) nids[i] = -1;
        for (size_t i = 0; i < h->cap; i++) {
            if (h->ids[i] < 0) continue;
            const OutSection *o = &l->os[h->ids[i]];
            size_t idx = outsec_hash_key(o->name, o->type, outsec_key_flags(o->flags)) &
                         (ncap - 1);
            while (nids[idx] >= 0) idx = (idx + 1) & (ncap - 1);
            nids[idx] = h->ids[i];
        }
        free(h->ids);
        h->ids = nids;
        h->cap = ncap;
    }
    size_t idx = outsec_hash_key(l->os[id].name, l->os[id].type,
                                 outsec_key_flags(l->os[id].flags)) & (h->cap - 1);
    while (h->ids[idx] >= 0) idx = (idx + 1) & (h->cap - 1);
    h->ids[idx] = id;
    h->n++;
}

void extra_sections_prepare(Link *l) {
    if (l->script) return;
    OutSecHash hash = {0};
    hash.cap = 64;
    hash.ids = xmalloc(hash.cap * sizeof(int));
    for (size_t i = 0; i < hash.cap; i++) hash.ids[i] = -1;
    for (int id = OS_COUNT; id < l->nos; id++)
        outsec_hash_insert(&hash, l, id);
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs) continue;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->outsec != -2) continue;
            if (drop_debug_sections(l) &&
                (!l->opt.sectionheader || is_debug_section(is->name))) {
                is->outsec = -1;
                continue;
            }
            uint64_t key_flags = outsec_key_flags(is->flags);
            int found = outsec_hash_find(&hash, l, is->name, is->type, key_flags);
            if (found < 0) {
                found = outsec_add(l, is->name, is->type, is->flags,
                                   is->align, is->entsize);
                outsec_hash_insert(&hash, l, found);
            } else {
                OutSection *o = &l->os[found];
                if (is->align > o->align) o->align = is->align;
                o->flags |= (is->flags & SHF_COMPRESSED);
            }
            is->outsec = found;
            if (l->opt.separate_debug_file) l->os[found].detached = 1;
        }
    }
    free(hash.ids);
    if (l->opt.separate_debug_file) {
        int any = 0;
        for (int id = OS_COUNT; id < l->nos; id++)
            if (l->os[id].detached) any = 1;
        if (any) {
            char *dpath;
            if (l->opt.debug_file) {
                dpath = xstrdup(l->opt.debug_file);
            } else {
                const char *out = l->opt.output ? l->opt.output : "a.out";
                dpath = xmalloc(strlen(out) + 5);
                sprintf(dpath, "%s.dbg", out);
            }
            l->opt.debug_file = dpath;
            const char *base = strrchr(dpath, '/') ? strrchr(dpath, '/') + 1 : dpath;
            int did = outsec_add(l, ".gnu_debuglink", SHT_PROGBITS, 0, 4, 0);
            OutSection *dl = &l->os[did];
            dl->is_input = 0;
            dl->size = ALIGN_UP((uint64_t)strlen(base) + 1, 4) + 4;
            dl->present = 1;
            l->debuglink_id = did;
        }
    }
    if (l->opt.gdb_index) {
        int gid = outsec_add(l, ".gdb_index", SHT_PROGBITS, 0, 4, 0);
        OutSection *g = &l->os[gid];
        g->is_input = 0;
        g->present = 1;
        g->size = 0;
        if (l->opt.separate_debug_file) g->detached = 1;
        l->gdb_index_id = gid;
    }
}

typedef struct {
    Link *l;
    CopyTask *tasks;
    size_t ntasks;
} CopyWork;

static void add_copy_task(CopyTask **tasks, size_t *n, size_t *cap, CopyTask t) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 32;
        *tasks = xrealloc(*tasks, *cap * sizeof(CopyTask));
    }
    (*tasks)[(*n)++] = t;
}

void copy_task_exec(Link *l, const CopyTask *t) {
    if (t->src) {
        memcpy(l->outbuf + t->dst_off, t->src, t->len);
        return;
    }
    OutSection *o = &l->os[t->sec_id];
    if (t->gen) {
        if (o->gen.len > o->size) die("internal: generated section %s larger than size", o->name);
        memcpy(l->outbuf + o->offset, o->gen.p, o->gen.len);
        return;
    }
    uint8_t *dst = l->outbuf + o->offset;
    for (size_t i = t->start; i < t->end; i++) {
        InputSection *is = o->ins[i];
        if (is->type == SHT_NOBITS || !is->data || !is->copy_size) continue;
        memcpy(dst + is->out_off, is->data, is->copy_size);
    }
}

static void copy_task(void *arg, size_t idx) {
    CopyWork *w = arg;
    copy_task_exec(w->l, &w->tasks[idx]);
}

static void outbuf_open(Link *l) {
    size_t mapsize = l->file_size ? l->file_size : 1;
    l->outbuf_mapped = 0;
    if (!l->opt.output) {
        l->out_fd = -1;
        l->outbuf = xcalloc(1, mapsize);
    } else {
        int fd = open(l->opt.output, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
        if (fd < 0) die("cannot open %s: %s", l->opt.output, strerror(errno));
        int writing = 0, force_mmap_fail = 0;
        const char *mode = getenv("TLD_OUTBUF");
        if (l->opt.mmap_output_mode == 2) writing = 1;
        else if (l->opt.mmap_output_mode == 1) writing = 0;
        else if (mode && strcmp(mode, "write") == 0) writing = 1;
        else if (mode && strcmp(mode, "mmap") == 0) writing = 0;
        else if (mode && strcmp(mode, "fallback") == 0) {
            writing = 0;
            force_mmap_fail = 1;
        }
        if (l->file_size == 0) writing = 1;
        struct stat ost;
        if (!writing && fstat(fd, &ost) == 0 && !S_ISREG(ost.st_mode)) writing = 1;
        if (writing) {
            l->out_fd = fd;
            l->outbuf = huge_alloc(mapsize);
        } else {
            int mapped = 0;
            if (!force_mmap_fail && ftruncate(fd, (off_t)mapsize) == 0) {
                uint8_t *buf = mmap(NULL, mapsize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                if (buf != MAP_FAILED) {
                    close(fd);
                    l->outbuf = buf;
                    l->out_fd = -1;
                    mapped = 1;
                    l->outbuf_mapped = 1;
                }
            }
            if (!mapped) {
                /* mmap of the output is unavailable (ENOMEM, an unsupported
                   filesystem or address space): buffer it in memory and
                   write it out in chunks with writev() at flush. */
                if (l->file_size == 0 && ftruncate(fd, 0) < 0)
                    die("cannot size %s: %s", l->opt.output, strerror(errno));
                l->out_fd = fd;
                l->outbuf = huge_alloc(mapsize);
            }
        }
    }
    l->outbuf_size = l->file_size;
}

/* Open the final output image early so late generated sections (the debug
   sections built in debug_finalize) can be written straight into it
   instead of into a temporary buffer that is copied out afterwards. */
void layout_open_outbuf(Link *l) {
    if (!l->opt.oformat_binary && !l->script) layout_nonalloc_tail(l);
    outbuf_open(l);
}

/* Claim whole output sections (or contiguous chunks of a big one) per
   task so each thread writes its slice of the file in one sequential
   pass instead of interleaving 4 threads across the same pages. */
static size_t build_outbuf_tasks(Link *l, CopyTask **out_tasks) {
    size_t workers = (size_t)pool_workers();
    size_t cap = 0, n = 0;
    CopyTask *tasks = NULL;
    for (int id = 0; id < l->nos; id++) {
        OutSection *o = &l->os[id];
        if (!o->present || o->detached) continue;
        if (o->nins > 0) {
            size_t total = (size_t)o->copy_total;
            if (total > 0) {
                size_t target = total / (workers * 2);
                if (target < 32768) target = 32768;
                size_t start = 0, acc = 0;
                for (size_t i = 0; i < o->nins; i++) {
                    InputSection *is = o->ins[i];
                    if (is->type != SHT_NOBITS && is->data) acc += is->copy_size;
                    if (acc >= target && i + 1 < o->nins) {
                        add_copy_task(&tasks, &n, &cap,
                                      (CopyTask){ .sec_id = id, .start = start, .end = i + 1 });
                        start = i + 1;
                        acc = 0;
                    }
                }
                add_copy_task(&tasks, &n, &cap,
                              (CopyTask){ .sec_id = id, .start = start, .end = o->nins });
            }
        }
        if (o->gen.len)
            add_copy_task(&tasks, &n, &cap, (CopyTask){ .sec_id = id, .gen = 1 });
    }
    /* Binary layout leaves the relocation-section offsets unassigned, so
       overlapping copies must keep the serial order. */
    int erels_parallel = !l->opt.oformat_binary;
    if (erels_parallel) {
        for (size_t i = 0; i < l->nerels; i++) {
            EmitRelSec *e = &l->erels[i];
            if (e->size && e->gen.len)
                add_copy_task(&tasks, &n, &cap,
                              (CopyTask){ .dst_off = e->offset, .src = e->gen.p, .len = e->gen.len });
        }
    }
    *out_tasks = tasks;
    return n;
}

static void run_outbuf_tasks(Link *l, CopyTask *tasks, size_t n, int erels_parallel) {
    CopyWork w = { .l = l, .tasks = tasks, .ntasks = n };
    pool_parallel(copy_task, &w, n);
    if (!erels_parallel) {
        for (size_t i = 0; i < l->nerels; i++) {
            EmitRelSec *e = &l->erels[i];
            if (e->size && e->gen.len)
                memcpy(l->outbuf + e->offset, e->gen.p, e->gen.len);
        }
    }
}

void build_outbuf(Link *l) {
    if (!l->outbuf) outbuf_open(l);
    CopyTask *tasks = NULL;
    size_t n = build_outbuf_tasks(l, &tasks);
    run_outbuf_tasks(l, tasks, n, !l->opt.oformat_binary);
    free(tasks);
}

/* Copy the input bytes and apply their relocations in one parallel pass:
   each output region is written and patched by the same task, so the
   static relocations find their target bytes in cache and the two passes
   share one dispatch instead of a barrier. */
void build_outbuf_and_reloc(Link *l) {
    if (!l->outbuf) outbuf_open(l);
    CopyTask *tasks = NULL;
    size_t n = build_outbuf_tasks(l, &tasks);
    if (!l->opt.oformat_binary && reloc_fused_pass(l, tasks, n)) {
        free(tasks);
        return;
    }
    run_outbuf_tasks(l, tasks, n, !l->opt.oformat_binary);
    free(tasks);
    reloc_apply(l);
}

#define OUT_CHUNK (1u << 20)
#define OUT_IOV 64

typedef struct {
    Link *l;
    int fd;
    size_t chunk;
} FlushWork;

static void flush_task(void *arg, size_t idx) {
    FlushWork *w = arg;
    size_t total = w->l->outbuf_size;
    size_t off = idx * w->chunk;
    if (off >= total) return;
    size_t left = total - off;
    if (left > w->chunk) left = w->chunk;
    uint8_t *p = w->l->outbuf + off;
    while (left) {
        ssize_t n = pwrite(w->fd, p, left, (off_t)off);
        if (n < 0) {
            if (errno == EINTR) continue;
            die("cannot write %s: %s", w->l->opt.output, strerror(errno));
        }
        p += n;
        off += (size_t)n;
        left -= (size_t)n;
    }
}

void flush_outbuf(Link *l) {
    if (l->outbuf_mapped) {
        munmap(l->outbuf, l->file_size ? l->file_size : 1);
        l->outbuf_mapped = 0;
        l->outbuf = NULL;
        return;
    }
    if (l->out_fd < 0) return;
    int fd = l->out_fd;
    l->out_fd = -1;
    size_t total = l->outbuf_size;
    size_t workers = (size_t)pool_workers();
    struct stat st;
    if (workers > 1 && total >= 8UL * 1024 * 1024 &&
        fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        size_t chunk = ALIGN_UP((total + workers - 1) / workers, 2UL * 1024 * 1024);
        size_t n = (total + chunk - 1) / chunk;
        FlushWork w = { .l = l, .fd = fd, .chunk = chunk };
        pool_parallel(flush_task, &w, n);
        close(fd);
        return;
    }
    uint8_t *p = l->outbuf;
    size_t left = total;
    while (left) {
        struct iovec iov[OUT_IOV];
        int niov = 0;
        size_t batch = 0;
        while (left && niov < OUT_IOV) {
            size_t n = left < OUT_CHUNK ? left : OUT_CHUNK;
            iov[niov].iov_base = p + batch;
            iov[niov].iov_len = n;
            niov++;
            batch += n;
            left -= n;
        }
        int i = 0;
        while (i < niov) {
            ssize_t w = writev(fd, iov + i, niov - i);
            if (w < 0) {
                if (errno == EINTR) continue;
                die("cannot write %s: %s", l->opt.output, strerror(errno));
            }
            while (i < niov && (size_t)w >= iov[i].iov_len) {
                w -= (ssize_t)iov[i].iov_len;
                i++;
            }
            if (i < niov && w > 0) {
                iov[i].iov_base = (uint8_t *)iov[i].iov_base + w;
                iov[i].iov_len -= (size_t)w;
            }
        }
        p += batch;
    }
    close(fd);
}
