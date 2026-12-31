#include "tld.h"
#include <fnmatch.h>
#include <pthread.h>

#define SYM_CHUNK 4096

typedef struct {
    _Atomic uint64_t meta;
    _Atomic(Symbol *) ptr;
} SymSlot;

static SymSlot *sym_slots;
static size_t sym_cap;
static pthread_mutex_t sym_grow_mu = PTHREAD_MUTEX_INITIALIZER;
static size_t nsyms_total;
static int table_ready;
static int sym_list_built;
static int sym_stats_on;
static _Atomic uint64_t st_lookups, st_creates, st_probes, st_hash_collisions;
Link *L;
static Symbol **undef_deferred;
static size_t nundef_deferred, capundef_deferred;

typedef struct {
    const char *name;
    size_t len;
    uint32_t hash;
    Symbol *sym;
    int is_default;
} VDef;
static VDef *vdefs;
static size_t nvdefs, capvdefs;
static pthread_mutex_t vdef_mu = PTHREAD_MUTEX_INITIALIZER;

static void vdef_rehash(size_t cap) {
    VDef *old = vdefs;
    size_t oldcap = capvdefs;
    vdefs = xcalloc(cap, sizeof(VDef));
    capvdefs = cap;
    nvdefs = 0;
    for (size_t i = 0; i < oldcap; i++) {
        if (!old[i].name) continue;
        size_t j = old[i].hash & (cap - 1);
        while (vdefs[j].name) j = (j + 1) & (cap - 1);
        vdefs[j] = old[i];
        nvdefs++;
    }
    free(old);
}

static void vdef_add(const char *name, size_t len, uint32_t h, Symbol *s, int is_default) {
    pthread_mutex_lock(&vdef_mu);
    if (!capvdefs) vdef_rehash(64);
    if ((nvdefs + 1) * 2 > capvdefs) vdef_rehash(capvdefs * 2);
    size_t i = h & (capvdefs - 1);
    while (vdefs[i].name) {
        if (vdefs[i].len == len && vdefs[i].hash == h &&
            memcmp(vdefs[i].name, name, len) == 0) {
            if (is_default && !vdefs[i].is_default) {
                vdefs[i].sym = s;
                vdefs[i].is_default = 1;
            }
            pthread_mutex_unlock(&vdef_mu);
            return;
        }
        i = (i + 1) & (capvdefs - 1);
    }
    vdefs[i] = (VDef){ .name = name, .len = len, .hash = h,
                       .sym = s, .is_default = is_default };
    nvdefs++;
    pthread_mutex_unlock(&vdef_mu);
}

static Symbol *vdef_find(const char *name, size_t len) {
    if (!capvdefs) return NULL;
    uint32_t h = hash_bytes(name, len);
    size_t i = h & (capvdefs - 1);
    while (vdefs[i].name) {
        if (vdefs[i].len == len && vdefs[i].hash == h &&
            memcmp(vdefs[i].name, name, len) == 0)
            return vdefs[i].sym;
        i = (i + 1) & (capvdefs - 1);
    }
    return NULL;
}

static Symbol *sym_arena;
static size_t sym_arena_cap;
static size_t sym_arena_used;
static size_t sym_block;
static Symbol *sym_overflow;
static size_t sym_overflow_cap, sym_overflow_used;
static pthread_mutex_t sym_overflow_mu = PTHREAD_MUTEX_INITIALIZER;
static __thread Symbol *tls_sym_ptr;
static __thread size_t tls_sym_left;
static __thread size_t tls_new_syms;

static void tls_flush_new_syms(void) {
    if (!tls_new_syms) return;
    __atomic_fetch_add(&nsyms_total, tls_new_syms, __ATOMIC_RELAXED);
    __atomic_fetch_add(&L->nglobal_syms, tls_new_syms, __ATOMIC_RELAXED);
    tls_new_syms = 0;
}

static Symbol *sym_alloc(void) {
    if (!tls_sym_left) {
        size_t start = __atomic_fetch_add(&sym_arena_used, sym_block, __ATOMIC_RELAXED);
        if (start + sym_block <= sym_arena_cap) {
            tls_sym_ptr = &sym_arena[start];
            tls_sym_left = sym_block;
        } else {
            pthread_mutex_lock(&sym_overflow_mu);
            if (sym_overflow_used + sym_block > sym_overflow_cap) {
                sym_overflow_cap = sym_block * 8;
                sym_overflow = xcalloc(sym_overflow_cap, sizeof(Symbol));
                sym_overflow_used = 0;
            }
            tls_sym_ptr = &sym_overflow[sym_overflow_used];
            sym_overflow_used += sym_block;
            tls_sym_left = sym_block;
            pthread_mutex_unlock(&sym_overflow_mu);
        }
    }
    Symbol *s = tls_sym_ptr++;
    tls_sym_left--;
    s->is_abs = 0;
    s->dynsym_idx = -1;
    s->got_idx = -1;
    s->plt_idx = -1;
    s->needs_plt = 0;
    s->needs_copy = 0;
    s->canon_min = UINT64_MAX;
    return s;
}

static inline void sym_lock(Symbol *s) {
    while (__atomic_exchange_n(&s->sym_lock, 1, __ATOMIC_ACQUIRE)) {
        __builtin_ia32_pause();
    }
}

static inline void sym_unlock(Symbol *s) {
    __atomic_store_n(&s->sym_lock, 0, __ATOMIC_RELEASE);
}

#define SYM_CACHE_BITS 11
#define SYM_CACHE_SIZE (1u << SYM_CACHE_BITS)
typedef struct {
    uint64_t key;
    uint32_t len;
    uint32_t gen;
    Symbol *s;
} SymCache;
static __thread SymCache sym_cache[SYM_CACHE_SIZE];
static uint32_t sym_gen = 1;

static void sym_table_alloc(size_t cap) {
    SymSlot *slots = huge_alloc(cap * sizeof(SymSlot));
    pthread_mutex_lock(&sym_grow_mu);
    if (!table_ready || sym_cap < cap) {
        sym_slots = slots;
        sym_cap = cap;
        table_ready = 1;
    }
    pthread_mutex_unlock(&sym_grow_mu);
}

static int sym_stats_printed;

static void sym_stats_report(void) {
    if (!sym_stats_on || sym_stats_printed) return;
    sym_stats_printed = 1;
    uint64_t lookups = __atomic_load_n(&st_lookups, __ATOMIC_RELAXED);
    uint64_t probes = __atomic_load_n(&st_probes, __ATOMIC_RELAXED);
    uint64_t creates = __atomic_load_n(&st_creates, __ATOMIC_RELAXED);
    uint64_t hcol = __atomic_load_n(&st_hash_collisions, __ATOMIC_RELAXED);
    uint64_t coll = probes > lookups ? probes - lookups : 0;
    double load = sym_cap ? (double)nsyms_total / (double)sym_cap : 0.0;
    fprintf(stderr, "tld-sym-stats: slots=%zu symbols=%zu load=%.3f lookups=%llu "
                    "creates=%llu probes=%llu avg_probes=%.3f collision_probes=%llu "
                    "collision_rate=%.4f hash_collisions=%llu\n",
            sym_cap, nsyms_total, load,
            (unsigned long long)lookups, (unsigned long long)creates,
            (unsigned long long)probes,
            lookups ? (double)probes / (double)lookups : 0.0,
            (unsigned long long)coll,
            probes ? (double)coll / (double)probes : 0.0,
            (unsigned long long)hcol);
}

void sym_stats_finish(void) {
    sym_stats_report();
}

void sym_stats_disable(void) {
    sym_stats_on = 0;
}

static int sym_stats_registered;

void sym_init(Link *l) {
    L = l;
    l->sym_all = NULL;
    l->nsym_all = 0;
    if (!sym_stats_registered) {
        sym_stats_registered = 1;
        sym_stats_on = getenv("TLD_SYM_STATS") != NULL;
        if (sym_stats_on) { atexit(sym_stats_finish); }
    }
    sym_gen++;
}

static void sym_rehash_to(size_t cap) {
    SymSlot *fresh = huge_alloc(cap * sizeof(SymSlot));
    pthread_mutex_lock(&sym_grow_mu);
    if (cap <= sym_cap) {
        pthread_mutex_unlock(&sym_grow_mu);
        return;
    }
    SymSlot *old = sym_slots;
    size_t oldcap = sym_cap;
    sym_slots = fresh;
    sym_cap = cap;
    for (size_t j = 0; j < oldcap; j++) {
        uint64_t h = old[j].meta;
        if (!h) continue;
        Symbol *s = old[j].ptr;
        if (!s) continue;
        size_t i = h & (cap - 1);
        while (sym_slots[i].meta) i = (i + 1) & (cap - 1);
        sym_slots[i].meta = h;
        sym_slots[i].ptr = s;
    }
    (void)old;
    table_ready = 1;
    pthread_mutex_unlock(&sym_grow_mu);
}

static void dso_ver_reset_state(void);
void sym_reset(void) {
    if (sym_slots) memset(sym_slots, 0, sym_cap * sizeof(SymSlot));
    nsyms_total = 0;
    sym_list_built = 0;
    table_ready = sym_slots != NULL;
    sym_gen++;
    dso_ver_reset_state();
}

void sym_reserve(Link *l, size_t total, size_t global_entries) {
    if (!sym_arena) {
        /* Only non-local symtab entries get a Symbol record; local entries
           live in the per-object symmap. Size the arena from the global count
           so objects with many local entries do not over-reserve. */
        sym_arena_cap = global_entries ? global_entries + global_entries / 8 + 256
                                       : total + 16;
        sym_arena = huge_alloc(sym_arena_cap * sizeof(Symbol));
        sym_arena_used = 0;
        sym_block = sym_arena_cap / 8;
        if (sym_block > 64) sym_block = 64;
        if (sym_block < 8) sym_block = 8;
    }
    size_t want = 2048;
    size_t target = global_entries + global_entries / 2 + 1024;
    if (target < total * 2 + 1024 && global_entries == 0) target = total * 2 + 1024;
    while (want < target) want <<= 1;
    if (!table_ready || sym_cap < want) sym_table_alloc(want);
}

void sym_assign_batch(InputFile **batch, size_t n) {
    size_t reserve = 0;
    for (size_t i = 0; i < n; i++) reserve += batch[i]->nglobal_entries;
    size_t need = (size_t)nsyms_total + reserve * 2 + 1024;
    size_t want_cap = table_ready ? sym_cap : 2048;
    while (need * 10 >= want_cap * 7) want_cap <<= 1;
    if (!table_ready) sym_table_alloc(want_cap);
    else if (want_cap > sym_cap) sym_rehash_to(want_cap);
}

static Symbol *sym_find_raw(const char *name, size_t len, uint64_t h, int create) {
    if (!table_ready) {
        if (!create) return NULL;
        sym_table_alloc(2048);
    }
    if (h == 0) h = 1;
    size_t i = h & (sym_cap - 1);
    size_t probes = 0;
    if (sym_stats_on) __atomic_fetch_add(&st_lookups, 1, __ATOMIC_RELAXED);
    for (;;) {
        if (++probes > sym_cap + 16)
            die("symbol table full (cap=%zu); too many symbols in one object", sym_cap);
        if (sym_stats_on) __atomic_fetch_add(&st_probes, 1, __ATOMIC_RELAXED);
        SymSlot *sl = &sym_slots[i];
        uint64_t m = __atomic_load_n(&sl->meta, __ATOMIC_ACQUIRE);
        if (m == 0) {
            if (!create) return NULL;
            Symbol *s = sym_alloc();
            s->name = NULL;
            s->name_len = (uint32_t)len;
            s->hash = h;
            s->state = 0;
            s->sym_lock = 0;
            uint64_t zero = 0;
            if (__atomic_compare_exchange_n(&sl->meta, &zero, h, 0,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                s->name = name;
                __atomic_store_n(&sl->ptr, s, __ATOMIC_RELEASE);
                tls_new_syms++;
                if (L) __atomic_fetch_add(&L->sym_epoch, 1, __ATOMIC_RELAXED);
                if (sym_stats_on) __atomic_fetch_add(&st_creates, 1, __ATOMIC_RELAXED);
                return s;
            }
            continue;
        }
        if (m == h) {
            Symbol *s = __atomic_load_n(&sl->ptr, __ATOMIC_ACQUIRE);
            while (!s) {
                __builtin_ia32_pause();
                s = __atomic_load_n(&sl->ptr, __ATOMIC_ACQUIRE);
            }
            if (s->name_len == len && memcmp(s->name, name, len) == 0)
                return s;
            if (sym_stats_on) __atomic_fetch_add(&st_hash_collisions, 1, __ATOMIC_RELAXED);
        }
        i = (i + 1) & (sym_cap - 1);
    }
}

Symbol *sym_find(const char *name) {
    if (!name || !table_ready) return NULL;
    size_t len = strlen(name);
    return sym_find_raw(name, len, hash_bytes(name, len), 0);
}

Symbol *sym_find_hashed(const char *name, size_t len, uint64_t hash) {
    if (!name || !table_ready) return NULL;
    return sym_find_raw(name, len, hash, 0);
}

Symbol *sym_get_len(const char *name, size_t len) {
    uint64_t h = hash_bytes(name, len);
    Symbol *s = sym_find_raw(name, len, h, 1);
    tls_flush_new_syms();
    return s;
}

Symbol *sym_get(const char *name) {
    return sym_get_len(name, strlen(name));
}

void sym_ensure_dynsym(Link *l, Symbol *s) {
    if (!s || s->is_dynamic) return;
    s->is_dynamic = 1;
    if (l->ndynsyms == l->cap_dynsyms) {
        l->cap_dynsyms = l->cap_dynsyms ? l->cap_dynsyms * 2 : 64;
        l->dynsyms = xrealloc(l->dynsyms, l->cap_dynsyms * sizeof(Symbol *));
    }
    l->dynsyms[l->ndynsyms++] = s;
}

static int file_ord(InputFile *f) { return f ? f->ord : INT_MAX; }

static void set_defined(Symbol *s, InputFile *f, InputSection *isec,
                        uint64_t value, uint8_t type, uint8_t binding, uint64_t sz,
                        uint8_t visibility) {
    if (s->state == 1) {
        int old_weak = s->binding == STB_WEAK;
        int new_weak = binding == STB_WEAK;
        if (old_weak && !new_weak) {
            /* strong replaces weak */
        } else if (!old_weak && new_weak) {
            return;
        } else if (old_weak && new_weak) {
            if (file_ord(f) >= file_ord(s->file)) return;
        } else if (!L->opt.allow_multiple_defs) {
            die("multiple definition of '%s' (first in %s, again in %s)",
                s->name, s->file ? s->file->path : "?", f ? f->path : "?");
        } else {
            if (file_ord(f) >= file_ord(s->file)) return;
        }
    }
    s->state = 1;
    s->file = f;
    s->isec = isec;
    s->value = value;
    s->sym_size = sz;
    s->type = type;
    s->binding = binding;
    s->visibility = visibility;
    s->is_import = 0;
}

static const char *sym_wrap_name(const char *name, int is_undef) {
    if (!is_undef || !L || !L->nwrap_syms) return name;
    for (size_t i = 0; i < L->nwrap_syms; i++) {
        if (strcmp(name, L->wrap_syms[i]) == 0)
            return L->wrap_names[i];
    }
    if (strncmp(name, "__real_", 7) == 0) {
        const char *base = name + 7;
        for (size_t i = 0; i < L->nwrap_syms; i++) {
            if (strcmp(base, L->wrap_syms[i]) == 0)
                return base;
        }
    }
    return name;
}

static void sym_note_rank(Symbol *s, uint64_t key) {
    uint64_t cur = __atomic_load_n(&s->canon_min, __ATOMIC_RELAXED);
    while (key < cur &&
           !__atomic_compare_exchange_n(&s->canon_min, &cur, key, 1,
                                        __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
}

/* Reference-name intern cache: the same name is looked up once per object
   that references it.  A per-thread direct-mapped table keeps the Symbol
   for recently seen names so a repeated reference skips hashing the name
   and probing the global table. */
static inline uint64_t sym_cache_key(const char *name, size_t len) {
    uint64_t a = 0, b = 0;
    if (len >= 8) {
        memcpy(&a, name, 8);
        memcpy(&b, name + len - 8, 8);
    } else {
        memcpy(&a, name, len);
    }
    return a ^ (b * 0x9e3779b97f4a7c15ULL);
}

static inline uint32_t sym_cache_index(uint64_t key, size_t len) {
    uint64_t x = (key ^ ((uint64_t)len << 32)) * 0x9e3779b97f4a7c15ULL;
    return (uint32_t)(x >> (64 - SYM_CACHE_BITS));
}

static inline Symbol *sym_cache_get(const char *name, size_t len, uint64_t key, uint32_t ci) {
    SymCache *c = &sym_cache[ci];
    if (c->gen != sym_gen || c->len != (uint32_t)len || c->key != key) return NULL;
    Symbol *s = c->s;
    if (s->name_len == len && memcmp(s->name, name, len) == 0) return s;
    return NULL;
}

static inline void sym_cache_put(uint32_t ci, size_t len, uint64_t key, Symbol *s) {
    SymCache *c = &sym_cache[ci];
    c->key = key;
    c->len = (uint32_t)len;
    c->gen = sym_gen;
    c->s = s;
}

static void sym_register_one(InputFile *f, size_t i, const char *name, size_t nlen, Symbol *s) {
    Elf64_Sym *es = &f->syms[i];
    uint8_t bind = ELF64_ST_BIND(es->st_info);
    uint8_t type = ELF64_ST_TYPE(es->st_info);
    f->symmap[i] = s;
    sym_note_rank(s, ((uint64_t)f->sym_rank << 32) | (uint32_t)i);

    uint32_t shndx = input_sym_shndx(f, es);
    if (shndx != SHN_UNDEF && nlen > 0) {
        const char *at = memchr(name, '@', nlen);
        if (at) {
            size_t blen = (size_t)(at - name);
            vdef_add(name, blen, hash_bytes(name, blen), s, at + 1 < name + nlen && at[1] == '@');
        }
    }
    if (shndx == SHN_UNDEF) {
        if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == 0) {
            if (bind == STB_GLOBAL) {
                uint8_t ob = __atomic_exchange_n(&s->binding, STB_GLOBAL, __ATOMIC_RELAXED);
                if (ob != STB_GLOBAL && L)
                    __atomic_fetch_add(&L->sym_epoch, 1, __ATOMIC_RELAXED);
            } else {
                uint8_t expected = 0;
                __atomic_compare_exchange_n(&s->binding, &expected, STB_WEAK, 1,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED);
            }
        }
        if (type != STT_NOTYPE &&
            __atomic_load_n(&s->type, __ATOMIC_RELAXED) != type) {
            sym_lock(s);
            if (s->state == 0 &&
                (s->type == STT_NOTYPE || type < s->type))
                s->type = type;
            sym_unlock(s);
        }
        return;
    }
    sym_lock(s);
    if (shndx == SHN_COMMON) {
        uint64_t align = es->st_value ? es->st_value : 1;
        if (s->state == 3) {
            if (es->st_size > s->common_size) s->common_size = es->st_size;
            if (align > s->common_align) s->common_align = align;
            if (bind == STB_GLOBAL) s->binding = STB_GLOBAL;
        } else if (s->state == 0) {
            s->state = 3;
            s->file = f;
            s->common_size = es->st_size;
            s->common_align = align;
            s->type = type;
            s->binding = bind;
        } else if (s->state == 2) {
            s->state = 3;
            s->file = f;
            s->common_size = es->st_size;
            s->common_align = align;
            s->binding = bind;
        }
        if (L) __atomic_fetch_add(&L->sym_epoch, 1, __ATOMIC_RELAXED);
    } else if (shndx == SHN_ABS) {
        int replace_abs = 0;
        if (s->state == 1 && s->is_abs) {
            int old_weak = s->binding == STB_WEAK;
            int new_weak = bind == STB_WEAK;
            if (old_weak && !new_weak)
                replace_abs = 1;
            else if (old_weak == new_weak && file_ord(f) < file_ord(s->file))
                replace_abs = 1;
        }
        if (s->state == 0 || s->state == 3 || s->state == 2 || replace_abs) {
            s->state = 1;
            s->file = f;
            s->isec = NULL;
            s->value = es->st_value;
            s->is_abs = 1;
            s->type = type;
            s->binding = bind;
            s->sym_size = es->st_size;
            s->visibility = ELF64_ST_VISIBILITY(es->st_other);
            s->is_import = 0;
        }
    } else if (shndx < (uint32_t)f->nisec) {
        InputSection *is = &f->isecs[shndx];
        if (is->discarded) { sym_unlock(s); return; }
        if (is->outsec < 0) { sym_unlock(s); return; }
        if (s->state == 3) {
            s->state = 0;
            s->common_size = 0;
        }
        set_defined(s, f, is, es->st_value, type, bind, es->st_size, ELF64_ST_VISIBILITY(es->st_other));
        s->is_abs = 0;
    }
    sym_unlock(s);
}

void sym_register_object(InputFile *f) {
    if (!f->syms) return;
    size_t need = (size_t)nsyms_total + tls_new_syms + f->nglobal_entries + 64;
    size_t want_cap = table_ready ? sym_cap : 2048;
    while (need * 10 >= want_cap * 7) want_cap <<= 1;
    if (!table_ready) sym_table_alloc(want_cap);
    else if (want_cap > sym_cap) sym_rehash_to(want_cap);
    typedef struct {
        const char *name;
        uint64_t key;
        Symbol *hit;
        uint32_t idx, len, ci;
        uint64_t hash;
    } PreSym;
    PreSym pre[128];
    size_t i = 1, n = f->nsyms;
    while (i < n) {
        size_t end = MIN(n, i + ARRAY_SIZE(pre));
        size_t np = 0;
        /* Resolve a batch of names: a cached intern hit skips the hash and
           table probe entirely, a miss hashes and prefetches its hash slot
           so the table miss overlaps with hashing the following names. */
        for (size_t j = i; j < end; j++) {
            Elf64_Sym *es = &f->syms[j];
            if (es->st_name == 0) continue;
            if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) continue;
            const char *name = f->strtab + es->st_name;
            if (!name[0]) continue;
            if (L->nwrap_syms) {
                const char *mapped = sym_wrap_name(name, input_sym_shndx(f, es) == SHN_UNDEF);
                if (mapped != name) name = mapped;
            }
            size_t nlen = strlen(name);
            uint64_t key = sym_cache_key(name, nlen);
            uint32_t ci = sym_cache_index(key, nlen);
            Symbol *hit = sym_cache_get(name, nlen, key, ci);
            pre[np].name = name;
            pre[np].idx = (uint32_t)j;
            pre[np].len = (uint32_t)nlen;
            pre[np].key = key;
            pre[np].ci = ci;
            pre[np].hit = hit;
            if (!hit) {
                uint64_t h = hash_bytes(name, nlen);
                pre[np].hash = h;
                __builtin_prefetch(&sym_slots[h & (sym_cap - 1)], 1, 2);
            }
            np++;
        }
        for (size_t k = 0; k < np; k++) {
            Symbol *s = pre[k].hit;
            if (!s) {
                s = sym_find_raw(pre[k].name, pre[k].len, pre[k].hash, 1);
                sym_cache_put(pre[k].ci, pre[k].len, pre[k].key, s);
            }
            sym_register_one(f, pre[k].idx, pre[k].name, pre[k].len, s);
        }
        i = end;
    }
    tls_flush_new_syms();
}

/* archive probing: does this member define a symbol we still need? */
int sym_archive_member_needed(InputFile *mf) {
    if (!mf->syms) return 0;
    for (size_t i = 1; i < mf->nsyms; i++) {
        Elf64_Sym *es = &mf->syms[i];
        uint32_t shndx = input_sym_shndx(mf, es);
        if (shndx == SHN_UNDEF) continue;
        uint8_t bind = ELF64_ST_BIND(es->st_info);
        if (bind == STB_LOCAL) continue;
        if (es->st_name == 0) continue;
        const char *name = mf->strtab + es->st_name;
        Symbol *s = sym_find(name);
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

/* ---------- DSO symbol index ---------- */
typedef struct {
    InputFile *dso;
    uint32_t sym_idx;
} DsoHit;

static uint32_t gnu_hash_bytes(const char *name, size_t len) {
    uint32_t h = 5381;
    for (size_t i = 0; i < len; i++)
        h = (h << 5) + h + (uint8_t)name[i];
    return h;
}

static uint32_t elf_hash_bytes(const char *name, size_t len) {
    uint32_t h = 0;
    for (size_t i = 0; i < len; i++) {
        h = (h << 4) + (uint8_t)name[i];
        uint32_t g = h & 0xf0000000u;
        if (g) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

static int dso_name_eq(const char *dn, const char *name, size_t len) {
    return strncmp(dn, name, len) == 0 && dn[len] == '\0';
}

static const char *dso_str(const char *tab, size_t tab_size, uint32_t off) {
    if (!tab || off >= tab_size) return NULL;
    const char *s = tab + off;
    if (!memchr(s, 0, tab_size - off)) return NULL;
    return s;
}

static const char *dso_verdef_name(InputFile *dso, uint16_t idx, uint32_t *hash) {
    if (!dso->verdef || !dso->dynstr) return NULL;
    const uint8_t *base = dso->verdef;
    size_t off = 0;
    while (off + sizeof(Elf64_Verdef) <= dso->verdef_size) {
        const Elf64_Verdef *vd = (const Elf64_Verdef *)(base + off);
        if (vd->vd_version != 1) return NULL;
        if ((vd->vd_ndx & 0x7fff) == idx) {
            if (!vd->vd_cnt || vd->vd_aux > dso->verdef_size - off) return NULL;
            size_t aoff = off + vd->vd_aux;
            if (aoff + sizeof(Elf64_Verdaux) > dso->verdef_size) return NULL;
            const Elf64_Verdaux *aux = (const Elf64_Verdaux *)(base + aoff);
            if (aux->vda_name >= dso->dynstr_size ||
                !memchr(dso->dynstr + aux->vda_name, '\0', dso->dynstr_size - aux->vda_name))
                return NULL;
            if (hash) *hash = vd->vd_hash;
            return dso->dynstr + aux->vda_name;
        }
        if (!vd->vd_next || vd->vd_next < sizeof(Elf64_Verdef)) break;
        off += vd->vd_next;
    }
    return NULL;
}

static void dso_sym_version(InputFile *dso, uint32_t idx, const char **name,
                            uint32_t *hash, int *hidden) {
    *name = NULL;
    if (hash) *hash = 0;
    *hidden = 0;
    if (!dso->versym || idx >= dso->nversym) return;
    uint16_t v = dso->versym[idx];
    uint16_t ndx = v & 0x7fff;
    *hidden = (v & 0x8000) != 0;
    if (ndx >= 2) *name = dso_verdef_name(dso, ndx, hash);
}

static int dso_pick(InputFile *dso, uint32_t idx, const char *want_ver, int want_hidden,
                    uint32_t *first, int *have_first, uint32_t *out) {
    const char *vn = NULL;
    uint32_t vh = 0;
    int hidden = 0;
    dso_sym_version(dso, idx, &vn, &vh, &hidden);
    if (want_ver) {
        (void)want_hidden;
        if (vn && strcmp(vn, want_ver) != 0) return 0;
        *out = idx;
        return 1;
    }
    if (!vn || !hidden) {
        *out = idx;
        return 1;
    }
    if (!*have_first) {
        *first = idx;
        *have_first = 1;
    }
    return 0;
}

static int dso_hash_lookup(InputFile *dso, const char *name, size_t len,
                           uint32_t gh, uint32_t eh, const char *want_ver,
                           int want_hidden, uint32_t *out) {
    if (!dso->dynsyms || !dso->dynstr) return 0;
    uint32_t first = 0;
    int have_first = 0;
    if (dso->gnu_hash && dso->gnu_hash_size >= 16) {
        const uint32_t *hdr = (const uint32_t *)dso->gnu_hash;
        uint32_t nbuckets = hdr[0], symoff = hdr[1], bloom_size = hdr[2], bloom_shift = hdr[3];
        if (bloom_size && nbuckets) {
            const uint64_t *bloom = (const uint64_t *)(hdr + 4);
            const uint32_t *buckets = (const uint32_t *)(bloom + bloom_size);
            const uint32_t *chains = buckets + nbuckets;
            uint32_t h = gh;
            uint64_t word = bloom[(h / 64) % bloom_size];
            uint64_t mask = (1ULL << (h % 64)) | (1ULL << ((h >> bloom_shift) % 64));
            if ((word & mask) != mask) return 0;
            uint32_t idx = buckets[h % nbuckets];
            if (idx < symoff) return 0;
            for (; idx < dso->ndynsyms; idx++) {
                uint32_t cv = chains[idx - symoff];
                if ((cv | 1) == (h | 1)) {
                    const char *dn = dso_str(dso->dynstr, dso->dynstr_size,
                                              dso->dynsyms[idx].st_name);
                    if (dn && dso_name_eq(dn, name, len) &&
                        dso->dynsyms[idx].st_shndx != SHN_UNDEF) {
                        if (dso_pick(dso, idx, want_ver, want_hidden, &first, &have_first, out))
                            return 1;
                    }
                }
                if (cv & 1) break;
            }
        }
        if (have_first) { *out = first; return 1; }
        return 0;
    }
    if (dso->sysv_hash && dso->sysv_hash_size >= 8) {
        const uint32_t *tab = dso->sysv_hash;
        uint32_t nbucket = tab[0], nchain = tab[1];
        uint32_t h = eh;
        for (uint32_t i = tab[2 + h % nbucket]; i && i < nchain && i < dso->ndynsyms;
             i = tab[2 + nbucket + i]) {
            Elf64_Sym *ds = &dso->dynsyms[i];
            const char *dn = dso_str(dso->dynstr, dso->dynstr_size, ds->st_name);
            if (ds->st_name && ds->st_shndx != SHN_UNDEF && dn &&
                dso_name_eq(dn, name, len)) {
                if (dso_pick(dso, i, want_ver, want_hidden, &first, &have_first, out))
                    return 1;
            }
        }
        if (have_first) { *out = first; return 1; }
        return 0;
    }
    for (uint32_t i = 1; i < dso->ndynsyms; i++) {
        Elf64_Sym *ds = &dso->dynsyms[i];
        if (ds->st_shndx == SHN_UNDEF || !ds->st_name) continue;
        const char *dn = dso_str(dso->dynstr, dso->dynstr_size, ds->st_name);
        if (dn && dso_name_eq(dn, name, len)) {
            if (dso_pick(dso, i, want_ver, want_hidden, &first, &have_first, out))
                return 1;
        }
    }
    if (have_first) { *out = first; return 1; }
    return 0;
}

static int dso_lookup(Link *l, const char *name, size_t len, const char *want_ver,
                      int want_hidden, DsoHit *out) {
    uint32_t gh = gnu_hash_bytes(name, len);
    uint32_t eh = elf_hash_bytes(name, len);
    for (size_t di = 0; di < l->ndsos; di++) {
        InputFile *dso = l->dsos[di];
        uint32_t idx;
        if (dso_hash_lookup(dso, name, len, gh, eh, want_ver, want_hidden, &idx)) {
            out->dso = dso;
            out->sym_idx = idx;
            return 1;
        }
    }
    return 0;
}

typedef struct {
    const char *name;
    uint32_t name_len;
    const char *ver;
    uint32_t ver_len;
    uint32_t hash;
    InputFile *dso;
    uint32_t sym_idx;
} DsoVerSlot;

static DsoVerSlot *dso_ver_slots;
static size_t dso_ver_cap;
static DsoVerSlot *dso_def_slots;
static size_t dso_def_cap;
static int dso_ver_ready;
static int dso_ver_full_ready;

static void dso_ver_reset_state(void) {
    free(dso_ver_slots);
    dso_ver_slots = NULL;
    dso_ver_cap = 0;
    free(dso_def_slots);
    dso_def_slots = NULL;
    dso_def_cap = 0;
    dso_ver_ready = 0;
    dso_ver_full_ready = 0;
}

static uint32_t dso_ver_hash(const char *name, size_t nlen,
                             const char *ver, size_t vlen) {
    uint32_t h = hash_bytes(name, nlen);
    if (ver) h = (h * 0x9e3779b1u) ^ hash_bytes(ver, vlen);
    return h ? h : 1;
}

static void dso_ver_insert(DsoVerSlot *tab, size_t cap, const char *name,
                           size_t nlen, const char *ver, size_t vlen,
                           InputFile *dso, uint32_t sym_idx) {
    uint32_t h = dso_ver_hash(name, nlen, ver, vlen);
    size_t i = h & (cap - 1);
    for (;;) {
        DsoVerSlot *sl = &tab[i];
        if (!sl->name) {
            sl->name = name;
            sl->name_len = (uint32_t)nlen;
            sl->ver = ver;
            sl->ver_len = (uint32_t)vlen;
            sl->hash = h;
            sl->dso = dso;
            sl->sym_idx = sym_idx;
            return;
        }
        if (sl->hash == h && sl->name_len == nlen && sl->ver_len == vlen &&
            memcmp(sl->name, name, nlen) == 0 &&
            (!vlen || memcmp(sl->ver, ver, vlen) == 0))
            return;
        i = (i + 1) & (cap - 1);
    }
}

static DsoVerSlot *dso_ver_find(DsoVerSlot *tab, size_t cap, const char *name,
                                size_t nlen, const char *ver, size_t vlen) {
    if (!tab) return NULL;
    uint32_t h = dso_ver_hash(name, nlen, ver, vlen);
    size_t i = h & (cap - 1);
    for (;;) {
        DsoVerSlot *sl = &tab[i];
        if (!sl->name) return NULL;
        if (sl->hash == h && sl->name_len == nlen && sl->ver_len == vlen &&
            memcmp(sl->name, name, nlen) == 0 &&
            (!vlen || memcmp(sl->ver, ver, vlen) == 0))
            return sl;
        i = (i + 1) & (cap - 1);
    }
}

static const char **dso_version_names(InputFile *f, uint32_t *maxidx_out) {
    uint32_t maxidx = 0;
    for (int i = 0; i < f->nisec; i++) {
        Elf64_Shdr *sh = &f->shdrs[i];
        if (sh->sh_offset > f->size || sh->sh_size > f->size - sh->sh_offset) continue;
        if (sh->sh_type == SHT_GNU_verdef) {
            const uint8_t *p = f->data + sh->sh_offset;
            size_t off = 0;
            while (off + sizeof(Elf64_Verdef) <= sh->sh_size) {
                const Elf64_Verdef *vd = (const Elf64_Verdef *)(p + off);
                uint32_t ndx = vd->vd_ndx & 0x7fff;
                if (ndx > maxidx) maxidx = ndx;
                if (!vd->vd_next) break;
                off += vd->vd_next;
            }
        } else if (sh->sh_type == SHT_GNU_verneed) {
            const uint8_t *p = f->data + sh->sh_offset;
            size_t off = 0;
            while (off + sizeof(Elf64_Verneed) <= sh->sh_size) {
                const Elf64_Verneed *vn = (const Elf64_Verneed *)(p + off);
                size_t aoff = off + vn->vn_aux;
                for (uint16_t k = 0; k < vn->vn_cnt &&
                     aoff + sizeof(Elf64_Vernaux) <= sh->sh_size; k++) {
                    const Elf64_Vernaux *va = (const Elf64_Vernaux *)(p + aoff);
                    uint32_t ndx = va->vna_other & 0x7fff;
                    if (ndx > maxidx) maxidx = ndx;
                    if (!va->vna_next) break;
                    aoff += va->vna_next;
                }
                if (!vn->vn_next) break;
                off += vn->vn_next;
            }
        }
    }
    *maxidx_out = maxidx;
    if (!maxidx) return NULL;
    const char **names = xcalloc((size_t)maxidx + 1, sizeof(char *));
    for (int i = 0; i < f->nisec; i++) {
        Elf64_Shdr *sh = &f->shdrs[i];
        if (sh->sh_offset > f->size || sh->sh_size > f->size - sh->sh_offset) continue;
        const char *str = f->dynstr;
        size_t strsz = f->dynstr_size;
        if (sh->sh_link < (uint32_t)f->nisec) {
            Elf64_Shdr *ss = &f->shdrs[sh->sh_link];
            if (ss->sh_offset <= f->size && ss->sh_size <= f->size - ss->sh_offset) {
                str = (const char *)(f->data + ss->sh_offset);
                strsz = ss->sh_size;
            }
        }
        if (!str) continue;
        if (sh->sh_type == SHT_GNU_verdef) {
            const uint8_t *p = f->data + sh->sh_offset;
            size_t off = 0;
            while (off + sizeof(Elf64_Verdef) <= sh->sh_size) {
                const Elf64_Verdef *vd = (const Elf64_Verdef *)(p + off);
                uint32_t ndx = vd->vd_ndx & 0x7fff;
                size_t aoff = off + vd->vd_aux;
                if (ndx <= maxidx && aoff + sizeof(Elf64_Verdaux) <= sh->sh_size) {
                    const Elf64_Verdaux *va = (const Elf64_Verdaux *)(p + aoff);
                    const char *nm = dso_str(str, strsz, va->vda_name);
                    if (nm) names[ndx] = nm;
                }
                if (!vd->vd_next) break;
                off += vd->vd_next;
            }
        } else if (sh->sh_type == SHT_GNU_verneed) {
            const uint8_t *p = f->data + sh->sh_offset;
            size_t off = 0;
            while (off + sizeof(Elf64_Verneed) <= sh->sh_size) {
                const Elf64_Verneed *vn = (const Elf64_Verneed *)(p + off);
                size_t aoff = off + vn->vn_aux;
                for (uint16_t k = 0; k < vn->vn_cnt &&
                     aoff + sizeof(Elf64_Vernaux) <= sh->sh_size; k++) {
                    const Elf64_Vernaux *va = (const Elf64_Vernaux *)(p + aoff);
                    uint32_t ndx = va->vna_other & 0x7fff;
                    if (ndx <= maxidx) {
                        const char *nm = dso_str(str, strsz, va->vna_name);
                        if (nm) names[ndx] = nm;
                    }
                    if (!va->vna_next) break;
                    aoff += va->vna_next;
                }
                if (!vn->vn_next) break;
                off += vn->vn_next;
            }
        }
    }
    return names;
}

static void dso_ver_build(Link *l) {
    if (dso_ver_ready) return;
    dso_ver_ready = 1;
    size_t total = 0;
    for (size_t di = 0; di < l->ndsos; di++) {
        InputFile *f = l->dsos[di];
        if (f->dynsyms) total += f->ndynsyms;
    }
    if (!total) return;
    size_t cap = 16;
    while (cap < total * 2) cap <<= 1;
    dso_ver_slots = xcalloc(cap, sizeof(DsoVerSlot));
    dso_ver_cap = cap;
    dso_def_slots = xcalloc(cap, sizeof(DsoVerSlot));
    dso_def_cap = cap;
    for (size_t di = 0; di < l->ndsos; di++) {
        InputFile *f = l->dsos[di];
        if (!f->dynsyms || !f->dynstr) continue;
        const uint16_t *versym = NULL;
        size_t nversym = 0;
        for (int i = 0; i < f->nisec; i++) {
            Elf64_Shdr *sh = &f->shdrs[i];
            if (sh->sh_type == SHT_GNU_versym &&
                sh->sh_offset <= f->size &&
                sh->sh_size <= f->size - sh->sh_offset) {
                versym = (const uint16_t *)(f->data + sh->sh_offset);
                nversym = sh->sh_size / sizeof(uint16_t);
                break;
            }
        }
        for (size_t i = 1; i < f->ndynsyms; i++) {
            Elf64_Sym *ds = &f->dynsyms[i];
            if (ds->st_shndx == SHN_UNDEF || !ds->st_name) continue;
            const char *nm = dso_str(f->dynstr, f->dynstr_size, ds->st_name);
            if (!nm || !nm[0]) continue;
            size_t nlen = strlen(nm);
            int hidden = 0;
            if (versym && i < nversym)
                hidden = (versym[i] & 0x8000) != 0;
            if (!hidden)
                dso_ver_insert(dso_def_slots, dso_def_cap, nm, nlen, NULL, 0,
                               f, (uint32_t)i);
        }
    }
}

static void dso_ver_build_full(Link *l) {
    if (dso_ver_full_ready) return;
    dso_ver_full_ready = 1;
    for (size_t di = 0; di < l->ndsos; di++) {
        InputFile *f = l->dsos[di];
        if (!f->dynsyms || !f->dynstr) continue;
        const uint16_t *versym = NULL;
        size_t nversym = 0;
        for (int i = 0; i < f->nisec; i++) {
            Elf64_Shdr *sh = &f->shdrs[i];
            if (sh->sh_type == SHT_GNU_versym &&
                sh->sh_offset <= f->size &&
                sh->sh_size <= f->size - sh->sh_offset) {
                versym = (const uint16_t *)(f->data + sh->sh_offset);
                nversym = sh->sh_size / sizeof(uint16_t);
                break;
            }
        }
        uint32_t maxver = 0;
        const char **vernames = dso_version_names(f, &maxver);
        for (size_t i = 1; i < f->ndynsyms; i++) {
            Elf64_Sym *ds = &f->dynsyms[i];
            if (ds->st_shndx == SHN_UNDEF || !ds->st_name) continue;
            const char *nm = dso_str(f->dynstr, f->dynstr_size, ds->st_name);
            if (!nm || !nm[0]) continue;
            size_t nlen = strlen(nm);
            const char *ver = NULL;
            size_t vlen = 0;
            if (versym && i < nversym) {
                uint16_t raw = versym[i];
                uint32_t vi = raw & 0x7fff;
                if (vi >= 2 && vi <= maxver && vernames && vernames[vi]) {
                    ver = vernames[vi];
                    vlen = strlen(ver);
                }
            }
            dso_ver_insert(dso_ver_slots, dso_ver_cap, nm, nlen, ver, vlen,
                           f, (uint32_t)i);
        }
        free(vernames);
    }
}

static int dso_lookup_versioned(Link *l, const char *name, size_t len, DsoHit *out) {
    dso_ver_build(l);
    const char *at = memchr(name, '@', len);
    if (at) {
        dso_ver_build_full(l);
        size_t blen = (size_t)(at - name);
        const char *ver = at + 1;
        size_t vlen = len - blen - 1;
        if (vlen && ver[0] == '@') { ver++; vlen--; }
        DsoVerSlot *sl = NULL;
        if (vlen)
            sl = dso_ver_find(dso_ver_slots, dso_ver_cap, name, blen, ver, vlen);
        if (!sl)
            sl = dso_ver_find(dso_def_slots, dso_def_cap, name, blen, NULL, 0);
        if (!sl) return 0;
        out->dso = sl->dso;
        out->sym_idx = sl->sym_idx;
        return 1;
    }
    DsoVerSlot *sl = dso_ver_find(dso_def_slots, dso_def_cap, name, len, NULL, 0);
    if (!sl) return 0;
    out->dso = sl->dso;
    out->sym_idx = sl->sym_idx;
    return 1;
}

static int is_linker_defined(const char *name) {
    static const char *names[] = {
        "_GLOBAL_OFFSET_TABLE_", "_DYNAMIC", "__bss_start", "_edata", "edata",
        "_end", "end", "__executable_start", "_etext", "etext",
        "__init_array_start", "__init_array_end", "__fini_array_start",
        "__fini_array_end", "__preinit_array_start", "__preinit_array_end",
        "__rela_iplt_start", "__rela_iplt_end", "__dso_handle",
        "__ehdr_start", "__data_start", "data_start", ".TOC.",
        NULL
    };
    for (int i = 0; names[i]; i++)
        if (strcmp(name, names[i]) == 0) return 1;
    return 0;
}

static int is_c_identifier_name(const char *s) {
    if (!s || !*s) return 0;
    if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || *s == '_')) return 0;
    for (s++; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
              (*s >= '0' && *s <= '9') || *s == '_')) return 0;
    return 1;
}

/* __start_X and __stop_X name an input section. Looking X up with a walk of
   every input section costs O(symbols * sections) on a link with a million
   sections, so every candidate name is resolved in one pass over the
   inputs instead. */
typedef struct {
    const char *name;
    uint32_t len;
    uint64_t hash;
    int present;
    int outsec;
    uint32_t outsec_gen;
    uint64_t lo, hi;
    int found;
} StartStopRange;

static StartStopRange *ss_ranges;
static size_t ss_nranges;
static size_t *ss_slots;
static size_t ss_slotcap;
static int ss_ready;

static uint64_t ss_name_hash(const char *name, size_t len) {
    return hash_bytes(name, len);
}

static StartStopRange *start_stop_find(const char *name) {
    if (!ss_slotcap) return NULL;
    size_t len = strlen(name);
    uint64_t h = ss_name_hash(name, len);
    size_t idx = (size_t)h & (ss_slotcap - 1);
    while (ss_slots[idx]) {
        StartStopRange *r = &ss_ranges[ss_slots[idx] - 1];
        if (r->hash == h && r->len == (uint32_t)len && r->name[0] == name[0] &&
            memcmp(r->name, name, len + 1) == 0)
            return r;
        idx = (idx + 1) & (ss_slotcap - 1);
    }
    return NULL;
}

static void start_stop_slot_insert(size_t idx) {
    StartStopRange *r = &ss_ranges[idx];
    size_t slot = (size_t)r->hash & (ss_slotcap - 1);
    while (ss_slots[slot]) slot = (slot + 1) & (ss_slotcap - 1);
    ss_slots[slot] = idx + 1;
}

static void start_stop_grow(void) {
    size_t cap = ss_slotcap ? ss_slotcap * 2 : 16;
    while (cap < ss_nranges * 2 + 2) cap <<= 1;
    free(ss_slots);
    ss_slots = xcalloc(cap, sizeof(size_t));
    ss_slotcap = cap;
    for (size_t i = 0; i < ss_nranges; i++) start_stop_slot_insert(i);
}

static void start_stop_collect(Link *l) {
    free(ss_ranges);
    ss_ranges = NULL;
    ss_nranges = 0;
    free(ss_slots);
    ss_slots = NULL;
    ss_slotcap = 0;
    ss_ready = 1;
    size_t cap = 0;
    for (size_t ai = 0; ai < l->nsym_all; ai++) {
        Symbol *s = l->sym_all[ai];
        if (s->state != 0 && !s->start_stop) continue;
        const char *suf;
        if (strncmp(s->name, "__start_", 8) == 0) suf = s->name + 8;
        else if (strncmp(s->name, "__stop_", 7) == 0) suf = s->name + 7;
        else continue;
        if (!is_c_identifier_name(suf)) continue;
        if (start_stop_find(suf)) continue;
        if (ss_nranges == cap) {
            cap = cap ? cap * 2 : 8;
            ss_ranges = xrealloc(ss_ranges, cap * sizeof(StartStopRange));
        }
        size_t len = strlen(suf);
        ss_ranges[ss_nranges] = (StartStopRange){
            .name = suf, .len = (uint32_t)len, .hash = ss_name_hash(suf, len),
            .outsec = -1,
        };
        ss_nranges++;
        if (ss_nranges * 2 + 2 > ss_slotcap) start_stop_grow();
        else start_stop_slot_insert(ss_nranges - 1);
    }
    if (!ss_nranges) return;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs) continue;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->discarded || is->folded || is->outsec < 0) continue;
            StartStopRange *r = start_stop_find(is->name);
            if (r) r->present = 1;
        }
    }
}

static void start_stop_ranges(Link *l) {
    if (!ss_nranges) return;
    for (size_t i = 0; i < ss_nranges; i++) {
        ss_ranges[i].found = 0;
        ss_ranges[i].lo = UINT64_MAX;
        ss_ranges[i].hi = 0;
        ss_ranges[i].outsec = -1;
        ss_ranges[i].outsec_gen = 0;
    }
    uint32_t gen = 0;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs) continue;
        gen++;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->discarded || is->outsec < 0) continue;
            StartStopRange *r = start_stop_find(is->name);
            if (!r) continue;
            OutSection *o = &l->os[is->outsec];
            uint64_t a = o->vaddr + is->out_off;
            if (a < r->lo) { r->lo = a; }
            if (a + is->size > r->hi) { r->hi = a + is->size; }
            /* The section index keeps the old rule: the first matching
               section of the last input file that has one. */
            if (r->outsec_gen != gen) {
                r->outsec = is->outsec;
                r->outsec_gen = gen;
            }
            r->found = 1;
        }
    }
}

static int input_has_section(Link *l, const char *name) {
    (void)l;
    StartStopRange *r = start_stop_find(name);
    return r ? r->present : 0;
}

static int bsymbolic_protected(Link *l, Symbol *s) {
    int is_func = s->type == STT_FUNC || s->type == STT_GNU_IFUNC;
    switch (l->opt.symbolic_kind) {
    case 1: return 1;
    case 2: return is_func;
    case 3: return s->binding != STB_WEAK;
    case 4: return s->binding != STB_WEAK && is_func;
    default: return 0;
    }
}

static int common_sort_cmp(const void *pa, const void *pb) {
    Symbol *a = *(Symbol *const *)pa;
    Symbol *b = *(Symbol *const *)pb;
    uint64_t aa = a->common_align ? a->common_align : 1;
    uint64_t ba = b->common_align ? b->common_align : 1;
    if (aa != ba) return aa > ba ? -1 : 1;
    if (a->common_size != b->common_size) return a->common_size > b->common_size ? -1 : 1;
    return strcmp(a->name, b->name);
}

static void common_alloc(Link *l) {
    size_t n = 0;
    for (size_t ai = 0; ai < l->nsym_all; ai++)
        if (l->sym_all[ai]->state == 3) n++;
    if (!n) return;
    Symbol **cs = xmalloc(n * sizeof(Symbol *));
    size_t k = 0;
    for (size_t ai = 0; ai < l->nsym_all; ai++)
        if (l->sym_all[ai]->state == 3) cs[k++] = l->sym_all[ai];
    if (l->opt.sort_common) qsort(cs, n, sizeof(Symbol *), common_sort_cmp);
    for (size_t i = 0; i < n; i++) {
        Symbol *s = cs[i];
        uint64_t align = s->common_align ? s->common_align : 1;
        uint64_t off;
        bss_alloc_reserved(l, s->common_size ? s->common_size : 1, align, &off);
        s->common_off = off;
    }
    free(cs);
}

static int sym_auto_exportable(Symbol *s) {
    return (s->state == 1 || (s->state == 5 && s->start_stop)) &&
           !s->is_abs && s->visibility != STV_HIDDEN &&
           !s->ver_local &&
           (s->binding == STB_GLOBAL || s->binding == STB_WEAK);
}

int sym_lib_excluded(Link *l, Symbol *s) {
    if (!l->nexclude_libs || !s->file) return 0;
    const char *ap = s->file->archive_path;
    if (!ap) return 0;
    const char *base = strrchr(ap, '/');
    base = base ? base + 1 : ap;
    for (size_t i = 0; i < l->nexclude_libs; i++) {
        const char *pat = l->exclude_libs[i];
        if (strcasecmp(pat, "ALL") == 0) return 1;
        if (strcmp(pat, base) == 0 || strcmp(pat, ap) == 0) return 1;
    }
    return 0;
}

static const char *dso_soname(InputFile *f) {
    if (f->soname) return f->soname;
    const char *slash = strrchr(f->path, '/');
    return slash ? slash + 1 : f->path;
}

static void dso_rebuild_needed(Link *l, int filter_unused) {
    l->nneeded = 0;
    if (!l->ndsos) {
        l->needed = NULL;
        l->needed_off = NULL;
        return;
    }
    InputFile **keep = xmalloc(l->ndsos * sizeof(InputFile *));
    size_t nk = 0;
    for (size_t i = 0; i < l->ndsos; i++) {
        InputFile *f = l->dsos[i];
        if (filter_unused && f->as_needed && !f->needed_live) continue;
        f->lib_idx = (int)nk;
        keep[nk++] = f;
        const char *nm = dso_soname(f);
        int dup = 0;
        for (size_t j = 0; j < l->nneeded; j++)
            if (strcmp(l->needed[j], nm) == 0) { dup = 1; break; }
        if (!dup) {
            l->needed = xrealloc(l->needed, (l->nneeded + 1) * sizeof(char *));
            l->needed[l->nneeded++] = xstrdup(nm);
        }
    }
    free(l->dsos);
    l->dsos = keep;
    l->ndsos = nk;
}

/* Parallel registration allocates Symbols in thread arrival order. Order
   symbols by their first (input file, symbol index) appearance so passes over
   sym_all produce identical output for any thread count. An LSD radix sort on
   the 64-bit key replaces qsort: the key is mostly unique, and qsort over
   300k pointers with random symbol lookups dominated the pass. */
static int sym_name_cmp(const void *pa, const void *pb) {
    Symbol *a = *(Symbol *const *)pa;
    Symbol *b = *(Symbol *const *)pb;
    return strcmp(a->name, b->name);
}

static void sym_sort_canon(Symbol **all, size_t n) {
    if (n <= 1) return;
    typedef struct { uint64_t key; Symbol *sym; } SymKey;
    SymKey *a = xmalloc(n * sizeof(SymKey));
    SymKey *b = xmalloc(n * sizeof(SymKey));
    for (size_t i = 0; i < n; i++) {
        a[i].key = all[i]->canon_min;
        a[i].sym = all[i];
    }
    uint64_t mx = 0;
    for (size_t i = 0; i < n; i++)
        if (a[i].key > mx) mx = a[i].key;
    int passes = 0;
    while (mx) { passes++; mx >>= 16; }
    if (!passes) passes = 1;
    size_t *count = xmalloc(65536 * sizeof(size_t));
    for (int pi = 0; pi < passes; pi++) {
        int shift = pi * 16;
        memset(count, 0, 65536 * sizeof(size_t));
        for (size_t i = 0; i < n; i++)
            count[(a[i].key >> shift) & 0xffff]++;
        size_t sum = 0;
        for (int bkt = 0; bkt < 65536; bkt++) {
            size_t c = count[bkt];
            count[bkt] = sum;
            sum += c;
        }
        for (size_t i = 0; i < n; i++)
            b[count[(a[i].key >> shift) & 0xffff]++] = a[i];
        SymKey *t = a;
        a = b;
        b = t;
    }
    free(count);
    for (size_t i = 0; i < n; i++) all[i] = a[i].sym;
    free(a);
    free(b);
    for (size_t i = 0; i < n;) {
        size_t j = i + 1;
        while (j < n && all[j]->canon_min == all[i]->canon_min) j++;
        if (j - i > 1) qsort(all + i, j - i, sizeof(Symbol *), sym_name_cmp);
        i = j;
    }
}

typedef struct { Symbol **v; size_t n, cap; } SymVec;

typedef struct {
    Symbol **all;
    size_t nall, per;
    SymVec *vecs;
} UndefArg;

static void undef_collect_task(void *arg, size_t ci) {
    UndefArg *ua = arg;
    size_t start = ci * ua->per;
    size_t end = start + ua->per;
    if (end > ua->nall) end = ua->nall;
    SymVec *v = &ua->vecs[ci];
    for (size_t i = start; i < end; i++) {
        Symbol *s = ua->all[i];
        if (s->state != 0) continue;
        if (v->n == v->cap) {
            v->cap = v->cap ? v->cap * 2 : 64;
            v->v = xrealloc(v->v, v->cap * sizeof(Symbol *));
        }
        v->v[v->n++] = s;
    }
}

void sym_finalize(Link *l) {
    if (!sym_list_built) {
        sym_list_built = 1;
        Symbol **all = xmalloc((nsyms_total + 1) * sizeof(Symbol *));
        size_t n = 0;
        for (size_t i = 0; i < sym_cap; i++) {
            if (!sym_slots[i].meta) continue;
            Symbol *s = sym_slots[i].ptr;
            if (!s) continue;
            all[n++] = s;
        }
        sym_sort_canon(all, n);
        l->sym_all = all;
        l->nsym_all = n;
    }
    if (l->opt.relocatable) {
        /* A relocatable link keeps unresolved references unresolved and
         * leaves common symbols for the final link. */
        dso_rebuild_needed(l, 0);
        return;
    }
    Symbol **all = l->sym_all;
    size_t nall = l->nsym_all;
    nundef_deferred = 0;
    start_stop_collect(l);
    size_t ncand = 0;
    Symbol **cand = xmalloc((nall + 1) * sizeof(Symbol *));
    {
        size_t nchunks = (size_t)pool_workers() * 4;
        if (nchunks < 1) nchunks = 1;
        if (nchunks > nall) nchunks = nall ? nall : 1;
        size_t per = (nall + nchunks - 1) / nchunks;
        if (!per) per = 1;
        UndefArg ua = { .all = all, .nall = nall, .per = per,
                        .vecs = xcalloc(nchunks, sizeof(SymVec)) };
        pool_parallel(undef_collect_task, &ua, nchunks);
        for (size_t ci = 0; ci < nchunks; ci++) {
            SymVec *v = &ua.vecs[ci];
            if (v->n) {
                memcpy(cand + ncand, v->v, v->n * sizeof(Symbol *));
                ncand += v->n;
            }
            free(v->v);
        }
        free(ua.vecs);
    }
    for (size_t ai = 0; ai < ncand; ai++) {
        Symbol *s = cand[ai];
        if (s->state != 0) continue;
        if (is_linker_defined(s->name)) {
            s->state = 5;
            continue;
        }
        if (strncmp(s->name, "__start_", 8) == 0 &&
            is_c_identifier_name(s->name + 8) && input_has_section(l, s->name + 8)) {
            s->state = 5;
            s->start_stop = 1;
            s->visibility = l->opt.start_stop_protected ? STV_PROTECTED : STV_HIDDEN;
            continue;
        }
        if (strncmp(s->name, "__stop_", 7) == 0 &&
            is_c_identifier_name(s->name + 7) && input_has_section(l, s->name + 7)) {
            s->state = 5;
            s->start_stop = 2;
            s->visibility = l->opt.start_stop_protected ? STV_PROTECTED : STV_HIDDEN;
            continue;
        }
        DsoHit hit;
        int dso_found = dso_lookup_versioned(l, s->name, strlen(s->name), &hit);
        const char *at_name = strchr(s->name, '@');
        size_t lookup_len = at_name ? (size_t)(at_name - s->name) : strlen(s->name);
        const char *want_ver = NULL;
        int want_hidden = 0;
        if (at_name) {
            want_hidden = at_name[1] != '@';
            want_ver = at_name + (at_name[1] == '@' ? 2 : 1);
        }
        if (!dso_found)
            dso_found = dso_lookup(l, s->name, lookup_len, want_ver, want_hidden, &hit);
        if (!dso_found && at_name)
            dso_found = dso_lookup(l, s->name, lookup_len, NULL, 0, &hit);
        if (!dso_found) {
            size_t nl = strlen(s->name);
            const char *at = memchr(s->name, '@', nl);
            Symbol *vd = vdef_find(s->name, at ? (size_t)(at - s->name) : nl);
            if (vd && vd != s && vd->state == 1) {
                s->state = 1;
                s->file = vd->file;
                s->isec = vd->isec;
                s->value = vd->value;
                s->sym_size = vd->sym_size;
                s->type = vd->type;
                s->binding = vd->binding;
                s->is_abs = vd->is_abs;
                s->is_import = 0;
                continue;
            }
        }
        if (dso_found) {
            InputFile *dso = hit.dso;
            Elf64_Sym *dsym = &dso->dynsyms[hit.sym_idx];
            s->state = 2;
            s->dso = dso;
            s->dso_size = dsym->st_size;
            s->dso_value = dsym->st_value;
            s->type = ELF64_ST_TYPE(dsym->st_info);
            s->binding = ELF64_ST_BIND(dsym->st_info);
            s->is_import = 1;
            s->value = 0;
            dso->needed_live = 1;
            {
                const char *vn = NULL;
                uint32_t vh = 0;
                int vh_hidden = 0;
                dso_sym_version(dso, hit.sym_idx, &vn, &vh, &vh_hidden);
                if (vn) {
                    s->dso_ver_name = vn;
                    s->dso_ver_hash = vh;
                    s->dso_ver_hidden = vh_hidden;
                }
            }
            if (at_name && !s->ver_base)
                s->ver_base = xstrndup(s->name, lookup_len);
                } else if (s->binding != STB_WEAK && !l->opt.undefined_ok) {
            if (l->opt.noinhibit_exec) {
                if (tld_warnings_enabled()) {
                    const char *disp = s->name;
                    char *dem = NULL;
                    if (l->opt.demangle) disp = dem = tld_demangle(s->name);
                    warn("undefined reference to '%s'", disp);
                    free(dem);
                }
                l->opt.had_errors = 1;
                continue;
            }
            if (nundef_deferred == capundef_deferred) {
                capundef_deferred = capundef_deferred ? capundef_deferred * 2 : 16;
                undef_deferred = xrealloc(undef_deferred,
                                          capundef_deferred * sizeof(Symbol *));
            }
            s->unresolved_deferred = 1;
            undef_deferred[nundef_deferred++] = s;
            continue;
        } else {
            s->is_import = 0;
        }
    }
    dso_rebuild_needed(l, 1);
    version_apply(l);
    /* exports for shared libraries: every defined global/weak with default visibility */
    if (l->opt.shared) {
        for (size_t ai = 0; ai < nall; ai++) {
            Symbol *s = all[ai];
            if (sym_auto_exportable(s) && !sym_lib_excluded(l, s)) {
                sym_ensure_dynsym(l, s);
                s->is_exported = 1;
                if (s->state == 1 && l->machine == EM_X86_64 &&
                    !bsymbolic_protected(l, s))
                    s->preemptible = 1;
            }
        }
    }
    if (l->opt.export_dynamic) {
        for (size_t ai = 0; ai < nall; ai++) {
            Symbol *s = all[ai];
            if (sym_auto_exportable(s) && !sym_lib_excluded(l, s)) {
                sym_ensure_dynsym(l, s);
                s->is_exported = 1;
            }
        }
    }
    if (l->opt.dynamic_list_data) {
        for (size_t ai = 0; ai < nall; ai++) {
            Symbol *s = all[ai];
            if (!sym_auto_exportable(s)) continue;
            if (s->type == STT_FUNC || s->type == STT_GNU_IFUNC) continue;
            if (sym_lib_excluded(l, s)) continue;
            sym_ensure_dynsym(l, s);
            s->is_exported = 1;
        }
    }
    if (l->nexport_patterns) {
        for (size_t ai = 0; ai < nall; ai++) {
            Symbol *s = all[ai];
            if (s->state != 1 || s->is_abs || s->visibility == STV_HIDDEN || s->ver_local) continue;
            if (sym_lib_excluded(l, s)) continue;
            for (size_t i = 0; i < l->nexport_patterns; i++) {
                if (fnmatch(l->export_patterns[i], s->name, 0) == 0) {
                    sym_ensure_dynsym(l, s);
                    s->is_exported = 1;
                    if (l->opt.shared) s->preemptible = 1;
                    break;
                }
            }
        }
    }
    if (l->opt.warn_common) {
        for (size_t oi = 0; oi < l->nordered; oi++) {
            InputFile *f = l->ordered[oi];
            if (!f->is_obj || !f->syms || !f->symmap) continue;
            for (size_t i = 1; i < f->nsyms; i++) {
                Elf64_Sym *es = &f->syms[i];
                if (es->st_shndx != SHN_COMMON || es->st_name == 0) continue;
                if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) continue;
                Symbol *s = f->symmap[i];
                if (!s || s->file == f) continue;
                warn("%s: multiple common symbols: %s", f->path, s->name);
            }
        }
    }
    common_alloc(l);
    free(cand);
}

void sym_finalize_addrs(Link *l) {
    if (!ss_ready) start_stop_collect(l);
    start_stop_ranges(l);
    for (size_t ai = 0; ai < l->nsym_all; ai++) {
        Symbol *s = l->sym_all[ai];
        {
            switch (s->state) {
            case 1:
                if (s->is_abs) {
                    s->final_addr = s->value;
                    s->resolver_addr = s->value;
                    s->final_sec = -1;
                } else if (s->isec) {
                    uint64_t addr = isec_addr(l, s->isec, s->value);
                    int fsec = s->isec->merge_carrier
                                   ? s->isec->merge_carrier->outsec
                                   : s->isec->outsec;
                    if (s->type == STT_GNU_IFUNC) {
                        s->resolver_addr = addr;
                        if (s->plt_idx >= 0) {
                            if (l->machine == EM_AARCH64)
                                s->final_addr = aarch64_plt_entry_addr(l, s->plt_idx);
                            else if (l->machine == EM_SPARCV9)
                                s->final_addr = sparc64_plt_entry_addr(l, s->plt_idx);
                            else
                                s->final_addr = l->os[OS_PLT].vaddr + 16 * (uint64_t)(s->plt_idx + 1);
                            s->final_sec = OS_PLT;
                        } else {
                            s->final_addr = addr;
                            s->final_sec = fsec;
                        }
                    } else {
                        s->final_addr = addr;
                        s->final_sec = fsec;
                    }
                }
                break;
            case 3:
                s->final_addr = l->os[OS_BSS].vaddr + s->common_off;
                s->final_sec = OS_BSS;
                break;
            case 4:
                s->final_addr = l->os[OS_BSS].vaddr + s->common_off;
                s->final_sec = OS_BSS;
                break;
            case 2:
                if (s->is_copy) {
                    s->final_addr = l->os[OS_BSS].vaddr + s->common_off;
                    s->final_sec = OS_BSS;
                } else if (s->plt_idx >= 0) {
                    if (l->machine == EM_AARCH64)
                        s->final_addr = aarch64_plt_entry_addr(l, s->plt_idx);
                    else if (l->machine == EM_S390)
                        s->final_addr = s390x_plt_entry_addr(l, s->plt_idx);
                    else if (l->machine == EM_RISCV)
                        s->final_addr = riscv_plt_entry_addr(l, s->plt_idx);
                    else if (l->machine == EM_PPC64)
                        s->final_addr = ppc64_plt_entry_addr(l, s->plt_idx);
                    else if (l->machine == EM_LOONGARCH)
                        s->final_addr = loongarch_plt_entry_addr(l, s->plt_idx);
                    else if (l->machine == EM_SPARCV9)
                        s->final_addr = sparc64_plt_entry_addr(l, s->plt_idx);
                    else
                        s->final_addr = l->os[OS_PLT].vaddr + 16 * (uint64_t)(s->plt_idx + 1);
                    s->final_sec = OS_PLT;
                } else {
                    s->final_addr = 0;
                    s->final_sec = -1;
                }
                break;
            case 6:
                s->final_addr = 0;
                s->final_sec = -1;
                break;
            case 5: {
                if (s->start_stop) {
                    const char *ss_name = s->name + (s->start_stop == 1 ? 8 : 7);
                    StartStopRange *r = start_stop_find(ss_name);
                    if (r && r->found) {
                        s->final_addr = s->start_stop == 1 ? r->lo : r->hi;
                        s->final_sec = r->outsec;
                    } else {
                        s->final_addr = 0;
                        s->final_sec = -1;
                    }
                    break;
                }
                uint64_t gotbase = l->os[OS_GOT_PLT].present ? l->os[OS_GOT_PLT].vaddr
                                                               : l->os[OS_GOT].vaddr;
                if ((l->machine == EM_AARCH64 || l->machine == EM_LOONGARCH ||
                     l->machine == EM_S390 || l->machine == EM_RISCV ||
                     l->machine == EM_PPC64 || l->machine == EM_SPARCV9) &&
                    l->os[OS_GOT].present)
                    gotbase = l->os[OS_GOT].vaddr;
                if (strcmp(s->name, "_GLOBAL_OFFSET_TABLE_") == 0) s->final_addr = gotbase;
                else if (strcmp(s->name, ".TOC.") == 0) s->final_addr = l->os[OS_GOT].vaddr;
                else if (strcmp(s->name, "_DYNAMIC") == 0) s->final_addr = l->os[OS_DYNAMIC].vaddr;
                else if (strcmp(s->name, "__bss_start") == 0 || strcmp(s->name, "_edata") == 0 ||
                         strcmp(s->name, "edata") == 0 || strcmp(s->name, "data_start") == 0 ||
                         strcmp(s->name, "__data_start") == 0)
                    s->final_addr = l->os[OS_BSS].vaddr;
                else if (strcmp(s->name, "_end") == 0 || strcmp(s->name, "end") == 0)
                    s->final_addr = l->os[OS_BSS].vaddr + l->os[OS_BSS].size;
                else if (strcmp(s->name, "__executable_start") == 0)
                    s->final_addr = l->base_addr;
                else if (strcmp(s->name, "_etext") == 0 || strcmp(s->name, "etext") == 0)
                    s->final_addr = l->os[OS_TEXT].vaddr + l->os[OS_TEXT].size;
                else if (strcmp(s->name, "__init_array_start") == 0)
                    s->final_addr = l->os[OS_INIT_ARRAY].vaddr;
                else if (strcmp(s->name, "__init_array_end") == 0)
                    s->final_addr = l->os[OS_INIT_ARRAY].vaddr + l->os[OS_INIT_ARRAY].size;
                else if (strcmp(s->name, "__fini_array_start") == 0)
                    s->final_addr = l->os[OS_FINI_ARRAY].vaddr;
                else if (strcmp(s->name, "__fini_array_end") == 0)
                    s->final_addr = l->os[OS_FINI_ARRAY].vaddr + l->os[OS_FINI_ARRAY].size;
                else if (strcmp(s->name, "__preinit_array_start") == 0)
                    s->final_addr = l->os[OS_PREINIT_ARRAY].vaddr;
                else if (strcmp(s->name, "__preinit_array_end") == 0)
                    s->final_addr = l->os[OS_PREINIT_ARRAY].vaddr + l->os[OS_PREINIT_ARRAY].size;
                else if (strcmp(s->name, "__ehdr_start") == 0)
                    s->final_addr = l->base_addr;
                else
                    s->final_addr = 0;
                break;
            }
            default:
                s->final_addr = 0;
                break;
            }
        }
    }
    for (size_t i = 0; i < l->nxifuncs; i++) {
        Symbol *s = l->xifuncs[i];
        if (!s->isec || s->isec->outsec < 0) continue;
        OutSection *os = &l->os[s->isec->outsec];
        uint64_t addr = os->vaddr + s->isec->out_off + s->value;
        s->resolver_addr = addr;
        if (s->plt_idx >= 0) {
            s->final_addr = (l->machine == EM_AARCH64)
                ? aarch64_plt_entry_addr(l, s->plt_idx)
                : l->os[OS_PLT].vaddr + 16 * (uint64_t)(s->plt_idx + 1);
            s->final_sec = OS_PLT;
        } else {
            s->final_addr = addr;
            s->final_sec = s->isec->outsec;
        }
    }
    for (size_t i = 0; i < l->ndefsym_aliases; i++) {
        DefsymAlias *a = &l->defsym_aliases[i];
        Symbol *t = sym_find(a->target);
        if (!t) die("--defsym: cannot resolve symbol '%s'", a->target);
        a->sym->final_addr = t->final_addr + (uint64_t)a->addend;
        a->sym->final_sec = t->final_sec;
    }
}

void bss_alloc_reserved(Link *l, uint64_t size, uint64_t align, uint64_t *off_out) {
    if (align < 1) align = 1;
    uint64_t off = ALIGN_UP(l->bss_used, align);
    *off_out = off;
    l->bss_used = off + size;
}

void sym_check_undefined(Link *l) {
    if (!nundef_deferred) return;
    /* --gc-sections records the deferred references made by the live
       sections its marking walk visits. Sections GC never visits (the
       extra non-alloc output sections, debug data above all) are retained
       without entering the worklist, so scan those here; a section with a
       regular output id that marking saw needs no second look. */
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->shdrs || !f->symmap || !f->syms) continue;
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            uint32_t ti = rsh->sh_info;
            if (ti >= (uint32_t)f->nisec) continue;
            InputSection *target = &f->isecs[ti];
            if (target->discarded || target->folded || target->outsec < 0) continue;
            if (l->opt.gc_sections && target->outsec < OS_COUNT) continue;
            const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
            size_t n = rsh->sh_size / sizeof(Elf64_Rela);
            for (size_t ri = 0; ri < n; ri++) {
                uint32_t symidx = ELF64_R_SYM(rels[ri].r_info);
                if (symidx == 0 || symidx >= f->nsyms) continue;
                Symbol *gs = f->symmap[symidx];
                if (gs && gs->unresolved_deferred) gs->unresolved_live = 1;
            }
        }
    }
    for (size_t i = 0; i < nundef_deferred; i++) {
        Symbol *s = undef_deferred[i];
        if (!s->unresolved_live) continue;
        const char *disp = s->name;
        char *dem = NULL;
        if (l->opt.demangle) disp = dem = tld_demangle(s->name);
        die("undefined reference to '%s'", disp);
    }
    nundef_deferred = 0;
}
