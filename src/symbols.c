#include "tld.h"

static Symbol **buckets;
static size_t nbuckets;
static size_t nsyms_total;
Link *L;

void sym_init(Link *l) {
    L = l;
    nbuckets = 1u << 16;
    buckets = xcalloc(nbuckets, sizeof(Symbol *));
    nsyms_total = 0;
    l->sym_buckets = buckets;
    l->sym_buckets_size = nbuckets;
}

static void sym_rehash(void) {
    if (nsyms_total * 4 < nbuckets * 3) return;
    size_t newn = nbuckets * 2;
    Symbol **nb = xcalloc(newn, sizeof(Symbol *));
    for (size_t i = 0; i < nbuckets; i++) {
        Symbol *s = buckets[i];
        while (s) {
            Symbol *next = s->next;
            size_t h = s->hash & (newn - 1);
            s->next = nb[h];
            nb[h] = s;
            s = next;
        }
    }
    free(buckets);
    buckets = nb;
    nbuckets = newn;
    L->sym_buckets = buckets;
    L->sym_buckets_size = newn;
}

Symbol *sym_find(const char *name) {
    if (!name) return NULL;
    uint32_t h = hash_bytes(name, strlen(name));
    size_t b = h & (nbuckets - 1);
    for (Symbol *s = buckets[b]; s; s = s->next) {
        if (s->hash == h && strcmp(s->name, name) == 0) return s;
    }
    return NULL;
}

Symbol *sym_get_len(const char *name, size_t len) {
    uint32_t h = hash_bytes(name, len);
    size_t b = h & (nbuckets - 1);
    for (Symbol *s = buckets[b]; s; s = s->next) {
        if (s->hash == h && strlen(s->name) == len && memcmp(s->name, name, len) == 0)
            return s;
    }
    Symbol *s = xcalloc(1, sizeof(Symbol));
    s->name = xstrndup(name, len);
    s->hash = h;
    s->state = 0;
    s->abs_sec = -1;
    s->dynsym_idx = -1;
    s->got_idx = -1;
    s->plt_idx = -1;
    s->next = buckets[b];
    buckets[b] = s;
    nsyms_total++;
    L->nglobal_syms++;
    sym_rehash();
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

static void set_defined(Symbol *s, InputFile *f, InputSection *isec,
                        uint64_t value, uint8_t type, uint8_t binding, uint64_t sz) {
    if (s->state == 1) {
        int old_weak = s->binding == STB_WEAK;
        int new_weak = binding == STB_WEAK;
        if (old_weak && !new_weak) {
            /* strong replaces weak */
        } else if (!old_weak && new_weak) {
            return;
        } else if (!L->opt.allow_multiple_defs) {
            die("multiple definition of '%s' (first in %s, again in %s)",
                s->name, s->file ? s->file->path : "?", f ? f->path : "?");
        } else {
            return;
        }
    }
    s->state = 1;
    s->file = f;
    s->isec = isec;
    s->value = value;
    s->sym_size = sz;
    s->type = type;
    s->binding = binding;
    s->is_import = 0;
}

void sym_register_object(InputFile *f) {
    if (!f->syms) return;
    for (size_t i = 1; i < f->nsyms; i++) {
        Elf64_Sym *es = &f->syms[i];
        if (es->st_name == 0) continue;
        if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) continue;
        const char *name = f->strtab + es->st_name;
        if (!name[0]) continue;
        Symbol *s = sym_get(name);
        uint8_t bind = ELF64_ST_BIND(es->st_info);
        uint8_t type = ELF64_ST_TYPE(es->st_info);
        f->symmap[i] = s;

        if (es->st_shndx == SHN_UNDEF) {
            s->undefined_refs++;
            if (s->state == 0) {
                /* keep binding weak only if every reference is weak */
                if (s->binding != STB_WEAK || bind == STB_GLOBAL) s->binding = bind;
            }
            if (type != STT_NOTYPE && s->type == STT_NOTYPE) s->type = type;
        } else if (es->st_shndx == SHN_COMMON) {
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
        } else if (es->st_shndx == SHN_ABS) {
            if (s->state == 0 || s->state == 3 || s->state == 2) {
                s->state = 1;
                s->file = f;
                s->isec = NULL;
                s->value = es->st_value;
                s->abs_sec = SHN_ABS;
                s->type = type;
                s->binding = bind;
                s->sym_size = es->st_size;
                s->is_import = 0;
            }
        } else if (es->st_shndx < (uint32_t)f->nisec) {
            InputSection *is = &f->isecs[es->st_shndx];
            if (is->discarded) continue;
            if (is->outsec < 0) continue;
            if (s->state == 3) {
                s->state = 0;
                s->common_size = 0;
            }
            set_defined(s, f, is, es->st_value, type, bind, es->st_size);
            s->abs_sec = -1;
        }
    }
}

/* archive probing: does this member define a symbol we still need? */
int sym_archive_member_needed(InputFile *mf) {
    if (!mf->syms) return 0;
    for (size_t i = 1; i < mf->nsyms; i++) {
        Elf64_Sym *es = &mf->syms[i];
        if (es->st_shndx == SHN_UNDEF) continue;
        if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) continue;
        if (es->st_name == 0) continue;
        const char *name = mf->strtab + es->st_name;
        Symbol *s = sym_find(name);
        if (!s) continue;
        if (s->state == 0) return 1;
    }
    return 0;
}

/* ---------- DSO symbol index ---------- */
typedef struct DsoEntry {
    const char *name;
    size_t len;
    uint32_t hash;
    InputFile *dso;
    Elf64_Sym *dsym;
    struct DsoEntry *next;
} DsoEntry;

static DsoEntry **dso_buckets;
static size_t dso_nbuckets;
static InputFile **dsos_list;
static size_t ndsos_list;

static void dso_index_build(Link *l) {
    dsos_list = l->dsos;
    ndsos_list = l->ndsos;
    if (dso_nbuckets) return;
    dso_nbuckets = 1u << 15;
    dso_buckets = xcalloc(dso_nbuckets, sizeof(DsoEntry *));
    for (size_t di = 0; di < l->ndsos; di++) {
        InputFile *dso = l->dsos[di];
        for (size_t i = 1; i < dso->ndynsyms; i++) {
            Elf64_Sym *ds = &dso->dynsyms[i];
            if (ds->st_shndx == SHN_UNDEF) continue;
            uint8_t bind = ELF64_ST_BIND(ds->st_info);
            if (bind != STB_GLOBAL && bind != STB_WEAK) continue;
            if (!dso->dynstr) continue;
            const char *name = dso->dynstr + ds->st_name;
            if (!name[0]) continue;
            size_t nlen = strlen(name);
            uint32_t h = hash_bytes(name, nlen);
            size_t b = h & (dso_nbuckets - 1);
            int exists = 0;
            for (DsoEntry *e = dso_buckets[b]; e; e = e->next)
                if (e->hash == h && e->len == nlen && memcmp(e->name, name, nlen) == 0) { exists = 1; break; }
            if (exists) continue;
            DsoEntry *e = xcalloc(1, sizeof(DsoEntry));
            e->name = name;
            e->len = nlen;
            e->hash = h;
            e->dso = dso;
            e->dsym = ds;
            e->next = dso_buckets[b];
            dso_buckets[b] = e;
        }
    }
}

static DsoEntry *dso_lookup(const char *name, size_t len) {
    if (!dso_buckets) return NULL;
    uint32_t h = hash_bytes(name, len);
    size_t b = h & (dso_nbuckets - 1);
    for (DsoEntry *e = dso_buckets[b]; e; e = e->next) {
        if (e->hash == h && e->len == len && memcmp(e->name, name, len) == 0)
            return e;
    }
    return NULL;
}

static int is_linker_defined(const char *name) {
    static const char *names[] = {
        "_GLOBAL_OFFSET_TABLE_", "_DYNAMIC", "__bss_start", "_edata", "edata",
        "_end", "end", "__executable_start", "_etext", "etext",
        "__init_array_start", "__init_array_end", "__fini_array_start",
        "__fini_array_end", "__preinit_array_start", "__preinit_array_end",
        "__rela_iplt_start", "__rela_iplt_end", "__dso_handle",
        "__ehdr_start", "__data_start", "data_start",
        NULL
    };
    for (int i = 0; names[i]; i++)
        if (strcmp(name, names[i]) == 0) return 1;
    return 0;
}

static void common_alloc(Link *l) {
    for (size_t i = 0; i < nbuckets; i++) {
        for (Symbol *s = buckets[i]; s; s = s->next) {
            if (s->state != 3) continue;
            uint64_t align = s->common_align ? s->common_align : 1;
            uint64_t off;
            bss_alloc_reserved(l, s->common_size ? s->common_size : 1, align, &off);
            s->common_off = off;
        }
    }
}

void sym_finalize(Link *l) {
    dso_index_build(l);
    for (size_t i = 0; i < nbuckets; i++) {
        for (Symbol *s = buckets[i]; s; s = s->next) {
            if (s->state != 0) continue;
            if (is_linker_defined(s->name)) {
                s->state = 5;
                continue;
            }
            DsoEntry *e = dso_lookup(s->name, strlen(s->name));
            if (e) {
                s->state = 2;
                s->dso = e->dso;
                s->dso_size = e->dsym->st_size;
                s->type = ELF64_ST_TYPE(e->dsym->st_info);
                s->binding = ELF64_ST_BIND(e->dsym->st_info);
                s->is_import = 1;
                s->value = 0;
            } else if (s->binding != STB_WEAK) {
                die("undefined reference to '%s'", s->name);
            } else {
                s->is_import = 0;
            }
        }
    }
    /* exports for shared libraries: every defined global/weak with default visibility */
    if (l->opt.shared) {
        for (size_t i = 0; i < nbuckets; i++) {
            for (Symbol *s = buckets[i]; s; s = s->next) {
                if (s->state == 1 && s->abs_sec != SHN_ABS && s->visibility != STV_HIDDEN &&
                    (s->binding == STB_GLOBAL || s->binding == STB_WEAK)) {
                    sym_ensure_dynsym(l, s);
                    s->is_exported = 1;
                }
            }
        }
    }
    /* -E / --export-dynamic: exports not yet handled */
    common_alloc(l);
}

void sym_finalize_addrs(Link *l) {
    for (size_t i = 0; i < nbuckets; i++) {
        for (Symbol *s = buckets[i]; s; s = s->next) {
            switch (s->state) {
            case 1:
                if (s->abs_sec == SHN_ABS) {
                    s->final_addr = s->value;
                    s->final_sec = -1;
                } else if (s->isec) {
                    OutSection *os = &l->os[s->isec->outsec];
                    s->final_addr = os->vaddr + s->isec->out_off + s->value;
                    s->final_sec = s->isec->outsec;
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
                    s->final_addr = l->os[OS_PLT].vaddr + 16 * (uint64_t)(s->plt_idx + 1);
                    s->final_sec = OS_PLT;
                } else {
                    s->final_addr = 0;
                    s->final_sec = -1;
                }
                break;
            case 5: {
                uint64_t gotbase = l->os[OS_GOT_PLT].present ? l->os[OS_GOT_PLT].vaddr
                                                               : l->os[OS_GOT].vaddr;
                if (strcmp(s->name, "_GLOBAL_OFFSET_TABLE_") == 0) s->final_addr = gotbase;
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
}

void bss_alloc_reserved(Link *l, uint64_t size, uint64_t align, uint64_t *off_out) {
    if (align < 1) align = 1;
    uint64_t off = ALIGN_UP(l->bss_used, align);
    *off_out = off;
    l->bss_used = off + size;
}
