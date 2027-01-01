#include "tld.h"
#include <sched.h>
#include <stdatomic.h>

#ifndef SHF_GNU_RETAIN
#define SHF_GNU_RETAIN 0x200000
#endif

#define GC_NONE UINT32_MAX

typedef struct {
    InputFile *key;
    uint32_t base;
} GcFileSlot;

typedef struct {
    InputSection **all;
    size_t nsec;
    uint32_t *work;
    size_t nwork, workcap;
    uint64_t *live;
    uint64_t *valid;
    uint32_t *cands;
    size_t ncand, candcap;
    GcFileSlot *file_slots;
    size_t file_mask;
} GcState;

static uint64_t gc_ptr_hash(const void *p) {
    uint64_t x = (uint64_t)(uintptr_t)p;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    return x;
}

static void gc_filemap_init(GcState *g, size_t nfiles) {
    size_t cap = 16;
    while (cap < nfiles * 2 + 8) cap <<= 1;
    g->file_slots = xcalloc(cap, sizeof(GcFileSlot));
    g->file_mask = cap - 1;
}

static void gc_filemap_put(GcState *g, InputFile *f, uint32_t base) {
    size_t i = (size_t)gc_ptr_hash(f) & g->file_mask;
    while (g->file_slots[i].key) i = (i + 1) & g->file_mask;
    g->file_slots[i].key = f;
    g->file_slots[i].base = base;
}

static int gc_filemap_get(GcState *g, InputFile *f, uint32_t *base) {
    size_t i = (size_t)gc_ptr_hash(f) & g->file_mask;
    while (g->file_slots[i].key) {
        if (g->file_slots[i].key == f) {
            *base = g->file_slots[i].base;
            return 1;
        }
        i = (i + 1) & g->file_mask;
    }
    return 0;
}

static inline uint32_t gc_section_id(GcState *g, InputSection *is) {
    if (!is || is->discarded || is->outsec < 0) return GC_NONE;
    uint32_t base;
    if (!gc_filemap_get(g, is->file, &base)) return GC_NONE;
    return base + (uint32_t)is->index;
}

static inline uint32_t gc_valid_target(GcState *g, uint32_t id) {
    return (g->valid[id >> 6] >> (id & 63)) & 1 ? id : GC_NONE;
}

static inline int gc_try_mark(GcState *g, uint32_t id) {
    uint64_t *w = &g->live[id >> 6];
    uint64_t bit = 1ULL << (id & 63);
    if (__atomic_load_n(w, __ATOMIC_RELAXED) & bit) return 0;
    uint64_t old = __atomic_fetch_or(w, bit, __ATOMIC_RELAXED);
    return (old & bit) == 0;
}

static inline void gc_work_add(GcState *g, uint32_t id) {
    if (g->nwork == g->workcap) {
        g->workcap = g->workcap ? g->workcap * 2 : 64;
        g->work = xrealloc(g->work, g->workcap * sizeof(uint32_t));
    }
    g->work[g->nwork++] = id;
}

static inline void gc_mark_id(GcState *g, uint32_t id) {
    if (!gc_try_mark(g, id)) return;
    gc_work_add(g, id);
}

static void gc_push(GcState *g, InputSection *is) {
    uint32_t id = gc_section_id(g, is);
    if (id == GC_NONE) return;
    gc_mark_id(g, id);
}

static void gc_build_targets(GcState *g, InputFile *f, uint32_t fbase) {
    if (!f->nsyms) return;
    uint32_t *targets = xmalloc(f->nsyms * sizeof(uint32_t));
    uint64_t *deferred = NULL;
    size_t nwords = (f->nsyms + 63) / 64;
    targets[0] = GC_NONE;
    for (size_t idx = 1; idx < f->nsyms; idx++) {
        uint32_t id = GC_NONE;
        Symbol *gs = f->symmap ? f->symmap[idx] : NULL;
        if (gs) {
            if (gs->unresolved_deferred) {
                if (!deferred) deferred = xcalloc(nwords, sizeof(uint64_t));
                deferred[idx >> 6] |= 1ULL << (idx & 63);
            }
            if (gs->state == 1 && gs->isec) {
                InputSection *is = gs->isec;
                if (is->file == f) {
                    if (!is->discarded && is->outsec >= 0) id = fbase + (uint32_t)is->index;
                } else {
                    id = gc_section_id(g, is);
                }
            }
        } else {
            Elf64_Sym *es = &f->syms[idx];
            if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) {
                uint32_t shndx = es->st_shndx;
                if (shndx == SHN_XINDEX && f->sym_xshndx && idx < f->sym_nxshndx)
                    shndx = f->sym_xshndx[idx];
                if (shndx != SHN_UNDEF && shndx != SHN_ABS &&
                    shndx < (uint32_t)f->nisec)
                    id = gc_valid_target(g, fbase + shndx);
            } else {
                gs = sym_find(f->strtab + es->st_name);
                if (gs) {
                    if (gs->unresolved_deferred) {
                        if (!deferred) deferred = xcalloc(nwords, sizeof(uint64_t));
                        deferred[idx >> 6] |= 1ULL << (idx & 63);
                    }
                    if (gs->state == 1 && gs->isec) id = gc_section_id(g, gs->isec);
                }
            }
        }
        targets[idx] = id;
    }
    f->gc_target = targets;
    f->gc_deferred = deferred;
}

typedef struct {
    GcState *g;
    InputFile **files;
    uint32_t *bases;
} GcTargetJob;

static void gc_build_targets_task(void *arg, size_t idx) {
    GcTargetJob *job = (GcTargetJob *)arg;
    gc_build_targets(job->g, job->files[idx], job->bases[idx]);
}

static inline int gc_is_eh_frame(const InputSection *is) {
    const char *n = is->name;
    return n[0] == '.' && n[1] == 'e' && strcmp(n, ".eh_frame") == 0;
}

typedef struct GcQueue GcQueue;
typedef struct {
    GcState *g;
    uint32_t *ids;
    size_t n;
    GcQueue *q;
    uint32_t *out;
    size_t nout, capout;
    Symbol **deferred;
    size_t ndef, capdef;
} GcBatch;

struct GcQueue {
    GcState *g;
    uint32_t *ids;
    unsigned char *ready;
    size_t cap;
    _Atomic size_t n;
    _Atomic size_t next;
    _Atomic int idle;
    _Atomic int stop;
    int ntasks;
};

static Symbol *gc_symbol_for(InputFile *f, uint32_t idx) {
    Symbol *gs = f->symmap ? f->symmap[idx] : NULL;
    if (!gs && f->strtab) gs = sym_find(f->strtab + f->syms[idx].st_name);
    return gs;
}

static void gc_batch_deferred(GcBatch *b, Symbol *gs) {
    if (!gs) return;
    if (b->ndef == b->capdef) {
        b->capdef = b->capdef ? b->capdef * 2 : 8;
        b->deferred = xrealloc(b->deferred, b->capdef * sizeof(Symbol *));
    }
    b->deferred[b->ndef++] = gs;
}

static inline void gc_batch_push(GcBatch *b, uint32_t id) {
    if (!gc_try_mark(b->g, id)) return;
    if (b->q) {
        size_t idx = atomic_fetch_add_explicit(&b->q->n, 1, memory_order_relaxed);
        b->q->ids[idx] = id;
        __atomic_store_n(&b->q->ready[idx], 1, __ATOMIC_RELEASE);
        return;
    }
    if (b->nout == b->capout) {
        b->capout = b->capout ? b->capout * 2 : 64;
        b->out = xrealloc(b->out, b->capout * sizeof(uint32_t));
    }
    b->out[b->nout++] = id;
}

static inline void gc_mark_relsec(const Elf64_Shdr *rsh, InputFile *f,
                                  const uint32_t *targets, GcBatch *b) {
    if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) return;
    const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
    size_t n = rsh->sh_size / sizeof(Elf64_Rela);
    size_t nsyms = f->nsyms;
    for (size_t ri = 0; ri < n; ri++) {
        if (ri + 24 < n) {
            uint32_t ps = ELF64_R_SYM(rels[ri + 24].r_info);
            if (ps < nsyms) __builtin_prefetch((void *)&targets[ps]);
        }
        uint32_t symidx = ELF64_R_SYM(rels[ri].r_info);
        if (symidx >= nsyms) continue;
        const uint64_t *defer = f->gc_deferred;
        if (defer && ((defer[symidx >> 6] >> (symidx & 63)) & 1))
            gc_batch_deferred(b, gc_symbol_for(f, symidx));
        uint32_t id = targets[symidx];
        if (id == GC_NONE) continue;
        gc_batch_push(b, id);
    }
}

static void gc_note_deferred_par(InputSection *is, InputFile *f, GcBatch *b) {
    if (!f->gc_deferred || is->relsec < 0) return;
    int nr = is->reloc_sec ? is->reloc_count : 1;
    size_t nsyms = f->nsyms;
    const uint64_t *defer = f->gc_deferred;
    for (int k = 0; k < nr; k++) {
        uint32_t si = is->reloc_sec ? is->reloc_sec[k] : (uint32_t)is->relsec;
        if (si >= (uint32_t)f->nisec) continue;
        const Elf64_Shdr *rsh = &f->shdrs[si];
        if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) continue;
        const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
        size_t n = rsh->sh_size / sizeof(Elf64_Rela);
        for (size_t ri = 0; ri < n; ri++) {
            uint32_t symidx = ELF64_R_SYM(rels[ri].r_info);
            if (symidx >= nsyms) continue;
            if ((defer[symidx >> 6] >> (symidx & 63)) & 1)
                gc_batch_deferred(b, gc_symbol_for(f, symidx));
        }
    }
}

static void gc_mark_isec_par(InputSection *is, GcBatch *b) {
    if (gc_is_eh_frame(is)) {
        gc_note_deferred_par(is, is->file, b);
        return;
    }
    InputFile *f = is->file;
    if (is->index < 0 || is->index >= f->nisec) return;
    const uint32_t *targets = f->gc_target;
    if (!targets || is->relsec < 0) return;
    if (is->reloc_sec) {
        for (int k = 0; k < is->reloc_count; k++) {
            uint32_t si = is->reloc_sec[k];
            if (si >= (uint32_t)f->nisec) continue;
            gc_mark_relsec(&f->shdrs[si], f, targets, b);
        }
    } else {
        gc_mark_relsec(&f->shdrs[is->relsec], f, targets, b);
    }
}

static void gc_mark_isec(InputSection *is, GcState *g) {
    if (gc_is_eh_frame(is)) {
        InputFile *f = is->file;
        if (f->gc_deferred && is->relsec >= 0) {
            int nr = is->reloc_sec ? is->reloc_count : 1;
            const uint64_t *defer = f->gc_deferred;
            size_t nsyms = f->nsyms;
            for (int k = 0; k < nr; k++) {
                uint32_t si = is->reloc_sec ? is->reloc_sec[k] : (uint32_t)is->relsec;
                if (si >= (uint32_t)f->nisec) continue;
                const Elf64_Shdr *rsh = &f->shdrs[si];
                if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) continue;
                const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
                size_t n = rsh->sh_size / sizeof(Elf64_Rela);
                for (size_t ri = 0; ri < n; ri++) {
                    uint32_t symidx = ELF64_R_SYM(rels[ri].r_info);
                    if (symidx >= nsyms) continue;
                    if ((defer[symidx >> 6] >> (symidx & 63)) & 1) {
                        Symbol *gs = gc_symbol_for(f, symidx);
                        if (gs) gs->unresolved_live = 1;
                    }
                }
            }
        }
        return;
    }
    InputFile *f = is->file;
    if (is->index < 0 || is->index >= f->nisec) return;
    const uint32_t *targets = f->gc_target;
    if (!targets || is->relsec < 0) return;
    int nr = is->reloc_sec ? is->reloc_count : 1;
    size_t nsyms = f->nsyms;
    for (int k = 0; k < nr; k++) {
        uint32_t si = is->reloc_sec ? is->reloc_sec[k] : (uint32_t)is->relsec;
        if (si >= (uint32_t)f->nisec) continue;
        const Elf64_Shdr *rsh = &f->shdrs[si];
        if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) continue;
        const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
        size_t n = rsh->sh_size / sizeof(Elf64_Rela);
        for (size_t ri = 0; ri < n; ri++) {
            if (ri + 24 < n) {
                uint32_t ps = ELF64_R_SYM(rels[ri + 24].r_info);
                if (ps < nsyms) __builtin_prefetch((void *)&targets[ps]);
            }
            uint32_t symidx = ELF64_R_SYM(rels[ri].r_info);
            if (symidx >= nsyms) continue;
            const uint64_t *defer = f->gc_deferred;
            if (defer && ((defer[symidx >> 6] >> (symidx & 63)) & 1)) {
                Symbol *gs = gc_symbol_for(f, symidx);
                if (gs) gs->unresolved_live = 1;
            }
            uint32_t id = targets[symidx];
            if (id == GC_NONE) continue;
            gc_mark_id(g, id);
        }
    }
}

typedef struct {
    GcQueue *q;
    GcBatch b;
} GcQueueTask;

static int gc_queue_claim(GcQueue *q, size_t *out) {
    for (;;) {
        size_t n = atomic_load_explicit(&q->n, memory_order_acquire);
        size_t i = atomic_load_explicit(&q->next, memory_order_relaxed);
        if (i >= n) return 0;
        if (!__atomic_load_n(&q->ready[i], __ATOMIC_ACQUIRE)) {
            sched_yield();
            continue;
        }
        if (atomic_compare_exchange_weak_explicit(&q->next, &i, i + 1,
                                                  memory_order_relaxed,
                                                  memory_order_relaxed)) {
            *out = i;
            return 1;
        }
    }
}

static void gc_queue_task(void *arg, size_t idx) {
    GcQueueTask *tt = &((GcQueueTask *)arg)[idx];
    GcQueue *q = tt->q;
    GcBatch *b = &tt->b;
    for (;;) {
        size_t i;
        if (gc_queue_claim(q, &i)) {
            gc_mark_isec_par(q->g->all[q->ids[i]], b);
            continue;
        }
        int was = atomic_fetch_add_explicit(&q->idle, 1, memory_order_acq_rel);
        if (was + 1 == q->ntasks) {
            if (atomic_load_explicit(&q->n, memory_order_acquire) ==
                atomic_load_explicit(&q->next, memory_order_relaxed)) {
                atomic_store_explicit(&q->stop, 1, memory_order_release);
                atomic_fetch_sub_explicit(&q->idle, 1, memory_order_acq_rel);
                break;
            }
            atomic_fetch_sub_explicit(&q->idle, 1, memory_order_acq_rel);
            continue;
        }
        while (!atomic_load_explicit(&q->stop, memory_order_acquire) &&
               atomic_load_explicit(&q->n, memory_order_acquire) ==
                   atomic_load_explicit(&q->next, memory_order_relaxed)) {
            sched_yield();
        }
        atomic_fetch_sub_explicit(&q->idle, 1, memory_order_acq_rel);
        if (atomic_load_explicit(&q->stop, memory_order_acquire)) break;
    }
}

static void gc_mark_named(Link *l, const char *name, GcState *g) {
    Symbol *s = sym_find(name);
    if (!s) return;
    if (s->state == 1 && s->isec && !s->isec->discarded) gc_push(g, s->isec);
}

static int gc_section_is_root(InputSection *is) {
    if (is->flags & SHF_GNU_RETAIN) return 1;
    if (is->type == SHT_INIT_ARRAY || is->type == SHT_FINI_ARRAY ||
        is->type == SHT_PREINIT_ARRAY || is->type == SHT_NOTE) return 1;
    const char *n = is->name;
    if (n[0] != '.') return 0;
    if (n[1] == 'e') return strcmp(n, ".eh_frame") == 0;
    if (n[1] == 'i') return strcmp(n, ".init") == 0;
    if (n[1] == 'f') return strcmp(n, ".fini") == 0;
    return 0;
}

static void gc_report(Link *l, FILE *out, InputFile *f, InputSection *is) {
    if (!out) return;
    fprintf(out, "removed section %s from %s\n", is->name, f->path);
}

void gc_sections(Link *l) {
    if (!l->opt.gc_sections) return;

    GcState g = {0};

    size_t total = 0, nfiles = 0;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs || !f->shdrs) continue;
        total += (size_t)f->nisec;
        nfiles++;
    }
    g.all = xmalloc((total ? total : 1) * sizeof(InputSection *));
    g.live = xcalloc((total + 63) / 64 + 1, sizeof(uint64_t));
    g.valid = xcalloc((total + 63) / 64 + 1, sizeof(uint64_t));
    g.cands = xmalloc((total ? total : 1) * sizeof(uint32_t));
    g.candcap = total ? total : 1;
    gc_filemap_init(&g, nfiles);

    uint32_t id = 0;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs || !f->shdrs) continue;
        gc_filemap_put(&g, f, id);
        f->gc_target = NULL;
        f->gc_deferred = NULL;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            g.all[id] = is;
            if (!is->discarded && is->outsec >= 0) {
                g.valid[id >> 6] |= 1ULL << (id & 63);
                if (is->outsec < OS_COUNT) g.cands[g.ncand++] = id;
                if (gc_section_is_root(is)) gc_mark_id(&g, id);
            }
            id++;
        }
    }
    g.nsec = id;

    {
        InputFile **files = xmalloc((nfiles ? nfiles : 1) * sizeof(InputFile *));
        uint32_t *bases = xmalloc((nfiles ? nfiles : 1) * sizeof(uint32_t));
        size_t nf = 0;
        uint32_t b = 0;
        for (size_t oi = 0; oi < l->nordered; oi++) {
            InputFile *f = l->ordered[oi];
            if (!f->is_obj || !f->isecs || !f->shdrs) continue;
            files[nf] = f;
            bases[nf] = b;
            nf++;
            b += (uint32_t)f->nisec;
        }
        if (pool_workers() > 1 && nf >= 64) {
            GcTargetJob job = { &g, files, bases };
            pool_parallel(gc_build_targets_task, &job, nf);
        } else {
            for (size_t fi = 0; fi < nf; fi++)
                gc_build_targets(&g, files[fi], bases[fi]);
        }
        free(files);
        free(bases);
    }

    const char *entry = l->opt.entry ? l->opt.entry : "_start";
    gc_mark_named(l, entry, &g);
    for (size_t i = 0; i < l->nundefined_syms; i++)
        gc_mark_named(l, l->undefined_syms[i], &g);
    for (size_t i = 0; i < l->nrequire_defined; i++)
        gc_mark_named(l, l->require_defined[i], &g);

    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s->is_exported && s->state == 1 && s->isec) gc_push(&g, s->isec);
    }
    if (l->opt.gc_keep_exported) {
        for (size_t si = 0; si < l->nsym_all; si++) {
            Symbol *s = l->sym_all[si];
            if (s->state != 1 || s->is_abs) continue;
            if (s->binding != STB_GLOBAL && s->binding != STB_WEAK) continue;
            if (s->visibility != STV_DEFAULT && s->visibility != STV_PROTECTED) continue;
            if (s->isec) gc_push(&g, s->isec);
        }
    }

    if (pool_workers() > 1 && g.nwork >= 128) {
        GcQueue q;
        memset(&q, 0, sizeof(q));
        q.g = &g;
        q.cap = g.nsec ? g.nsec : 1;
        q.ids = xmalloc(q.cap * sizeof(uint32_t));
        q.ready = xcalloc(q.cap, 1);
        if (g.nwork) {
            memcpy(q.ids, g.work, g.nwork * sizeof(uint32_t));
            memset(q.ready, 1, g.nwork);
        }
        atomic_store_explicit(&q.n, g.nwork, memory_order_relaxed);
        size_t ntasks = (size_t)pool_workers();
        q.ntasks = (int)ntasks;
        GcQueueTask *tasks = xcalloc(ntasks, sizeof(GcQueueTask));
        for (size_t i = 0; i < ntasks; i++) {
            tasks[i].q = &q;
            tasks[i].b.g = &g;
            tasks[i].b.q = &q;
        }
        pool_parallel(gc_queue_task, tasks, ntasks);
        for (size_t i = 0; i < ntasks; i++) {
            GcBatch *bb = &tasks[i].b;
            for (size_t k = 0; k < bb->ndef; k++)
                bb->deferred[k]->unresolved_live = 1;
            free(bb->deferred);
            free(bb->out);
        }
        free(tasks);
        free(q.ids);
        free(q.ready);
    } else {
        for (size_t qi = 0; qi < g.nwork; qi++)
            gc_mark_isec(g.all[g.work[qi]], &g);
    }

    FILE *gc_out = NULL;
    int close_out = 0;
    if (l->opt.print_gc_sections) {
        if (l->opt.gc_file) {
            gc_out = fopen(l->opt.gc_file, "w");
            if (!gc_out) die("cannot open %s: %s", l->opt.gc_file, strerror(errno));
            close_out = 1;
        } else {
            gc_out = stderr;
        }
    } else if (l->opt.stats) {
        gc_out = stderr;
    }

    size_t removed = 0;
    uint64_t removed_bytes = 0;
    for (size_t ci = 0; ci < g.ncand; ci++) {
        uint32_t sid = g.cands[ci];
        if ((g.live[sid >> 6] >> (sid & 63)) & 1) continue;
        InputSection *is = g.all[sid];
        is->discarded = 1;
        removed++;
        removed_bytes += is->size;
        gc_report(l, gc_out, is->file, is);
    }
    l->gc_removed_sections = removed;
    l->gc_removed_bytes = removed_bytes;

    if (close_out && gc_out) fclose(gc_out);

    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s->state == 1 && s->isec && s->isec->discarded) s->state = 6;
    }

    size_t j = 0;
    for (size_t i = 0; i < l->ndynsyms; i++) {
        if (l->dynsyms[i]->state == 6) continue;
        l->dynsyms[j++] = l->dynsyms[i];
    }
    l->ndynsyms = j;

    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (f->is_obj) {
            free(f->gc_target); f->gc_target = NULL;
            free(f->gc_deferred); f->gc_deferred = NULL;
        }
    }
    free(g.all);
    free(g.live);
    free(g.valid);
    free(g.cands);
    free(g.work);
    free(g.file_slots);
}
