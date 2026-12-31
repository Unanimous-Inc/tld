#include "tld.h"

#ifndef SHF_GNU_RETAIN
#define SHF_GNU_RETAIN 0x200000
#endif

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

static inline int gc_is_live(GcState *g, uint32_t id) {
    return (int)((g->live[id >> 6] >> (id & 63)) & 1);
}

static void gc_push(GcState *g, InputSection *is) {
    if (!is || is->discarded || is->outsec < 0) return;
    uint32_t base;
    if (!gc_filemap_get(g, is->file, &base)) return;
    uint32_t id = base + (uint32_t)is->index;
    uint64_t mask = 1ULL << (id & 63);
    if (g->live[id >> 6] & mask) return;
    g->live[id >> 6] |= mask;
    if (g->nwork == g->workcap) {
        g->workcap = g->workcap ? g->workcap * 2 : 64;
        g->work = xrealloc(g->work, g->workcap * sizeof(uint32_t));
    }
    g->work[g->nwork++] = id;
}

static void gc_mark_sym(InputFile *f, uint32_t idx, GcState *g) {
    if (idx == 0 || idx >= f->nsyms) return;
    Symbol *gs = f->symmap ? f->symmap[idx] : NULL;
    if (gs) {
        if (gs->unresolved_deferred) gs->unresolved_live = 1;
        if (gs->state == 1 && gs->isec) gc_push(g, gs->isec);
        return;
    }
    Elf64_Sym *es = &f->syms[idx];
    if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) {
        uint32_t shndx = es->st_shndx;
        if (shndx == SHN_XINDEX && f->sym_xshndx && idx < f->sym_nxshndx)
            shndx = f->sym_xshndx[idx];
        if (shndx == SHN_UNDEF || shndx == SHN_ABS) return;
        if (shndx >= (uint32_t)f->nisec) return;
        gc_push(g, &f->isecs[shndx]);
        return;
    }
    gs = sym_find(f->strtab + es->st_name);
    if (!gs) return;
    if (gs->unresolved_deferred) gs->unresolved_live = 1;
    if (gs->state == 1 && gs->isec) gc_push(g, gs->isec);
}

/* .eh_frame is skipped while marking; its relocations are still scanned for
   deferred undefined references so the diagnostic matches the full walk. */
static void gc_note_deferred(InputFile *f, const Elf64_Rela *rels, size_t n,
                             void (*note)(void *, Symbol *), void *ctx) {
    for (size_t ri = 0; ri < n; ri++) {
        uint32_t symidx = ELF64_R_SYM(rels[ri].r_info);
        if (!symidx || symidx >= f->nsyms || !f->symmap) continue;
        Symbol *gs = f->symmap[symidx];
        if (gs && gs->unresolved_deferred) note(ctx, gs);
    }
}

static void gc_note_live(void *ctx, Symbol *gs) {
    (void)ctx;
    gs->unresolved_live = 1;
}

typedef struct {
    InputFile *f;
    int *head;
    int *next;
} GcRelMap;

static GcRelMap *gc_relmap_find(GcRelMap *maps, size_t nmaps,
                                InputFile **tbl, size_t tcap, InputFile *f) {
    (void)nmaps;
    size_t h = ((uintptr_t)f >> 4) & (tcap - 1);
    while (tbl[h]) {
        if (tbl[h] == f) return &maps[h];
        h = (h + 1) & (tcap - 1);
    }
    return NULL;
}

static void gc_mark_isec(GcRelMap *m, InputSection *is, GcState *g) {
    InputFile *f = is->file;
    if (!m || is->index < 0 || is->index >= f->nisec) return;
    if (strcmp(is->name, ".eh_frame") == 0) {
        for (int si = m->head[is->index]; si >= 0; si = m->next[si]) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) continue;
            gc_note_deferred(f, (const Elf64_Rela *)(f->data + rsh->sh_offset),
                             rsh->sh_size / sizeof(Elf64_Rela), gc_note_live, NULL);
        }
        return;
    }
    for (int si = m->head[is->index]; si >= 0; si = m->next[si]) {
        Elf64_Shdr *rsh = &f->shdrs[si];
        if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) continue;
        const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
        size_t n = rsh->sh_size / sizeof(Elf64_Rela);
        if (!f->gc_seen && f->nsyms)
            f->gc_seen = xcalloc((f->nsyms + 63) / 64, sizeof(uint64_t));
        for (size_t ri = 0; ri < n; ri++) {
            if (ri + 16 < n) {
                uint32_t ps = ELF64_R_SYM(rels[ri + 16].r_info);
                if (ps && ps < f->nsyms) {
                    if (f->symmap) __builtin_prefetch(&f->symmap[ps]);
                    if (f->syms) __builtin_prefetch(&f->syms[ps]);
                }
            }
            uint32_t symidx = ELF64_R_SYM(rels[ri].r_info);
            if (!symidx || symidx >= f->nsyms) continue;
            if (f->gc_seen) {
                uint64_t bit = 1ull << (symidx & 63);
                uint64_t *w = &f->gc_seen[symidx >> 6];
                if (*w & bit) continue;
                *w |= bit;
            }
            gc_mark_sym(f, symidx, g);
        }
    }
}

typedef struct {
    GcState *g;
    GcRelMap *maps;
    InputFile **tbl;
    size_t tcap;
    uint32_t *ids;
    size_t n;
    uint32_t *out;
    size_t nout, capout;
    uint32_t *seen;
    size_t seencap, nseen;
    Symbol **deferred;
    size_t ndef, capdef;
} GcBatch;

static void gc_batch_deferred(GcBatch *b, Symbol *gs) {
    if (b->ndef == b->capdef) {
        b->capdef = b->capdef ? b->capdef * 2 : 8;
        b->deferred = xrealloc(b->deferred, b->capdef * sizeof(Symbol *));
    }
    b->deferred[b->ndef++] = gs;
}

static void gc_note_deferred_batch(void *ctx, Symbol *gs) {
    gc_batch_deferred(ctx, gs);
}

static uint32_t gc_batch_hash(uint32_t id) {
    uint32_t x = id * 2654435761u;
    return x ^ (x >> 16);
}

static int gc_batch_add(GcBatch *b, uint32_t id) {
    if (!b->seencap) {
        b->seencap = 64;
        b->seen = xcalloc(b->seencap, sizeof(uint32_t));
    } else if ((b->nseen + 1) * 2 > b->seencap) {
        size_t cap = b->seencap * 2, mask = cap - 1;
        uint32_t *seen = xcalloc(cap, sizeof(uint32_t));
        for (size_t i = 0; i < b->seencap; i++) {
            uint32_t v = b->seen[i];
            if (!v) continue;
            size_t slot = gc_batch_hash(v - 1) & mask;
            while (seen[slot]) slot = (slot + 1) & mask;
            seen[slot] = v;
        }
        free(b->seen);
        b->seen = seen;
        b->seencap = cap;
    }
    size_t mask = b->seencap - 1;
    size_t slot = gc_batch_hash(id) & mask;
    while (b->seen[slot]) {
        if (b->seen[slot] == id + 1) return 0;
        slot = (slot + 1) & mask;
    }
    b->seen[slot] = id + 1;
    b->nseen++;
    return 1;
}

static void gc_push_par(GcBatch *b, InputSection *is) {
    if (!is || is->discarded || is->outsec < 0) return;
    uint32_t base;
    if (!gc_filemap_get(b->g, is->file, &base)) return;
    uint32_t id = base + (uint32_t)is->index;
    if (!gc_batch_add(b, id)) return;
    if (b->nout == b->capout) {
        b->capout = b->capout ? b->capout * 2 : 64;
        b->out = xrealloc(b->out, b->capout * sizeof(uint32_t));
    }
    b->out[b->nout++] = id;
}

static void gc_mark_sym_par(InputFile *f, uint32_t idx, GcBatch *b) {
    if (idx == 0 || idx >= f->nsyms) return;
    Symbol *gs = f->symmap ? f->symmap[idx] : NULL;
    if (gs) {
        if (gs->unresolved_deferred) gc_batch_deferred(b, gs);
        if (gs->state == 1 && gs->isec) gc_push_par(b, gs->isec);
        return;
    }
    Elf64_Sym *es = &f->syms[idx];
    if (ELF64_ST_BIND(es->st_info) == STB_LOCAL) {
        uint32_t shndx = es->st_shndx;
        if (shndx == SHN_XINDEX && f->sym_xshndx && idx < f->sym_nxshndx)
            shndx = f->sym_xshndx[idx];
        if (shndx == SHN_UNDEF || shndx == SHN_ABS) return;
        if (shndx >= (uint32_t)f->nisec) return;
        gc_push_par(b, &f->isecs[shndx]);
        return;
    }
    gs = sym_find(f->strtab + es->st_name);
    if (!gs) return;
    if (gs->unresolved_deferred) gc_batch_deferred(b, gs);
    if (gs->state == 1 && gs->isec) gc_push_par(b, gs->isec);
}

static void gc_mark_isec_par(GcRelMap *m, InputSection *is, GcBatch *b) {
    InputFile *f = is->file;
    if (!m || is->index < 0 || is->index >= f->nisec) return;
    if (strcmp(is->name, ".eh_frame") == 0) {
        for (int si = m->head[is->index]; si >= 0; si = m->next[si]) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) continue;
            gc_note_deferred(f, (const Elf64_Rela *)(f->data + rsh->sh_offset),
                             rsh->sh_size / sizeof(Elf64_Rela),
                             gc_note_deferred_batch, b);
        }
        return;
    }
    for (int si = m->head[is->index]; si >= 0; si = m->next[si]) {
        Elf64_Shdr *rsh = &f->shdrs[si];
        if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) continue;
        const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
        size_t n = rsh->sh_size / sizeof(Elf64_Rela);
        for (size_t ri = 0; ri < n; ri++) {
            uint32_t symidx = ELF64_R_SYM(rels[ri].r_info);
            if (!symidx || symidx >= f->nsyms) continue;
            gc_mark_sym_par(f, symidx, b);
        }
    }
}

static void gc_batch_task(void *arg, size_t idx) {
    GcBatch *b = &((GcBatch *)arg)[idx];
    for (size_t i = 0; i < b->n; i++) {
        InputSection *is = b->g->all[b->ids[i]];
        gc_mark_isec_par(gc_relmap_find(b->maps, 0, b->tbl, b->tcap, is->file),
                         is, b);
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
    if (strcmp(is->name, ".init") == 0 || strcmp(is->name, ".fini") == 0) return 1;
    if (strcmp(is->name, ".eh_frame") == 0) return 1;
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
    gc_filemap_init(&g, nfiles);

    uint32_t id = 0;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs || !f->shdrs) continue;
        gc_filemap_put(&g, f, id);
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            g.all[id++] = is;
            if (is->discarded || is->outsec < 0) continue;
            if (gc_section_is_root(is)) gc_push(&g, is);
        }
    }
    g.nsec = id;

    const char *entry = l->opt.entry ? l->opt.entry : "_start";
    gc_mark_named(l, entry, &g);
    for (size_t i = 0; i < l->nundefined_syms; i++)
        gc_mark_named(l, l->undefined_syms[i], &g);
    for (size_t i = 0; i < l->nrequire_defined; i++)
        gc_mark_named(l, l->require_defined[i], &g);

    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s->is_exported && !s->ver_local && s->state == 1 && s->isec) gc_push(&g, s->isec);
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

    size_t tcap = 16;
    while (tcap < l->nordered * 2 + 1) tcap <<= 1;
    InputFile **tbl = xcalloc(tcap, sizeof(InputFile *));
    GcRelMap *maps = xcalloc(tcap, sizeof(GcRelMap));
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs || !f->shdrs) continue;
        if (f->nsyms && !f->gc_seen)
            f->gc_seen = xcalloc((f->nsyms + 63) / 64, sizeof(uint64_t));
        int *head = xmalloc((size_t)f->nisec * sizeof(int));
        int *next = xmalloc((size_t)f->nisec * sizeof(int));
        for (int i = 0; i < f->nisec; i++) { head[i] = -1; next[i] = -1; }
        for (int si = 0; si < f->nisec; si++) {
            Elf64_Shdr *rsh = &f->shdrs[si];
            if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
            if (rsh->sh_info >= (uint32_t)f->nisec) continue;
            next[si] = head[rsh->sh_info];
            head[rsh->sh_info] = si;
        }
        size_t h = ((uintptr_t)f >> 4) & (tcap - 1);
        while (tbl[h]) h = (h + 1) & (tcap - 1);
        tbl[h] = f;
        maps[h].f = f;
        maps[h].head = head;
        maps[h].next = next;
    }
    size_t front = 0;
    while (front < g.nwork) {
        size_t end = g.nwork;
        if (pool_workers() > 1 && end - front >= 128) {
            enum { GC_BATCH = 64 };
            size_t nb = (end - front + GC_BATCH - 1) / GC_BATCH;
            GcBatch *batches = xcalloc(nb, sizeof(GcBatch));
            for (size_t b = 0; b < nb; b++) {
                batches[b].g = &g;
                batches[b].maps = maps;
                batches[b].tbl = tbl;
                batches[b].tcap = tcap;
                batches[b].ids = g.work + front + b * GC_BATCH;
                batches[b].n = MIN((size_t)GC_BATCH, end - front - b * GC_BATCH);
            }
            pool_parallel(gc_batch_task, batches, nb);
            for (size_t b = 0; b < nb; b++) {
                GcBatch *bb = &batches[b];
                for (size_t k = 0; k < bb->nout; k++) {
                    uint32_t wid = bb->out[k];
                    uint64_t mask = 1ULL << (wid & 63);
                    if (g.live[wid >> 6] & mask) continue;
                    g.live[wid >> 6] |= mask;
                    if (g.nwork == g.workcap) {
                        g.workcap = g.workcap ? g.workcap * 2 : 64;
                        g.work = xrealloc(g.work, g.workcap * sizeof(uint32_t));
                    }
                    g.work[g.nwork++] = wid;
                }
                for (size_t k = 0; k < bb->ndef; k++)
                    bb->deferred[k]->unresolved_live = 1;
                free(bb->deferred);
                free(bb->out);
                free(bb->seen);
            }
            free(batches);
        } else {
            for (size_t qi = front; qi < end; qi++) {
                InputSection *is = g.all[g.work[qi]];
                gc_mark_isec(gc_relmap_find(maps, l->nordered, tbl, tcap, is->file), is, &g);
            }
        }
        front = end;
    }
    for (size_t i = 0; i < tcap; i++)
        if (tbl[i]) { free(maps[i].head); free(maps[i].next); }
    free(tbl);
    free(maps);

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
    for (uint32_t sid = 0; sid < g.nsec; sid++) {
        InputSection *is = g.all[sid];
        if (is->discarded || is->outsec < 0) continue;
        if (is->outsec >= OS_COUNT) continue;
        if (gc_is_live(&g, sid)) continue;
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
        if (f->is_obj) { free(f->gc_seen); f->gc_seen = NULL; }
    }
    free(g.all);
    free(g.live);
    free(g.work);
    free(g.file_slots);
}
