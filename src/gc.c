#include "tld.h"

#ifndef SHF_GNU_RETAIN
#define SHF_GNU_RETAIN 0x200000
#endif

typedef struct {
    InputSection **items;
    size_t n, cap;
} GcQueue;

static void gc_push(GcQueue *q, InputSection *is) {
    if (!is || is->gc_live || is->discarded || is->outsec < 0) return;
    is->gc_live = 1;
    if (q->n == q->cap) {
        q->cap = q->cap ? q->cap * 2 : 64;
        q->items = xrealloc(q->items, q->cap * sizeof(InputSection *));
    }
    q->items[q->n++] = is;
}

static void gc_mark_sym(InputFile *f, uint32_t idx, GcQueue *q) {
    if (idx == 0 || idx >= f->nsyms) return;
    Elf64_Sym *es = &f->syms[idx];
    uint8_t bind = ELF64_ST_BIND(es->st_info);
    if (bind == STB_LOCAL) {
        uint32_t shndx = input_sym_shndx(f, es);
        if (shndx == SHN_UNDEF || shndx == SHN_ABS) return;
        if (shndx >= (uint32_t)f->nisec) return;
        gc_push(q, &f->isecs[shndx]);
        return;
    }
    Symbol *gs = f->symmap ? f->symmap[idx] : NULL;
    if (!gs) {
        const char *name = f->strtab + es->st_name;
        gs = sym_find(name);
    }
    if (!gs) return;
    if (gs->state == 1 && gs->isec) gc_push(q, gs->isec);
}

static void gc_mark_isec(InputFile *f, InputSection *is, GcQueue *q) {
    if (strcmp(is->name, ".eh_frame") == 0) return;
    for (int si = 0; si < f->nisec; si++) {
        Elf64_Shdr *rsh = &f->shdrs[si];
        if (rsh->sh_type != SHT_RELA || rsh->sh_entsize != sizeof(Elf64_Rela)) continue;
        if (rsh->sh_info != (uint32_t)is->index) continue;
        if (rsh->sh_offset > f->size || rsh->sh_size > f->size - rsh->sh_offset) continue;
        const Elf64_Rela *rels = (const Elf64_Rela *)(f->data + rsh->sh_offset);
        size_t n = rsh->sh_size / sizeof(Elf64_Rela);
        if (!f->gc_seen && f->nsyms)
            f->gc_seen = xcalloc((f->nsyms + 63) / 64, sizeof(uint64_t));
        for (size_t ri = 0; ri < n; ri++) {
            uint32_t symidx = ELF64_R_SYM(rels[ri].r_info);
            if (!symidx || symidx >= f->nsyms) continue;
            if (f->gc_seen) {
                uint64_t bit = 1ull << (symidx & 63);
                uint64_t *w = &f->gc_seen[symidx >> 6];
                if (*w & bit) continue;
                *w |= bit;
            }
            gc_mark_sym(f, symidx, q);
        }
    }
}

static void gc_mark_named(Link *l, const char *name, GcQueue *q) {
    Symbol *s = sym_find(name);
    if (!s) return;
    if (s->state == 1 && s->isec && !s->isec->discarded) gc_push(q, s->isec);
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

    GcQueue q = {0};

    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs || !f->shdrs) continue;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->discarded || is->outsec < 0) continue;
            if (gc_section_is_root(is)) gc_push(&q, is);
        }
    }

    const char *entry = l->opt.entry ? l->opt.entry : "_start";
    gc_mark_named(l, entry, &q);
    for (size_t i = 0; i < l->nundefined_syms; i++)
        gc_mark_named(l, l->undefined_syms[i], &q);
    for (size_t i = 0; i < l->nrequire_defined; i++)
        gc_mark_named(l, l->require_defined[i], &q);

    if (l->opt.gc_keep_exported) {
        for (size_t si = 0; si < l->nsym_all; si++) {
            Symbol *s = l->sym_all[si];
            if (s->state != 1 || s->abs_sec == SHN_ABS) continue;
            if (s->binding != STB_GLOBAL && s->binding != STB_WEAK) continue;
            if (s->visibility != STV_DEFAULT) continue;
            if (s->isec) gc_push(&q, s->isec);
        }
    }

    for (size_t qi = 0; qi < q.n; qi++)
        gc_mark_isec(q.items[qi]->file, q.items[qi], &q);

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
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs || !f->shdrs) continue;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->discarded || is->outsec < 0) continue;
            if (is->outsec >= OS_COUNT) continue;
            if (is->gc_live) continue;
            is->discarded = 1;
            removed++;
            removed_bytes += is->size;
            gc_report(l, gc_out, f, is);
        }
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
    free(q.items);
}
