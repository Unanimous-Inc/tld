#include "tld.h"
#include "script.h"
#include <ctype.h>

#define ALIGN_DOWN(x, a) ((x) & ~((uint64_t)(a) - 1))

typedef struct Expr Expr;

enum {
    EX_NUM,
    EX_SYM,
    EX_DOT,
    EX_ADDR,
    EX_SIZEOF,
    EX_ORIGIN,
    EX_LENGTH,
    EX_ALIGN,
    EX_UNARY,
    EX_BIN
};

struct Expr {
    int kind;
    uint64_t num;
    char *name;
    char op;
    Expr *a, *b;
};

typedef struct InputPattern {
    char *file_pat;
    char **sec_pats;
    size_t nsec, capsec;
} InputPattern;

typedef struct Assignment {
    char *name;
    Expr *expr;
    int provide;
    int hidden;
    int is_dot;
    int active;
} Assignment;

typedef struct SecItem {
    int kind; /* 0 = pattern, 1 = assignment */
    InputPattern pat;
    Assignment assign;
} SecItem;

typedef struct ScriptSection {
    char *name;
    int outsec;
    Expr *addr;
    Expr *align_expr;
    char *region;
    char *lma_region;
    Expr *lma_expr;
    SecItem *items;
    size_t nitems, capitems;
} ScriptSection;

typedef struct SecEntry {
    int kind; /* 0 = section, 1 = assignment */
    ScriptSection sec;
    Assignment assign;
} SecEntry;

typedef struct ScriptRegion {
    char *name;
    Expr *origin;
    Expr *length;
    uint64_t origin_val;
    uint64_t length_val;
    uint64_t cur;
    int used;
} ScriptRegion;

struct Script {
    char *path;
    char *basedir;
    int is_default;
    int has_sections;
    SecEntry *entries;
    size_t nentries, capentries;
    Assignment *assigns;
    size_t nassigns, capassigns;
    ScriptRegion *regions;
    size_t nregions, capregions;
    ScriptInput *inputs;
    size_t ninputs, capinputs;
    char *entry;
    char *output;
    /* script symbol values evaluated during layout/finalize */
    char **val_names;
    uint64_t *val_vals;
    size_t nvals, capvals;
};

/* ---------- tokenizer ---------- */

typedef struct {
    char **t;
    size_t n, cap;
} Toks;

static void tok_add(Toks *t, char *s) {
    if (t->n == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 128;
        t->t = xrealloc(t->t, t->cap * sizeof(char *));
    }
    t->t[t->n++] = s;
}

static int is_word_char(char c) {
    return isalnum((unsigned char)c) || c == '_' || c == '.' || c == '$' ||
           c == '\\' || c == '?' || c == '*' || c == '/';
}

static void tokenize(const char *text, size_t len, Toks *out) {
    size_t i = 0;
    while (i < len) {
        char c = text[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v') {
            i++;
            continue;
        }
        if (c == '#' ) {
            while (i < len && text[i] != '\n') i++;
            continue;
        }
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
        if (c == '"' || c == '\'') {
            char q = c;
            i++;
            size_t st = i;
            while (i < len && text[i] != q) i++;
            tok_add(out, xstrndup(text + st, i - st));
            if (i < len) i++;
            continue;
        }
        /* operators */
        if (c == '{' || c == '}' || c == '(' || c == ')' || c == '[' || c == ']' ||
            c == ';' || c == ',' || c == ':' || c == '=' || c == '+' || c == '-' ||
            c == '&' || c == '|' || c == '^' || c == '~' || c == '!' || c == '%' ||
            c == '<' || c == '>') {
            char two[3] = { c, 0, 0 };
            if (i + 1 < len) {
                char d = text[i + 1];
                if ((c == '<' && d == '<') || (c == '>' && d == '>') ||
                    (c == '<' && d == '=') || (c == '>' && d == '=') ||
                    (c == '=' && d == '=') || (c == '!' && d == '=') ||
                    (c == '&' && d == '&') || (c == '|' && d == '|')) {
                    two[1] = d;
                    tok_add(out, xstrdup(two));
                    i += 2;
                    continue;
                }
            }
            tok_add(out, xstrdup(two));
            i++;
            continue;
        }
        if (c == '*') {
            if (i + 1 < len && (is_word_char(text[i + 1]) || text[i + 1] == '.')) {
                /* fall through to word */
            } else {
                tok_add(out, xstrdup("*"));
                i++;
                continue;
            }
        }
        if (c == '/') {
            if (i + 1 < len && (is_word_char(text[i + 1]) || text[i + 1] == '.')) {
                /* fall through to word */
            } else {
                tok_add(out, xstrdup("/"));
                i++;
                continue;
            }
        }
        if (!is_word_char(c)) {
            char one[2] = { c, 0 };
            tok_add(out, xstrdup(one));
            i++;
            continue;
        }
        size_t st = i;
        while (i < len && is_word_char(text[i])) i++;
        tok_add(out, xstrndup(text + st, i - st));
    }
}

/* ---------- parser ---------- */

typedef struct {
    Link *l;
    Script *s;
    Toks *tk;
    size_t pos;
    const char *where;
} P;

static int p_end(P *p) { return p->pos >= p->tk->n; }
static const char *p_peek(P *p) { return p_end(p) ? NULL : p->tk->t[p->pos]; }
static const char *p_peek2(P *p) { return p->pos + 1 < p->tk->n ? p->tk->t[p->pos + 1] : NULL; }
static const char *p_next(P *p) {
    if (p_end(p)) die("linker script %s: unexpected end of file", p->where);
    return p->tk->t[p->pos++];
}
static int p_is(P *p, const char *s) {
    const char *w = p_peek(p);
    return w && strcmp(w, s) == 0;
}
static int p_accept(P *p, const char *s) {
    if (p_is(p, s)) { p->pos++; return 1; }
    return 0;
}
static void p_expect(P *p, const char *s) {
    if (!p_accept(p, s))
        die("linker script %s: expected '%s', got '%s'", p->where, s,
            p_peek(p) ? p_peek(p) : "<eof>");
}

static void skip_parens(P *p) {
    if (!p_accept(p, "(")) return;
    int depth = 1;
    while (depth > 0 && !p_end(p)) {
        const char *w = p_next(p);
        if (strcmp(w, "(") == 0) depth++;
        else if (strcmp(w, ")") == 0) depth--;
    }
}

static Expr *ex_new(int kind) {
    Expr *e = xcalloc(1, sizeof(Expr));
    e->kind = kind;
    return e;
}

static int op_prec(const char *w) {
    if (!w) return 0;
    if (strcmp(w, "||") == 0) return 1;
    if (strcmp(w, "&&") == 0) return 2;
    if (strcmp(w, "|") == 0) return 3;
    if (strcmp(w, "^") == 0) return 4;
    if (strcmp(w, "&") == 0) return 5;
    if (strcmp(w, "==") == 0 || strcmp(w, "!=") == 0) return 6;
    if (strcmp(w, "<") == 0 || strcmp(w, ">") == 0 ||
        strcmp(w, "<=") == 0 || strcmp(w, ">=") == 0) return 7;
    if (strcmp(w, "<<") == 0 || strcmp(w, ">>") == 0) return 8;
    if (strcmp(w, "+") == 0 || strcmp(w, "-") == 0) return 9;
    if (strcmp(w, "*") == 0 || strcmp(w, "/") == 0 || strcmp(w, "%") == 0) return 10;
    return 0;
}

static Expr *parse_expr(P *p);

static Expr *parse_primary(P *p) {
    const char *w = p_peek(p);
    if (!w) die("linker script %s: expression expected", p->where);
    if (strcmp(w, "(") == 0) {
        p->pos++;
        Expr *e = parse_expr(p);
        p_expect(p, ")");
        return e;
    }
    if (strcmp(w, "-") == 0 || strcmp(w, "+") == 0 ||
        strcmp(w, "~") == 0 || strcmp(w, "!") == 0) {
        p->pos++;
        Expr *e = ex_new(EX_UNARY);
        e->op = w[0];
        e->a = parse_primary(p);
        return e;
    }
    if (strcmp(w, ".") == 0) {
        p->pos++;
        return ex_new(EX_DOT);
    }
    if (isdigit((unsigned char)w[0])) {
        char *end = NULL;
        uint64_t v = strtoull(w, &end, 0);
        if (end && *end == 0) {
            p->pos++;
            Expr *e = ex_new(EX_NUM);
            e->num = v;
            return e;
        }
    }
    if (strcmp(w, "ADDR") == 0 || strcmp(w, "SIZEOF") == 0 ||
        strcmp(w, "ALIGNOF") == 0 || strcmp(w, "ORIGIN") == 0 ||
        strcmp(w, "LENGTH") == 0) {
        if (p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
            int kind = EX_ADDR;
            if (strcmp(w, "SIZEOF") == 0) kind = EX_SIZEOF;
            else if (strcmp(w, "ALIGNOF") == 0) kind = EX_SIZEOF;
            else if (strcmp(w, "ORIGIN") == 0) kind = EX_ORIGIN;
            else if (strcmp(w, "LENGTH") == 0) kind = EX_LENGTH;
            p->pos++;
            p_expect(p, "(");
            const char *arg = p_next(p);
            p_expect(p, ")");
            Expr *e = ex_new(kind);
            e->name = xstrdup(arg);
            return e;
        }
    }
    if (strcmp(w, "ALIGN") == 0 && p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
        p->pos++;
        p_expect(p, "(");
        Expr *e = ex_new(EX_ALIGN);
        e->a = parse_expr(p);
        p_expect(p, ")");
        return e;
    }
    if (strcmp(w, "ABSOLUTE") == 0 && p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
        p->pos++;
        p_expect(p, "(");
        Expr *e = parse_expr(p);
        p_expect(p, ")");
        return e;
    }
    if (strcmp(w, "CONSTANT") == 0 && p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
        p->pos++;
        p_expect(p, "(");
        const char *arg = p_next(p);
        p_expect(p, ")");
        Expr *e = ex_new(EX_NUM);
        if (strcmp(arg, "MAXPAGESIZE") == 0) e->num = PAGE_SIZE;
        else if (strcmp(arg, "COMMONPAGESIZE") == 0) e->num = PAGE_SIZE;
        else e->num = 0;
        return e;
    }
    if (strcmp(w, "(") == 0) {
        p->pos++;
        Expr *e = parse_expr(p);
        p_expect(p, ")");
        return e;
    }
    /* symbol */
    p->pos++;
    Expr *e = ex_new(EX_SYM);
    e->name = xstrdup(w);
    return e;
}

static Expr *parse_expr_prec(P *p, int minprec) {
    Expr *lhs = parse_primary(p);
    for (;;) {
        const char *w = p_peek(p);
        int prec = op_prec(w);
        if (prec == 0 || prec < minprec) break;
        char op[3] = { w[0], w[1], 0 };
        p->pos++;
        Expr *rhs = parse_expr_prec(p, prec + 1);
        Expr *b = ex_new(EX_BIN);
        if (strlen(w) == 1) b->op = op[0];
        else if (strcmp(w, "<<") == 0) b->op = 'l';
        else if (strcmp(w, ">>") == 0) b->op = 'r';
        else if (strcmp(w, "<=") == 0) b->op = 'L';
        else if (strcmp(w, ">=") == 0) b->op = 'G';
        else if (strcmp(w, "==") == 0) b->op = 'E';
        else if (strcmp(w, "!=") == 0) b->op = 'N';
        else if (strcmp(w, "&&") == 0) b->op = '&';
        else if (strcmp(w, "||") == 0) b->op = '|';
        b->a = lhs;
        b->b = rhs;
        lhs = b;
    }
    return lhs;
}

static Expr *parse_expr(P *p) {
    return parse_expr_prec(p, 1);
}

static void assignment_parse_body(P *p, Assignment *a, int provide, int hidden) {
    const char *name = p_next(p);
    a->name = xstrdup(name);
    a->provide = provide;
    a->hidden = hidden;
    a->is_dot = strcmp(name, ".") == 0;
    if (!p_accept(p, "="))
        die("linker script %s: expected '=' after %s", p->where, name);
    a->expr = parse_expr(p);
}

static void script_add_entry(Link *l, Script *s, SecEntry e) {
    (void)l;
    if (s->nentries == s->capentries) {
        s->capentries = s->capentries ? s->capentries * 2 : 16;
        s->entries = xrealloc(s->entries, s->capentries * sizeof(SecEntry));
    }
    s->entries[s->nentries++] = e;
}

static void script_add_assign(Script *s, Assignment a) {
    if (s->nassigns == s->capassigns) {
        s->capassigns = s->capassigns ? s->capassigns * 2 : 16;
        s->assigns = xrealloc(s->assigns, s->capassigns * sizeof(Assignment));
    }
    s->assigns[s->nassigns++] = a;
}

static void item_add(ScriptSection *sec, SecItem it) {
    if (sec->nitems == sec->capitems) {
        sec->capitems = sec->capitems ? sec->capitems * 2 : 16;
        sec->items = xrealloc(sec->items, sec->capitems * sizeof(SecItem));
    }
    sec->items[sec->nitems++] = it;
}

static int outsec_id_by_name(Link *l, const char *name) {
    if (strcmp(name, "/DISCARD/") == 0) return -2;
    for (int id = 0; id < OS_COUNT; id++) {
        if (l->os[id].name && strcmp(l->os[id].name, name) == 0) return id;
    }
    return -1;
}

static int is_assign_word(P *p) {
    const char *w = p_peek(p);
    const char *n = p_peek2(p);
    if (!w || !n) return 0;
    if (!strcmp(w, "=")) return 0;
    return strcmp(n, "=") == 0;
}

static int is_provide_word(const char *w) {
    return w && (strcmp(w, "PROVIDE") == 0 || strcmp(w, "PROVIDE_HIDDEN") == 0 ||
                 strcmp(w, "HIDDEN") == 0);
}

static void add_sec_pattern(InputPattern *pat, const char *s) {
    if (pat->nsec == pat->capsec) {
        pat->capsec = pat->capsec ? pat->capsec * 2 : 8;
        pat->sec_pats = xrealloc(pat->sec_pats, pat->capsec * sizeof(char *));
    }
    pat->sec_pats[pat->nsec++] = xstrdup(s);
}

static void parse_pattern_list_into(P *p, InputPattern *pat) {
    p_expect(p, "(");
    while (!p_accept(p, ")")) {
        const char *w = p_peek(p);
        if (!w) die("linker script %s: unterminated section list", p->where);
        if ((strncmp(w, "SORT", 4) == 0 || strcmp(w, "REVERSE") == 0) &&
            p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
            p->pos++;
            parse_pattern_list_into(p, pat);
            continue;
        }
        if (strcmp(w, "EXCLUDE_FILE") == 0 && p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
            p->pos++;
            skip_parens(p);
            continue;
        }
        p->pos++;
        add_sec_pattern(pat, w);
    }
}

static void parse_content_pattern(P *p, ScriptSection *sec) {
    const char *w = p_peek(p);
    if (!w) die("linker script %s: expected input section pattern", p->where);
    if ((strcmp(w, "KEEP") == 0 || strncmp(w, "SORT", 4) == 0 || strcmp(w, "REVERSE") == 0) &&
        p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
        p->pos++;
        p_expect(p, "(");
        while (!p_accept(p, ")")) parse_content_pattern(p, sec);
        return;
    }
    if (strcmp(w, "EXCLUDE_FILE") == 0 && p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
        p->pos++;
        skip_parens(p);
        parse_content_pattern(p, sec);
        return;
    }
    if (!p_peek2(p) || strcmp(p_peek2(p), "(") != 0) {
        /* bare input section name, applies to all files */
        SecItem it;
        memset(&it, 0, sizeof(it));
        it.kind = 0;
        it.pat.file_pat = xstrdup("*");
        add_sec_pattern(&it.pat, w);
        p->pos++;
        item_add(sec, it);
        return;
    }
    SecItem it;
    memset(&it, 0, sizeof(it));
    it.kind = 0;
    it.pat.file_pat = xstrdup(p_next(p));
    parse_pattern_list_into(p, &it.pat);
    item_add(sec, it);
}

static ScriptSection parse_section_desc(P *p) {
    ScriptSection sec;
    memset(&sec, 0, sizeof(sec));
    const char *name = p_next(p);
    sec.name = xstrdup(name);
    sec.outsec = outsec_id_by_name(p->l, name);
    while (!p_end(p) && !p_is(p, "{")) {
        const char *w = p_peek(p);
        if (strcmp(w, ":") == 0) { p->pos++; continue; }
        if (strcmp(w, "(") == 0) { skip_parens(p); continue; }
        if (strcmp(w, ">") == 0) {
            p->pos++;
            sec.region = xstrdup(p_next(p));
            continue;
        }
        if (strcmp(w, "AT") == 0) {
            p->pos++;
            if (p_accept(p, ">")) sec.lma_region = xstrdup(p_next(p));
            else if (p_accept(p, "(")) {
                sec.lma_expr = parse_expr(p);
                p_expect(p, ")");
            }
            continue;
        }
        if (strcmp(w, "ALIGN") == 0 || strcmp(w, "ALIGNOF") == 0) {
            p->pos++;
            p_expect(p, "(");
            sec.align_expr = parse_expr(p);
            p_expect(p, ")");
            continue;
        }
        if (strcmp(w, "SUBALIGN") == 0 || strcmp(w, "ONLY_IF_RO") == 0 ||
            strcmp(w, "ONLY_IF_RW") == 0) {
            p->pos++;
            if (p_is(p, "(")) skip_parens(p);
            continue;
        }
        if (strcmp(w, "=") == 0) {
            p->pos++;
            if (!sec.addr) sec.addr = NULL;
            /* fill expression: parse to keep token stream moving */
            (void)parse_expr(p);
            continue;
        }
        if (!sec.addr) {
            sec.addr = parse_expr(p);
            continue;
        }
        p->pos++;
    }
    p_expect(p, "{");
    while (!p_end(p) && !p_is(p, "}")) {
        if (p_accept(p, ";")) continue;
        const char *w = p_peek(p);
        if (is_provide_word(w) && p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
            int provide = strcmp(w, "HIDDEN") != 0;
            int hidden = strcmp(w, "PROVIDE_HIDDEN") == 0 || strcmp(w, "HIDDEN") == 0;
            p->pos++;
            p_expect(p, "(");
            SecItem it;
            memset(&it, 0, sizeof(it));
            it.kind = 1;
            assignment_parse_body(p, &it.assign, provide, hidden);
            p_expect(p, ")");
            p_accept(p, ";");
            item_add(&sec, it);
            continue;
        }
        if (strcmp(w, ".") == 0 && p_peek2(p) && strcmp(p_peek2(p), "=") == 0) {
            SecItem it;
            memset(&it, 0, sizeof(it));
            it.kind = 1;
            it.assign.name = xstrdup(".");
            it.assign.is_dot = 1;
            p->pos++;
            p_expect(p, "=");
            it.assign.expr = parse_expr(p);
            p_accept(p, ";");
            item_add(&sec, it);
            continue;
        }
        if (is_assign_word(p)) {
            SecItem it;
            memset(&it, 0, sizeof(it));
            it.kind = 1;
            assignment_parse_body(p, &it.assign, 0, 0);
            p_accept(p, ";");
            item_add(&sec, it);
            continue;
        }
        parse_content_pattern(p, &sec);
    }
    p_expect(p, "}");
    /* trailing qualifiers */
    while (!p_end(p)) {
        const char *w = p_peek(p);
        if (strcmp(w, ";") == 0) { p->pos++; break; }
        if (strcmp(w, ">") == 0) {
            p->pos++;
            sec.region = xstrdup(p_next(p));
            continue;
        }
        if (strcmp(w, "AT") == 0) {
            p->pos++;
            if (p_accept(p, ">")) sec.lma_region = xstrdup(p_next(p));
            else if (p_accept(p, "(")) { sec.lma_expr = parse_expr(p); p_expect(p, ")"); }
            continue;
        }
        if (strcmp(w, "=") == 0) {
            p->pos++;
            (void)parse_expr(p);
            continue;
        }
        if (strcmp(w, ":") == 0) {
            p->pos++;
            while (!p_end(p) && !p_is(p, ";") && !p_is(p, "}") &&
                   !strcmp(p_peek(p), "")) p->pos++;
            /* phdr list: consume names until ; or next section name heuristics */
            while (!p_end(p) && !p_is(p, ";") && !p_is(p, "}") &&
                   !p_is(p, ".") && p->pos + 1 < p->tk->n &&
                   (strcmp(p_peek(p), ":") == 0 || isalnum((unsigned char)p_peek(p)[0]))) {
                /* stop if next token starts a new section description */
                if (p_peek2(p) && strcmp(p_peek2(p), ":") == 0) break;
                p->pos++;
            }
            continue;
        }
        break;
    }
    return sec;
}

static void parse_sections_block(P *p, Script *s) {
    s->has_sections = 1;
    p_expect(p, "{");
    while (!p_end(p) && !p_is(p, "}")) {
        if (p_accept(p, ";")) continue;
        const char *w = p_peek(p);
        if (is_provide_word(w) && p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
            int provide = strcmp(w, "HIDDEN") != 0;
            int hidden = strcmp(w, "PROVIDE_HIDDEN") == 0 || strcmp(w, "HIDDEN") == 0;
            p->pos++;
            p_expect(p, "(");
            SecEntry e;
            memset(&e, 0, sizeof(e));
            e.kind = 1;
            assignment_parse_body(p, &e.assign, provide, hidden);
            p_expect(p, ")");
            p_accept(p, ";");
            script_add_entry(p->l, s, e);
            continue;
        }
        if (strcmp(w, ".") == 0 && p_peek2(p) && strcmp(p_peek2(p), "=") == 0) {
            SecEntry e;
            memset(&e, 0, sizeof(e));
            e.kind = 1;
            e.assign.name = xstrdup(".");
            e.assign.is_dot = 1;
            p->pos++;
            p_expect(p, "=");
            e.assign.expr = parse_expr(p);
            p_accept(p, ";");
            script_add_entry(p->l, s, e);
            continue;
        }
        if (is_assign_word(p)) {
            SecEntry e;
            memset(&e, 0, sizeof(e));
            e.kind = 1;
            assignment_parse_body(p, &e.assign, 0, 0);
            p_accept(p, ";");
            script_add_entry(p->l, s, e);
            continue;
        }
        SecEntry e;
        memset(&e, 0, sizeof(e));
        e.kind = 0;
        e.sec = parse_section_desc(p);
        script_add_entry(p->l, s, e);
    }
    p_expect(p, "}");
}

static void parse_memory_block(P *p, Script *s) {
    p_expect(p, "{");
    while (!p_end(p) && !p_is(p, "}")) {
        while (p_accept(p, ";")) {}
        if (p_is(p, "}")) break;
        ScriptRegion r;
        memset(&r, 0, sizeof(r));
        r.name = xstrdup(p_next(p));
        if (p_accept(p, "(")) {
            while (!p_end(p) && !p_accept(p, ")")) p->pos++;
        }
        p_expect(p, ":");
        while (!p_end(p) && !p_is(p, "}") && !p_is(p, ";")) {
            const char *kw = p_next(p);
            int is_origin = strcmp(kw, "ORIGIN") == 0 || strcmp(kw, "org") == 0 ||
                            strcmp(kw, "o") == 0 || strcmp(kw, "origin") == 0;
            int is_length = strcmp(kw, "LENGTH") == 0 || strcmp(kw, "len") == 0 ||
                            strcmp(kw, "l") == 0 || strcmp(kw, "length") == 0;
            if (!is_origin && !is_length) continue;
            p_expect(p, "=");
            Expr *e = parse_expr(p);
            if (is_origin) r.origin = e;
            else r.length = e;
            if (!p_accept(p, ",")) break;
        }
        p_accept(p, ";");
        if (s->nregions == s->capregions) {
            s->capregions = s->capregions ? s->capregions * 2 : 8;
            s->regions = xrealloc(s->regions, s->capregions * sizeof(ScriptRegion));
        }
        s->regions[s->nregions++] = r;
    }
    p_expect(p, "}");
}

static void add_script_input(Script *s, const char *spec, int is_lib) {
    if (s->ninputs == s->capinputs) {
        s->capinputs = s->capinputs ? s->capinputs * 2 : 8;
        s->inputs = xrealloc(s->inputs, s->capinputs * sizeof(ScriptInput));
    }
    s->inputs[s->ninputs].spec = xstrdup(spec);
    s->inputs[s->ninputs].is_lib = is_lib;
    s->ninputs++;
}

static void parse_input_list(P *p, Script *s) {
    p_expect(p, "(");
    while (!p_end(p) && !p_accept(p, ")")) {
        if (p_accept(p, ",")) continue;
        const char *w = p_next(p);
        if (strcmp(w, "AS_NEEDED") == 0) {
            skip_parens(p);
            continue;
        }
        if (strcmp(w, "-") == 0) {
            const char *n = p_next(p);
            if (n[0] == 'l' && n[1]) add_script_input(s, n + 1, 1);
            continue;
        }
        if (w[0] == '-' && w[1] == 'l' && w[2]) {
            add_script_input(s, w + 2, 1);
            continue;
        }
        if (w[0] == '-') continue;
        if (p_is(p, "(")) {
            /* nested command like AS_NEEDED handled above; skip */
            skip_parens(p);
            continue;
        }
        add_script_input(s, w, 0);
    }
}

static void parse_top(P *p, Script *s) {
    while (!p_end(p)) {
        if (p_accept(p, ";")) continue;
        const char *w = p_peek(p);
        if (strcmp(w, "SECTIONS") == 0) {
            p->pos++;
            parse_sections_block(p, s);
            continue;
        }
        if (strcmp(w, "MEMORY") == 0 || strcmp(w, "REGIONS") == 0) {
            p->pos++;
            parse_memory_block(p, s);
            continue;
        }
        if (strcmp(w, "GROUP") == 0 || strcmp(w, "INPUT") == 0) {
            p->pos++;
            parse_input_list(p, s);
            p_accept(p, ";");
            continue;
        }
        if (strcmp(w, "OUTPUT") == 0) {
            p->pos++;
            p_expect(p, "(");
            const char *arg = p_next(p);
            p_expect(p, ")");
            p_accept(p, ";");
            s->output = xstrdup(arg);
            continue;
        }
        if (strcmp(w, "ENTRY") == 0 || strcmp(w, "STARTUP") == 0) {
            p->pos++;
            p_expect(p, "(");
            const char *arg = p_next(p);
            p_expect(p, ")");
            p_accept(p, ";");
            if (strcmp(w, "ENTRY") == 0) s->entry = xstrdup(arg);
            continue;
        }
        if (strcmp(w, "SEARCH_DIR") == 0) {
            p->pos++;
            p_expect(p, "(");
            const char *arg = p_next(p);
            p_expect(p, ")");
            p_accept(p, ";");
            p->l->opt.libdirs = xrealloc(p->l->opt.libdirs,
                                         (p->l->opt.nlibdirs + 1) * sizeof(char *));
            p->l->opt.libdirs[p->l->opt.nlibdirs++] = xstrdup(arg);
            continue;
        }
        if (is_provide_word(w) && p_peek2(p) && strcmp(p_peek2(p), "(") == 0) {
            int provide = strcmp(w, "HIDDEN") != 0;
            int hidden = strcmp(w, "PROVIDE_HIDDEN") == 0 || strcmp(w, "HIDDEN") == 0;
            p->pos++;
            p_expect(p, "(");
            Assignment a;
            memset(&a, 0, sizeof(a));
            assignment_parse_body(p, &a, provide, hidden);
            p_expect(p, ")");
            p_accept(p, ";");
            script_add_assign(s, a);
            continue;
        }
        if (is_assign_word(p)) {
            Assignment a;
            memset(&a, 0, sizeof(a));
            assignment_parse_body(p, &a, 0, 0);
            p_accept(p, ";");
            script_add_assign(s, a);
            continue;
        }
        if (strcmp(w, "ASSERT") == 0) {
            p->pos++;
            skip_parens(p);
            p_accept(p, ";");
            continue;
        }
        if (strcmp(w, "OUTPUT_FORMAT") == 0 || strcmp(w, "OUTPUT_ARCH") == 0 ||
            strcmp(w, "TARGET") == 0 || strcmp(w, "NOCROSSREFS") == 0 ||
            strcmp(w, "IGNORE") == 0 || strcmp(w, "INCLUDE") == 0 ||
            strcmp(w, "FORCE_COMMON_ALLOCATION") == 0) {
            p->pos++;
            if (p_is(p, "(")) skip_parens(p);
            p_accept(p, ";");
            continue;
        }
        /* unknown command: skip */
        p->pos++;
        if (p_is(p, "(")) skip_parens(p);
        p_accept(p, ";");
    }
}

/* ---------- script loading ---------- */

static char *dirname_of(const char *path) {
    const char *slash = strrchr(path, '/');
    if (!slash) return xstrdup(".");
    if (slash == path) return xstrdup("/");
    return xstrndup(path, (size_t)(slash - path));
}

Script *script_load(Link *l, const char *path, int is_default) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) die("cannot open linker script %s: %s", path, strerror(errno));
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); die("cannot stat linker script %s: %s", path, strerror(errno)); }
    size_t sz = (size_t)st.st_size;
    char *buf = xmalloc(sz + 1);
    size_t done = 0;
    while (done < sz) {
        ssize_t r = read(fd, buf + done, sz - done);
        if (r < 0) { if (errno == EINTR) continue; close(fd); free(buf); die("read %s: %s", path, strerror(errno)); }
        if (r == 0) break;
        done += (size_t)r;
    }
    close(fd);
    buf[done] = 0;

    Script *s = xcalloc(1, sizeof(Script));
    s->path = xstrdup(path);
    s->basedir = dirname_of(path);
    s->is_default = is_default;

    Toks tk = {0};
    tokenize(buf, done, &tk);
    P p = { .l = l, .s = s, .tk = &tk, .pos = 0, .where = path };
    parse_top(&p, s);

    if (s->entry && !l->opt.entry) l->opt.entry = xstrdup(s->entry);
    if (s->output && strcmp(l->opt.output, "a.out") == 0) l->opt.output = xstrdup(s->output);
    for (size_t i = 0; i < tk.n; i++) free(tk.t[i]);
    free(tk.t);
    free(buf);
    return s;
}

int script_has_sections(Script *s) { return s && s->has_sections; }
size_t script_ninputs(Script *s) { return s ? s->ninputs : 0; }
ScriptInput *script_input(Script *s, size_t idx) { return &s->inputs[idx]; }
const char *script_input_dir(Script *s) { return s ? s->basedir : "."; }
const char *script_path(Script *s) { return s ? s->path : ""; }

/* ---------- script symbol value cache ---------- */

static int script_val_get(Script *s, const char *name, uint64_t *out) {
    for (size_t i = 0; i < s->nvals; i++) {
        if (strcmp(s->val_names[i], name) == 0 && s->val_vals[i] != UINT64_MAX) {
            *out = s->val_vals[i];
            return 1;
        }
    }
    return 0;
}

static void script_val_set(Script *s, const char *name, uint64_t v) {
    for (size_t i = 0; i < s->nvals; i++) {
        if (strcmp(s->val_names[i], name) == 0) {
            s->val_vals[i] = v;
            return;
        }
    }
    if (s->nvals == s->capvals) {
        s->capvals = s->capvals ? s->capvals * 2 : 16;
        s->val_names = xrealloc(s->val_names, s->capvals * sizeof(char *));
        s->val_vals = xrealloc(s->val_vals, s->capvals * sizeof(uint64_t));
    }
    s->val_names[s->nvals] = xstrdup(name);
    s->val_vals[s->nvals] = v;
    s->nvals++;
}

typedef struct {
    Link *l;
    Script *s;
    uint64_t dot;
} Eval;

static ScriptRegion *find_region(Script *s, const char *name) {
    for (size_t i = 0; i < s->nregions; i++) {
        if (strcmp(s->regions[i].name, name) == 0) return &s->regions[i];
    }
    return NULL;
}

static uint64_t symbol_value(Link *l, Symbol *s) {
    if (!s) return 0;
    if (s->abs_sec == SHN_ABS) return s->value;
    if (s->isec && s->isec->outsec >= 0) {
        OutSection *o = &l->os[s->isec->outsec];
        return o->vaddr + s->isec->out_off + s->value;
    }
    if (s->state == 3 || s->state == 4)
        return l->os[OS_BSS].vaddr + s->common_off;
    return s->final_addr ? s->final_addr : s->value;
}

static uint64_t eval_expr(Eval *e, Expr *x) {
    if (!x) return 0;
    switch (x->kind) {
    case EX_NUM: return x->num;
    case EX_DOT: return e->dot;
    case EX_SYM: {
        uint64_t v;
        if (script_val_get(e->s, x->name, &v)) return v;
        Symbol *sym = sym_find(x->name);
        if (sym) return symbol_value(e->l, sym);
        return 0;
    }
    case EX_ADDR: {
        int id = outsec_id_by_name(e->l, x->name);
        if (id >= 0) return e->l->os[id].vaddr;
        return 0;
    }
    case EX_SIZEOF: {
        int id = outsec_id_by_name(e->l, x->name);
        if (id >= 0) return e->l->os[id].size;
        return 0;
    }
    case EX_ORIGIN: {
        ScriptRegion *r = find_region(e->s, x->name);
        return r ? r->origin_val : 0;
    }
    case EX_LENGTH: {
        ScriptRegion *r = find_region(e->s, x->name);
        return r ? r->length_val : 0;
    }
    case EX_ALIGN: {
        uint64_t a = eval_expr(e, x->a);
        if (a <= 1) return e->dot;
        return ALIGN_UP(e->dot, a);
    }
    case EX_UNARY: {
        uint64_t v = eval_expr(e, x->a);
        switch (x->op) {
        case '-': return (uint64_t)(-(int64_t)v);
        case '~': return ~v;
        case '!': return !v;
        default: return v;
        }
    }
    case EX_BIN: {
        uint64_t a = eval_expr(e, x->a);
        uint64_t b = eval_expr(e, x->b);
        switch (x->op) {
        case '+': return a + b;
        case '-': return a - b;
        case '*': return a * b;
        case '/': return b ? a / b : 0;
        case '%': return b ? a % b : 0;
        case '&': return a & b;
        case '|': return a | b;
        case '^': return a ^ b;
        case 'l': return a << b;
        case 'r': return a >> b;
        case '<': return a < b;
        case '>': return a > b;
        case 'L': return a <= b;
        case 'G': return a >= b;
        case 'E': return a == b;
        case 'N': return a != b;
        default: return 0;
        }
    }
    default:
        return 0;
    }
}

/* ---------- input section assignment ---------- */

static int glob_match(const char *pat, const char *str) {
    const char *p = pat, *s = str;
    const char *star = NULL, *ss = NULL;
    while (*s) {
        if (*p == '*') {
            star = p++;
            ss = s;
        } else if (*p == '?' || *p == *s) {
            p++;
            s++;
        } else if (star) {
            p = star + 1;
            s = ++ss;
        } else {
            return 0;
        }
    }
    while (*p == '*') p++;
    return *p == 0;
}

static int file_pat_matches(const char *pat, InputFile *f) {
    if (strcmp(pat, "*") == 0) return 1;
    const char *path = f->path ? f->path : "";
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    if (glob_match(pat, base)) return 1;
    if (glob_match(pat, path)) return 1;
    return 0;
}

static int section_matches(ScriptSection *sec, InputSection *is) {
    for (size_t i = 0; i < sec->nitems; i++) {
        SecItem *it = &sec->items[i];
        if (it->kind != 0) continue;
        if (!file_pat_matches(it->pat.file_pat, is->file)) continue;
        for (size_t j = 0; j < it->pat.nsec; j++) {
            if (glob_match(it->pat.sec_pats[j], is->name)) return 1;
        }
    }
    return 0;
}

void script_assign_inputs(Link *l, Script *s) {
    if (!s || !s->has_sections) return;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs) continue;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (is->discarded || is->outsec < 0) continue;
            for (size_t ei = 0; ei < s->nentries; ei++) {
                SecEntry *en = &s->entries[ei];
                if (en->kind != 0) continue;
                ScriptSection *sec = &en->sec;
                if (sec->outsec == -1) continue;
                if (!section_matches(sec, is)) continue;
                if (sec->outsec == -2) {
                    is->discarded = 1;
                    is->outsec = -1;
                } else {
                    is->outsec = sec->outsec;
                }
                break;
            }
        }
    }
}

/* ---------- script symbol pre-pass ---------- */

static void prepare_assign(Link *l, Assignment *a) {
    if (a->is_dot) return;
    Symbol *s = sym_find(a->name);
    if (a->provide) {
        if (!s || s->state != 0) {
            a->active = 0;
            return;
        }
    } else {
        s = sym_get(a->name);
    }
    if (!s) s = sym_get(a->name);
    s->state = 1;
    s->abs_sec = SHN_ABS;
    s->value = 0;
    s->file = NULL;
    s->isec = NULL;
    s->binding = STB_GLOBAL;
    s->type = STT_NOTYPE;
    if (a->hidden) s->visibility = STV_HIDDEN;
    a->active = 1;
}

void script_prepare_symbols(Link *l, Script *s) {
    if (!s) return;
    for (size_t i = 0; i < s->nassigns; i++) prepare_assign(l, &s->assigns[i]);
    for (size_t ei = 0; ei < s->nentries; ei++) {
        SecEntry *en = &s->entries[ei];
        if (en->kind == 1) {
            prepare_assign(l, &en->assign);
        } else {
            ScriptSection *sec = &en->sec;
            for (size_t i = 0; i < sec->nitems; i++) {
                if (sec->items[i].kind == 1) prepare_assign(l, &sec->items[i].assign);
            }
        }
    }
}

/* ---------- layout ---------- */

static int is_nobits_id(int id) {
    return id == OS_BSS || id == OS_TBSS;
}

static int section_class(OutSection *o) {
    /* scripted layouts merge read-only and executable sections into one
       load segment so arbitrary SECTIONS orderings stay mappable */
    return (o->flags & SHF_WRITE) ? 2 : 0;
}

static int outsec_index_for(Link *l, const char *name) {
    return outsec_id_by_name(l, name);
}

int script_layout(Link *l, Script *s) {
    if (!s || !s->has_sections) return 0;
    OutSection *os = l->os;

    if (l->ngot) { os[OS_GOT].size = l->ngot * 8; os[OS_GOT].present = 1; }
    for (int id = 0; id < OS_COUNT; id++) {
        if (os[id].size > 0 || os[id].nins > 0 || os[id].gen.len > 0) os[id].present = 1;
    }
    if (l->has_dynamic && l->opt.dynamic_linker && !l->opt.shared) {
        Buf b = {0};
        buf_append_str(&b, l->opt.dynamic_linker);
        buf_append_u8(&b, 0);
        os[OS_INTERP].gen = b;
        os[OS_INTERP].size = b.len;
        os[OS_INTERP].present = 1;
    }

    if (l->opt.shared || l->opt.pie) l->output_type = ET_DYN;
    else l->output_type = ET_EXEC;
    l->base_addr = (l->output_type == ET_EXEC) ? 0x400000 : 0;

    int nph = 4;
    if (os[OS_INTERP].present) nph++;
    if (l->has_dynamic) nph++;
    if (os[OS_EH_FRAME_HDR].present) nph++;
    if (os[OS_TDATA].present || os[OS_TBSS].present) nph++;
    if (l->opt.relro) nph++;
    nph++;
    l->nphdr = nph;
    l->phdr_size = (uint64_t)sizeof(Elf64_Phdr);
    l->ehdr_size = sizeof(Elf64_Ehdr);
    uint64_t hdr_end = ALIGN_UP(l->ehdr_size + (uint64_t)l->nphdr * l->phdr_size, 8);

    uint64_t cursor = l->base_addr + hdr_end;
    int dot_explicit = 0;
    int seen_write = 0;
    Eval ev = { .l = l, .s = s, .dot = cursor };

    for (size_t i = 0; i < s->nregions; i++) {
        ScriptRegion *r = &s->regions[i];
        r->origin_val = eval_expr(&ev, r->origin);
        r->length_val = eval_expr(&ev, r->length);
        r->cur = r->origin_val;
        r->used = 0;
    }

    int placed[OS_COUNT];
    int scripted[OS_COUNT];
    memset(placed, 0, sizeof(placed));
    memset(scripted, 0, sizeof(scripted));
    for (size_t ei = 0; ei < s->nentries; ei++) {
        SecEntry *en = &s->entries[ei];
        if (en->kind == 0 && en->sec.outsec >= 0) scripted[en->sec.outsec] = 1;
    }

    /* generated sections not named by the script come first */
    static const int prelude_ro[] = {
        OS_INTERP, OS_NOTE_BUILDID, OS_NOTE_PROPERTY, OS_HASH, OS_GNU_HASH,
        OS_DYNSYM, OS_DYNSTR, OS_RELA_DYN, OS_RELA_PLT, OS_PLT,
        OS_EH_FRAME_HDR, OS_INIT, OS_FINI
    };
    static const int prelude_rw[] = { OS_DYNAMIC, OS_GOT, OS_GOT_PLT };
    for (size_t i = 0; i < ARRAY_SIZE(prelude_ro); i++) {
        int id = prelude_ro[i];
        OutSection *o = &os[id];
        if (!o->present || scripted[id] || placed[id]) continue;
        uint64_t align = o->align ? o->align : 1;
        if (align > PAGE_SIZE) align = PAGE_SIZE;
        cursor = ALIGN_UP(cursor, align);
        o->vaddr = cursor;
        cursor += o->size;
        placed[id] = 1;
    }

    for (size_t ei = 0; ei < s->nentries; ei++) {
        SecEntry *en = &s->entries[ei];
        if (en->kind == 1) {
            Assignment *a = &en->assign;
            if (a->is_dot) {
                ev.dot = cursor;
                uint64_t v = eval_expr(&ev, a->expr);
                cursor = v;
                dot_explicit = 1;
                ev.dot = cursor;
            } else {
                uint64_t v = eval_expr(&ev, a->expr);
                script_val_set(s, a->name, v);
            }
            continue;
        }
        ScriptSection *sec = &en->sec;
        int id = sec->outsec;
        if (id < 0) continue;
        if (placed[id]) continue;
        OutSection *o = &os[id];
        if (!o->present) {
            placed[id] = 1;
            continue;
        }
        uint64_t align = o->align ? o->align : 1;
        if (sec->align_expr) {
            ev.dot = cursor;
            uint64_t a = eval_expr(&ev, sec->align_expr);
            if (a > align) align = a;
        }
        if (align > PAGE_SIZE) align = PAGE_SIZE;
        if (align < 1) align = 1;
        int is_write = (o->flags & SHF_WRITE) != 0;
        if (is_write && !seen_write && !sec->addr && !sec->region)
            cursor = ALIGN_UP(cursor, PAGE_SIZE);
        if (is_write) seen_write = 1;
        uint64_t vaddr;
        if (sec->addr) {
            ev.dot = cursor;
            vaddr = eval_expr(&ev, sec->addr);
        } else if (sec->region) {
            ScriptRegion *r = find_region(s, sec->region);
            if (r) {
                uint64_t base = r->used ? r->cur : r->origin_val;
                if (dot_explicit && cursor >= r->origin_val) base = cursor;
                vaddr = ALIGN_UP(base, align);
                if (r->length_val && vaddr + o->size > r->origin_val + r->length_val)
                    die("linker script %s: section %s does not fit in region %s",
                        s->path, sec->name, r->name);
                r->cur = vaddr + o->size;
                r->used = 1;
            } else {
                warn("linker script %s: unknown region %s", s->path, sec->region);
                vaddr = ALIGN_UP(cursor, align);
            }
        } else {
            vaddr = ALIGN_UP(cursor, align);
        }
        o->vaddr = vaddr;
        if (vaddr + o->size > cursor || sec->addr || sec->region)
            cursor = vaddr + o->size;
        ev.dot = cursor;
        dot_explicit = 0;
        placed[id] = 1;
    }

    /* orphan read-only sections first */
    static const int orphan_ro[] = { OS_TEXT, OS_RODATA, OS_EH_FRAME, OS_DATA_REL_RO };
    static const int orphan_rw[] = {
        OS_PREINIT_ARRAY, OS_INIT_ARRAY, OS_FINI_ARRAY,
        OS_TDATA, OS_TBSS, OS_DATA, OS_BSS
    };
    for (size_t i = 0; i < ARRAY_SIZE(orphan_ro); i++) {
        int id = orphan_ro[i];
        OutSection *o = &os[id];
        if (!o->present || placed[id]) continue;
        uint64_t align = o->align ? o->align : 1;
        if (align > PAGE_SIZE) align = PAGE_SIZE;
        cursor = ALIGN_UP(cursor, align);
        o->vaddr = cursor;
        cursor += o->size;
        placed[id] = 1;
    }
    /* writable generated sections come after the script's sections */
    for (size_t i = 0; i < ARRAY_SIZE(prelude_rw); i++) {
        int id = prelude_rw[i];
        OutSection *o = &os[id];
        if (!o->present || scripted[id] || placed[id]) continue;
        uint64_t align = o->align ? o->align : 1;
        if (align > PAGE_SIZE) align = PAGE_SIZE;
        if (!seen_write) { cursor = ALIGN_UP(cursor, PAGE_SIZE); seen_write = 1; }
        cursor = ALIGN_UP(cursor, align);
        o->vaddr = cursor;
        cursor += o->size;
        placed[id] = 1;
    }
    for (size_t i = 0; i < ARRAY_SIZE(orphan_rw); i++) {
        int id = orphan_rw[i];
        OutSection *o = &os[id];
        if (!o->present || placed[id]) continue;
        uint64_t align = o->align ? o->align : 1;
        if (align > PAGE_SIZE) align = PAGE_SIZE;
        if (!seen_write) { cursor = ALIGN_UP(cursor, PAGE_SIZE); seen_write = 1; }
        cursor = ALIGN_UP(cursor, align);
        o->vaddr = cursor;
        cursor += o->size;
        placed[id] = 1;
    }

    /* file offsets mirror virtual addresses */
    uint64_t minv[3] = { UINT64_MAX, UINT64_MAX, UINT64_MAX };
    uint64_t max_file[3] = { 0, 0, 0 };
    uint64_t max_mem[3] = { 0, 0, 0 };
    int count[3] = { 0, 0, 0 };
    for (int id = 0; id < OS_COUNT; id++) {
        OutSection *o = &os[id];
        if (!o->present || !(o->flags & SHF_ALLOC)) continue;
        int c = section_class(o);
        if (o->vaddr < minv[c]) minv[c] = o->vaddr;
        uint64_t end = o->vaddr + o->size;
        if (end > max_mem[c]) max_mem[c] = end;
        if (!is_nobits_id(id) && end > max_file[c]) max_file[c] = end;
        count[c]++;
    }

    uint64_t hdr_vend = l->base_addr + hdr_end;
    int has_exec = 0;
    for (int id = 0; id < OS_COUNT; id++)
        if (os[id].present && (os[id].flags & SHF_ALLOC) && (os[id].flags & SHF_EXECINSTR))
            has_exec = 1;
    {
        uint64_t fmax = max_file[0] > hdr_vend ? max_file[0] : hdr_vend;
        l->seg_off[0] = 0;
        l->seg_vaddr[0] = l->base_addr;
        l->seg_filesz[0] = fmax - l->base_addr;
        l->seg_memsz[0] = (max_mem[0] > fmax ? max_mem[0] : fmax) - l->base_addr;
        l->seg_flags[0] = PF_R | (has_exec ? PF_X : 0);
        if (has_exec && l->opt.execute_only) l->seg_flags[0] = PF_X;
    }
    l->seg_vaddr[1] = l->base_addr;
    l->seg_off[1] = l->seg_filesz[1] = l->seg_memsz[1] = 0;
    l->seg_flags[1] = PF_R;
    if (count[2]) {
        uint64_t sv = ALIGN_DOWN(minv[2], PAGE_SIZE);
        if (sv < l->base_addr) sv = l->base_addr;
        l->seg_vaddr[2] = sv;
        l->seg_off[2] = sv - l->base_addr;
        uint64_t fend = max_file[2] > sv ? max_file[2] : sv;
        uint64_t mend = max_mem[2] > sv ? max_mem[2] : sv;
        l->seg_filesz[2] = fend - sv;
        l->seg_memsz[2] = mend - sv;
    } else {
        l->seg_vaddr[2] = l->base_addr;
        l->seg_off[2] = l->seg_filesz[2] = l->seg_memsz[2] = 0;
    }
    l->seg_flags[2] = PF_R | PF_W;
    l->nsegs = 3;

    uint64_t file_end = 0;
    for (int id = 0; id < OS_COUNT; id++) {
        OutSection *o = &os[id];
        if (!o->present || !(o->flags & SHF_ALLOC)) continue;
        o->offset = o->vaddr - l->base_addr;
        if (!is_nobits_id(id)) {
            uint64_t e = o->offset + o->size;
            if (e > file_end) file_end = e;
        }
    }
    file_end = ALIGN_UP(file_end, 8);

    os[OS_SHSTRTAB].present = 1;
    Buf shstr = {0};
    buf_append_u8(&shstr, 0);
    int shndx = 1;
    for (int id = 0; id < OS_COUNT; id++) {
        OutSection *o = &os[id];
        if (!o->present) continue;
        if (id == OS_COMMENT) continue;
        o->name_off = (uint32_t)shstr.len;
        buf_append_str(&shstr, o->name);
        buf_append_u8(&shstr, 0);
        o->shndx = shndx++;
    }
    os[OS_SHSTRTAB].gen = shstr;
    os[OS_SHSTRTAB].size = shstr.len;

    uint64_t noff = file_end;
    int nonalloc_ids[] = { OS_SYMTAB, OS_STRTAB, OS_SHSTRTAB };
    for (size_t i = 0; i < ARRAY_SIZE(nonalloc_ids); i++) {
        int id = nonalloc_ids[i];
        OutSection *o = &os[id];
        if (!o->present) continue;
        noff = ALIGN_UP(noff, o->align ? o->align : 1);
        o->offset = noff;
        o->vaddr = 0;
        noff += o->size;
    }
    l->shoff = ALIGN_UP(noff, 8);
    l->shnum = (uint64_t)shndx;
    l->file_size = l->shoff + l->shnum * sizeof(Elf64_Shdr);

    /* keep the cached value for finalize */
    script_val_set(s, "__tld_end", cursor);
    (void)outsec_index_for;
    return 1;
}

/* ---------- finalize symbol values ---------- */

static void finalize_assign(Link *l, Script *s, Assignment *a, Eval *ev) {
    if (a->is_dot) {
        ev->dot = eval_expr(ev, a->expr);
        return;
    }
    if (!a->active) return;
    uint64_t v = eval_expr(ev, a->expr);
    Symbol *sym = sym_find(a->name);
    if (!sym) return;
    sym->state = 1;
    sym->abs_sec = SHN_ABS;
    sym->value = v;
    sym->final_addr = v;
    sym->file = NULL;
    sym->isec = NULL;
    if (a->hidden) sym->visibility = STV_HIDDEN;
    script_val_set(s, a->name, v);
}

void script_finalize(Link *l, Script *s) {
    if (!s) return;
    uint64_t end = 0;
    if (!script_val_get(s, "__tld_end", &end)) end = 0;
    Eval ev = { .l = l, .s = s, .dot = end };

    /* assignments inside SECTIONS follow source order */
    for (size_t ei = 0; ei < s->nentries; ei++) {
        SecEntry *en = &s->entries[ei];
        if (en->kind == 1) {
            finalize_assign(l, s, &en->assign, &ev);
            continue;
        }
        ScriptSection *sec = &en->sec;
        int id = sec->outsec;
        if (id < 0) continue;
        OutSection *o = &l->os[id];
        int seen_pattern = 0;
        for (size_t i = 0; i < sec->nitems; i++) {
            SecItem *it = &sec->items[i];
            if (it->kind == 0) {
                seen_pattern = 1;
                continue;
            }
            ev.dot = o->vaddr + (seen_pattern ? o->size : 0);
            finalize_assign(l, s, &it->assign, &ev);
        }
    }
    /* top-level assignments outside SECTIONS */
    for (size_t i = 0; i < s->nassigns; i++) {
        finalize_assign(l, s, &s->assigns[i], &ev);
    }
}
