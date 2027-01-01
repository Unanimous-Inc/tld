#include "tld.h"
#include <fnmatch.h>

typedef struct {
    char *s;
    int punct;
} VTok;

struct VersionNode {
    char *name;
    int index;
    char *parent_name;
    VersionNode *parent;
    char **global_pats;
    size_t nglobal;
    size_t cglobal;
    char **local_pats;
    size_t nlocal;
    size_t clocal;
    uint32_t name_off;
    VersionNode *next;
};

static int is_punct(char c) {
    return c == '{' || c == '}' || c == ';' || c == ':' || c == ',';
}

static void vtok_add(VTok **toks, size_t *n, size_t *cap, char *s, int punct) {
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 64;
        *toks = xrealloc(*toks, *cap * sizeof(VTok));
    }
    (*toks)[*n].s = s;
    (*toks)[*n].punct = punct;
    (*n)++;
}

static void version_lex(const char *path, const char *src, size_t len,
                        VTok **out, size_t *outn) {
    VTok *toks = NULL;
    size_t n = 0, cap = 0;
    size_t i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)src[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v') {
            i++;
            continue;
        }
        if (c == '#') {
            while (i < len && src[i] != '\n') i++;
            continue;
        }
        if (c == '/' && i + 1 < len && src[i + 1] == '/') {
            while (i < len && src[i] != '\n') i++;
            continue;
        }
        if (c == '/' && i + 1 < len && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(src[i] == '*' && src[i + 1] == '/')) i++;
            if (i + 1 >= len) die("%s: unterminated comment in version script", path);
            i += 2;
            continue;
        }
        if (is_punct((char)c)) {
            char *s = xstrndup(src + i, 1);
            vtok_add(&toks, &n, &cap, s, 1);
            i++;
            continue;
        }
        if (c == '"' || c == '\'') {
            char quote = (char)c;
            i++;
            size_t start = i;
            while (i < len && src[i] != quote) {
                if (src[i] == '\\' && i + 1 < len) i++;
                i++;
            }
            if (i >= len) die("%s: unterminated string in version script", path);
            char *s = xstrndup(src + start, i - start);
            vtok_add(&toks, &n, &cap, s, 0);
            i++;
            continue;
        }
        size_t start = i;
        while (i < len) {
            char ch = src[i];
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' ||
                ch == '\f' || ch == '\v' || is_punct(ch)) break;
            if (ch == '#' || (ch == '/' && i + 1 < len &&
                              (src[i + 1] == '/' || src[i + 1] == '*'))) break;
            i++;
        }
        vtok_add(&toks, &n, &cap, xstrndup(src + start, i - start), 0);
    }
    *out = toks;
    *outn = n;
}

static void vtok_free(VTok *toks, size_t n) {
    for (size_t i = 0; i < n; i++) free(toks[i].s);
    free(toks);
}

static VersionNode *vnode_new(void) {
    VersionNode *v = xcalloc(1, sizeof(VersionNode));
    return v;
}

static void vnode_add_pat(VersionNode *v, int is_global, const char *pat) {
    char ***arr = is_global ? &v->global_pats : &v->local_pats;
    size_t *n = is_global ? &v->nglobal : &v->nlocal;
    size_t *cap = is_global ? &v->cglobal : &v->clocal;
    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        *arr = xrealloc(*arr, *cap * sizeof(char *));
    }
    (*arr)[(*n)++] = xstrdup(pat);
}

static int tok_is(VTok *toks, size_t n, size_t i, const char *s) {
    return i < n && !toks[i].punct && strcmp(toks[i].s, s) == 0;
}

static int tok_punct(VTok *toks, size_t n, size_t i, const char *s) {
    return i < n && toks[i].punct && strcmp(toks[i].s, s) == 0;
}

static void skip_braced(VTok *toks, size_t n, size_t *pos) {
    if (!tok_punct(toks, n, *pos, "{")) return;
    int depth = 0;
    while (*pos < n) {
        if (tok_punct(toks, n, *pos, "{")) depth++;
        else if (tok_punct(toks, n, *pos, "}")) {
            depth--;
            (*pos)++;
            if (depth == 0) return;
            continue;
        }
        (*pos)++;
    }
}

static void parse_version_body(VTok *toks, size_t n, size_t *pos, VersionNode *node,
                               const char *path) {
    int is_global = 1;
    while (*pos < n) {
        if (tok_punct(toks, n, *pos, "}")) {
            (*pos)++;
            return;
        }
        if (tok_punct(toks, n, *pos, "{")) {
            skip_braced(toks, n, pos);
            continue;
        }
        if (tok_punct(toks, n, *pos, ";") || tok_punct(toks, n, *pos, ":")) {
            (*pos)++;
            continue;
        }
        if (tok_is(toks, n, *pos, "global") && tok_punct(toks, n, *pos + 1, ":")) {
            is_global = 1;
            *pos += 2;
            continue;
        }
        if (tok_is(toks, n, *pos, "local") && tok_punct(toks, n, *pos + 1, ":")) {
            is_global = 0;
            *pos += 2;
            continue;
        }
        if (tok_is(toks, n, *pos, "extern")) {
            *pos += 1;
            if (*pos < n && !toks[*pos].punct) *pos += 1; /* language string */
            if (tok_punct(toks, n, *pos, "{")) skip_braced(toks, n, pos);
            continue;
        }
        if (toks[*pos].punct) {
            (*pos)++;
            continue;
        }
        vnode_add_pat(node, is_global, toks[*pos].s);
        (*pos)++;
    }
    die("%s: unterminated version node in version script", path);
}

void version_parse_script(Link *l, const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) die("cannot open %s: %s", path, strerror(errno));
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); die("cannot stat %s: %s", path, strerror(errno)); }
    size_t len = (size_t)st.st_size;
    char *src = xmalloc(len + 1);
    size_t done = 0;
    while (done < len) {
        ssize_t r = read(fd, src + done, len - done);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            die("cannot read %s: %s", path, strerror(errno));
        }
        if (r == 0) break;
        done += (size_t)r;
    }
    close(fd);
    src[done] = 0;

    VTok *toks = NULL;
    size_t ntoks = 0;
    version_lex(path, src, done, &toks, &ntoks);
    free(src);

    VersionNode head = {0};
    VersionNode *tail = &head;
    size_t pos = 0;
    while (pos < ntoks) {
        if (tok_punct(toks, ntoks, pos, "{")) {
            pos++;
            VersionNode *node = vnode_new();
            parse_version_body(toks, ntoks, &pos, node, path);
            tail->next = node;
            tail = node;
            while (tok_punct(toks, ntoks, pos, ";")) pos++;
            continue;
        }
        if (tok_is(toks, ntoks, pos, "extern")) {
            pos++;
            if (pos < ntoks && !toks[pos].punct) pos++;
            if (tok_punct(toks, ntoks, pos, "{")) skip_braced(toks, ntoks, &pos);
            continue;
        }
        if (tok_punct(toks, ntoks, pos, ";")) {
            pos++;
            continue;
        }
        if (toks[pos].punct) {
            die("%s: unexpected '%s' in version script", path, toks[pos].s);
        }
        char *name = toks[pos].s;
        pos++;
        if (!tok_punct(toks, ntoks, pos, "{"))
            die("%s: expected '{' after version name '%s'", path, name);
        pos++;
        VersionNode *node = vnode_new();
        node->name = xstrdup(name);
        parse_version_body(toks, ntoks, &pos, node, path);
        if (pos < ntoks && !toks[pos].punct && !tok_is(toks, ntoks, pos, "extern")) {
            node->parent_name = xstrdup(toks[pos].s);
            pos++;
        }
        while (tok_punct(toks, ntoks, pos, ";")) pos++;
        tail->next = node;
        tail = node;
    }
    vtok_free(toks, ntoks);

    l->ver_nodes = head.next;
    int idx = 2;
    for (VersionNode *v = l->ver_nodes; v; v = v->next) {
        if (!v->name) { v->index = 0; continue; }
        v->index = idx++;
        l->nver_nodes++;
    }
    for (VersionNode *v = l->ver_nodes; v; v = v->next) {
        if (!v->parent_name) continue;
        VersionNode *p = NULL;
        for (VersionNode *q = l->ver_nodes; q; q = q->next) {
            if (q->name && strcmp(q->name, v->parent_name) == 0) { p = q; break; }
        }
        if (!p) die("%s: version node '%s' has unknown parent '%s'",
                    path, v->name ? v->name : "?", v->parent_name);
        v->parent = p;
    }
    if (l->nver_nodes) {
        l->verdef_count = 1 + l->nver_nodes;
        if (l->opt.soname) {
            l->ver_base_name = xstrdup(l->opt.soname);
        } else {
            const char *slash = strrchr(l->opt.output, '/');
            l->ver_base_name = xstrdup(slash ? slash + 1 : l->opt.output);
        }
    }
    l->ver_parsed = 1;
}

static uint32_t ver_elf_hash(const char *s) {
    uint32_t h = 0, g;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h = (h << 4) + *p;
        g = h & 0xf0000000u;
        if (g) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

static VersionNode *find_ver_node(Link *l, const char *name, size_t len) {
    for (VersionNode *v = l->ver_nodes; v; v = v->next) {
        if (v->name && strlen(v->name) == len && memcmp(v->name, name, len) == 0)
            return v;
    }
    return NULL;
}

static int star_glob_match(const char *pat, const char *name) {
    size_t nlen = strlen(name);
    const char *p = pat, *n = name;
    if (*p != '*') {
        while (*p && *p != '*') {
            if (nlen == 0 || *n != *p) return 0;
            p++;
            n++;
            nlen--;
        }
        if (!*p) return nlen == 0;
    }
    while (*p) {
        while (*p == '*') p++;
        if (!*p) return 1;
        const char *seg = p;
        while (*p && *p != '*') p++;
        size_t slen = (size_t)(p - seg);
        if (!*p)
            return nlen >= slen && memcmp(n + nlen - slen, seg, slen) == 0;
        const char *hit = memmem(n, nlen, seg, slen);
        if (!hit) return 0;
        size_t off = (size_t)(hit - n) + slen;
        n += off;
        nlen -= off;
    }
    return 1;
}

static int pat_matches(const char *pat, const char *name) {
    for (const char *p = pat; *p; p++)
        if (*p == '?' || *p == '[' || *p == ']' || *p == '\\')
            return fnmatch(pat, name, 0) == 0;
    return star_glob_match(pat, name);
}

/* Split a .symver name into base and version; returns 1 when name has '@'. */
static int split_symver(const char *name, const char **base, size_t *base_len,
                        const char **ver, size_t *ver_len, int *hidden) {
    const char *at = strchr(name, '@');
    if (!at) return 0;
    *base = name;
    *base_len = (size_t)(at - name);
    if (at[1] == '@') {
        *hidden = 0;
        *ver = at + 2;
    } else {
        *hidden = 1;
        *ver = at + 1;
    }
    *ver_len = strlen(*ver);
    return 1;
}

static int symbol_defined_with_base(Link *l, const char *name) {
    Symbol *s = sym_find(name);
    if (s && (s->state == 1 || s->state == 3 || s->state == 4)) return 1;
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *p = l->sym_all[si];
        if (p->state != 1 && p->state != 3 && p->state != 4) continue;
        const char *base;
        size_t blen, vlen;
        const char *ver;
        int hidden;
        if (!split_symver(p->name, &base, &blen, &ver, &vlen, &hidden)) continue;
        if (blen == strlen(name) && memcmp(base, name, blen) == 0) return 1;
    }
    return 0;
}

static int has_wildcard(const char *pat) {
    return strpbrk(pat, "*?[") != NULL;
}

enum { WP_GLOB, WP_PREFIX, WP_ANY };
typedef struct {
    const char *pat;
    VersionNode *node;
    uint32_t order;
    uint32_t len;
    unsigned char kind;
    unsigned char fast;           /* literal segments are a necessary condition */
    unsigned char exact_contains; /* `*seg*`: segment presence is the match */
    uint64_t segmask;
} WildPat;

/* A wildcard pattern made only of literal characters and `*` matches a name
   only when every literal segment occurs in it. The matcher scans each name
   once through an Aho-Corasick DFA over the distinct segments and hands the
   resulting bitmask to wild_match_node, which then rejects almost every
   pattern without a per-pattern substring search. */
typedef struct {
    int32_t *go;      /* nstates * 256 DFA transitions */
    uint64_t *out;    /* bitmask of segments ending in each state */
    int nstates;
    int built;
} WildAc;

static void wild_ac_reset(WildAc *ac) {
    free(ac->go);
    free(ac->out);
    memset(ac, 0, sizeof(*ac));
}

static int wild_split_segments(const char *pat, const char **segs, uint32_t *lens,
                               int max) {
    int n = 0;
    const char *p = pat;
    while (*p) {
        if (*p == '?' || *p == '[' || *p == ']' || *p == '\\') return -1;
        if (*p == '*') { p++; continue; }
        const char *q = p;
        while (*q && *q != '*') {
            if (*q == '?' || *q == '[' || *q == ']' || *q == '\\') return -1;
            q++;
        }
        if (n >= max) return -1;
        segs[n] = p;
        lens[n] = (uint32_t)(q - p);
        n++;
        p = q;
    }
    return n;
}

static int wild_seg_id(const char **segs, uint32_t *lens, int *nsegs,
                       const char *s, uint32_t len) {
    for (int i = 0; i < *nsegs; i++)
        if (lens[i] == len && memcmp(segs[i], s, len) == 0) return i;
    if (*nsegs >= 64) return -1;
    segs[*nsegs] = s;
    lens[*nsegs] = len;
    return (*nsegs)++;
}

static void wild_ac_build(WildPat *lists[2], size_t counts[2], WildAc *ac) {
    memset(ac, 0, sizeof(*ac));
    const char *segs[64];
    uint32_t lens[64];
    int nsegs = 0;
    size_t total_chars = 0;
    int any = 0;
    for (int li = 0; li < 2; li++)
        for (size_t i = 0; i < counts[li]; i++) lists[li][i].fast = 0;
    for (int li = 0; li < 2; li++) {
        for (size_t i = 0; i < counts[li]; i++) {
            WildPat *w = &lists[li][i];
            if (w->kind != WP_GLOB) continue;
            const char *ss[64];
            uint32_t sl[64];
            int k = wild_split_segments(w->pat, ss, sl, 64);
            if (k <= 0) continue;
            uint64_t mask = 0;
            int ok = 1;
            for (int j = 0; j < k; j++) {
                int id = wild_seg_id(segs, lens, &nsegs, ss[j], sl[j]);
                if (id < 0) { ok = 0; break; }
                mask |= 1ULL << id;
            }
            if (!ok) continue;
            w->segmask = mask;
            size_t plen = strlen(w->pat);
            w->exact_contains = (k == 1 && w->pat[0] == '*' && plen > 0 &&
                                 w->pat[plen - 1] == '*');
            w->fast = 1;
            any = 1;
        }
    }
    for (int i = 0; i < nsegs; i++) total_chars += lens[i];
    if (!any || total_chars > 8192) {
        if (any) {
            for (int li = 0; li < 2; li++)
                for (size_t i = 0; i < counts[li]; i++) lists[li][i].fast = 0;
        }
        return;
    }
    size_t cap = total_chars + 1;
    int32_t *go = xmalloc(cap * 256 * sizeof(int32_t));
    uint64_t *out = xcalloc(cap, sizeof(uint64_t));
    int *fail = xmalloc(cap * sizeof(int));
    int *queue = xmalloc(cap * sizeof(int));
    int nstates = 1;
    for (int c = 0; c < 256; c++) go[c] = -1;
    for (int i = 0; i < nsegs; i++) {
        int st = 0;
        for (uint32_t j = 0; j < lens[i]; j++) {
            unsigned c = (unsigned char)segs[i][j];
            int32_t nx = go[(size_t)st * 256 + c];
            if (nx < 0) {
                nx = nstates++;
                go[(size_t)st * 256 + c] = nx;
                for (int k = 0; k < 256; k++) go[(size_t)nx * 256 + k] = -1;
                out[nx] = 0;
            }
            st = nx;
        }
        out[st] |= 1ULL << i;
    }
    int head = 0, tail = 0;
    fail[0] = 0;
    for (int c = 0; c < 256; c++) {
        int32_t nx = go[c];
        if (nx >= 0) {
            fail[nx] = 0;
            queue[tail++] = nx;
        } else {
            go[c] = 0;
        }
    }
    while (head < tail) {
        int v = queue[head++];
        out[v] |= out[fail[v]];
        for (int c = 0; c < 256; c++) {
            int32_t u = go[(size_t)v * 256 + c];
            if (u >= 0) {
                fail[u] = go[(size_t)fail[v] * 256 + c];
                queue[tail++] = u;
            } else {
                go[(size_t)v * 256 + c] = go[(size_t)fail[v] * 256 + c];
            }
        }
    }
    free(fail);
    free(queue);
    ac->go = go;
    ac->out = out;
    ac->nstates = nstates;
    ac->built = 1;
}

static inline uint64_t wild_ac_scan(const WildAc *ac, const char *name, uint32_t len) {
    int st = 0;
    uint64_t m = 0;
    for (uint32_t i = 0; i < len; i++) {
        st = ac->go[(size_t)st * 256 + (unsigned char)name[i]];
        m |= ac->out[st];
    }
    return m;
}

static WildPat wild_pat(const char *pat, VersionNode *node, uint32_t order) {
    const char *p = pat;
    while (*p && *p != '*' && *p != '?' && *p != '[' && *p != '\\') p++;
    WildPat w = { pat, node, order, 0, WP_GLOB, 0, 0, 0 };
    if (*p == '*' && p[1] == '\0') {
        if (p == pat) {
            w.kind = WP_ANY;
        } else {
            w.kind = WP_PREFIX;
            w.len = (uint32_t)(p - pat);
        }
    }
    return w;
}

typedef struct {
    const char *pat;
    VersionNode *node;
    uint32_t len;
    uint32_t order;
} ExactEnt;

typedef struct {
    ExactEnt *slots;
    size_t cap;
    size_t count;
} ExactMap;

typedef struct {
    ExactMap global;
    ExactMap local;
    WildPat *gwild;
    size_t ngwild;
    WildPat *lwild;
    size_t nlwild;
    int gallfast;
    WildAc ac;
} VerMatcher;

static int pat_is_exact(const char *pat) {
    return strpbrk(pat, "*?[\\") == NULL;
}

static void exact_map_init(ExactMap *m, size_t npats) {
    size_t cap = 8;
    while (cap < npats * 2 + 1) cap <<= 1;
    m->cap = cap;
    m->slots = xcalloc(cap, sizeof(ExactEnt));
}

static void exact_map_add(ExactMap *m, const char *pat, VersionNode *node,
                          uint32_t order) {
    uint32_t len = (uint32_t)strlen(pat);
    size_t i = hash_bytes(pat, len) & (m->cap - 1);
    while (m->slots[i].pat) {
        if (m->slots[i].len == len && memcmp(m->slots[i].pat, pat, len) == 0) {
            if (order < m->slots[i].order) {
                m->slots[i].order = order;
                m->slots[i].node = node;
            }
            return;
        }
        i = (i + 1) & (m->cap - 1);
    }
    m->slots[i] = (ExactEnt){ .pat = pat, .node = node, .len = len, .order = order };
    m->count++;
}

static ExactEnt *exact_map_find(ExactMap *m, const char *name, uint32_t len) {
    if (!m->cap || !m->count) return NULL;
    if (m->cap <= 32) {
        for (size_t i = 0; i < m->cap; i++) {
            ExactEnt *e = &m->slots[i];
            if (e->pat && e->len == len && memcmp(e->pat, name, len) == 0) return e;
        }
        return NULL;
    }
    size_t i = hash_bytes(name, len) & (m->cap - 1);
    for (size_t probes = 0; probes < m->cap; probes++) {
        ExactEnt *e = &m->slots[i];
        if (!e->pat) return NULL;
        if (e->len == len && memcmp(e->pat, name, len) == 0) return e;
        i = (i + 1) & (m->cap - 1);
    }
    return NULL;
}

static int wild_pat_matches(const WildPat *w, const char *name) {
    switch (w->kind) {
    case WP_ANY: return 1;
    case WP_PREFIX: return strncmp(w->pat, name, w->len) == 0;
    default: return pat_matches(w->pat, name);
    }
}

static VersionNode *wild_match_node(const WildPat *w, size_t n, const char *name,
                                    uint32_t limit, uint64_t seen) {
    for (size_t i = 0; i < n && w[i].order < limit; i++) {
        if (w[i].fast) {
            if ((seen & w[i].segmask) != w[i].segmask) continue;
            if (w[i].exact_contains) return w[i].node;
        }
        if (wild_pat_matches(&w[i], name)) return w[i].node;
    }
    return NULL;
}

#define WILD_CACHE_SIZE 2048

typedef struct {
    uint64_t gen;
    uint64_t mask[WILD_CACHE_SIZE];
    int32_t idx[WILD_CACHE_SIZE];
} WildCache;

static __thread WildCache wc_cache;
static uint64_t wc_generation;

static WildCache *wild_cache(void) {
    if (wc_cache.gen != wc_generation) {
        wc_cache.gen = wc_generation;
        memset(wc_cache.idx, 0xff, sizeof(wc_cache.idx));
    }
    return &wc_cache;
}

static VersionNode *wild_match_global_cached(VerMatcher *vm, const char *name,
                                             uint64_t seen) {
    WildCache *wc = wild_cache();
    size_t h = (size_t)((seen * 0x9E3779B97F4A7C15ULL) >> 53);
    if (wc->idx[h] >= 0 && wc->mask[h] == seen) {
        size_t i = (size_t)wc->idx[h];
        for (; i < vm->ngwild; i++) {
            WildPat *w = &vm->gwild[i];
            if (w->fast) {
                if ((seen & w->segmask) != w->segmask) continue;
                if (w->exact_contains) return w->node;
            }
            if (wild_pat_matches(w, name)) return w->node;
        }
        return NULL;
    }
    size_t first = vm->ngwild;
    VersionNode *res = NULL;
    for (size_t i = 0; i < vm->ngwild; i++) {
        WildPat *w = &vm->gwild[i];
        if (w->fast) {
            if ((seen & w->segmask) != w->segmask) continue;
            if (first == vm->ngwild) first = i;
            if (w->exact_contains) { res = w->node; break; }
        } else if (first == vm->ngwild) {
            first = i;
        }
        if (wild_pat_matches(w, name)) { res = w->node; break; }
    }
    wc->mask[h] = seen;
    wc->idx[h] = (int32_t)first;
    return res;
}

static void ver_matcher_build(VerMatcher *vm, Link *l) {
    memset(vm, 0, sizeof(*vm));
    size_t ng = 0, nl = 0;
    for (VersionNode *v = l->ver_nodes; v; v = v->next) {
        ng += v->nglobal;
        nl += v->nlocal;
    }
    if (ng) exact_map_init(&vm->global, ng);
    if (nl) exact_map_init(&vm->local, nl);
    if (ng) vm->gwild = xcalloc(ng, sizeof(WildPat));
    if (nl) vm->lwild = xcalloc(nl, sizeof(WildPat));
    uint32_t gorder = 0, lorder = 0;
    for (VersionNode *v = l->ver_nodes; v; v = v->next) {
        for (size_t i = 0; i < v->nglobal; i++) {
            const char *pat = v->global_pats[i];
            if (pat_is_exact(pat)) exact_map_add(&vm->global, pat, v, gorder);
            else vm->gwild[vm->ngwild++] = wild_pat(pat, v, gorder);
            gorder++;
        }
        for (size_t i = 0; i < v->nlocal; i++) {
            const char *pat = v->local_pats[i];
            if (pat_is_exact(pat)) exact_map_add(&vm->local, pat, v, lorder);
            else vm->lwild[vm->nlwild++] = wild_pat(pat, v, lorder);
            lorder++;
        }
    }
    WildPat *lists[2] = { vm->gwild, vm->lwild };
    size_t counts[2] = { vm->ngwild, vm->nlwild };
    wild_ac_build(lists, counts, &vm->ac);
    vm->gallfast = 1;
    for (size_t i = 0; i < vm->ngwild; i++)
        if (!vm->gwild[i].fast) { vm->gallfast = 0; break; }
}

typedef struct {
    Link *l;
    VerMatcher *vm;
    uint8_t *flags;
} VerArg;

static void ver_task(void *arg, size_t si) {
    VerArg *va = arg;
    Link *l = va->l;
    VerMatcher *vm = va->vm;
    Symbol *s = l->sym_all[si];
    if (si + 8 < l->nsym_all)
        __builtin_prefetch(l->sym_all[si + 8], 0, 1);
    if (si + 4 < l->nsym_all)
        __builtin_prefetch(l->sym_all[si + 4]->name, 0, 1);
    if (s->state != 1 && s->state != 3 && s->state != 4) return;
    const char *at = memchr(s->name, '@', s->name_len);
    if (at) {
        const char *base = s->name;
        size_t blen = (size_t)(at - s->name);
        int hidden = at[1] == '@' ? 0 : 1;
        const char *ver = at + (at[1] == '@' ? 2 : 1);
        size_t vlen = (size_t)(s->name_len - (size_t)(ver - s->name));
        VersionNode *node = find_ver_node(l, ver, vlen);
        if (!node || node->index <= 0) {
            if (l->ver_nodes) {
                va->flags[si] = 2;
                return;
            }
            sym_ver_get(s)->base = xstrndup(base, blen);
            s->ver_idx = 0;
            s->ver_hidden = hidden;
            s->ver_local = 0;
            return;
        }
        sym_ver_get(s)->base = xstrndup(base, blen);
        s->ver_idx = node->index;
        s->ver_hidden = hidden;
        s->ver_local = 0;
        return;
    }
    uint64_t seen = vm->ac.built ? wild_ac_scan(&vm->ac, s->name, s->name_len) : 0;
    ExactEnt *ge = exact_map_find(&vm->global, s->name, s->name_len);
    ExactEnt *le = exact_map_find(&vm->local, s->name, s->name_len);
    VersionNode *matched = NULL;
    if (ge) matched = wild_match_node(vm->gwild, vm->ngwild, s->name, ge->order, seen);
    if (!matched && ge) matched = ge->node;
    if (!matched && !le && !(vm->gallfast && seen == 0)) {
        if (vm->gallfast)
            matched = wild_match_global_cached(vm, s->name, seen);
        else
            matched = wild_match_node(vm->gwild, vm->ngwild, s->name, UINT32_MAX, seen);
    }
    if (matched) {
        s->ver_idx = matched->index;
        s->ver_hidden = 0;
        if (s->state == 1 && !s->is_abs &&
            s->visibility != STV_HIDDEN &&
            (s->binding == STB_GLOBAL || s->binding == STB_WEAK) &&
            !sym_lib_excluded(l, s))
            va->flags[si] = 1;
        return;
    }
    if (le || wild_match_node(vm->lwild, vm->nlwild, s->name,
                              le ? le->order : UINT32_MAX, seen))
        s->ver_local = 1;
}

void version_apply(Link *l) {
    wc_generation++;
    VerMatcher vm;
    ver_matcher_build(&vm, l);
    if (l->nsym_all) {
        uint8_t *flags = xcalloc(l->nsym_all, 1);
        VerArg va = { .l = l, .vm = &vm, .flags = flags };
        pool_parallel(ver_task, &va, l->nsym_all);
        for (size_t si = 0; si < l->nsym_all; si++) {
            uint8_t f = flags[si];
            if (!f) continue;
            Symbol *s = l->sym_all[si];
            if (f & 2) die("version node not found for symbol '%s'", s->name);
            if (f & 1) {
                sym_ensure_dynsym(l, s);
                s->is_exported = 1;
            }
        }
        free(flags);
    }
    free(vm.global.slots);
    free(vm.local.slots);
    free(vm.gwild);
    free(vm.lwild);
    wild_ac_reset(&vm.ac);
    if (!l->opt.undefined_version) {
        for (VersionNode *v = l->ver_nodes; v; v = v->next) {
            if (!v->name) continue;
            for (int which = 0; which < 2; which++) {
                char **pats = which ? v->local_pats : v->global_pats;
                size_t n = which ? v->nlocal : v->nglobal;
                for (size_t i = 0; i < n; i++) {
                    if (has_wildcard(pats[i])) continue;
                    if (!symbol_defined_with_base(l, pats[i]))
                        die("%s: undefined version: %s", pats[i], v->name);
                }
            }
        }
    }
}

const char *sym_dyn_name(const Symbol *s) {
    return s->ver && s->ver->base ? s->ver->base : s->name;
}

static int dso_has_verdef_name(InputFile *dso, const char *want, uint32_t *hash) {
    if (!dso->verdef || !dso->dynstr) return 0;
    const uint8_t *base = dso->verdef;
    size_t off = 0;
    while (off + sizeof(Elf64_Verdef) <= dso->verdef_size) {
        const Elf64_Verdef *vd = (const Elf64_Verdef *)(base + off);
        if (vd->vd_version != 1) return 0;
        if ((vd->vd_ndx & 0x7fff) >= 2 && vd->vd_cnt &&
            vd->vd_aux <= dso->verdef_size - off) {
            size_t aoff = off + vd->vd_aux;
            if (aoff + sizeof(Elf64_Verdaux) <= dso->verdef_size) {
                const Elf64_Verdaux *aux = (const Elf64_Verdaux *)(base + aoff);
                if (aux->vda_name < dso->dynstr_size &&
                    memchr(dso->dynstr + aux->vda_name, '\0',
                           dso->dynstr_size - aux->vda_name) &&
                    strcmp(dso->dynstr + aux->vda_name, want) == 0) {
                    if (hash) *hash = vd->vd_hash;
                    return 1;
                }
            }
        }
        if (!vd->vd_next || vd->vd_next < sizeof(Elf64_Verdef)) break;
        off += vd->vd_next;
    }
    return 0;
}

void version_prepare(Link *l, Buf *str) {
    OutSection *os = l->os;
    if (l->verdef_count) {
        VersionNode *node = NULL;
        l->ver_base_off = (uint32_t)str->len;
        buf_append_str(str, l->ver_base_name);
        buf_append_u8(str, 0);
        for (VersionNode *v = l->ver_nodes; v; v = v->next) {
            if (!v->name) continue;
            v->name_off = (uint32_t)str->len;
            buf_append_str(str, v->name);
            buf_append_u8(str, 0);
        }

        Buf vd = {0};
        int nent = l->verdef_count;
        int e = 0;

        /* base definition */
        {
            Elf64_Verdef def;
            memset(&def, 0, sizeof(def));
            def.vd_version = 1;
            def.vd_flags = VER_FLG_BASE;
            def.vd_ndx = 1;
            def.vd_cnt = 1;
            def.vd_hash = ver_elf_hash(l->ver_base_name);
            def.vd_aux = sizeof(Elf64_Verdef);
            def.vd_next = (e + 1 < nent) ? sizeof(Elf64_Verdef) + sizeof(Elf64_Verdaux) : 0;
            buf_append(&vd, &def, sizeof(def));
            Elf64_Verdaux aux;
            aux.vda_name = l->ver_base_off;
            aux.vda_next = 0;
            buf_append(&vd, &aux, sizeof(aux));
            e++;
        }
        for (node = l->ver_nodes; node; node = node->next) {
            if (!node->name) continue;
            int cnt = node->parent ? 2 : 1;
            uint32_t sz = (uint32_t)(sizeof(Elf64_Verdef) + (size_t)cnt * sizeof(Elf64_Verdaux));
            Elf64_Verdef def;
            memset(&def, 0, sizeof(def));
            def.vd_version = 1;
            def.vd_flags = 0;
            def.vd_ndx = (uint16_t)node->index;
            def.vd_cnt = (uint16_t)cnt;
            def.vd_hash = ver_elf_hash(node->name);
            def.vd_aux = sizeof(Elf64_Verdef);
            def.vd_next = (e + 1 < nent) ? sz : 0;
            buf_append(&vd, &def, sizeof(def));
            Elf64_Verdaux aux;
            aux.vda_name = node->name_off;
            aux.vda_next = node->parent ? sizeof(Elf64_Verdaux) : 0;
            buf_append(&vd, &aux, sizeof(aux));
            if (node->parent) {
                Elf64_Verdaux paux;
                paux.vda_name = node->parent->name_off;
                paux.vda_next = 0;
                buf_append(&vd, &paux, sizeof(paux));
            }
            e++;
        }
        os[OS_GNU_VERSION_D].gen = vd;
        os[OS_GNU_VERSION_D].size = vd.len;
    }

    /* version requirements for imports resolved from versioned DSOs */
    size_t ndsos = 0, cdsos = 0, nvers = 0, cvers = 0;
    struct NeedDso {
        InputFile *dso;
        uint32_t fname_off;
        size_t n;
    } *dsos = NULL;
    struct NeedVer {
        InputFile *dso;
        const char *name;
        uint32_t hash;
        uint32_t name_off;
        uint16_t index;
    } *vers = NULL;
    int next_idx = l->verdef_count ? l->verdef_count + 1 : 2;
    if (next_idx >= 0x8000) die("too many version definitions");
    for (size_t i = 0; i < l->ndynsyms; i++) {
        Symbol *s = l->dynsyms[i];
        if ((s->state != 2 && s->state != 4) || !s->ver || !s->ver->dso_name) continue;
        size_t di = 0;
        for (; di < ndsos; di++)
            if (dsos[di].dso == s->dso) break;
        if (di == ndsos) {
            if (ndsos == cdsos) {
                cdsos = cdsos ? cdsos * 2 : 8;
                dsos = xrealloc(dsos, cdsos * sizeof(*dsos));
            }
            InputFile *d = s->dso;
            const char *fn = d->soname && *d->soname ? d->soname : d->path;
            if (!d->soname || !*d->soname) {
                const char *sl = strrchr(fn, '/');
                if (sl) fn = sl + 1;
            }
            dsos[ndsos].dso = d;
            dsos[ndsos].n = 0;
            dsos[ndsos].fname_off = (uint32_t)str->len;
            buf_append_str(str, fn);
            buf_append_u8(str, 0);
            ndsos++;
        }
        size_t vi = 0;
        for (; vi < nvers; vi++)
            if (vers[vi].dso == s->dso && strcmp(vers[vi].name, s->ver->dso_name) == 0)
                break;
        if (vi == nvers) {
            if (nvers == cvers) {
                cvers = cvers ? cvers * 2 : 16;
                vers = xrealloc(vers, cvers * sizeof(*vers));
            }
            vers[nvers].dso = s->dso;
            vers[nvers].name = s->ver->dso_name;
            vers[nvers].hash = s->ver->hash;
            vers[nvers].name_off = (uint32_t)str->len;
            buf_append_str(str, s->ver->dso_name);
            buf_append_u8(str, 0);
            if (next_idx >= 0x8000) die("too many version requirements");
            vers[nvers].index = (uint16_t)next_idx++;
            dsos[di].n++;
            nvers++;
        }
        s->ver->idx = vers[vi].index;
    }
    if (l->os[OS_RELR].present && l->opt.pack_dyn_relocs) {
        static const char relr_ver[] = "GLIBC_ABI_DT_RELR";
        for (size_t di = 0; di < l->ndsos; di++) {
            InputFile *d = l->dsos[di];
            uint32_t vh = 0;
            if (!dso_has_verdef_name(d, relr_ver, &vh)) continue;
            size_t ni = 0;
            for (; ni < ndsos; ni++)
                if (dsos[ni].dso == d) break;
            if (ni == ndsos) {
                if (ndsos == cdsos) {
                    cdsos = cdsos ? cdsos * 2 : 8;
                    dsos = xrealloc(dsos, cdsos * sizeof(*dsos));
                }
                const char *fn = d->soname && *d->soname ? d->soname : d->path;
                if (!d->soname || !*d->soname) {
                    const char *sl = strrchr(fn, '/');
                    if (sl) fn = sl + 1;
                }
                dsos[ndsos].dso = d;
                dsos[ndsos].n = 0;
                dsos[ndsos].fname_off = (uint32_t)str->len;
                buf_append_str(str, fn);
                buf_append_u8(str, 0);
                ndsos++;
            }
            size_t vi = 0;
            for (; vi < nvers; vi++)
                if (vers[vi].dso == d && strcmp(vers[vi].name, relr_ver) == 0) break;
            if (vi == nvers) {
                if (nvers == cvers) {
                    cvers = cvers ? cvers * 2 : 16;
                    vers = xrealloc(vers, cvers * sizeof(*vers));
                }
                vers[nvers].dso = d;
                vers[nvers].name = relr_ver;
                vers[nvers].hash = vh;
                vers[nvers].name_off = (uint32_t)str->len;
                buf_append_str(str, relr_ver);
                buf_append_u8(str, 0);
                if (next_idx >= 0x8000) die("too many version requirements");
                vers[nvers].index = (uint16_t)next_idx++;
                dsos[ni < ndsos ? ni : ndsos - 1].n++;
                nvers++;
            }
            break;
        }
    }
    if (nvers) {
        Buf vn = {0};
        for (size_t di = 0; di < ndsos; di++) {
            struct NeedDso *d = &dsos[di];
            size_t block = sizeof(Elf64_Verneed) + d->n * sizeof(Elf64_Vernaux);
            Elf64_Verneed v;
            memset(&v, 0, sizeof(v));
            v.vn_version = 1;
            v.vn_cnt = (uint16_t)d->n;
            v.vn_file = d->fname_off;
            v.vn_aux = sizeof(Elf64_Verneed);
            v.vn_next = (di + 1 < ndsos) ? (uint32_t)block : 0;
            buf_append(&vn, &v, sizeof(v));
            size_t k = 0;
            for (size_t vi = 0; vi < nvers; vi++) {
                if (vers[vi].dso != d->dso) continue;
                k++;
                Elf64_Vernaux a;
                memset(&a, 0, sizeof(a));
                a.vna_hash = vers[vi].hash;
                a.vna_flags = 0;
                a.vna_other = vers[vi].index;
                a.vna_name = vers[vi].name_off;
                a.vna_next = (k < d->n) ? sizeof(Elf64_Vernaux) : 0;
                buf_append(&vn, &a, sizeof(a));
            }
        }
        os[OS_GNU_VERSION_R].gen = vn;
        os[OS_GNU_VERSION_R].size = vn.len;
        l->verneed_count = (int)ndsos;
    }
    free(dsos);
    free(vers);

    if (l->verdef_count || l->verneed_count) {
        Buf vs = {0};
        buf_zero(&vs, (l->ndynsyms + 1) * 2);
        for (size_t i = 0; i < l->ndynsyms; i++) {
            Symbol *s = l->dynsyms[i];
            uint16_t val = VER_NDX_GLOBAL;
            if (s->ver_idx > 0) {
                val = (uint16_t)s->ver_idx;
                if (s->ver_hidden) val |= 0x8000;
            } else if (s->ver && s->ver->idx > 0) {
                val = s->ver->idx;
                if (s->dso_ver_hidden) val |= 0x8000;
            } else if (s->visibility == STV_HIDDEN || s->ver_local) {
                val = VER_NDX_LOCAL;
            }
            buf_put(&vs, (i + 1) * 2, &val, 2);
        }
        os[OS_GNU_VERSION].gen = vs;
        os[OS_GNU_VERSION].size = vs.len;
    }
}
