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

void version_apply(Link *l) {
    for (size_t si = 0; si < l->nsym_all; si++) {
        Symbol *s = l->sym_all[si];
        if (s->state != 1 && s->state != 3 && s->state != 4) continue;
        const char *base;
        size_t blen, vlen;
        const char *ver;
        int hidden;
        if (split_symver(s->name, &base, &blen, &ver, &vlen, &hidden)) {
            VersionNode *node = find_ver_node(l, ver, vlen);
            if (!node || node->index <= 0) {
                if (l->ver_nodes)
                    die("version node not found for symbol '%s'", s->name);
                s->ver_base = xstrndup(base, blen);
                s->ver_idx = 0;
                s->ver_hidden = hidden;
                s->ver_local = 0;
                continue;
            }
            s->ver_base = xstrndup(base, blen);
            s->ver_idx = node->index;
            s->ver_hidden = hidden;
            s->ver_local = 0;
            continue;
        }
        VersionNode *matched = NULL;
        for (VersionNode *v = l->ver_nodes; v && !matched; v = v->next) {
            for (size_t i = 0; i < v->nglobal; i++) {
                if (pat_matches(v->global_pats[i], s->name)) {
                    matched = v;
                    break;
                }
            }
        }
        if (matched) {
            s->ver_idx = matched->index;
            s->ver_hidden = 0;
            continue;
        }
        int is_local = 0;
        for (VersionNode *v = l->ver_nodes; v && !is_local; v = v->next) {
            for (size_t i = 0; i < v->nlocal; i++) {
                if (pat_matches(v->local_pats[i], s->name)) {
                    is_local = 1;
                    break;
                }
            }
        }
        if (is_local) s->ver_local = 1;
    }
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
    return s->ver_base ? s->ver_base : s->name;
}

void version_prepare(Link *l, Buf *str) {
    if (!l->verdef_count) return;
    OutSection *os = l->os;
    VersionNode *base = NULL, *node = NULL;
    (void)base;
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

    Buf vs = {0};
    buf_zero(&vs, (l->ndynsyms + 1) * 2);
    for (size_t i = 0; i < l->ndynsyms; i++) {
        Symbol *s = l->dynsyms[i];
        uint16_t val = VER_NDX_GLOBAL;
        if (s->ver_idx > 0) {
            val = (uint16_t)s->ver_idx;
            if (s->ver_hidden) val |= 0x8000;
        }
        buf_put(&vs, (i + 1) * 2, &val, 2);
    }
    os[OS_GNU_VERSION].gen = vs;
    os[OS_GNU_VERSION].size = vs.len;
}
