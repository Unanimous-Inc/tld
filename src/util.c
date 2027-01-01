#include "tld.h"
#include <pthread.h>

__thread jmp_buf *tld_die_jmp;
__thread char tld_die_msg[512];
int tld_color_diagnostics = -1;
int tld_fatal_warnings = 0;
int tld_no_warnings = 0;

static int color_on(void) {
    if (tld_color_diagnostics < 0) return isatty(2);
    return tld_color_diagnostics;
}

int tld_warnings_enabled(void) {
    return !tld_no_warnings || tld_fatal_warnings;
}

static void print_tag(const char *tag, const char *color) {
    if (color_on())
        fprintf(stderr, "tld: \033[1;%sm%s\033[0m: ", color, tag);
    else
        fprintf(stderr, "tld: %s: ", tag);
}

void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tld_die_msg, sizeof(tld_die_msg), fmt, ap);
    va_end(ap);
    if (tld_die_jmp) longjmp(*tld_die_jmp, 1);
    print_tag("error", "31");
    fprintf(stderr, "%s\n", tld_die_msg);
    exit(1);
}

void warn(const char *fmt, ...) {
    if (tld_no_warnings && !tld_fatal_warnings) return;
    va_list ap;
    va_start(ap, fmt);
    if (tld_fatal_warnings) {
        vsnprintf(tld_die_msg, sizeof(tld_die_msg), fmt, ap);
        va_end(ap);
        if (tld_die_jmp) longjmp(*tld_die_jmp, 1);
        print_tag("error", "31");
        fprintf(stderr, "fatal warning: %s\n", tld_die_msg);
        exit(1);
    }
    print_tag("warning", "35");
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

/* ---------- Itanium C++ ABI demangler (diagnostics only) ---------- */
typedef struct {
    const char *p;
    Buf out;
    int depth;
} Dem;

static void dem_type(Dem *d);

static void dem_append(Dem *d, const char *s) { buf_append_str(&d->out, s); }

static void dem_builtin(Dem *d, char c) {
    const char *t = NULL;
    switch (c) {
    case 'v': t = "void"; break;
    case 'w': t = "wchar_t"; break;
    case 'b': t = "bool"; break;
    case 'c': t = "char"; break;
    case 'a': t = "signed char"; break;
    case 'h': t = "unsigned char"; break;
    case 's': t = "short"; break;
    case 't': t = "unsigned short"; break;
    case 'i': t = "int"; break;
    case 'j': t = "unsigned int"; break;
    case 'l': t = "long"; break;
    case 'm': t = "unsigned long"; break;
    case 'x': t = "long long"; break;
    case 'y': t = "unsigned long long"; break;
    case 'n': t = "__int128"; break;
    case 'o': t = "unsigned __int128"; break;
    case 'f': t = "float"; break;
    case 'd': t = "double"; break;
    case 'e': t = "long double"; break;
    case 'g': t = "__float128"; break;
    case 'z': t = "..."; break;
    default: t = NULL; break;
    }
    if (t) dem_append(d, t);
    else { char b[2] = {c, 0}; dem_append(d, b); }
}

static void dem_source_name(Dem *d) {
    unsigned long n = 0;
    while (*d->p >= '0' && *d->p <= '9') n = n * 10 + (unsigned long)(*d->p++ - '0');
    for (unsigned long i = 0; i < n && *d->p; i++) {
        char b[2] = {*d->p++, 0};
        dem_append(d, b);
    }
}

static const char *dem_op_name(const char *code, int *len) {
    struct { const char *c, *n; } ops[] = {
        {"pl", "operator+"}, {"mi", "operator-"}, {"ml", "operator*"},
        {"dv", "operator/"}, {"rm", "operator%"}, {"an", "operator&"},
        {"or", "operator|"}, {"eo", "operator^"}, {"aS", "operator="},
        {"pL", "operator+="}, {"mI", "operator-="}, {"mL", "operator*="},
        {"dV", "operator/="}, {"rM", "operator%="}, {"aN", "operator&="},
        {"oR", "operator|="}, {"eO", "operator^="}, {"ls", "operator<<"},
        {"rs", "operator>>"}, {"lS", "operator<<="}, {"rS", "operator>>="},
        {"eq", "operator=="}, {"ne", "operator!="}, {"lt", "operator<"},
        {"gt", "operator>"}, {"le", "operator<="}, {"ge", "operator>="},
        {"nt", "operator!"}, {"aa", "operator&&"}, {"oo", "operator||"},
        {"pp", "operator++"}, {"mm", "operator--"}, {"cm", "operator,"},
        {"pm", "operator->*"}, {"pt", "operator->"}, {"cl", "operator()"},
        {"ix", "operator[]"},
    };
    for (size_t i = 0; i < ARRAY_SIZE(ops); i++) {
        if (code[0] == ops[i].c[0] && code[1] == ops[i].c[1]) {
            *len = 2;
            return ops[i].n;
        }
    }
    return NULL;
}

static void dem_template_args(Dem *d) {
    dem_append(d, "<");
    int first = 1;
    while (*d->p && *d->p != 'E') {
        if (!first) dem_append(d, ", ");
        first = 0;
        if (*d->p == 'L') {
            d->p++;
            size_t start = d->out.len;
            const char *q = d->p;
            while (*q && *q != 'E') q++;
            for (const char *r = d->p; r < q; r++) {
                char b[2] = {*r, 0};
                dem_append(d, b);
            }
            (void)start;
            d->p = q;
            if (*d->p == 'E') d->p++;
        } else {
            dem_type(d);
        }
    }
    if (*d->p == 'E') d->p++;
    dem_append(d, ">");
}

static void dem_component(Dem *d) {
    if (*d->p >= '0' && *d->p <= '9') {
        dem_source_name(d);
        if (*d->p == 'I' && d->depth < 32) { d->depth++; dem_template_args(d); d->depth--; }
        return;
    }
    int len = 0;
    const char *op = dem_op_name(d->p, &len);
    if (op) {
        d->p += len;
        dem_append(d, op);
        return;
    }
    if (*d->p == 'S') {
        while (*d->p && *d->p != '_') d->p++;
        if (*d->p == '_') d->p++;
        dem_append(d, "S_");
        return;
    }
    if (*d->p) {
        char b[2] = {*d->p++, 0};
        dem_append(d, b);
    }
}

static void dem_nested(Dem *d) {
    if (*d->p == 'N') {
        d->p++;
        while (*d->p == 'r' || *d->p == 'V' || *d->p == 'K' || *d->p == 'R' || *d->p == 'O') d->p++;
        int first = 1;
        while (*d->p && *d->p != 'E') {
            if (!first) dem_append(d, "::");
            first = 0;
            if ((*d->p == 'C' || *d->p == 'D') && (d->p[1] == '1' || d->p[1] == '2')) {
                d->p += 2;
                if (*d->p >= '0' && *d->p <= '9') dem_source_name(d);
                continue;
            }
            dem_component(d);
        }
        if (*d->p == 'E') d->p++;
    } else {
        dem_component(d);
    }
}

static void dem_type(Dem *d) {
    if (d->depth++ > 32) { d->depth--; if (*d->p) d->p++; return; }
    char c = *d->p;
    if (!c) { d->depth--; return; }
    if ((c >= 'a' && c <= 'z') || c == 'D') {
        if (c == 'D') {
            d->p++;
            char sub = *d->p ? *d->p++ : 0;
            if (sub == 'd' || sub == 'e' || sub == 'f' || sub == 'h' || sub == 'i' ||
                sub == 's' || sub == 'u' || sub == 'a' || sub == 'c' || sub == 'n')
                dem_append(d, "...");
            else if (sub) { char b[3] = {'D', sub, 0}; dem_append(d, b); }
        } else {
            d->p++;
            dem_builtin(d, c);
        }
        d->depth--;
        return;
    }
    switch (c) {
    case 'P':
        d->p++;
        dem_type(d);
        dem_append(d, "*");
        break;
    case 'R':
        d->p++;
        dem_type(d);
        dem_append(d, "&");
        break;
    case 'O':
        d->p++;
        dem_type(d);
        dem_append(d, "&&");
        break;
    case 'K':
        d->p++;
        dem_type(d);
        dem_append(d, " const");
        break;
    case 'V':
        d->p++;
        dem_type(d);
        dem_append(d, " volatile");
        break;
    case 'r':
        d->p++;
        dem_type(d);
        dem_append(d, " restrict");
        break;
    case 'A': {
        d->p++;
        unsigned long n = 0;
        while (*d->p >= '0' && *d->p <= '9') n = n * 10 + (unsigned long)(*d->p++ - '0');
        if (*d->p == '_') d->p++;
        dem_type(d);
        char buf[32];
        snprintf(buf, sizeof buf, "[%lu]", n);
        dem_append(d, buf);
        break;
    }
    case 'F':
        d->p++;
        dem_append(d, "()");
        while (*d->p && *d->p != 'E') dem_type(d);
        if (*d->p == 'E') d->p++;
        break;
    case 'S': {
        while (*d->p && *d->p != '_') d->p++;
        if (*d->p == '_') d->p++;
        dem_append(d, "S_");
        break;
    }
    case 'N': {
        const char *save = d->p;
        dem_nested(d);
        if (*d->p == 'E') d->p++;
        else if (save == d->p) d->p++;
        break;
    }
    default:
        d->p++;
        { char b[2] = {c, 0}; dem_append(d, b); }
        break;
    }
    d->depth--;
}

char *tld_demangle(const char *name) {
    if (!name || strncmp(name, "_Z", 2) != 0) return xstrdup(name);
    Dem d;
    memset(&d, 0, sizeof d);
    d.p = name + 2;
    dem_nested(&d);
    if (!*d.p) {
        if (*d.p != 'v') { }
        buf_append_str(&d.out, "(");
        int first = 1;
        while (*d.p) {
            if (!first) dem_append(&d, ", ");
            first = 0;
            dem_type(&d);
        }
        buf_append_str(&d.out, ")");
    } else {
        buf_append_str(&d.out, "(");
        if (*d.p == 'v' && d.p[1] == 0) {
            d.p++;
        } else {
            int first = 1;
            while (*d.p) {
                if (!first) dem_append(&d, ", ");
                first = 0;
                size_t before = d.out.len;
                dem_type(&d);
                if (d.out.len == before) break;
            }
        }
        buf_append_str(&d.out, ")");
    }
    if (!d.out.len) { free(d.out.p); return xstrdup(name); }
    buf_append_u8(&d.out, 0);
    return (char *)d.out.p;
}

static pthread_once_t huge_pages_once = PTHREAD_ONCE_INIT;
static int huge_pages_cached;

static void init_huge_pages(void) {
    FILE *f = fopen("/sys/kernel/mm/transparent_hugepage/enabled", "r");
    if (f) {
        char buf[64];
        if (fgets(buf, sizeof buf, f) && !strstr(buf, "[never]"))
            huge_pages_cached = 1;
        fclose(f);
    }
}

static int huge_pages_enabled(void) {
    pthread_once(&huge_pages_once, init_huge_pages);
    return huge_pages_cached;
}

void *huge_alloc(size_t n) {
    size_t len = ALIGN_UP(n ? n : 1, 2u * 1024 * 1024);
    size_t total = len + 2u * 1024 * 1024;
    uint8_t *raw = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED) die("mmap: %s", strerror(errno));
    uintptr_t base = (uintptr_t)raw;
    uintptr_t aligned = ALIGN_UP(base, 2u * 1024 * 1024);
    if (aligned > base) munmap(raw, aligned - base);
    uintptr_t end = aligned + len;
    if (base + total > end) munmap((void *)end, base + total - end);
#ifdef MADV_POPULATE_READ
    if (huge_pages_enabled())
        madvise((void *)aligned, n ? n : 1, MADV_POPULATE_READ);
#endif
    return (void *)aligned;
}

void *thread_alloc(size_t n) {
    static __thread uint8_t *ptr, *end;
    n = ALIGN_UP(n ? n : 1, 16);
    if (!ptr || (size_t)(end - ptr) < n) {
        size_t chunk = n > 2u * 1024 * 1024 - 64 ? n : 2u * 1024 * 1024 - 64;
        ptr = huge_alloc(chunk);
        end = ptr + chunk;
    }
    void *p = ptr;
    ptr += n;
    return p;
}

void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) die("out of memory allocating %zu bytes", n);
    return p;
}

void *xcalloc(size_t n, size_t sz) {
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p) die("out of memory allocating %zu bytes", n * sz);
    return p;
}

void *xrealloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) die("out of memory reallocating %zu bytes", n);
    return q;
}

char *xstrdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = xmalloc(n);
    memcpy(p, s, n);
    return p;
}

char *xstrndup(const char *s, size_t n) {
    char *p = xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = 0;
    return p;
}

void buf_reserve(Buf *b, size_t extra) {
    if (b->len + extra <= b->cap) return;
    size_t cap = b->cap ? b->cap * 2 : 256;
    while (cap < b->len + extra) cap *= 2;
    b->p = xrealloc(b->p, cap);
    b->cap = cap;
}

void buf_append(Buf *b, const void *p, size_t n) {
    if (!n) return;
    buf_reserve(b, n);
    memcpy(b->p + b->len, p, n);
    b->len += n;
}

void buf_append_str(Buf *b, const char *s) {
    buf_append(b, s, strlen(s));
}

void buf_append_u8(Buf *b, uint8_t v) {
    buf_reserve(b, 1);
    b->p[b->len++] = v;
}

void buf_append_u32(Buf *b, uint32_t v) {
    buf_reserve(b, 4);
    memcpy(b->p + b->len, &v, 4);
    b->len += 4;
}

void buf_append_u64(Buf *b, uint64_t v) {
    buf_reserve(b, 8);
    memcpy(b->p + b->len, &v, 8);
    b->len += 8;
}

size_t buf_align(Buf *b, size_t align) {
    if (align <= 1) return b->len;
    size_t newlen = ALIGN_UP(b->len, align);
    if (newlen > b->len) {
        buf_reserve(b, newlen - b->len);
        memset(b->p + b->len, 0, newlen - b->len);
        b->len = newlen;
    }
    return b->len;
}

void buf_zero(Buf *b, size_t n) {
    if (!n) return;
    buf_reserve(b, n);
    memset(b->p + b->len, 0, n);
    b->len += n;
}

void buf_put(Buf *b, size_t off, const void *p, size_t n) {
    if (off + n > b->len) die("internal: buf_put past end");
    memcpy(b->p + off, p, n);
}

void buf_set_u32(Buf *b, size_t off, uint32_t v) {
    buf_put(b, off, &v, 4);
}

void buf_set_u64(Buf *b, size_t off, uint64_t v) {
    buf_put(b, off, &v, 8);
}

uint64_t hash_bytes(const char *s, size_t len) {
    const uint64_t M1 = 0xff51afd7ed558ccdULL;
    const uint64_t M2 = 0xc4ceb9fe1a85ec53ULL;
    uint64_t h1 = (uint64_t)len * 0x9e3779b97f4a7c15ULL;
    uint64_t h2 = (uint64_t)len * 0xbf58476d1ce4e5b9ULL + M1;
    while (len >= 16) {
        uint64_t a, b;
        memcpy(&a, s, 8);
        memcpy(&b, s + 8, 8);
        h1 = (h1 ^ a) * M1;
        h2 = (h2 ^ b) * M2;
        s += 16;
        len -= 16;
    }
    uint64_t v = 0;
    if (len >= 8) {
        uint64_t a;
        memcpy(&a, s, 8);
        h1 = (h1 ^ a) * M1;
        s += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t a, b;
        memcpy(&a, s, 4);
        memcpy(&b, s + len - 4, 4);
        v = (uint64_t)a | ((uint64_t)b << 32);
    } else if (len) {
        v = (uint64_t)(uint8_t)s[0] |
            ((uint64_t)(uint8_t)s[len >> 1] << 8) |
            ((uint64_t)(uint8_t)s[len - 1] << 16);
    }
    h1 = (h1 ^ v) * M1;
    h1 ^= h2 * M2;
    h1 ^= h1 >> 32;
    h1 *= 0xd6e8feb86659fd93ULL;
    h1 ^= h1 >> 32;
    return h1;
}

uint64_t hash_u64(uint64_t x) {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

void str_intern_init(StrIntern *si) {
    memset(si, 0, sizeof(*si));
    buf_append_u8(&si->buf, 0);
}

static void str_intern_grow(StrIntern *si) {
    size_t ncap = si->cap ? si->cap * 2 : 1024;
    StrInternEnt *ne = xcalloc(ncap, sizeof(*ne));
    size_t mask = ncap - 1;
    for (size_t i = 0; i < si->cap; i++) {
        StrInternEnt *e = &si->ents[i];
        if (!e->len) continue;
        size_t j = e->hash & mask;
        while (ne[j].len) j = (j + 1) & mask;
        ne[j] = *e;
    }
    free(si->ents);
    si->ents = ne;
    si->cap = ncap;
}

uint32_t str_intern_add_hashed(StrIntern *si, const char *s, size_t len, uint32_t h) {
    if (!len) return 0;
    if (!si->cap || (si->n + 1) * 10 > si->cap * 7) str_intern_grow(si);
    size_t mask = si->cap - 1;
    size_t i = h & mask;
    while (si->ents[i].len) {
        StrInternEnt *e = &si->ents[i];
        if (e->hash == h && e->len == len && memcmp(si->buf.p + e->off, s, len) == 0)
            return e->off;
        i = (i + 1) & mask;
    }
    uint32_t off = (uint32_t)si->buf.len;
    buf_append(&si->buf, s, len);
    buf_append_u8(&si->buf, 0);
    si->ents[i].hash = h;
    si->ents[i].off = off;
    si->ents[i].len = (uint32_t)len;
    si->n++;
    return off;
}

uint32_t str_intern_add(StrIntern *si, const char *s, size_t len) {
    if (!len) return 0;
    return str_intern_add_hashed(si, s, len, (uint32_t)hash_bytes(s, len));
}
