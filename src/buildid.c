#include "tld.h"
#include <sys/random.h>

static uint64_t rd64le(const uint8_t *p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static void wr64le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

static uint64_t mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

/* The default build-id is an opaque identifier, so it uses this
 * multiply-accumulate mixer instead of SHA-1. Four independent 64-bit
 * lanes consume 32 bytes per step; the four lane results are cross-folded
 * before output so every output word depends on all input bytes. */
static void fast_hash_256(const uint8_t *p, size_t len, uint8_t out[32]) {
    uint64_t a = 0x243f6a8885a308d3ULL;
    uint64_t b = 0x13198a2e03707344ULL;
    uint64_t c = 0xa4093822299f31d0ULL;
    uint64_t d = 0x082efa98ec4e6c89ULL;
    size_t nblocks = len >> 5;
    for (size_t i = 0; i < nblocks; i++) {
        const uint8_t *q = p + 32 * i;
        uint64_t v0 = rd64le(q), v1 = rd64le(q + 8);
        uint64_t v2 = rd64le(q + 16), v3 = rd64le(q + 24);
        a = rotl64(a + v0 * 0x9e3779b185ebca87ULL, 31) * 0xc2b2ae3d27d4eb4fULL;
        b = rotl64(b + v1 * 0xc2b2ae3d27d4eb4fULL, 31) * 0x165667b19e3779f9ULL;
        c = rotl64(c + v2 * 0x165667b19e3779f9ULL, 31) * 0x85ebca77c2b2ae63ULL;
        d = rotl64(d + v3 * 0x85ebca77c2b2ae63ULL, 31) * 0x27d4eb2f165667c5ULL;
    }
    size_t rem = len & 31;
    if (rem) {
        uint8_t tail[32] = {0};
        memcpy(tail, p + (len - rem), rem);
        uint64_t v0 = rd64le(tail), v1 = rd64le(tail + 8);
        uint64_t v2 = rd64le(tail + 16), v3 = rd64le(tail + 24);
        a = rotl64(a + v0 * 0x9e3779b185ebca87ULL, 31) * 0xc2b2ae3d27d4eb4fULL;
        b = rotl64(b + v1 * 0xc2b2ae3d27d4eb4fULL, 31) * 0x165667b19e3779f9ULL;
        c = rotl64(c + v2 * 0x165667b19e3779f9ULL, 31) * 0x85ebca77c2b2ae63ULL;
        d = rotl64(d + v3 * 0x85ebca77c2b2ae63ULL, 31) * 0x27d4eb2f165667c5ULL;
    }
    a ^= (uint64_t)len * 0x9e3779b185ebca87ULL;
    b ^= (uint64_t)len * 0xc2b2ae3d27d4eb4fULL;
    c ^= (uint64_t)len * 0x165667b19e3779f9ULL;
    d ^= (uint64_t)len * 0x85ebca77c2b2ae63ULL;
    uint64_t x0 = a ^ rotl64(b, 13) ^ rotl64(c, 29) ^ rotl64(d, 47);
    uint64_t x1 = b ^ rotl64(c, 13) ^ rotl64(d, 29) ^ rotl64(a, 47);
    uint64_t x2 = c ^ rotl64(d, 13) ^ rotl64(a, 29) ^ rotl64(b, 47);
    uint64_t x3 = d ^ rotl64(a, 13) ^ rotl64(b, 29) ^ rotl64(c, 47);
    wr64le(out, mix64(x0));
    wr64le(out + 8, mix64(x1));
    wr64le(out + 16, mix64(x2));
    wr64le(out + 24, mix64(x3));
}

static void fast_hash_20(const uint8_t *p, size_t len, uint8_t out[20]) {
    uint8_t h[32];
    fast_hash_256(p, len, h);
    memcpy(out, h, 20);
}

static void fast_tree_hash(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint8_t parts[4][20];
    size_t chunk = len / 4;
    for (int i = 0; i < 4; i++) {
        size_t start = chunk * (size_t)i;
        size_t plen = i == 3 ? len - start : chunk;
        fast_hash_20(data + start, plen, parts[i]);
    }
    uint8_t joined[80];
    for (int i = 0; i < 4; i++) memcpy(joined + 20 * i, parts[i], 20);
    fast_hash_20(joined, sizeof(joined), out);
}

void build_id_prepare(Link *l) {
    if (!l->opt.build_id) return;
    size_t descsz = 20;
    switch (l->opt.build_id_style) {
    case 1: descsz = 16; break;
    case 2: descsz = 20; break;
    case 3: descsz = 32; break;
    case 4: descsz = 16; break;
    case 5: descsz = 32; break;
    case 6: descsz = l->opt.build_id_hex_len; break;
    default: descsz = 20; break;
    }
    Buf b = {0};
    uint32_t hdr[3] = { 4, (uint32_t)descsz, 3 };
    buf_append(&b, hdr, 12);
    buf_append(&b, "GNU", 4);
    if (l->opt.build_id_style == 6 && l->opt.build_id_hex)
        buf_append(&b, l->opt.build_id_hex, l->opt.build_id_hex_len);
    else
        buf_zero(&b, descsz);
    OutSection *o = &l->os[OS_NOTE_BUILDID];
    o->gen = b;
    o->size = b.len;
    o->present = 1;
}

static void make_uuid(uint8_t *out16) {
    size_t got = 0;
    while (got < 16) {
        ssize_t n = getrandom(out16 + got, 16 - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    if (got < 16) {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            while (got < 16) {
                ssize_t n = read(fd, out16 + got, 16 - got);
                if (n <= 0) break;
                got += (size_t)n;
            }
            close(fd);
        }
    }
    if (got < 16) {
        uint64_t v = hash_u64((uint64_t)(uintptr_t)out16);
        for (int i = 0; i < 16; i++) out16[i] = (uint8_t)(v >> ((i & 7) * 8));
    }
    out16[6] = (uint8_t)((out16[6] & 0x0f) | 0x40);
    out16[8] = (uint8_t)((out16[8] & 0x3f) | 0x80);
}

int build_id_tree_hash_applies(const Link *l) {
    return l->opt.build_id &&
           (l->opt.build_id_style == 0 || l->opt.build_id_style == 2) &&
           l->file_size >= (size_t)4 * 1024 * 1024 && l->outbuf != NULL;
}

void build_id_tree_part(const uint8_t *p, size_t len, uint8_t out[20]) {
    fast_hash_20(p, len, out);
}

void build_id_tree_combine(const uint8_t parts[BUILD_ID_TREE_PARTS][20], uint8_t out[20]) {
    uint8_t joined[BUILD_ID_TREE_PARTS * 20];
    for (int i = 0; i < BUILD_ID_TREE_PARTS; i++) memcpy(joined + 20 * i, parts[i], 20);
    fast_hash_20(joined, sizeof(joined), out);
}

void build_id_finalize(Link *l) {
    if (!l->opt.build_id || !l->outbuf) return;
    OutSection *o = &l->os[OS_NOTE_BUILDID];
    if (o->size < 16) return;
    size_t descsz = o->size - 16;
    uint8_t *dst = l->outbuf + o->offset + 16;
    if (l->opt.build_id_style == 6) {
        if (l->opt.build_id_hex)
            memcpy(dst, l->opt.build_id_hex, MIN(descsz, l->opt.build_id_hex_len));
        return;
    }
    if (l->opt.build_id_style == 4) {
        make_uuid(dst);
        return;
    }
    memset(dst, 0, descsz);
    if (l->build_id_precomputed_ok) {
        memcpy(dst, l->build_id_precomputed, MIN(descsz, (size_t)20));
        return;
    }
    uint8_t fast[32];
    uint8_t *digest;
    size_t dlen;
    switch (l->opt.build_id_style) {
    case 1:
        fast_hash_256(l->outbuf, l->file_size, fast);
        digest = fast; dlen = 16; break;
    case 3:
    case 5:
        fast_hash_256(l->outbuf, l->file_size, fast);
        digest = fast; dlen = 32; break;
    case 2:
    default:
        if (l->file_size >= (size_t)4 * 1024 * 1024) {
            fast_tree_hash(l->outbuf, l->file_size, fast);
        } else {
            fast_hash_20(l->outbuf, l->file_size, fast);
        }
        digest = fast; dlen = 20; break;
    }
    memcpy(dst, digest, MIN(descsz, dlen));
}

static int pkg_hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void package_metadata_prepare(Link *l) {
    if (!l->opt.package_metadata) return;
    const char *in = l->opt.package_metadata;
    size_t n = strlen(in);
    Buf desc = {0};
    for (size_t i = 0; i < n; i++) {
        if (in[i] == '%' && i + 2 < n) {
            int hi = pkg_hex(in[i + 1]), lo = pkg_hex(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                buf_append_u8(&desc, (uint8_t)((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        buf_append_u8(&desc, (uint8_t)in[i]);
    }
    Buf b = {0};
    uint32_t hdr[3] = { 4, (uint32_t)desc.len, 0x70000001 };
    buf_append(&b, hdr, sizeof(hdr));
    buf_append(&b, "FDO\0", 4);
    buf_append(&b, desc.p, desc.len);
    while (b.len % 4) buf_append_u8(&b, 0);
    free(desc.p);
    OutSection *o = &l->os[OS_NOTE_PACKAGE];
    o->gen = b;
    o->size = b.len;
    o->present = 1;
}
