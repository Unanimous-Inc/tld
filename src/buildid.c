#include "tld.h"
#include <sys/random.h>

static uint32_t md5_k[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
};

static uint32_t md5_s[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
};

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void wr32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void wr64be(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static void md5_block(uint32_t st[4], const uint8_t *p) {
    uint32_t M[16];
    for (int i = 0; i < 16; i++) M[i] = rd32le(p + 4 * i);
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g;
        if (i < 16) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) & 15; }
        else { f = c ^ (b | ~d); g = (7 * i) & 15; }
        uint32_t tmp = d;
        d = c;
        c = b;
        uint32_t sum = a + f + md5_k[i] + M[g];
        b = b + ((sum << md5_s[i]) | (sum >> (32 - md5_s[i])));
        a = tmp;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
}

static void md5_hash(const uint8_t *data, size_t len, uint8_t out[16]) {
    uint32_t st[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
    size_t nblocks = len / 64;
    for (size_t b = 0; b < nblocks; b++) md5_block(st, data + b * 64);
    size_t rem = len - nblocks * 64;
    uint8_t tail[128];
    memset(tail, 0, sizeof tail);
    memcpy(tail, data + nblocks * 64, rem);
    tail[rem] = 0x80;
    size_t tlen = rem < 56 ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) tail[tlen - 8 + i] = (uint8_t)(bits >> (8 * i));
    for (size_t off = 0; off < tlen; off += 64) md5_block(st, tail + off);
    wr32le(out, st[0]); wr32le(out + 4, st[1]);
    wr32le(out + 8, st[2]); wr32le(out + 12, st[3]);
}

#define SHA1_ROL(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define SHA1_ROUND(f, k, w) do { \
    uint32_t t_ = SHA1_ROL(a, 5) + (f) + e + (k) + (w); \
    e = d; d = c; c = SHA1_ROL(b, 30); b = a; a = t_; \
} while (0)

static void sha1_block(uint32_t st[5], const uint8_t *p) {
    uint32_t w[16];
    for (int i = 0; i < 16; i++) w[i] = rd32be(p + 4 * i);
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4];
#define SHA1_MIX(i) (w[(i) & 15] = SHA1_ROL(w[((i) - 3) & 15] ^ w[((i) - 8) & 15] ^ \
                                         w[((i) - 14) & 15] ^ w[((i) - 16) & 15], 1))
    for (int i = 0; i < 16; i++) SHA1_ROUND((b & c) | (~b & d), 0x5a827999u, w[i]);
    for (int i = 16; i < 20; i++) SHA1_ROUND((b & c) | (~b & d), 0x5a827999u, SHA1_MIX(i));
    for (int i = 20; i < 40; i++) SHA1_ROUND(b ^ c ^ d, 0x6ed9eba1u, SHA1_MIX(i));
    for (int i = 40; i < 60; i++) SHA1_ROUND((b & c) | (b & d) | (c & d), 0x8f1bbcdcu, SHA1_MIX(i));
    for (int i = 60; i < 80; i++) SHA1_ROUND(b ^ c ^ d, 0xca62c1d6u, SHA1_MIX(i));
#undef SHA1_MIX
    st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e;
}

static void sha1_hash(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t st[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    size_t nblocks = len / 64;
    for (size_t b = 0; b < nblocks; b++) sha1_block(st, data + b * 64);
    size_t rem = len - nblocks * 64;
    uint8_t tail[128];
    memset(tail, 0, sizeof tail);
    memcpy(tail, data + nblocks * 64, rem);
    tail[rem] = 0x80;
    size_t tlen = rem < 56 ? 64 : 128;
    wr64be(tail + tlen - 8, (uint64_t)len * 8);
    for (size_t off = 0; off < tlen; off += 64) sha1_block(st, tail + off);
    for (int i = 0; i < 5; i++) wr32be(out + 4 * i, st[i]);
}

static uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_block(uint32_t st[8], const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = rd32be(p + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint32_t e = st[4], f = st[5], g = st[6], hh = st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + sha256_k[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += hh;
}

static void sha256_hash(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t st[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    size_t nblocks = len / 64;
    for (size_t b = 0; b < nblocks; b++) sha256_block(st, data + b * 64);
    size_t rem = len - nblocks * 64;
    uint8_t tail[128];
    memset(tail, 0, sizeof tail);
    memcpy(tail, data + nblocks * 64, rem);
    tail[rem] = 0x80;
    size_t tlen = rem < 56 ? 64 : 128;
    wr64be(tail + tlen - 8, (uint64_t)len * 8);
    for (size_t off = 0; off < tlen; off += 64) sha256_block(st, tail + off);
    for (int i = 0; i < 8; i++) wr32be(out + 4 * i, st[i]);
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
    uint8_t md5[16], sha1[20], sha256[32];
    uint8_t *digest;
    size_t dlen;
    switch (l->opt.build_id_style) {
    case 1:
        md5_hash(l->outbuf, l->file_size, md5);
        digest = md5; dlen = 16; break;
    case 3:
    case 5:
        sha256_hash(l->outbuf, l->file_size, sha256);
        digest = sha256; dlen = 32; break;
    default:
        sha1_hash(l->outbuf, l->file_size, sha1);
        digest = sha1; dlen = 20; break;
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
