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
    uint32_t A = st[0], B = st[1], C = st[2], D = st[3];
    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g;
        if (i < 16) { f = (B & C) | (~B & D); g = i; }
        else if (i < 32) { f = (D & B) | (~D & C); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = B ^ C ^ D; g = (3 * i + 5) & 15; }
        else { f = C ^ (B | ~D); g = (7 * i) & 15; }
        uint32_t tmp = D;
        D = C;
        C = B;
        uint32_t sum = A + f + md5_k[i] + M[g];
        B = B + ((sum << md5_s[i]) | (sum >> (32 - md5_s[i])));
        A = tmp;
    }
    st[0] += A; st[1] += B; st[2] += C; st[3] += D;
}

static void md5_hash(const uint8_t *data, size_t len, uint8_t out[16]) {
    uint32_t st[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
    size_t off = 0;
    for (; off + 64 <= len; off += 64) md5_block(st, data + off);
    uint8_t tail[128];
    size_t rem = len - off;
    memset(tail, 0, sizeof(tail));
    memcpy(tail, data + off, rem);
    tail[rem] = 0x80;
    size_t nb = rem + 9 <= 64 ? 1 : 2;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) tail[nb * 64 - 8 + i] = (uint8_t)(bits >> (8 * i));
    for (size_t i = 0; i < nb; i++) md5_block(st, tail + i * 64);
    wr32le(out, st[0]); wr32le(out + 4, st[1]);
    wr32le(out + 8, st[2]); wr32le(out + 12, st[3]);
}

static void sha1_block(uint32_t h[5], const uint8_t *p) {
    uint32_t w[16];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
               ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[0];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[1];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[2];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[3];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[4];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[5];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[6];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[7];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[8];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[9];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[10];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[11];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[12];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[13];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[14];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[15];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[0] = ((w[13] ^ w[8] ^ w[2] ^ w[0]) << 1) |
               ((w[13] ^ w[8] ^ w[2] ^ w[0]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[0];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[1] = ((w[14] ^ w[9] ^ w[3] ^ w[1]) << 1) |
               ((w[14] ^ w[9] ^ w[3] ^ w[1]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[1];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[2] = ((w[15] ^ w[10] ^ w[4] ^ w[2]) << 1) |
               ((w[15] ^ w[10] ^ w[4] ^ w[2]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[2];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[3] = ((w[0] ^ w[11] ^ w[5] ^ w[3]) << 1) |
               ((w[0] ^ w[11] ^ w[5] ^ w[3]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (~b & d)) + e + 0x5a827999u + w[3];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[4] = ((w[1] ^ w[12] ^ w[6] ^ w[4]) << 1) |
               ((w[1] ^ w[12] ^ w[6] ^ w[4]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[4];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[5] = ((w[2] ^ w[13] ^ w[7] ^ w[5]) << 1) |
               ((w[2] ^ w[13] ^ w[7] ^ w[5]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[5];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[6] = ((w[3] ^ w[14] ^ w[8] ^ w[6]) << 1) |
               ((w[3] ^ w[14] ^ w[8] ^ w[6]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[6];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[7] = ((w[4] ^ w[15] ^ w[9] ^ w[7]) << 1) |
               ((w[4] ^ w[15] ^ w[9] ^ w[7]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[7];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[8] = ((w[5] ^ w[0] ^ w[10] ^ w[8]) << 1) |
               ((w[5] ^ w[0] ^ w[10] ^ w[8]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[8];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[9] = ((w[6] ^ w[1] ^ w[11] ^ w[9]) << 1) |
               ((w[6] ^ w[1] ^ w[11] ^ w[9]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[9];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[10] = ((w[7] ^ w[2] ^ w[12] ^ w[10]) << 1) |
               ((w[7] ^ w[2] ^ w[12] ^ w[10]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[10];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[11] = ((w[8] ^ w[3] ^ w[13] ^ w[11]) << 1) |
               ((w[8] ^ w[3] ^ w[13] ^ w[11]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[11];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[12] = ((w[9] ^ w[4] ^ w[14] ^ w[12]) << 1) |
               ((w[9] ^ w[4] ^ w[14] ^ w[12]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[12];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[13] = ((w[10] ^ w[5] ^ w[15] ^ w[13]) << 1) |
               ((w[10] ^ w[5] ^ w[15] ^ w[13]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[13];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[14] = ((w[11] ^ w[6] ^ w[0] ^ w[14]) << 1) |
               ((w[11] ^ w[6] ^ w[0] ^ w[14]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[14];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[15] = ((w[12] ^ w[7] ^ w[1] ^ w[15]) << 1) |
               ((w[12] ^ w[7] ^ w[1] ^ w[15]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[15];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[0] = ((w[13] ^ w[8] ^ w[2] ^ w[0]) << 1) |
               ((w[13] ^ w[8] ^ w[2] ^ w[0]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[0];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[1] = ((w[14] ^ w[9] ^ w[3] ^ w[1]) << 1) |
               ((w[14] ^ w[9] ^ w[3] ^ w[1]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[1];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[2] = ((w[15] ^ w[10] ^ w[4] ^ w[2]) << 1) |
               ((w[15] ^ w[10] ^ w[4] ^ w[2]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[2];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[3] = ((w[0] ^ w[11] ^ w[5] ^ w[3]) << 1) |
               ((w[0] ^ w[11] ^ w[5] ^ w[3]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[3];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[4] = ((w[1] ^ w[12] ^ w[6] ^ w[4]) << 1) |
               ((w[1] ^ w[12] ^ w[6] ^ w[4]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[4];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[5] = ((w[2] ^ w[13] ^ w[7] ^ w[5]) << 1) |
               ((w[2] ^ w[13] ^ w[7] ^ w[5]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[5];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[6] = ((w[3] ^ w[14] ^ w[8] ^ w[6]) << 1) |
               ((w[3] ^ w[14] ^ w[8] ^ w[6]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[6];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[7] = ((w[4] ^ w[15] ^ w[9] ^ w[7]) << 1) |
               ((w[4] ^ w[15] ^ w[9] ^ w[7]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0x6ed9eba1u + w[7];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[8] = ((w[5] ^ w[0] ^ w[10] ^ w[8]) << 1) |
               ((w[5] ^ w[0] ^ w[10] ^ w[8]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[8];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[9] = ((w[6] ^ w[1] ^ w[11] ^ w[9]) << 1) |
               ((w[6] ^ w[1] ^ w[11] ^ w[9]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[9];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[10] = ((w[7] ^ w[2] ^ w[12] ^ w[10]) << 1) |
               ((w[7] ^ w[2] ^ w[12] ^ w[10]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[10];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[11] = ((w[8] ^ w[3] ^ w[13] ^ w[11]) << 1) |
               ((w[8] ^ w[3] ^ w[13] ^ w[11]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[11];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[12] = ((w[9] ^ w[4] ^ w[14] ^ w[12]) << 1) |
               ((w[9] ^ w[4] ^ w[14] ^ w[12]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[12];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[13] = ((w[10] ^ w[5] ^ w[15] ^ w[13]) << 1) |
               ((w[10] ^ w[5] ^ w[15] ^ w[13]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[13];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[14] = ((w[11] ^ w[6] ^ w[0] ^ w[14]) << 1) |
               ((w[11] ^ w[6] ^ w[0] ^ w[14]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[14];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[15] = ((w[12] ^ w[7] ^ w[1] ^ w[15]) << 1) |
               ((w[12] ^ w[7] ^ w[1] ^ w[15]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[15];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[0] = ((w[13] ^ w[8] ^ w[2] ^ w[0]) << 1) |
               ((w[13] ^ w[8] ^ w[2] ^ w[0]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[0];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[1] = ((w[14] ^ w[9] ^ w[3] ^ w[1]) << 1) |
               ((w[14] ^ w[9] ^ w[3] ^ w[1]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[1];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[2] = ((w[15] ^ w[10] ^ w[4] ^ w[2]) << 1) |
               ((w[15] ^ w[10] ^ w[4] ^ w[2]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[2];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[3] = ((w[0] ^ w[11] ^ w[5] ^ w[3]) << 1) |
               ((w[0] ^ w[11] ^ w[5] ^ w[3]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[3];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[4] = ((w[1] ^ w[12] ^ w[6] ^ w[4]) << 1) |
               ((w[1] ^ w[12] ^ w[6] ^ w[4]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[4];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[5] = ((w[2] ^ w[13] ^ w[7] ^ w[5]) << 1) |
               ((w[2] ^ w[13] ^ w[7] ^ w[5]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[5];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[6] = ((w[3] ^ w[14] ^ w[8] ^ w[6]) << 1) |
               ((w[3] ^ w[14] ^ w[8] ^ w[6]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[6];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[7] = ((w[4] ^ w[15] ^ w[9] ^ w[7]) << 1) |
               ((w[4] ^ w[15] ^ w[9] ^ w[7]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[7];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[8] = ((w[5] ^ w[0] ^ w[10] ^ w[8]) << 1) |
               ((w[5] ^ w[0] ^ w[10] ^ w[8]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[8];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[9] = ((w[6] ^ w[1] ^ w[11] ^ w[9]) << 1) |
               ((w[6] ^ w[1] ^ w[11] ^ w[9]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[9];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[10] = ((w[7] ^ w[2] ^ w[12] ^ w[10]) << 1) |
               ((w[7] ^ w[2] ^ w[12] ^ w[10]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[10];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[11] = ((w[8] ^ w[3] ^ w[13] ^ w[11]) << 1) |
               ((w[8] ^ w[3] ^ w[13] ^ w[11]) >> 31);
    t = ((a << 5) | (a >> 27)) + ((b & c) | (b & d) | (c & d)) + e + 0x8f1bbcdcu + w[11];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[12] = ((w[9] ^ w[4] ^ w[14] ^ w[12]) << 1) |
               ((w[9] ^ w[4] ^ w[14] ^ w[12]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[12];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[13] = ((w[10] ^ w[5] ^ w[15] ^ w[13]) << 1) |
               ((w[10] ^ w[5] ^ w[15] ^ w[13]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[13];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[14] = ((w[11] ^ w[6] ^ w[0] ^ w[14]) << 1) |
               ((w[11] ^ w[6] ^ w[0] ^ w[14]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[14];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[15] = ((w[12] ^ w[7] ^ w[1] ^ w[15]) << 1) |
               ((w[12] ^ w[7] ^ w[1] ^ w[15]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[15];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[0] = ((w[13] ^ w[8] ^ w[2] ^ w[0]) << 1) |
               ((w[13] ^ w[8] ^ w[2] ^ w[0]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[0];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[1] = ((w[14] ^ w[9] ^ w[3] ^ w[1]) << 1) |
               ((w[14] ^ w[9] ^ w[3] ^ w[1]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[1];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[2] = ((w[15] ^ w[10] ^ w[4] ^ w[2]) << 1) |
               ((w[15] ^ w[10] ^ w[4] ^ w[2]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[2];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[3] = ((w[0] ^ w[11] ^ w[5] ^ w[3]) << 1) |
               ((w[0] ^ w[11] ^ w[5] ^ w[3]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[3];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[4] = ((w[1] ^ w[12] ^ w[6] ^ w[4]) << 1) |
               ((w[1] ^ w[12] ^ w[6] ^ w[4]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[4];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[5] = ((w[2] ^ w[13] ^ w[7] ^ w[5]) << 1) |
               ((w[2] ^ w[13] ^ w[7] ^ w[5]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[5];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[6] = ((w[3] ^ w[14] ^ w[8] ^ w[6]) << 1) |
               ((w[3] ^ w[14] ^ w[8] ^ w[6]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[6];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[7] = ((w[4] ^ w[15] ^ w[9] ^ w[7]) << 1) |
               ((w[4] ^ w[15] ^ w[9] ^ w[7]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[7];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[8] = ((w[5] ^ w[0] ^ w[10] ^ w[8]) << 1) |
               ((w[5] ^ w[0] ^ w[10] ^ w[8]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[8];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[9] = ((w[6] ^ w[1] ^ w[11] ^ w[9]) << 1) |
               ((w[6] ^ w[1] ^ w[11] ^ w[9]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[9];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[10] = ((w[7] ^ w[2] ^ w[12] ^ w[10]) << 1) |
               ((w[7] ^ w[2] ^ w[12] ^ w[10]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[10];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[11] = ((w[8] ^ w[3] ^ w[13] ^ w[11]) << 1) |
               ((w[8] ^ w[3] ^ w[13] ^ w[11]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[11];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[12] = ((w[9] ^ w[4] ^ w[14] ^ w[12]) << 1) |
               ((w[9] ^ w[4] ^ w[14] ^ w[12]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[12];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[13] = ((w[10] ^ w[5] ^ w[15] ^ w[13]) << 1) |
               ((w[10] ^ w[5] ^ w[15] ^ w[13]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[13];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[14] = ((w[11] ^ w[6] ^ w[0] ^ w[14]) << 1) |
               ((w[11] ^ w[6] ^ w[0] ^ w[14]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[14];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    w[15] = ((w[12] ^ w[7] ^ w[1] ^ w[15]) << 1) |
               ((w[12] ^ w[7] ^ w[1] ^ w[15]) >> 31);
    t = ((a << 5) | (a >> 27)) + (b ^ c ^ d) + e + 0xca62c1d6u + w[15];
    e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = t;
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

static void sha1_hash(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    size_t off = 0;
    for (; off + 64 <= len; off += 64) sha1_block(h, data + off);
    uint8_t tail[128];
    size_t rem = len - off;
    memset(tail, 0, sizeof(tail));
    memcpy(tail, data + off, rem);
    tail[rem] = 0x80;
    size_t nb = rem + 9 <= 64 ? 1 : 2;
    wr64be(tail + nb * 64 - 8, (uint64_t)len * 8);
    for (size_t i = 0; i < nb; i++) sha1_block(h, tail + i * 64);
    for (int i = 0; i < 5; i++) wr32be(out + 4 * i, h[i]);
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

static void sha256_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = rd32be(p + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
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
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha256_hash(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    size_t off = 0;
    for (; off + 64 <= len; off += 64) sha256_block(h, data + off);
    uint8_t tail[128];
    size_t rem = len - off;
    memset(tail, 0, sizeof(tail));
    memcpy(tail, data + off, rem);
    tail[rem] = 0x80;
    size_t nb = rem + 9 <= 64 ? 1 : 2;
    wr64be(tail + nb * 64 - 8, (uint64_t)len * 8);
    for (size_t i = 0; i < nb; i++) sha256_block(h, tail + i * 64);
    for (int i = 0; i < 8; i++) wr32be(out + 4 * i, h[i]);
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
