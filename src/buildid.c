#include "tld.h"
#include <sys/random.h>
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define TLD_SHA1_X86 1
#include <immintrin.h>
#endif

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

static void md5_block(uint32_t *st, const uint8_t *p) {
    uint32_t a0 = st[0], b0 = st[1], c0 = st[2], d0 = st[3];
    uint32_t M[16];
    for (int i = 0; i < 16; i++) M[i] = rd32le(p + 4 * i);
    uint32_t A = a0, B = b0, C = c0, D = d0;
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
    memset(tail, 0, sizeof(tail));
    size_t rem = len - off;
    memcpy(tail, data + off, rem);
    tail[rem] = 0x80;
    size_t total = rem + 1 + 8 <= 64 ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) tail[total - 8 + i] = (uint8_t)(bits >> (8 * i));
    md5_block(st, tail);
    if (total == 128) md5_block(st, tail + 64);
    wr32le(out, st[0]); wr32le(out + 4, st[1]);
    wr32le(out + 8, st[2]); wr32le(out + 12, st[3]);
}

#define SHA1_ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define SHA1_F0(b, c, d) (((b) & ((c) ^ (d))) ^ (d))
#define SHA1_F1(b, c, d) ((b) ^ (c) ^ (d))
#define SHA1_F2(b, c, d) (((b) & (c)) | ((d) & ((b) | (c))))
#define SHA1_STEP(f, a, b, c, d, e, k, wv) do { \
    (e) += SHA1_F##f((b), (c), (d)) + SHA1_ROTL((a), 5) + (wv) + (k); \
    (b) = SHA1_ROTL((b), 30); \
} while (0)
#define SHA1_WUPD(i) (W[(i) & 15] = SHA1_ROTL(W[((i) - 3) & 15] ^ \
    W[((i) - 8) & 15] ^ W[((i) - 14) & 15] ^ W[((i) - 16) & 15], 1))
static void sha1_block(uint32_t *h, const uint8_t *p) {
    uint32_t W[16];
    for (int i = 0; i < 16; i++) W[i] = rd32be(p + 4 * i);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        SHA1_STEP(0, a, b, c, d, e, 0x5a827999u, W[0]);
        SHA1_STEP(0, e, a, b, c, d, 0x5a827999u, W[1]);
        SHA1_STEP(0, d, e, a, b, c, 0x5a827999u, W[2]);
        SHA1_STEP(0, c, d, e, a, b, 0x5a827999u, W[3]);
        SHA1_STEP(0, b, c, d, e, a, 0x5a827999u, W[4]);
        SHA1_STEP(0, a, b, c, d, e, 0x5a827999u, W[5]);
        SHA1_STEP(0, e, a, b, c, d, 0x5a827999u, W[6]);
        SHA1_STEP(0, d, e, a, b, c, 0x5a827999u, W[7]);
        SHA1_STEP(0, c, d, e, a, b, 0x5a827999u, W[8]);
        SHA1_STEP(0, b, c, d, e, a, 0x5a827999u, W[9]);
        SHA1_STEP(0, a, b, c, d, e, 0x5a827999u, W[10]);
        SHA1_STEP(0, e, a, b, c, d, 0x5a827999u, W[11]);
        SHA1_STEP(0, d, e, a, b, c, 0x5a827999u, W[12]);
        SHA1_STEP(0, c, d, e, a, b, 0x5a827999u, W[13]);
        SHA1_STEP(0, b, c, d, e, a, 0x5a827999u, W[14]);
        SHA1_STEP(0, a, b, c, d, e, 0x5a827999u, W[15]);
        SHA1_WUPD(16);
        SHA1_STEP(0, e, a, b, c, d, 0x5a827999u, W[0]);
        SHA1_WUPD(17);
        SHA1_STEP(0, d, e, a, b, c, 0x5a827999u, W[1]);
        SHA1_WUPD(18);
        SHA1_STEP(0, c, d, e, a, b, 0x5a827999u, W[2]);
        SHA1_WUPD(19);
        SHA1_STEP(0, b, c, d, e, a, 0x5a827999u, W[3]);
        SHA1_WUPD(20);
        SHA1_STEP(1, a, b, c, d, e, 0x6ed9eba1u, W[4]);
        SHA1_WUPD(21);
        SHA1_STEP(1, e, a, b, c, d, 0x6ed9eba1u, W[5]);
        SHA1_WUPD(22);
        SHA1_STEP(1, d, e, a, b, c, 0x6ed9eba1u, W[6]);
        SHA1_WUPD(23);
        SHA1_STEP(1, c, d, e, a, b, 0x6ed9eba1u, W[7]);
        SHA1_WUPD(24);
        SHA1_STEP(1, b, c, d, e, a, 0x6ed9eba1u, W[8]);
        SHA1_WUPD(25);
        SHA1_STEP(1, a, b, c, d, e, 0x6ed9eba1u, W[9]);
        SHA1_WUPD(26);
        SHA1_STEP(1, e, a, b, c, d, 0x6ed9eba1u, W[10]);
        SHA1_WUPD(27);
        SHA1_STEP(1, d, e, a, b, c, 0x6ed9eba1u, W[11]);
        SHA1_WUPD(28);
        SHA1_STEP(1, c, d, e, a, b, 0x6ed9eba1u, W[12]);
        SHA1_WUPD(29);
        SHA1_STEP(1, b, c, d, e, a, 0x6ed9eba1u, W[13]);
        SHA1_WUPD(30);
        SHA1_STEP(1, a, b, c, d, e, 0x6ed9eba1u, W[14]);
        SHA1_WUPD(31);
        SHA1_STEP(1, e, a, b, c, d, 0x6ed9eba1u, W[15]);
        SHA1_WUPD(32);
        SHA1_STEP(1, d, e, a, b, c, 0x6ed9eba1u, W[0]);
        SHA1_WUPD(33);
        SHA1_STEP(1, c, d, e, a, b, 0x6ed9eba1u, W[1]);
        SHA1_WUPD(34);
        SHA1_STEP(1, b, c, d, e, a, 0x6ed9eba1u, W[2]);
        SHA1_WUPD(35);
        SHA1_STEP(1, a, b, c, d, e, 0x6ed9eba1u, W[3]);
        SHA1_WUPD(36);
        SHA1_STEP(1, e, a, b, c, d, 0x6ed9eba1u, W[4]);
        SHA1_WUPD(37);
        SHA1_STEP(1, d, e, a, b, c, 0x6ed9eba1u, W[5]);
        SHA1_WUPD(38);
        SHA1_STEP(1, c, d, e, a, b, 0x6ed9eba1u, W[6]);
        SHA1_WUPD(39);
        SHA1_STEP(1, b, c, d, e, a, 0x6ed9eba1u, W[7]);
        SHA1_WUPD(40);
        SHA1_STEP(2, a, b, c, d, e, 0x8f1bbcdcu, W[8]);
        SHA1_WUPD(41);
        SHA1_STEP(2, e, a, b, c, d, 0x8f1bbcdcu, W[9]);
        SHA1_WUPD(42);
        SHA1_STEP(2, d, e, a, b, c, 0x8f1bbcdcu, W[10]);
        SHA1_WUPD(43);
        SHA1_STEP(2, c, d, e, a, b, 0x8f1bbcdcu, W[11]);
        SHA1_WUPD(44);
        SHA1_STEP(2, b, c, d, e, a, 0x8f1bbcdcu, W[12]);
        SHA1_WUPD(45);
        SHA1_STEP(2, a, b, c, d, e, 0x8f1bbcdcu, W[13]);
        SHA1_WUPD(46);
        SHA1_STEP(2, e, a, b, c, d, 0x8f1bbcdcu, W[14]);
        SHA1_WUPD(47);
        SHA1_STEP(2, d, e, a, b, c, 0x8f1bbcdcu, W[15]);
        SHA1_WUPD(48);
        SHA1_STEP(2, c, d, e, a, b, 0x8f1bbcdcu, W[0]);
        SHA1_WUPD(49);
        SHA1_STEP(2, b, c, d, e, a, 0x8f1bbcdcu, W[1]);
        SHA1_WUPD(50);
        SHA1_STEP(2, a, b, c, d, e, 0x8f1bbcdcu, W[2]);
        SHA1_WUPD(51);
        SHA1_STEP(2, e, a, b, c, d, 0x8f1bbcdcu, W[3]);
        SHA1_WUPD(52);
        SHA1_STEP(2, d, e, a, b, c, 0x8f1bbcdcu, W[4]);
        SHA1_WUPD(53);
        SHA1_STEP(2, c, d, e, a, b, 0x8f1bbcdcu, W[5]);
        SHA1_WUPD(54);
        SHA1_STEP(2, b, c, d, e, a, 0x8f1bbcdcu, W[6]);
        SHA1_WUPD(55);
        SHA1_STEP(2, a, b, c, d, e, 0x8f1bbcdcu, W[7]);
        SHA1_WUPD(56);
        SHA1_STEP(2, e, a, b, c, d, 0x8f1bbcdcu, W[8]);
        SHA1_WUPD(57);
        SHA1_STEP(2, d, e, a, b, c, 0x8f1bbcdcu, W[9]);
        SHA1_WUPD(58);
        SHA1_STEP(2, c, d, e, a, b, 0x8f1bbcdcu, W[10]);
        SHA1_WUPD(59);
        SHA1_STEP(2, b, c, d, e, a, 0x8f1bbcdcu, W[11]);
        SHA1_WUPD(60);
        SHA1_STEP(1, a, b, c, d, e, 0xca62c1d6u, W[12]);
        SHA1_WUPD(61);
        SHA1_STEP(1, e, a, b, c, d, 0xca62c1d6u, W[13]);
        SHA1_WUPD(62);
        SHA1_STEP(1, d, e, a, b, c, 0xca62c1d6u, W[14]);
        SHA1_WUPD(63);
        SHA1_STEP(1, c, d, e, a, b, 0xca62c1d6u, W[15]);
        SHA1_WUPD(64);
        SHA1_STEP(1, b, c, d, e, a, 0xca62c1d6u, W[0]);
        SHA1_WUPD(65);
        SHA1_STEP(1, a, b, c, d, e, 0xca62c1d6u, W[1]);
        SHA1_WUPD(66);
        SHA1_STEP(1, e, a, b, c, d, 0xca62c1d6u, W[2]);
        SHA1_WUPD(67);
        SHA1_STEP(1, d, e, a, b, c, 0xca62c1d6u, W[3]);
        SHA1_WUPD(68);
        SHA1_STEP(1, c, d, e, a, b, 0xca62c1d6u, W[4]);
        SHA1_WUPD(69);
        SHA1_STEP(1, b, c, d, e, a, 0xca62c1d6u, W[5]);
        SHA1_WUPD(70);
        SHA1_STEP(1, a, b, c, d, e, 0xca62c1d6u, W[6]);
        SHA1_WUPD(71);
        SHA1_STEP(1, e, a, b, c, d, 0xca62c1d6u, W[7]);
        SHA1_WUPD(72);
        SHA1_STEP(1, d, e, a, b, c, 0xca62c1d6u, W[8]);
        SHA1_WUPD(73);
        SHA1_STEP(1, c, d, e, a, b, 0xca62c1d6u, W[9]);
        SHA1_WUPD(74);
        SHA1_STEP(1, b, c, d, e, a, 0xca62c1d6u, W[10]);
        SHA1_WUPD(75);
        SHA1_STEP(1, a, b, c, d, e, 0xca62c1d6u, W[11]);
        SHA1_WUPD(76);
        SHA1_STEP(1, e, a, b, c, d, 0xca62c1d6u, W[12]);
        SHA1_WUPD(77);
        SHA1_STEP(1, d, e, a, b, c, 0xca62c1d6u, W[13]);
        SHA1_WUPD(78);
        SHA1_STEP(1, c, d, e, a, b, 0xca62c1d6u, W[14]);
        SHA1_WUPD(79);
        SHA1_STEP(1, b, c, d, e, a, 0xca62c1d6u, W[15]);
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

#ifdef TLD_SHA1_X86
/* SSSE3 message schedule interleaved with the scalar round chain: four
 * schedule words are produced at a time while the four preceding rounds
 * drain, which keeps the serial round dependency off the schedule. */
__attribute__((target("ssse3,sse4.1")))
static void sha1_block_ssse3(uint32_t *h, const uint8_t *p) {
    __m128i shuf = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    __m128i w0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)p), shuf);
    __m128i w1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 16)), shuf);
    __m128i w2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 32)), shuf);
    __m128i w3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 48)), shuf);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
#define TLD_SHA1_SCHED() do { \
        __m128i A = w0; \
        __m128i B = _mm_alignr_epi8(w1, w0, 8); \
        __m128i Cc = w2; \
        __m128i z = _mm_xor_si128(_mm_xor_si128(A, B), Cc); \
        __m128i D = _mm_alignr_epi8(w3, w3, 4); \
        __m128i x = _mm_xor_si128(z, D); \
        __m128i r = _mm_or_si128(_mm_slli_epi32(x, 1), _mm_srli_epi32(x, 31)); \
        __m128i z3 = _mm_shuffle_epi32(z, 0xFF); \
        __m128i r0 = _mm_shuffle_epi32(r, 0x00); \
        __m128i fix = _mm_xor_si128(z3, r0); \
        fix = _mm_or_si128(_mm_slli_epi32(fix, 1), _mm_srli_epi32(fix, 31)); \
        r = _mm_blend_epi16(r, fix, 0xC0); \
        w0 = w1; w1 = w2; w2 = w3; w3 = r; \
    } while (0)
#define TLD_SHA1_RND(f, k, wv) do { \
        uint32_t t = SHA1_F##f(b, c, d) + SHA1_ROTL(a, 5) + e + (k) + (wv); \
        e = d; d = c; c = SHA1_ROTL(b, 30); b = a; a = t; \
    } while (0)
#define TLD_SHA1_G4(f, k) do { \
        uint32_t wv[4] __attribute__((aligned(16))); \
        _mm_store_si128((__m128i *)wv, w0); \
        TLD_SHA1_RND(f, k, wv[0]); TLD_SHA1_RND(f, k, wv[1]); \
        TLD_SHA1_RND(f, k, wv[2]); TLD_SHA1_RND(f, k, wv[3]); \
        TLD_SHA1_SCHED(); \
    } while (0)
    TLD_SHA1_G4(0, 0x5a827999u); TLD_SHA1_G4(0, 0x5a827999u); TLD_SHA1_G4(0, 0x5a827999u);
    TLD_SHA1_G4(0, 0x5a827999u); TLD_SHA1_G4(0, 0x5a827999u);
    TLD_SHA1_G4(1, 0x6ed9eba1u); TLD_SHA1_G4(1, 0x6ed9eba1u); TLD_SHA1_G4(1, 0x6ed9eba1u);
    TLD_SHA1_G4(1, 0x6ed9eba1u); TLD_SHA1_G4(1, 0x6ed9eba1u);
    TLD_SHA1_G4(2, 0x8f1bbcdcu); TLD_SHA1_G4(2, 0x8f1bbcdcu); TLD_SHA1_G4(2, 0x8f1bbcdcu);
    TLD_SHA1_G4(2, 0x8f1bbcdcu); TLD_SHA1_G4(2, 0x8f1bbcdcu);
    TLD_SHA1_G4(1, 0xca62c1d6u); TLD_SHA1_G4(1, 0xca62c1d6u); TLD_SHA1_G4(1, 0xca62c1d6u);
    TLD_SHA1_G4(1, 0xca62c1d6u);
    {
        uint32_t wv[4] __attribute__((aligned(16)));
        _mm_store_si128((__m128i *)wv, w0);
        TLD_SHA1_RND(1, 0xca62c1d6u, wv[0]); TLD_SHA1_RND(1, 0xca62c1d6u, wv[1]);
        TLD_SHA1_RND(1, 0xca62c1d6u, wv[2]); TLD_SHA1_RND(1, 0xca62c1d6u, wv[3]);
    }
#undef TLD_SHA1_G4
#undef TLD_SHA1_RND
#undef TLD_SHA1_SCHED
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

__attribute__((target("ssse3,sse4.1")))
static void sha1_blocks_ssse3(uint32_t *h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) sha1_block_ssse3(h, p + 64 * i);
}
#endif

#ifdef TLD_SHA1_X86
/* Four independent SHA-1 streams in one SSE register, schedule updates
 * interleaved with the round chain so the message expansion hides in the
 * round latency. */
__attribute__((target("ssse3")))
static void sha1_blocks4_ssse3(uint32_t h[4][5], const uint8_t *p0,
                               const uint8_t *p1, const uint8_t *p2,
                               const uint8_t *p3, size_t nblk) {
    const __m128i shuf = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8,
                                       15, 14, 13, 12);
    __m128i a = _mm_setr_epi32((int)h[0][0], (int)h[1][0], (int)h[2][0], (int)h[3][0]);
    __m128i b = _mm_setr_epi32((int)h[0][1], (int)h[1][1], (int)h[2][1], (int)h[3][1]);
    __m128i c = _mm_setr_epi32((int)h[0][2], (int)h[1][2], (int)h[2][2], (int)h[3][2]);
    __m128i d = _mm_setr_epi32((int)h[0][3], (int)h[1][3], (int)h[2][3], (int)h[3][3]);
    __m128i e = _mm_setr_epi32((int)h[0][4], (int)h[1][4], (int)h[2][4], (int)h[3][4]);
    __m128i A = a, B = b, C = c, D = d, E = e;
    for (size_t blk = 0; blk < nblk; blk++) {
        __m128i w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15;
        {
            size_t off = blk * 64;
            __m128i v0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p0 + off)), shuf);
            __m128i v1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p1 + off)), shuf);
            __m128i v2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p2 + off)), shuf);
            __m128i v3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p3 + off)), shuf);
            __m128i t0 = _mm_unpacklo_epi32(v0, v1), t1 = _mm_unpacklo_epi32(v2, v3);
            __m128i t2 = _mm_unpackhi_epi32(v0, v1), t3 = _mm_unpackhi_epi32(v2, v3);
            w0 = _mm_unpacklo_epi64(t0, t1); w1 = _mm_unpackhi_epi64(t0, t1);
            w2 = _mm_unpacklo_epi64(t2, t3); w3 = _mm_unpackhi_epi64(t2, t3);
        }
        {
            size_t off = blk * 64 + 16;
            __m128i v0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p0 + off)), shuf);
            __m128i v1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p1 + off)), shuf);
            __m128i v2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p2 + off)), shuf);
            __m128i v3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p3 + off)), shuf);
            __m128i t0 = _mm_unpacklo_epi32(v0, v1), t1 = _mm_unpacklo_epi32(v2, v3);
            __m128i t2 = _mm_unpackhi_epi32(v0, v1), t3 = _mm_unpackhi_epi32(v2, v3);
            w4 = _mm_unpacklo_epi64(t0, t1); w5 = _mm_unpackhi_epi64(t0, t1);
            w6 = _mm_unpacklo_epi64(t2, t3); w7 = _mm_unpackhi_epi64(t2, t3);
        }
        {
            size_t off = blk * 64 + 32;
            __m128i v0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p0 + off)), shuf);
            __m128i v1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p1 + off)), shuf);
            __m128i v2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p2 + off)), shuf);
            __m128i v3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p3 + off)), shuf);
            __m128i t0 = _mm_unpacklo_epi32(v0, v1), t1 = _mm_unpacklo_epi32(v2, v3);
            __m128i t2 = _mm_unpackhi_epi32(v0, v1), t3 = _mm_unpackhi_epi32(v2, v3);
            w8 = _mm_unpacklo_epi64(t0, t1); w9 = _mm_unpackhi_epi64(t0, t1);
            w10 = _mm_unpacklo_epi64(t2, t3); w11 = _mm_unpackhi_epi64(t2, t3);
        }
        {
            size_t off = blk * 64 + 48;
            __m128i v0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p0 + off)), shuf);
            __m128i v1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p1 + off)), shuf);
            __m128i v2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p2 + off)), shuf);
            __m128i v3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p3 + off)), shuf);
            __m128i t0 = _mm_unpacklo_epi32(v0, v1), t1 = _mm_unpacklo_epi32(v2, v3);
            __m128i t2 = _mm_unpackhi_epi32(v0, v1), t3 = _mm_unpackhi_epi32(v2, v3);
            w12 = _mm_unpacklo_epi64(t0, t1); w13 = _mm_unpackhi_epi64(t0, t1);
            w14 = _mm_unpacklo_epi64(t2, t3); w15 = _mm_unpackhi_epi64(t2, t3);
        }
        __m128i st0 = A, st1 = B, st2 = C, st3 = D, st4 = E;
        __m128i va = st0, vb = st1, vc = st2, vd = st3, ve = st4;
#define SHA1_R4(fn, kk, wi, a_, b_, c_, d_, e_) do { \
        __m128i t_ = _mm_add_epi32(_mm_or_si128(_mm_slli_epi32((a_), 5), _mm_srli_epi32((a_), 27)), \
                                     fn((b_), (c_), (d_))); \
        t_ = _mm_add_epi32(t_, _mm_add_epi32((e_), _mm_add_epi32((wi), _mm_set1_epi32((int)(kk))))); \
        (e_) = t_; \
        (b_) = _mm_or_si128(_mm_slli_epi32((b_), 30), _mm_srli_epi32((b_), 2)); \
    } while (0)
#define SHA1_X4(dst, x1, x2, x3, x4) do { \
        __m128i x_ = _mm_xor_si128(_mm_xor_si128((x1), (x2)), _mm_xor_si128((x3), (x4))); \
        (dst) = _mm_or_si128(_mm_slli_epi32(x_, 1), _mm_srli_epi32(x_, 31)); \
    } while (0)
#define FV0(B, C, D) _mm_xor_si128(_mm_and_si128((B), _mm_xor_si128((C), (D))), (D))
#define FV1(B, C, D) _mm_xor_si128(_mm_xor_si128((B), (C)), (D))
#define FV2(B, C, D) _mm_or_si128(_mm_and_si128((B), (C)), _mm_and_si128((D), _mm_or_si128((B), (C))))
        SHA1_R4(FV0, 0x5a827999u, w0, va, vb, vc, vd, ve);
        SHA1_X4(w0, w13, w8, w2, w0);
        SHA1_R4(FV0, 0x5a827999u, w1, ve, va, vb, vc, vd);
        SHA1_X4(w1, w14, w9, w3, w1);
        SHA1_R4(FV0, 0x5a827999u, w2, vd, ve, va, vb, vc);
        SHA1_X4(w2, w15, w10, w4, w2);
        SHA1_R4(FV0, 0x5a827999u, w3, vc, vd, ve, va, vb);
        SHA1_X4(w3, w0, w11, w5, w3);
        SHA1_R4(FV0, 0x5a827999u, w4, vb, vc, vd, ve, va);
        SHA1_X4(w4, w1, w12, w6, w4);
        SHA1_R4(FV0, 0x5a827999u, w5, va, vb, vc, vd, ve);
        SHA1_X4(w5, w2, w13, w7, w5);
        SHA1_R4(FV0, 0x5a827999u, w6, ve, va, vb, vc, vd);
        SHA1_X4(w6, w3, w14, w8, w6);
        SHA1_R4(FV0, 0x5a827999u, w7, vd, ve, va, vb, vc);
        SHA1_X4(w7, w4, w15, w9, w7);
        SHA1_R4(FV0, 0x5a827999u, w8, vc, vd, ve, va, vb);
        SHA1_X4(w8, w5, w0, w10, w8);
        SHA1_R4(FV0, 0x5a827999u, w9, vb, vc, vd, ve, va);
        SHA1_X4(w9, w6, w1, w11, w9);
        SHA1_R4(FV0, 0x5a827999u, w10, va, vb, vc, vd, ve);
        SHA1_X4(w10, w7, w2, w12, w10);
        SHA1_R4(FV0, 0x5a827999u, w11, ve, va, vb, vc, vd);
        SHA1_X4(w11, w8, w3, w13, w11);
        SHA1_R4(FV0, 0x5a827999u, w12, vd, ve, va, vb, vc);
        SHA1_X4(w12, w9, w4, w14, w12);
        SHA1_R4(FV0, 0x5a827999u, w13, vc, vd, ve, va, vb);
        SHA1_X4(w13, w10, w5, w15, w13);
        SHA1_R4(FV0, 0x5a827999u, w14, vb, vc, vd, ve, va);
        SHA1_X4(w14, w11, w6, w0, w14);
        SHA1_R4(FV0, 0x5a827999u, w15, va, vb, vc, vd, ve);
        SHA1_X4(w15, w12, w7, w1, w15);
        SHA1_R4(FV0, 0x5a827999u, w0, ve, va, vb, vc, vd);
        SHA1_X4(w0, w13, w8, w2, w0);
        SHA1_R4(FV0, 0x5a827999u, w1, vd, ve, va, vb, vc);
        SHA1_X4(w1, w14, w9, w3, w1);
        SHA1_R4(FV0, 0x5a827999u, w2, vc, vd, ve, va, vb);
        SHA1_X4(w2, w15, w10, w4, w2);
        SHA1_R4(FV0, 0x5a827999u, w3, vb, vc, vd, ve, va);
        SHA1_X4(w3, w0, w11, w5, w3);
        SHA1_R4(FV1, 0x6ed9eba1u, w4, va, vb, vc, vd, ve);
        SHA1_X4(w4, w1, w12, w6, w4);
        SHA1_R4(FV1, 0x6ed9eba1u, w5, ve, va, vb, vc, vd);
        SHA1_X4(w5, w2, w13, w7, w5);
        SHA1_R4(FV1, 0x6ed9eba1u, w6, vd, ve, va, vb, vc);
        SHA1_X4(w6, w3, w14, w8, w6);
        SHA1_R4(FV1, 0x6ed9eba1u, w7, vc, vd, ve, va, vb);
        SHA1_X4(w7, w4, w15, w9, w7);
        SHA1_R4(FV1, 0x6ed9eba1u, w8, vb, vc, vd, ve, va);
        SHA1_X4(w8, w5, w0, w10, w8);
        SHA1_R4(FV1, 0x6ed9eba1u, w9, va, vb, vc, vd, ve);
        SHA1_X4(w9, w6, w1, w11, w9);
        SHA1_R4(FV1, 0x6ed9eba1u, w10, ve, va, vb, vc, vd);
        SHA1_X4(w10, w7, w2, w12, w10);
        SHA1_R4(FV1, 0x6ed9eba1u, w11, vd, ve, va, vb, vc);
        SHA1_X4(w11, w8, w3, w13, w11);
        SHA1_R4(FV1, 0x6ed9eba1u, w12, vc, vd, ve, va, vb);
        SHA1_X4(w12, w9, w4, w14, w12);
        SHA1_R4(FV1, 0x6ed9eba1u, w13, vb, vc, vd, ve, va);
        SHA1_X4(w13, w10, w5, w15, w13);
        SHA1_R4(FV1, 0x6ed9eba1u, w14, va, vb, vc, vd, ve);
        SHA1_X4(w14, w11, w6, w0, w14);
        SHA1_R4(FV1, 0x6ed9eba1u, w15, ve, va, vb, vc, vd);
        SHA1_X4(w15, w12, w7, w1, w15);
        SHA1_R4(FV1, 0x6ed9eba1u, w0, vd, ve, va, vb, vc);
        SHA1_X4(w0, w13, w8, w2, w0);
        SHA1_R4(FV1, 0x6ed9eba1u, w1, vc, vd, ve, va, vb);
        SHA1_X4(w1, w14, w9, w3, w1);
        SHA1_R4(FV1, 0x6ed9eba1u, w2, vb, vc, vd, ve, va);
        SHA1_X4(w2, w15, w10, w4, w2);
        SHA1_R4(FV1, 0x6ed9eba1u, w3, va, vb, vc, vd, ve);
        SHA1_X4(w3, w0, w11, w5, w3);
        SHA1_R4(FV1, 0x6ed9eba1u, w4, ve, va, vb, vc, vd);
        SHA1_X4(w4, w1, w12, w6, w4);
        SHA1_R4(FV1, 0x6ed9eba1u, w5, vd, ve, va, vb, vc);
        SHA1_X4(w5, w2, w13, w7, w5);
        SHA1_R4(FV1, 0x6ed9eba1u, w6, vc, vd, ve, va, vb);
        SHA1_X4(w6, w3, w14, w8, w6);
        SHA1_R4(FV1, 0x6ed9eba1u, w7, vb, vc, vd, ve, va);
        SHA1_X4(w7, w4, w15, w9, w7);
        SHA1_R4(FV2, 0x8f1bbcdcu, w8, va, vb, vc, vd, ve);
        SHA1_X4(w8, w5, w0, w10, w8);
        SHA1_R4(FV2, 0x8f1bbcdcu, w9, ve, va, vb, vc, vd);
        SHA1_X4(w9, w6, w1, w11, w9);
        SHA1_R4(FV2, 0x8f1bbcdcu, w10, vd, ve, va, vb, vc);
        SHA1_X4(w10, w7, w2, w12, w10);
        SHA1_R4(FV2, 0x8f1bbcdcu, w11, vc, vd, ve, va, vb);
        SHA1_X4(w11, w8, w3, w13, w11);
        SHA1_R4(FV2, 0x8f1bbcdcu, w12, vb, vc, vd, ve, va);
        SHA1_X4(w12, w9, w4, w14, w12);
        SHA1_R4(FV2, 0x8f1bbcdcu, w13, va, vb, vc, vd, ve);
        SHA1_X4(w13, w10, w5, w15, w13);
        SHA1_R4(FV2, 0x8f1bbcdcu, w14, ve, va, vb, vc, vd);
        SHA1_X4(w14, w11, w6, w0, w14);
        SHA1_R4(FV2, 0x8f1bbcdcu, w15, vd, ve, va, vb, vc);
        SHA1_X4(w15, w12, w7, w1, w15);
        SHA1_R4(FV2, 0x8f1bbcdcu, w0, vc, vd, ve, va, vb);
        SHA1_X4(w0, w13, w8, w2, w0);
        SHA1_R4(FV2, 0x8f1bbcdcu, w1, vb, vc, vd, ve, va);
        SHA1_X4(w1, w14, w9, w3, w1);
        SHA1_R4(FV2, 0x8f1bbcdcu, w2, va, vb, vc, vd, ve);
        SHA1_X4(w2, w15, w10, w4, w2);
        SHA1_R4(FV2, 0x8f1bbcdcu, w3, ve, va, vb, vc, vd);
        SHA1_X4(w3, w0, w11, w5, w3);
        SHA1_R4(FV2, 0x8f1bbcdcu, w4, vd, ve, va, vb, vc);
        SHA1_X4(w4, w1, w12, w6, w4);
        SHA1_R4(FV2, 0x8f1bbcdcu, w5, vc, vd, ve, va, vb);
        SHA1_X4(w5, w2, w13, w7, w5);
        SHA1_R4(FV2, 0x8f1bbcdcu, w6, vb, vc, vd, ve, va);
        SHA1_X4(w6, w3, w14, w8, w6);
        SHA1_R4(FV2, 0x8f1bbcdcu, w7, va, vb, vc, vd, ve);
        SHA1_X4(w7, w4, w15, w9, w7);
        SHA1_R4(FV2, 0x8f1bbcdcu, w8, ve, va, vb, vc, vd);
        SHA1_X4(w8, w5, w0, w10, w8);
        SHA1_R4(FV2, 0x8f1bbcdcu, w9, vd, ve, va, vb, vc);
        SHA1_X4(w9, w6, w1, w11, w9);
        SHA1_R4(FV2, 0x8f1bbcdcu, w10, vc, vd, ve, va, vb);
        SHA1_X4(w10, w7, w2, w12, w10);
        SHA1_R4(FV2, 0x8f1bbcdcu, w11, vb, vc, vd, ve, va);
        SHA1_X4(w11, w8, w3, w13, w11);
        SHA1_R4(FV1, 0xca62c1d6u, w12, va, vb, vc, vd, ve);
        SHA1_X4(w12, w9, w4, w14, w12);
        SHA1_R4(FV1, 0xca62c1d6u, w13, ve, va, vb, vc, vd);
        SHA1_X4(w13, w10, w5, w15, w13);
        SHA1_R4(FV1, 0xca62c1d6u, w14, vd, ve, va, vb, vc);
        SHA1_X4(w14, w11, w6, w0, w14);
        SHA1_R4(FV1, 0xca62c1d6u, w15, vc, vd, ve, va, vb);
        SHA1_X4(w15, w12, w7, w1, w15);
        SHA1_R4(FV1, 0xca62c1d6u, w0, vb, vc, vd, ve, va);
        SHA1_R4(FV1, 0xca62c1d6u, w1, va, vb, vc, vd, ve);
        SHA1_R4(FV1, 0xca62c1d6u, w2, ve, va, vb, vc, vd);
        SHA1_R4(FV1, 0xca62c1d6u, w3, vd, ve, va, vb, vc);
        SHA1_R4(FV1, 0xca62c1d6u, w4, vc, vd, ve, va, vb);
        SHA1_R4(FV1, 0xca62c1d6u, w5, vb, vc, vd, ve, va);
        SHA1_R4(FV1, 0xca62c1d6u, w6, va, vb, vc, vd, ve);
        SHA1_R4(FV1, 0xca62c1d6u, w7, ve, va, vb, vc, vd);
        SHA1_R4(FV1, 0xca62c1d6u, w8, vd, ve, va, vb, vc);
        SHA1_R4(FV1, 0xca62c1d6u, w9, vc, vd, ve, va, vb);
        SHA1_R4(FV1, 0xca62c1d6u, w10, vb, vc, vd, ve, va);
        SHA1_R4(FV1, 0xca62c1d6u, w11, va, vb, vc, vd, ve);
        SHA1_R4(FV1, 0xca62c1d6u, w12, ve, va, vb, vc, vd);
        SHA1_R4(FV1, 0xca62c1d6u, w13, vd, ve, va, vb, vc);
        SHA1_R4(FV1, 0xca62c1d6u, w14, vc, vd, ve, va, vb);
        SHA1_R4(FV1, 0xca62c1d6u, w15, vb, vc, vd, ve, va);
        A = _mm_add_epi32(A, va);
        B = _mm_add_epi32(B, vb);
        C = _mm_add_epi32(C, vc);
        D = _mm_add_epi32(D, vd);
        E = _mm_add_epi32(E, ve);
#undef SHA1_R4
#undef SHA1_X4
#undef FV0
#undef FV1
#undef FV2
    }
    uint32_t v[4] __attribute__((aligned(16)));
    _mm_store_si128((__m128i *)v, A); for (int i = 0; i < 4; i++) h[i][0] = v[i];
    _mm_store_si128((__m128i *)v, B); for (int i = 0; i < 4; i++) h[i][1] = v[i];
    _mm_store_si128((__m128i *)v, C); for (int i = 0; i < 4; i++) h[i][2] = v[i];
    _mm_store_si128((__m128i *)v, D); for (int i = 0; i < 4; i++) h[i][3] = v[i];
    _mm_store_si128((__m128i *)v, E); for (int i = 0; i < 4; i++) h[i][4] = v[i];
}

/* SHA-1 over eight blocks at a time: AVX2 expands the message schedule
 * for all eight blocks in parallel (one 32-byte vector per W index) and
 * each block then runs its serial scalar round chain from its own
 * column of the schedule table. */
#define TLD_SHA1_AVX2_MASK \
    _mm256_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, \
                     3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12)
#define TLD_SHA1_AVX2_SCHED(x3, x8, x14, x16, slot) do { \
    __m256i t_ = _mm256_xor_si256(_mm256_xor_si256((x3), (x8)), \
                                  _mm256_xor_si256((x14), (x16))); \
    t_ = _mm256_or_si256(_mm256_slli_epi32(t_, 1), _mm256_srli_epi32(t_, 31)); \
    (x16) = t_; \
    _mm256_storeu_si256((__m256i *)W[slot], t_); \
} while (0)

__attribute__((target("avx2")))
static void sha1_blocks_avx2(uint32_t *h, const uint8_t *p, size_t ngroups) {
    const __m256i mask = TLD_SHA1_AVX2_MASK;
    for (size_t g = 0; g < ngroups; g++, p += 512) {
        uint32_t W[80][8] __attribute__((aligned(32)));
        __m256i v0 = _mm256_setzero_si256(), v1 = v0, v2 = v0, v3 = v0;
        __m256i v4 = v0, v5 = v0, v6 = v0, v7 = v0;
        __m256i v8 = v0, v9 = v0, v10 = v0, v11 = v0;
        __m256i v12 = v0, v13 = v0, v14 = v0, v15 = v0;
        {
            __m256i a0 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 0 + 0)), mask);
            __m256i a1 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 1 + 0)), mask);
            __m256i a2 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 2 + 0)), mask);
            __m256i a3 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 3 + 0)), mask);
            __m256i a4 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 4 + 0)), mask);
            __m256i a5 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 5 + 0)), mask);
            __m256i a6 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 6 + 0)), mask);
            __m256i a7 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 7 + 0)), mask);
            __m256i s0 = _mm256_unpacklo_epi32(a0, a1), s1 = _mm256_unpackhi_epi32(a0, a1);
            __m256i s2 = _mm256_unpacklo_epi32(a2, a3), s3 = _mm256_unpackhi_epi32(a2, a3);
            __m256i s4 = _mm256_unpacklo_epi32(a4, a5), s5 = _mm256_unpackhi_epi32(a4, a5);
            __m256i s6 = _mm256_unpacklo_epi32(a6, a7), s7 = _mm256_unpackhi_epi32(a6, a7);
            __m256i t0 = _mm256_unpacklo_epi64(s0, s2), t1 = _mm256_unpackhi_epi64(s0, s2);
            __m256i t2 = _mm256_unpacklo_epi64(s1, s3), t3 = _mm256_unpackhi_epi64(s1, s3);
            __m256i t4 = _mm256_unpacklo_epi64(s4, s6), t5 = _mm256_unpackhi_epi64(s4, s6);
            __m256i t6 = _mm256_unpacklo_epi64(s5, s7), t7 = _mm256_unpackhi_epi64(s5, s7);
            v0 = _mm256_permute2x128_si256(t0, t4, 0x20);
            _mm256_storeu_si256((__m256i *)W[0], v0);
            v1 = _mm256_permute2x128_si256(t1, t5, 0x20);
            _mm256_storeu_si256((__m256i *)W[1], v1);
            v2 = _mm256_permute2x128_si256(t2, t6, 0x20);
            _mm256_storeu_si256((__m256i *)W[2], v2);
            v3 = _mm256_permute2x128_si256(t3, t7, 0x20);
            _mm256_storeu_si256((__m256i *)W[3], v3);
            v4 = _mm256_permute2x128_si256(t0, t4, 0x31);
            _mm256_storeu_si256((__m256i *)W[4], v4);
            v5 = _mm256_permute2x128_si256(t1, t5, 0x31);
            _mm256_storeu_si256((__m256i *)W[5], v5);
            v6 = _mm256_permute2x128_si256(t2, t6, 0x31);
            _mm256_storeu_si256((__m256i *)W[6], v6);
            v7 = _mm256_permute2x128_si256(t3, t7, 0x31);
            _mm256_storeu_si256((__m256i *)W[7], v7);
        }
        {
            __m256i a0 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 0 + 32)), mask);
            __m256i a1 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 1 + 32)), mask);
            __m256i a2 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 2 + 32)), mask);
            __m256i a3 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 3 + 32)), mask);
            __m256i a4 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 4 + 32)), mask);
            __m256i a5 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 5 + 32)), mask);
            __m256i a6 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 6 + 32)), mask);
            __m256i a7 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(p + 64 * 7 + 32)), mask);
            __m256i s0 = _mm256_unpacklo_epi32(a0, a1), s1 = _mm256_unpackhi_epi32(a0, a1);
            __m256i s2 = _mm256_unpacklo_epi32(a2, a3), s3 = _mm256_unpackhi_epi32(a2, a3);
            __m256i s4 = _mm256_unpacklo_epi32(a4, a5), s5 = _mm256_unpackhi_epi32(a4, a5);
            __m256i s6 = _mm256_unpacklo_epi32(a6, a7), s7 = _mm256_unpackhi_epi32(a6, a7);
            __m256i t0 = _mm256_unpacklo_epi64(s0, s2), t1 = _mm256_unpackhi_epi64(s0, s2);
            __m256i t2 = _mm256_unpacklo_epi64(s1, s3), t3 = _mm256_unpackhi_epi64(s1, s3);
            __m256i t4 = _mm256_unpacklo_epi64(s4, s6), t5 = _mm256_unpackhi_epi64(s4, s6);
            __m256i t6 = _mm256_unpacklo_epi64(s5, s7), t7 = _mm256_unpackhi_epi64(s5, s7);
            v8 = _mm256_permute2x128_si256(t0, t4, 0x20);
            _mm256_storeu_si256((__m256i *)W[8], v8);
            v9 = _mm256_permute2x128_si256(t1, t5, 0x20);
            _mm256_storeu_si256((__m256i *)W[9], v9);
            v10 = _mm256_permute2x128_si256(t2, t6, 0x20);
            _mm256_storeu_si256((__m256i *)W[10], v10);
            v11 = _mm256_permute2x128_si256(t3, t7, 0x20);
            _mm256_storeu_si256((__m256i *)W[11], v11);
            v12 = _mm256_permute2x128_si256(t0, t4, 0x31);
            _mm256_storeu_si256((__m256i *)W[12], v12);
            v13 = _mm256_permute2x128_si256(t1, t5, 0x31);
            _mm256_storeu_si256((__m256i *)W[13], v13);
            v14 = _mm256_permute2x128_si256(t2, t6, 0x31);
            _mm256_storeu_si256((__m256i *)W[14], v14);
            v15 = _mm256_permute2x128_si256(t3, t7, 0x31);
            _mm256_storeu_si256((__m256i *)W[15], v15);
        }
        TLD_SHA1_AVX2_SCHED(v13, v8, v2, v0, 16);
        TLD_SHA1_AVX2_SCHED(v14, v9, v3, v1, 17);
        TLD_SHA1_AVX2_SCHED(v15, v10, v4, v2, 18);
        TLD_SHA1_AVX2_SCHED(v0, v11, v5, v3, 19);
        TLD_SHA1_AVX2_SCHED(v1, v12, v6, v4, 20);
        TLD_SHA1_AVX2_SCHED(v2, v13, v7, v5, 21);
        TLD_SHA1_AVX2_SCHED(v3, v14, v8, v6, 22);
        TLD_SHA1_AVX2_SCHED(v4, v15, v9, v7, 23);
        TLD_SHA1_AVX2_SCHED(v5, v0, v10, v8, 24);
        TLD_SHA1_AVX2_SCHED(v6, v1, v11, v9, 25);
        TLD_SHA1_AVX2_SCHED(v7, v2, v12, v10, 26);
        TLD_SHA1_AVX2_SCHED(v8, v3, v13, v11, 27);
        TLD_SHA1_AVX2_SCHED(v9, v4, v14, v12, 28);
        TLD_SHA1_AVX2_SCHED(v10, v5, v15, v13, 29);
        TLD_SHA1_AVX2_SCHED(v11, v6, v0, v14, 30);
        TLD_SHA1_AVX2_SCHED(v12, v7, v1, v15, 31);
        TLD_SHA1_AVX2_SCHED(v13, v8, v2, v0, 32);
        TLD_SHA1_AVX2_SCHED(v14, v9, v3, v1, 33);
        TLD_SHA1_AVX2_SCHED(v15, v10, v4, v2, 34);
        TLD_SHA1_AVX2_SCHED(v0, v11, v5, v3, 35);
        TLD_SHA1_AVX2_SCHED(v1, v12, v6, v4, 36);
        TLD_SHA1_AVX2_SCHED(v2, v13, v7, v5, 37);
        TLD_SHA1_AVX2_SCHED(v3, v14, v8, v6, 38);
        TLD_SHA1_AVX2_SCHED(v4, v15, v9, v7, 39);
        TLD_SHA1_AVX2_SCHED(v5, v0, v10, v8, 40);
        TLD_SHA1_AVX2_SCHED(v6, v1, v11, v9, 41);
        TLD_SHA1_AVX2_SCHED(v7, v2, v12, v10, 42);
        TLD_SHA1_AVX2_SCHED(v8, v3, v13, v11, 43);
        TLD_SHA1_AVX2_SCHED(v9, v4, v14, v12, 44);
        TLD_SHA1_AVX2_SCHED(v10, v5, v15, v13, 45);
        TLD_SHA1_AVX2_SCHED(v11, v6, v0, v14, 46);
        TLD_SHA1_AVX2_SCHED(v12, v7, v1, v15, 47);
        TLD_SHA1_AVX2_SCHED(v13, v8, v2, v0, 48);
        TLD_SHA1_AVX2_SCHED(v14, v9, v3, v1, 49);
        TLD_SHA1_AVX2_SCHED(v15, v10, v4, v2, 50);
        TLD_SHA1_AVX2_SCHED(v0, v11, v5, v3, 51);
        TLD_SHA1_AVX2_SCHED(v1, v12, v6, v4, 52);
        TLD_SHA1_AVX2_SCHED(v2, v13, v7, v5, 53);
        TLD_SHA1_AVX2_SCHED(v3, v14, v8, v6, 54);
        TLD_SHA1_AVX2_SCHED(v4, v15, v9, v7, 55);
        TLD_SHA1_AVX2_SCHED(v5, v0, v10, v8, 56);
        TLD_SHA1_AVX2_SCHED(v6, v1, v11, v9, 57);
        TLD_SHA1_AVX2_SCHED(v7, v2, v12, v10, 58);
        TLD_SHA1_AVX2_SCHED(v8, v3, v13, v11, 59);
        TLD_SHA1_AVX2_SCHED(v9, v4, v14, v12, 60);
        TLD_SHA1_AVX2_SCHED(v10, v5, v15, v13, 61);
        TLD_SHA1_AVX2_SCHED(v11, v6, v0, v14, 62);
        TLD_SHA1_AVX2_SCHED(v12, v7, v1, v15, 63);
        TLD_SHA1_AVX2_SCHED(v13, v8, v2, v0, 64);
        TLD_SHA1_AVX2_SCHED(v14, v9, v3, v1, 65);
        TLD_SHA1_AVX2_SCHED(v15, v10, v4, v2, 66);
        TLD_SHA1_AVX2_SCHED(v0, v11, v5, v3, 67);
        TLD_SHA1_AVX2_SCHED(v1, v12, v6, v4, 68);
        TLD_SHA1_AVX2_SCHED(v2, v13, v7, v5, 69);
        TLD_SHA1_AVX2_SCHED(v3, v14, v8, v6, 70);
        TLD_SHA1_AVX2_SCHED(v4, v15, v9, v7, 71);
        TLD_SHA1_AVX2_SCHED(v5, v0, v10, v8, 72);
        TLD_SHA1_AVX2_SCHED(v6, v1, v11, v9, 73);
        TLD_SHA1_AVX2_SCHED(v7, v2, v12, v10, 74);
        TLD_SHA1_AVX2_SCHED(v8, v3, v13, v11, 75);
        TLD_SHA1_AVX2_SCHED(v9, v4, v14, v12, 76);
        TLD_SHA1_AVX2_SCHED(v10, v5, v15, v13, 77);
        TLD_SHA1_AVX2_SCHED(v11, v6, v0, v14, 78);
        TLD_SHA1_AVX2_SCHED(v12, v7, v1, v15, 79);
        for (int bi = 0; bi < 8; bi++) {
            uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
            const uint32_t *wb = &W[0][bi];
#define TLD_SHA1_AVX2_W(i) wb[(i) * 8]
            SHA1_STEP(0, a, b, c, d, e, 0x5a827999u, TLD_SHA1_AVX2_W(0));
            SHA1_STEP(0, e, a, b, c, d, 0x5a827999u, TLD_SHA1_AVX2_W(1));
            SHA1_STEP(0, d, e, a, b, c, 0x5a827999u, TLD_SHA1_AVX2_W(2));
            SHA1_STEP(0, c, d, e, a, b, 0x5a827999u, TLD_SHA1_AVX2_W(3));
            SHA1_STEP(0, b, c, d, e, a, 0x5a827999u, TLD_SHA1_AVX2_W(4));
            SHA1_STEP(0, a, b, c, d, e, 0x5a827999u, TLD_SHA1_AVX2_W(5));
            SHA1_STEP(0, e, a, b, c, d, 0x5a827999u, TLD_SHA1_AVX2_W(6));
            SHA1_STEP(0, d, e, a, b, c, 0x5a827999u, TLD_SHA1_AVX2_W(7));
            SHA1_STEP(0, c, d, e, a, b, 0x5a827999u, TLD_SHA1_AVX2_W(8));
            SHA1_STEP(0, b, c, d, e, a, 0x5a827999u, TLD_SHA1_AVX2_W(9));
            SHA1_STEP(0, a, b, c, d, e, 0x5a827999u, TLD_SHA1_AVX2_W(10));
            SHA1_STEP(0, e, a, b, c, d, 0x5a827999u, TLD_SHA1_AVX2_W(11));
            SHA1_STEP(0, d, e, a, b, c, 0x5a827999u, TLD_SHA1_AVX2_W(12));
            SHA1_STEP(0, c, d, e, a, b, 0x5a827999u, TLD_SHA1_AVX2_W(13));
            SHA1_STEP(0, b, c, d, e, a, 0x5a827999u, TLD_SHA1_AVX2_W(14));
            SHA1_STEP(0, a, b, c, d, e, 0x5a827999u, TLD_SHA1_AVX2_W(15));
            SHA1_STEP(0, e, a, b, c, d, 0x5a827999u, TLD_SHA1_AVX2_W(16));
            SHA1_STEP(0, d, e, a, b, c, 0x5a827999u, TLD_SHA1_AVX2_W(17));
            SHA1_STEP(0, c, d, e, a, b, 0x5a827999u, TLD_SHA1_AVX2_W(18));
            SHA1_STEP(0, b, c, d, e, a, 0x5a827999u, TLD_SHA1_AVX2_W(19));
            SHA1_STEP(1, a, b, c, d, e, 0x6ed9eba1u, TLD_SHA1_AVX2_W(20));
            SHA1_STEP(1, e, a, b, c, d, 0x6ed9eba1u, TLD_SHA1_AVX2_W(21));
            SHA1_STEP(1, d, e, a, b, c, 0x6ed9eba1u, TLD_SHA1_AVX2_W(22));
            SHA1_STEP(1, c, d, e, a, b, 0x6ed9eba1u, TLD_SHA1_AVX2_W(23));
            SHA1_STEP(1, b, c, d, e, a, 0x6ed9eba1u, TLD_SHA1_AVX2_W(24));
            SHA1_STEP(1, a, b, c, d, e, 0x6ed9eba1u, TLD_SHA1_AVX2_W(25));
            SHA1_STEP(1, e, a, b, c, d, 0x6ed9eba1u, TLD_SHA1_AVX2_W(26));
            SHA1_STEP(1, d, e, a, b, c, 0x6ed9eba1u, TLD_SHA1_AVX2_W(27));
            SHA1_STEP(1, c, d, e, a, b, 0x6ed9eba1u, TLD_SHA1_AVX2_W(28));
            SHA1_STEP(1, b, c, d, e, a, 0x6ed9eba1u, TLD_SHA1_AVX2_W(29));
            SHA1_STEP(1, a, b, c, d, e, 0x6ed9eba1u, TLD_SHA1_AVX2_W(30));
            SHA1_STEP(1, e, a, b, c, d, 0x6ed9eba1u, TLD_SHA1_AVX2_W(31));
            SHA1_STEP(1, d, e, a, b, c, 0x6ed9eba1u, TLD_SHA1_AVX2_W(32));
            SHA1_STEP(1, c, d, e, a, b, 0x6ed9eba1u, TLD_SHA1_AVX2_W(33));
            SHA1_STEP(1, b, c, d, e, a, 0x6ed9eba1u, TLD_SHA1_AVX2_W(34));
            SHA1_STEP(1, a, b, c, d, e, 0x6ed9eba1u, TLD_SHA1_AVX2_W(35));
            SHA1_STEP(1, e, a, b, c, d, 0x6ed9eba1u, TLD_SHA1_AVX2_W(36));
            SHA1_STEP(1, d, e, a, b, c, 0x6ed9eba1u, TLD_SHA1_AVX2_W(37));
            SHA1_STEP(1, c, d, e, a, b, 0x6ed9eba1u, TLD_SHA1_AVX2_W(38));
            SHA1_STEP(1, b, c, d, e, a, 0x6ed9eba1u, TLD_SHA1_AVX2_W(39));
            SHA1_STEP(2, a, b, c, d, e, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(40));
            SHA1_STEP(2, e, a, b, c, d, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(41));
            SHA1_STEP(2, d, e, a, b, c, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(42));
            SHA1_STEP(2, c, d, e, a, b, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(43));
            SHA1_STEP(2, b, c, d, e, a, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(44));
            SHA1_STEP(2, a, b, c, d, e, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(45));
            SHA1_STEP(2, e, a, b, c, d, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(46));
            SHA1_STEP(2, d, e, a, b, c, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(47));
            SHA1_STEP(2, c, d, e, a, b, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(48));
            SHA1_STEP(2, b, c, d, e, a, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(49));
            SHA1_STEP(2, a, b, c, d, e, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(50));
            SHA1_STEP(2, e, a, b, c, d, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(51));
            SHA1_STEP(2, d, e, a, b, c, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(52));
            SHA1_STEP(2, c, d, e, a, b, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(53));
            SHA1_STEP(2, b, c, d, e, a, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(54));
            SHA1_STEP(2, a, b, c, d, e, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(55));
            SHA1_STEP(2, e, a, b, c, d, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(56));
            SHA1_STEP(2, d, e, a, b, c, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(57));
            SHA1_STEP(2, c, d, e, a, b, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(58));
            SHA1_STEP(2, b, c, d, e, a, 0x8f1bbcdcu, TLD_SHA1_AVX2_W(59));
            SHA1_STEP(1, a, b, c, d, e, 0xca62c1d6u, TLD_SHA1_AVX2_W(60));
            SHA1_STEP(1, e, a, b, c, d, 0xca62c1d6u, TLD_SHA1_AVX2_W(61));
            SHA1_STEP(1, d, e, a, b, c, 0xca62c1d6u, TLD_SHA1_AVX2_W(62));
            SHA1_STEP(1, c, d, e, a, b, 0xca62c1d6u, TLD_SHA1_AVX2_W(63));
            SHA1_STEP(1, b, c, d, e, a, 0xca62c1d6u, TLD_SHA1_AVX2_W(64));
            SHA1_STEP(1, a, b, c, d, e, 0xca62c1d6u, TLD_SHA1_AVX2_W(65));
            SHA1_STEP(1, e, a, b, c, d, 0xca62c1d6u, TLD_SHA1_AVX2_W(66));
            SHA1_STEP(1, d, e, a, b, c, 0xca62c1d6u, TLD_SHA1_AVX2_W(67));
            SHA1_STEP(1, c, d, e, a, b, 0xca62c1d6u, TLD_SHA1_AVX2_W(68));
            SHA1_STEP(1, b, c, d, e, a, 0xca62c1d6u, TLD_SHA1_AVX2_W(69));
            SHA1_STEP(1, a, b, c, d, e, 0xca62c1d6u, TLD_SHA1_AVX2_W(70));
            SHA1_STEP(1, e, a, b, c, d, 0xca62c1d6u, TLD_SHA1_AVX2_W(71));
            SHA1_STEP(1, d, e, a, b, c, 0xca62c1d6u, TLD_SHA1_AVX2_W(72));
            SHA1_STEP(1, c, d, e, a, b, 0xca62c1d6u, TLD_SHA1_AVX2_W(73));
            SHA1_STEP(1, b, c, d, e, a, 0xca62c1d6u, TLD_SHA1_AVX2_W(74));
            SHA1_STEP(1, a, b, c, d, e, 0xca62c1d6u, TLD_SHA1_AVX2_W(75));
            SHA1_STEP(1, e, a, b, c, d, 0xca62c1d6u, TLD_SHA1_AVX2_W(76));
            SHA1_STEP(1, d, e, a, b, c, 0xca62c1d6u, TLD_SHA1_AVX2_W(77));
            SHA1_STEP(1, c, d, e, a, b, 0xca62c1d6u, TLD_SHA1_AVX2_W(78));
            SHA1_STEP(1, b, c, d, e, a, 0xca62c1d6u, TLD_SHA1_AVX2_W(79));
#undef TLD_SHA1_AVX2_W
            h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
        }
    }
}
#undef TLD_SHA1_AVX2_SCHED
#undef TLD_SHA1_AVX2_MASK

static int sha1_have_ssse3(void) {
    static int use_ssse3 = -1;
    if (use_ssse3 < 0) {
        __builtin_cpu_init();
        use_ssse3 = __builtin_cpu_supports("ssse3") && __builtin_cpu_supports("sse4.1");
    }
    return use_ssse3;
}
#endif

static void sha1_finish(uint32_t h[5], const uint8_t *data, size_t len,
                        uint64_t total_len, uint8_t out[20]) {
    size_t off = 0;
    for (; off + 64 <= len; off += 64) sha1_block(h, data + off);
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - off;
    memcpy(tail, data + off, rem);
    tail[rem] = 0x80;
    size_t total = rem + 1 + 8 <= 64 ? 64 : 128;
    wr64be(tail + total - 8, total_len * 8);
    sha1_block(h, tail);
    if (total == 128) sha1_block(h, tail + 64);
    for (int i = 0; i < 5; i++) wr32be(out + 4 * i, h[i]);
}

static void sha1_hash(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    size_t off = 0;
#ifdef TLD_SHA1_X86
    if (__builtin_cpu_supports("avx2") && len >= 8 * 64) {
        size_t ng = (len / 64) / 8;
        sha1_blocks_avx2(h, data, ng);
        off = ng * 8 * 64;
    }
    if (sha1_have_ssse3() && len - off >= 64) {
        size_t nb = (len - off) / 64;
        sha1_blocks_ssse3(h, data + off, nb);
        off += nb * 64;
    }
#endif
    sha1_finish(h, data + off, len - off, len, out);
}

static void sha1_one_block(uint32_t h[5], const uint8_t *p) {
#ifdef TLD_SHA1_X86
    if (sha1_have_ssse3()) { sha1_block_ssse3(h, p); return; }
#endif
    sha1_block(h, p);
}

void sha1_stream_init(Sha1Stream *s) {
    s->h[0] = 0x67452301; s->h[1] = 0xefcdab89; s->h[2] = 0x98badcfe;
    s->h[3] = 0x10325476; s->h[4] = 0xc3d2e1f0;
    s->buflen = 0;
    s->total = 0;
}

void sha1_stream_update(Sha1Stream *s, const uint8_t *p, size_t n) {
    s->total += n;
    if (s->buflen) {
        size_t take = 64 - s->buflen;
        if (take > n) take = n;
        memcpy(s->buf + s->buflen, p, take);
        s->buflen += take;
        p += take;
        n -= take;
        if (s->buflen == 64) {
            sha1_one_block(s->h, s->buf);
            s->buflen = 0;
        }
    }
    if (n >= 64) {
        size_t nb = n / 64;
#ifdef TLD_SHA1_X86
        if (__builtin_cpu_supports("avx2") && nb >= 8) {
            size_t ng = nb / 8;
            sha1_blocks_avx2(s->h, p, ng);
            p += ng * 8 * 64;
            nb -= ng * 8;
        }
        if (nb && sha1_have_ssse3()) {
            sha1_blocks_ssse3(s->h, p, nb);
            p += nb * 64;
            nb = 0;
        }
#endif
        for (size_t i = 0; i < nb; i++) sha1_block(s->h, p + 64 * i);
        if (nb) p += nb * 64;
        n -= (n / 64) * 64;
    }
    if (n) {
        memcpy(s->buf, p, n);
        s->buflen = n;
    }
}

void sha1_stream_finish(Sha1Stream *s, uint8_t out[20]) {
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    memcpy(tail, s->buf, s->buflen);
    tail[s->buflen] = 0x80;
    size_t total = s->buflen + 1 + 8 <= 64 ? 64 : 128;
    wr64be(tail + total - 8, s->total * 8);
    sha1_one_block(s->h, tail);
    if (total == 128) sha1_one_block(s->h, tail + 64);
    for (int i = 0; i < 5; i++) wr32be(out + 4 * i, s->h[i]);
}

typedef struct {
    const uint8_t *p;
    size_t len;
    uint8_t out[20];
} Sha1Part;

static void sha1_part_task(void *arg, size_t idx) {
    Sha1Part *parts = arg;
    sha1_hash(parts[idx].p, parts[idx].len, parts[idx].out);
}

#ifdef TLD_SHA1_X86
static void sha1_lane_init(uint32_t h[5]) {
    h[0] = 0x67452301; h[1] = 0xefcdab89; h[2] = 0x98badcfe;
    h[3] = 0x10325476; h[4] = 0xc3d2e1f0;
}
#endif

static void sha1_tree_hash(const uint8_t *data, size_t len, uint8_t out[20]) {
    Sha1Part parts[4];
    size_t chunk = len / 4;
    for (int i = 0; i < 4; i++) {
        parts[i].p = data + chunk * (size_t)i;
        parts[i].len = i == 3 ? len - chunk * 3 : chunk;
    }
#ifdef TLD_SHA1_X86
    if ((pool_workers() < 4 || pool_cpu_cores() < 4) && sha1_have_ssse3()) {
        uint32_t h[4][5];
        for (int i = 0; i < 4; i++) sha1_lane_init(h[i]);
        size_t common = (chunk / 64) * 64;
        sha1_blocks4_ssse3(h, parts[0].p, parts[1].p, parts[2].p, parts[3].p,
                           common / 64);
        for (int i = 0; i < 4; i++)
            sha1_finish(h[i], parts[i].p + common, parts[i].len - common,
                        parts[i].len, parts[i].out);
    } else
#endif
    {
        pool_parallel(sha1_part_task, parts, 4);
    }
    uint8_t joined[80];
    for (int i = 0; i < 4; i++) memcpy(joined + 20 * i, parts[i].out, 20);
    sha1_hash(joined, sizeof(joined), out);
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

static void sha256_block(uint32_t *h, const uint8_t *p) {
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
    memset(tail, 0, sizeof(tail));
    size_t rem = len - off;
    memcpy(tail, data + off, rem);
    tail[rem] = 0x80;
    size_t total = rem + 1 + 8 <= 64 ? 64 : 128;
    wr64be(tail + total - 8, (uint64_t)len * 8);
    sha256_block(h, tail);
    if (total == 128) sha256_block(h, tail + 64);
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

int build_id_tree_hash_applies(const Link *l) {
    return l->opt.build_id && l->opt.build_id_style == 0 &&
           l->file_size >= (size_t)4 * 1024 * 1024 && l->outbuf != NULL;
}

void build_id_tree_part(const uint8_t *p, size_t len, uint8_t out[20]) {
    sha1_hash(p, len, out);
}

void build_id_tree_combine(const uint8_t parts[4][20], uint8_t out[20]) {
    uint8_t joined[80];
    for (int i = 0; i < 4; i++) memcpy(joined + 20 * i, parts[i], 20);
    sha1_hash(joined, sizeof(joined), out);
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
        if (l->opt.build_id_style == 0 && l->file_size >= (size_t)4 * 1024 * 1024) {
            sha1_tree_hash(l->outbuf, l->file_size, sha1);
        } else {
            sha1_hash(l->outbuf, l->file_size, sha1);
        }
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
