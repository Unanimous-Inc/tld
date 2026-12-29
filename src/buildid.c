#include "tld.h"

void build_id_prepare(Link *l) {
    if (!l->opt.build_id) return;
    size_t descsz = 20;
    switch (l->opt.build_id_style) {
    case 1: descsz = 16; break;
    case 2: descsz = 20; break;
    case 3: descsz = 32; break;
    case 4: descsz = 16; break;
    default: descsz = 20; break;
    }
    Buf b = {0};
    uint32_t hdr[3] = { 4, (uint32_t)descsz, 3 };
    buf_append(&b, hdr, 12);
    buf_append(&b, "GNU", 4);
    buf_zero(&b, descsz);
    OutSection *o = &l->os[OS_NOTE_BUILDID];
    o->gen = b;
    o->size = b.len;
    o->present = 1;
}

void build_id_finalize(Link *l) {
    if (!l->opt.build_id) return;
    OutSection *o = &l->os[OS_NOTE_BUILDID];
    size_t off = 16;
    size_t descsz = o->size - 16;
    if (off + descsz > o->gen.len) return;
    uint64_t h1 = 0x243f6a8885a308d3ULL ^ (uint64_t)l->file_size;
    for (uint64_t p = 0; p + 8 <= l->file_size; p += 8) {
        uint64_t v;
        memcpy(&v, l->outbuf + p, 8);
        h1 = hash_u64(h1 ^ v);
    }
    uint64_t h2 = hash_u64(h1 ^ 0x9e3779b97f4a7c15ULL);
    for (size_t i = 0; i < descsz; i++) {
        uint64_t v = (i & 7) < 4 ? (h1 >> ((i & 3) * 16)) : (h2 >> (((i - 4) & 3) * 16));
        o->gen.p[off + i] = (uint8_t)(v >> ((i * 5) & 7));
    }
    if (l->outbuf) memcpy(l->outbuf + o->offset + off, o->gen.p + off, descsz);
}
