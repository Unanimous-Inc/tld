#include "tld.h"
#include <zlib.h>
#include <zstd.h>

static Buf compress_buf(const Buf *in, int algo, int level, uint64_t addralign) {
    size_t bound = algo == 1 ? (size_t)compressBound((uLong)in->len)
                             : ZSTD_compressBound(in->len);
    uint8_t *cbuf = xmalloc(bound ? bound : 1);
    size_t clen = 0;
    if (algo == 1) {
        uLongf dl = (uLongf)bound;
        int rc = compress2(cbuf, &dl, in->p, (uLong)in->len, level);
        if (rc != Z_OK) die("zlib compression failed (%d)", rc);
        clen = (size_t)dl;
    } else {
        size_t rc = ZSTD_compress(cbuf, bound, in->p, in->len, level);
        if (ZSTD_isError(rc)) die("zstd compression failed: %s", ZSTD_getErrorName(rc));
        clen = rc;
    }
    Elf64_Chdr ch;
    memset(&ch, 0, sizeof(ch));
    ch.ch_type = (uint32_t)(algo == 1 ? ELFCOMPRESS_ZLIB : ELFCOMPRESS_ZSTD);
    ch.ch_size = in->len;
    ch.ch_addralign = addralign;
    Buf out = {0};
    buf_append(&out, &ch, sizeof(ch));
    buf_append(&out, cbuf, clen);
    free(cbuf);
    return out;
}

void debug_finalize(Link *l) {
    if (l->script) return;
    if (l->nos <= OS_COUNT) return;
    int any = 0;
    for (int id = OS_COUNT; id < l->nos; id++) {
        OutSection *o = &l->os[id];
        if (!o->present) continue;
        if (o->flags & SHF_COMPRESSED) continue;
        any = 1;
        Buf b = {0};
        buf_zero(&b, (size_t)o->size);
        for (size_t i = 0; i < o->nins; i++) {
            InputSection *is = o->ins[i];
            if (!is->data || !is->copy_size) continue;
            if (is->out_off + is->copy_size > b.len) continue;
            memcpy(b.p + is->out_off, is->data, (size_t)is->copy_size);
        }
        for (size_t i = 0; i < o->nins; i++) {
            InputSection *is = o->ins[i];
            if (!is->data) continue;
            reloc_apply_debug(l, is->file, is, b.p, b.len);
        }
        if (l->opt.compress_debug && strncmp(o->name, ".debug", 6) == 0 && b.len > 0) {
            Buf c = compress_buf(&b, l->opt.compress_debug, l->opt.compress_level, o->align);
            free(b.p);
            o->gen = c;
            o->size = c.len;
            o->flags |= SHF_COMPRESSED;
            o->align = 8;
            o->entsize = 0;
        } else {
            o->gen = b;
            o->size = b.len;
        }
        o->nins = 0;
        o->is_input = 0;
    }
    if (any) layout_nonalloc_tail(l);
}
