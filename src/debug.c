#include "tld.h"
#include "dwarf.h"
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

typedef struct {
    const char *name;
    const uint8_t *data;
    size_t size;
    uint32_t type;
    uint64_t flags;
    uint64_t align;
    uint64_t entsize;
    uint32_t link;
    uint32_t info;
} DbgSec;

static void write_separate_debug(Link *l) {
    if (l->debuglink_id < 0 || !l->opt.debug_file) return;
    int ndbg = 0;
    for (int id = OS_COUNT; id < l->nos; id++)
        if (l->os[id].detached && l->os[id].present) ndbg++;
    if (!ndbg) return;
    int cap = ndbg + 4;
    DbgSec *secs = xcalloc((size_t)cap, sizeof(DbgSec));
    int n = 1;
    for (int id = OS_COUNT; id < l->nos; id++) {
        OutSection *o = &l->os[id];
        if (!o->detached || !o->present) continue;
        secs[n].name = o->name;
        secs[n].data = o->gen.p;
        secs[n].size = o->gen.len ? o->gen.len : (size_t)o->size;
        secs[n].type = o->type;
        secs[n].flags = o->flags;
        secs[n].align = o->align;
        secs[n].entsize = o->entsize;
        n++;
    }
    int sym_idx = 0, str_idx = 0;
    if (l->os[OS_SYMTAB].gen.len) {
        sym_idx = n;
        secs[n].name = ".symtab";
        secs[n].data = l->os[OS_SYMTAB].gen.p;
        secs[n].size = l->os[OS_SYMTAB].gen.len;
        secs[n].type = SHT_SYMTAB;
        secs[n].align = 8;
        secs[n].entsize = 24;
        secs[n].info = 1;
        n++;
        str_idx = n;
        secs[n].name = ".strtab";
        secs[n].data = l->os[OS_STRTAB].gen.p;
        secs[n].size = l->os[OS_STRTAB].gen.len;
        secs[n].type = SHT_STRTAB;
        secs[n].align = 1;
        n++;
    }
    if (sym_idx) secs[sym_idx].link = (uint32_t)str_idx;
    Buf shstr = {0};
    buf_append_u8(&shstr, 0);
    int shstr_idx = n;
    n++;
    uint32_t *nameoff = xcalloc((size_t)n, sizeof(uint32_t));
    for (int i = 1; i < shstr_idx; i++) {
        nameoff[i] = (uint32_t)shstr.len;
        buf_append_str(&shstr, secs[i].name);
        buf_append_u8(&shstr, 0);
    }
    /* .shstrtab keeps name offset 0; naming it would change the emitted bytes. */
    secs[shstr_idx].name = ".shstrtab";
    secs[shstr_idx].data = shstr.p;
    secs[shstr_idx].size = shstr.len;
    secs[shstr_idx].type = SHT_STRTAB;
    secs[shstr_idx].align = 1;
    int total = n + 1;

    Buf f = {0};
    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0;
    eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2;
    eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_ident[EI_OSABI] = ELFOSABI_GNU;
    eh.e_type = (uint16_t)l->output_type;
    eh.e_machine = (uint16_t)l->machine;
    eh.e_version = EV_CURRENT;
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_shentsize = sizeof(Elf64_Shdr);
    eh.e_shnum = (uint16_t)total;
    eh.e_shstrndx = (uint16_t)(shstr_idx + 1);
    buf_append(&f, &eh, sizeof(eh));
    uint64_t *offs = xcalloc((size_t)n, sizeof(uint64_t));
    for (int i = 0; i < n; i++) {
        uint64_t al = secs[i].align ? secs[i].align : 1;
        if (al > 4096) al = 4096;
        buf_align(&f, al);
        offs[i] = f.len;
        if (secs[i].data && secs[i].size) buf_append(&f, secs[i].data, secs[i].size);
    }
    buf_align(&f, 8);
    uint64_t shoff = f.len;
    eh.e_shoff = shoff;
    memcpy(f.p, &eh, sizeof(eh));
    buf_zero(&f, (size_t)total * sizeof(Elf64_Shdr));
    Elf64_Shdr *sh = (Elf64_Shdr *)(f.p + shoff);
    for (int i = 0; i < n; i++) {
        Elf64_Shdr *s = &sh[i + 1];
        s->sh_name = nameoff[i];
        s->sh_type = secs[i].type;
        s->sh_flags = secs[i].flags;
        s->sh_offset = offs[i];
        s->sh_size = secs[i].size;
        s->sh_link = secs[i].link ? secs[i].link + 1 : 0;
        s->sh_info = secs[i].info;
        s->sh_addralign = secs[i].align;
        s->sh_entsize = secs[i].entsize;
    }
    int fd = open(l->opt.debug_file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) die("cannot open %s: %s", l->opt.debug_file, strerror(errno));
    size_t off = 0;
    while (off < f.len) {
        ssize_t w = write(fd, f.p + off, f.len - off);
        if (w < 0) { if (errno == EINTR) continue; die("cannot write %s: %s", l->opt.debug_file, strerror(errno)); }
        off += (size_t)w;
    }
    close(fd);
    uint32_t crc = (uint32_t)crc32(0L, f.p, (uInt)f.len);

    OutSection *dl = &l->os[l->debuglink_id];
    const char *base = strrchr(l->opt.debug_file, '/') ? strrchr(l->opt.debug_file, '/') + 1 : l->opt.debug_file;
    Buf linkbuf = {0};
    buf_append_str(&linkbuf, base);
    buf_append_u8(&linkbuf, 0);
    while (linkbuf.len % 4) buf_append_u8(&linkbuf, 0);
    buf_append_u32(&linkbuf, crc);
    dl->gen = linkbuf;
    dl->size = linkbuf.len;
    free(secs);
    free(offs);
    free(nameoff);
    free(shstr.p);
    free(f.p);
}

typedef struct {
    Link *l;
    uint8_t *buf;
    size_t bufsize;
    InputSection *is;
} DbgTask;

/* Zero only the bytes the input sections do not copy into, instead of the
   whole output section: the copies then fill every byte the inputs cover.
   Returns 0 if the inputs are not in ascending offset order, in which case
   the caller zeroes everything. */
static int dbg_zero_gaps(uint8_t *dst, size_t dsize, OutSection *o) {
    uint64_t at = 0;
    for (size_t i = 0; i < o->nins; i++) {
        InputSection *is = o->ins[i];
        if (!is->data || !is->copy_size) continue;
        if (is->out_off + is->copy_size > dsize) continue;
        if (is->out_off < at) return 0;
        if (is->out_off > at) memset(dst + at, 0, (size_t)(is->out_off - at));
        at = is->out_off + is->copy_size;
    }
    if (at < dsize) memset(dst + at, 0, (size_t)(dsize - at));
    return 1;
}

static void dbg_copy_task(void *arg, size_t idx) {
    DbgTask *t = &((DbgTask *)arg)[idx];
    InputSection *is = t->is;
    if (!is->data || !is->copy_size) return;
    if (is->out_off + is->copy_size > t->bufsize) return;
    memcpy(t->buf + is->out_off, is->data, (size_t)is->copy_size);
}

static void dbg_reloc_task(void *arg, size_t idx) {
    DbgTask *t = &((DbgTask *)arg)[idx];
    if (!t->is->data) return;
    reloc_apply_debug(t->l, t->is->file, t->is, t->buf, t->bufsize);
}

void debug_finalize(Link *l) {
    if (l->script) return;
    if (!l->opt.sectionheader) return;
    if (l->nos <= OS_COUNT) return;
    int post = l->opt.compact_debug || l->opt.gdb_index || l->opt.compress_debug ||
               l->opt.separate_debug_file;
    if (!post && !l->opt.oformat_binary && !l->outbuf) layout_open_outbuf(l);
    int any = 0;
    for (int id = OS_COUNT; id < l->nos; id++) {
        OutSection *o = &l->os[id];
        if (!o->present) continue;
        if (id == l->debuglink_id || id == l->gdb_index_id) continue;
        if ((o->flags & SHF_COMPRESSED)) {
            if (!o->detached) continue;
            Buf raw = {0};
            buf_zero(&raw, (size_t)o->size);
            for (size_t i = 0; i < o->nins; i++) {
                InputSection *is = o->ins[i];
                if (!is->data || !is->copy_size) continue;
                if (is->out_off + is->copy_size > raw.len) continue;
                memcpy(raw.p + is->out_off, is->data, (size_t)is->copy_size);
            }
            o->gen = raw;
            o->size = raw.len;
            o->nins = 0;
            o->is_input = 0;
            any = 1;
            continue;
        }
        any = 1;
        if (!l->opt.compact_debug && !l->opt.gdb_index && !l->opt.compress_debug &&
            !l->opt.separate_debug_file) {
            int has_reloc = 0;
            for (size_t i = 0; i < o->nins; i++)
                if (o->ins[i]->relsec >= 0) { has_reloc = 1; break; }
            if (!has_reloc) continue;
        }
        int direct = !post && !l->opt.oformat_binary && l->outbuf &&
                     o->offset <= l->file_size &&
                     o->size <= l->file_size - o->offset;
        Buf b = {0};
        uint8_t *dst;
        size_t dsize = (size_t)o->size;
        if (direct) {
            dst = l->outbuf + o->offset;
        } else {
            buf_reserve(&b, dsize);
            b.len = dsize;
            dst = b.p;
        }
        if (dsize && !dbg_zero_gaps(dst, dsize, o)) memset(dst, 0, dsize);
        if (o->nins) {
            DbgTask *tasks = xmalloc(o->nins * sizeof(DbgTask));
            for (size_t i = 0; i < o->nins; i++)
                tasks[i] = (DbgTask){ .l = l, .buf = dst, .bufsize = dsize,
                                      .is = o->ins[i] };
            pool_parallel(dbg_copy_task, tasks, o->nins);
            pool_parallel(dbg_reloc_task, tasks, o->nins);
            free(tasks);
        }
        if (direct) {
            o->gen = (Buf){0};
        } else {
            o->gen = b;
            o->size = b.len;
        }
        o->nins = 0;
        o->is_input = 0;
    }
    if (any && l->opt.compact_debug) compact_debug(l);
    if (any && l->opt.gdb_index) gdb_index_build(l);
    if (l->opt.compress_debug) {
        for (int id = OS_COUNT; id < l->nos; id++) {
            OutSection *o = &l->os[id];
            if (!o->present) continue;
            if (id == l->debuglink_id || id == l->gdb_index_id) continue;
            if (strncmp(o->name, ".debug", 6) == 0 && o->gen.len > 0) {
                Buf c = compress_buf(&o->gen, l->opt.compress_debug,
                                     l->opt.compress_level, o->align);
                free(o->gen.p);
                o->gen = c;
                o->size = c.len;
                o->flags |= SHF_COMPRESSED;
                o->align = 8;
                o->entsize = 0;
            }
        }
    }
    if (l->debuglink_id >= 0) write_separate_debug(l);
    if (any || (l->gdb_index_id >= 0 && l->os[l->gdb_index_id].present))
        layout_nonalloc_tail(l);
}
