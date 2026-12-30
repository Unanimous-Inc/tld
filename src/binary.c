#include "tld.h"

static int is_nobits_id(int id) {
    return id == OS_BSS || id == OS_TBSS;
}

void layout_binary(Link *l) {
    OutSection *os = l->os;
    if (l->ngot) {
        os[OS_GOT].size = l->ngot * 8;
        os[OS_GOT].present = 1;
    }
    for (int id = 0; id < l->nos; id++) {
        if (os[id].size > 0 || os[id].nins > 0 || os[id].gen.len > 0) os[id].present = 1;
    }
    if (l->has_dynamic && l->opt.dynamic_linker && !l->opt.shared) {
        Buf b = {0};
        buf_append_str(&b, l->opt.dynamic_linker);
        buf_append_u8(&b, 0);
        os[OS_INTERP].gen = b;
        os[OS_INTERP].size = b.len;
        os[OS_INTERP].present = 1;
    }
    os[OS_COMMENT].present = 0;
    os[OS_SYMTAB].present = 0;
    os[OS_STRTAB].present = 0;
    os[OS_SHSTRTAB].present = 0;

    l->output_type = (l->opt.shared || l->opt.pie) ? ET_DYN : ET_EXEC;
    l->base_addr = (l->output_type == ET_EXEC) ? 0x400000 : 0;
    l->nphdr = 0;
    l->phdr_size = 0;
    l->ehdr_size = 0;
    l->nsegs = 0;

    int order[OS_MAX_OUTSEC + 32];
    int no = 0;
    {
        static const int base[] = {
            OS_INTERP, OS_NOTE_BUILDID, OS_NOTE_PACKAGE, OS_NOTE_PROPERTY, OS_HASH, OS_GNU_HASH, OS_DYNSYM,
            OS_DYNSTR, OS_RELA_DYN, OS_RELA_PLT, OS_RODATA, OS_EH_FRAME_HDR, OS_EH_FRAME,
            OS_INIT, OS_PLT, OS_TEXT,
            OS_FINI, OS_DATA_REL_RO, OS_PREINIT_ARRAY, OS_INIT_ARRAY, OS_FINI_ARRAY,
            OS_DYNAMIC, OS_GOT, OS_GOT_PLT, OS_DATA, OS_BSS, OS_TDATA, OS_TBSS, -2
        };
        for (int k = 0; base[k] != -2; k++) {
            order[no++] = base[k];
            if (base[k] == OS_TEXT)
                for (int id = OS_COUNT; id < l->nos; id++) order[no++] = id;
        }
        order[no] = -1;
    }
    uint64_t off = 0, file_end = 0;
    for (int k = 0; order[k] >= 0; k++) {
        int id = order[k];
        OutSection *o = &os[id];
        if (!o->present) continue;
        uint64_t align = o->align ? o->align : 1;
        if (align > PAGE_SIZE) align = PAGE_SIZE;
        off = ALIGN_UP(off, align);
        o->offset = off;
        o->vaddr = l->base_addr + off;
        off += o->size;
        if (!is_nobits_id(id)) file_end = off;
    }
    l->shoff = 0;
    l->shnum = 0;
    l->file_size = file_end;
}
