#include "tld.h"
#include "tld_mem.h"

/* Whether the output asks for an executable stack: forced by -z execstack,
 * or (for -z execstack-if-needed) any input object that marks its
 * .note.GNU-stack section executable. */
static int stack_wants_exec(Link *l) {
    if (l->opt.execstack == 1) return 1;
    if (l->opt.execstack != 2) return 0;
    for (size_t oi = 0; oi < l->nordered; oi++) {
        InputFile *f = l->ordered[oi];
        if (!f->is_obj || !f->isecs) continue;
        for (int i = 0; i < f->nisec; i++) {
            InputSection *is = &f->isecs[i];
            if (strcmp(is->name, ".note.GNU-stack") == 0 &&
                (is->flags & SHF_EXECINSTR))
                return 1;
        }
    }
    return 0;
}

static uint64_t mem_resolve_entry(Link *l, const char *entry) {
    Symbol *s = sym_find(entry);
    if (s) return s->final_addr;
    char *end = NULL;
    uint64_t v = strtoull(entry, &end, 0);
    if (end && *end == 0) return v;
    warn("entry symbol '%s' not found", entry);
    return 0;
}

/* Emit the ELF header, program headers and section headers into l->outbuf.
 * Section contents are already in place (build_outbuf / reloc_apply). */
void link_build_headers(Link *l) {
    l->headers_written = 1;
    OutSection *os = l->os;

    if (l->opt.entry) l->entry_addr = mem_resolve_entry(l, l->opt.entry);
    else {
        Symbol *s = sym_find("_start");
        if (s) l->entry_addr = s->final_addr;
        else if (l->opt.shared) l->entry_addr = 0;
        else warn("no entry symbol '_start' found");
    }

    /* program headers */
    Elf64_Phdr *ph = xcalloc(l->nphdr ? (size_t)l->nphdr : 1, sizeof(Elf64_Phdr));
    int np = 0;
    int single = (l->opt.nmagic || l->opt.omagic) != 0;
    uint64_t pmax = single ? 1
                    : (l->opt.max_page_size ? l->opt.max_page_size : PAGE_SIZE);
    {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_PHDR;
        p->p_flags = PF_R;
        p->p_offset = sizeof(Elf64_Ehdr);
        p->p_vaddr = l->base_addr + sizeof(Elf64_Ehdr);
        p->p_paddr = p->p_vaddr;
        p->p_filesz = (uint64_t)l->nphdr * sizeof(Elf64_Phdr);
        p->p_memsz = p->p_filesz;
        p->p_align = 8;
    }
    for (int s = 0; s < l->nsegs; s++) {
        if (single && s > 0 && s < 3) continue;
        if (l->opt.noseparate_code && s == 1) continue;
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_LOAD;
        p->p_flags = (uint32_t)l->seg_flags[s];
        p->p_offset = l->seg_off[s];
        p->p_vaddr = l->seg_vaddr[s];
        p->p_paddr = l->seg_vaddr[s];
        p->p_filesz = l->seg_filesz[s];
        p->p_memsz = l->seg_memsz[s];
        p->p_align = pmax;
    }
    if (os[OS_INTERP].present) {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_INTERP;
        p->p_flags = PF_R;
        p->p_offset = os[OS_INTERP].offset;
        p->p_vaddr = os[OS_INTERP].vaddr;
        p->p_paddr = os[OS_INTERP].vaddr;
        p->p_filesz = os[OS_INTERP].size;
        p->p_memsz = os[OS_INTERP].size;
        p->p_align = 1;
    }
    if (os[OS_DYNAMIC].present) {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_DYNAMIC;
        p->p_flags = l->opt.rodynamic ? PF_R : (PF_R | PF_W);
        p->p_offset = os[OS_DYNAMIC].offset;
        p->p_vaddr = os[OS_DYNAMIC].vaddr;
        p->p_paddr = os[OS_DYNAMIC].vaddr;
        p->p_filesz = os[OS_DYNAMIC].size;
        p->p_memsz = os[OS_DYNAMIC].size;
        p->p_align = 8;
    }
    if (os[OS_EH_FRAME_HDR].present) {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_GNU_EH_FRAME;
        p->p_flags = PF_R;
        p->p_offset = os[OS_EH_FRAME_HDR].offset;
        p->p_vaddr = os[OS_EH_FRAME_HDR].vaddr;
        p->p_paddr = os[OS_EH_FRAME_HDR].vaddr;
        p->p_filesz = os[OS_EH_FRAME_HDR].size;
        p->p_memsz = os[OS_EH_FRAME_HDR].size;
        p->p_align = 4;
    }
    if (os[OS_TDATA].present || os[OS_TBSS].present) {
        tls_write_phdr(l, &ph[np++]);
    }
    if (l->opt.relro) {
        uint64_t start = l->seg_vaddr[2];
        uint64_t end = start;
        static const int relro_ids[] = {
            OS_DATA_REL_RO, OS_PREINIT_ARRAY, OS_INIT_ARRAY, OS_FINI_ARRAY,
            OS_DYNAMIC, OS_GOT, OS_GOT_PLT
        };
        for (size_t ri = 0; ri < ARRAY_SIZE(relro_ids); ri++) {
            OutSection *ro = &os[relro_ids[ri]];
            if (!ro->present) continue;
            uint64_t e = ro->vaddr + ro->size;
            if (e > end) end = e;
        }
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_GNU_RELRO;
        p->p_flags = PF_R;
        p->p_offset = start - l->base_addr;
        p->p_vaddr = start;
        p->p_paddr = start;
        p->p_filesz = end > start ? end - start : 0;
        p->p_memsz = p->p_filesz;
        p->p_align = 1;
    }
    {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_GNU_STACK;
        p->p_flags = PF_R | PF_W | (stack_wants_exec(l) ? PF_X : 0);
        p->p_memsz = l->opt.stack_size;
        p->p_align = 16;
    }
    while (np < l->nphdr) {
        Elf64_Phdr *p = &ph[np++];
        memset(p, 0, sizeof(*p));
        p->p_type = PT_NULL;
    }
    if (np != l->nphdr) die("internal: phdr count mismatch %d vs %d", np, l->nphdr);

    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[EI_MAG0] = ELFMAG0;
    eh.e_ident[EI_MAG1] = ELFMAG1;
    eh.e_ident[EI_MAG2] = ELFMAG2;
    eh.e_ident[EI_MAG3] = ELFMAG3;
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] = (l->machine == EM_S390 || l->be) ? ELFDATA2MSB : ELFDATA2LSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_ident[EI_OSABI] = ELFOSABI_GNU;
    eh.e_type = (uint16_t)l->output_type;
    eh.e_machine = (uint16_t)l->machine;
    eh.e_version = EV_CURRENT;
    eh.e_entry = l->entry_addr;
    eh.e_phoff = sizeof(Elf64_Ehdr);
    eh.e_shoff = l->shoff;
    eh.e_flags = (l->machine == EM_PPC64) ? 2 : 0;
    eh.e_ehsize = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = (uint16_t)l->nphdr;
    eh.e_shentsize = sizeof(Elf64_Shdr);
    eh.e_shnum = (uint16_t)l->shnum;
    eh.e_shstrndx = os[OS_SHSTRTAB].shndx > 0 ? (uint16_t)os[OS_SHSTRTAB].shndx : 0;

    memcpy(l->outbuf, &eh, sizeof(eh));
    memcpy(l->outbuf + sizeof(eh), ph, (size_t)np * sizeof(Elf64_Phdr));
    free(ph);

    /* section headers */
    if (l->shnum == 0) return;
    Elf64_Shdr *sh = (Elf64_Shdr *)(l->outbuf + l->shoff);
    memset(sh, 0, l->shnum * sizeof(Elf64_Shdr));
    for (int id = 0; id < l->nos; id++) {
        OutSection *o = &os[id];
        if (o->shndx <= 0) continue;
        Elf64_Shdr *s = &sh[o->shndx];
        s->sh_name = o->name_off;
        s->sh_type = o->type;
        s->sh_flags = o->flags;
        s->sh_addr = o->vaddr;
        s->sh_offset = o->offset;
        s->sh_size = o->size;
        s->sh_link = o->sh_link;
        s->sh_info = o->sh_info;
        s->sh_addralign = o->align;
        s->sh_entsize = o->entsize;
        if (id == OS_DYNSYM) { s->sh_link = (uint32_t)os[OS_DYNSTR].shndx; s->sh_info = 1; }
        else if (id == OS_HASH || id == OS_GNU_HASH) { s->sh_link = (uint32_t)os[OS_DYNSYM].shndx; }
        else if (id == OS_GNU_VERSION) { s->sh_link = (uint32_t)os[OS_DYNSYM].shndx; }
        else if (id == OS_GNU_VERSION_D) {
            s->sh_link = (uint32_t)os[OS_DYNSTR].shndx;
            s->sh_info = (uint32_t)l->verdef_count;
        }
        else if (id == OS_GNU_VERSION_R) {
            s->sh_link = (uint32_t)os[OS_DYNSTR].shndx;
            s->sh_info = (uint32_t)l->verneed_count;
        }
        else if (id == OS_RELA_DYN || id == OS_RELA_PLT) { s->sh_link = (uint32_t)os[OS_DYNSYM].shndx; }
        else if (id == OS_DYNAMIC) { s->sh_link = (uint32_t)os[OS_DYNSTR].shndx; }
        else if (id == OS_SYMTAB) {
            s->sh_link = (uint32_t)os[OS_STRTAB].shndx;
            s->sh_info = l->symtab_first_global ? (uint32_t)l->symtab_first_global
                                                : (uint32_t)(1 + l->nlocal_out_syms);
        }
    }
    for (size_t i = 0; i < l->nerels; i++) {
        EmitRelSec *e = &l->erels[i];
        if (e->shndx <= 0) continue;
        Elf64_Shdr *s = &sh[e->shndx];
        s->sh_name = e->name_off;
        s->sh_type = SHT_RELA;
        s->sh_flags = SHF_INFO_LINK;
        s->sh_addr = 0;
        s->sh_offset = e->offset;
        s->sh_size = e->size;
        s->sh_link = (uint32_t)os[OS_SYMTAB].shndx;
        s->sh_info = (uint32_t)os[e->outsec].shndx;
        s->sh_addralign = 8;
        s->sh_entsize = sizeof(Elf64_Rela);
    }
}

void link_build_image(Link *l) {
    if (!l->headers_written) link_build_headers(l);
    build_id_finalize(l);
    if (l->shnum == 0) return;
    if (l->machine == EM_S390) s390x_bswap_image(l);
    if (l->machine == EM_PPC64) ppc64_endian_fixup(l);
    if (l->machine == EM_SPARCV9) elf64_be_endian_fixup(l);
}

static void mem_add_ordered(Link *l, InputFile *f) {
    if (l->nordered == l->capordered) {
        l->capordered = l->capordered ? l->capordered * 2 : 16;
        l->ordered = xrealloc(l->ordered, l->capordered * sizeof(InputFile *));
    }
    f->sym_rank = (uint32_t)l->nordered;
    f->ord = (int)l->nordered;
    l->ordered[l->nordered++] = f;
    f->loaded = 1;
}

static int mem_link_run(Link *l, const TldMemObj *objs, size_t n) {
    InputFile **files = xcalloc(n ? n : 1, sizeof(InputFile *));
    size_t total_syms = 0, total_globals = 0;
    for (size_t i = 0; i < n; i++) {
        const TldMemObj *o = &objs[i];
        if (!o->data || o->size < sizeof(Elf64_Ehdr))
            die("in-memory object %zu is too small", i);
        InputFile *f = xcalloc(1, sizeof(InputFile));
        char namebuf[64];
        snprintf(namebuf, sizeof(namebuf), "mem[%zu]", i);
        f->path = xstrdup(o->name && *o->name ? o->name : namebuf);
        f->data = (uint8_t *)o->data;
        f->size = o->size;
        parse_elf_file(f);
        if (!f->is_obj)
            die("%s: tld_link_memory accepts relocatable ET_REL objects only", f->path);
        if (!l->machine) l->machine = f->ehdr->e_machine;
        else if (f->ehdr->e_machine != (uint16_t)l->machine)
            die("%s: ELF machine %u does not match %d", f->path, f->ehdr->e_machine, l->machine);
        if (f->ehdr->e_machine == EM_PPC64 || f->ehdr->e_machine == EM_SPARCV9) {
            if (l->be_set && f->be != l->be)
                die("%s: ELF endianness does not match target", f->path);
            if (!l->be_set) { l->be = f->be; l->be_set = 1; }
        }
        if (l->machine != EM_X86_64 && l->machine != EM_AARCH64 &&
            l->machine != EM_LOONGARCH && l->machine != EM_S390 &&
            l->machine != EM_RISCV && l->machine != EM_PPC64 &&
            l->machine != EM_SPARCV9)
            die("unsupported ELF machine %d", l->machine);
        files[i] = f;
        total_syms += f->nsyms;
        total_globals += f->nglobal_entries;
    }
    sym_reserve(l, total_syms, total_globals);
    for (size_t i = 0; i < n; i++) {
        InputFile *f = files[i];
        mem_add_ordered(l, f);
        comdat_dedup(l);
        sym_register_object(f);
    }
    free(files);

    sym_finalize(l);
    reloc_prescan(l);
    layout_size_inputs(l);
    eh_frame_prepare(l);
    tls_pre_layout(l);
    l->has_dynamic = (l->ndsos > 0) || l->opt.shared || (l->ndynrels > 0) || (l->nplt > 0);
    if (l->has_dynamic) dyn_prepare(l);
    symtab_prepare(l);
    build_id_prepare(l);
    package_metadata_prepare(l);
    layout_sections(l);
    sym_finalize_addrs(l);
    tls_prepare(l);
    symtab_finalize(l);
    dyn_finalize(l);
    debug_finalize(l);
    build_outbuf(l);
    reloc_apply(l);
    eh_frame_finalize(l);
    dyn_apply_relocs(l);
    link_build_image(l);
    return TLD_MEM_OK;
}

int tld_link_memory(const TldMemObj *objs, size_t n, unsigned out_flags,
                    TldMemImage *out) {
    if (!out) return TLD_MEM_EINVAL;
    out->data = NULL;
    out->size = 0;
    tld_die_msg[0] = 0;
    if (!objs || n == 0) {
        snprintf(tld_die_msg, sizeof(tld_die_msg), "no input objects");
        return TLD_MEM_EINVAL;
    }
    if (out_flags & ~(TLD_MEM_PIE | TLD_MEM_SHARED | TLD_MEM_STRIP | TLD_MEM_NOW)) {
        snprintf(tld_die_msg, sizeof(tld_die_msg), "unknown output flags 0x%x", out_flags);
        return TLD_MEM_EINVAL;
    }

    jmp_buf env;
    jmp_buf *prev = tld_die_jmp;
    tld_die_jmp = &env;
    if (setjmp(env)) {
        tld_die_jmp = prev;
        out->data = NULL;
        out->size = 0;
        return TLD_MEM_ELINK;
    }

    Link *l = xcalloc(1, sizeof(Link));
    l->debuglink_id = -1;
    l->gdb_index_id = -1;
    pool_init(0);
    sym_reset();
    comdat_reset();
    sym_init(l);
    outsec_init(l);
    l->opt.dynamic_linker = "/lib64/ld-linux-x86-64.so.2";
    l->opt.shared = (out_flags & TLD_MEM_SHARED) != 0;
    l->opt.pie = l->opt.shared || (out_flags & TLD_MEM_PIE) != 0;
    l->opt.emit_symtab = !(out_flags & TLD_MEM_STRIP);
    l->opt.hash_gnu = 1;
    l->opt.relro = 1;
    l->opt.now = (out_flags & TLD_MEM_NOW) != 0;
    l->opt.eh_frame_hdr = 1;

    int rc = mem_link_run(l, objs, n);
    if (rc == TLD_MEM_OK) {
        out->data = l->outbuf;
        out->size = l->outbuf_size;
        l->outbuf = NULL;
    }
    tld_die_jmp = prev;
    return rc;
}

void tld_mem_free(TldMemImage *img) {
    if (!img) return;
    free(img->data);
    img->data = NULL;
    img->size = 0;
}

const char *tld_mem_error(void) {
    return tld_die_msg;
}
