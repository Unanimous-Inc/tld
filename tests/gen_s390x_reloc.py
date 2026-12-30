#!/usr/bin/env python3
"""Emit a big-endian s390x ET_REL object with explicit R_390 relocations
(PC32, PLT32, 32, 64, GOT32, GOT64) that the clang assembler will not emit."""
import struct
import sys

ET_REL = 1
EM_S390 = 22
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHF_ALLOC = 2
SHF_WRITE = 1
SHF_EXECINSTR = 4
STB_LOCAL = 0
STB_GLOBAL = 1
STT_SECTION = 3
STT_FUNC = 2
STT_OBJECT = 1


def sym(name, info, shndx, value=0, size=0):
    return struct.pack(">IBBHQQ", name, info, 0, shndx, value, size)


def main():
    out = sys.argv[1]
    shstr = b"\0.text\0.data\0.rela.text\0.symtab\0.strtab\0.shstrtab\0"
    strtab = b"\0helper\0gvar\0_start\0"
    n_helper = strtab.index(b"helper")
    n_gvar = strtab.index(b"gvar")
    n_start = strtab.index(b"_start")

    text = bytearray(48)
    text[44:46] = b"\x07\xfe"
    text[46:48] = b"\x07\xfe"
    data = struct.pack(">Q", 0x1122334455667788)

    syms = b"".join([
        sym(0, 0, 0),
        sym(0, STT_SECTION, 1),
        sym(0, STT_SECTION, 2),
        sym(n_helper, (STB_GLOBAL << 4) | STT_FUNC, 1, 44, 2),
        sym(n_gvar, (STB_GLOBAL << 4) | STT_OBJECT, 2, 0, 8),
        sym(n_start, (STB_GLOBAL << 4) | STT_FUNC, 1, 46, 2),
    ])

    relocs = [
        (0, 5, 3, 0),    # R_390_PC32  helper
        (4, 8, 3, 0),    # R_390_PLT32 helper
        (8, 4, 4, 0),    # R_390_32    gvar
        (12, 22, 4, 0),  # R_390_64    gvar
        (20, 7, 3, 0),   # R_390_GOT32 helper
        (24, 7, 4, 0),   # R_390_GOT32 gvar
        (28, 24, 3, 0),  # R_390_GOT64 helper
        (36, 24, 4, 0),  # R_390_GOT64 gvar
    ]
    rela = b"".join(
        struct.pack(">QQq", off, (sy << 32) | ty, add)
        for off, ty, sy, add in relocs)

    sections = [
        (b"", SHT_NULL, 0, 0, b"", 0, 0, 0, 0),
        (b".text", SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 2, bytes(text), 0, 0, 2, 0),
        (b".data", SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 8, data, 0, 0, 8, 0),
        (b".rela.text", SHT_RELA, 0, 8, rela, 4, 1, 8, 24),
        (b".symtab", SHT_SYMTAB, 0, 8, syms, 5, 3, 8, 24),
        (b".strtab", SHT_STRTAB, 0, 1, strtab, 0, 0, 1, 0),
        (b".shstrtab", SHT_STRTAB, 0, 1, shstr, 0, 0, 1, 0),
    ]

    body = bytearray(64)  # ehdr placeholder
    offsets = []
    for name, typ, flags, align, content, link, info, addralign, entsize in sections:
        if typ == SHT_NULL:
            offsets.append(0)
            continue
        while len(body) % align:
            body.append(0)
        offsets.append(len(body))
        body.extend(content)
        if len(body) % 8:
            body.extend(b"\0" * (8 - len(body) % 8))

    shoff = len(body)
    name_off = {s[0]: shstr.index(s[0]) for s in sections if s[0]}
    for (name, typ, flags, align, content, link, info, addralign, entsize), off in zip(sections, offsets):
        if typ == SHT_NULL:
            body.extend(b"\0" * 64)
            continue
        body.extend(struct.pack(">IIQQQQIIQQ", name_off[name], typ, flags, 0, off,
                                len(content), link, info, addralign, entsize))

    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2
    hdr[5] = 2
    hdr[6] = 1
    struct.pack_into(">HHIQQQIHHHHHH", hdr, 16,
                     ET_REL, EM_S390, 1, 0, 0, shoff, 0,
                     64, 0, 0, 64, len(sections), 6)
    body[0:64] = hdr
    open(out, "wb").write(body)


if __name__ == "__main__":
    main()
