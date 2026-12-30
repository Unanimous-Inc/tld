#!/usr/bin/env python3
"""Structural checks for linked PowerPC64 (ELFv2) outputs, both endians."""
import struct
import sys

EM_PPC64 = 21
ET_EXEC = 2
ET_DYN = 3
SHT_SYMTAB = 2
SHT_RELA = 4
SHT_DYNSYM = 11

R_PPC64_GLOB_DAT = 20
R_PPC64_JMP_SLOT = 21
R_PPC64_RELATIVE = 22


class ELF:
    def __init__(self, path, endian):
        self.data = open(path, "rb").read()
        d = self.data
        assert d[:4] == b"\x7fELF", "not an ELF file"
        assert d[4] == 2, "not ELF64"
        self.ei_data = d[5]
        want = 1 if endian == "le" else 2
        assert self.ei_data == want, "endianness %d, expected %d" % (self.ei_data, want)
        self.e = "<" if endian == "le" else ">"
        e = self.e
        self.e_type = struct.unpack_from(e + "H", d, 16)[0]
        self.e_machine = struct.unpack_from(e + "H", d, 18)[0]
        self.e_version = struct.unpack_from(e + "I", d, 20)[0]
        self.e_entry = struct.unpack_from(e + "Q", d, 24)[0]
        self.e_flags = struct.unpack_from(e + "I", d, 48)[0]
        e_shoff = struct.unpack_from(e + "Q", d, 40)[0]
        e_shentsize = struct.unpack_from(e + "H", d, 58)[0]
        e_shnum = struct.unpack_from(e + "H", d, 60)[0]
        e_shstrndx = struct.unpack_from(e + "H", d, 62)[0]
        self.shdrs = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            fields = struct.unpack_from(e + "IIQQQQIIQQ", d, off)
            self.shdrs.append({
                "name_off": fields[0], "type": fields[1], "flags": fields[2],
                "addr": fields[3], "offset": fields[4], "size": fields[5],
                "link": fields[6], "info": fields[7], "align": fields[8],
                "entsize": fields[9],
            })
        shstr = self.shdrs[e_shstrndx]
        for s in self.shdrs:
            s["name"] = self._cstr(shstr["offset"] + s["name_off"])
        self.sections = {s["name"]: s for s in self.shdrs if s["name"]}
        self.symtab = self._symtab(".symtab", SHT_SYMTAB)
        self.dynsym = self._symtab(".dynsym", SHT_DYNSYM)

    def _cstr(self, off):
        end = self.data.index(b"\0", off)
        return self.data[off:end].decode()

    def _symtab(self, name, typ):
        sec = self.sections.get(name)
        if not sec or sec["type"] != typ:
            return {}
        strsec = self.shdrs[sec["link"]]
        out = {}
        n = sec["size"] // 24
        for i in range(n):
            off = sec["offset"] + i * 24
            st_name, st_info, st_other, st_shndx, st_value, st_size = \
                struct.unpack_from(self.e + "IBBHQQ", self.data, off)
            if not st_name:
                continue
            sname = self._cstr(strsec["offset"] + st_name)
            out.setdefault(sname, st_value)
        return out

    def dyn_name(self, idx):
        sec = self.sections[".dynsym"]
        strsec = self.shdrs[sec["link"]]
        off = sec["offset"] + idx * 24
        st_name = struct.unpack_from(self.e + "I", self.data, off)[0]
        end = self.data.index(b"\0", strsec["offset"] + st_name)
        return self.data[strsec["offset"] + st_name:end].decode()

    def section(self, name):
        assert name in self.sections, "missing section %s" % name
        return self.sections[name]

    def sym(self, name):
        assert name in self.symtab, "missing symbol %s" % name
        return self.symtab[name]

    def read(self, vaddr, n):
        for s in self.shdrs:
            if s["type"] == 8:  # SHT_NOBITS
                continue
            if s["addr"] and s["addr"] <= vaddr and vaddr + n <= s["addr"] + s["size"]:
                off = s["offset"] + (vaddr - s["addr"])
                return self.data[off:off + n]
        raise AssertionError("address 0x%x not mapped" % vaddr)

    def u32(self, vaddr):
        return struct.unpack(self.e + "I", self.read(vaddr, 4))[0]

    def u64(self, vaddr):
        return struct.unpack(self.e + "Q", self.read(vaddr, 8))[0]

    def u16(self, vaddr):
        return struct.unpack(self.e + "H", self.read(vaddr, 2))[0]

    def rela(self, name):
        sec = self.sections.get(name)
        if not sec:
            return []
        out = []
        for i in range(sec["size"] // 24):
            off = sec["offset"] + i * 24
            r_offset, r_info, r_addend = struct.unpack_from(self.e + "QQq", self.data, off)
            out.append({
                "offset": r_offset,
                "type": r_info & 0xffffffff,
                "sym": r_info >> 32,
                "addend": r_addend,
            })
        return out


def sext(v, bits):
    if v & (1 << (bits - 1)):
        v -= 1 << bits
    return v


def dec_dform(insn, opcode):
    assert (insn >> 26) == opcode, "unexpected opcode in %08x (want %d)" % (insn, opcode)
    rt = (insn >> 21) & 31
    ra = (insn >> 16) & 31
    imm = sext(insn & 0xffff, 16)
    return rt, ra, imm


def dec_dsform(insn, opcode):
    assert (insn >> 26) == opcode, "unexpected opcode in %08x (want %d)" % (insn, opcode)
    rt = (insn >> 21) & 31
    ra = (insn >> 16) & 31
    imm = sext(insn & 0xfffc, 16)
    return rt, ra, imm


def dec_branch(insn, pc):
    assert (insn >> 26) == 18, "not b/bl: %08x" % insn
    li = sext(insn & 0x03fffffc, 26)
    return pc + li


def dec_bc(insn, pc):
    assert (insn >> 26) == 16, "not bc: %08x" % insn
    bd = sext(insn & 0xfffc, 16)
    return pc + bd


def check_toc_prologue(elf, start, toc):
    # addis 2, 12, .TOC.-_start@ha ; addi 2, 2, .TOC.-_start@l
    rt0, ra0, ha = dec_dform(elf.u32(start), 15)
    rt1, ra1, lo = dec_dform(elf.u32(start + 4), 14)
    assert (rt0, ra0) == (2, 12), (rt0, ra0)
    assert (rt1, ra1) == (2, 2), (rt1, ra1)
    delta = (ha << 16) + lo
    assert delta == toc - start, (hex(delta & ((1 << 64) - 1)), hex(toc - start))


def check_static(elf):
    assert elf.e_machine == EM_PPC64, elf.e_machine
    assert elf.e_type == ET_EXEC, elf.e_type
    assert (elf.e_flags & 3) == 2, "not ELFv2 output: e_flags=%x" % elf.e_flags
    start = elf.sym("_start")
    assert elf.e_entry == start
    helper = elf.sym("helper")
    helper2 = elf.sym("helper2")
    gvar = elf.sym("gvar")
    gptr = elf.sym("gptr")
    got = elf.section(".got")
    toc = got["addr"]

    check_toc_prologue(elf, start, toc)

    # TOC16 load of gvar: addis r3, r2, @ha ; ld r3, @l(r3)
    rt, ra, ha = dec_dform(elf.u32(start + 8), 15)
    assert (rt, ra) == (3, 2), (rt, ra)
    rt, ra, lo = dec_dsform(elf.u32(start + 12), 58)
    assert (rt, ra) == (3, 3), (rt, ra)
    assert toc + (ha << 16) + lo == gvar, (hex(toc + (ha << 16) + lo), hex(gvar))

    # GOT16 load: slot address resolves into .got and holds gvar
    rt, ra, ha = dec_dform(elf.u32(start + 16), 15)
    assert (rt, ra) == (4, 2), (rt, ra)
    rt, ra, lo = dec_dsform(elf.u32(start + 20), 58)
    assert (rt, ra) == (4, 4), (rt, ra)
    slot = toc + (ha << 16) + lo
    assert got["addr"] <= slot < got["addr"] + got["size"], (hex(slot), hex(got["addr"]))
    assert elf.u64(slot) == gvar, (hex(elf.u64(slot)), hex(gvar))

    assert dec_branch(elf.u32(start + 24), start + 24) == helper
    assert dec_branch(elf.u32(start + 28), start + 28) == helper2
    assert dec_bc(elf.u32(start + 36), start + 36) == helper2

    assert elf.u64(gptr) == gvar, "ADDR64 data relocation wrong"
    halfp = elf.sym("halfp")
    assert elf.u16(halfp) == (gvar & 0xffff), "ADDR16 data relocation wrong"
    print("static ok (%s)" % ("be" if elf.ei_data == 2 else "le"))


def check_pie(elf):
    assert elf.e_machine == EM_PPC64, elf.e_machine
    assert elf.e_type == ET_DYN, elf.e_type
    assert (elf.e_flags & 3) == 2, "not ELFv2 output"
    plt = elf.section(".plt")
    gotplt = elf.section(".got.plt")
    got = elf.section(".got")
    toc = got["addr"]
    my_data = elf.sym("my_data")

    rela_plt = elf.rela(".rela.plt")
    rela_dyn = elf.rela(".rela.dyn")
    assert len(rela_plt) == 1, rela_plt
    assert rela_plt[0]["type"] == R_PPC64_JMP_SLOT
    assert elf.dyn_name(rela_plt[0]["sym"]) == "ext_func"
    assert rela_plt[0]["offset"] == gotplt["addr"] + 24
    assert plt["size"] == 16, hex(plt["size"])
    assert gotplt["size"] == 32, hex(gotplt["size"])

    p = plt["addr"]
    rt, ra, ha = dec_dform(elf.u32(p), 15)
    assert (rt, ra) == (12, 2), (rt, ra)
    rt, ra, lo = dec_dsform(elf.u32(p + 4), 58)
    assert (rt, ra) == (12, 12), (rt, ra)
    assert toc + (ha << 16) + lo == gotplt["addr"] + 24, "PLT stub slot wrong"
    assert elf.u32(p + 8) == 0x7d8903a6, "mtctr r12 missing"
    assert elf.u32(p + 12) == 0x4e800420, "bctr missing"

    start = elf.sym("_start")
    assert elf.e_entry == start
    check_toc_prologue(elf, start, toc)
    assert dec_branch(elf.u32(start + 8), start + 8) == p, "call to PLT stub missing"

    # ext_data@got -> GLOB_DAT slot
    rt, ra, ha = dec_dform(elf.u32(start + 12), 15)
    assert (rt, ra) == (4, 2), (rt, ra)
    rt, ra, lo = dec_dsform(elf.u32(start + 16), 58)
    assert (rt, ra) == (4, 4), (rt, ra)
    slot_ext = toc + (ha << 16) + lo
    assert got["addr"] <= slot_ext < got["addr"] + got["size"]

    # my_data@got -> RELATIVE slot
    rt, ra, ha = dec_dform(elf.u32(start + 20), 15)
    assert (rt, ra) == (5, 2), (rt, ra)
    rt, ra, lo = dec_dsform(elf.u32(start + 24), 58)
    assert (rt, ra) == (5, 5), (rt, ra)
    slot_data = toc + (ha << 16) + lo

    glob = [r for r in rela_dyn if r["type"] == R_PPC64_GLOB_DAT]
    assert len(glob) == 1 and glob[0]["offset"] == slot_ext, glob
    assert elf.dyn_name(glob[0]["sym"]) == "ext_data"
    rels = [r for r in rela_dyn if r["type"] == R_PPC64_RELATIVE]
    got_rel = [r for r in rels if r["offset"] == slot_data]
    assert len(got_rel) == 1, rels
    assert got_rel[0]["addend"] == my_data, (hex(got_rel[0]["addend"]), hex(my_data))
    assert elf.u64(slot_data) == my_data, "RELATIVE GOT slot not pre-filled"
    assert elf.u64(gotplt["addr"]) == elf.section(".dynamic")["addr"]
    assert dec_branch(elf.u32(start + 28), start + 28) == start
    print("pie ok (%s)" % ("be" if elf.ei_data == 2 else "le"))


def check_cobj(elf):
    assert elf.e_machine == EM_PPC64, elf.e_machine
    assert elf.e_type == ET_DYN, elf.e_type
    assert (elf.e_flags & 3) == 2, "not ELFv2 output"
    assert "get" in elf.symtab and "gvar" in elf.symtab
    rela = elf.rela(".rela.dyn")
    names = set()
    for r in rela:
        if r["sym"]:
            names.add(elf.dyn_name(r["sym"]))
    assert "ext_data" in names, ("missing dynamic reloc for ext_data", names)
    print("cobj ok (%s)" % ("be" if elf.ei_data == 2 else "le"))


def main():
    mode, endian, path = sys.argv[1], sys.argv[2], sys.argv[3]
    elf = ELF(path, endian)
    if mode == "static":
        check_static(elf)
    elif mode == "pie":
        check_pie(elf)
    elif mode == "cobj":
        check_cobj(elf)
    else:
        raise SystemExit("unknown mode %s" % mode)


if __name__ == "__main__":
    main()
