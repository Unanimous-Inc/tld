#!/usr/bin/env python3
"""Structural checks for linked AArch64 outputs (no execution needed)."""
import struct
import sys

EM_AARCH64 = 183
ET_EXEC = 2
ET_DYN = 3
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_DYNSYM = 11

R_AARCH64_GLOB_DAT = 1025
R_AARCH64_JUMP_SLOT = 1026
R_AARCH64_RELATIVE = 1027


class ELF:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        d = self.data
        assert d[:4] == b"\x7fELF", "not an ELF file"
        assert d[4] == 2, "not ELF64"
        assert d[5] == 1, "not little-endian"
        self.e_type = struct.unpack_from("<H", d, 16)[0]
        self.e_machine = struct.unpack_from("<H", d, 18)[0]
        self.e_entry = struct.unpack_from("<Q", d, 24)[0]
        e_shoff = struct.unpack_from("<Q", d, 40)[0]
        e_shentsize = struct.unpack_from("<H", d, 58)[0]
        e_shnum = struct.unpack_from("<H", d, 60)[0]
        e_shstrndx = struct.unpack_from("<H", d, 62)[0]
        self.shdrs = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            fields = struct.unpack_from("<IIQQQQIIQQ", d, off)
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
                struct.unpack_from("<IBBHQQ", self.data, off)
            if not st_name:
                continue
            sname = self._cstr(strsec["offset"] + st_name)
            out.setdefault(sname, st_value)
        return out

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
        return struct.unpack("<I", self.read(vaddr, 4))[0]

    def u64(self, vaddr):
        return struct.unpack("<Q", self.read(vaddr, 8))[0]

    def rela(self, name):
        sec = self.sections.get(name)
        if not sec:
            return []
        out = []
        for i in range(sec["size"] // 24):
            off = sec["offset"] + i * 24
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", self.data, off)
            out.append({
                "offset": r_offset,
                "type": r_info & 0xffffffff,
                "sym": r_info >> 32,
                "addend": r_addend,
            })
        return out


def page(x):
    return x & ~0xfff


def sext(v, bits):
    if v & (1 << (bits - 1)):
        v -= 1 << bits
    return v


def dec_adrp(insn, pc):
    assert (insn & 0x9f000000) == 0x90000000, "not an adrp: %08x" % insn
    immlo = (insn >> 29) & 3
    immhi = (insn >> 5) & 0x7ffff
    imm = sext((immhi << 2) | immlo, 21)
    return insn & 31, page(pc) + (imm << 12)


def dec_adr(insn, pc):
    assert (insn & 0x9f000000) == 0x10000000, "not an adr: %08x" % insn
    immlo = (insn >> 29) & 3
    immhi = (insn >> 5) & 0x7ffff
    imm = sext((immhi << 2) | immlo, 21)
    return insn & 31, pc + imm


def dec_add_imm(insn):
    assert (insn & 0xff800000) == 0x91000000, "not an add imm: %08x" % insn
    return (insn & 31), ((insn >> 5) & 31), ((insn >> 10) & 0xfff)


def dec_ldr_imm(insn):
    assert (insn & 0xffc00000) == 0xf9400000, "not an ldr x: %08x" % insn
    return (insn & 31), ((insn >> 5) & 31), ((insn >> 10) & 0xfff) * 8


def dec_branch26(insn, pc):
    assert (insn & 0x7c000000) == 0x14000000, "not b/bl: %08x" % insn
    imm = sext(insn & 0x03ffffff, 26) << 2
    return pc + imm


def check_static(elf):
    assert elf.e_machine == EM_AARCH64, elf.e_machine
    assert elf.e_type == ET_EXEC, elf.e_type
    start = elf.sym("_start")
    assert elf.e_entry == start, (hex(elf.e_entry), hex(start))
    helper = elf.sym("helper")
    helper2 = elf.sym("helper2")
    gvar = elf.sym("gvar")
    gptr = elf.sym("gptr")
    msg = elf.sym("msg")
    got = elf.section(".got")

    i0 = elf.u32(start)
    rd, pg = dec_adrp(i0, start)
    assert rd == 0 and pg == page(msg), (rd, hex(pg), hex(msg))
    rd, rn, imm = dec_add_imm(elf.u32(start + 4))
    assert (rd, rn) == (0, 0) and imm == (msg & 0xfff)
    rd, pg = dec_adrp(elf.u32(start + 8), start + 8)
    assert rd == 1 and pg == page(got["addr"]), (rd, hex(pg))
    rt, rn, imm = dec_ldr_imm(elf.u32(start + 12))
    assert (rt, rn) == (1, 1) and pg + imm == got["addr"], (rt, rn, hex(pg + imm))
    rd, target = dec_adr(elf.u32(start + 16), start + 16)
    assert rd == 2 and target == msg, (rd, hex(target), hex(msg))
    assert dec_branch26(elf.u32(start + 20), start + 20) == helper
    assert dec_branch26(elf.u32(start + 24), start + 24) == helper2

    assert elf.u64(got["addr"]) == gvar, "static GOT slot not filled"
    assert elf.u64(gptr) == gvar, "ABS64 data relocation wrong"
    print("static ok")


def check_pie(elf):
    assert elf.e_machine == EM_AARCH64, elf.e_machine
    assert elf.e_type == ET_DYN, elf.e_type
    plt = elf.section(".plt")
    gotplt = elf.section(".got.plt")
    got = elf.section(".got")
    dynsym = elf.sections[".dynsym"]
    strsec = elf.shdrs[dynsym["link"]]

    def dyn_name(idx):
        off = dynsym["offset"] + idx * 24
        st_name = struct.unpack_from("<I", elf.data, off)[0]
        end = elf.data.index(b"\0", strsec["offset"] + st_name)
        return elf.data[strsec["offset"] + st_name:end].decode()

    rela_plt = elf.rela(".rela.plt")
    rela_dyn = elf.rela(".rela.dyn")
    assert len(rela_plt) == 1, rela_plt
    assert rela_plt[0]["type"] == R_AARCH64_JUMP_SLOT
    assert dyn_name(rela_plt[0]["sym"]) == "ext_func"
    assert plt["size"] == 32 + 16, hex(plt["size"])
    assert gotplt["size"] == (3 + 1) * 8, hex(gotplt["size"])

    glob = [r for r in rela_dyn if r["type"] == R_AARCH64_GLOB_DAT]
    assert len(glob) == 1 and glob[0]["sym"]
    assert dyn_name(glob[0]["sym"]) == "ext_func"
    assert got["addr"] <= glob[0]["offset"] < got["addr"] + got["size"]
    rels = [r for r in rela_dyn if r["type"] == R_AARCH64_RELATIVE]
    got_rel = [r for r in rels if got["addr"] <= r["offset"] < got["addr"] + got["size"]]
    assert len(got_rel) == 1, rels
    assert got_rel[0]["addend"] == elf.sym("my_data")
    slot_ext = glob[0]["offset"]
    slot_data = got_rel[0]["offset"]

    p = plt["addr"]
    assert elf.u32(p) == 0xa9bf7bf0  # stp x16, x30, [sp, #-16]!
    rd, pg = dec_adrp(elf.u32(p + 4), p + 4)
    assert rd == 16 and pg == page(gotplt["addr"] + 16)
    rt, rn, imm = dec_ldr_imm(elf.u32(p + 8))
    assert (rt, rn) == (17, 16) and pg + imm == gotplt["addr"] + 16
    rd, rn, imm = dec_add_imm(elf.u32(p + 12))
    assert (rd, rn) == (16, 16) and pg + imm == gotplt["addr"] + 16
    assert elf.u32(p + 16) == 0xd61f0220
    assert elf.u32(p + 20) == 0xd503201f
    assert elf.u32(p + 24) == 0xd503201f
    assert elf.u32(p + 28) == 0xd503201f

    stub = p + 32
    rd, pg = dec_adrp(elf.u32(stub), stub)
    assert rd == 16 and pg == page(gotplt["addr"] + 24)
    rt, rn, imm = dec_ldr_imm(elf.u32(stub + 4))
    assert (rt, rn) == (17, 16) and pg + imm == gotplt["addr"] + 24
    rd, rn, imm = dec_add_imm(elf.u32(stub + 8))
    assert (rd, rn) == (16, 16) and pg + imm == gotplt["addr"] + 24
    assert elf.u32(stub + 12) == 0xd61f0220

    assert elf.u64(gotplt["addr"]) == elf.section(".dynamic")["addr"]
    assert elf.u64(gotplt["addr"] + 24) == p, "PLT GOT slot must start at PLT0"

    start = elf.sym("_start")
    assert elf.e_entry == start
    assert dec_branch26(elf.u32(start), start) == stub
    rd, pg = dec_adrp(elf.u32(start + 4), start + 4)
    rt, rn, imm = dec_ldr_imm(elf.u32(start + 8))
    assert rd == 0 and (rt, rn) == (0, 0) and pg + imm == slot_ext
    rd, pg = dec_adrp(elf.u32(start + 12), start + 12)
    rt, rn, imm = dec_ldr_imm(elf.u32(start + 16))
    assert rd == 1 and (rt, rn) == (1, 1) and pg + imm == slot_data
    rd, pg = dec_adrp(elf.u32(start + 20), start + 20)
    rt, rn, imm = dec_ldr_imm(elf.u32(start + 24))
    assert rd == 2 and (rt, rn) == (2, 2) and pg + imm == slot_data
    assert dec_branch26(elf.u32(start + 28), start + 28) == start
    print("pie ok")


def main():
    mode, path = sys.argv[1], sys.argv[2]
    elf = ELF(path)
    if mode == "static":
        check_static(elf)
    elif mode == "pie":
        check_pie(elf)
    else:
        raise SystemExit("unknown mode %s" % mode)


if __name__ == "__main__":
    main()
