#!/usr/bin/env python3
"""Structural checks for linked LoongArch outputs (no execution needed)."""
import struct
import sys

EM_LOONGARCH = 258
ET_EXEC = 2
ET_DYN = 3
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_DYNSYM = 11

R_LARCH_64 = 2
R_LARCH_RELATIVE = 3
R_LARCH_JUMP_SLOT = 5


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


def j20(insn):
    return sext((insn >> 5) & 0xfffff, 20)


def k12(insn):
    return sext((insn >> 10) & 0xfff, 12)


def k16(insn):
    return sext((insn >> 10) & 0xffff, 16)


def dec_pcalau12i(insn):
    assert (insn & 0xfe000000) == 0x1a000000, "not a pcalau12i: %08x" % insn
    return insn & 31, j20(insn)


def dec_pcaddu12i(insn):
    assert (insn & 0xfe000000) == 0x1c000000, "not a pcaddu12i: %08x" % insn
    return insn & 31, j20(insn)


def dec_addi_d(insn):
    assert (insn & 0xffc00000) == 0x02c00000, "not an addi.d: %08x" % insn
    return insn & 31, (insn >> 5) & 31, k12(insn)


def dec_ld_d(insn):
    assert (insn & 0xffc00000) == 0x28c00000, "not an ld.d: %08x" % insn
    return insn & 31, (insn >> 5) & 31, k12(insn)


def dec_jirl(insn):
    assert (insn & 0xfc000000) == 0x4c000000, "not a jirl: %08x" % insn
    return insn & 31, (insn >> 5) & 31, k16(insn)


def dec_branch(insn):
    op = insn >> 26
    assert op in (0x14, 0x15), "not a b/bl: %08x" % insn
    imm26 = ((insn & 0x3ff) << 16) | ((insn >> 10) & 0xffff)
    return ("bl" if op == 0x15 else "b"), sext(imm26, 26) << 2


def dec_sub_d(insn):
    assert (insn & 0xffff8000) == 0x00118000, "not a sub.d: %08x" % insn
    rd = insn & 31
    rj = (insn >> 5) & 31
    rk = (insn >> 10) & 31
    return rd, rj, rk


def dec_srli_d(insn):
    assert (insn & 0xffff0000) == 0x00450000, "not a srli.d: %08x" % insn
    return insn & 31, (insn >> 5) & 31, (insn >> 10) & 0x3f


def decode_la_targets(elf, pc):
    """Decode a pcalau12i + addi.d/ld.d pair at pc; returns absolute target."""
    rd0, imm = dec_pcalau12i(elf.u32(pc))
    base = page(pc) + (imm << 12)
    rd1, rj, off = dec_addi_d(elf.u32(pc + 4))
    assert rd1 == rd0 and rj == rd0, (rd1, rj, rd0)
    return base + off


def check_static(elf):
    assert elf.e_machine == EM_LOONGARCH, elf.e_machine
    assert elf.e_type == ET_EXEC, elf.e_type
    start = elf.sym("_start")
    assert elf.e_entry == start, (hex(elf.e_entry), hex(start))
    helper = elf.sym("helper")
    helper2 = elf.sym("helper2")
    gvar = elf.sym("gvar")
    gptr = elf.sym("gptr")
    msg = elf.sym("msg")
    got = elf.section(".got")

    target = decode_la_targets(elf, start)
    assert target == msg, (hex(target), hex(msg))

    rd0, imm = dec_pcalau12i(elf.u32(start + 8))
    base = page(start + 8) + (imm << 12)
    rd1, rj, off = dec_ld_d(elf.u32(start + 12))
    assert rd1 == rd0 and rj == rd0, (rd1, rj, rd0)
    slot = base + off
    assert got["addr"] <= slot < got["addr"] + got["size"], (hex(slot), hex(got["addr"]))
    assert elf.u64(slot) == gvar, "static GOT slot not filled"

    op, delta = dec_branch(elf.u32(start + 16))
    assert op == "bl" and start + 16 + delta == helper, (op, hex(start + 16 + delta))
    op, delta = dec_branch(elf.u32(start + 20))
    assert op == "b" and start + 20 + delta == helper2, (op, hex(start + 20 + delta))

    assert elf.u64(gptr) == gvar, "ABS64 data relocation wrong"
    print("static ok")


def check_pie(elf):
    assert elf.e_machine == EM_LOONGARCH, elf.e_machine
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
    assert rela_plt[0]["type"] == R_LARCH_JUMP_SLOT
    assert dyn_name(rela_plt[0]["sym"]) == "ext_func"
    assert rela_plt[0]["offset"] == gotplt["addr"] + 16
    assert plt["size"] == 32 + 16, hex(plt["size"])
    assert gotplt["size"] == (2 + 1) * 8, hex(gotplt["size"])

    glob = [r for r in rela_dyn if r["type"] == R_LARCH_64]
    assert len(glob) == 1 and glob[0]["sym"]
    assert dyn_name(glob[0]["sym"]) == "ext_func"
    assert got["addr"] <= glob[0]["offset"] < got["addr"] + got["size"]
    rels = [r for r in rela_dyn if r["type"] == R_LARCH_RELATIVE]
    got_rel = [r for r in rels if got["addr"] <= r["offset"] < got["addr"] + got["size"]]
    assert len(got_rel) == 1, rels
    assert got_rel[0]["addend"] == elf.sym("my_data")
    slot_ext = glob[0]["offset"]
    slot_data = got_rel[0]["offset"]

    # PLT0 header
    p = plt["addr"]
    rd, imm = dec_pcaddu12i(elf.u32(p))
    assert rd == 14 and p + (imm << 12) + k12(elf.u32(p + 8)) == gotplt["addr"]
    rd, rj, rk = dec_sub_d(elf.u32(p + 4))
    assert (rd, rj, rk) == (13, 13, 15)
    rd, rj, off = dec_ld_d(elf.u32(p + 8))
    assert (rd, rj) == (15, 14)
    rd, rj, off = dec_addi_d(elf.u32(p + 12))
    assert (rd, rj) == (13, 13) and off == -44, (rd, rj, off)
    rd, rj, off = dec_addi_d(elf.u32(p + 16))
    assert (rd, rj) == (12, 14) and p + (imm << 12) + off == gotplt["addr"]
    rd, rj, sh = dec_srli_d(elf.u32(p + 20))
    assert (rd, rj, sh) == (13, 13, 1)
    rd, rj, off = dec_ld_d(elf.u32(p + 24))
    assert (rd, rj, off) == (12, 12, 8)
    rd, rj, off = dec_jirl(elf.u32(p + 28))
    assert (rd, rj, off) == (0, 15, 0)

    # PLT entry 0
    stub = p + 32
    rd, imm = dec_pcaddu12i(elf.u32(stub))
    assert rd == 15
    rd, rj, off = dec_ld_d(elf.u32(stub + 4))
    assert (rd, rj) == (15, 15)
    assert stub + (imm << 12) + off == gotplt["addr"] + 16
    rd, rj, off = dec_jirl(elf.u32(stub + 8))
    assert (rd, rj, off) == (13, 15, 0)
    assert elf.u32(stub + 12) == 0x03400000

    assert elf.u64(gotplt["addr"] + 16) == p, "PLT GOT slot must start at PLT0"

    start = elf.sym("_start")
    assert elf.e_entry == start
    op, delta = dec_branch(elf.u32(start))
    assert op == "bl" and start + delta == stub, (op, hex(start + delta))
    rd, imm = dec_pcalau12i(elf.u32(start + 4))
    base = page(start + 4) + (imm << 12)
    rd, rj, off = dec_ld_d(elf.u32(start + 8))
    assert base + off == slot_ext, (hex(base + off), hex(slot_ext))
    rd, imm = dec_pcalau12i(elf.u32(start + 12))
    base = page(start + 12) + (imm << 12)
    rd, rj, off = dec_ld_d(elf.u32(start + 16))
    assert base + off == slot_data, (hex(base + off), hex(slot_data))
    my_data = elf.sym("my_data")
    target = decode_la_targets(elf, start + 20)
    assert target == my_data, (hex(target), hex(my_data))
    op, delta = dec_branch(elf.u32(start + 28))
    assert op == "b" and start + 28 + delta == start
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
