#!/usr/bin/env python3
"""Structural checks for linked RISC-V 32-bit outputs (no execution needed)."""
import struct
import sys

EM_RISCV = 243
ET_EXEC = 2
ET_DYN = 3

R_RISCV_32 = 1
R_RISCV_RELATIVE = 3
R_RISCV_JUMP_SLOT = 5


class ELF32:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        d = self.data
        assert d[:4] == b"\x7fELF", "not an ELF file"
        assert d[4] == 1, "not ELF32"
        assert d[5] == 1, "not little-endian"
        self.e_type = struct.unpack_from("<H", d, 16)[0]
        self.e_machine = struct.unpack_from("<H", d, 18)[0]
        self.e_entry = struct.unpack_from("<I", d, 24)[0]
        e_shoff = struct.unpack_from("<I", d, 32)[0]
        e_shentsize = struct.unpack_from("<H", d, 46)[0]
        e_shnum = struct.unpack_from("<H", d, 48)[0]
        e_shstrndx = struct.unpack_from("<H", d, 50)[0]
        self.shdrs = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            fields = struct.unpack_from("<IIIIIIIIII", d, off)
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
        self.symtab = self._symtab(".symtab", 2)
        self.dynsym = self._symtab(".dynsym", 11)

    def _cstr(self, off):
        end = self.data.index(b"\0", off)
        return self.data[off:end].decode()

    def _symtab(self, name, typ):
        sec = self.sections.get(name)
        if not sec or sec["type"] != typ:
            return {}
        strsec = self.shdrs[sec["link"]]
        out = {}
        n = sec["size"] // 16
        for i in range(n):
            off = sec["offset"] + i * 16
            st_name, st_value, st_size, st_info, st_other, st_shndx = \
                struct.unpack_from("<IIIBBH", self.data, off)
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
            if s["type"] == 8:
                continue
            if s["addr"] and s["addr"] <= vaddr and vaddr + n <= s["addr"] + s["size"]:
                off = s["offset"] + (vaddr - s["addr"])
                return self.data[off:off + n]
        raise AssertionError("address 0x%x not mapped" % vaddr)

    def u32(self, vaddr):
        return struct.unpack("<I", self.read(vaddr, 4))[0]

    def rela(self, name):
        sec = self.sections.get(name)
        if not sec:
            return []
        out = []
        for i in range(sec["size"] // 12):
            off = sec["offset"] + i * 12
            r_offset, r_info, r_addend = struct.unpack_from("<IIi", self.data, off)
            out.append({
                "offset": r_offset,
                "type": r_info & 0xff,
                "sym": r_info >> 8,
                "addend": r_addend,
            })
        return out

    def dyn_name(self, idx):
        dynsym = self.sections[".dynsym"]
        strsec = self.shdrs[dynsym["link"]]
        off = dynsym["offset"] + idx * 16
        st_name = struct.unpack_from("<I", self.data, off)[0]
        end = self.data.index(b"\0", strsec["offset"] + st_name)
        return self.data[strsec["offset"] + st_name:end].decode()


def sext(v, bits):
    if v & (1 << (bits - 1)):
        v -= 1 << bits
    return v


def dec_u(insn):
    assert (insn & 0x7f) in (0x17, 0x37), "not auipc/lui: %08x" % insn
    return (insn >> 7) & 31, sext(insn >> 12, 20)


def dec_i(insn):
    assert (insn & 0x7f) in (0x13, 0x03, 0x67), "not I-type: %08x" % insn
    return (insn >> 7) & 31, (insn >> 15) & 31, sext(insn >> 20, 12)


def dec_s(insn):
    assert (insn & 0x7f) == 0x23, "not store: %08x" % insn
    imm = ((insn >> 25) & 0x7f) << 5 | ((insn >> 7) & 0x1f)
    return ((insn >> 15) & 31), ((insn >> 20) & 31), sext(imm, 12)


def dec_b(insn, pc):
    assert (insn & 0x7f) == 0x63, "not branch: %08x" % insn
    imm = ((insn >> 31) & 1) << 12 | ((insn >> 25) & 0x3f) << 5 | \
          ((insn >> 8) & 0xf) << 1 | ((insn >> 7) & 1) << 11
    return pc + sext(imm, 13)


def dec_j(insn, pc):
    assert (insn & 0x7f) == 0x6f, "not jal: %08x" % insn
    imm = ((insn >> 31) & 1) << 20 | ((insn >> 21) & 0x3ff) << 1 | \
          ((insn >> 20) & 1) << 11 | ((insn >> 12) & 0xff) << 12
    return pc + sext(imm, 21)


def pair_auipc(elf, pc, lo_kind):
    rd, hi = dec_u(elf.u32(pc))
    if lo_kind == "i":
        rd2, rs1, lo = dec_i(elf.u32(pc + 4))
        assert rd2 == rd and rs1 == rd, (rd2, rs1, rd)
    else:
        rs1, rs2, lo = dec_s(elf.u32(pc + 4))
        assert rs1 == rd, (rs1, rs2, rd)
    return rd, pc + (hi << 12) + lo


def check_static(elf):
    assert elf.e_machine == EM_RISCV, elf.e_machine
    assert elf.e_type == ET_EXEC, elf.e_type
    start = elf.sym("_start")
    assert elf.e_entry == start, (hex(elf.e_entry), hex(start))
    helper = elf.sym("helper")
    helper2 = elf.sym("helper2")
    gvar = elf.sym("gvar")
    msg = elf.sym("msg")
    got = elf.section(".got")

    rd, target = pair_auipc(elf, start, "i")
    assert rd == 10 and target == msg, (rd, hex(target), hex(msg))
    rd, target = pair_auipc(elf, start + 8, "i")
    assert rd == 11 and target == got["addr"], (rd, hex(target), hex(got["addr"]))
    assert elf.u32(got["addr"]) == gvar, "GOT slot does not hold gvar"

    rd, hi = dec_u(elf.u32(start + 16))
    assert rd == 12 and (hi << 12) == (gvar & ~0xfff), (rd, hex(hi))
    rd2, rs1, lo = dec_i(elf.u32(start + 20))
    assert rd2 == 12 and rs1 == 12 and lo == sext(gvar & 0xfff, 12)
    rd, hi3 = dec_u(elf.u32(start + 24))
    rd4, hi4 = dec_u(elf.u32(start + 28))
    assert rd == 13 and rd4 == 14 and hi3 == hi4
    rs1, rs2, off = dec_s(elf.u32(start + 32))
    assert rs1 == 14 and rs2 == 13 and ((hi4 << 12) + off) == gvar, (hex(off), hex(gvar))

    call = start + 36
    rd, hi = dec_u(elf.u32(call))
    rd2, rs1, lo = dec_i(elf.u32(call + 4))
    assert rd2 == 1 and rs1 == rd
    assert call + (hi << 12) + lo == helper
    call2 = start + 44
    rd, hi = dec_u(elf.u32(call2))
    rd2, rs1, lo = dec_i(elf.u32(call2 + 4))
    assert call2 + (hi << 12) + lo == helper2
    call3 = start + 52
    rd, hi = dec_u(elf.u32(call3))
    rd2, rs1, lo = dec_i(elf.u32(call3 + 4))
    assert call3 + (hi << 12) + lo == helper2
    assert dec_b(elf.u32(start + 60), start + 60) == start
    assert dec_j(elf.u32(start + 64), start + 64) == helper2
    rd, target = pair_auipc(elf, start + 68, "s")
    assert rd == 15 and target == gvar, (rd, hex(target), hex(gvar))
    print("static ok")


def check_pie(elf):
    assert elf.e_machine == EM_RISCV, elf.e_machine
    assert elf.e_type == ET_DYN, elf.e_type
    plt = elf.section(".plt")
    got = elf.section(".got")
    dyn = elf.section(".dynamic")
    rela_plt = elf.rela(".rela.plt")
    rela_dyn = elf.rela(".rela.dyn")
    assert plt["size"] == 32 + 16, hex(plt["size"])
    assert got["size"] == (3 + 1 + 1) * 4, hex(got["size"])
    assert len(rela_plt) == 1, rela_plt
    assert rela_plt[0]["type"] == R_RISCV_JUMP_SLOT
    assert elf.dyn_name(rela_plt[0]["sym"]) == "ext_func"
    assert rela_plt[0]["offset"] == got["addr"] + 16, hex(rela_plt[0]["offset"])

    my_data = elf.sym("my_data")
    my_ptr = elf.sym("my_ptr")
    rel_rels = [r for r in rela_dyn if r["type"] == R_RISCV_RELATIVE]
    abs_rels = [r for r in rela_dyn if r["type"] == R_RISCV_32]
    assert any(r["offset"] == my_ptr and r["addend"] == my_data for r in rel_rels), rel_rels
    assert any(r["offset"] == got["addr"] and r["addend"] == dyn["addr"] for r in rel_rels), rel_rels
    assert any(r["offset"] == my_ptr + 4 and elf.dyn_name(r["sym"]) == "ext_data"
               for r in abs_rels), abs_rels
    got_slot_rel = [r for r in abs_rels
                    if got["addr"] <= r["offset"] < got["addr"] + got["size"]]
    assert len(got_slot_rel) == 1, abs_rels
    assert elf.dyn_name(got_slot_rel[0]["sym"]) == "ext_data"
    slot_ext = got_slot_rel[0]["offset"]
    assert elf.u32(got["addr"]) == dyn["addr"]
    assert elf.u32(got["addr"] + 16) == plt["addr"]

    p = plt["addr"]
    rd, hi = dec_u(elf.u32(p))
    assert rd == 7
    rd2, rs1, lo = dec_i(elf.u32(p + 4))
    assert rd2 == 7 and rs1 == 7
    assert p + (hi << 12) + lo == got["addr"] + 8, (hex(p + (hi << 12) + lo))
    rd2, rs1, lo2 = dec_i(elf.u32(p + 8))
    assert rd2 == 28 and rs1 == 7 and ((insn_funct3(elf.u32(p + 8))) == 2)
    assert (elf.u32(p + 16) & 0x7f) == 0x67
    assert elf.u32(p + 20) == 0x00000013

    stub = p + 32
    rd, hi = dec_u(elf.u32(stub))
    rd2, rs1, lo = dec_i(elf.u32(stub + 4))
    assert rd == 28 and rd2 == 28 and rs1 == 28
    assert (lo & 0x3) == 0
    assert stub + (hi << 12) + lo == got["addr"] + 16
    assert elf.u32(stub + 8) == 0x000e0367
    assert elf.u32(stub + 12) == 0x00000013

    start = elf.sym("_start")
    assert elf.e_entry == start
    rd, hi = dec_u(elf.u32(start))
    rd2, rs1, lo = dec_i(elf.u32(start + 4))
    assert rd2 == 1 and start + (hi << 12) + lo == stub
    rd, target = pair_auipc(elf, start + 8, "i")
    assert rd == 10 and target == slot_ext, (hex(target), hex(slot_ext))
    rd, target = pair_auipc(elf, start + 16, "i")
    assert rd == 11 and target == my_data, (hex(target), hex(my_data))
    assert dec_j(elf.u32(start + 24), start + 24) == start
    print("pie ok")


def insn_funct3(insn):
    return (insn >> 12) & 7


def main():
    mode, path = sys.argv[1], sys.argv[2]
    elf = ELF32(path)
    if mode == "static":
        check_static(elf)
    elif mode == "pie":
        check_pie(elf)
    else:
        raise SystemExit("unknown mode %s" % mode)


if __name__ == "__main__":
    main()
