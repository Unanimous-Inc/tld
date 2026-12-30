#!/usr/bin/env python3
"""Structural checks for linked s390x (big-endian) outputs."""
import struct
import sys

EM_S390 = 22
ET_EXEC = 2
ET_DYN = 3
SHT_SYMTAB = 2
SHT_RELA = 4
SHT_DYNSYM = 11

R_390_GLOB_DAT = 10
R_390_JMP_SLOT = 11
R_390_RELATIVE = 12


class ELF:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        d = self.data
        assert d[:4] == b"\x7fELF", "not an ELF file"
        assert d[4] == 2, "not ELF64"
        assert d[5] == 2, "not big-endian"
        self.e_type = struct.unpack_from(">H", d, 16)[0]
        self.e_machine = struct.unpack_from(">H", d, 18)[0]
        self.e_entry = struct.unpack_from(">Q", d, 24)[0]
        e_shoff = struct.unpack_from(">Q", d, 40)[0]
        e_shentsize = struct.unpack_from(">H", d, 58)[0]
        e_shnum = struct.unpack_from(">H", d, 60)[0]
        e_shstrndx = struct.unpack_from(">H", d, 62)[0]
        self.shdrs = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            f = struct.unpack_from(">IIQQQQIIQQ", d, off)
            self.shdrs.append({
                "name_off": f[0], "type": f[1], "flags": f[2],
                "addr": f[3], "offset": f[4], "size": f[5],
                "link": f[6], "info": f[7], "align": f[8],
                "entsize": f[9],
            })
        shstr = self.shdrs[e_shstrndx]
        for s in self.shdrs:
            s["name"] = self._cstr(shstr["offset"] + s["name_off"])
        self.sections = {s["name"]: s for s in self.shdrs if s["name"]}
        self.symtab = self._symtab(SHT_SYMTAB)
        self.dynsym = self._symtab(SHT_DYNSYM)

    def _cstr(self, off):
        end = self.data.index(b"\0", off)
        return self.data[off:end].decode()

    def _symtab(self, typ):
        out = {}
        for sec in self.shdrs:
            if sec["type"] != typ:
                continue
            strsec = self.shdrs[sec["link"]]
            n = sec["size"] // 24
            for i in range(n):
                off = sec["offset"] + i * 24
                st_name, st_info, st_other, st_shndx, st_value, st_size = \
                    struct.unpack_from(">IBBHQQ", self.data, off)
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
        return struct.unpack(">I", self.read(vaddr, 4))[0]

    def u64(self, vaddr):
        return struct.unpack(">Q", self.read(vaddr, 8))[0]

    def rela(self, name):
        sec = self.sections.get(name)
        if not sec:
            return []
        out = []
        for i in range(sec["size"] // 24):
            off = sec["offset"] + i * 24
            r_offset, r_info, r_addend = struct.unpack_from(">QQq", self.data, off)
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


def larl_target(elf, addr):
    b = elf.read(addr, 6)
    assert b[0] == 0xc0, "not larl: %s" % b.hex()
    disp = struct.unpack_from(">i", b, 2)[0]
    return addr + disp * 2


def lgrl_target(elf, addr):
    b = elf.read(addr, 6)
    assert b[0] == 0xc4, "not lgrl: %s" % b.hex()
    disp = struct.unpack_from(">i", b, 2)[0]
    return addr + disp * 2


def brasl_target(elf, addr):
    b = elf.read(addr, 6)
    assert b[0] == 0xc0 and b[1] & 0x0f == 0x05, "not brasl: %s" % b.hex()
    disp = struct.unpack_from(">i", b, 2)[0]
    return addr + disp * 2


def check_static(elf):
    assert elf.e_machine == EM_S390, elf.e_machine
    assert elf.e_type == ET_EXEC, elf.e_type
    start = elf.sym("_start")
    assert elf.e_entry == start
    helper = elf.sym("helper")
    msg = elf.sym("msg")
    gvar = elf.sym("gvar")
    gptr = elf.sym("gptr")
    assert larl_target(elf, start) == msg
    slot = lgrl_target(elf, start + 6)
    assert elf.u64(slot) == gvar, (hex(slot), hex(elf.u64(slot)), hex(gvar))
    assert brasl_target(elf, start + 12) == helper
    assert elf.read(start + 18, 2) == b"\x07\xfe"
    assert elf.u64(gptr) == gvar, "ABS64 data relocation wrong"
    assert elf.read(msg, 2) == b"hi"
    print("static ok")


def check_pie(elf):
    assert elf.e_machine == EM_S390, elf.e_machine
    assert elf.e_type == ET_DYN, elf.e_type
    plt = elf.section(".plt")
    gotplt = elf.section(".got.plt")
    got = elf.section(".got")
    dyn = elf.section(".dynamic")
    dynsym = elf.sections[".dynsym"]
    strsec = elf.shdrs[dynsym["link"]]

    def dyn_name(idx):
        off = dynsym["offset"] + idx * 24
        st_name = struct.unpack_from(">I", elf.data, off)[0]
        end = elf.data.index(b"\0", strsec["offset"] + st_name)
        return elf.data[strsec["offset"] + st_name:end].decode()

    rela_plt = elf.rela(".rela.plt")
    rela_dyn = elf.rela(".rela.dyn")
    assert len(rela_plt) == 1, rela_plt
    assert rela_plt[0]["type"] == R_390_JMP_SLOT
    assert dyn_name(rela_plt[0]["sym"]) == "ext_func"
    assert plt["size"] == 48 + 16, hex(plt["size"])
    assert gotplt["size"] == (3 + 1) * 8, hex(gotplt["size"])

    glob = [r for r in rela_dyn if r["type"] == R_390_GLOB_DAT]
    assert len(glob) == 1 and glob[0]["sym"]
    assert dyn_name(glob[0]["sym"]) == "ext_func"
    assert got["addr"] <= glob[0]["offset"] < got["addr"] + got["size"]
    my_data = elf.sym("my_data")
    rels = [r for r in rela_dyn if r["type"] == R_390_RELATIVE]
    data_rel = [r for r in rels if got["addr"] <= r["offset"] < got["addr"] + got["size"]]
    assert len(data_rel) == 1, rels
    assert data_rel[0]["addend"] == my_data, (data_rel[0], hex(my_data))
    slot_ext = glob[0]["offset"]
    slot_data = data_rel[0]["offset"]

    p = plt["addr"]
    assert elf.read(p, 4) == b"\xb9\x09\x00\x01"
    assert elf.read(p + 24, 2) == b"\xc0\x10"
    assert larl_target(elf, p + 24) == gotplt["addr"]
    assert elf.read(p + 36, 8) == b"\xe3\x10\x10\x10\x00\x04\x07\xf1"

    stub = p + 48
    assert elf.read(stub, 2) == b"\xc0\x10"
    assert larl_target(elf, stub) == gotplt["addr"] + 24
    assert elf.read(stub + 6, 10) == b"\xe3\x10\x10\x00\x00\x04\x0d\x01\x00\x00"

    assert elf.u64(gotplt["addr"]) == dyn["addr"]
    assert elf.u64(gotplt["addr"] + 24) == p, "PLT GOT slot must start at PLT0"
    assert elf.u64(slot_data) == my_data

    start = elf.sym("_start")
    assert elf.e_entry == start
    assert brasl_target(elf, start) == stub
    assert lgrl_target(elf, start + 6) == slot_data
    assert larl_target(elf, start + 12) == slot_ext
    assert larl_target(elf, start + 18) == got["addr"]
    print("pie ok")


def check_reloc(elf):
    assert elf.e_machine == EM_S390, elf.e_machine
    assert elf.e_type == ET_EXEC, elf.e_type
    text = elf.section(".text")["addr"]
    helper = elf.sym("helper")
    gvar = elf.sym("gvar")
    got = elf.section(".got")
    assert elf.u32(text + 0) == (helper - text) & 0xffffffff, "PC32"
    assert elf.u32(text + 4) == helper & 0xffffffff, "PLT32"
    assert elf.u32(text + 8) == gvar & 0xffffffff, "32"
    assert elf.u64(text + 12) == gvar, "64"
    assert elf.u32(text + 20) == 0, "GOT32 slot 0 offset"
    assert elf.u32(text + 24) == 8, "GOT32 slot 1 offset"
    assert elf.u64(text + 28) == 0, "GOT64 slot 0 offset"
    assert elf.u64(text + 36) == 8, "GOT64 slot 1 offset"
    assert elf.u64(got["addr"] + 0) == helper
    assert elf.u64(got["addr"] + 8) == gvar
    print("reloc ok")


def main():
    mode, path = sys.argv[1], sys.argv[2]
    elf = ELF(path)
    if mode == "static":
        check_static(elf)
    elif mode == "pie":
        check_pie(elf)
    elif mode == "reloc":
        check_reloc(elf)
    else:
        raise SystemExit("unknown mode %s" % mode)


if __name__ == "__main__":
    main()
