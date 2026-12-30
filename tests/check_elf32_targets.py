#!/usr/bin/env python3
"""Checks for the ELF32 m68k and SH targets: link hand-built ET_REL objects
and verify patched relocations, GOT and PLT layout."""
import struct
import subprocess
import sys
import tempfile
import os

EM_68K = 4
EM_SH = 42
ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_REL = 1, 2, 3, 9
STB_GLOBAL = 1
STT_NOTYPE, STT_OBJECT, STT_FUNC = 0, 1, 2

R_68K_32, R_68K_PC32 = 1, 4
R_68K_GOT32, R_68K_GOT32O, R_68K_PLT32 = 7, 10, 13
R_68K_GLOB_DAT, R_68K_JMP_SLOT, R_68K_RELATIVE = 20, 21, 22

R_SH_DIR32, R_SH_REL32 = 1, 2
R_SH_GOT32, R_SH_PLT32 = 160, 161
R_SH_GLOB_DAT, R_SH_JMP_SLOT, R_SH_RELATIVE = 163, 164, 165
R_SH_GOTOFF, R_SH_GOTPC = 166, 167


def align(x, a):
    return (x + a - 1) & ~(a - 1)


def build_obj(machine, sections, symbols, relocs):
    """sections: list of (name, flags, data), index 1..n
    symbols: list of (name, value, size, bind, type, shndx)
    relocs: list of (target_sec_idx, offset, symidx, type)"""
    shstr = bytearray(b"\0")
    def addstr(buf, s):
        o = len(buf)
        buf.extend(s.encode() + b"\0")
        return o

    shdrs = []  # (name, type, flags, addr, off, size, link, info, align, entsize)
    secdata = []

    shdrs.append((0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    secdata.append(None)
    name_offs = [0]
    for name, flags, data in sections:
        name_offs.append(addstr(shstr, name))
        secdata.append(bytes(data))
    name_offs.append(addstr(shstr, ".symtab"))
    name_offs.append(addstr(shstr, ".strtab"))
    strtab = bytearray(b"\0")
    symbytes = bytearray(16)  # null symbol
    for (name, value, size, bind, typ, shndx) in symbols:
        so = addstr(strtab, name)
        info = (bind << 4) | typ
        symbytes.extend(struct.pack("<IIIBBH", so, value, size, info, 0, shndx))
    nsyms = len(symbols) + 1

    # section indices
    n_input = len(sections)
    symtab_idx = n_input + 1
    strtab_idx = n_input + 2
    rel_groups = {}
    for (ti, off, si, rt) in relocs:
        rel_groups.setdefault(ti, []).append((off, si, rt))
    rel_secs = []
    for ti in sorted(rel_groups):
        rel_secs.append((ti, rel_groups[ti]))
    first_rel_idx = n_input + 3

    # assemble file body sequentially
    pre = bytearray(b"\0" * 52)
    placements = {}
    reloffs = []
    def place(buf, data, align_to=4):
        while len(buf) % align_to:
            buf.append(0)
        off = len(buf)
        buf.extend(data)
        return off
    for idx in range(1, n_input + 1):
        placements[idx] = place(pre, secdata[idx])
    symtab_off = place(pre, symbytes)
    strtab_off = place(pre, bytes(strtab), 1)
    for ti, ents in rel_secs:
        rb = bytearray()
        for (roff, si, rt) in ents:
            rb.extend(struct.pack("<II", roff, (si << 8) | rt))
        reloffs.append(place(pre, rb))
    shstrtab_name_off = addstr(shstr, ".shstrtab")
    shstr_off = place(pre, bytes(shstr), 1)
    shoff = align(len(pre), 4)
    while len(pre) < shoff:
        pre.append(0)

    SH = []
    SH.append((0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    for idx, (name, flags, data) in enumerate(sections, start=1):
        SH.append((name_offs[idx], SHT_PROGBITS, flags, 0, placements[idx], len(data),
                   0, 0, 4, 0))
    SH.append((name_offs[n_input + 1], SHT_SYMTAB, 0, 0, symtab_off, len(symbytes),
               strtab_idx, 1, 4, 16))
    SH.append((name_offs[n_input + 2], SHT_STRTAB, 0, 0, strtab_off, len(strtab),
               0, 0, 1, 0))
    for k, (ti, ents) in enumerate(rel_secs):
        SH.append((0, SHT_REL, 0, 0, reloffs[k], 8 * len(ents), symtab_idx, ti, 4, 8))
    SH.append((shstrtab_name_off, SHT_STRTAB, 0, 0, shstr_off, len(shstr),
               0, 0, 1, 0))

    ehdr = struct.pack("<16sHHIIIIIHHHHHH",
                       b"\x7fELF\x01\x01\x01" + b"\0" * 9,
                       ET_REL, machine, 1, 0, 0, shoff, 0, 52, 0, 0, 40, len(SH), len(SH) - 1)
    out = bytearray(ehdr)
    for idx in range(1, n_input + 1):
        out.extend(b"\0" * (placements[idx] - len(out)))
        out.extend(secdata[idx])
    out.extend(b"\0" * (symtab_off - len(out)))
    out.extend(symbytes)
    out.extend(b"\0" * (strtab_off - len(out)))
    out.extend(strtab)
    for k, (ti, ents) in enumerate(rel_secs):
        out.extend(b"\0" * (reloffs[k] - len(out)))
        for (roff, si, rt) in ents:
            out.extend(struct.pack("<II", roff, (si << 8) | rt))
    out.extend(b"\0" * (shstr_off - len(out)))
    out.extend(shstr)
    out.extend(b"\0" * (shoff - len(out)))
    for s in SH:
        out.extend(struct.pack("<IIIIIIIIII", *s))
    return bytes(out)


class ELF32:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        d = self.data
        assert d[:4] == b"\x7fELF", "not ELF"
        assert d[4] == 1 and d[5] == 1, "not ELF32 LE"
        self.e_type, self.e_machine = struct.unpack_from("<HH", d, 16)
        self.e_entry = struct.unpack_from("<I", d, 24)[0]
        shoff = struct.unpack_from("<I", d, 32)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 46)
        self.shdrs = []
        for i in range(shnum):
            f = struct.unpack_from("<IIIIIIIIII", d, shoff + i * shentsize)
            self.shdrs.append(dict(name_off=f[0], type=f[1], flags=f[2], addr=f[3],
                                   offset=f[4], size=f[5], link=f[6], info=f[7],
                                   align=f[8], entsize=f[9]))
        shstr = self.shdrs[shstrndx]
        for s in self.shdrs:
            s["name"] = self._cstr(shstr["offset"] + s["name_off"])
        self.sections = {s["name"]: s for s in self.shdrs if s["name"]}
        self.symtab = self._syms(".symtab")
        self.dynsym = self._syms(".dynsym")

    def _cstr(self, off):
        end = self.data.index(b"\0", off)
        return self.data[off:end].decode()

    def _syms(self, name):
        sec = self.sections.get(name)
        if not sec:
            return {}
        strsec = self.shdrs[sec["link"]]
        out = {}
        for i in range(sec["size"] // 16):
            off = sec["offset"] + i * 16
            st_name, st_value, st_size, st_info, st_other, st_shndx = \
                struct.unpack_from("<IIIBBH", self.data, off)
            if not st_name:
                continue
            nm = self._cstr(strsec["offset"] + st_name)
            out[nm] = dict(value=st_value, size=st_size, info=st_info, shndx=st_shndx)
        return out

    def rel(self, name):
        sec = self.sections.get(name)
        if not sec:
            return []
        out = []
        for i in range(sec["size"] // 8):
            ro, ri = struct.unpack_from("<II", self.data, sec["offset"] + i * 8)
            out.append(dict(offset=ro, type=ri & 0xff, sym=ri >> 8))
        return out

    def dyn_sym_name(self, idx):
        sec = self.sections[".dynsym"]
        strsec = self.shdrs[sec["link"]]
        st_name = struct.unpack_from("<I", self.data, sec["offset"] + idx * 16)[0]
        return self._cstr(strsec["offset"] + st_name)

    def read(self, vaddr, n):
        for s in self.shdrs:
            if s["type"] == 8 or s["size"] == 0:
                continue
            if s["addr"] and s["addr"] <= vaddr and vaddr + n <= s["addr"] + s["size"]:
                off = s["offset"] + (vaddr - s["addr"])
                return self.data[off:off + n]
        raise AssertionError("address 0x%x not mapped" % vaddr)

    def u32(self, vaddr):
        return struct.unpack("<I", self.read(vaddr, 4))[0]

    def u16(self, vaddr):
        return struct.unpack("<H", self.read(vaddr, 2))[0]


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError("command failed: %s\n%s\n%s" % (" ".join(cmd), r.stdout, r.stderr))
    return r


def m68k_object(undef_ext):
    # .text: 5 words; .data: 1 word
    text = bytearray(24)
    data = bytearray(4)
    sections = [(".text", 0x6, text), (".data", 0x3, data)]
    if undef_ext:
        syms = [("_start", 0, 0, STB_GLOBAL, STT_FUNC, 1),
                ("helper", 16, 0, STB_GLOBAL, STT_FUNC, 1),
                ("my_data", 0, 4, STB_GLOBAL, STT_OBJECT, 2),
                ("ext_func", 0, 0, STB_GLOBAL, STT_FUNC, 0)]
    else:
        syms = [("_start", 0, 0, STB_GLOBAL, STT_FUNC, 1),
                ("helper", 16, 0, STB_GLOBAL, STT_FUNC, 1),
                ("my_data", 0, 4, STB_GLOBAL, STT_OBJECT, 2),
                ("ext_func", 16, 0, STB_GLOBAL, STT_FUNC, 1)]
    relocs = [
        (1, 0, 2, R_68K_PC32),     # helper
        (1, 4, 3, R_68K_GOT32),    # my_data
        (1, 8, 2, R_68K_GOT32O),   # helper
        (1, 12, 4, R_68K_PLT32),   # ext_func
        (2, 0, 3, R_68K_32),       # my_data absolute
    ]
    return build_obj(EM_68K, sections, syms, relocs)


def sh_object(undef_ext):
    text = bytearray(24)
    data = bytearray(4)
    sections = [(".text", 0x6, text), (".data", 0x3, data)]
    if undef_ext:
        syms = [("_start", 0, 0, STB_GLOBAL, STT_FUNC, 1),
                ("helper", 16, 0, STB_GLOBAL, STT_FUNC, 1),
                ("my_data", 0, 4, STB_GLOBAL, STT_OBJECT, 2),
                ("ext_func", 0, 0, STB_GLOBAL, STT_FUNC, 0)]
    else:
        syms = [("_start", 0, 0, STB_GLOBAL, STT_FUNC, 1),
                ("helper", 16, 0, STB_GLOBAL, STT_FUNC, 1),
                ("my_data", 0, 4, STB_GLOBAL, STT_OBJECT, 2),
                ("ext_func", 16, 0, STB_GLOBAL, STT_FUNC, 1)]
    relocs = [
        (1, 0, 2, R_SH_REL32),     # helper
        (1, 4, 3, R_SH_GOT32),     # my_data
        (1, 8, 3, R_SH_GOTOFF),    # my_data - got
        (1, 12, 0, R_SH_GOTPC),    # got - P
        (1, 16, 4, R_SH_PLT32),    # ext_func
        (2, 0, 3, R_SH_DIR32),     # my_data absolute
    ]
    return build_obj(EM_SH, sections, syms, relocs)


def check_m68k_static(tld, tmp):
    obj = os.path.join(tmp, "m68k_static.o")
    open(obj, "wb").write(m68k_object(False))
    out = os.path.join(tmp, "m68k_static")
    run([tld, "-m", "m68kelf", "-o", out, obj])
    e = ELF32(out)
    assert e.e_machine == EM_68K and e.e_type == ET_EXEC
    text = e.sections[".text"]
    data = e.sections[".data"]
    got = e.sections[".got"]
    assert e.e_entry == e.symtab["_start"]["value"]
    helper = e.symtab["helper"]["value"]
    my_data = e.symtab["my_data"]["value"]
    assert helper == text["addr"] + 16
    assert my_data == data["addr"]
    assert e.u32(text["addr"] + 0) == (helper - text["addr"]) & 0xffffffff
    # GOT32: got slot address relative to P (text+4)
    got_word = e.u32(got["addr"])
    assert got_word == my_data, (hex(got_word), hex(my_data))
    assert e.u32(text["addr"] + 4) == (got["addr"] - (text["addr"] + 4)) & 0xffffffff
    # GOT32O: second slot absolute
    assert e.u32(text["addr"] + 8) == (got["addr"] + 4)
    assert e.u32(got["addr"] + 4) == helper
    # PLT32 to defined symbol resolves directly
    assert e.u32(text["addr"] + 12) == (helper - (text["addr"] + 12)) & 0xffffffff
    assert e.u32(data["addr"]) == my_data
    assert ".plt" not in e.sections or e.sections[".plt"]["size"] == 0
    print("m68k static ok")


def check_m68k_shared(tld, tmp):
    obj = os.path.join(tmp, "m68k_shared.o")
    open(obj, "wb").write(m68k_object(True))
    out = os.path.join(tmp, "m68k_shared.so")
    run([tld, "-m", "m68kelf", "-shared", "-o", out, obj])
    e = ELF32(out)
    assert e.e_machine == EM_68K and e.e_type == ET_DYN
    text = e.sections[".text"]
    plt = e.sections[".plt"]
    gotplt = e.sections[".got.plt"]
    got = e.sections[".got"]
    assert plt["size"] == 12 + 12 and gotplt["size"] == 4 * 4
    # PLT entry for ext_func at plt+12
    stub = plt["addr"] + 12
    slot = gotplt["addr"] + 12
    assert e.u16(stub) == 0x41FA
    disp = struct.unpack("<h", e.read(stub + 2, 2))[0]
    assert stub + 2 + disp == slot, (hex(stub + 2 + disp), hex(slot))
    assert e.u16(stub + 4) == 0x2050
    assert e.u16(stub + 6) == 0x4ED0
    assert e.u32(gotplt["addr"]) == e.sections[".dynamic"]["addr"]
    assert e.u32(slot) == stub
    # PLT32 call resolves to the stub
    assert e.u32(text["addr"] + 12) == (stub - (text["addr"] + 12)) & 0xffffffff
    # rel.dyn has RELATIVE for .data and GOT slots, rel.plt has JMP_SLOT
    rdyn = e.rel(".rel.dyn")
    rplt = e.rel(".rel.plt")
    rel_offs = {r["offset"] for r in rdyn if r["type"] == R_68K_RELATIVE}
    assert e.sections[".data"]["addr"] in rel_offs
    assert got["addr"] in rel_offs and got["addr"] + 4 in rel_offs
    assert len(rplt) == 1 and rplt[0]["type"] == R_68K_JMP_SLOT
    assert rplt[0]["offset"] == slot
    assert e.dyn_sym_name(rplt[0]["sym"]) == "ext_func"
    # .data patched with static addend
    assert e.u32(e.sections[".data"]["addr"]) == e.symtab["my_data"]["value"]
    assert e.dynsym["ext_func"]["shndx"] == 0
    print("m68k shared ok")


def check_sh_static(tld, tmp):
    obj = os.path.join(tmp, "sh_static.o")
    open(obj, "wb").write(sh_object(False))
    out = os.path.join(tmp, "sh_static")
    run([tld, "-m", "shlelf_linux", "-o", out, obj])
    e = ELF32(out)
    assert e.e_machine == EM_SH and e.e_type == ET_EXEC
    text = e.sections[".text"]
    data = e.sections[".data"]
    got = e.sections[".got"]
    helper = e.symtab["helper"]["value"]
    my_data = e.symtab["my_data"]["value"]
    assert e.e_entry == e.symtab["_start"]["value"]
    assert e.u32(text["addr"] + 0) == (helper - text["addr"]) & 0xffffffff
    # GOT32 = slot offset from GOT base
    assert e.u32(text["addr"] + 4) == 0
    assert e.u32(got["addr"]) == my_data
    # GOTOFF = S - got base
    assert e.u32(text["addr"] + 8) == (my_data - got["addr"]) & 0xffffffff
    # GOTPC = got base - P
    assert e.u32(text["addr"] + 12) == (got["addr"] - (text["addr"] + 12)) & 0xffffffff
    assert e.u32(text["addr"] + 16) == (helper - (text["addr"] + 16)) & 0xffffffff
    assert e.u32(data["addr"]) == my_data
    print("sh static ok")


def check_sh_shared(tld, tmp):
    obj = os.path.join(tmp, "sh_shared.o")
    open(obj, "wb").write(sh_object(True))
    out = os.path.join(tmp, "sh_shared.so")
    run([tld, "-m", "shlelf_linux", "-shared", "-o", out, obj])
    e = ELF32(out)
    assert e.e_machine == EM_SH and e.e_type == ET_DYN
    text = e.sections[".text"]
    plt = e.sections[".plt"]
    gotplt = e.sections[".got.plt"]
    got = e.sections[".got"]
    assert plt["size"] == 16 + 16 and gotplt["size"] == 16
    stub = plt["addr"] + 16
    slot = gotplt["addr"] + 12
    assert e.u16(stub) == 0xDC02
    assert e.u16(stub + 2) == 0x4C2B
    assert e.u16(stub + 4) == 0x0009
    assert e.u32(stub + 12) == slot
    assert e.u32(gotplt["addr"]) == e.sections[".dynamic"]["addr"]
    assert e.u32(slot) == stub
    assert e.u32(text["addr"] + 16) == (stub - (text["addr"] + 16)) & 0xffffffff
    rdyn = e.rel(".rel.dyn")
    rplt = e.rel(".rel.plt")
    rel_offs = {r["offset"] for r in rdyn if r["type"] == R_SH_RELATIVE}
    assert e.sections[".data"]["addr"] in rel_offs
    assert got["addr"] in rel_offs
    assert stub + 12 in rel_offs
    assert len(rplt) == 1 and rplt[0]["type"] == R_SH_JMP_SLOT
    assert rplt[0]["offset"] == slot
    assert e.dyn_sym_name(rplt[0]["sym"]) == "ext_func"
    assert e.u32(e.sections[".data"]["addr"]) == e.symtab["my_data"]["value"]
    print("sh shared ok")


def main():
    tld, tmp = sys.argv[1], sys.argv[2]
    check_m68k_static(tld, tmp)
    check_m68k_shared(tld, tmp)
    check_sh_static(tld, tmp)
    check_sh_shared(tld, tmp)


if __name__ == "__main__":
    main()
