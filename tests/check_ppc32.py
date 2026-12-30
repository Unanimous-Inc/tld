#!/usr/bin/env python3
"""Checks for the 32-bit PowerPC target (EM_PPC, ELF32 big-endian, RELA):
hand-built ET_REL objects linked by tld -m elf32ppc."""
import os
import struct
import subprocess
import sys
import tempfile

EM_PPC = 20
ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA = 1, 2, 3, 4
STB_GLOBAL = 1
STT_NOTYPE, STT_OBJECT, STT_FUNC = 0, 1, 2

R_PPC_ADDR32 = 1
R_PPC_ADDR16_LO = 4
R_PPC_ADDR16_HI = 5
R_PPC_ADDR16_HA = 6
R_PPC_REL24 = 10
R_PPC_GOT16 = 14
R_PPC_GOT16_LO = 15
R_PPC_GOT16_HI = 16
R_PPC_GOT16_HA = 17
R_PPC_PLTREL24 = 18
R_PPC_GLOB_DAT = 20
R_PPC_JMP_SLOT = 21
R_PPC_RELATIVE = 22
R_PPC_REL32 = 26

DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_PLTREL = 20


def align(x, a):
    return (x + a - 1) & ~(a - 1)


def build_obj(machine, sections, symbols, relocs):
    # big-endian ELF32 RELA object
    shstr = bytearray(b"\0")
    def addstr(buf, s):
        o = len(buf)
        buf.extend(s.encode() + b"\0")
        return o

    n_input = len(sections)
    name_offs = [0]
    for name, flags, data in sections:
        name_offs.append(addstr(shstr, name))

    strtab = bytearray(b"\0")
    symbytes = bytearray(16)
    sym_off = {}
    for i, (name, value, size, bind, typ, shndx) in enumerate(symbols, start=1):
        so = addstr(strtab, name)
        sym_off[name] = i
        info = (bind << 4) | typ
        symbytes.extend(struct.pack(">IIIBBH", so, value, size, info, 0, shndx))

    rel_groups = {}
    for (ti, off, symname, rt, addend) in relocs:
        rel_groups.setdefault(ti, []).append((off, sym_off[symname], rt, addend))
    rel_secs = [(ti, rel_groups[ti]) for ti in sorted(rel_groups)]

    symtab_name = addstr(shstr, ".symtab")
    strtab_name = addstr(shstr, ".strtab")
    symtab_idx = n_input + 1
    strtab_idx = n_input + 2
    first_rel_idx = n_input + 3

    pre = bytearray(b"\0" * 52)
    placements = {}
    def place(data, align_to=4):
        while len(pre) % align_to:
            pre.append(0)
        off = len(pre)
        pre.extend(data)
        return off

    for idx, (name, flags, data) in enumerate(sections, start=1):
        placements[idx] = place(bytes(data))
    symtab_off = place(symbytes)
    strtab_off = place(bytes(strtab), 1)
    rel_offsets = []
    for ti, ents in rel_secs:
        rb = bytearray()
        for (roff, si, rt, addend) in ents:
            rb.extend(struct.pack(">III", roff, (si << 8) | rt, addend & 0xffffffff))
        rel_offsets.append(place(rb))
    shstrtab_name = addstr(shstr, ".shstrtab")
    shstr_off = place(bytes(shstr), 1)
    shoff = align(len(pre), 4)
    while len(pre) < shoff:
        pre.append(0)

    SH = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for idx, (name, flags, data) in enumerate(sections, start=1):
        SH.append((name_offs[idx], SHT_PROGBITS, flags, 0, placements[idx],
                   len(data), 0, 0, 4, 0))
    SH.append((symtab_name, SHT_SYMTAB, 0, 0, symtab_off, len(symbytes),
               strtab_idx, 1, 4, 16))
    SH.append((strtab_name, SHT_STRTAB, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0))
    for k, (ti, ents) in enumerate(rel_secs):
        SH.append((0, SHT_RELA, 0, 0, rel_offsets[k], 12 * len(ents),
                   symtab_idx, ti, 4, 12))
    SH.append((shstrtab_name, SHT_STRTAB, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0))

    ehdr = struct.pack(">16sHHIIIIIHHHHHH",
                       b"\x7fELF\x01\x02\x01" + b"\0" * 9,
                       ET_REL, machine, 1, 0, 0, shoff, 0, 52, 0, 0, 40,
                       len(SH), len(SH) - 1)
    out = bytearray(ehdr)
    for idx in range(1, n_input + 1):
        out.extend(b"\0" * (placements[idx] - len(out)))
        out.extend(sections[idx - 1][2])
    out.extend(b"\0" * (symtab_off - len(out)))
    out.extend(symbytes)
    out.extend(b"\0" * (strtab_off - len(out)))
    out.extend(strtab)
    for k, (ti, ents) in enumerate(rel_secs):
        out.extend(b"\0" * (rel_offsets[k] - len(out)))
        for (roff, si, rt, addend) in ents:
            out.extend(struct.pack(">III", roff, (si << 8) | rt, addend & 0xffffffff))
    out.extend(b"\0" * (shstr_off - len(out)))
    out.extend(shstr)
    out.extend(b"\0" * (shoff - len(out)))
    for s in SH:
        out.extend(struct.pack(">IIIIIIIIII", *s))
    return bytes(out)


class ELF32BE:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        d = self.data
        assert d[:4] == b"\x7fELF", "not an ELF"
        assert d[4] == 1 and d[5] == 2, "not ELF32 big-endian"
        self.e_type, self.e_machine = struct.unpack_from(">HH", d, 16)
        self.e_entry = struct.unpack_from(">I", d, 24)[0]
        shoff = struct.unpack_from(">I", d, 32)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(">HHH", d, 46)
        self.shdrs = []
        for i in range(shnum):
            f = struct.unpack_from(">IIIIIIIIII", d, shoff + i * shentsize)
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
                struct.unpack_from(">IIIBBH", self.data, off)
            if not st_name:
                continue
            nm = self._cstr(strsec["offset"] + st_name)
            out[nm] = dict(value=st_value, size=st_size, info=st_info, shndx=st_shndx)
        return out

    def rela(self, name):
        sec = self.sections.get(name)
        if not sec:
            return []
        out = []
        for i in range(sec["size"] // 12):
            ro, ri, add = struct.unpack_from(">IIi", self.data, sec["offset"] + i * 12)
            out.append(dict(offset=ro, type=ri & 0xff, sym=ri >> 8, addend=add))
        return out

    def dyn_sym_name(self, idx):
        sec = self.sections[".dynsym"]
        strsec = self.shdrs[sec["link"]]
        st_name = struct.unpack_from(">I", self.data, sec["offset"] + idx * 16)[0]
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
        return struct.unpack(">I", self.read(vaddr, 4))[0]

    def u16(self, vaddr):
        return struct.unpack(">H", self.read(vaddr, 2))[0]

    def dynamic(self):
        sec = self.sections.get(".dynamic")
        if not sec:
            return {}
        out = {}
        for i in range(sec["size"] // 8):
            tag, val = struct.unpack_from(">II", self.data, sec["offset"] + i * 8)
            out.setdefault(tag, val)
        return out


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError("command failed: %s\n%s\n%s" %
                             (" ".join(cmd), r.stdout, r.stderr))
    return r


def text_with_words(words):
    b = bytearray(64)
    for off, w in words.items():
        struct.pack_into(">I", b, off, w)
    return b


def ppc_object(shared):
    text = text_with_words({
        0: 0x48000000,
        4: 0x38600000,
        8: 0x3C600000,
        12: 0x3C600000,
        16: 0x3CA00000,
        20: 0x80A50000,
        24: 0x48000000,
    })
    data = bytearray(12)
    sections = [(".text", 0x6, text), (".data", 0x3, data)]
    syms = [
        ("_start", 0, 0, STB_GLOBAL, STT_FUNC, 1),
        ("helper", 32, 0, STB_GLOBAL, STT_FUNC, 1),
        ("my_data", 0, 8, STB_GLOBAL, STT_OBJECT, 2),
    ]
    if shared:
        syms.append(("ext_func", 0, 0, STB_GLOBAL, STT_FUNC, 0))
    got_sym = "ext_func" if shared else "my_data"
    relocs = [
        (1, 0, "helper", R_PPC_REL24, 0),
        (1, 4, "my_data", R_PPC_ADDR16_LO, 0),
        (1, 8, "my_data", R_PPC_ADDR16_HI, 0),
        (1, 12, "my_data", R_PPC_ADDR16_HA, 0),
        (1, 16, got_sym, R_PPC_GOT16_HA, 0),
        (1, 20, got_sym, R_PPC_GOT16_LO, 0),
        (1, 24, "helper", R_PPC_PLTREL24, 0),
        (2, 0, "my_data", R_PPC_ADDR32, 0),
        (2, 4, "helper", R_PPC_REL32, 0),
        (2, 8, "my_data", R_PPC_ADDR16_LO, 0),
    ]
    if shared:
        relocs.append((1, 28, "ext_func", R_PPC_PLTREL24, 0))
    return build_obj(EM_PPC, sections, syms, relocs)


def check_static(tld, tmp):
    obj = os.path.join(tmp, "ppc32_static.o")
    open(obj, "wb").write(ppc_object(False))
    out = os.path.join(tmp, "ppc32_static")
    run([tld, "-m", "elf32ppc", "-o", out, obj])
    e = ELF32BE(out)
    assert e.e_machine == EM_PPC and e.e_type == ET_EXEC
    text = e.sections[".text"]
    data = e.sections[".data"]
    got = e.sections[".got"]
    assert e.e_entry == e.symtab["_start"]["value"]
    helper = e.symtab["helper"]["value"]
    my_data = e.symtab["my_data"]["value"]
    assert helper == text["addr"] + 32
    assert my_data == data["addr"]
    # REL24 to helper
    w = e.u32(text["addr"])
    assert (w & 0x03fffffc) == (helper - text["addr"]) & 0x03fffffc, hex(w)
    assert (w & ~0x03fffffc) == (0x48000000 & ~0x03fffffc)
    # LO / HI / HA halves of my_data
    assert (e.u32(text["addr"] + 4) & 0xffff) == (my_data & 0xffff)
    assert (e.u32(text["addr"] + 8) & 0xffff) == ((my_data >> 16) & 0xffff)
    assert (e.u32(text["addr"] + 12) & 0xffff) == (((my_data + 0x8000) >> 16) & 0xffff)
    # GOT16 halves point at the slot holding my_data
    slot = got["addr"]
    assert (e.u32(text["addr"] + 16) & 0xffff) == (((slot + 0x8000) >> 16) & 0xffff)
    assert (e.u32(text["addr"] + 20) & 0xffff) == (slot & 0xffff)
    assert e.u32(slot) == my_data
    # PLTREL24 to a defined symbol resolves directly
    w = e.u32(text["addr"] + 24)
    assert (w & 0x03fffffc) == (helper - (text["addr"] + 24)) & 0x03fffffc
    assert e.u32(data["addr"]) == my_data
    assert e.u32(data["addr"] + 4) == (helper - (data["addr"] + 4)) & 0xffffffff
    assert e.u16(data["addr"] + 8) == (my_data & 0xffff)
    assert ".plt" not in e.sections or e.sections[".plt"]["size"] == 0
    assert ".rela.dyn" not in e.sections or e.sections[".rela.dyn"]["size"] == 0
    print("ppc32 static ok")


def check_shared(tld, tmp):
    obj = os.path.join(tmp, "ppc32_shared.o")
    open(obj, "wb").write(ppc_object(True))
    out = os.path.join(tmp, "libppc32.so")
    run([tld, "-m", "elf32ppc", "-shared", "-o", out, obj])
    e = ELF32BE(out)
    assert e.e_machine == EM_PPC and e.e_type == ET_DYN
    text = e.sections[".text"]
    data = e.sections[".data"]
    plt = e.sections[".plt"]
    gotplt = e.sections[".got.plt"]
    got = e.sections[".got"]
    assert plt["size"] == 16 + 16, plt["size"]
    assert gotplt["size"] == 16, gotplt["size"]
    slot = gotplt["addr"] + 12
    stub = plt["addr"] + 16
    words = [e.u32(stub + 4 * i) for i in range(4)]
    assert (words[0] & 0xffff0000) == 0x3D600000, hex(words[0])
    assert (words[0] & 0xffff) == (((slot + 0x8000) >> 16) & 0xffff)
    assert (words[1] & 0xffff0000) == 0x816B0000, hex(words[1])
    assert (words[1] & 0xffff) == (slot & 0xffff)
    assert words[2] == 0x7D6903A6
    assert words[3] == 0x4E800420
    assert e.u32(gotplt["addr"]) == e.sections[".dynamic"]["addr"]
    assert e.u32(slot) == stub
    w = e.u32(text["addr"] + 28)
    assert (w & 0x03fffffc) == (stub - (text["addr"] + 28)) & 0x03fffffc
    assert e.u32(data["addr"]) == e.symtab["my_data"]["value"]

    rplt = e.rela(".rela.plt")
    assert len(rplt) == 1 and rplt[0]["type"] == R_PPC_JMP_SLOT, rplt
    assert rplt[0]["offset"] == slot
    assert e.dyn_sym_name(rplt[0]["sym"]) == "ext_func"
    assert e.dynsym["ext_func"]["shndx"] == 0

    rdyn = e.rela(".rela.dyn")
    rels = {r["offset"]: r for r in rdyn}
    assert rels[data["addr"]]["type"] == R_PPC_RELATIVE
    assert rels[data["addr"]]["addend"] == e.symtab["my_data"]["value"]
    assert rels[got["addr"]]["type"] == R_PPC_GLOB_DAT
    assert e.dyn_sym_name(rels[got["addr"]]["sym"]) == "ext_func"

    dn = e.dynamic()
    assert dn[DT_RELA] == e.sections[".rela.dyn"]["addr"]
    assert dn[DT_RELASZ] == e.sections[".rela.dyn"]["size"]
    assert dn[DT_RELAENT] == 12
    assert dn[DT_PLTREL] == DT_RELA
    print("ppc32 shared ok")


def main():
    tld = sys.argv[1]
    cmd = sys.argv[2]
    path = sys.argv[3] if len(sys.argv) > 3 else None
    tmp = tempfile.mkdtemp(prefix="tld-ppc32-")
    if cmd == "static":
        check_static(tld, tmp)
    elif cmd == "shared":
        check_shared(tld, tmp)
    else:
        raise SystemExit("unknown check %s" % cmd)


if __name__ == "__main__":
    main()
