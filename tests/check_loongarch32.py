#!/usr/bin/env python3
"""Checks for the 32-bit LoongArch target (EM_LOONGARCH, ELF32 LE, RELA):
hand-built ET_REL objects linked by tld -m elf32loongarch."""
import os
import struct
import subprocess
import sys
import tempfile

EM_LOONGARCH = 258
ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA = 1, 2, 3, 4
STB_GLOBAL = 1
STT_NOTYPE, STT_OBJECT, STT_FUNC = 0, 1, 2

R_LARCH_32 = 1
R_LARCH_RELATIVE = 3
R_LARCH_JUMP_SLOT = 5
R_LARCH_B26 = 66
R_LARCH_ABS_HI20 = 67
R_LARCH_ABS_LO12 = 68
R_LARCH_PCALA_HI20 = 71
R_LARCH_PCALA_LO12 = 72
R_LARCH_GOT_PC_HI20 = 75
R_LARCH_GOT_PC_LO12 = 76
R_LARCH_32_PCREL = 99

DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_PLTREL = 20


def align(x, a):
    return (x + a - 1) & ~(a - 1)


def enc_2ri12(op, rd, rj, imm):
    return op | ((imm & 0xfff) << 10) | ((rj & 31) << 5) | (rd & 31)


def enc_1ri21(op, rd, imm):
    return op | ((imm & 0xfffff) << 5) | (rd & 31)


def enc_3r(op, rd, rj, rk):
    return op | ((rk & 31) << 10) | ((rj & 31) << 5) | (rd & 31)


def enc_jirl(rd, rj, imm):
    return 0x4c000000 | ((imm & 0xffff) << 10) | ((rj & 31) << 5) | (rd & 31)


def build_obj(machine, sections, symbols, relocs):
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
        symbytes.extend(struct.pack("<IIIBBH", so, value, size, info, 0, shndx))

    rel_groups = {}
    for (ti, off, symname, rt, addend) in relocs:
        rel_groups.setdefault(ti, []).append((off, sym_off[symname], rt, addend))
    rel_secs = [(ti, rel_groups[ti]) for ti in sorted(rel_groups)]

    symtab_name = addstr(shstr, ".symtab")
    strtab_name = addstr(shstr, ".strtab")
    symtab_idx = n_input + 1
    strtab_idx = n_input + 2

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
            rb.extend(struct.pack("<IIi", roff, (si << 8) | rt, addend))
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

    ehdr = struct.pack("<16sHHIIIIIHHHHHH",
                       b"\x7fELF\x01\x01\x01" + b"\0" * 9,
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
            out.extend(struct.pack("<IIi", roff, (si << 8) | rt, addend))
    out.extend(b"\0" * (shstr_off - len(out)))
    out.extend(shstr)
    out.extend(b"\0" * (shoff - len(out)))
    for s in SH:
        out.extend(struct.pack("<IIIIIIIIII", *s))
    return bytes(out)


class ELF32LE:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        d = self.data
        assert d[:4] == b"\x7fELF", "not an ELF"
        assert d[4] == 1 and d[5] == 1, "not ELF32 little-endian"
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

    def rela(self, name):
        sec = self.sections.get(name)
        if not sec:
            return []
        out = []
        for i in range(sec["size"] // 12):
            ro, ri, add = struct.unpack_from("<IIi", self.data, sec["offset"] + i * 12)
            out.append(dict(offset=ro, type=ri & 0xff, sym=ri >> 8, addend=add))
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

    def dynamic(self):
        sec = self.sections.get(".dynamic")
        if not sec:
            return {}
        out = {}
        for i in range(sec["size"] // 8):
            tag, val = struct.unpack_from("<II", self.data, sec["offset"] + i * 8)
            out.setdefault(tag, val)
        return out


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError("command failed: %s\n%s\n%s" %
                             (" ".join(cmd), r.stdout, r.stderr))
    return r


def la_hi20(val):
    return ((val + 0x800) >> 12) & 0xfffff


def la_lo12(val):
    return val & 0xfff


def j20_imm(insn):
    return (insn >> 5) & 0xfffff


def k12_imm(insn):
    return (insn >> 10) & 0xfff


def k16_imm(insn):
    return (insn >> 10) & 0xffff


def d10k16_imm(insn):
    lo = (insn >> 10) & 0xffff
    hi = insn & 0x3ff
    return (hi << 16) | lo


def sext(v, bits):
    if v & (1 << (bits - 1)):
        v -= 1 << bits
    return v


def la_object(shared):
    text = bytearray(64)
    def putw(off, w):
        struct.pack_into("<I", text, off, w)
    putw(0, enc_1ri21(0x1c000000, 4, 0))               # pcalau12i r4, 0
    putw(4, enc_2ri12(0x02800000, 4, 4, 0))            # addi.w r4, r4, 0
    putw(8, 0x50000000)                                # b 0
    putw(12, enc_1ri21(0x1c000000, 5, 0))              # pcalau12i r5, 0 (got)
    putw(16, enc_2ri12(0x20000000, 5, 5, 0))           # ld.w r5, r5, 0
    putw(20, enc_1ri21(0x14000000, 6, 0))              # lu12i.w r6, 0
    putw(24, enc_2ri12(0x03800000, 6, 6, 0))           # ori r6, r6, 0
    data = bytearray(8)
    sections = [(".text", 0x6, text), (".data", 0x3, data)]
    syms = [
        ("_start", 0, 0, STB_GLOBAL, STT_FUNC, 1),
        ("helper", 40, 0, STB_GLOBAL, STT_FUNC, 1),
        ("my_data", 0, 8, STB_GLOBAL, STT_OBJECT, 2),
    ]
    if shared:
        syms.append(("ext_func", 0, 0, STB_GLOBAL, STT_FUNC, 0))
    got_sym = "ext_func" if shared else "my_data"
    relocs = [
        (1, 0, "my_data", R_LARCH_PCALA_HI20, 0),
        (1, 4, "my_data", R_LARCH_PCALA_LO12, 0),
        (1, 8, "helper", R_LARCH_B26, 0),
        (1, 12, got_sym, R_LARCH_GOT_PC_HI20, 0),
        (1, 16, got_sym, R_LARCH_GOT_PC_LO12, 0),
        (1, 20, "my_data", R_LARCH_ABS_HI20, 0),
        (1, 24, "my_data", R_LARCH_ABS_LO12, 0),
        (2, 0, "my_data", R_LARCH_32, 0),
        (2, 4, "helper", R_LARCH_32_PCREL, 0),
    ]
    if shared:
        relocs.append((1, 28, "ext_func", R_LARCH_B26, 0))
    return build_obj(EM_LOONGARCH, sections, syms, relocs)


def check_static(tld, tmp):
    obj = os.path.join(tmp, "la32_static.o")
    open(obj, "wb").write(la_object(False))
    out = os.path.join(tmp, "la32_static")
    run([tld, "-m", "elf32loongarch", "-o", out, obj])
    e = ELF32LE(out)
    assert e.e_machine == EM_LOONGARCH and e.e_type == ET_EXEC
    text = e.sections[".text"]
    data = e.sections[".data"]
    got = e.sections[".got"]
    assert e.e_entry == e.symtab["_start"]["value"]
    helper = e.symtab["helper"]["value"]
    my_data = e.symtab["my_data"]["value"]
    assert helper == text["addr"] + 40
    # PCALA_HI20 / LO12
    w0 = e.u32(text["addr"])
    assert j20_imm(w0) == la_hi20(my_data - (text["addr"] & ~0xfff)), hex(w0)
    w1 = e.u32(text["addr"] + 4)
    assert k12_imm(w1) == la_lo12(my_data), hex(w1)
    # B26 to helper
    b = e.u32(text["addr"] + 8)
    delta = sext(d10k16_imm(b) << 2, 28)
    assert (text["addr"] + 8 + delta) == helper, (hex(text["addr"] + 8 + delta), hex(helper))
    # GOT_PC_HI20 / LO12 against the slot
    slot = got["addr"]
    p = text["addr"] + 12
    assert j20_imm(e.u32(p)) == la_hi20(slot - (p & ~0xfff))
    assert k12_imm(e.u32(text["addr"] + 16)) == la_lo12(slot)
    assert e.u32(slot) == my_data
    # ABS_HI20 / LO12
    assert j20_imm(e.u32(text["addr"] + 20)) == (my_data >> 12) & 0xfffff
    assert k12_imm(e.u32(text["addr"] + 24)) == (my_data & 0xfff)
    # data relocations
    assert e.u32(data["addr"]) == my_data
    assert e.u32(data["addr"] + 4) == (helper - (data["addr"] + 4)) & 0xffffffff
    print("loongarch32 static ok")


def check_shared(tld, tmp):
    obj = os.path.join(tmp, "la32_shared.o")
    open(obj, "wb").write(la_object(True))
    out = os.path.join(tmp, "libla32.so")
    run([tld, "-m", "elf32loongarch", "-shared", "-o", out, obj])
    e = ELF32LE(out)
    assert e.e_machine == EM_LOONGARCH and e.e_type == ET_DYN
    text = e.sections[".text"]
    data = e.sections[".data"]
    plt = e.sections[".plt"]
    gotplt = e.sections[".got.plt"]
    got = e.sections[".got"]
    assert plt["size"] == 32 + 16, plt["size"]
    assert gotplt["size"] == 16, gotplt["size"]
    slot = gotplt["addr"] + 12
    stub = plt["addr"] + 32
    c0 = e.u32(stub)
    c1 = e.u32(stub + 4)
    c2 = e.u32(stub + 8)
    assert (c0 & 0xfe000000) == 0x1c000000, hex(c0)
    assert (c1 & 0xffc00000) == 0x20000000, hex(c1)
    assert (c2 & 0xfc000000) == 0x4c000000, hex(c2)
    # reconstruct stub target: pcalau12i computes PC + (imm<<12), ld.w adds lo12
    target = stub + (j20_imm(c0) << 12) + k12_imm(c1)
    assert target == slot, (hex(target), hex(slot))
    assert e.u32(gotplt["addr"]) == e.sections[".dynamic"]["addr"]
    assert e.u32(slot) == stub
    b = e.u32(text["addr"] + 28)
    delta = sext(d10k16_imm(b) << 2, 28)
    assert (text["addr"] + 28 + delta) == stub
    assert e.u32(data["addr"]) == e.symtab["my_data"]["value"]

    rplt = e.rela(".rela.plt")
    assert len(rplt) == 1 and rplt[0]["type"] == R_LARCH_JUMP_SLOT, rplt
    assert rplt[0]["offset"] == slot
    assert e.dyn_sym_name(rplt[0]["sym"]) == "ext_func"
    assert e.dynsym["ext_func"]["shndx"] == 0

    rdyn = e.rela(".rela.dyn")
    rels = {r["offset"]: r for r in rdyn}
    assert rels[data["addr"]]["type"] == R_LARCH_RELATIVE
    assert rels[data["addr"]]["addend"] == e.symtab["my_data"]["value"]
    assert rels[got["addr"]]["type"] == R_LARCH_32
    assert e.dyn_sym_name(rels[got["addr"]]["sym"]) == "ext_func"

    dn = e.dynamic()
    assert dn[DT_RELA] == e.sections[".rela.dyn"]["addr"]
    assert dn[DT_RELASZ] == e.sections[".rela.dyn"]["size"]
    assert dn[DT_RELAENT] == 12
    assert dn[DT_PLTREL] == DT_RELA
    print("loongarch32 shared ok")


def main():
    tld = sys.argv[1]
    cmd = sys.argv[2]
    tmp = tempfile.mkdtemp(prefix="tld-la32-")
    if cmd == "static":
        check_static(tld, tmp)
    elif cmd == "shared":
        check_shared(tld, tmp)
    else:
        raise SystemExit("unknown check %s" % cmd)


if __name__ == "__main__":
    main()
