#!/usr/bin/env python3
"""SPARC64 (EM_SPARCV9) checks: hand-built ELF64 big-endian ET_REL objects
exercise core SPARC v9 relocations, the GOT, big-endian output and the
SPARC v9 PLT in a non-PIE executable and in shared output."""
import os
import struct
import subprocess
import sys

EM_SPARCV9 = 43
ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
SHT_NULL, SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_RELA = 0, 1, 2, 3, 4
SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE = 0x2, 0x4, 0x1
STB_GLOBAL = 1
STT_NOTYPE, STT_OBJECT, STT_FUNC = 0, 1, 2

R_SPARC_32 = 3
R_SPARC_DISP32 = 6
R_SPARC_WDISP30 = 7
R_SPARC_WDISP22 = 8
R_SPARC_HI22 = 9
R_SPARC_22 = 10
R_SPARC_13 = 11
R_SPARC_LO10 = 12
R_SPARC_GOT10 = 13
R_SPARC_GOT22 = 15
R_SPARC_PC10 = 16
R_SPARC_PC22 = 17
R_SPARC_WPLT30 = 18
R_SPARC_UA32 = 23
R_SPARC_10 = 30
R_SPARC_64 = 32
R_SPARC_UA16 = 55
R_SPARC_COPY = 19
R_SPARC_GLOB_DAT = 20
R_SPARC_JMP_SLOT = 21
R_SPARC_RELATIVE = 22


def align(x, a):
    return (x + a - 1) & ~(a - 1)


def build_obj(sections, symbols, relocs):
    """sections: list of (name, flags, bytes); symbols: list of
    (name, value, size, bind, type, shndx); relocs: list of
    (target_section_idx, offset, sym_idx, type, addend)."""
    shstr = bytearray(b"\0")

    def addstr(buf, s):
        o = len(buf)
        buf.extend(s.encode() + b"\0")
        return o

    secdata = [b""]
    shnames = [0]
    for name, flags, data in sections:
        secdata.append(bytes(data))
        shnames.append(addstr(shstr, name))
    symname_off = addstr(shstr, ".symtab")
    strname_off = addstr(shstr, ".strtab")

    strtab = bytearray(b"\0")
    symbytes = bytearray(24)
    for (name, value, size, bind, typ, shndx) in symbols:
        so = addstr(strtab, name)
        symbytes.extend(struct.pack(">IBBHQQ", so, (bind << 4) | typ, 0, shndx, value, size))
    n_input = len(sections)
    symtab_idx = n_input + 1
    strtab_idx = n_input + 2

    groups = {}
    for (ti, off, si, rt, addend) in relocs:
        groups.setdefault(ti, []).append((off, si, rt, addend))

    relsecs = []
    for ti in sorted(groups):
        rb = bytearray()
        for (roff, si, rt, addend) in groups[ti]:
            rb.extend(struct.pack(">QQq", roff, (si << 32) | rt, addend))
        nm = ".rela." + sections[ti - 1][0]
        relsecs.append((ti, rb, addstr(shstr, nm)))
    shstrtab_name = addstr(shstr, ".shstrtab")

    pre = bytearray(b"\0" * 64)
    placements = {}

    def place(data, align_to=4):
        while len(pre) % align_to:
            pre.append(0)
        off = len(pre)
        pre.extend(data)
        return off

    for idx in range(1, n_input + 1):
        placements[idx] = place(secdata[idx])
    symtab_off = place(symbytes, 8)
    strtab_off = place(strtab, 1)
    relplace = []
    for ti, rb, nm in relsecs:
        relplace.append(place(rb, 8))
    shstr_off = place(shstr, 1)
    shoff = align(len(pre), 8)
    while len(pre) < shoff:
        pre.append(0)

    SH = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for idx, (name, flags, data) in enumerate(sections, start=1):
        SH.append((shnames[idx], SHT_PROGBITS, flags, 0, placements[idx],
                   len(data), 0, 0, 8, 0))
    SH.append((symname_off, SHT_SYMTAB, 0, 0, symtab_off, len(symbytes),
               strtab_idx, 1, 8, 24))
    SH.append((strname_off, SHT_STRTAB, 0, 0, strtab_off, len(strtab),
               0, 0, 1, 0))
    for k, (ti, rb, nm) in enumerate(relsecs):
        SH.append((nm, SHT_RELA, 0, 0, relplace[k], len(rb),
                   symtab_idx, ti, 8, 24))
    SH.append((shstrtab_name, SHT_STRTAB, 0, 0, shstr_off, len(shstr),
               0, 0, 1, 0))

    ehdr = struct.pack(">16sHHIQQQIHHHHHH",
                       b"\x7fELF\x02\x02\x01" + b"\0" * 9,
                       ET_REL, EM_SPARCV9, 1, 0, 0, shoff, 0,
                       64, 0, 0, 64, len(SH), len(SH) - 1)
    out = bytearray(ehdr)
    out.extend(pre[64:])
    for s in SH:
        out.extend(struct.pack(">IIQQQQIIQQ", *s))
    return bytes(out)


class ELF64:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        d = self.data
        assert d[:4] == b"\x7fELF", "not ELF"
        assert d[4] == 2 and d[5] == 2, "not ELF64 big-endian"
        self.e_type, self.e_machine = struct.unpack_from(">HH", d, 16)
        self.e_entry = struct.unpack_from(">Q", d, 24)[0]
        self.e_flags = struct.unpack_from(">I", d, 48)[0]
        shoff = struct.unpack_from(">Q", d, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(">HHH", d, 58)
        self.shdrs = []
        for i in range(shnum):
            f = struct.unpack_from(">IIQQQQIIQQ", d, shoff + i * shentsize)
            self.shdrs.append(dict(name_off=f[0], type=f[1], flags=f[2],
                                   addr=f[3], offset=f[4], size=f[5],
                                   link=f[6], info=f[7], align=f[8],
                                   entsize=f[9]))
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
        for i in range(sec["size"] // 24):
            off = sec["offset"] + i * 24
            st_name, st_info, st_other, st_shndx, st_val, st_size = \
                struct.unpack_from(">IBBHQQ", self.data, off)
            if not st_name:
                continue
            nm = self._cstr(strsec["offset"] + st_name)
            out[nm] = dict(value=st_val, size=st_size, info=st_info, shndx=st_shndx)
        return out

    def rela(self, name):
        sec = self.sections.get(name)
        if not sec:
            return []
        out = []
        for i in range(sec["size"] // 24):
            off = sec["offset"] + i * 24
            r_off, r_info, r_add = struct.unpack_from(">QQq", self.data, off)
            out.append(dict(offset=r_off, type=r_info & 0xffffffff,
                            sym=r_info >> 32, addend=r_add))
        return out

    def dyn_sym_name(self, idx):
        sec = self.sections[".dynsym"]
        strsec = self.shdrs[sec["link"]]
        st_name = struct.unpack_from(">I", self.data, sec["offset"] + idx * 24)[0]
        return self._cstr(strsec["offset"] + st_name)

    def read(self, vaddr, n):
        for s in self.shdrs:
            if s["type"] in (0, 8) or s["size"] == 0:
                continue
            if s["addr"] and s["addr"] <= vaddr and vaddr + n <= s["addr"] + s["size"]:
                off = s["offset"] + (vaddr - s["addr"])
                return self.data[off:off + n]
        raise AssertionError("address 0x%x not mapped" % vaddr)

    def u64(self, vaddr):
        return struct.unpack(">Q", self.read(vaddr, 8))[0]

    def u32(self, vaddr):
        return struct.unpack(">I", self.read(vaddr, 4))[0]

    def u16(self, vaddr):
        return struct.unpack(">H", self.read(vaddr, 2))[0]

    def u8(self, vaddr):
        return self.read(vaddr, 1)[0]


def sext(v, bits):
    if v & (1 << (bits - 1)):
        v -= 1 << bits
    return v


def symval(e, name):
    for tab in (e.symtab, e.dynsym):
        if name in tab:
            return tab[name]["value"]
    raise AssertionError("missing symbol %s" % name)


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError("command failed: %s\n%s\n%s" %
                             (" ".join(cmd), r.stdout, r.stderr))
    return r


def static_object():
    text = bytearray(64)
    struct.pack_into(">I", text, 0, 0x40000000)   # call helper
    struct.pack_into(">I", text, 4, 0x03000000)   # sethi %hi(my_data)
    struct.pack_into(">I", text, 8, 0x82106000)   # or %lo(my_data)
    struct.pack_into(">I", text, 12, 0x03000000)  # sethi %hi(got(my_data))
    struct.pack_into(">I", text, 16, 0x82106000)  # or %lo(got(my_data))
    struct.pack_into(">I", text, 20, 0x10800000)  # ba helper
    struct.pack_into(">I", text, 24, 0x03000000)  # sethi %hi(helper - P)
    struct.pack_into(">I", text, 28, 0x82106000)  # or %lo(helper - P)
    struct.pack_into(">I", text, 32, 0x03000000)  # sethi imm22(my_data)
    struct.pack_into(">I", text, 36, 0x82106000)  # or imm13(helper)
    struct.pack_into(">I", text, 40, 0x03000000)  # sethi imm10(my_data)
    for k in range(44, 64, 4):
        struct.pack_into(">I", text, k, 0x01000000)
    struct.pack_into(">I", text, 48, 0x01000000)  # helper: nop
    data = bytearray(32)
    sections = [
        (".text", SHF_ALLOC | SHF_EXECINSTR, bytes(text)),
        (".data", SHF_ALLOC | SHF_WRITE, bytes(data)),
    ]
    syms = [
        ("_start", 0, 0, STB_GLOBAL, STT_FUNC, 1),
        ("helper", 48, 0, STB_GLOBAL, STT_FUNC, 1),
        ("my_data", 0, 8, STB_GLOBAL, STT_OBJECT, 2),
    ]
    relocs = [
        (1, 0, 2, R_SPARC_WDISP30, 0),
        (1, 4, 3, R_SPARC_HI22, 0),
        (1, 8, 3, R_SPARC_LO10, 0),
        (1, 12, 3, R_SPARC_GOT22, 0),
        (1, 16, 3, R_SPARC_GOT10, 0),
        (1, 20, 2, R_SPARC_WDISP22, 0),
        (1, 24, 2, R_SPARC_PC22, 0),
        (1, 28, 2, R_SPARC_PC10, 0),
        (1, 32, 3, R_SPARC_22, 0),
        (1, 36, 2, R_SPARC_13, 0),
        (1, 40, 3, R_SPARC_10, 0),
        (2, 0, 3, R_SPARC_64, 0),
        (2, 8, 2, R_SPARC_UA32, 0),
        (2, 16, 3, R_SPARC_UA16, 0),
        (2, 24, 2, R_SPARC_DISP32, 0),
    ]
    return build_obj(sections, syms, relocs)


def check_static(tld, tmp):
    obj = os.path.join(tmp, "sparc_static.o")
    open(obj, "wb").write(static_object())
    out = os.path.join(tmp, "sparc_static")
    run([tld, "-m", "elf64_sparc", "-no-pie", "-o", out, obj])
    e = ELF64(out)
    assert e.e_machine == EM_SPARCV9 and e.e_type == ET_EXEC
    assert e.e_flags == 0
    text = e.sections[".text"]
    data = e.sections[".data"]
    got = e.sections[".got"]
    assert e.e_entry == e.symtab["_start"]["value"] == text["addr"]
    helper = e.symtab["helper"]["value"]
    my_data = e.symtab["my_data"]["value"]
    assert helper == text["addr"] + 48, hex(helper)
    assert my_data == data["addr"], hex(my_data)
    base = text["addr"]

    w0 = e.u32(base)
    assert (w0 & 0xc0000000) == 0x40000000
    disp = sext(w0 & 0x3fffffff, 30) << 2
    assert base + disp == helper, (hex(base + disp), hex(helper))

    assert e.u32(base + 4) == 0x03000000 | ((my_data >> 10) & 0x3fffff)
    assert e.u32(base + 8) == 0x82106000 | (my_data & 0x3ff)

    slot = got["addr"] + 8
    assert e.u64(slot) == my_data, (hex(e.u64(slot)), hex(my_data))
    assert e.u32(base + 12) == 0x03000000 | ((slot >> 10) & 0x3fffff)
    assert e.u32(base + 16) == 0x82106000 | (slot & 0x3ff)

    w20 = e.u32(base + 20)
    assert (w20 & 0x3fffff) == (((helper - (base + 20)) >> 2) & 0x3fffff)
    assert e.u32(base + 24) == 0x03000000 | ((((helper - (base + 24)) >> 10)) & 0x3fffff)
    assert e.u32(base + 28) == 0x82106000 | ((helper - (base + 28)) & 0x3ff)
    assert e.u32(base + 32) == 0x03000000 | (my_data & 0x3fffff)
    assert e.u32(base + 36) == (0x82106000 & ~0x1fff) | (helper & 0x1fff)
    assert e.u32(base + 40) == 0x03000000 | (my_data & 0x3ff)

    assert e.u64(data["addr"]) == my_data
    assert e.u32(data["addr"] + 8) == helper
    assert e.u16(data["addr"] + 16) == (my_data & 0xffff)
    P = data["addr"] + 24
    assert e.u32(P) == ((helper - P) & 0xffffffff)
    assert ".plt" not in e.sections or e.sections[".plt"]["size"] == 0
    print("sparc static ok")


def lib_object():
    text = bytearray(16)
    struct.pack_into(">I", text, 0, 0x01000000)  # nop
    data = bytearray(8)
    struct.pack_into(">Q", data, 0, 0x1122334455667788)
    sections = [
        (".text", SHF_ALLOC | SHF_EXECINSTR, bytes(text)),
        (".data", SHF_ALLOC | SHF_WRITE, bytes(data)),
    ]
    syms = [
        ("ext_func", 0, 0, STB_GLOBAL, STT_FUNC, 1),
        ("ext_data", 0, 8, STB_GLOBAL, STT_OBJECT, 2),
    ]
    return build_obj(sections, syms, [])


def exe_object():
    text = bytearray(32)
    struct.pack_into(">I", text, 0, 0x40000000)   # call ext_func
    struct.pack_into(">I", text, 4, 0x03000000)   # sethi %hi(got(ext_data))
    struct.pack_into(">I", text, 8, 0x82106000)   # or %lo(got(ext_data))
    struct.pack_into(">I", text, 12, 0x03000000)  # sethi %hi(my_data)
    struct.pack_into(">I", text, 16, 0x82106000)  # or %lo(my_data)
    for k in range(20, 32, 4):
        struct.pack_into(">I", text, k, 0x01000000)
    data = bytearray(16)
    sections = [
        (".text", SHF_ALLOC | SHF_EXECINSTR, bytes(text)),
        (".data", SHF_ALLOC | SHF_WRITE, bytes(data)),
    ]
    syms = [
        ("_start", 0, 0, STB_GLOBAL, STT_FUNC, 1),
        ("my_data", 0, 8, STB_GLOBAL, STT_OBJECT, 2),
        ("ext_func", 0, 0, STB_GLOBAL, STT_FUNC, 0),
        ("ext_data", 0, 8, STB_GLOBAL, STT_OBJECT, 0),
    ]
    relocs = [
        (1, 0, 3, R_SPARC_WPLT30, 0),
        (1, 4, 4, R_SPARC_GOT22, 0),
        (1, 8, 4, R_SPARC_GOT10, 0),
        (1, 12, 2, R_SPARC_HI22, 0),
        (1, 16, 2, R_SPARC_LO10, 0),
        (2, 0, 2, R_SPARC_64, 0),
        (2, 8, 4, R_SPARC_64, 0),
    ]
    return build_obj(sections, syms, relocs)


def check_exe(tld, tmp):
    libobj = os.path.join(tmp, "sparc_lib.o")
    open(libobj, "wb").write(lib_object())
    lib = os.path.join(tmp, "libsparc.so")
    run([tld, "-m", "elf64_sparc", "-shared", "-soname", "libsparc.so",
         "-o", lib, libobj])
    exeobj = os.path.join(tmp, "sparc_exe.o")
    open(exeobj, "wb").write(exe_object())
    out = os.path.join(tmp, "sparc_exe")
    run([tld, "-m", "elf64_sparc", "-no-pie", "-o", out, exeobj, lib])
    e = ELF64(out)
    assert e.e_machine == EM_SPARCV9 and e.e_type == ET_EXEC
    text = e.sections[".text"]
    plt = e.sections[".plt"]
    got = e.sections[".got"]
    dyn = e.sections[".dynamic"]
    assert plt["size"] == 128 + 32, plt["size"]
    stub = plt["addr"] + 128
    # PLT entry payload: sethi %hi(offset), ba ...; nops
    assert e.u32(stub) == (0x03000000 | 128), hex(e.u32(stub))
    assert (e.u32(stub + 4) & 0xffffffff) == (0x30680000 | (((28 - 128) // 4) & 0x7ffff))
    for k in range(8, 32, 4):
        assert e.u32(stub + k) == 0x01000000
    # call goes to the PLT entry
    w0 = e.u32(text["addr"])
    disp = sext(w0 & 0x3fffffff, 30) << 2
    assert text["addr"] + disp == stub, (hex(text["addr"] + disp), hex(stub))

    # GOT slot header holds .dynamic; slot 1 is the copied ext_data address
    assert e.u64(got["addr"]) == dyn["addr"]
    slot = got["addr"] + 8
    assert e.u32(text["addr"] + 4) == 0x03000000 | ((slot >> 10) & 0x3fffff)
    assert e.u32(text["addr"] + 8) == 0x82106000 | (slot & 0x3ff)

    rplt = e.rela(".rela.plt")
    assert len(rplt) == 1 and rplt[0]["type"] == R_SPARC_JMP_SLOT
    assert rplt[0]["offset"] == stub
    assert rplt[0]["addend"] == 0
    assert e.dyn_sym_name(rplt[0]["sym"]) == "ext_func"

    rdyn = e.rela(".rela.dyn")
    glob = [r for r in rdyn if r["type"] == R_SPARC_GLOB_DAT]
    assert len(glob) == 0, glob
    copies = [r for r in rdyn if r["type"] == R_SPARC_COPY]
    assert len(copies) == 1
    assert e.dyn_sym_name(copies[0]["sym"]) == "ext_data"
    copy_addr = copies[0]["offset"]
    assert e.u64(slot) == copy_addr, (hex(e.u64(slot)), hex(copy_addr))
    my_data = symval(e, "my_data")
    assert e.u32(text["addr"] + 12) == 0x03000000 | ((my_data >> 10) & 0x3fffff)
    data_addr = e.sections[".data"]["addr"]
    assert e.u64(data_addr) == my_data
    assert e.u64(data_addr + 8) == copy_addr
    print("sparc exe/PLT ok")


def shared_object():
    text = bytearray(16)
    struct.pack_into(">I", text, 0, 0x40000000)  # call helper
    for k in range(4, 16, 4):
        struct.pack_into(">I", text, k, 0x01000000)
    struct.pack_into(">I", text, 8, 0x03000000)
    struct.pack_into(">I", text, 12, 0x82106000)
    data = bytearray(16)
    sections = [
        (".text", SHF_ALLOC | SHF_EXECINSTR, bytes(text)),
        (".data", SHF_ALLOC | SHF_WRITE, bytes(data)),
    ]
    syms = [
        ("f", 0, 0, STB_GLOBAL, STT_FUNC, 1),
        ("helper", 8, 0, STB_GLOBAL, STT_FUNC, 1),
        ("my_data", 0, 8, STB_GLOBAL, STT_OBJECT, 2),
    ]
    relocs = [
        (1, 0, 2, R_SPARC_WDISP30, 0),
        (1, 8, 3, R_SPARC_GOT22, 0),
        (1, 12, 3, R_SPARC_GOT10, 0),
        (2, 0, 3, R_SPARC_64, 0),
    ]
    return build_obj(sections, syms, relocs)


def check_shared(tld, tmp):
    obj = os.path.join(tmp, "sparc_shared.o")
    open(obj, "wb").write(shared_object())
    out = os.path.join(tmp, "libsparc_shared.so")
    run([tld, "-m", "elf64_sparc", "-shared", "-o", out, obj])
    e = ELF64(out)
    assert e.e_machine == EM_SPARCV9 and e.e_type == ET_DYN
    text = e.sections[".text"]
    got = e.sections[".got"]
    dyn = e.sections[".dynamic"]
    helper = symval(e, "helper")
    my_data = symval(e, "my_data")
    w0 = e.u32(text["addr"])
    disp = sext(w0 & 0x3fffffff, 30) << 2
    assert text["addr"] + disp == helper, (hex(text["addr"] + disp), hex(helper))
    assert e.u64(got["addr"]) == dyn["addr"]
    slot = got["addr"] + 8
    assert e.u32(text["addr"] + 8) == 0x03000000 | ((slot >> 10) & 0x3fffff)
    assert e.u32(text["addr"] + 12) == 0x82106000 | (slot & 0x3ff)
    rels = {r["offset"]: r for r in e.rela(".rela.dyn")
            if r["type"] == R_SPARC_RELATIVE}
    assert slot in rels, (hex(slot), [hex(x) for x in rels])
    assert rels[slot]["addend"] == my_data
    daddr = e.sections[".data"]["addr"]
    assert daddr in rels
    assert rels[daddr]["addend"] == my_data
    assert e.u64(slot) == my_data, (hex(e.u64(slot)), hex(my_data))
    print("sparc shared ok")


def main():
    tld, tmp = sys.argv[1], sys.argv[2]
    os.makedirs(tmp, exist_ok=True)
    check_static(tld, tmp)
    check_exe(tld, tmp)
    check_shared(tld, tmp)


if __name__ == "__main__":
    main()
