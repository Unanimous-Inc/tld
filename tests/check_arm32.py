#!/usr/bin/env python3
"""Validate arm32 EABI output from tld (ELF32, EM_ARM)."""
import struct, sys

EM_ARM = 40
EF_ARM_EABI_VER5 = 0x05000000
SHT_ARM_EXIDX = 0x70000001
SHT_ARM_ATTRIBUTES = 0x70000003

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def s32(v): return v - (1 << 32) if v & 0x80000000 else v
def sx24(v):
    v &= 0xffffff
    return v - (1 << 24) if v & 0x800000 else v

class Elf:
    def __init__(self, data):
        self.d = data
        assert data[:4] == b"\x7fELF"
        assert data[4] == 1, "ELFCLASS32 expected"
        assert data[5] == 1, "little-endian expected"
        self.e_type = u16(data, 16)
        self.e_machine = u16(data, 18)
        self.e_entry = u32(data, 24)
        self.e_phoff = u32(data, 28)
        self.e_shoff = u32(data, 32)
        self.e_flags = u32(data, 36)
        self.e_ehsize = u16(data, 40)
        self.e_phentsize = u16(data, 42)
        self.e_phnum = u16(data, 44)
        self.e_shentsize = u16(data, 46)
        self.e_shnum = u16(data, 48)
        self.e_shstrndx = u16(data, 50)
        self.sections = []
        for i in range(self.e_shnum):
            o = self.e_shoff + i * self.e_shentsize
            sh = dict(name_off=u32(data, o), type=u32(data, o + 4),
                      flags=u32(data, o + 8), addr=u32(data, o + 12),
                      offset=u32(data, o + 16), size=u32(data, o + 20),
                      link=u32(data, o + 24), info=u32(data, o + 28),
                      align=u32(data, o + 32), entsize=u32(data, o + 36))
            self.sections.append(sh)
        shstr = self.sections[self.e_shstrndx]
        ss = data[shstr["offset"]:shstr["offset"] + shstr["size"]]
        for sh in self.sections:
            off = sh["name_off"]
            sh["name"] = ss[off:ss.index(b"\0", off)].decode()

    def sec(self, name):
        for sh in self.sections:
            if sh["name"] == name:
                return sh
        return None

    def sec_bytes(self, name):
        sh = self.sec(name)
        return self.d[sh["offset"]:sh["offset"] + sh["size"]] if sh else b""

    def syms(self):
        sh = self.sec(".symtab")
        if not sh:
            return {}
        st = self.sections[sh["link"]]
        strs = self.d[st["offset"]:st["offset"] + st["size"]]
        out = {}
        n = sh["size"] // 16
        for i in range(n):
            o = sh["offset"] + i * 16
            name_off = u32(self.d, o)
            val = u32(self.d, o + 4)
            size = u32(self.d, o + 8)
            info = self.d[o + 12]
            name = strs[name_off:strs.index(b"\0", name_off)].decode()
            if name:
                out[name] = (val, size, info, u16(self.d, o + 14))
        return out

    def dynsyms(self):
        sh = self.sec(".dynsym")
        if not sh:
            return {}
        st = self.sections[sh["link"]]
        strs = self.d[st["offset"]:st["offset"] + st["size"]]
        out = {}
        n = sh["size"] // 16
        for i in range(n):
            o = sh["offset"] + i * 16
            name_off = u32(self.d, o)
            val = u32(self.d, o + 4)
            info = self.d[o + 12]
            name = strs[name_off:strs.index(b"\0", name_off)].decode()
            if name:
                out[name] = (val, info)
        return out

    def relocs(self, secname):
        sh = self.sec(secname)
        if not sh:
            return []
        out = []
        n = sh["size"] // 8
        for i in range(n):
            o = sh["offset"] + i * 8
            off = u32(self.d, o)
            info = u32(self.d, o + 4)
            out.append((off, info & 0xff, info >> 8))
        return out

def decode_movw(insn):
    return (((insn >> 4) & 0xf000) | (insn & 0xfff)) & 0xffff

def decode_branch(insn, addr):
    return (addr + 8 + sx24(insn) * 4) & 0xffffffff

def load(path):
    with open(path, "rb") as f:
        return Elf(f.read())

def check_attrs(out_path, readelf_out, expect_cpu=True):
    e = load(out_path)
    attr = e.sec(".ARM.attributes")
    assert attr is not None, "missing .ARM.attributes"
    assert attr["type"] == SHT_ARM_ATTRIBUTES, "wrong attributes type"
    b = e.sec_bytes(".ARM.attributes")
    assert b[0] == 0x41, "bad attributes magic"
    assert u32(b, 1) == len(b) - 1, (u32(b, 1), len(b) - 1)
    if expect_cpu:
        assert "Tag_CPU_arch" in readelf_out, readelf_out

def main():
    mode, path, extra = sys.argv[1], sys.argv[2], sys.argv[3:]
    e = load(path)
    assert e.e_machine == EM_ARM, e.e_machine
    assert e.e_flags & 0xff000000 == EF_ARM_EABI_VER5, hex(e.e_flags)
    if mode == "static":
        assert e.e_type == 2, e.e_type
        syms = e.syms()
        for s in ("_start", "helper", "value"):
            assert s in syms, s
        text = e.sec(".text")
        assert text["addr"] != 0
        code = e.sec_bytes(".text")
        data_addr = syms["value"][0]
        helper_addr = syms["helper"][0]
        start_addr = syms["_start"][0]
        base = text["offset"]
        so = start_addr - text["addr"]
        # movw r0 / movt r0 load &value
        w0 = u32(e.d, base + so)
        w1 = u32(e.d, base + so + 4)
        assert w0 & 0x0ff00000 == 0x03000000, hex(w0)
        assert w1 & 0x0ff00000 == 0x03400000, hex(w1)
        got = decode_movw(w0) | (decode_movw(w1) << 16)
        assert got == data_addr, (hex(got), hex(data_addr))
        # bl helper
        w2 = u32(e.d, base + so + 8)
        assert w2 & 0x0f000000 == 0x0b000000, hex(w2)
        tgt = decode_branch(w2, start_addr + 8)
        assert tgt == helper_addr, (hex(tgt), hex(helper_addr))
        # ldr r2, valueptr -> R_ARM_ABS32 literal in .text points at data
        w3 = u32(e.d, base + so + 16)
        assert w3 & 0x0fff0000 == 0x059f0000, hex(w3)
        lit_addr = start_addr + 16 + 8 + (w3 & 0xfff)
        lit = u32(e.d, lit_addr - text["addr"] + base)
        assert lit == data_addr, (hex(lit), hex(data_addr))
        # .ARM.exidx PREL31 entries point into .text
        ex = e.sec(".ARM.exidx")
        if ex:
            eb = e.sec_bytes(".ARM.exidx")
            for k in range(0, ex["size"], 8):
                w = u32(eb, k)
                if w & 0x80000000:
                    continue
                v = w if w < 0x40000000 else w - (1 << 31)
                tgt = (ex["addr"] + k + v) & 0xffffffff
                assert text["addr"] <= tgt < text["addr"] + text["size"], (
                    hex(tgt), hex(text["addr"]))
        assert e.sec(".rel.dyn") is None
        check_attrs(path, " ".join(extra))
    elif mode == "rel32":
        assert e.e_type == 2
        syms = e.syms()
        assert "remote_fn" in syms and "_start" in syms
        text = e.sec(".text")
        addr = text["addr"] + 4
        word = u32(e.sec_bytes(".text"), 4)
        want = (syms["remote_fn"][0] - 8 - addr) & 0xffffffff
        assert word == want, (hex(word), hex(want))
    elif mode == "pie":
        assert e.e_type == 3, e.e_type
        syms = e.syms()
        plt = e.sec(".plt")
        got = e.sec(".got")
        assert plt is not None and got is not None
        nplt = sum(1 for r in e.relocs(".rel.plt") if r[1] == 22)
        assert nplt >= 1, "no R_ARM_JUMP_SLOT"
        assert plt["size"] == 32 + 16 * nplt, (plt["size"], nplt)
        pcode = e.sec_bytes(".plt")
        assert u32(pcode, 0) == 0xe52de004, hex(u32(pcode, 0))
        assert u32(pcode, 16) == 0xe7f000f0, hex(u32(pcode, 16))
        # every stub must be: add ip,pc ; add ip,ip ; ldr pc,[ip,#imm]
        for i in range(nplt):
            eoff = 32 + 16 * i
            i0 = u32(pcode, eoff)
            i1 = u32(pcode, eoff + 4)
            i2 = u32(pcode, eoff + 8)
            assert (i0 & 0xfffff000) == 0xe28fc000, hex(i0)
            assert (i1 & 0xfffff000) == 0xe28cc000, hex(i1)
            assert (i2 & 0xfffff000) == 0xe5bcf000, hex(i2)
            # recompute slot address from the stub's PC-relative adds
            stub_addr = plt["addr"] + eoff
            off = (((i0 & 0xff) << 20) | ((i1 & 0xff) << 12) | (i2 & 0xfff))
            slot_addr = (stub_addr + 8 + off) & 0xffffffff
            gotb = e.sec_bytes(".got")
            slot_off = slot_addr - got["addr"]
            assert 0 <= slot_off < len(gotb) - 3
            slot_val = u32(gotb, slot_off)
            assert slot_val == stub_addr, (hex(slot_val), hex(stub_addr))
        # PLT header computes GOT.PLT resolver slot: lr = plt + 12 + hoff
        h0 = u32(pcode, 0); h1 = u32(pcode, 4); h2 = u32(pcode, 8); h3 = u32(pcode, 12)
        assert h0 == 0xe52de004
        hoff = (((h1 & 0xff) << 20) | ((h2 & 0xff) << 12) | (h3 & 0xfff))
        assert (plt["addr"] + 12 + hoff) & 0xffffffff == got["addr"] + 8
        rels = e.relocs(".rel.dyn")
        types = {r[1] for r in rels}
        assert 21 in types, "R_ARM_GLOB_DAT missing"
        assert 23 in types, "R_ARM_RELATIVE missing"
        ds = e.dynsyms()
        assert "foo_data" in ds and "foo" in ds, ds.keys()
        # .rel.plt entry targets the GOT slot above
        pr = e.relocs(".rel.plt")
        assert len(pr) == nplt
        check_attrs(path, " ".join(extra))
    elif mode == "shared":
        assert e.e_type == 3
        ds = e.dynsyms()
        assert "foo" in ds and "foo_data" in ds, ds.keys()
        sec = e.sec(".plt")
        assert sec is None or sec["size"] == 0
        check_attrs(path, " ".join(extra))
    else:
        raise SystemExit("unknown mode " + mode)
    print("ok")

if __name__ == "__main__":
    main()
