#!/usr/bin/env python3
import hashlib
import struct
import sys

def tree_sha1(data):
    n = len(data)
    chunk = n // 4
    parts = []
    for i in range(4):
        off = chunk * i
        end = off + chunk if i < 3 else n
        parts.append(hashlib.sha1(data[off:end]).digest())
    return hashlib.sha1(b"".join(parts)).digest()

def main():
    if len(sys.argv) != 3:
        print("usage: check_build_id.py md5|sha1|sha256|tree-sha1 FILE", file=sys.stderr)
        return 1
    algo, path = sys.argv[1], sys.argv[2]
    data = bytearray(open(path, "rb").read())
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return 1
    e_shoff, = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return 1
    shstr_off, = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)
    shstr_size, = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)
    shstr = bytes(data[shstr_off:shstr_off + shstr_size])
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name_off, = struct.unpack_from("<I", data, off)
        end = shstr.find(b"\0", name_off)
        name = shstr[name_off:end] if end >= 0 else b""
        if name != b".note.gnu.build-id":
            continue
        sh_offset, = struct.unpack_from("<Q", data, off + 24)
        sh_size, = struct.unpack_from("<Q", data, off + 32)
        namesz, descsz, _ = struct.unpack_from("<III", data, sh_offset)
        desc_off = sh_offset + 12 + ((namesz + 3) & ~3)
        if descsz == 0 or desc_off + descsz > sh_offset + sh_size:
            return 1
        desc = bytes(data[desc_off:desc_off + descsz])
        for k in range(desc_off, desc_off + descsz):
            data[k] = 0
        if algo == "tree-sha1":
            h = tree_sha1(bytes(data))
        else:
            h = getattr(hashlib, algo)(data).digest()
        return 0 if h[:descsz] == desc else 1
    return 1

if __name__ == "__main__":
    sys.exit(main())
