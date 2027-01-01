#!/usr/bin/env python3
import hashlib
import struct
import sys

MASK64 = (1 << 64) - 1

def rotl64(x, r):
    return ((x << r) | (x >> (64 - r))) & MASK64

def mix64(x):
    x &= MASK64
    x ^= x >> 30
    x = (x * 0xbf58476d1ce4e5b9) & MASK64
    x ^= x >> 27
    x = (x * 0x94d049bb133111eb) & MASK64
    x ^= x >> 31
    return x

def rd64le(b, o):
    return int.from_bytes(b[o:o + 8], "little")

def fast256(data):
    a = 0x243f6a8885a308d3
    b = 0x13198a2e03707344
    c = 0xa4093822299f31d0
    d = 0x082efa98ec4e6c89
    n = len(data)
    for i in range(n >> 5):
        q = 32 * i
        v0, v1 = rd64le(data, q), rd64le(data, q + 8)
        v2, v3 = rd64le(data, q + 16), rd64le(data, q + 24)
        a = (rotl64((a + v0 * 0x9e3779b185ebca87) & MASK64, 31) * 0xc2b2ae3d27d4eb4f) & MASK64
        b = (rotl64((b + v1 * 0xc2b2ae3d27d4eb4f) & MASK64, 31) * 0x165667b19e3779f9) & MASK64
        c = (rotl64((c + v2 * 0x165667b19e3779f9) & MASK64, 31) * 0x85ebca77c2b2ae63) & MASK64
        d = (rotl64((d + v3 * 0x85ebca77c2b2ae63) & MASK64, 31) * 0x27d4eb2f165667c5) & MASK64
    rem = n & 31
    if rem:
        tail = bytes(data[n - rem:]) + b"\0" * (32 - rem)
        v0, v1 = rd64le(tail, 0), rd64le(tail, 8)
        v2, v3 = rd64le(tail, 16), rd64le(tail, 24)
        a = (rotl64((a + v0 * 0x9e3779b185ebca87) & MASK64, 31) * 0xc2b2ae3d27d4eb4f) & MASK64
        b = (rotl64((b + v1 * 0xc2b2ae3d27d4eb4f) & MASK64, 31) * 0x165667b19e3779f9) & MASK64
        c = (rotl64((c + v2 * 0x165667b19e3779f9) & MASK64, 31) * 0x85ebca77c2b2ae63) & MASK64
        d = (rotl64((d + v3 * 0x85ebca77c2b2ae63) & MASK64, 31) * 0x27d4eb2f165667c5) & MASK64
    a ^= (n * 0x9e3779b185ebca87) & MASK64
    b ^= (n * 0xc2b2ae3d27d4eb4f) & MASK64
    c ^= (n * 0x165667b19e3779f9) & MASK64
    d ^= (n * 0x85ebca77c2b2ae63) & MASK64
    x0 = a ^ rotl64(b, 13) ^ rotl64(c, 29) ^ rotl64(d, 47)
    x1 = b ^ rotl64(c, 13) ^ rotl64(d, 29) ^ rotl64(a, 47)
    x2 = c ^ rotl64(d, 13) ^ rotl64(a, 29) ^ rotl64(b, 47)
    x3 = d ^ rotl64(a, 13) ^ rotl64(b, 29) ^ rotl64(c, 47)
    return b"".join(mix64(x).to_bytes(8, "little") for x in (x0, x1, x2, x3))

def fast16(data):
    return fast256(data)[:16]

def fast20(data):
    return fast256(data)[:20]

def fast_tree(data):
    n = len(data)
    parts = 32
    chunk = n // parts
    hashes = []
    for i in range(parts):
        off = chunk * i
        end = off + chunk if i < parts - 1 else n
        hashes.append(fast20(data[off:end]))
    return fast20(b"".join(hashes))

def main():
    if len(sys.argv) != 3:
        print("usage: check_build_id.py fast16|fast|fast32|fast-tree FILE", file=sys.stderr)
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
        if algo == "fast16":
            h = fast16(bytes(data))
        elif algo == "fast":
            h = fast20(bytes(data))
        elif algo == "fast32":
            h = fast256(bytes(data))
        elif algo == "fast-tree":
            h = fast_tree(bytes(data))
        else:
            h = getattr(hashlib, algo)(data).digest()
        return 0 if h[:descsz] == desc else 1
    return 1

if __name__ == "__main__":
    sys.exit(main())
