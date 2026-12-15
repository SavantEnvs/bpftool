#!/usr/bin/env python3
"""Write a btf-dump-split seed: u32 LE len | BASE BTF | SPLIT BTF.

The split BTF adds three types on top of BASE (ids continue after BASE's last id, string offsets
continue after BASE's string section, as libbpf's btf__parse_split expects):
  PTR -> base type 1; TYPEDEF fuzz_t -> that PTR; STRUCT fuzz_s { fuzz_t p; base type 1 *q; }.
Usage: split_btf.py BASE.btf OUT
"""
import struct
import sys

# Bytes following struct btf_type, per kind (vlen = number of members/params/values).
EXTRA = {1: lambda v: 4, 3: lambda v: 12, 4: lambda v: 12 * v, 5: lambda v: 12 * v,
         6: lambda v: 8 * v, 13: lambda v: 8 * v, 14: lambda v: 4, 15: lambda v: 12 * v,
         17: lambda v: 4, 19: lambda v: 12 * v}


def count_types(btf):
    _, _, _, hdr_len, type_off, type_len, _, _ = struct.unpack_from('<HBBIIIII', btf)
    off, end, n = hdr_len + type_off, hdr_len + type_off + type_len, 0
    while off < end:
        _, info, _ = struct.unpack_from('<III', btf, off)
        kind, vlen = (info >> 24) & 0x1f, info & 0xffff
        off += 12 + EXTRA.get(kind, lambda v: 0)(vlen)
        n += 1
    return n


def main():
    base = open(sys.argv[1], 'rb').read()
    base_str_len = struct.unpack_from('<I', base, 20)[0]
    nr = count_types(base)
    strs = b'fuzz_t\0fuzz_s\0p\0q\0'
    s = lambda name: base_str_len + strs.index(name.encode() + b'\0')
    ptr, tdef = nr + 1, nr + 2
    types = struct.pack('<III', 0, 2 << 24, 1)                      # PTR -> base 1
    types += struct.pack('<III', s('fuzz_t'), 8 << 24, ptr)         # TYPEDEF fuzz_t
    types += struct.pack('<III', s('fuzz_s'), 4 << 24 | 2, 16)      # STRUCT fuzz_s, 2 members
    types += struct.pack('<III', s('p'), tdef, 0)
    types += struct.pack('<III', s('q'), ptr, 64)
    split = struct.pack('<HBBIIIII', 0xeB9F, 1, 0, 24, 0, len(types), len(types), len(strs))
    split += types + strs
    with open(sys.argv[2], 'wb') as f:
        f.write(struct.pack('<I', len(base)) + base + split)


main()
