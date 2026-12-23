#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Reolink E1 Pro (NT1) .pak tool.

  pak.py list <stock.pak>
  pak.py extract <stock.pak> <outdir>
  pak.py build <stock.pak> <app.ubi> <out.pak>

CRC scheme (validated byte-for-byte against the stock pak):
  field@+4 = crc32_raw(data[0x728:] + u32_le(2) + header[0xC:0x34C])
  crc32_raw = standard reflected CRC-32 with init 0 and no final inversion.
"""
import os
import struct
import sys
import zlib

APP_OFF, APP_SIZE = 0xfe25e0, 0xa20000


def sections(data):
    """Return [(name, version, offset, size)] for the header's 0x40-byte records.

    Records start at 0x0C. The offset/size fields sit at +0x34 in some builds
    and +0x38 in others, so try both and keep the base whose offsets chain
    end-to-end (b.offset == a.offset + a.size).
    """
    best = None
    for fb in (0x34, 0x38):
        es = []
        off = 0x0C
        while off + 0x40 <= 0x300:
            name = data[off:off + 16].split(b"\0")[0].decode("ascii", "replace")
            ver = data[off + 0x20:off + 0x30].split(b"\0")[0].decode("ascii", "replace")
            if name and ver:
                poff, psize = struct.unpack_from("<II", data, off + fb)
                es.append((name, ver, poff, psize))
            off += 0x40
        score = sum(1 for a, b in zip(es, es[1:]) if b[2] and b[2] == a[2] + a[3])
        if best is None or score > best[0]:
            best = (score, es)
    return best[1]


def rawcrc(d):
    return zlib.crc32(d, 0xffffffff) ^ 0xffffffff


def build(orig, app, out):
    d = bytearray(open(orig, "rb").read())
    img = open(app, "rb").read()
    assert len(img) <= APP_SIZE, "app image too large"
    d[APP_OFF:APP_OFF + APP_SIZE] = img + b"\xff" * (APP_SIZE - len(img))
    c = rawcrc(bytes(d[0x728:]) + struct.pack("<I", 2) + bytes(d[0xC:0x34C]))
    struct.pack_into("<I", d, 4, c)
    open(out, "wb").write(d)
    print(f"wrote {out} ({len(d)} bytes, crc {c:08x})")


def main():
    cmd = sys.argv[1]
    if cmd == "list":
        for name, ver, off, size in sections(open(sys.argv[2], "rb").read(0x600)):
            print(f"{name:8} {ver:12} off=0x{off:08x} size=0x{size:08x}")
    elif cmd == "extract":
        data = open(sys.argv[2], "rb").read()
        os.makedirs(sys.argv[3], exist_ok=True)
        for name, ver, off, size in sections(data[:0x600]):
            if off and size:
                open(os.path.join(sys.argv[3], name), "wb").write(data[off:off + size])
                print(name, hex(off), size)
    elif cmd == "build":
        build(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
