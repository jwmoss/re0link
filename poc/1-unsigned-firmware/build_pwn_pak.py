#!/usr/bin/env python3
"""Build a modified E1 Pro pak: swap in a new app UBI image, fix the header CRC.

CRC scheme (validated against the stock pak):
  field@+4 = raw-crc32 (init 0, no final inversion) over
             data[0x728:] + u32(2) + header[0xC:0x34C]
Usage: build_pwn_pak.py <orig.pak> <new-app.ubi> <out.pak>
"""
import struct, sys, zlib

orig, newapp, out = sys.argv[1:4]
d = bytearray(open(orig,'rb').read())
app = open(newapp,'rb').read()
APP_OFF, APP_SIZE = 0xfe25e0, 0xa20000
assert len(app) <= APP_SIZE, "app image too large for pak section"
app = app + b'\xff'*(APP_SIZE-len(app))   # pad with erased-NAND filler
d[APP_OFF:APP_OFF+APP_SIZE] = app

def rawcrc(data):
    return zlib.crc32(data, 0xffffffff) ^ 0xffffffff

c = rawcrc(bytes(d[0x728:]) + struct.pack('<I',2) + bytes(d[0xC:0x34C]))
struct.pack_into('<I', d, 4, c)
open(out,'wb').write(bytes(d))
chk = rawcrc(bytes(d[0x728:]) + struct.pack('<I',2) + bytes(d[0xC:0x34C]))
assert chk == c
print(f"wrote {out}: size {len(d)}, crc {c:08x}")
