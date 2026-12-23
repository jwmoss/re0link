#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Find the hardcoded TLS key in a local Reolink firmware image.

  uv run keycheck.py <firmware.zip|firmware.pak|dir> [...]

Prints the md5 of every self.key / self.crt found. Requires unsquashfs.
"""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile

PEB, DATA = 131072, 4096
LEB = PEB - DATA


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sections(data):
    """Return [(name, offset, size)] for a pak header, or [] if not a pak.

    Same 0x40-byte records as poc/1-unsigned-firmware/pak.py; try both field
    bases (+0x34, +0x38) and keep the one whose offsets chain end-to-end.
    """
    if data[:4] != b"\x13\x59\x72\x32":
        return []
    best = None
    for fb in (0x34, 0x38):
        es = []
        off = 0x0C
        while off + 0x40 <= 0x300:
            name = data[off:off + 16].split(b"\0")[0].decode("ascii", "replace")
            if name:
                poff, psize = struct.unpack_from("<II", data, off + fb)
                es.append((name, poff, psize))
            off += 0x40
        score = sum(1 for a, b in zip(es, es[1:]) if b[1] and b[1] == a[1] + a[2])
        if best is None or score > best[0]:
            best = (score, es)
    return best[1]


def ubi_to_squashfs(ubi):
    out = bytearray()
    for peb in range(2, len(ubi) // PEB):
        out += ubi[peb * PEB + DATA:peb * PEB + DATA + LEB]
    return bytes(out)


def keys(root):
    for dp, _, fs in os.walk(root):
        for fn in fs:
            if fn.lower() in ("self.key", "self.crt"):
                p = os.path.join(dp, fn)
                print(f"{md5(p)}  {os.path.relpath(p, root)}")


def check(path, wd):
    if os.path.isdir(path):
        keys(path)
    elif path.lower().endswith(".zip"):
        d = os.path.join(wd, "z")
        os.makedirs(d, exist_ok=True)
        subprocess.run(["unzip", "-o", "-q", path, "-d", d], capture_output=True)
        for dp, _, fs in os.walk(d):
            for fn in fs:
                check(os.path.join(dp, fn), wd)
    else:
        data = open(path, "rb").read()
        for name, off, size in sections(data):
            blob = data[off:off + size]
            if blob[:4] == b"UBI#" or blob[:4] == b"UBI!":
                blob = ubi_to_squashfs(blob)
            if blob[:4] != b"hsqs":
                continue
            sq = os.path.join(wd, "sec.sqsh")
            open(sq, "wb").write(blob)
            dest = os.path.join(wd, "x")
            shutil.rmtree(dest, ignore_errors=True)
            if subprocess.run(["unsquashfs", "-q", "-n", "-d", dest, sq],
                              capture_output=True).returncode == 0:
                keys(dest)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    for path in sys.argv[1:]:
        wd = tempfile.mkdtemp(prefix="keycheck_")
        try:
            check(path, wd)
        finally:
            shutil.rmtree(wd, ignore_errors=True)


if __name__ == "__main__":
    main()
