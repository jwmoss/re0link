#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Reolink E1 Pro (NT1) .pak tool.

  main.py list <stock.pak>
  main.py extract <stock.pak> <outdir>
  main.py build <stock.pak> <app.ubi> <out.pak>
  main.py build-pwn <stock.pak> <out.pak>   (rebuild app with the telnetd backdoor)

CRC scheme (validated byte-for-byte against the stock pak):
  field@+4 = crc32_raw(data[0x728:] + u32_le(2) + header[0xC:0x34C])
  crc32_raw = standard reflected CRC-32 with init 0 and no final inversion.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

APP_OFF, APP_SIZE = 0xfe25e0, 0xa20000
HERE = os.path.dirname(os.path.abspath(__file__))
# UBI geometry of the app volume: 128 KiB erase block, 4 KiB header per block.
PEB, DATA = 131072, 4096
LEB = PEB - DATA
NEWVER = "4419_8888888888"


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


def ubi_to_squashfs(ubi):
    """Concatenate the LEB payloads of the app volume (PEB 2..) into a squashfs."""
    out = bytearray()
    for peb in range(2, len(ubi) // PEB):
        out += ubi[peb * PEB + DATA:peb * PEB + DATA + LEB]
    assert out[:4] == b"hsqs", "not a squashfs after UBI extraction"
    return bytes(out)


def squashfs_to_ubi(sq, out):
    """Truncate to bytes_used and wrap in a UBI image sized for the app section."""
    with open(sq, "r+b") as f:
        used = struct.unpack_from("<Q", f.read(0x30), 0x28)[0]
        f.truncate(used)
    ini = sq + ".ini"
    open(ini, "w").write(
        f"[app]\nmode=ubi\nimage={os.path.abspath(sq)}\n"
        "vol_id=0\nvol_type=dynamic\nvol_name=app\n")
    subprocess.run(["ubinize", "-o", out, "-m", "2048", "-p", str(PEB), ini], check=True)


def inject(tree):
    """Add the backdoor, start it at boot, bump the version so the updater flashes."""
    shutil.copy(os.path.join(HERE, "ttd"), os.path.join(tree, "ttd"))
    os.chmod(os.path.join(tree, "ttd"), 0o755)

    boot = os.path.join(tree, "vg_boot.sh")
    lines = open(boot).read().splitlines()
    if not any("/mnt/app/ttd" in ln for ln in lines):
        lines.insert(0, "/mnt/app/ttd &")
        open(boot, "w").write("\n".join(lines) + "\n")

    open(os.path.join(tree, "version_file"), "w").write(NEWVER)
    vj = os.path.join(tree, "version.json")
    if os.path.exists(vj):
        import json
        v = json.load(open(vj))
        v["main_ver"] = NEWVER
        for f in v.get("files", []):
            if f.get("id") == "app":
                f["ver"] = "v3.1.0." + NEWVER
        json.dump(v, open(vj, "w"), indent=4)


def build_pwn(stock, out):
    """Rebuild the stock pak's app partition with the telnetd backdoor."""
    wd = tempfile.mkdtemp(prefix="re0link_")
    try:
        data = open(stock, "rb").read()
        app = next(s for s in sections(data) if s[0] == "app")
        ubi = data[app[2]:app[2] + app[3]]
        sq = os.path.join(wd, "app.squashfs")
        open(sq, "wb").write(ubi_to_squashfs(ubi))
        tree = os.path.join(wd, "tree")
        subprocess.run(["unsquashfs", "-q", "-n", "-d", tree, sq], check=True)
        inject(tree)
        new_sq = os.path.join(wd, "new.squashfs")
        subprocess.run(["mksquashfs", tree, new_sq, "-comp", "gzip", "-b", "16384",
                        "-all-root", "-noappend", "-quiet"], check=True)
        new_ubi = os.path.join(wd, "new.ubi")
        squashfs_to_ubi(new_sq, new_ubi)
        build(stock, new_ubi, out)
    finally:
        shutil.rmtree(wd, ignore_errors=True)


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
    elif cmd == "build-pwn":
        build_pwn(sys.argv[2], sys.argv[3])
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
