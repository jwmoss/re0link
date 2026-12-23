#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Build the backdoored E1 Pro pak from the stock pak (no upload).

  uv run build_pwn_pak.py <stock.pak> <out.pak>
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "1-unsigned-firmware"))
import pak  # noqa: E402
import root  # noqa: E402


def build(stock, out):
    wd = tempfile.mkdtemp(prefix="re0link_build_")
    try:
        data = open(stock, "rb").read()
        app = next(s for s in pak.sections(data) if s[0] == "app")
        ubi = data[app[2]:app[2] + app[3]]
        sq = os.path.join(wd, "app.squashfs")
        open(sq, "wb").write(root.ubi_to_squashfs(ubi))
        tree = os.path.join(wd, "tree")
        subprocess.run(["unsquashfs", "-q", "-n", "-d", tree, sq], check=True)
        root.inject(tree)
        new_sq = os.path.join(wd, "new.squashfs")
        subprocess.run(["mksquashfs", tree, new_sq, "-comp", "gzip", "-b", "16384",
                        "-all-root", "-noappend", "-quiet"], check=True)
        new_ubi = os.path.join(wd, "new.ubi")
        root.squashfs_to_ubi(new_sq, new_ubi)
        pak.build(stock, new_ubi, out)
    finally:
        shutil.rmtree(wd, ignore_errors=True)


if __name__ == "__main__":
    build(sys.argv[1], sys.argv[2])
