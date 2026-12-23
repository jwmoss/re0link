#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Check every latest Reolink firmware for the shared hardcoded TLS key.

Enumerates the download-center catalog, downloads the latest firmware per
product/hardware, extracts the pak + inner filesystem, and prints the md5 of
every self.key / self.crt found. Requires unzip, unsquashfs,
ubireader_extract_file.

  uv run sweep.py [--workers N] [--limit N]
"""
import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

API = ("https://apis.reolink.com/v2/shop/download-center/firmwares/"
       "?lang=en&country=US&download_product_id={pid}")
PAGE = "https://reolink.com/us/download-center/?action=download"
TARGET = "0206283fd94ad3e524faa22252522433"
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/158 Safari/537.36"}


def get(url, timeout=60):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout)


def get_json(url, retries=6):
    for i in range(retries):
        try:
            with get(url) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code != 429 or i == retries - 1:
                raise
            time.sleep(20 if i == 0 else 45)
        except Exception:
            if i == retries - 1:
                raise
            time.sleep(2 ** i)


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def products():
    t = get(PAGE).read().decode("utf-8", "ignore")
    j = t.find("[", t.find('"firmwareProducts":'))
    depth = 0
    k = j
    while True:
        c = t[k]
        if c == '"':
            k = t.find('"', k + 1)
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                break
        k += 1
    return json.loads(t[j:k + 1])


def sections(data):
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


def unsquash(path, dest):
    return subprocess.run(["unsquashfs", "-q", "-n", "-d", dest, path],
                          capture_output=True).returncode == 0


def keys(root):
    for dp, _, fs in os.walk(root):
        for fn in fs:
            if fn.lower() in ("self.key", "self.crt"):
                p = os.path.join(dp, fn)
                yield os.path.relpath(p, root), md5(p)


def check_fw(url, wd):
    z = os.path.join(wd, "fw.zip")
    with get(url, 180) as r, open(z, "wb") as f:
        shutil.copyfileobj(r, f)
    subprocess.run(["unzip", "-o", "-q", z, "-d", wd], capture_output=True)
    out = []
    for dp, _, fs in os.walk(wd):
        for fn in fs:
            if not fn.lower().endswith(".pak"):
                continue
            data = open(os.path.join(dp, fn), "rb").read()
            for name, off, size in sections(data):
                blob = data[off:off + size]
                if blob[:4] not in (b"hsqs", b"UBI#", b"UBI!"):
                    continue
                sec = os.path.join(wd, "sec")
                open(sec, "wb").write(blob)
                dest = os.path.join(wd, "x")
                shutil.rmtree(dest, ignore_errors=True)
                if blob[:4] == b"hsqs":
                    if unsquash(sec, dest):
                        out += list(keys(dest))
                else:
                    u = os.path.join(wd, "u")
                    subprocess.run(["ubireader_extract_file", "-k", "-o", u, sec],
                                   capture_output=True)
                    for dp2, _, fs2 in os.walk(u):
                        for fn2 in fs2:
                            fp = os.path.join(dp2, fn2)
                            if open(fp, "rb").read(4) == b"hsqs":
                                d2 = os.path.join(wd, "x2")
                                shutil.rmtree(d2, ignore_errors=True)
                                if unsquash(fp, d2):
                                    out += list(keys(d2))
                    shutil.rmtree(u, ignore_errors=True)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    jobs = []
    for p in products():
        try:
            d = get_json(API.format(pid=p["id"]))
        except Exception as e:
            print("skip", p.get("title"), e)
            continue
        time.sleep(1.5)
        for it in d.get("items", []):
            latest = {}
            for f in it.get("firmwares", []):
                for h in f.get("hardwareVersions", []):
                    hw = h["title"]
                    mod = int(f.get("modifiedAt") or 0)
                    if hw not in latest or mod > latest[hw][0]:
                        latest[hw] = (mod, f)
            for hw, (_, f) in latest.items():
                if f.get("url"):
                    jobs.append((it["downloadProduct"]["title"], hw, f))
    seen, uniq = set(), []
    for j in jobs:
        if j[2]["url"] not in seen:
            seen.add(j[2]["url"])
            uniq.append(j)
    if args.limit:
        uniq = uniq[:args.limit]
    print(f"{len(uniq)} firmware files", flush=True)

    def run(job):
        t, hw, f = job
        wd = tempfile.mkdtemp(prefix="fwsweep_")
        try:
            return t, hw, f.get("version", ""), check_fw(f["url"], wd)
        except Exception as e:
            return t, hw, f.get("version", ""), [("error", str(e)[:80])]
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    hits = 0
    with cf.ThreadPoolExecutor(args.workers) as ex:
        for t, hw, v, ks in ex.map(run, uniq):
            if any(m == TARGET for _, m in ks):
                hits += 1
            print(f"{t} / {hw} {v}: " + (", ".join(f"{n}={m}" for n, m in ks) or "no key"), flush=True)
    print(f"{hits}/{len(uniq)} carry the shared key {TARGET}")


if __name__ == "__main__":
    main()
