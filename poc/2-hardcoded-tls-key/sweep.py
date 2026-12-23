#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Sweep all latest Reolink firmware for hardcoded TLS key material.

Enumerates every product in Reolink's download-center catalog, takes the
latest firmware per (product, hardware version), downloads it, extracts the
pak container(s), unpacks squashfs/UBI sections, and records every
self.key / PEM private key found, with md5.

Output: JSONL lines appended to results_path; archives are deleted after
processing to bound disk usage. Requires: unzip, unsquashfs,
ubireader_extract_file (ubireader), curl/python-requests.

Usage:
  uv run sweep.py [--workers N] [--limit N]
"""

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

import urllib.request

API = "https://apis.reolink.com/v2/shop/download-center/firmwares/?lang=en&country=US&download_product_id={pid}"
TARGET_KEY_MD5 = "0206283fd94ad3e524faa22252522433"
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/158 Safari/537.36"}

PAGE = "https://reolink.com/us/download-center/?action=download"


def fetch_products(path):
    """Fetch the product catalog embedded in the download-center page HTML."""
    req = urllib.request.Request(PAGE, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        t = r.read().decode("utf-8", "ignore")
    i = t.find('"firmwareProducts":')
    if i < 0:
        raise RuntimeError("firmwareProducts not found in page")
    j = t.find("[", i)
    depth = 0
    k = j
    while k < len(t):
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
    arr = json.loads(t[j:k + 1])
    json.dump(arr, open(path, "w"))
    return arr


def http_json(url, timeout=30, retries=6):
    """GET JSON with 429 backoff (the API rate-limits hard, resets ~60 s)."""
    import time as _t
    delay = 2.0
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=UA)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries - 1:
                _t.sleep(45 if attempt else 20)
                continue
            raise
        except Exception:
            if attempt < retries - 1:
                _t.sleep(delay)
                delay *= 2
                continue
            raise
    raise RuntimeError("unreachable")


def sha_or_md5(path, algo="md5"):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------- pak parsing (mirrors tools/parse_pak.py) ----------------

def parse_pak_sections(data):
    if len(data) < 0x600 or data[:4] != b"\x13\x59\x72\x32":
        return None
    best = None
    for fb in (0x34, 0x38):
        es = []
        off = 0x0C
        while off + 0x40 <= 0x300:
            name = data[off:off + 16].split(b"\0")[0].decode("ascii", "replace")
            ver = data[off + 0x20:off + 0x30].split(b"\0")[0].decode("ascii", "replace")
            if name:
                poff, psize = struct.unpack_from("<II", data, off + fb)
                es.append({"name": name, "version": ver, "offset": poff, "size": psize})
            off += 0x40
        score = 0
        prev = None
        for x in es:
            if x["offset"] == 0 or x["size"] == 0:
                continue
            if prev and x["offset"] == prev[0] + prev[1]:
                score += 1
            prev = (x["offset"], x["size"])
        if best is None or (score, fb == 0x34) > (best[0], best[1] == 0x34):
            best = (score, fb, es)
    return best[2]


# ---------------- filesystem extraction ----------------

def try_unsquashfs(path, dest):
    try:
        subprocess.run(["unsquashfs", "-q", "-n", "-d", dest, path],
                       capture_output=True, timeout=600, check=True)
        return os.path.isdir(dest)
    except Exception:
        shutil.rmtree(dest, ignore_errors=True)
        return False


def try_ubi(path, dest):
    try:
        subprocess.run(["ubireader_extract_file", "-k", "-o", dest, path],
                       capture_output=True, timeout=600, check=True)
        return os.path.isdir(dest) or os.path.isfile(dest)
    except Exception:
        return False


def find_keys(root):
    """Yield (path, md5, kind) for self.key/self.crt/PEM private keys under root."""
    out = []
    for dirpath, _, files in os.walk(root):
        for fn in files:
            p = os.path.join(dirpath, fn)
            low = fn.lower()
            try:
                kind = None
                if low in ("self.key", "self.crt", "self.csr") or low.endswith(".key") or low.endswith(".crt"):
                    with open(p, "rb") as f:
                        head = f.read(64)
                    if b"PRIVATE KEY" in head or b"CERTIFICATE" in head:
                        kind = "pem"
                if kind:
                    rel = os.path.relpath(p, root)
                    out.append({"path": rel, "md5": sha_or_md5(p), "size": os.path.getsize(p),
                                "head": head[:32].decode("ascii", "replace").strip()})
            except OSError:
                continue
    return out


def carve_filesystems(blob_path, workdir, tag):
    """Generic fallback: scan a container for embedded squashfs/UBI images
    and plaintext PEM, independent of the outer header layout."""
    hits = []
    data = open(blob_path, "rb").read()
    base = os.path.basename(blob_path)
    # plaintext PEM (cheap, works even when inner fs is not compressed)
    for m in re.finditer(rb"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----", data):
        start = m.start()
        end = data.find(b"-----END", start)
        if end > 0:
            end = data.find(b"-----", end + 8) + 5
            pem = data[start:end]
            # strip trailing newline marker differences
            hits.append({"section": f"{base}+carve-pem@0x{start:x}",
                         "path": f"carved.pem", "md5": hashlib.md5(pem).hexdigest(),
                         "size": len(pem), "head": pem[:32].decode("ascii", "replace").strip()})
    # embedded squashfs images
    cand = [m.start() for m in re.finditer(rb"hsqs", data)]
    seen_end = 0
    for n, off in enumerate(cand[:12]):
        if off < seen_end:
            continue
        sec = os.path.join(workdir, f"carve_{tag}_{n}.sqsh")
        with open(sec, "wb") as f:
            f.write(data[off:])
        dest = os.path.join(workdir, f"cx_{tag}_{n}")
        if try_unsquashfs(sec, dest):
            hits += [{"section": f"{base}+carve-sqsh@0x{off:x}", **k} for k in find_keys(dest)]
            # advance only past this image's real end (superblock bytes_used @0x28)
            with open(sec, "rb") as fh:
                fh.seek(40)
                used = struct.unpack("<Q", fh.read(8))[0]
            seen_end = off + (used if used and used < len(data) else 0x400000)
        shutil.rmtree(dest, ignore_errors=True)
        os.unlink(sec)
    # embedded UBI images
    for m in re.finditer(rb"UBI[#!]", data):
        off = m.start()
        sec = os.path.join(workdir, f"carve_{tag}_ubi.ubi")
        with open(sec, "wb") as f:
            f.write(data[off:])
        ubidest = os.path.join(workdir, f"cu_{tag}")
        if try_ubi(sec, ubidest):
            subs = []
            if os.path.isdir(ubidest):
                for dp, _, fs in os.walk(ubidest):
                    for fn in fs:
                        fp = os.path.join(dp, fn)
                        try:
                            if open(fp, "rb").read(4) == b"hsqs":
                                subs.append(fp)
                        except OSError:
                            pass
            for n, c in enumerate(subs[:4]):
                d2 = os.path.join(workdir, f"cx_{tag}_ubi_{n}")
                if try_unsquashfs(c, d2):
                    hits += [{"section": f"{base}+carve-ubi@0x{off:x}", **k} for k in find_keys(d2)]
                shutil.rmtree(d2, ignore_errors=True)
        shutil.rmtree(ubidest, ignore_errors=True)
        os.unlink(sec)
        break  # one UBI attempt per file is enough
    return hits


def extract_pak_keys(pak_path, workdir):
    """Extract all fs-ish sections of a pak; return list of key hits."""
    hits = []
    data = open(pak_path, "rb").read()
    sections = parse_pak_sections(data)
    if not sections:
        return hits, "unparsed-pak"
    for s in sections:
        if s["offset"] == 0 or s["size"] == 0:
            continue
        name = s["name"].lower()
        if name in ("loader", "ext", "uitron", "uboot", "fdt", "kernel"):
            continue
        blob = data[s["offset"]:s["offset"] + s["size"]]
        sec_file = os.path.join(workdir, f"sec_{s['name']}")
        open(sec_file, "wb").write(blob)
        dest = os.path.join(workdir, f"x_{s['name']}")
        if blob[:4] == b"hsqs":
            if try_unsquashfs(sec_file, dest):
                hits += [{"section": s["name"], **k} for k in find_keys(dest)]
        elif blob[:4] in (b"UBI#", b"UBI!"):
            ubidest = os.path.join(workdir, f"u_{s['name']}")
            if try_ubi(sec_file, ubidest):
                # ubireader_extract_file -k writes volume contents (files) or a dir
                candidates = []
                if os.path.isdir(ubidest):
                    for dp, _, fs in os.walk(ubidest):
                        for fn in fs:
                            fp = os.path.join(dp, fn)
                            with open(fp, "rb") as f:
                                magic = f.read(4)
                            if magic == b"hsqs":
                                candidates.append(fp)
                elif os.path.isfile(ubidest) and open(ubidest, "rb").read(4) == b"hsqs":
                    candidates.append(ubidest)
                for n, c in enumerate(candidates):
                    d2 = os.path.join(workdir, f"x_{s['name']}_{n}")
                    if try_unsquashfs(c, d2):
                        hits += [{"section": s["name"], **k} for k in find_keys(d2)]
        shutil.rmtree(dest, ignore_errors=True)
        os.unlink(sec_file)
    return hits, "ok"


def process_fw(product_title, hw_title, fw, idx, total, keep=None):
    """Download + process one firmware. Returns result dict."""
    url = fw["url"]
    version = fw.get("version", "")
    rid = fw.get("id", "")
    res = {"product": product_title, "hardware": hw_title, "version": version,
           "fw_id": rid, "url": url, "ts": time.strftime("%Y-%m-%d %H:%M:%S")}
    workdir = tempfile.mkdtemp(prefix="fwsweep_")
    try:
        zpath = os.path.join(workdir, "fw.zip")
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=180) as r, open(zpath, "wb") as f:
            shutil.copyfileobj(r, f)
        res["zip_bytes"] = os.path.getsize(zpath)
        r = subprocess.run(["unzip", "-o", "-q", zpath, "-d", workdir],
                           capture_output=True, timeout=120)
        paks = []
        other_containers = []
        for dp, _, fs in os.walk(workdir):
            for fn in fs:
                if fn.lower().endswith(".pak"):
                    paks.append(os.path.join(dp, fn))
                elif fn.lower().endswith((".paks", ".bin", ".img", ".swu", ".rks")):
                    other_containers.append(os.path.join(dp, fn))
        if not paks and other_containers:
            allhits = []
            for oc in other_containers[:2]:
                allhits += carve_filesystems(oc, workdir, os.path.basename(oc)[:12])
            res["status"] = "carved-no-pak"
            if allhits:
                res["keys"] = allhits
                res["target_key_present"] = any(k["md5"] == TARGET_KEY_MD5 for k in allhits)
            else:
                res["keys"] = []
                res["target_key_present"] = False
            return res
        if not paks:
            res["status"] = "no-container"
            return res
        allhits = []
        for p in paks:
            hits, status = extract_pak_keys(p, workdir)
            if not hits and status == "unparsed-pak":
                hits = carve_filesystems(p, workdir, os.path.basename(p)[:12])
                status = "carved-unparsed" if hits else "unparsed-pak"
            allhits += hits
            if status != "ok" and not hits:
                res["status"] = status
        res["status"] = res.get("status", "ok")
        if allhits:
            res["keys"] = allhits
            res["target_key_present"] = any(k["md5"] == TARGET_KEY_MD5 for k in allhits)
        else:
            res["keys"] = []
            res["target_key_present"] = False
        return res
    except Exception as e:
        res["status"] = f"error: {type(e).__name__}: {e}"[:200]
        return res
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--limit", type=int, default=0, help="limit firmware count (testing)")
    ap.add_argument("--products", default="/tmp/firmware_products.json")
    ap.add_argument("--results", default="/tmp/fwsweep/results.jsonl")
    args = ap.parse_args()

    os.makedirs(os.path.dirname(args.results), exist_ok=True)
    if not os.path.exists(args.products):
        print("fetching product catalog...", flush=True)
        products = fetch_products(args.products)
    else:
        products = json.load(open(args.products))
    jobs = []  # (product_title, hw_title, latest_fw)
    n429 = 0
    for pi, p in enumerate(products):
        try:
            d = http_json(API.format(pid=p["id"]))
        except urllib.error.HTTPError as e:
            if e.code == 429:
                n429 += 1
            print(f"[enum {pi + 1}/{len(products)}] {p.get('title')}: HTTP {e.code}, skipping", flush=True)
            continue
        except Exception as e:
            print(f"[enum {pi + 1}/{len(products)}] {p.get('title')}: {type(e).__name__}, skipping", flush=True)
            continue
        time.sleep(1.5)
        for it in d.get("items", []):
            fwmap = {}
            for f in it.get("firmwares", []):
                for h in f.get("hardwareVersions", []):
                    hw = h["title"]
                    old = fwmap.get(hw)
                    mod = int(f.get("modifiedAt") or 0)
                    if old is None or mod > old[0]:
                        fwmap[hw] = (mod, f)
            for hw, (mod, f) in fwmap.items():
                if f.get("url"):
                    jobs.append((it["downloadProduct"]["title"], hw, f))
    # dedupe by URL (some products share firmware)
    seen = set()
    uniq = []
    for t, h, f in jobs:
        if f["url"] in seen:
            continue
        seen.add(f["url"])
        uniq.append((t, h, f))
    # resume: skip URLs already present in results file
    already = set()
    if os.path.exists(args.results):
        for line in open(args.results):
            try:
                already.add(json.loads(line).get("url"))
            except Exception:
                pass
    if already:
        uniq = [(t, h, f) for t, h, f in uniq if f["url"] not in already]
        print(f"resume: skipping {len(already)} already-processed URLs", flush=True)
    if args.limit:
        uniq = uniq[: args.limit]
    print(f"products: {len(products)}, unique latest firmware files: {len(uniq)}", flush=True)
    json.dump([{"product": t, "hardware": h, "version": f.get("version"), "url": f["url"]}
               for t, h, f in uniq], open("/tmp/fwsweep/manifest.json", "w"), indent=1)

    done = 0
    with open(args.results, "a") as out, cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(process_fw, t, h, f, i, len(uniq)): (t, h) for i, (t, h, f) in enumerate(uniq)}
        for fut in cf.as_completed(futs):
            res = fut.result()
            out.write(json.dumps(res) + "\n")
            out.flush()
            done += 1
            keyinfo = ""
            if res.get("keys"):
                keyinfo = f" keys={len(res['keys'])} target={res.get('target_key_present')}"
            print(f"[{done}/{len(uniq)}] {res.get('product')} / {res.get('hardware')} "
                  f"{res.get('version')} -> {res.get('status')}{keyinfo}", flush=True)
    print("SWEEP COMPLETE", flush=True)


if __name__ == "__main__":
    main()
