#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["requests"]
# ///
"""Upload a Reolink pak through the authenticated Upgrade API.

  uv run pwn_upload.py <camera-ip> <admin-password> <pak> <pak-filename>

The filename's version must be higher than the installed one. Chunked upload
per reolink_aio: file part "upgrade-package", filename name&uuid&seq&total.
"""
import sys
import time
import uuid as uuidlib

import requests

CHUNK = 40960
BOUNDARY = "----WebKitFormBoundaryYkwJBwvTHAd3Nukl"


def upload(ip, password, pak, name):
    s = requests.Session()
    r = s.post(f"http://{ip}/api.cgi?cmd=Login",
               json=[{"cmd": "Login", "action": 0,
                      "param": {"User": {"userName": "admin", "password": password}}}])
    token = r.json()[0]["value"]["Token"]["name"]
    print("token:", token)

    r = s.post(f"http://{ip}/api.cgi?cmd=UpgradePrepare&token={token}",
               json=[{"cmd": "UpgradePrepare", "action": 0,
                      "param": {"restoreCfg": 0, "fileName": name}}])
    print("prepare:", r.text.strip().replace("\n", " ")[:160])
    if r.json()[0].get("code") != 0:
        raise SystemExit("UpgradePrepare failed")

    data = open(pak, "rb").read()
    total = len(data)
    uid = str(uuidlib.uuid4())
    n = (total + CHUNK - 1) // CHUNK
    url = f"http://{ip}/api.cgi?cmd=Upgrade&token={token}&clearConfig=0&file=upgrade-package"
    print(f"uploading {total} bytes in {n} chunks (uuid {uid})")
    for i in range(n):
        fn = f"{name}&{uid}&{i}&{total}"
        body = (f"--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"upgrade-package\"; "
                f"filename=\"{fn}\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode() \
            + data[i * CHUNK:(i + 1) * CHUNK] + f"\r\n--{BOUNDARY}--\r\n".encode()
        r = s.post(url, data=body, headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"},
                   timeout=300)
        try:
            j = r.json()[0]
            ok = j.get("code") == 0 and j.get("value", {}).get("rspCode", 200) == 200
        except Exception:
            ok = False
        if i % 100 == 0 or i == n - 1 or not ok:
            print(f"chunk {i + 1}/{n}: {r.status_code} {r.text.strip()[:120]}")
        if not ok:
            raise SystemExit("chunk rejected, aborting")

    print("upload complete, waiting for reboot")
    for _ in range(30):
        time.sleep(5)
        r = s.post(f"http://{ip}/api.cgi?cmd=UpgradeStatus&token={token}",
                   json=[{"cmd": "UpgradeStatus", "action": 0, "param": {}}], timeout=30)
        print("status:", r.text.strip().replace("\n", " ")[:200])
        if '"code" : 0' in r.text and '"detail"' not in r.text:
            break


if __name__ == "__main__":
    upload(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4])
