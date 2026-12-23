#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["requests"]
# ///
"""Reolink pak upload per reolink_aio protocol: filename=name&uuid&seq&total."""
import requests, sys, time, uuid as uuidlib

IP=sys.argv[1]; PW=sys.argv[2]; PAK=sys.argv[3]; NAME=sys.argv[4]
CHUNK=40960
s=requests.Session()
r=s.post(f"http://{IP}/api.cgi?cmd=Login",json=[{"cmd":"Login","action":0,"param":{"User":{"userName":"admin","password":PW}}}])
TOK=r.json()[0]['value']['Token']['name']
print("token:",TOK)
r=s.post(f"http://{IP}/api.cgi?cmd=UpgradePrepare&token={TOK}",json=[{"cmd":"UpgradePrepare","action":0,"param":{"restoreCfg":0,"fileName":NAME}}])
print("prepare:",r.text.strip().replace("\n"," ")[:160])
if r.json()[0].get('code')!=0: print("prepare failed"); sys.exit(2)

d=open(PAK,'rb').read(); total=len(d)
uuid=str(uuidlib.uuid4())
N=(total+CHUNK-1)//CHUNK
print(f"uploading {total} bytes in {N} chunks (uuid {uuid})")
url=f"http://{IP}/api.cgi?cmd=Upgrade&token={TOK}&clearConfig=0&file=upgrade-package"
B="----WebKitFormBoundaryYkwJBwvTHAd3Nukl"
for i in range(N):
    chunk=d[i*CHUNK:(i+1)*CHUNK]
    fn=f"{NAME}&{uuid}&{i}&{total}"
    body=(f"--{B}\r\nContent-Disposition: form-data; name=\"upgrade-package\"; filename=\"{fn}\"\r\n"
          f"Content-Type: application/octet-stream\r\n\r\n").encode()+chunk+f"\r\n--{B}--\r\n".encode()
    r=s.post(url,data=body,headers={"Content-Type":f"multipart/form-data; boundary={B}"},timeout=300)
    ok=False
    try:
        j=r.json()[0]
        ok=(j.get('code')==0 and j.get('value',{}).get('rspCode',200)==200)
        t=r.text.strip().replace("\n"," ")[:120]
    except Exception:
        t=r.text[:120]
    if i%100==0 or i==N-1 or not ok:
        print(f"chunk {i+1}/{N}: {r.status_code} {t}")
    if not ok:
        print("rejected, abort"); sys.exit(3)
print("upload complete")
for k in range(30):
    time.sleep(5)
    r=s.post(f"http://{IP}/api.cgi?cmd=UpgradeStatus&token={TOK}",json=[{"cmd":"UpgradeStatus","action":0,"param":{}}],timeout=30)
    print("status:",r.text.strip().replace("\n"," ")[:220])
    if '"code" : 0' in r.text and '"detail"' not in r.text:
        break
