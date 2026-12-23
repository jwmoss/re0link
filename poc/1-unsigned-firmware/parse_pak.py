#!/usr/bin/env python3
"""Parse Reolink .pak OTA container. Header: 8-byte magic, then 0x40-byte partition records."""
import struct, sys, os

def blocks(data):
    out=[]; off=0x0c
    while off+0x40 <= 0x300:
        name=data[off:off+16].split(b'\0')[0].decode('ascii','replace')
        ver=data[off+0x20:off+0x30].split(b'\0')[0].decode('ascii','replace')
        if name and ver:
            out.append((off,name,ver,data[off+0x34:off+0x40]))
        off+=0x40
    return out

def parse(data):
    cand=[]
    for fb in (0x34,0x38):
        es=[]
        for off,name,ver,rest in blocks(data):
            poff,psize=struct.unpack_from('<II',data,off+fb)
            es.append({'name':name,'version':ver,'offset':poff,'size':psize,'field':fb})
        score=0
        prev=None
        for x in es:
            if x['offset']==0 or x['size']==0: continue
            if prev and x['offset']==prev[0]+prev[1]: score+=1
            prev=(x['offset'],x['size'])
        cand.append((score,fb,es))
    cand.sort(key=lambda t:(t[0], t[1]==0x34), reverse=True)
    return cand[0]

def main():
    for path in sys.argv[1:]:
        data=open(path,'rb').read(0x600)
        score,fb,es=parse(data)
        total=os.path.getsize(path)
        print(f'== {os.path.basename(path)} size={total} field_base=+0x{fb:02x} chain_score={score}')
        for x in es:
            print(f"  {x['name']:10} {x['version']:12} off=0x{x['offset']:08x} size=0x{x['size']:08x} end=0x{x['offset']+x['size']:08x}")
        print()

if __name__=='__main__': main()
