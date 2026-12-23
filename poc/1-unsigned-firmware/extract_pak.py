#!/usr/bin/env python3
"""Extract partitions from a Reolink .pak to an output directory."""
import struct, sys, os
sys.path.insert(0, os.path.dirname(__file__))
from parse_pak import parse, blocks

def main(pak, outdir):
    data=open(pak,'rb').read()
    score,fb,es=parse(data[:0x600])
    os.makedirs(outdir, exist_ok=True)
    for x in es:
        if x['offset']==0 or x['size']==0: continue
        start=x['offset']; end=min(start+x['size'], len(data))
        dest=os.path.join(outdir, x['name'])
        with open(dest,'wb') as f: f.write(data[start:end])
        print(f"{x['name']:10} off=0x{start:08x} bytes={end-start} sha256={__import__('hashlib').sha256(data[start:end]).hexdigest()[:16]}")

if __name__=='__main__':
    main(sys.argv[1], sys.argv[2])
