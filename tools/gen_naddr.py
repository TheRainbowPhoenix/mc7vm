# -*- coding: ascii -*-
"""NADDR_DIRECT_GRANT compile corpus (real x86 DLL): slot-grant onto the local frame, WRITE / read-only, PL / PB slots, offsets and sizes.
Usage: python3 gen_naddr.py OUT.jsonl"""
import sys, json
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import dllc
P = []
for fl in ('', '{WRITE}'):
    for sl in ('@PL.0', '@PL.3', '@PB.4', '@PB.1'):
        for off, sz in ((0, 128), (8, 64), (100, 8), (0, 1)):
            P.append(('naddr%s_%s_%d_%d' % ('W' if fl else 'R', sl[1:].replace('.', ''), off, sz),
                      'NADDR_DIRECT_GRANT%s %d %s %%TsLocalB%d\n' % (fl, sz, sl, off)))
with open(sys.argv[1], 'w') as f:
    for n, t in P:
        dllc.vplc(fresh=True)
        r = dllc.compile_text(t)
        rec = {'prog': n, 'code': r['code'], 'const': '', 'status': r['status'], 'detail': r['detail'], 'stream': r['stream'], 'blobs': r['blobs'],
               'first': r['state'][7], 'blob_base': r['state'][8]}
        f.write(json.dumps(rec) + '\n'); print(n, r['status'], flush=True)
