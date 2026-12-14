# -*- coding: ascii -*-
"""Probe the real x86 DLL: probe.py OP TYPE[,TYPE..] HEXFRAME[,HEXFRAME..]  (frame = bytes from %L offset 0, slots at 8,16,..)
prints output frame (same length) + rlo for rlo=0/1"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_ops_corpus as G
from gen_ops_corpus import *
def probe(opname, tnames, frames, rlos=(0,)):
    tg = tuple(getattr(T, t) for t in tnames)
    p = params_of(opname); idents, ng, cond = p
    blk, otypes = build(opname, tg, idents, cond)
    a = assemble_ir(blk); code = bytes(a.code); const = bytes(a.constants)
    v = Vplc(); v.setup_frame(b'\0' * 0x100)
    c = v.compile(code, aux=const, hdr=v.default_header(0x100))
    if c['status']: return 'status %d' % c['status']
    out = []
    for f in frames:
        for rlo in rlos:
            fr = bytearray(0x100); fb = bytes.fromhex(f); fr[:len(fb)] = fb
            v.setup_frame(bytes(fr))
            r = v.run_records(c['state'][7], rlo=rlo)
            rf = bytes(v.mu.mem_read(v.frame, 0x100))
            out.append((f, rlo, rf[:len(fb)].hex(), r['rlo'] & 1, int(bool(r['fault']))))
    return out
if __name__ == '__main__':
    for o in probe(sys.argv[1], sys.argv[2].split(','), sys.argv[3].split(',')): print(o)
