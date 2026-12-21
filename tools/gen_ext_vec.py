import os
# -*- coding: ascii -*-
"""Execution vectors for the byte-backed bool EXTENSION ops (BBOOL family; the real DLL has no templates for them) on the reference
bins B01 / RisingEdge / FallingEdge.  The expected window comes from a tiny independent model written from the Python VM's op semantics
(zymatik/vm/engine.py: BBOOL = a byte, nonzero = true, written as 0/1), NOT from the DLL.  Usage: python3 gen_ext_vec.py BINS_DIR OUT.jsonl"""
import sys, json, glob, random, struct
sys.path.insert(0, os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
from zymatik.mc7plus.asm import text, disasm

def model(lines, w):
    w = bytearray(w); rlo = False
    def byte(tok): return int(tok.strip('[]').replace('@PB.4', '').replace('+', '').strip()) // 8
    for ln in lines:
        p = ln.split(); op = p[0]
        if op in ('NOP', 'LABEL', 'RET'): continue
        if op == 'LD_CMP':
            c, t, a, b = p[1][1:], p[2][1:], p[3:5], p[5:7]
            def rd(parts):
                o = byte(''.join(parts)); return (struct.unpack('>h', bytes(w[o:o + 2]))[0] if t == 'Int' else struct.unpack('>f', bytes(w[o:o + 4]))[0])
            x, y = rd(p[3:6]), rd(p[6:9])
            rlo = {'EQ': x == y, 'NE': x != y, 'LT': x < y, 'LE': x <= y, 'GT': x > y, 'GE': x >= y}[c]
            continue
        arg = byte(''.join(p[1:4])) if op.endswith('BBOOL') else 0
        if op == 'LD_BBOOL': rlo = w[arg] != 0
        elif op == 'LDN_BBOOL': rlo = w[arg] == 0
        elif op == 'A_BBOOL': rlo = rlo and w[arg] != 0
        elif op == 'X_BBOOL': rlo = rlo != (w[arg] != 0)
        elif op == 'XN_BBOOL': rlo = rlo != (w[arg] == 0)
        elif op == 'NOT': rlo = not rlo
        elif op == 'ST_BBOOL': w[arg] = 1 if rlo else 0
        elif op == 'MOVE':
            d, s = byte(''.join(p[2:5])), byte(''.join(p[5:8])); w[d] = w[s]
        else: raise SystemExit('model: unsupported ' + ln)
    return bytes(w)

out = open(sys.argv[2], 'w')
for pat in ('B01@', 'RisingEdge@', 'FallingEdge@'):
    f = glob.glob(sys.argv[1] + '/*' + pat + '*.bin')[0]
    code = open(f, 'rb').read()
    lines = text.render_statements(disasm.decode_code(code)).splitlines()
    rng = random.Random(len(pat)); vecs = []
    for i in range(40):
        w = bytearray(rng.getrandbits(8) if rng.random() < .5 else rng.choice((0, 1)) for _ in range(256))
        if i % 3 == 0:                       # force equal operands so EQ/LE/GE are exercised
            w[14:16] = w[12:14]; w[8:12] = w[4:8]
        vecs.append({'pb4': bytes(w).hex(), 'want': model(lines, w).hex()})
    out.write(json.dumps({'prog': pat.strip('@'), 'code': code.hex(), 'vec': vecs}) + '\n')
