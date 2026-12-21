# -*- coding: ascii -*-
"""Reference decode of code blobs by the zymatik Python disassembler -> canonical text (for Zig tests).
Usage: gen_decode_ref.py OUT.jsonl  (bins2 dir via BINS2, corpus jsonl via CORPUS)"""
import os, sys, glob, json
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')); sys.path.insert(0, ZYM)
from zymatik.mc7plus.asm import disassemble_code
from zymatik.mc7plus.asm.model import *
from zymatik.mc7plus.opcodes import PlusOperator
NAME = {v: k for k, v in PlusOperator.__dict__.items() if isinstance(v, int) and not k.startswith('_')}

def cx(o):
    c = o.complex_value
    if c is None: return '-'
    if isinstance(c, (bytes, bytearray)): return 'b' + bytes(c).hex()
    return 's' + str(c).encode('latin-1', 'replace').hex() if all(ord(ch) < 256 for ch in str(c)) else 'u' + str(c).encode('utf-16-be').hex()

def canon_op(o):
    k = type(o).__name__
    if k == 'Immediate': return 'I %d %d %d %s' % (o.data_type, o.value, 1 if o.is_real else 0, cx(o))
    if k == 'MemoryAccess': return 'M %d %d %d' % (o.area, o.offset, o.data_type)
    if k == 'SlotAccess': return 'S %d %d %d %d' % (o.scope, o.slot_number, o.slot_type, o.data_type)
    if k == 'PointerAccess': return 'P %d %d %d' % (o.scope, o.pointer_number, o.area)
    if k == 'DBPIAccess': return 'D %d %d %d %d' % (o.number, o.offset, o.range if hasattr(o, 'range') else o.area, o.data_type)
    if k == 'IndirectAccess':
        off = o.offset
        os_ = ('S %d %d' % (off.scope, off.slot_number)) if type(off).__name__ == 'SlotAccess' else ('I %d' % off.value)
        return 'X %d %d %d %d %d %d | %s' % (o.base.scope, o.base.pointer_number, int(o.type_safe), int(o.granted), o.data_type, o.base.area, os_)
    if k == 'TypeAccess': return 'T %d' % o.data_type
    if k == 'ConditionAccess': return 'C %d' % o.value
    return '? ' + k

def canon(code, const):
    out = []
    try:
        for s in disassemble_code(code, const):
            fl = ','.join(str(f) for f in sorted(s.flags))
            out.append('%s @%d +%d [%s] %s' % (NAME[s.operation], s.sac, s.bin_len, fl, ' ; '.join(canon_op(o) for o in s.operands)))
        return out, None
    except Exception as e:
        return out, type(e).__name__

if __name__ == '__main__':
    outp = sys.argv[1]; f = open(outp, 'w'); n = 0
    for p in sorted(glob.glob(os.environ.get('BINS2', '/tmp/bins2/bins2') + '/*.bin')):
        code = open(p, 'rb').read(); lines, err = canon(code, b'')
        f.write(json.dumps({'src': os.path.basename(p), 'code': code.hex(), 'const': '', 'dec': lines, 'err': err}) + '\n'); n += 1
    corpus = os.environ.get('CORPUS')
    if corpus:
        seen = set()
        for l in open(corpus):
            r = json.loads(l)
            key = (r['code'], r['const'])
            if key in seen: continue
            seen.add(key)
            lines, err = canon(bytes.fromhex(r['code']), bytes.fromhex(r['const']))
            f.write(json.dumps({'src': '%s/%s' % (r['op'], ','.join(r['types'])), 'code': r['code'], 'const': r['const'], 'dec': lines, 'err': err}) + '\n'); n += 1
    print('wrote', n)
