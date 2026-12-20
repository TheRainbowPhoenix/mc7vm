# -*- coding: ascii -*-
"""Decode the TIA/AX `loadable.dat` of an .app package (protobuf, no schema needed).
Usage: python3 tools/inspect_loadable.py PATH/loadable.dat
One top-level message (field 1) per block: 1 name, 2 block number, 3 bin file, 4 size, 5 type-signature hash (u64),
6 payload { 3: 56-byte interface signature ('sig'), 4*: callee/instance table entries {1 kind (1=FC,4=FB), 2 index, 3 8-byte hash},
5: OPT0/LITI/INDE/OPT1 optimize-info, 6: long constants, 7: iv, 9/10/11: block-type tag }."""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pbdump import parse
def entries(path):
    out = []
    for f, w, v in parse(open(path, 'rb').read()):
        if w != 2: continue
        pr = parse(v)
        if pr is None: continue
        m = {}
        for ff, ww, vv in pr: m.setdefault(ff, []).append(vv)
        if 1 not in m or 6 not in m or not isinstance(m[1][0], bytes): continue
        p6 = parse(m[6][0]) or []
        callee = []
        for ff, ww, x in p6:
            if ff == 4:
                q = {a: c for a, b, c in parse(x)}
                callee.append((q.get(1), q.get(2), q.get(3, b'').hex()))
        out.append(dict(name=m[1][0].decode(), number=m[2][0], file=m[3][0].decode() if 3 in m else '', size=m[4][0],
                        type_hash='%016x' % m[5][0], callees=callee,
                        sig=next((x.hex() for ff, ww, x in p6 if ff == 3), '')))
    return out
if __name__ == '__main__':
    for e in entries(sys.argv[1]):
        print('%-34s #%-4d %5dB hash=%s callees=%d' % (e['name'], e['number'], e['size'], e['type_hash'], len(e['callees'])))
