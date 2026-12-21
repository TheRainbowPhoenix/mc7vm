# -*- coding: ascii -*-
"""Python VM vs the DLL for the WHOLE GPS->UTM program (tests/data/gps_whole_corpus.jsonl holds the DLL outputs, big-endian frames).
Prints per-point bit-identity of every program member and the UTM results."""
import os, sys, json, struct
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM); sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))  # tools/utm_diff.py
import utm_diff as U
from zymatik.vm.engine import PLC, Frame
rec = json.loads(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tests', 'data', 'gps_whole_corpus.jsonl')).read())
unit, res, nb = U.remap_block()
offs = rec['offs']; plc = PLC(); iv = rec['iv']; allok = 0
for v in rec['vec']:
    lat, lon = v['lat'], v['lon']
    out = bytes.fromhex(v['out']); pos = 0; dll = bytearray(U.FRAME)
    for a, b in iv: dll[a:b] = out[pos:pos + b - a]; pos += b - a
    f = Frame(nb)
    struct.pack_into('<d', f.frame, offs['longitude'], lon); struct.pack_into('<d', f.frame, offs['latitude'], lat)
    plc._exec_frame(f, 100.0, 1000, 0)
    bad = []
    for n in U.NAMES:
        fm = '>d' if n != 'UTM_zone' else '>f'; vm = '<d' if n != 'UTM_zone' else '<f'
        x = struct.unpack_from(fm, dll, offs[n])[0]; y = struct.unpack_from(vm, f.frame, offs[n])[0]
        if struct.pack('<d', x) != struct.pack('<d', y): bad.append((n, x, y))
    E_, N_ = struct.unpack_from('>d', dll, offs['utmEastEng'])[0], struct.unpack_from('>d', dll, offs['utmNorthEng'])[0]
    print('lat=%9.4f lon=%10.4f  DLL E=%.3f N=%.3f  %s' % (lat, lon, E_, N_, 'all %d members bit-identical to the Python VM' % len(U.NAMES) if not bad else 'DIFF %s' % bad[:3]))
    allok += not bad
print('bit-identical points: %d/%d' % (allok, len(rec['vec'])))
