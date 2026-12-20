# -*- coding: ascii -*-
"""Decoder for S7CommPlus/OMS value + object encoding as found in the PLCSIM OMSSTORE files."""
import struct, re, json, os
class R:
    def __init__(s, d, o=0): s.d = d; s.o = o
    def byte(s): b = s.d[s.o]; s.o += 1; return b
    def take(s, n):
        if s.o + n > len(s.d): raise EOFError
        r = s.d[s.o:s.o+n]; s.o += n; return r
    def vlq(s):
        r = 0
        for _ in range(8):
            b = s.byte(); r = (r << 7) | (b & 0x7f)
            if not b & 0x80: return r
        return (r << 8) | s.byte()
    def signed(s, bits):
        o = s.byte(); r = (o & 0x3f) - (64 if o & 0x40 else 0); c = 1
        mx = 5 if bits == 32 else 9
        while o & 0x80:
            o = s.byte(); w = 8 if (bits == 64 and c == 8) else 7
            r = r * (1 << w) + (o & (0xff if w == 8 else 0x7f)); c += 1
            if w == 8: break
        return r
    def u32(s): return struct.unpack('>I', s.take(4))[0]
def value(r, depth=0):
    fl = r.byte(); k = r.byte()
    if fl == 0x40:
        out = {}
        while True:
            i = r.vlq()
            if i == 0: break
            out[i] = scalar(r, k, depth)
        return ('sparse', k, out)
    if fl:
        n = r.vlq(); return ('arr', k, [scalar(r, k, depth) for _ in range(n)] if k not in (1, 2, 6, 0xa, 3, 7, 0xb) else ([r.take(n * (2 if k in (3, 7, 0xb) else 1))]))
    return ('v', k, scalar(r, k, depth))
def scalar(r, k, depth):
    if k == 0: return None
    if k in (1, 2, 6, 0xa): return r.byte()
    if k in (3, 7, 0xb): return struct.unpack('>H', r.take(2))[0]
    if k in (4, 5, 0x13): return r.vlq()
    if k == 8: return r.signed(32)
    if k in (9, 0x11): return r.signed(64)
    if k in (0xc, 0xe, 0x12): return r.u32()
    if k in (0xd, 0xf, 0x10): return struct.unpack('>Q', r.take(8))[0]
    if k == 0x14:
        fl = r.vlq(); n = r.vlq(); return bytes(r.take(n))
    if k == 0x15:
        n = r.vlq(); return bytes(r.take(n)).decode('utf-8', 'replace')
    if k == 0x16: return value(r, depth + 1)
    if k == 0x17:
        n = r.u32(); items = []
        if (0x90000000 < n < 0x9fffffff) or (0x02000000 < n < 0x02ffffff):
            r.take(8); tf = r.vlq(); ln = r.vlq()
            if tf & 0x400: ln = r.vlq()
            return ('struct', n, bytes(r.take(ln)))
        while True:
            i = r.vlq()
            if i == 0: break
            items.append((i, value(r, depth + 1)))
        return ('struct', n, items)
    raise ValueError('kind %x' % k)
_names = None
def aidnames():
    global _names
    if _names: return _names
    p = os.environ.get('ZYM_VPLC_DLL_C', '/mnt/user-data/uploads/Siemens_Simatic_PlcSim_Vplc1200_dll_ida.c')
    if not os.path.exists(p): _names = {}; return _names
    t = re.sub(r'\s+', '', open(p, errors='replace').read())
    _names = {}
    for m in re.finditer(r'\("([A-Za-z_0-9]+)",&?[A-Za-z_0-9]+,(0x[0-9a-f]+),(0x[0-9a-f]+),', t):
        _names.setdefault(int(m.group(3), 16), m.group(1))
    return _names
