# -*- coding: ascii -*-
"""Read a PLCSIM persisted store ("...\\SIM\\fatInt") : OMSSTORE object files + RData/retain.o.
Usage: python3 tools/omsstore.py PATH/TO/fatInt [--attrs]
Set ZYM_VPLC_DLL_C to the vPLC DLL decompilation to get attribute names."""
import os, sys, glob, struct, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from omsdec import R, value, aidnames

def resync(d, i):
    while i + 9 <= len(d):
        if d[i] == 0xa6 and d[i+5] in (0, 0x20, 0x22, 0x30) and d[i+6:i+9] == b'\xa3\x81\x69': return i
        i += 1
    return len(d)

def table_end(d, at):
    p = at + 7; prev = 0
    while p + 16 <= len(d):
        lid = struct.unpack('<I', d[p:p+4])[0]
        if (prev == 0 and 0 < lid < 0x100) or prev < lid <= prev + 4: p += 16 + (8 if d[p+9] & 0x10 else 0) + (16 if d[p+9] & 0x20 else 0); prev = lid
        elif prev and d[p] == 0 and d[p+1] in (0x20, 0x40, 0x60): p += 2
        else: break
    return p

def objects(d):
    """A file holds 1..n objects: a6 <u32 class RID> <u8 flags> { a3 <vlq aid> <value> | a4 <vlq aid> <u32 target> }* af <u8 n> <n bytes>
    (the end marker af is absent when another object follows). The vPLC always writes n=0 (no trailing bytes), but the
    field is a real length-prefixed block: apax hwld fills it with a per-object digest (seen: n=0x20, a 32-byte hash) [P].
    This is the same field in both writers, just non-zero in hwld's; skip exactly n bytes rather than assuming n==0."""
    r = R(d); out = []
    while r.o < len(d) and any(d[r.o:]):
        t0 = r.byte(); rid = None
        if t0 == 0xaf:                      # trailing end marker of the enclosing object
            n = r.byte(); r.o += n; continue
        if t0 == 0xa6: cls = r.u32()
        elif t0 == 0xa1: cls = r.vlq(); rid = r.u32()   # second header variant (seen inside Rack_0): <vlq class> <u32 id>; layout inferred
        else: raise ValueError('object tag %02x at %d' % (t0, r.o - 1))
        fl = r.byte(); at = []; rf = []
        while r.o < len(d):
            t = d[r.o]
            if t in (0xa6, 0xa1): break
            r.o += 1
            if t == 0xa3: a = r.vlq(); at.append((a, value(r)))
            elif t == 0xa4: a = r.vlq(); rf.append((a, r.u32()))
            elif t == 0xaf:
                n = r.byte(); r.o += n; break   # end marker + its (possibly nonzero) trailing digest
            elif t == 0xa2: break   # end of a nested (a1) object
            elif t == 0xab:          # packed member table of a type description (see omsdbtype.py)
                r.o = table_end(d, r.o - 1)
                while r.o < len(d) and d[r.o] == 0: r.o += 1
                if r.o < len(d) and d[r.o] != 0xa6: r.o = resync(d, r.o)   # entry forms not modelled (TO types)
                break
            else: r.o = resync(d, r.o); break   # section the decoder does not model (0xac ...): skip to the next object
        out.append(dict(cls=cls, flags=fl, attrs=at, refs=rf))
    return out

def retain(d):
    """RData/retain.o = u32 header + records [u8 type][u8 ver][u16 LE len][data][pad to 4 with 0xff]; flash image (erased = 0xff)."""
    o = 4; recs = []
    while o + 4 <= len(d):
        t, f, l = d[o], d[o+1], struct.unpack('<H', d[o+2:o+4])[0]
        recs.append((o, t, f, l, d[o+4:o+4+l])); o += 4 + ((l + 3) & ~3)
    return recs, o

def main(root, show=False):
    N = aidnames(); store = os.path.join(root, 'SIMATIC.S7S', 'OMSSTORE'); n = bad = 0
    print('VersionInfo:', open(os.path.join(store, 'VersionInfo'), 'rb').read()[16:].decode('latin1').strip('\0'))
    for f in sorted(glob.glob(os.path.join(store, '*', '[01]', '*'))):
        rel = os.path.relpath(f, store); d = open(f, 'rb').read(); n += 1
        try: os_ = objects(d)
        except Exception as e: bad += 1; print(rel, 'ERR', e); continue
        for o in os_:
            nm = next((v[2] for a, v in o['attrs'] if a == 0xe9), '')
            print('%-24s %6dB cls=%#010x flags=%#x %-22s attrs=%d refs=%d' % (rel, len(d), o['cls'], o['flags'], nm, len(o['attrs']), len(o['refs'])))
            if show:
                for a, v in o['attrs']: print('      %#06x %-28s %s' % (a, N.get(a, '?'), repr(v)[:90]))
    print('%d object files, %d parse errors' % (n, bad))
    rp = os.path.join(root, 'RData', 'retain.o')
    if os.path.exists(rp):
        d = open(rp, 'rb').read(); recs, end = retain(d)
        print('retain.o: %d bytes, header %s, %d records, parsed to %d (%s)' % (len(d), d[:4].hex(), len(recs), end, 'exact' if end == len(d) else 'MISMATCH'))
        for o, t, f, l, b in recs: print('  @%05x type %#04x ver %d len %5d  %s%s' % (o, t, f, l, b[:12].hex(' '), '  (all 0xff)' if b == b'\xff' * len(b) else ''))
if __name__ == '__main__': main(sys.argv[1], '--attrs' in sys.argv)
