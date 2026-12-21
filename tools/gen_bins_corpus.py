# -*- coding: ascii -*-
"""Reference bins (bins2/*.bin, the TIA-compiled MC7+ code of the lab programs and System.Math library) ->
real x86 compile record streams + execution vectors on the real record interpreter (same schema as progs_corpus).
Usage: ZYM_VPLC_DLL_BIN=... python3 gen_bins_corpus.py BINS2_DIR OUT.jsonl"""
import os, sys, json, glob, random
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM); sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
import importlib.util
_sp = importlib.util.spec_from_file_location('gen_ops_corpus', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'gen_ops_corpus.py'))
_m = importlib.util.module_from_spec(_sp); _sp.loader.exec_module(_m); capture = _m.capture
from x86exec import Vplc
import struct
_LEN = {0x03: 1, 0x05: 4, 0x06: 3, 0x07: 5, 0x08: 4, 0x09: 4, 0x0b: 4, 0x18: 4, 0x0a: 2, 0x0c: 3, 0x0d: 3, 0x0e: 3, 0x12: 3, 0x13: 3, 0x0f: 2, 0x10: 2, 0x11: 2}
def walk_stream(v, first, limit=8192):
    """The DLL splits long record streams into chunks joined by class-0xff relative links; read the stream the way the interpreter does."""
    out = []; a = first
    while len(out) < limit:
        w = struct.unpack('<I', bytes(v.mu.mem_read(a, 4)))[0]; cls = w >> 24
        if cls == 0xff:
            d = w & 0xffffff
            if d & 0x800000: d |= 0xff000000
            out.append(w); a = a + 4 + 4 * struct.unpack('<i', struct.pack('<I', d))[0]; continue
        n = _LEN.get(cls, 1)
        out += list(struct.unpack('<%dI' % n, bytes(v.mu.mem_read(a, 4 * n)))); a += 4 * n
        if cls == 0x03: break
    return out
_cap0 = capture
def capture(v, c):
    r = _cap0(v, c)
    if r.get('capture_error') or not r['stream']:
        r['stream'] = walk_stream(v, c['state'][7]); r.pop('capture_error', None); r['walked'] = 1
    return r
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dllc
FRAME = 0x3000
WIN = 0x300

def rnd(rng):
    k = rng.random()
    if k < 0.3: return 0
    if k < 0.6: return rng.randrange(0, 16)
    return rng.getrandbits(8)

def main(bdir, outp, nvec=12):
    f = open(outp, 'a')
    for p in sorted(glob.glob(bdir)):
        name = os.path.basename(p).split('.', 1)[1].rsplit('@', 1)[0] if '.' in os.path.basename(p) else os.path.basename(p)
        code = open(p, 'rb').read()
        v = Vplc()
        v.setup_frame(bytes(FRAME), size=FRAME)
        c = v.compile(code, aux=b'\0' * 0x4000, hdr=dllc.header(v))   # full header (all slot counts) + padded constants, see dllc.py
        rec = {'prog': name, 'code': code.hex(), 'const': '', 'status': c['status'], 'detail': c['detail']}
        if c['status'] == 0:
            rec.update(capture(v, c))
            rec['iv'] = [[0, WIN]]
            rng = random.Random(hash(name) & 0xffff)
            vec = []
            for i in range(nvec):
                fr = bytearray(FRAME)
                if i:
                    for j in range(WIN): fr[j] = rnd(rng)
                v.setup_frame(bytes(fr), size=FRAME)
                dllc.bind_slot(v, dllc.slot_off('B', 4), v.frame, FRAME, 0x40)   # @PB.4 aliased onto the frame (real TIA blocks use [@PB.4 + bit])
                r = v.run_records(c['state'][7], rlo=i & 1, maxins=40000000)
                rf = bytes(v.mu.mem_read(v.frame, FRAME))
                vec.append({'in': bytes(fr[:WIN]).hex(), 'out': rf[:WIN].hex(), 'rlo_out': r['rlo'] & 1, 'fault': int(bool(r['fault'])), 'rlo': i & 1})
            rec['vec'] = vec
        f.write(json.dumps(rec) + '\n')
        print(name, rec['status'], len(rec.get('vec', [])), flush=True)
if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
