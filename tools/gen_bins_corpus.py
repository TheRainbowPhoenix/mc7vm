# -*- coding: ascii -*-
"""Reference bins (bins2/*.bin, the TIA-compiled MC7+ code of the lab programs and System.Math library) ->
real x86 compile record streams + execution vectors on the real record interpreter (same schema as progs_corpus).
Usage: ZYM_VPLC_DLL_BIN=... python3 gen_bins_corpus.py BINS2_DIR OUT.jsonl"""
import os, sys, json, glob, random
ZYM = os.environ.get('ZYM_ROOT', '/home/claude/zym/zymatik-master')
sys.path.insert(0, ZYM); sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
import importlib.util
_sp = importlib.util.spec_from_file_location('gen_ops_corpus', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'gen_ops_corpus.py'))
_m = importlib.util.module_from_spec(_sp); _sp.loader.exec_module(_m); capture = _m.capture
from x86exec import Vplc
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
        c = v.compile(code, aux=b'', hdr=v.default_header(FRAME))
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
                r = v.run_records(c['state'][7], rlo=i & 1, maxins=400000)
                rf = bytes(v.mu.mem_read(v.frame, FRAME))
                vec.append({'in': bytes(fr[:WIN]).hex(), 'out': rf[:WIN].hex(), 'rlo_out': r['rlo'] & 1, 'fault': int(bool(r['fault'])), 'rlo': i & 1})
            rec['vec'] = vec
        f.write(json.dumps(rec) + '\n')
        print(name, rec['status'], len(rec.get('vec', [])), flush=True)
if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
