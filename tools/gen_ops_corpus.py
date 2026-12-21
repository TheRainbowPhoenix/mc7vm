# -*- coding: ascii -*-
"""Generate the DLL-reference corpus used by the Zig tests (needs zymatik + unicorn + the vPLC dump).
For every (operator, type-group) program the REAL x86 mc7p_compile_block accepts or rejects we store:
  code/constants (wire), compile status+detail, the threaded record stream + operand blobs, and for
  accepted programs a set of execution vectors run on the REAL record interpreter (big-endian %L frame).
Usage: ZYM_VPLC_DLL_BIN=... python3 gen_corpus.py OUT.jsonl [name-prefix ...]
"""
import os, sys, json, struct, itertools
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM); sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
import diff_ops as D
from diff_ops import *   # noqa
from x86exec import Vplc

def words(v, a, n):
    return list(struct.unpack('<%dI' % n, bytes(v.mu.mem_read(a, 4 * n))))

def capture(v, c):
    s = c['state']; first = s[7]
    n = (s[10] - first) >> 2
    if n < 0 or n > 4096: return {'stream': [], 'blobs': [], 'st': [s[4], s[5], s[6]], 'first': s[7], 'blob_base': s[8], 'capture_error': 1}
    stream = words(v, first, n)
    blobs = words(v, s[8], (s[13] - s[8]) >> 2) if s[13] > s[8] else []
    slots = words(v, s[11], (first + 0x400 - s[11]) >> 2)
    return {'stream': stream, 'blobs': blobs, 'st': [s[4], s[5], s[6]], 'first': s[7], 'blob_base': s[8]}

def set_dsig(v, s):
    """Reproduce F_SET_DSIG's effect on the execution context (verified against the real template: tools/probe_dsig.py).
    Also clears it first: earlier programs' F_SET_DSIG calls would otherwise leak into later vectors."""
    M = (1 << 64) - 1; lo = s & 0xffffffff; inv = s ^ 0xffffffffffffff00
    b = bytearray(0x80)
    b[0x46:0x4e] = struct.pack('<Q', s); b[0x5e:0x62] = struct.pack('<I', lo)
    b[0x4e:0x56] = struct.pack('<Q', inv); b[0x56:0x5e] = struct.pack('<Q', (s + inv + 0x100) & M)
    b[0x62:0x66] = struct.pack('<I', lo ^ 0xffffff00); b[0x66:0x6a] = struct.pack('<I', ((lo ^ 0xffffff00) + lo + 0x100) & 0xffffffff)
    v.mu.mem_write(v.ctx + 0x40, bytes(b[0x40:0x70]))

def main(out, only):
    v = Vplc(); fout = open(out, 'w')
    names = [n for n in E if reach(n, 'x86') == 'all' and n not in SKIP_NAMES
             and not n.startswith('JMP') and not n.startswith('LABEL')]
    if only: names = [n for n in names if any(n.startswith(o) for o in only)]
    cnt = 0
    for n in names:
        p = params_of(n)
        if p is None: continue
        idents, ng, cond = p
        ng = max(ng, 1 + max([ty[1] for _, ty in idents if ty[0] == 'g'] or [0]))
        pool = TYPES if ng == 1 else [T.Byte, T.Word, T.DWord, T.Int, T.UInt, T.DInt, T.UDInt, T.Real]
        for tg in itertools.product(pool, repeat=ng):
            blk, otypes = build(n, tg, idents, cond)
            try: a = assemble_ir(blk); code = bytes(a.code); const = bytes(a.constants)
            except Exception: continue
            v.setup_frame(b'\0' * 0x100)
            c = v.compile(code, aux=const, hdr=v.default_header(0x100))
            rec = {'op': n, 'types': [T.name(t) for t in tg], 'otypes': [T.name(t) for t in otypes],
                   'cond': bool(cond), 'code': code.hex(), 'const': const.hex(),
                   'status': c['status'], 'detail': c['detail']}
            if c['status'] == 0:
                rec.update(capture(v, c))
                rd = list(range(len(idents)))
                vals = [values(otypes[i]) for i in rd]
                combos = list(itertools.product(*vals)) if rd else [()]
                if len(combos) > 14: combos = combos[::max(1, len(combos) // 14)]
                vec = []
                nb = 8 * (len(idents) + 1)
                sigs = (0, 0x1122334455667788, 0x00000000000000a5) if n.startswith(('F_CMP', 'F_MUL', 'F_SR', 'F_TRMOVE_BLOCK')) else (0,)
                if sigs != (0,) and len(combos) > 8: combos = combos[::len(combos) // 8]
                for sig in sigs:
                  for combo in combos:
                    for rlo in (0, 1):
                        set_dsig(v, sig)
                        fr = bytearray(0x100)
                        for i, val in zip(rd, combo):
                            b1 = enc(otypes[i], val, '>'); fr[8 * (i + 1):8 * (i + 1) + len(b1)] = b1
                        v.setup_frame(bytes(fr))
                        r = v.run_records(c['state'][7], rlo=rlo)
                        rf = bytes(v.mu.mem_read(v.frame, 0x100))
                        vec.append({'dsig': sig, 'in': bytes(fr[:nb]).hex(), 'rlo': rlo, 'out': rf[:nb].hex(),
                                    'rlo_out': r['rlo'] & 1, 'err': r['err_kind'], 'fault': int(bool(r['fault']))})
                rec['vec'] = vec
            fout.write(json.dumps(rec) + '\n'); cnt += 1
    print('wrote', cnt, 'programs')

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2:])
