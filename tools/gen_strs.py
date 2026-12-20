# -*- coding: ascii -*-
"""String-operator corpus (STR_COPY, LD/A/O/X_CMP_STR) from the real x86 vPLC DLL.  Same record format as gen_progs.py ('prog', 'iv').
Usage: ZYM_VPLC_DLL_BIN=... python3 gen_strs.py OUT.jsonl"""
import os, sys, json, random, copy
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_progs as G
from gen_progs import *
from zymatik.mc7plus.ir import Condition

A, B, D = 16, 80, 144          # string slots (max byte, len byte, chars)
R = 220                        # result bool byte

def S_(n): return LocalAddress(optype=T.String, byte=n, bit=0)
def str_frame(rng, fr, base, mx_choices=(0, 1, 2, 3, 6, 20), invalid=True):
    mx = rng.choice(mx_choices)
    n = rng.randint(0, mx) if (not invalid or rng.random() < 0.8) else rng.randint(mx, 40)
    fr[base] = mx; fr[base + 1] = n
    for i in range(min(n, 40)): fr[base + 2 + i] = rng.choice(b'abAB\x00\x80')
    return fr

def progs():
    yield 's_copy', [S('STR_COPY', [S_(D), S_(A)], [T.String, T.String])], {'d': (D, 0, T.Byte), 'a': (A, 0, T.Byte), 'x': (D + 44, 0, T.Byte), 'y': (A + 44, 0, T.Byte)}, [A, D]
    for nm, c in (('eq', Condition.EQ), ('ne', Condition.NE), ('gt', Condition.GT), ('ge', Condition.GE), ('lt', Condition.LT), ('le', Condition.LE)):
        yield 's_cmp_' + nm, [S('LD_CMP_STR', [S_(A), S_(B)], [T.String], cond=c)], {'a': (A, 0, T.Byte), 'b': (B, 0, T.Byte)}, [A, B]

def main(out):
    f = open(out, 'w')
    for name, stmts, mem, bases in progs():
        b = P.ir.BlockIR('T', 'FC'); b.frame_size = FRAME; b.statements = stmts
        v = Vplc()
        a = assemble_ir(copy.deepcopy(b)); code = bytes(a.code); const = bytes(a.constants)
        v.setup_frame(bytes(FRAME), size=FRAME)
        c = v.compile(code, aux=const, hdr=v.default_header(FRAME))
        rec = {'prog': name, 'code': code.hex(), 'const': const.hex(), 'status': c['status'], 'detail': c['detail']}
        if c['status'] == 0:
            rec.update(G.capture(v, c))
            iv = [(A, A + 44), (B, B + 44), (D, D + 44)]; rec['iv'] = iv
            rng = random.Random(11); vec = []
            for _ in range(160):
                fr = bytearray(FRAME)
                for base in (A, B, D): str_frame(rng, fr, base, mx_choices=(0, 1, 2, 3, 6, 20) if base != D else (0, 1, 2, 3, 6, 20, 40))
                if rng.random() < 0.4: fr[B:B + 44] = fr[A:A + 44]            # equal strings
                v.setup_frame(bytes(fr), size=FRAME)
                r = v.run_records(c['state'][7], rlo=0, maxins=400000)
                rf = bytes(v.mu.mem_read(v.frame, FRAME))
                vec.append({'in': ''.join(bytes(fr[x:y]).hex() for x, y in iv), 'out': ''.join(rf[x:y].hex() for x, y in iv),
                            'rlo_out': r['rlo'] & 1, 'fault': int(bool(r['fault']))})
            rec['vec'] = vec
        else:
            print('compile failed', name, c['status'], c['detail'])
        f.write(json.dumps(rec) + '\n')
    b13(f)
    f.close()

def b13(f):
    """ST program with string literals (area-8 constant pool references): echo := cmd; isRun := cmd = 'RUN'; IF cmd = 'STOP' ..."""
    name = 'b13s'
    res = compile_source(open(os.path.join(P.SRC, 'b13_string.st'), encoding='utf-8-sig').read()).units[0]
    nb = remap(res)
    v = Vplc(); a = assemble_ir(copy.deepcopy(nb)); code = bytes(a.code); const = bytes(a.constants)
    v.setup_frame(bytes(FRAME), size=FRAME)
    c = v.compile(code, aux=const, hdr=v.default_header(FRAME))
    rec = {'prog': name, 'code': code.hex(), 'const': const.hex(), 'status': c['status'], 'detail': c['detail']}
    if c['status'] == 0:
        rec.update(G.capture(v, c))
        iv = [(4, 260), (260, 516), (516, 517)]; rec['iv'] = iv
        rng = random.Random(5); vec = []
        words = [b'', b'RUN', b'STOP', b'RUNX', b'run', b'ST', b'RU', b'STOPS', b'RUN\x00', b'A' * 100]
        for k in range(120):
            fr = bytearray(FRAME)
            w = rng.choice(words)
            mx = rng.choice([254, 254, 254, 3, 4, 5, 2, 0])
            n = len(w) if rng.random() < 0.85 else rng.randint(0, 255)
            fr[4] = mx; fr[5] = n; fr[6:6 + len(w)] = w
            fr[260] = rng.choice([254, 254, 2, 4, 0]); fr[261] = rng.choice([0, 0, 1, 3]); fr[516] = rng.choice([0, 1])
            v.setup_frame(bytes(fr), size=FRAME)
            r = v.run_records(c['state'][7], rlo=0, maxins=400000)
            rf = bytes(v.mu.mem_read(v.frame, FRAME))
            vec.append({'in': ''.join(bytes(fr[x:y]).hex() for x, y in iv), 'out': ''.join(rf[x:y].hex() for x, y in iv),
                        'rlo_out': r['rlo'] & 1, 'fault': int(bool(r['fault']))})
        rec['vec'] = vec
    f.write(json.dumps(rec) + '\n')

if __name__ == '__main__':
    main(sys.argv[1])
