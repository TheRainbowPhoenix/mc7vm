# -*- coding: ascii -*-
"""HOLD-OUT compile corpus for the verdict table / template selection: the same (operator, type-group) programs as ops_corpus, but with operand FORMS the
table was not recorded from -- %M / %Q / %I memory operands at odd byte offsets, bit operands at bit 3, and immediate constants for read operands.
Only compile status + record stream + blobs are recorded (compile_test compares them); no execution vectors.
Usage: python3 gen_holdout.py OUT.jsonl [variant ...]   (variants: mem io const lbit)"""
import os, sys, json, itertools
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM); sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
import diff_ops as D
from diff_ops import *   # noqa
from zymatik.mc7plus.ir import GlobalAddress, Constant, Range
from x86exec import Vplc
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dllc

def val(t):
    if t == T.Bool: return 1
    if t in (T.Real, T.LReal): return 2.5
    return 3

def operands(variant, idents, tg):
    ops = []
    for i, (d, ty) in enumerate(idents):
        t = tg[ty[1]] if ty[0] == 'g' else ty[1]
        w = d == 'w'
        if variant == 'mem':
            ops.append(GlobalAddress(optype=t, area=Range.Memory, byte=16 * (i + 1) + 1, bit=(3 if t == T.Bool else 0)))
        elif variant == 'io':
            ops.append(GlobalAddress(optype=t, area=(Range.Output if w else Range.Input), byte=8 * (i + 1) + 2, bit=(5 if t == T.Bool else 0)))
        elif variant == 'const':
            if w: ops.append(LocalAddress(optype=t, byte=8 * (i + 1), bit=0))
            else: ops.append(Constant(optype=t, value=val(t), text=str(val(t))))
        else:   # lbit
            ops.append(LocalAddress(optype=t, byte=8 * (i + 1) + 1, bit=(3 if t == T.Bool else 0)))
    return ops

def main(out, variants):
    v = Vplc(); f = open(out, 'w'); cnt = 0
    names = [n for n in E if reach(n, 'x86') == 'all' and n not in SKIP_NAMES and not n.startswith('JMP') and not n.startswith('LABEL') and not n.startswith('F_')]
    for n in names:
        p = params_of(n)
        if p is None: continue
        idents, ng, cond = p
        ng = max(ng, 1 + max([ty[1] for _, ty in idents if ty[0] == 'g'] or [0]))
        pool = TYPES if ng == 1 else [T.Byte, T.Word, T.DWord, T.Int, T.UInt, T.DInt, T.UDInt, T.Real]
        for tg in itertools.product(pool, repeat=ng):
            for var in variants:
                ops = operands(var, idents, tg)
                st = PlusStatement(op=getattr(OP, n), operands=ops, types=list(tg))
                if cond: st.statement_condition = Condition.EQ
                b = ir.BlockIR('T', 'FC'); b.frame_size = 0x100; b.statements.append(st)
                try: a = assemble_ir(b); code = bytes(a.code); const = bytes(a.constants)
                except Exception: continue
                v.setup_frame(b'\0' * 0x100)
                c = v.compile(code, aux=const, hdr=v.default_header(0x100))
                rec = {'op': n + '/' + var, 'types': [T.name(t) for t in tg], 'code': code.hex(), 'const': const.hex(), 'status': c['status'], 'detail': c['detail']}
                if c['status'] == 0:
                    rec.update(D_capture(v, c))
                f.write(json.dumps(rec) + '\n'); cnt += 1
        f.flush(); print(n, cnt, flush=True)

def D_capture(v, c):
    import importlib.util
    sp = importlib.util.spec_from_file_location('gen_ops_corpus', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'gen_ops_corpus.py'))
    m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m)
    r = m.capture(v, c)
    if r.get('capture_error') or not r['stream']:
        r['stream'] = dllc.walk_stream(v, c['state'][7]); r.pop('capture_error', None)
    return r

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2:] or ['mem', 'const', 'lbit'])
