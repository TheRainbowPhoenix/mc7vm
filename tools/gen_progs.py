# -*- coding: ascii -*-
"""Whole-program corpus (control flow, labels, jumps, calls) from the bins2 lab programs b01..b13 and hand-made
control micro-programs.  Real x86 compile record streams + execution vectors on the real record interpreter.
Usage: ZYM_VPLC_DLL_BIN=... python3 gen_progs.py OUT.jsonl"""
import os, sys, json, random, copy, glob, struct
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM); sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
import prog_diff as P
from prog_diff import *
import importlib.util
_sp = importlib.util.spec_from_file_location('gen_ops_corpus', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'gen_ops_corpus.py'))
_m = importlib.util.module_from_spec(_sp); _sp.loader.exec_module(_m); capture = _m.capture
from x86exec import Vplc
from zymatik.mc7plus.ir import PlusStatement, PlusOperator as O, LocalAddress, OperandType as T, Condition, Constant, Scope

def intervals(mem):
    iv = []
    for off in mem.values():
        byte, bit, t = off; n = struct.calcsize(FMT[t]) if FMT[t] != '?' else 1
        iv.append((byte, byte + n))
    iv.sort(); out = []
    for a, b in iv:
        if out and a <= out[-1][1]: out[-1] = (out[-1][0], max(out[-1][1], b))
        else: out.append((a, b))
    return out

def run_prog(v, name, nb, mem, nvec, seed, f):
    v = Vplc()    # fresh emulator per program (CRT heap state)
    a = assemble_ir(copy.deepcopy(nb)); code = bytes(a.code); const = bytes(a.constants)
    v.setup_frame(bytes(FRAME), size=FRAME)
    c = v.compile(code, aux=const, hdr=v.default_header(FRAME))
    rec = {'prog': name, 'code': code.hex(), 'const': const.hex(), 'status': c['status'], 'detail': c['detail']}
    if c['status'] == 0:
        rec.update(capture(v, c))
        iv = intervals(mem); rec['iv'] = iv
        rng = random.Random(seed); vec = []
        for _ in range(nvec):
            fr = bytearray(FRAME)
            for k, off in mem.items(): put(fr, off, rand_val(off[2], rng, small=(name in ('b05', 'b08', 'b06') or name.startswith('m_'))), True)
            v.setup_frame(bytes(fr), size=FRAME)
            r = v.run_records(c['state'][7], rlo=0, maxins=400000)
            rf = bytes(v.mu.mem_read(v.frame, FRAME))
            vec.append({'in': ''.join(bytes(fr[a:b]).hex() for a, b in iv), 'out': ''.join(rf[a:b].hex() for a, b in iv),
                        'rlo_out': r['rlo'] & 1, 'fault': int(bool(r['fault']))})
        rec['vec'] = vec
    f.write(json.dumps(rec) + '\n')

def L(t, n, bit=0): return LocalAddress(optype=t, byte=n, bit=bit)
def C(val, t): return Constant(value=val, optype=t, scope=Scope.Constant)
def S(op, ops=(), types=(), cond=None):
    s = PlusStatement(op=getattr(O, op), operands=list(ops), types=list(types))
    if cond is not None: s.statement_condition = cond
    return s

def micro():
    """(name, stmts, member offsets)"""
    W = T.Word; B = T.Bool
    yield 'm_nop_label', [S('NOP'), S('LABEL', [C(1, T.UDInt)]), S('NOP')], {}
    yield 'm_jmp_fwd', [S('MOVE', [C(1, W), L(W, 8)], [W]), S('JMP', [C(2, T.UDInt)]), S('MOVE', [C(2, W), L(W, 8)], [W]), S('LABEL', [C(2, T.UDInt)]), S('MOVE', [C(3, W), L(W, 16)], [W])], {'a': (8, 0, W), 'b': (16, 0, W)}
    yield 'm_jmp_cond', [S('LD_CMP', [L(W, 8), L(W, 16)], [W], cond=Condition.GT), S('JMP', [C(1, T.UDInt)], cond=None),
                          S('MOVE', [C(7, W), L(W, 24)], [W]), S('LABEL', [C(1, T.UDInt)]), S('MOVE', [C(9, W), L(W, 32)], [W])], {'a': (8, 0, W), 'b': (16, 0, W), 'c': (24, 0, W), 'd': (32, 0, W)}
    for n in (100, 200):
        st, mm = big(n); yield 'm_big%d' % n, st, mm
    yield 'm_ret', [S('MOVE', [C(1, W), L(W, 8)], [W]), S('LD_CMP', [L(W, 16), C(0, W)], [W], cond=Condition.EQ), S('RET', [C(1, T.UDInt)]), S('MOVE', [C(2, W), L(W, 24)], [W])], {'a': (8, 0, W), 'b': (16, 0, W), 'c': (24, 0, W)}

def big(n):
    W = T.Word
    stm = [S('MOVE', [C(i & 0x7f, W), L(W, 8 + 2 * (i % 50))], [W]) for i in range(n)]
    return stm, {'m%d' % k: (8 + 2 * k, 0, W) for k in range(50)}

def main(out):
    v = Vplc(); f = open(out, 'w')
    for p in sorted(glob.glob(os.path.join(P.SRC, 'b*_*.st'))):
        name = os.path.basename(p)[:3]
        if name in ('b09', 'b10', 'b14'): continue
        res = compile_source(open(p, encoding='utf-8-sig').read()).units[0]
        nb = remap(res); mem = members(res.block)
        run_prog(v, name, nb, mem, 24, 7, f)
    for name, stmts, mem in micro():
        b = P.ir.BlockIR('T', 'FC'); b.frame_size = FRAME; b.statements = stmts
        run_prog(v, name, b, mem, 12, 3, f)
    f.close()

if __name__ == '__main__':
    main(sys.argv[1])
