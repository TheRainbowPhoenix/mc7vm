# -*- coding: ascii -*-
"""Executor tests: pointer-slot data access ([@PB.4 + bit] = instance DB, [@PB.5 + bit] = the node's opened DB; the only block-data
form the VPLC has), host-level block calls, and BR/OV/OS jumps.  Expected values are hand-derived (not DLL-recorded).
EVIDENCE TIER: BR/OV/OS jumps (JMP_STW) and the copy-list calls are PYTHON-VM / host-scheduler constructs -- the VPLC has neither
(no JMP_STW templates; calls are CALL_INDEX/ADDOFF_GRANT/CALL_EXECUTE, not reproduced yet)."""
import os, sys, struct
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'python'))
import mc7vm, pkgbuild as P
from zymatik.mc7plus import ir
from zymatik.mc7plus.ir import PlusStatement as S, PlusOperator as OP, OperandType as T, Constant, Scope, GlobalAddress, LocalAddress, Label, Condition, Range

lib = mc7vm.load()
BLK = ir.BlockIR(name='t', kind='FC')
from zymatik.mc7plus.ir import NativePointerOffset
def DB(t, off, db=None): return NativePointerOffset(optype=t, scope_name='block', index=5, offset_bits=off * 8)   # node's opened DB
def DI(t, off): return NativePointerOffset(optype=t, scope_name='block', index=4, offset_bits=off * 8)           # instance DB
def L(t, off): return LocalAddress(optype=t, byte=off, bit=0)
def K(t, v): return Constant(value=v, optype=t, scope=Scope.Constant)
import copy as _cp
def _w(o):   # the x86 MOVE templates exist for bit/byte/word/dword/lword: a DInt move is a DWord move
    if isinstance(o, Constant): return K(T.DWord, o.value & 0xFFFFFFFF)
    o = _cp.copy(o); o.optype = T.DWord; return o
def mv(t, a, b): return S(op=OP.MOVE, operands=[_w(a), _w(b)], types=[T.DWord])
def add(t, a, b, d): return S(op=OP.ADD, operands=[a, b, d], types=[t])
def div(t, a, b, d): return S(op=OP.DIV, operands=[a, b, d], types=[t])
def jmp(cond, lbl, neg=False):
    st = S(op=OP.JMP_STW, operands=[Label(name=lbl)], statement_condition=cond, negated=neg); return st
def lbl(n): return S(op=OP.LABEL, operands=[Label(name=n)])
def ret(): return S(op=OP.RET)

fails = 0
def check(name, got, want):
    global fails
    ok = got == want; fails += (not ok)
    print('%-58s %s' % (name, 'ok' if ok else 'FAIL got %r want %r' % (got, want)))

def run(pk, img, backend='x64', n=1):
    p = mc7vm.Prog(lib, pk.d, backend)
    for _ in range(n): st = p.scan(img)
    return st

for backend in ('x64', 'threaded', 'predecoded'):
    print('--- backend', backend)
    img = mc7vm.Z7Image.anon(max_dbs=16)

    # 1. pointer-slot operands over the opened DB: OPN DB5; DBD0 := DBD0 + 7;  DBD8 := DBD0 ; also DB5 -> M
    img.put('i', 'DB', 0, 35, 5)
    pk = P.Package('db', main='OB1')
    pk.add_block('OB1', [P.Open(5), add(T.DInt, DB(T.DInt, 0), K(T.DInt, 7), DB(T.DInt, 4)), mv(T.DInt, DB(T.DInt, 4), DB(T.DInt, 8)),
                         P.Open(6), mv(T.DInt, DB(T.DInt, 0), L(T.DInt, 0x20)), P.Open(5), mv(T.DInt, L(T.DInt, 0x20), DB(T.DInt, 12))], template=BLK)
    img.put('i', 'DB', 0, 1234, 6)
    run(pk, img, backend)
    check('DB5.DBD4 = DBD0+7', img.get('i', 'DB', 4, 5), 42)
    check('DB5.DBD8 = DBD4 (DB->DB move)', img.get('i', 'DB', 8, 5), 42)
    check('DB6.DBD0 -> DB5.DBD12 (cross-DB move via %L)', img.get('i', 'DB', 12, 5), 1234)

    # 2. DI operands + call with copy_in / copy_out + per-call fresh frame; callee instance DBs differ
    callee = [mv(T.DInt, L(T.DInt, 0), DI(T.DInt, 0)),           # DI.0 := in (copied into %L0)
              add(T.DInt, DI(T.DInt, 0), DI(T.DInt, 4), DI(T.DInt, 4)),   # DI.4 += DI.0   (static accumulator)
              mv(T.DInt, DI(T.DInt, 4), L(T.DInt, 8))]           # out
    pk = P.Package('call', main='OB1')
    pk.add_block('FB_ACC', callee, frame=0x40, template=BLK)
    pk.add_block('OB1', [P.Call('FB_ACC', di=1, copy_in=[(('DB', 9, 0), ('L', 0), 4)], copy_out=[(('L', 8), ('DB', 9, 4), 4)]),
                         P.Call('FB_ACC', di=2, copy_in=[(('DB', 9, 0), ('L', 0), 4)], copy_out=[(('L', 8), ('DB', 9, 8), 4)])], template=BLK)
    img.put('i', 'DB', 0, 5, 9)
    p = mc7vm.Prog(lib, pk.d, backend)
    for k in range(3): st = p.scan(img)
    check('FB static accumulates in instance DB1 (3 scans: 15)', img.get('i', 'DB', 4, 1), 15)
    check('two instances are independent (DB2 also 15)', img.get('i', 'DB', 4, 2), 15)
    check('copy_out to caller DB9.4/DB9.8', (img.get('i', 'DB', 4, 9), img.get('i', 'DB', 8, 9)), (15, 15))
    check('executor reports 3 nodes/ 2 calls per scan', (st.calls,), (2,))

    # 3. [PYTHON-VM EXTENSION, not in the VPLC] OV / OS / BR jumps: DIV by zero -> OV,OS set, BR cleared
    def flagprog(cond, neg=False, pre=()):
        body = [P.Open(3)] + list(pre) + [div(T.DInt, K(T.DInt, 10), L(T.DInt, 0), L(T.DInt, 4)),   # L0 = 0 -> division by zero
                            jmp(cond, 'HIT', neg), mv(T.DInt, K(T.DInt, 1), DB(T.DInt, 0, 3)), ret(),
                            lbl('HIT'), mv(T.DInt, K(T.DInt, 2), DB(T.DInt, 0, 3))]
        q = P.Package('f', main='OB1'); q.add_block('OB1', body, template=BLK); return q
    for nm, c, want in [('OV', Condition.OV, 2), ('NOT_OV', Condition.NOT_OV, 1), ('OS', Condition.OS, 2), ('NOT_OS', Condition.NOT_OS, 1),
                        ('BR', Condition.BR, 1), ('NOT_BR', Condition.NOT_BR, 2)]:
        img.put('i', 'DB', 0, 0, 3); run(flagprog(c), img, backend)
        check('JMP_STW %s after DIV by 0 -> DB3.0 == %d' % (nm, want), img.get('i', 'DB', 0, 3), want)
    # no fault: DIV 10/2 leaves flags at default (BR=1, OV=OS=0)
    q = P.Package('g', main='OB1')
    q.add_block('OB1', [P.Open(3), mv(T.DInt, K(T.DInt, 2), L(T.DInt, 0)), div(T.DInt, K(T.DInt, 10), L(T.DInt, 0), DB(T.DInt, 4, 3)),
                        jmp(Condition.OV, 'HIT'), jmp(Condition.BR, 'OK'), mv(T.DInt, K(T.DInt, 9), DB(T.DInt, 0, 3)), ret(),
                        lbl('HIT'), mv(T.DInt, K(T.DInt, 2), DB(T.DInt, 0, 3)), ret(),
                        lbl('OK'), mv(T.DInt, K(T.DInt, 3), DB(T.DInt, 0, 3))], template=BLK)
    img.put('i', 'DB', 0, 0, 3); run(q, img, backend)
    check('no fault: quotient 5, OV not taken, BR taken (3)', (img.get('i', 'DB', 4, 3), img.get('i', 'DB', 0, 3)), (5, 3))

    # 4. flag isolation across a call: callee overflow does not leak OV into the caller; BR = callee's ENO
    q = P.Package('h', main='OB1')
    q.add_block('BAD', [div(T.DInt, K(T.DInt, 1), L(T.DInt, 0), L(T.DInt, 4))], frame=0x20, template=BLK)
    q.add_block('OB1', [P.Open(3), P.Call('BAD'), jmp(Condition.OV, 'LEAK'), jmp(Condition.NOT_BR, 'ENO0'),
                        mv(T.DInt, K(T.DInt, 7), DB(T.DInt, 0, 3)), ret(),
                        lbl('LEAK'), mv(T.DInt, K(T.DInt, 8), DB(T.DInt, 0, 3)), ret(),
                        lbl('ENO0'), mv(T.DInt, K(T.DInt, 9), DB(T.DInt, 0, 3))], template=BLK)
    img.put('i', 'DB', 0, 0, 3); run(q, img, backend)
    check('callee DIV0: OV stays local, caller sees BR=0 (ENO) -> 9', img.get('i', 'DB', 0, 3), 9)

    # 5. loop with a backward jump on RLO (counter in DB): while (c < 1000) c += 1   (also exercises node hopping speed)
    q = P.Package('loop', main='OB1')
    q.add_block('OB1', [P.Open(4), lbl('TOP'), add(T.DInt, DB(T.DInt, 0, 4), K(T.DInt, 1), DB(T.DInt, 0, 4)),
                        S(op=OP.LD_CMP, operands=[DB(T.DInt, 0, 4), K(T.DInt, 1000)], types=[T.DInt], statement_condition=Condition.LT),
                        S(op=OP.JMP, operands=[Label(name='TOP')], cond=True)], template=BLK)
    img.put('i', 'DB', 0, 0, 4); st = run(q, img, backend)
    check('RLO loop to 1000 (DB4.0)', img.get('i', 'DB', 0, 4), 1000)

print('FAILED %d' % fails if fails else 'ALL PASSED')
sys.exit(1 if fails else 0)
