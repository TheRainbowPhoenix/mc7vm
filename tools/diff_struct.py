"""MOVE_STRUCT / {LD,A,O,X}_CMP_STRUCT (=EQ / =NE) with elementary and UDT map ids: real vPLC 1200 DLL (unicorn) vs mc7vm.
Run from zymatik tools/x86_oracle with ZYM_VPLC_DLL_BIN set:  python3 -I .../tools/diff_struct.py"""
import sys, os, random, copy
sys.path.insert(0, '/home/claude/zym/zymatik-master/tools/x86_oracle'); sys.path.insert(0, os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'python'))
import prog_diff as P, mc7vm
from zymatik.mc7plus.ir import *
from zymatik.mc7plus.asm import assemble_ir
from x86exec import Vplc
O = PlusOperator; T = OperandType
v = Vplc(); lib = mc7vm.load(); plc = mc7vm.Plc(lib); IMG = mc7vm.Z7Image.anon(); R = random.Random(3)
def L(n, t=T.Struct): return LocalAddress(optype=t, byte=n, bit=0)
def C(m): return Constant(value=m, text=str(m), optype=T.DWord, scope=Scope.Constant)
ids = [0x02000000 | t for t in range(0x48)] + [0x02010005, 0x02180001, 0x99000010]
def run(stmts, f, rlo):
    b = P.ir.BlockIR('T', 'FC'); b.frame_size = P.FRAME; b.statements = stmts
    rp = P.RealProgram(v, b)
    if rp.status: return None
    a = assemble_ir(copy.deepcopy(b)); mod = lib.module(bytes(a.code), bytes(a.constants))
    v.setup_frame(bytes(f), size=P.FRAME); v.run_records(rp.first, rlo=rlo, maxins=400000); x = bytes(v.mu.mem_read(v.frame, P.FRAME))
    m = bytearray(f); plc.run(mod, IMG, m, rlo=bool(rlo)); return x, bytes(m)
tot = bad = 0
for mid in ids:
    f = bytearray(P.FRAME)
    for i in range(64): f[100 + i] = 0x10 + i; f[200 + i] = 0xEE; f[300 + i] = 0x10 + i
    if R.random() < 0.5: f[300 + R.randint(0, 20)] ^= 1
    for rlo, valid in ((0, False), (1, False), (0, True), (1, True)):
        if valid: f[100:104] = bytes([0x10, 0x05, 0x00, 0x03]); f[200:204] = bytes([0x03, 0xEE, 0x00, 0x02])   # valid String / WString headers
        cases = [('MOVE', [PlusStatement(op=O.MOVE_STRUCT, operands=[C(mid), L(200), L(100)], write=True)])]
        for op in ('LD', 'A', 'O', 'X'):
            for cond in (Condition.EQ, Condition.NE):
                cases.append((op + str(cond), [PlusStatement(op=getattr(O, op + '_CMP_STRUCT'), operands=[C(mid), L(100), L(300)], statement_condition=cond),
                                               PlusStatement(op=O.ST, operands=[LocalAddress(optype=T.Bool, byte=950, bit=0)], types=[T.Bool])]))
        for nm, st in cases:
            r = run(st, f, rlo)
            if r is None: continue
            tot += 1
            if r[0][200:264] != r[1][200:264] or r[0][950] != r[1][950]:
                bad += 1
                if bad < 12: print('  ', hex(mid), nm, rlo, 'dll', r[0][200:206].hex(), r[0][950], 'vm', r[1][200:206].hex(), r[1][950])
print('struct ops: %d cases, %d mismatches' % (tot, bad))
