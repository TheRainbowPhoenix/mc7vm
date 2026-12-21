"""STR_GET / STR_SET / STR_CHAR (String, WString): real vPLC 1200 DLL (unicorn) vs mc7vm.  Run from zymatik tools/x86_oracle."""
import sys, os, copy, random
sys.path.insert(0, '/home/claude/zym/zymatik-master/tools/x86_oracle'); sys.path.insert(0, os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'python'))
import prog_diff as P, mc7vm
from zymatik.mc7plus.ir import *
from zymatik.mc7plus.asm import assemble_ir
from x86exec import Vplc
O = PlusOperator; T = OperandType
v = Vplc(); lib = mc7vm.load(); plc = mc7vm.Plc(lib); IMG = mc7vm.Z7Image.anon(); R = random.Random(3)
def L(n, t): return LocalAddress(optype=t, byte=n, bit=0)
S, I, CH, D = 100, 900, 910, 920
tot = bad = 0
for W, ST, CT in ((1, T.String, T.Char), (2, T.WString, T.WChar)):
    cases = {'GET': [PlusStatement(op=O.STR_GET, operands=[L(S, ST), L(I, T.UInt), L(D, CT)], types=[CT, ST, T.UInt], write=True)],
             'SET': [PlusStatement(op=O.STR_SET, operands=[L(CH, CT), L(I, T.UInt), L(S, ST)], types=[ST, CT, T.UInt], write=True)],
             'CHAR': [PlusStatement(op=O.STR_CHAR, operands=[L(S, ST), L(CH, CT), L(D, T.Int)], types=[T.Int, ST], write=True)]}
    for nm, st in cases.items():
        b = P.ir.BlockIR('T', 'FC'); b.frame_size = P.FRAME; b.statements = st
        rp = P.RealProgram(v, b)
        if rp.status: print(nm, W, 'DLL refuses', rp.status); continue
        a = assemble_ir(copy.deepcopy(b))
        try: mod = lib.module(bytes(a.code), bytes(a.constants))
        except Exception as e: print(nm, W, 'mc7vm refuses', e); bad += 1; continue
        nb = 0
        for _ in range(150):
            f = bytearray(P.FRAME); txt = ''.join(R.choice('abc') for _ in range(R.randint(0, 6))); mx = R.choice([len(txt), len(txt) + 1, 10])
            if W == 1: f[S] = mx; f[S + 1] = len(txt); f[S + 2:S + 2 + len(txt)] = txt.encode()
            else: f[S:S + 2] = mx.to_bytes(2, 'big'); f[S + 2:S + 4] = len(txt).to_bytes(2, 'big'); f[S + 4:S + 4 + 2 * len(txt)] = txt.encode('utf-16-be')
            f[I:I + 2] = R.randint(0, 8).to_bytes(2, 'big'); ch = ord(R.choice('abcz'))
            if W == 1: f[CH] = ch
            else: f[CH:CH + 2] = ch.to_bytes(2, 'big')
            x = rp.run(f)['mem']; m = bytearray(f); plc.run(mod, IMG, m); tot += 1
            if x[S:S + 30] != bytes(m[S:S + 30]) or x[D:D + 4] != bytes(m[D:D + 4]):
                bad += 1; nb += 1
                if nb < 3: print('  ', nm, W, txt, mx, f[I:I + 2].hex(), 'dll', x[S:S + 12].hex(), x[D:D + 2].hex(), 'vm', bytes(m[S:S + 12]).hex(), bytes(m[D:D + 2]).hex())
        print(nm, W, 'bad', nb)
print('strchar: %d cases, %d mismatches' % (tot, bad))
