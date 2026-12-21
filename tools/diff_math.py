"""NORMALIZE (NORM_X) / SCALE (SCALE_X) / POW_I on every type selector: real vPLC 1200 DLL (unicorn) vs mc7vm.
Run from zymatik tools/x86_oracle:  python3 -I .../tools/diff_math.py [NORMALIZE SCALE POW_I]   (one op per run: the DLL keeps FPU
control state between templates in the emulator, which degrades POW_I after SCALE runs)"""
import sys, os, random, copy, struct, math
sys.path.insert(0, '/home/claude/zym/zymatik-master/tools/x86_oracle'); sys.path.insert(0, os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'python'))
import prog_diff as P, mc7vm
from zymatik.mc7plus.ir import *
from zymatik.mc7plus.asm import assemble_ir
from x86exec import Vplc
O = PlusOperator; T = OperandType
v = Vplc(); lib = mc7vm.load(); plc = mc7vm.Plc(lib); IMG = mc7vm.Z7Image.anon(); R = random.Random(11)
INTS = {T.USInt: ('>B', 0, 255), T.UInt: ('>H', 0, 65535), T.UDInt: ('>I', 0, 2**32 - 1), T.ULInt: ('>Q', 0, 2**64 - 1),
        T.SInt: ('>b', -128, 127), T.Int: ('>h', -32768, 32767), T.DInt: ('>i', -2**31, 2**31 - 1), T.LInt: ('>q', -2**63, 2**63 - 1)}
FLTS = {T.Real: '>f', T.LReal: '>d'}
def fmt(t): return INTS[t][0] if t in INTS else FLTS[t]
def L(n, t): return LocalAddress(optype=t, byte=n, bit=0)
def rnd(t):
    if t in INTS:
        _, lo, hi = INTS[t]
        return R.choice([lo, hi, 0, 1, 2, -1 if lo < 0 else 3, R.randint(lo, hi), R.randint(max(lo, -100), min(hi, 100))])
    return R.choice([0.0, 1.0, -1.0, 0.5, 2.5, -2.5, 1e10, -1e10, R.uniform(-1000, 1000), R.uniform(-2, 2), float('nan'), float('inf'), 1e-40])
A, B, C, D = 16, 32, 48, 64
cases = []
only = sys.argv[1:] or ['NORMALIZE', 'SCALE', 'POW_I']
for ot in (T.Real, T.LReal):
    for it in list(INTS) + list(FLTS):
        if 'NORMALIZE' in only:   # OUT := (VALUE - MIN) / (MAX - MIN); binary OUT, MIN, VALUE, MAX
            cases.append(('NORMALIZE %s<-%s' % (T.name(ot), T.name(it)), O.NORMALIZE, [L(A, it), L(B, it), L(C, it), L(D, ot)], [ot, it], [(A, it), (B, it), (C, it)], (D, ot)))
        if 'SCALE' in only:       # OUT := VALUE * (MAX - MIN) + MIN; binary OUT, MIN, MAX, VALUE
            cases.append(('SCALE %s<-%s' % (T.name(it), T.name(ot)), O.SCALE, [L(A, it), L(B, it), L(C, ot), L(D, it)], [it, ot], [(A, it), (B, it), (C, ot)], (D, it)))
    if 'POW_I' in only:
        for et in INTS:            # OUT := BASE ** EXP (integer exponent); binary OUT, BASE, EXP
            cases.append(('POW_I %s^%s' % (T.name(ot), T.name(et)), O.POW_I, [L(A, ot), L(B, et), L(D, ot)], [ot, et], [(A, ot), (B, et)], (D, ot)))
N = int(os.environ.get('N', 40)); tot = bad = 0
for name, op, ops, ty, ins, out in cases:
    b = P.ir.BlockIR('T', 'FC'); b.frame_size = P.FRAME
    b.statements = [PlusStatement(op=op, operands=ops, types=ty, write=True),
                    PlusStatement(op=O.ST, operands=[L(950, T.Bool)], types=[T.Bool])]
    rp = P.RealProgram(v, b)
    if rp.status: print('%-28s DLL refuses %s/%s' % (name, rp.status, rp.detail)); continue
    a = assemble_ir(copy.deepcopy(b))
    try: mod = lib.module(bytes(a.code), bytes(a.constants))
    except Exception as e: print('%-28s mc7vm refuses: %s' % (name, e)); bad += 1; continue
    nb = 0
    for _ in range(N):
        f = bytearray(P.FRAME)
        vals = []
        for at, t in ins:
            x = rnd(t); vals.append(x); f[at:at + struct.calcsize(fmt(t))] = struct.pack(fmt(t), x)
        for rlo in (0, 1):
            r = rp.run(f) if rlo == 0 else None
            v.setup_frame(bytes(f), size=P.FRAME); v.run_records(rp.first, rlo=rlo, maxins=400000); x = bytes(v.mu.mem_read(v.frame, P.FRAME))
            m = bytearray(f); plc.run(mod, IMG, m, rlo=bool(rlo)); tot += 1
            w = struct.calcsize(fmt(out[1]))
            if x[out[0]:out[0] + w] != bytes(m[out[0]:out[0] + w]) or x[950] != m[950]:
                bad += 1; nb += 1
                if nb <= 3: print('   %s %s rlo %d dll %s %d | vm %s %d' % (name, vals, rlo, x[out[0]:out[0] + w].hex(), x[950], bytes(m[out[0]:out[0] + w]).hex(), m[950]))
    print('%-28s bad %d of %d' % (name, nb, 2 * N), flush=True)
print('math: %d cases, %d mismatches' % (tot, bad))
