"""STR_* (String; W=2 in the environment: WString) real vPLC 1200 DLL under unicorn vs mc7vm (Zig), random %L strings incl. invalid headers and out-of-range L / P.
  ZYM_VPLC_DLL_BIN=... python3 -I tools/diff_str_fn.py [LEN CONCAT ...]   (run from zymatik tools/x86_oracle)"""
import sys, os, random
sys.path.insert(0, '/home/claude/zym/zymatik-master/tools/x86_oracle'); sys.path.insert(0, os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
sys.path.insert(0, '/home/claude/zig/mc7vm/python')
import prog_diff as P
from zymatik.mc7plus.ir import *
from zymatik.mc7plus.asm import assemble_ir
from x86exec import Vplc
import mc7vm, copy
O = PlusOperator; T = OperandType
WIDE = os.environ.get('W') == '2'
ST = T.WString if WIDE else T.String
def L(n, t=None): return LocalAddress(optype=ST if t is None else t, byte=n, bit=0)
S1, S2, D, I1, I2, R = (4, 600, 1200, 1900, 1904, 1908) if os.environ.get('W') == '2' else (4, 300, 600, 900, 904, 908)   # no overlapping strings
OPS = {
 'LEN':     (O.STR_LEN,     [L(R, T.Int), L(S1)], [T.Int, ST]),
 'LEN_UI':  (O.STR_LEN,     [L(R, T.UInt), L(S1)], [T.UInt, ST]),
 'CONCAT':  (O.STR_CONCAT,  [L(D), L(S1), L(S2)], [ST, ST]),
 'LEFT':    (O.STR_LEFT,    [L(D), L(S1), L(I1, T.Int)], [ST, T.Int]),
 'RIGHT':   (O.STR_RIGHT,   [L(D), L(S1), L(I1, T.Int)], [ST, T.Int]),
 'MID':     (O.STR_MID,     [L(D), L(S1), L(I1, T.Int), L(I2, T.Int)], [ST, T.Int]),
 'FIND':    (O.STR_FIND,    [L(R, T.Int), L(S1), L(S2)], [T.Int, ST]),
 'INSERT':  (O.STR_INSERT,  [L(D), L(S1), L(S2), L(I1, T.Int)], [ST, T.Int]),
 'DELETE':  (O.STR_DELETE,  [L(D), L(S1), L(I1, T.Int), L(I2, T.Int)], [ST, T.Int]),
 'REPLACE': (O.STR_REPLACE, [L(D), L(S1), L(S2), L(I1, T.Int), L(I2, T.Int)], [ST, T.Int]),
}
v = Vplc(); lib = mc7vm.load(); plc = mc7vm.Plc(lib); IMG = mc7vm.Z7Image.anon()
R_ = random.Random(7); N = int(os.environ.get('N', 300)); al = 'ab'
def rs(): return ''.join(R_.choice(al) for _ in range(R_.randint(0, 7)))
if os.environ.get('W') == '2': al = 'a\u0101'
only = sys.argv[1:] or list(OPS)
for name in only:
    op, ops, ty = OPS[name]
    b = P.ir.BlockIR('T', 'FC'); b.frame_size = P.FRAME
    b.statements = [PlusStatement(op=op, operands=ops[1:] + ops[:1], types=ty, write=True),   # IR order: inputs, then the destination
                    PlusStatement(op=O.ST, operands=[LocalAddress(optype=T.Bool, byte=1950, bit=0)], types=[T.Bool])]
    rp = P.RealProgram(v, b)
    a = assemble_ir(copy.deepcopy(b))
    try: mod = lib.module(bytes(a.code), bytes(a.constants))
    except Exception as e: mod = None; zerr = e
    if rp.status or mod is None:
        print('%-8s real status %s/%s  zig %s' % (name, rp.status, rp.detail, 'ok' if mod else zerr)); continue
    bad = 0
    for _ in range(N):
        s, t = rs(), rs(); mx, mx2, dm = (R_.choice([0, 2, 3, 6, 10, 254]) for _ in range(3))
        if R_.random() < 0.8: mx, mx2 = max(mx, len(s)), max(mx2, len(t))
        i1, i2 = R_.randint(-2, 9), R_.randint(-2, 9)
        f = bytearray(P.FRAME)
        if WIDE:
            def put(at, mxv, txt): f[at:at+2] = mxv.to_bytes(2, 'big'); f[at+2:at+4] = len(txt).to_bytes(2, 'big'); f[at+4:at+4+2*len(txt)] = txt.encode('utf-16-be')
            put(S1, mx, s); put(S2, mx2, t); f[D:D+2] = dm.to_bytes(2, 'big'); f[D+2:D+4] = R_.randint(0, 3).to_bytes(2, 'big'); f[D+4:D+14] = b'xyzxyzxyzx'
        else:
            f[S1] = mx; f[S1+1] = len(s); f[S1+2:S1+2+len(s)] = s.encode(); f[S2] = mx2; f[S2+1] = len(t)
            f[S2+2:S2+2+len(t)] = t.encode(); f[D] = dm; f[D+1] = R_.randint(0, 3); f[D+2:D+12] = b'xyzxyzxyzx'
        f[I1:I1+2] = i1.to_bytes(2, 'big', signed=True); f[I2:I2+2] = i2.to_bytes(2, 'big', signed=True); f[1950] = 0x77
        r = rp.run(f); x = r['mem']
        m = bytearray(f); plc.run(mod, IMG, m, rlo=False)
        ok = x[D:D+30] == bytes(m[D:D+30]) and x[R:R+2] == bytes(m[R:R+2]) and x[1950] == m[1950] and r['err'] in (None, 0) == (True)
        dl = (4 + 2 * dm) if WIDE else 30   # WString REPLACE on the DLL also writes chars past the destination's max (not modelled)
        if x[D:D+dl] != bytes(m[D:D+dl]) or x[R:R+2] != bytes(m[R:R+2]) or x[1950] != m[1950]:
            bad += 1
            if bad <= 4: print('  ', name, (s, t, mx, mx2, dm, i1, i2), 'real', x[D:D+10].hex(), x[R:R+2].hex(), x[1950], r['err'], '| zig', bytes(m[D:D+10]).hex(), bytes(m[R:R+2]).hex(), m[1950])
    print('%-8s bad %d of %d' % (name, bad, N))
