"""{LD,A,O,X}{N}_OK on Real / LReal: real vPLC 1200 DLL (unicorn) vs mc7vm.  Run from zymatik tools/x86_oracle with ZYM_VPLC_DLL_BIN set."""
import sys, os, random, struct, math
sys.path.insert(0, '/home/claude/zym/zymatik-master/tools/x86_oracle'); sys.path.insert(0, os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))); sys.path.insert(0, '/home/claude/zig/mc7vm/python')
import prog_diff as P, copy, mc7vm
from zymatik.mc7plus.ir import *
from zymatik.mc7plus.asm import assemble_ir
from x86exec import Vplc
O = PlusOperator; T = OperandType
v = Vplc(); lib = mc7vm.load(); plc = mc7vm.Plc(lib); IMG = mc7vm.Z7Image.anon()
vals = [1e-310, 0.0, -0.0, 1.5, float('inf'), float('-inf'), float('nan'), 1e-40, 3e38]
for name in ['LD_OK','LDN_OK','A_OK','AN_OK','O_OK','ON_OK','X_OK','XN_OK']:
  for t, fmt in ((T.Real, '>f'), (T.LReal, '>d')):
    b = P.ir.BlockIR('T', 'FC'); b.frame_size = P.FRAME
    b.statements = [PlusStatement(op=getattr(O, name), operands=[LocalAddress(optype=t, byte=8, bit=0)], types=[t]),
                    PlusStatement(op=O.ST, operands=[LocalAddress(optype=T.Bool, byte=950, bit=0)], types=[T.Bool])]
    rp = P.RealProgram(v, b); a = assemble_ir(copy.deepcopy(b)); mod = lib.module(bytes(a.code), bytes(a.constants))
    bad = 0
    for x in vals:
      for rlo in (0, 1):
        f = bytearray(P.FRAME); f[8:8+struct.calcsize(fmt)] = struct.pack(fmt, x); f[950] = 0x76
        v.setup_frame(bytes(f), size=P.FRAME); r = v.run_records(rp.first, rlo=rlo, maxins=400000); xr = bytes(v.mu.mem_read(v.frame, P.FRAME))
        m = bytearray(f); plc.run(mod, IMG, m, rlo=bool(rlo))
        if xr[950] != m[950]: bad += 1; print('  ', name, t, x, rlo, xr[950], m[950])
    print(name, t, 'status', rp.status, 'bad', bad)
