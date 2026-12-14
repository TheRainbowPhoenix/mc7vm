# -*- coding: ascii -*-
"""Block-call RUN-TIME scenarios (caller + callee blocks) for tests/exec_test / calls_test.  The expected results are computed here by an
independent model of the program (NOT by the DLL: the oracle cannot run CALL_EXECUTE).  Every block is also compiled by the REAL x86 compiler
(callee table passed) to assert that the DLL accepts it -- so the compile side is DLL-verified, the call semantics are a model.
Usage: python3 gen_calls_run.py OUT.jsonl"""
import sys, json, random, struct
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import dllc
from zymatik.mc7plus.asm import assemble_text, operand_type as OT

HA, HB, HC = 0x0A0A0A01, 0x0B0B0B02, 0x0C0C0C03
TABLE = [(2, 1, HA), (3, 2, HB), (2, 3, HC)]
def ci(i, h): return 'CALL_INDEX %d DW#16#%08X\n' % (i, h)

def asm(txt, ret=False):
    a = assemble_text('NOP\nLABEL 1\n' + txt + ('RET TRUE' if ret else ''), OT.Block_FB)
    return bytes(a.code), bytes(a.constants)

def check_dll(code, cst):
    dllc.vplc(fresh=True)
    c = dllc.compile_bin(code, cst, table=dllc.link_table(TABLE))
    assert c['status'] == 0 and c['stream'] and c['stream'][-1] >> 24 == 3, (c['status'], len(c['stream']))

def i16(v): return struct.pack('>h', v)
def put(w, off, b): w[off:off + len(b)] = b

SCEN = []
def scenario(name, callees, caller, model, nvec=6):
    """callees: [(kind, hash, asm)] by table index; caller: asm; model(win, rlo) -> (win_out, rlo_out)"""
    cl = []
    for kind, h, txt in callees:
        code, cst = asm(txt); check_dll(code, cst); cl.append({'kind': kind, 'hash': h, 'code': code.hex(), 'const': cst.hex()})
    code, cst = asm(caller); check_dll(code, cst)
    rng = random.Random(len(SCEN) + 1); vec = []
    for i in range(nvec):
        win = bytearray(rng.getrandbits(8) for _ in range(256))
        for k in range(0, 64, 2): put(win, k, i16(rng.randrange(-150, 150)))
        rlo = i & 1
        wo, ro = model(bytearray(win), rlo)
        vec.append({'win': bytes(win).hex(), 'rlo': rlo, 'out': bytes(wo).hex(), 'rlo_out': int(ro)})
    SCEN.append({'table': [list(t) for t in TABLE], 'name': name, 'callees': cl, 'code': code.hex(), 'const': cst.hex(), 'vec': vec})

def rd(w, o): return struct.unpack_from('>h', w, o)[0]

# 1. FC-like callee: sum of two @SC parameters, result via @SC.0, plus a write through the granted @PC.4 window
ADD = 'ADD :Int @SB.Slot16.0 @SB.Slot16.1 @SB.Slot16.2\nMOVE :Word [@PB.4 + 0] @SB.Slot16.0\n'
CALL1 = (ci(0, HA) + 'MOVE :Word @SC.Slot16.1 [@PB.4 + 0]\nMOVE :Word @SC.Slot16.2 [@PB.4 + 16]\nADDOFF_GRANT @PC.4 @PB.4 128 16\nCALL_EXECUTE\n'
         'MOVE :Word [@PB.4 + 32] @SC.Slot16.0\nCALL_FRAME_CLEAR\nMOVE :Word [@PB.4 + 48] 4660\n')
def model1(w, rlo):
    a = rd(w, 0); b = rd(w, 2)          # params are read from window bytes 0 and 2? -> see CALL1 offsets (bits): [@PB.4+0] = byte 0, [@PB.4+16] = byte 2
    s = a + b
    put(w, 16, i16(s))                   # callee: [@PB.4 + 0] of the granted window (window byte 16)
    put(w, 4, i16(s))                    # caller: [@PB.4 + 32] bits = byte 4
    put(w, 6, i16(4660))                 # caller: [@PB.4 + 48] bits = byte 6
    return w, rlo
scenario('call_add', [(2, HA, ADD)], CALL1, model1)

# 2. FB-like callee (template 1134) multiplies, returns the comparison in RLO
MUL = ('MUL :Int @SB.Slot16.0 @SB.Slot16.1 @SB.Slot16.2\nLD_CMP =GT :Int @SB.Slot16.1 @SB.Slot16.2\n')
CALL2 = (ci(1, HB) + 'MOVE :Word @SC.Slot16.1 [@PB.4 + 0]\nMOVE :Word @SC.Slot16.2 [@PB.4 + 16]\nCALL_EXECUTE\n'
         'MOVE :Word [@PB.4 + 64] @SC.Slot16.0\nCALL_FRAME_CLEAR\n')
def model2(w, rlo):
    a, b = rd(w, 0), rd(w, 2)
    put(w, 8, i16(a * b)); return w, a > b
scenario('call_fb_rlo', [(2, HA, ADD), (3, HB, MUL)], CALL2, model2)

# 3. nested call: callee A (index 0) calls callee B (index 1) and returns B's result + 1
A_NEST = (ci(1, HB) + 'MOVE :Word @SC.Slot16.1 @SB.Slot16.1\nMOVE :Word @SC.Slot16.2 @SB.Slot16.2\nCALL_EXECUTE\nMOVE :Word @SB.Slot16.3 @SC.Slot16.0\nCALL_FRAME_CLEAR\n'
          'ADD :Int @SB.Slot16.0 @SB.Slot16.3 1\n')
CALL3 = (ci(0, HA) + 'MOVE :Word @SC.Slot16.1 [@PB.4 + 0]\nMOVE :Word @SC.Slot16.2 [@PB.4 + 16]\nCALL_EXECUTE\n'
         'MOVE :Word [@PB.4 + 64] @SC.Slot16.0\nCALL_FRAME_CLEAR\n')
def model3(w, rlo):
    a, b = rd(w, 0), rd(w, 2)
    put(w, 8, i16(a * b + 1)); return w, a > b   # B's RLO (LD_CMP) flows up through A's CALL_EXECUTE and A's own return
scenario('call_nested', [(2, HA, A_NEST), (3, HB, MUL)], CALL3, model3)

# 4. two sequential calls reuse one frame; the second must not see the first's @SC contents (cleared by CALL_FRAME_CLEAR / CALL_INDEX)
CALL4 = (ci(0, HA) + 'MOVE :Word @SC.Slot16.1 [@PB.4 + 0]\nMOVE :Word @SC.Slot16.2 [@PB.4 + 16]\nCALL_EXECUTE\nMOVE :Word [@PB.4 + 32] @SC.Slot16.0\nCALL_FRAME_CLEAR\n'
         + ci(0, HA) + 'MOVE :Word @SC.Slot16.1 [@PB.4 + 32]\nCALL_EXECUTE\nMOVE :Word [@PB.4 + 48] @SC.Slot16.0\nCALL_FRAME_CLEAR\n')
ADD0 = 'ADD :Int @SB.Slot16.0 @SB.Slot16.1 @SB.Slot16.2\n'
def model4(w, rlo):
    a, b = rd(w, 0), rd(w, 2); s = a + b
    put(w, 4, i16(s)); put(w, 6, i16(s)); return w, rlo   # second call: param 2 was cleared -> s + 0
scenario('call_frame_cleared', [(2, HA, ADD0)], CALL4, model4)

# 5. callee index unknown to the host table at run time -> the block is aborted before the marker
CALL5 = (ci(2, HC) + 'CALL_EXECUTE\nCALL_FRAME_CLEAR\n') + 'MOVE :Word [@PB.4 + 96] 4660\n'
def model5(w, rlo): return w, rlo
scenario('call_unresolved', [(2, HA, ADD0)], CALL5, model5)

json.dump  # noqa
with open(sys.argv[1], 'w') as f:
    for s in SCEN: f.write(json.dumps(s) + '\n')
print(len(SCEN), 'scenarios')
