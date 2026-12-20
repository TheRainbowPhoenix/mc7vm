# -*- coding: ascii -*-
"""Block-call sequences (CALL_INDEX / ADDOFF_GRANT @PC / CALL_EXECUTE / CALL_FRAME_CLEAR / NADDR_INDEX_GRANT, @SC/@PC operands) compiled by the REAL x86
compiler WITH a callee table (dllc.link_table: the compile resolves every CALL_INDEX hash against it; the table kind -- 2 = FC-like, 3.. = FB-like -- is
found by trial).  Compile-level corpus only (the callee objects / executive block table of the runtime are not in the oracle).
Usage: python3 gen_calls_corpus.py BINS2_GLOB OUT.jsonl"""
import sys, glob, json, itertools
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import dllc
from zymatik.mc7plus.asm import disassemble_code

def hashes(code):
    st = disassemble_code(code, b'')
    d = {}
    for s in st:
        if s.operation == 269:
            i = int(str(s.operands[0]).split('(')[2].split(',')[0]); h = int(str(s.operands[1]).split('(')[2].split(',')[0])
            if d.setdefault(i, h) != h: raise ValueError('index reused')
    return [d[i] for i in range(max(d) + 1)] if d and sorted(d) == list(range(max(d) + 1)) else None

def main(pat, out):
    f = open(out, 'w')
    for p in sorted(glob.glob(pat)):
        code = open(p, 'rb').read()
        try: hs = hashes(code)
        except Exception: continue
        if not hs: continue
        name = p.rsplit('/', 1)[-1].split('.', 1)[1].rsplit('@', 1)[0]
        done = False
        for kinds in itertools.product((2, 3), repeat=len(hs)):
            t = dllc.link_table([(k, i + 1, h) for i, (k, h) in enumerate(zip(kinds, hs))])
            c = dllc.compile_bin(code, b'', table=t)
            if c['status'] == 0 and len(c['stream']) > 3:
                dllc.vplc(fresh=True); c = dllc.compile_bin(code, b'', table=t)   # a clean compiler state resolves absolute jump targets
                rec = {'prog': name, 'code': code.hex(), 'const': '', 'status': 0, 'detail': 0, 'stream': c['stream'], 'blobs': c['blobs'],
                       'first': c['state'][7], 'blob_base': c['state'][8], 'kinds': list(kinds)}
                f.write(json.dumps(rec) + '\n'); print('ok', name, kinds, len(c['stream']), len(c['blobs']), flush=True); done = True; break
        if not done: print('no table kind works', name, flush=True)

HS = (0x11111111, 0x22222222, 0x33333333, 0x44444444)
KINDS = (2, 3, 4, 5)
IDS = (5, 0x1234, 7, 0x8001)
def ci(i): return 'CALL_INDEX %d DW#16#%08X\n' % (i, HS[i])
TAIL = 'CALL_EXECUTE\nCALL_FRAME_CLEAR\n'
SYN = {
 'syn_plain': ci(0) + TAIL,
 'syn_idx1': ci(1) + TAIL, 'syn_idx2': ci(2) + TAIL, 'syn_idx3': ci(3) + TAIL,
 'syn_sc16': ci(0) + 'MOVE :Word @SC.Slot16.3 4\nMOVE :Word @SL.Slot16.0 @SC.Slot16.1\n' + TAIL,
 'syn_sc8': ci(1) + 'MOVE :Byte @SC.Slot8.3 4\nMOVE :Byte @SC.Slot8.0 @SL.Slot8.0\n' + TAIL,
 'syn_sc32': ci(2) + 'MOVE :DWord @SC.Slot32.3 4\nMOVE :DWord @SC.Slot32.0 @SL.Slot32.0\n' + TAIL,
 'syn_sc64': ci(3) + 'MOVE :LWord @SC.Slot64.3 4\nMOVE :LWord @SC.Slot64.0 @SL.Slot64.0\n' + TAIL,
 'syn_after_ce': ci(0) + 'MOVE :Word @SC.Slot16.1 9\nCALL_EXECUTE\nMOVE :Word @SL.Slot16.0 @SC.Slot16.3\nMOVE :Word @SL.Slot16.1 @SC.Slot16.2\nCALL_FRAME_CLEAR\n',
 'syn_pc': ci(0) + 'ADDOFF_GRANT @PC.4 @PB.4 64 16\n' + TAIL,
 'syn_pc9': ci(1) + 'ADDOFF_GRANT @PC.9 @PB.4 @SL.Slot32.0 @SL.Slot32.1\n' + TAIL,
 'syn_pc_use': ci(0) + 'ADDOFF_GRANT @PC.4 @PB.4 64 16\nMOVE :Word [@PC.4 + 0] 7\n' + TAIL,
 'syn_pc_src': ci(0) + 'ADDOFF_GRANT @PL.4 @PC.4 64 16\n' + TAIL,
 'syn_two': ci(0) + 'MOVE :Word @SC.Slot16.1 1\n' + TAIL + ci(1) + 'MOVE :Word @SC.Slot16.1 2\n' + TAIL,
 'syn_no_cfc': ci(0) + 'CALL_EXECUTE\nMOVE :Word @SL.Slot16.0 1\n',
 'syn_only_ci': ci(0) + 'MOVE :Word @SL.Slot16.0 1\n',
 'syn_bad_ci_ci': ci(0) + ci(1) + TAIL,
 'syn_bad_ce': 'CALL_EXECUTE\n', 'syn_bad_cfc': 'CALL_FRAME_CLEAR\n', 'syn_bad_ci_cfc': ci(0) + 'CALL_FRAME_CLEAR\n',
 'syn_bad_ce_ce': ci(0) + 'CALL_EXECUTE\nCALL_EXECUTE\nCALL_FRAME_CLEAR\n',
 'syn_bad_jmp': ci(0) + 'JMP 7\nLABEL 7\n' + TAIL,
 'syn_sc_outside': 'MOVE :Word @SC.Slot16.3 4\n',
 'syn_pc_outside': 'ADDOFF_GRANT @PC.4 @PB.4 64 16\n',
 'syn_sc_after_cfc': ci(0) + TAIL + 'MOVE :Word @SC.Slot16.3 4\n',
 'syn_badidx': 'CALL_INDEX 7 DW#16#11111111\n' + TAIL,
 'syn_badhash': 'CALL_INDEX 0 DW#16#11111112\n' + TAIL,
 'syn_nig': ci(0) + 'NADDR_INDEX_GRANT{COND} 32 14 DW#16#11111111 @PC.4 B#16#8B DW#16#0\n' + TAIL,
}
def synthetic(f):
    from zymatik.mc7plus.asm import assemble_text, operand_type as OT
    t = dllc.link_table([(k, i, h) for k, i, h in zip(KINDS, IDS, HS)])
    for name, txt in SYN.items():
        a = assemble_text('NOP\nLABEL 1\n' + txt + 'RET TRUE', OT.Block_FB)
        code, cst = bytes(a.code), bytes(a.constants)
        dllc.vplc(fresh=True)
        c = dllc.compile_bin(code, cst, table=t)
        rec = {'prog': name, 'code': code.hex(), 'const': cst.hex(), 'status': c['status'], 'detail': c['detail'],
               'table': [[k, i, h] for k, i, h in zip(KINDS, IDS, HS)]}
        if c['status'] == 0: rec.update({'stream': c['stream'], 'blobs': c['blobs'], 'first': c['state'][7], 'blob_base': c['state'][8]})
        f.write(json.dumps(rec) + '\n'); print('syn', name, c['status'], len(c['stream']), flush=True)

if sys.argv[1] == '--syn':
    synthetic(open(sys.argv[2], 'w'))
else:
    main(sys.argv[1], sys.argv[2])
