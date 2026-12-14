# -*- coding: ascii -*-
"""Native-slot array indexing + loops from the DLL (same schema as slots_corpus): OFFSET_FOR_INDEX*, dynamic [@PB.4 + @SL] operands and
a small counting loop (JMP / LD_CMP / JMP{COND} / ADD{ENO}).  Usage: python3 gen_ctl_corpus.py OUT.jsonl"""
import sys, json, random, struct
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import dllc, gen_slots_corpus as G
from zymatik.mc7plus.asm import assemble_text, operand_type as OT
P = {
 'OFI_INIT': 'OFFSET_FOR_INDEX_INIT_2 @SL.Slot32.1 0 3 4 :Int @SL.Slot16.1',
 'OFI': 'OFFSET_FOR_INDEX_2 @SL.Slot32.0 0 3 16 :Int @SL.Slot16.0',
 'OFI_ADD': 'OFFSET_FOR_INDEX_2 @SL.Slot32.0 0 3 16 :Int @SL.Slot16.0\nADD :DInt @SL.Slot32.0 32 @SL.Slot32.0',
 'OFI_STORE': 'OFFSET_FOR_INDEX_2 @SL.Slot32.0 0 3 16 :Int @SL.Slot16.0\nADD :DInt @SL.Slot32.0 32 @SL.Slot32.0\nMOVE :Word [@PB.4 + @SL.Slot32.0] @SL.Slot16.3',
 'OFI_LOAD': 'OFFSET_FOR_INDEX_2 @SL.Slot32.0 0 3 16 :Int @SL.Slot16.0\nADD :DInt @SL.Slot32.0 32 @SL.Slot32.0\nADD :Int [@PB.4 + 336] [@PB.4 + 336] [@PB.4 + @SL.Slot32.0]',
 'ENO': 'ADD{ENO} :Int @SL.Slot16.0 @SL.Slot16.0 1\nNOT',
 'JC_PLAIN': 'ADD :Int @SL.Slot16.0 @SL.Slot16.0 1\nJMP{COND} 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 6',
 'JC_CMP': 'LD_CMP =LE :Int @SL.Slot16.0 @SL.Slot16.2\nJMP{COND} 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 6',
 'JC_ENO': 'ADD{ENO} :Int @SL.Slot16.0 @SL.Slot16.0 1\nJMP{COND} 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 6',
 'JB': 'JMP_BOOL [@PB.4 + @SL.Slot32.0] 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 6',
 'JBN': 'JMP_BOOL{NEGATED} [@PB.4 + @SL.Slot32.0] 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 6',
 'JB_RLO': 'ADD :Int @SL.Slot16.0 @SL.Slot16.0 1\nLD_CMP =GT :Int @SL.Slot16.0 @SL.Slot16.2\nJMP_BOOL [@PB.4 + 0] 5\nJMP{COND} 7\nMOVE :Word @SL.Slot16.3 1\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 7',
 'JCMP_LE': 'JMP_CMP =LE :Int @SL.Slot16.0 @SL.Slot16.2 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 6',
 'JCMP_GT': 'JMP_CMP =GT :Int @SL.Slot16.0 @SL.Slot16.2 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 6',
 'JCMP_RLO': 'LD_CMP =GT :Int @SL.Slot16.0 @SL.Slot16.2\nJMP_CMP =EQ :Int @SL.Slot16.0 @SL.Slot16.1 5\nJMP{COND} 7\nMOVE :Word @SL.Slot16.3 1\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 7',
 'JCMP_IN': 'JMP_CMP_IN :Int @SL.Slot16.0 @SL.Slot16.1 @SL.Slot16.2 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 6',
 'JCMP_INN': 'JMP_CMP_IN{NEGATED} :Int @SL.Slot16.0 @SL.Slot16.1 @SL.Slot16.2 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nLABEL 6',
 'JIN_OUT': 'JMP_IN @SL.Slot32.1 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nADD :Int @SL.Slot16.0 @SL.Slot16.0 1\nJMP_OUT @SL.Slot32.1\nLABEL 6\nMOVE :Word @SL.Slot16.2 3',
 'JIN_C': 'ADD :Int @SL.Slot16.0 @SL.Slot16.0 1\nLD_CMP =LE :Int @SL.Slot16.0 @SL.Slot16.2\nJMP_IN{COND} @SL.Slot32.1 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nMOVE :Word @SL.Slot16.3 2\nJMP_OUT @SL.Slot32.1\nLABEL 6',
 'JOUT_C': 'JMP_IN @SL.Slot32.1 5\nMOVE :Word @SL.Slot16.3 1\nJMP 6\nLABEL 5\nLD_CMP =GT :Int @SL.Slot16.0 @SL.Slot16.2\nJMP_OUT{COND} @SL.Slot32.1\nMOVE :Word @SL.Slot16.1 9\nLABEL 6',
 'LDOK': 'LD_OK :Real [@PB.4 + 0]\nMOVE :Word @SL.Slot16.3 1',
 'LDOK_L': 'LD_OK :LReal [@PB.4 + 0]\nMOVE :Word @SL.Slot16.3 1',
 'ENO_Real_ADD': 'ADD{ENO} :Real [@PB.4 + 0] [@PB.4 + 0] [@PB.4 + 64]\nNOT',
 'ENO_Real_SUB': 'SUB{ENO} :Real [@PB.4 + 0] [@PB.4 + 0] [@PB.4 + 64]\nNOT',
 'ENO_Real_MUL': 'MUL{ENO} :Real [@PB.4 + 0] [@PB.4 + 0] [@PB.4 + 64]\nNOT',
 'ENO_Real_DIV': 'DIV{ENO} :Real [@PB.4 + 0] [@PB.4 + 0] [@PB.4 + 64]\nNOT',
 'ENO_LReal_MUL': 'MUL{ENO} :LReal [@PB.4 + 0] [@PB.4 + 0] [@PB.4 + 64]\nNOT',
 'ENO_LReal_ADD': 'ADD{ENO} :LReal [@PB.4 + 0] [@PB.4 + 0] [@PB.4 + 64]\nNOT',
 'ENO_LReal_DIV': 'DIV{ENO} :LReal [@PB.4 + 0] [@PB.4 + 0] [@PB.4 + 64]\nNOT',
 'LOOP': 'MOVE :Word @SL.Slot16.0 0\nMOVE :Word @SL.Slot16.2 3\nJMP 9\nLABEL 9\nLD_CMP =LE :Int @SL.Slot16.0 @SL.Slot16.2\nJMP{COND} 11\nJMP 7\nLABEL 11\nADD :Int @SL.Slot16.3 @SL.Slot16.3 5\nADD{ENO} :Int @SL.Slot16.0 @SL.Slot16.0 1\nNOT\nJMP{COND} 7\nJMP 9\nLABEL 7',
}
def main(out):
    v = dllc.vplc(); f = open(out, 'w'); rng = random.Random(3)
    only = sys.argv[2:]
    for name, txt in P.items():
        if only and not any(name.startswith(o) for o in only): continue
        a = assemble_text('NOP\nLABEL 1\n' + txt + '\nRET TRUE', OT.Block_FB)
        code, cst = bytes(a.code), bytes(a.constants)
        for suf, patch in (('', False), ('_g', True)):
            c2code = bytearray(code)
            if patch:
                for j in range(len(c2code) - 1):
                    if c2code[j] in (0xe0, 0xf8) and c2code[j + 1] == 0x21: c2code[j + 1] = 0x23
            c2code = bytes(c2code)
            c = dllc.compile_bin(c2code, cst)
            rec = {'prog': name + suf + '@', 'code': c2code.hex(), 'const': cst.hex(), 'status': c['status'], 'detail': c['detail']}
            if c['status'] != 0 or len(c['stream']) <= 3:
                print('rejected', name, c['status'])
                if any(w > 0x40000000 for w in c['stream']):
                    import gc; del v; v = dllc.vplc(fresh=True)
                continue
            rec.update({'stream': c['stream'], 'blobs': c['blobs'], 'first': c['state'][7], 'blob_base': c['state'][8]})
            had_jump = any(w > 0x40000000 for w in c['stream'])
            # run the vectors on the stream of the FIRST compile: a second compile on the same Vplc resolves absolute jump targets wrongly
            rec['vec'] = G.run_vectors(v, c['state'][7], c2code, rng, name, n=10 if not name.startswith('LDOK') else 10)
            f.write(json.dumps(rec) + '\n'); print('ok', name + suf, len(c['stream']))
            if had_jump:
                import gc; del v; v = dllc.vplc(fresh=True)
main(sys.argv[1])
