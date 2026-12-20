# -*- coding: ascii -*-
"""Compile corpus (real x86 DLL, tools/dllc.py) for the struct ops and the NADDR base set: blobs and streams the mc7vm compiler must
reproduce byte for byte (tests/compile_test.zig "structs").   Usage: python3 gen_struct_corpus.py OUT.jsonl"""
import sys, json
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import dllc
P = []
OPS = [('LB10', 'LB40'), ('MB10', 'IB40'), ('[@PL.1 + 0]', '[@PL.0 + 0]'), ('[@PL.1 + 16]', '%LB40'), ('LB10', '[@PL.0 + 96]')]
for mid in ('DW#16#02000004', 'DW#16#91000001', 'DW#16#99000001', 'DW#16#92010003'):
    for d, s in OPS:
        d = d if d.startswith('[') else '%' + d
        s = s if s.startswith('[') or s.startswith('%') else '%' + s
        P.append('MOVE_STRUCT %s %s %s' % (mid, d, s))
        P.append('RESET_STRUCT %s %s' % (mid, d))
        for op in ('LD', 'A', 'O', 'X'):
            for c in ('=EQ', '=NE'):
                P.append('%s_CMP_STRUCT %s %s %s %s' % (op, c, mid, d, s))
P += ['NADDR @PL.0 W#16#0 B#16#86 DW#16#200', 'NADDR @PL.1 W#16#5 B#16#84 DW#16#208', 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200',
      'NADDR_GRANT{WRITE} 12 @PL.1 W#16#3 B#16#84 DW#16#B00', 'NADDR_GRANT_LEN 4 @PL.0', 'MOVE_NADDR @PL.1 @PL.0', 'MOVE_NADDR_GRANT 4 @PL.1 @PL.0',
      'NADDR_NIL @PL.0', 'IS_NIL @PL.1', 'IS_GRANTED @PL.0', 'NADDR_OFFSET @PL.0 DW#16#18', 'NADDR_DB @PL.0 W#16#7', 'MOVE_NADDR_3 %LW10 %LB12 %LD14 @PL.0']
with open(sys.argv[1], 'w') as f:
    for i, t in enumerate(P):
        dllc.vplc(fresh=True)
        r = dllc.compile_text(t + '\n', dllc.OT.Block_FC)
        rec = {'prog': 's%03d %s' % (i, t), 'code': r['code'], 'const': '', 'status': r['status'], 'detail': r['detail'], 'stream': r['stream'],
               'blobs': r['blobs'], 'first': r['state'][7], 'blob_base': r['state'][8]}
        f.write(json.dumps(rec) + '\n')
print(len(P), 'programs')
