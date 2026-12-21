# -*- coding: ascii -*-
"""Scan: for each accepted (operator, <=3 type groups) replace every non-empty SUBSET of read operands by immediates; records the DLL status/detail (see README: immediate rule)."""
import os, sys, json, itertools, collections
ZYM=os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM); sys.path.insert(0, ZYM+'/tools/x86_oracle'); sys.path.insert(0,'/home/claude/zig/mc7vm/tools')
from diff_ops import *
from zymatik.mc7plus.ir import Constant
from x86exec import Vplc
v=Vplc()
res=collections.defaultdict(lambda: collections.Counter())
names=[n for n in E if reach(n,'x86')=='all' and n not in SKIP_NAMES and not n.startswith('JMP') and not n.startswith('LABEL') and not n.startswith('F_')]
rows=[]
for n in names:
    p=params_of(n)
    if p is None: continue
    idents,ng,cond=p
    ng=max(ng,1+max([ty[1] for _,ty in idents if ty[0]=='g'] or [0]))
    pool=TYPES if ng==1 else [T.Byte,T.Word,T.DWord,T.Int,T.UInt,T.DInt,T.UDInt,T.Real]
    modes=[q[4] if len(q)>4 else '' for q in E[n]['params'] if q[0]=='ident']
    for tg in itertools.product(pool,repeat=ng):
        # baseline: all local accepted?
        blk,ot=build(n,tg,idents,cond)
        try: code=bytes(assemble_ir(blk).code)
        except Exception: continue
        v.setup_frame(b'\0'*0x100); c0=v.compile(code,hdr=v.default_header(0x100))
        if c0['status']!=0: continue
        seen_tg = res[n]['_tg']
        if seen_tg >= 3: continue
        res[n]['_tg'] += 1
        reads = [i for i, (d, ty) in enumerate(idents) if d != 'w']
        for r in range(1, len(reads) + 1):
          for sub in itertools.combinations(reads, r):
            ops = [LocalAddress(optype=(tg[tt[1]] if tt[0]=='g' else tt[1]), byte=8*(j+1), bit=0) for j,(dd,tt) in enumerate(idents)]
            for i in sub:
                ty = idents[i][1]; t = tg[ty[1]] if ty[0]=='g' else ty[1]
                val = 1 if t==T.Bool else (2.5 if t in (T.Real,T.LReal) else 3)
                ops[i] = Constant(optype=t, value=val, text=str(val))
            st=PlusStatement(op=getattr(OP,n),operands=ops,types=list(tg))
            if cond: st.statement_condition=Condition.EQ
            b=ir.BlockIR('T','FC'); b.frame_size=0x100; b.statements.append(st)
            try: a=assemble_ir(b); cc=bytes(a.code); cs=bytes(a.constants)
            except Exception: continue
            v.setup_frame(b'\0'*0x100); c=v.compile(cc,aux=cs,hdr=v.default_header(0x100))
            rows.append((n,list(sub),len(idents),[T.name(x) for x in tg],''.join(d for d,_ in idents),c['status'],c['detail']))
json.dump(rows,open(sys.argv[1] if len(sys.argv)>1 else '/tmp/constsubsets.json','w'))
print(len(rows))
