"""build devices/omsp_class_dictionary.json: the object model (rid 10000) a client SDK needs to decode PLC objects.

  ASOM_IDS=<OMSp_ASOM/.../IDs> AX_COMMONS=<AX.Simatic.OMS.Commons sources> python3 gen.py DEVICE.json OUT.json [store.oms ...]

sdk_tree.txt: `omscli "tree 201"`, the SDK's own metamodel."""
import sys,json,re,os,collections
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path[:0]=[HERE,os.path.join(HERE,'..')]
NS=0x804240   # PAOM version zOMSp reports in ServerVersion (317)
import zdevice as Z
from asom import load
C=load()
core={}
for l in open(os.path.join(HERE,'sdk_tree.txt')):
    m=re.match(r"TREE +(\d+) cls=(\d+) par=(\d*)",l)
    if m: core[int(m[1])]=(int(m[2]),int(m[3] or 0))
en={}
for f in ('ClassType','AttributeId','HardwareAttributeIds'):
    for n,v in re.findall(r'(\w+) = (\d+)U?',open(os.path.join(os.environ['AX_COMMONS'],f+'.cs')).read()): en.setdefault((f=='ClassType',int(v)),n)
VT=dict(zip('Bool USInt UInt UDInt ULInt SInt Int DInt LInt Byte Word DWord LWord Real LReal Timestamp Timespan RID AID Blob WString Variant Struct'.split(),range(545,568)))
VT['S7String']=565
# ---- evidence: device tree + object stores
objs=[]; dev=json.load(open(sys.argv[1])); par={}
# memory figures SwLoader prints at the end of a load; a capture seldom has them.  Sizes: 6ES7 517-3HP00 data sheet order of magnitude [I]
MEM={0x32:[(4570,2),(4554,2<<20),(4555,8<<20),(4556,0),(4557,0),(2416,700<<10),(2417,0)],0x33:[(2116,24<<20),(2117,0)]}
if not any(o['rid']==0x33 for o in dev['objects']): dev['objects'].append({'hidden':[],'order':'','rid':0x33,'parent':0x30 if any(o['rid']==0x30 for o in dev['objects']) else 0,'class':2121,'flags':0x30,'aid':2393,'index':0,'attrs':[[233,{'t':'WString','v':'Card reader/writer_1'}]],'links':[],'raw':[]})
for o in dev['objects']:
    for a,v in MEM.get(o['rid'],[]):
        if a not in [x[0] for x in o['attrs']]: o['attrs'].append([a,{'t':'DInt' if a==4570 else 'UDInt','v':v}])
native={int(v):n for n,v in re.findall(r'the(\w+)_Rid = (\d+)',open(os.path.join(os.environ['ASOM_IDS'],'NativeObjects.cs')).read())}
names={v['name'].lower():k for k,v in C.items()}
for o in dev['objects']:
    if not o['class'] and o['rid']:
        o['class']=names.get(re.sub(r'\d+$','',native.get(o['rid'],'')).lower(),0)
        print('class 0 object',hex(o['rid']),'parent',hex(o['parent']),native.get(o['rid']),'->',o['class'],[a[0] for a in o['attrs']],file=sys.stderr)
for o in dev['objects']: objs.append((o,None))
rc={o['rid']:o['class'] for o in dev['objects']}
pairs=collections.Counter()
for o in dev['objects']:
    if o['parent'] in rc and o['class'] and rc[o['parent']] and o['parent']!=o['rid']: pairs[rc[o['parent']],o['class'],o['aid']]+=1
for f in sys.argv[3:]:
    for rid,fl,raw in Z.store_objects(open(f,'rb').read()):
        try: js=Z.json_object(Z.store_to_wire(raw,511 if (rid>>24)<0x80 or 0x90<=(rid>>24)<0xa0 else None),0)
        except Exception as e: continue
        loc={x['rid']:x['class'] for x in js}
        for x in js:
            objs.append((x,f))
            if x['parent'] in loc: pairs[loc[x['parent']],x['class'],x['aid']]+=1
types=collections.defaultdict(collections.Counter); users=collections.defaultdict(set); structs=collections.defaultdict(dict); sid={}; alen={}; lens=collections.defaultdict(set)
def kind(v):
    t=v.get('t'); a=v.get('a',0) or (64 if 'sparse' in v else 0)
    return t,a
def see(a,v):
    t,ar=kind(v); 
    if t=='Null' or t is None: return
    types[a][t,ar]+=1
    if ar==16: alen[a]=max(alen.get(a,0),len(v['v']))
    if ar==16: lens[a].add(len(v['v']))
    if t=='Struct' and 'm' in v:
        sid[a]=v['id']
        for m in v['m']: structs[v['id']].setdefault(m[0],None); see(m[0],m[1])
    if t=='Struct' and isinstance(v.get('v'),list):
        for e in v['v']:
            if isinstance(e,dict) and 'm' in e:
                sid[a]=e.get('id') or v.get('id')
                for m in e['m']: structs[sid[a]].setdefault(m[0],None); see(m[0],m[1])
links=collections.defaultdict(set)
for o,_ in objs:
    if not o['class']: continue
    for a,v in o['attrs']: users[a].add(o['class']); see(a,v)
    for a,t in o['links']: links[a].add(o['class'])
# ---- classes ASOM lacks: base = the known class whose attributes fit best
def chain(c):
    while c in C: yield c; c=C[c]['base']
def attrs_of(c): return {a for k in chain(c) for a in C[k]['attrs']}
used=collections.defaultdict(set)
for a,cs in users.items():
    for c in cs: used[c].add(a)
seen={o['class'] for o,_ in objs}|{c for (is_c,c) in en if is_c}
HAND={2156:2394,8129:2394,8240:2394,8407:2193,8079:2452,4717:2480,4710:2480,4713:2457,4673:2457,8390:2457,8391:2457,4621:2480,4585:2457,4672:2480,3942:2480,
 2378:2452,7825:2630,3932:2547,4273:2630,7854:2457,8040:2480,8135:2457,4622:2457,4272:2574,4600:2574,8337:2574,4637:2610,4639:2610,8399:2610,8440:2610}
isstruct={c for c in C if C[c]['name'].startswith('AS_')}
for c in sorted(seen-set(C)-set(core)):
    if c<1900: continue
    best=HAND[c] if c in HAND else max((k for k in C if k not in isstruct and 2457 in set(chain(k))|{2457}),key=lambda k:(len(attrs_of(k)&used[c])*3-len(attrs_of(k)-used[c]),-k)) if (HAND.get(c) or used[c]) else 2452
    C[c]={'name':en.get((True,c),'Class%d'%c),'base':best,'attrs':{},'rel':{},'syn':1}
    print('class',c,C[c]['name'],'base',C[best]['name'],file=sys.stderr)
# undeclared attributes: hang them on the deepest common ancestor of their users
decl={a:c for c in C for a in C[c]['attrs']}
clash=[]
def lca(cs):
    cs=list(cs); L=[list(chain(c))[::-1] for c in cs]
    r=0
    for x in zip(*L):
        if len(set(x))==1: r=x[0]
        else: break
    return r
for a,cs in sorted(users.items()):
    if a in core: continue
    cs={c for c in cs if c in C}
    if not cs: continue
    t=decl.get(a)
    if t and all(t in chain(c) for c in cs): continue
    n=lca(cs|({t} if t else set()))
    if not n: clash.append((a,sorted(cs))); continue
    name=C[t]['attrs'].pop(a) if t else en.get((False,a),'Attr%d'%a)
    C[n]['attrs'][a]=name; decl[a]=n
print('clash',clash,file=sys.stderr)
for s in structs:
    if s in core or s is None: continue
    C.setdefault(s,{'name':'Struct%d'%s,'base':0,'attrs':{},'rel':{}}); isstruct.add(s)
    for m in structs[s]: 
        if m not in decl: C[s]['attrs'][m]=en.get((False,m),'Member%d'%m); decl[m]=s
# what SwLoader itself creates and sets [D: AX.Simatic.SwLoader / OmsObjectBuilder]
EXTRA=[(8427,8426,'ASMData','Blob',0),(8432,8431,'DataMap','Blob',0),(8423,8422,'ServerInterfaceEnabled','Bool',0),(8429,8428,'EsDataCreationTimestamp','Timestamp',0),
 (8425,2452,'Thumbprint','USInt',16),(7568,2610,'DataCycleFactor','UInt',0),(7569,2610,'TCA_Start','UDInt',0),(7570,2610,'TCA_Valid','UDInt',0),(7740,2610,'IOsystemNumber','UInt',0),
 (2016,2024,'CycleTimeConfig','Timespan',0),(2017,2024,'PhaseShiftConfig','Timespan',0),(2094,None,'TOD_Weekday','DInt',0)]
alen[8425]=32
for a,c,n,t,ar in EXTRA:
    types[a][t,ar]+=1
    if a not in decl and c: C[c]['attrs'][a]=n; decl[a]=c
XREL=[(2478,8459),(2520,8459),(8459,8421),(8421,8422),(8422,8426),(8422,8431),(8422,8428),(2520,8135),(2520,8040),(2574,7854),(2483,2037),(2520,2630),(2478,4672)]
# ---- emit
out=[]; taken=set(core)
def S(x): return {'t':'WString','v':x}
def D(x): return {'t':'DWord','v':x}
def U(x): return {'t':'UDInt','v':x}
def R(x): return {'t':'RID','v':x}
def A(x): return {'t':'AID','v':x}
def ob(rid,parent,cls,attrs):
    assert rid not in taken,(rid,cls); taken.add(rid)
    out.append({'seq':len(out)+1,'hidden':[],'order':'','rid':rid,'parent':parent,'class':cls,'flags':0,'aid':0,'index':0,'attrs':[[k,v] for k,v in attrs],'links':[],'raw':[]})
MODEL,PKG=10000,10100
ob(MODEL,226,216,[(233,S('ASOM')),(516,S('12.3.2')),(605,U(NS))])
ob(PKG,MODEL,215,[(233,S('ASOM'))])
def attribute(a,parent,name):
    if a in taken: return
    (t,ar),_=(types[a].most_common(1) or [(('Variant',0),0)])[0]
    if t not in VT: t='Variant'
    base=[(233,S(name)),(393,A(a)),(392,D(0x4002063))]
    if t=='Struct' and not sid.get(a): t='Variant'
    if ar:
        ob(a,parent,{16:571,32:572,64:573}.get(ar,572),base+[(240,U(alen[a] if ar==16 else 65535)),(242,{'t':'DInt','v':0})])
        el=[(233,S(name)),(392,D(0x4002063))]
        if t=='Struct': el.append((397,R(sid[a])))
        ob(20000+a,a,VT[t],el)
    else: ob(a,parent,VT[t],base+([(397,R(sid[a]))] if t=='Struct' else []))
order=[]; done=set()
def visit(c):
    if c in done or c not in C: return
    done.add(c); visit(C[c]['base']); order.append(c)
for c in sorted(C,key=lambda c:(c not in isstruct,c)): visit(c)
comp=set(); byname={v['name'].lower():k for k,v in C.items()}
def covered(p,c): return any((x,y) in comp for x in chain(p) for y in chain(c))
rel=collections.defaultdict(list)   # class -> [(aid, target, name)]
usedrel=set()
for c in C:
    for a,n in C[c]['rel'].items():
        if a in usedrel: continue
        t=byname.get(re.sub(r'^its','',n).lower())
        if not t or t in isstruct: continue
        # containment is what the PLC data shows; everything else is an association
        if any(c in chain(p) and t in chain(k) for p,k,_ in pairs): rel[c].append((a,t,n)); comp.add((c,t)); usedrel.add(a)
nxt=11000
for (p,k,a) in sorted(set(pairs)|{(p,k,0) for p,k in XREL}):
    if p not in C: continue
    if k not in C:          # a class the SDK has itself (606 text library)
        if k in core and k>600 and p not in core: rel[p].append((nxt,k,'comp %s %d'%(C[p]['name'],k))); nxt+=1
        continue
    if a and a not in taken and a not in usedrel and a not in decl:
        rel[p].append((a,k if sum(1 for q in pairs if q[2]==a)==1 else lca({q[1] for q in pairs if q[2]==a}),'comp%d'%a)); comp.add((rel[p][-1][0:0] or p,rel[p][-1][1])); usedrel.add(a)
    if not covered(p,k): rel[p].append((nxt,k,'comp %s %s'%(C[p]['name'],C[k]['name']))); comp.add((p,k)); nxt+=1
for c in order:
    if c in taken: continue
    b=C[c]['base']
    st=c in isstruct
    if st: ob(c,PKG,390,[(233,S(C[c]['name'])),(392,D(0))])
    else: ob(c,PKG,202,[(233,S(C[c]['name'])),(238,R(b if b in C or b in core and b else 220)),(392,D(0x28061))])
    for a,n in sorted(C[c]['attrs'].items(),key=lambda x:(x[0] not in types,x[0])): attribute(a,c,n)
    for a,t,n in rel.get(c,[]):
        if a not in taken: ob(a,c,205,[(233,S(n)),(250,U(0xffffffff)),(249,U(0)),(248,R(t)),(393,A(a)),(392,D(0x22003))])
# links: both ends of every association ASOM names (A.itsB with B.itsA), plus the ones the PLC data shows
OPP={2269:2270,2057:2058,4590:4591,8374:8375}
ends={}
def short(n): return re.sub(r'(Config|Actual)$','',re.sub(r'^its','',n)).lower()
def suffix(n): m=re.search(r'(Config|Actual)$',n); return m[1] if m else ''
for c in C:
    for a,n in C[c]['rel'].items():
        if a in taken: continue
        t=names.get(re.sub(r'^its','',n).lower()) or names.get(short(n))
        if not t: continue
        for b,m in C[t]['rel'].items():
            if b!=a and b not in taken and suffix(m)==suffix(n) and names.get(short(m)) in set(chain(c)): OPP.setdefault(a,b); ends[a]=c; ends[b]=t; break
OPP.update({v:k for k,v in list(OPP.items()) if v not in OPP})
for a,cs in links.items():
    n=lca({c for c in cs if c in C})
    if n: ends.setdefault(a,n)
multi=set()
for o,_ in objs:
    k=collections.Counter(a for a,t in o['links'])
    multi|={a for a in k if k[a]>1}
relname={a:n for c in C for a,n in C[c]['rel'].items()}
def many(a):
    b=OPP[a]
    if (a in multi)!=(b in multi): return a in multi
    ob_a,ob_b=('OB' in relname.get(a,'')),('OB' in relname.get(b,''))
    if ob_a!=ob_b: return ob_a      # event -> its OBs
    return a<b
print('links with >1 target on both ends',[(a,OPP[a]) for a in multi if a in OPP and OPP[a] in multi],file=sys.stderr)
for a,n in sorted(ends.items()):
    if a in taken or a not in OPP or OPP[a] not in ends or OPP[OPP[a]]!=a: continue
    nm=next((C[c]['rel'][a] for c in C if a in C[c]['rel']),'assoc%d'%a)
    out_a=(233,S(nm)),(245,U(0)),(246,U(0xffffffff if many(a) else 1)),(244,R(OPP[a])),(393,A(a)),(392,D(0x2e063 if many(a) else 0x2e061))
    ob(a,n,204,list(out_a))
print(len(out),'dictionary objects',collections.Counter(o['class'] for o in out),file=sys.stderr)
json.dump({'comment':'class dictionary (object model, rid 10000), built by tools/omspdict_gen/gen.py','model_namespace':NS,
 'native_classes':{'9':2448,'49':3417,'50':2436,'52':2179},'objects':out},open(sys.argv[2],'w'),separators=(',',':'))
