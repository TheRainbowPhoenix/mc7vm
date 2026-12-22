import re,glob,json
import os
D=os.environ['ASOM_IDS'].rstrip('/')+'/'     # decompiled OMSp_ASOM: .../Siemens/Automation/OMSPlus/IDs
def load():
    C={}
    for f in glob.glob(D+'*.cs'):
        s=open(f,encoding='utf-8-sig').read()
        m=re.search(r'\bClass_Rid = (\d+)',s)
        if not m: continue
        name=re.search(r'public struct (\w+)',s).group(1)
        b=re.search(r'BaseClass_Rid = (\d+)',s)
        def sec(n):
            q=re.search(r'enum '+n+r'\s*\{(.*?)\}',s,re.S); return {int(v):k for k,v in re.findall(r'(\w+)_Aid = (\d+)',q.group(1))} if q else {}
        C[int(m.group(1))]={'name':name,'base':int(b.group(1)) if b else 0,'attrs':sec('Attribute_Ids'),'rel':sec('Relation_Ids')}
    return C
