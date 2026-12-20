import sys
def vi(b,i):
    r=0;s=0
    while 1:
        x=b[i];i+=1;r|=(x&0x7f)<<s;s+=7
        if x<0x80:return r,i
def parse(b,depth=0,maxd=4,lim=40):
    i=0;out=[]
    while i<len(b):
        try:
            k,i=vi(b,i);f,w=k>>3,k&7
            if w==0:v,i=vi(b,i)
            elif w==1:v=int.from_bytes(b[i:i+8],'little');i+=8
            elif w==5:v=int.from_bytes(b[i:i+4],'little');i+=4
            elif w==2:
                n,i=vi(b,i);v=b[i:i+n];i+=n
                if len(v)!=n:raise ValueError
            else:raise ValueError
        except Exception: return None
        out.append((f,w,v))
    return out
def show(b,ind=0,depth=0,lim=[60]):
    p=parse(b)
    if p is None: return False
    for f,w,v in p:
        if lim[0]<=0:return True
        lim[0]-=1
        if w==2:
            if v and all(32<=c<127 for c in v) and len(v)>0: print(' '*ind+f'{f}: "{v.decode()}"')
            else:
                print(' '*ind+f'{f}: <{len(v)}B>',end='')
                if depth<5 and len(v)>1 and parse(v) is not None and len(v)>2:
                    print();show(v,ind+2,depth+1,lim)
                else:print(' '+v[:24].hex())
        else:print(' '*ind+f'{f}: {v}')
    return True
if __name__=='__main__':
    d=open(sys.argv[1],'rb').read(); off=int(sys.argv[2]) if len(sys.argv)>2 else 0
    show(d[off:])
