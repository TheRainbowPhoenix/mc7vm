import os
import sys,struct
ZYM=os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0,ZYM); sys.path.insert(0,ZYM+'/tools/x86_oracle')
from x86exec import Vplc
v=Vplc()
def go(code,fr):
    v.setup_frame(b'\0'*0x100)
    c=v.compile(code,aux=b'',hdr=v.default_header(0x100)); assert c['status']==0,c
    v.setup_frame(bytes(fr)); r=v.run_records(c['state'][7],rlo=1)
    return bytes(v.mu.mem_read(v.frame,0x40)), r
fr=bytearray(0x100); fr[8:16]=bytes.fromhex('1122334455667788')
o,r=go(bytes.fromhex('fc009808'),fr); print(o.hex(),r)
print(bytes(v.mu.mem_read(v.ctx+0x40,0x30)).hex())
fr=bytearray(0x100); fr[0x20:0x28]=b'\xaa'*8
o,r=go(bytes.fromhex('fc019820'),fr); print(o.hex(),r)
