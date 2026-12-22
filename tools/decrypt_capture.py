# Decrypt the class-0x712 envelopes carried in a ZOMSP_WIRE_LOG trace, using a key store.
# Usage: python3 tools/decrypt_capture.py wire.log keys.json   (keys = {"<keyid-hex>": "<key-hex>"})
# Mirrors src/cpu.zig decryptEnvelope: AES-256-CTR, 16-byte big-endian counter from 0.
import sys, re, json, collections
from Crypto.Cipher import AES
def frames(path, which='recv'):
    buf=b''
    for line in open(path):
        m=re.search(r'OMSp %s=([0-9a-f]+)'%which, line)
        if not m: continue
        f=bytes.fromhex(m.group(1)); L=int.from_bytes(f[2:4],'big'); buf+=f[4:4+L]
        if L in (979,963): continue
        yield buf; buf=b''
def ctr_decrypt(key, body):   # exactly cpu.zig: AES-256 ECB on a 16-byte big-endian counter from 0, XOR
    out=bytearray(); ctr=0; ec=AES.new(key, AES.MODE_ECB)
    for i in range(0, len(body), 16):
        ks=ec.encrypt(ctr.to_bytes(16,'big'))
        chunk=body[i:i+16]
        out += bytes(c^k for c,k in zip(chunk, ks))
        ctr=(ctr+1) & ((1<<128)-1)
    return bytes(out)
keys={k:bytes.fromhex(v) for k,v in json.load(open(sys.argv[2])).items()}
blob=b''.join(frames(sys.argv[1]))
i=blob.find(bytes.fromhex('efbeadde')); n=0; uniq=collections.Counter()
while i>=0 and n<30:
    nsub=int.from_bytes(blob[i+12:i+16],'little'); algo=int.from_bytes(blob[i+16:i+20],'little')
    kid='%016x'%int.from_bytes(blob[i+28:i+36],'little')
    q=i+28+16*nsub; blen=int.from_bytes(blob[q:q+4],'little'); body=blob[q+4:q+4+blen]
    if algo==0x32 and kid in keys and 0<blen<4096:
        pt=ctr_decrypt(keys[kid], body); n+=1; uniq[pt[:16].hex()]+=1
        if n<=4: print('env#%d kid=%s algo=%#x nsub=%d  %d->%d  plaintext[0:24]=%s' % (n,kid,algo,nsub,blen,len(pt),pt[:24].hex()))
    i=blob.find(bytes.fromhex('efbeadde'), i+1)
print('decrypted %d envelopes; distinct plaintext prefixes=%d (dupes = the same block repeated across the download/flush)' % (n, len(uniq)))
