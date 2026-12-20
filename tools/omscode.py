# -*- coding: ascii -*-
"""Parse the 'Code' / 'OptimizeInfo' attribute container of a stored block (the class-0x712 EncryptionData envelope).
Usage: python3 tools/omscode.py PATH/fatInt
The payload sections are encrypted (PLCSim_S7P1200_Decryption, 256-bit key referenced by the two key ids; key not in these files),
so this only reports the envelope structure and sizes, not plaintext MC7+."""
import os, sys, glob, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import omsstore
MAGIC = b'\xef\xbe\xad\xde'

def parse(code):
    """Envelope = concatenated sections, each starting with MAGIC.
    Section 0 (header):  u32 total_len(incl magic) | u32 version=1 | u32 n_subsec=2 | u32 algo(0x32) | u32 flags(0x400) | u32 0
                         then n_subsec * { u64 key_id | u32 kind | u32 0 } | u32 body_len | body(encrypted)
    Section k>0 (body):  u32 index | u32 body_len | body(encrypted)   (last one index=n, len=0 = terminator)"""
    secs = code.split(MAGIC)
    assert secs[0] == b'', 'does not start with magic'
    out = []
    for i, s in enumerate(secs[1:]):
        if i == 0:
            tot, ver, nsub, algo, flags, _ = struct.unpack('<6I', s[:24]); p = 24; keys = []
            for _ in range(nsub):
                kid, kind, z = struct.unpack('<QII', s[p:p+16]); keys.append((kid, kind)); p += 16
            blen = struct.unpack('<I', s[p:p+4])[0]; body = s[p+4:p+4+blen]
            out.append(dict(kind='header', version=ver, algo=algo, flags=flags, keys=keys, body=body))
        else:
            idx, blen = struct.unpack('<II', s[:8]); out.append(dict(kind='section', index=idx, body=s[8:8+blen]))
    return out

def main(root):
    store = os.path.join(root, 'SIMATIC.S7S', 'OMSSTORE')
    for base in ('00000A32', '00000A12', '00000A13'):
        for f in sorted(glob.glob(os.path.join(store, base, '0', '*'))):
            for o in omsstore.objects(open(f, 'rb').read()):
                A = dict(o['attrs']); code = A.get(0xa14, (0, 0, b''))[2]
                if not code: continue
                secs = parse(code)
                keys = secs[0]['keys']
                print('%-22s Code %3dB  algo=%#x flags=%#x keys=[%s]  bodies=%s' % (
                    A[0xe9][2], len(code), secs[0]['algo'], secs[0]['flags'],
                    ', '.join('%016x/k%x' % (k, kd) for k, kd in keys),
                    ' '.join(str(len(s['body'])) for s in secs)))
if __name__ == '__main__': main(sys.argv[1])
