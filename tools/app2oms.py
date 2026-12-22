# -*- coding: ascii -*-
"""Turn an AX/TIA .app (loadable.dat + *.bin + *.pfb/*.pfc) into a vPLC download payload: concatenated OMS objects in the exact
encoding of the PLCSIM store (docs/PLCSIM_STORE_FORMAT.md), as the program download would create them in the PLC.
  python3 tools/app2oms.py APP OUT.oms          APP = the .app file, or a directory with its contents
Per block: Name, BlockNumber, Code (plaintext MC7+ = the .bin), LongConstants (pfb immLong), CalleeList (the DLL compile's callee
table: BE32 size, 12-byte records {kind @+4, BE u16 number @+6, 8-byte identity @+8}).  Identity = loadable id reversed (its DLL hash is
the CALL_INDEX / NADDR_INDEX_GRANT operand, verified on OB123); table kind = the DLL's (OB 1, FC 2, FB 3, DB 6 - read in the
NADDR_*_INDEX verifiers), mapped from AX's loadable kinds (FC 1, DB 2, FB 4).
Instance DBs: one standard DB per DB-kind callee entry; size = the NADDR_INDEX_GRANT size operand that grants it (= the FB's `this`)."""
import os, sys, json, base64, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import inspect_loadable as L

AX2DLL = {1: 2, 2: 6, 4: 3}   # loadable.dat kind -> DLL callee-table kind
CLS = {'OB': 0xa32, 'FB': 0xa12, 'FC': 0xa13, 'DB': 0xa0e}
A_NAME, A_NUM, A_CODE, A_CONST, A_CALLEE, A_VI = 0xe9, 0x9d9, 0xa14, 0xa1f, 0xa1a, 0x9f4

def vlq(v):
    out = [v & 0x7f]; v >>= 7
    while v: out.append((v & 0x7f) | 0x80); v >>= 7
    return bytes(reversed(out))
def a_str(a, s): return b'\xa3' + vlq(a) + b'\x00\x15' + vlq(len(s)) + s
def a_u16(a, v): return b'\xa3' + vlq(a) + b'\x00\x03' + struct.pack('>H', v)
def a_blob(a, b): return b'\xa3' + vlq(a) + b'\x00\x14\x00' + vlq(len(b)) + b
def a_tsb(a, desc, classic, retain, vol):
    s = b'\xa3' + vlq(a) + b'\x00\x17' + struct.pack('>I', 1533) + vlq(1) + b'\x00\x12' + struct.pack('>I', desc) + vlq(6) + b'\x00\x05\x00'
    for m, b in ((3, classic), (4, retain), (5, vol)): s += vlq(m) + b'\x00\x14\x00' + vlq(len(b)) + b
    return s + b'\x00'
def obj(rid, attrs): return b'\xa6' + struct.pack('>I', rid) + b'\x20' + b''.join(attrs) + b'\xaf\x00'
def rid(kind, n): return 0x80000000 | CLS[kind] << 16 | n

def callee_table(ents):
    t = bytearray(4 + 12 * len(ents) + 12); struct.pack_into('>I', t, 0, 12 * len(ents) + 12)
    for i, (k, n, h) in enumerate(ents):
        t[12 * i + 4] = AX2DLL[k]; struct.pack_into('>H', t, 12 * i + 6, n); t[12 * i + 8:12 * i + 16] = bytes.fromhex(h)[::-1]
    return bytes(t)

def grants(code):
    """{callee index: size} of every NADDR_INDEX_GRANT in the code (needs the zymatik disassembler)."""
    zym = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')); sys.path.insert(0, zym)
    from zymatik.mc7plus.asm import disasm
    out = {}
    for s in disasm.decode_code(code):
        if s.operation == 237 or (len(s.operands) == 6 and 'NativeCall' in str(s.operands[3])):   # NADDR_INDEX_GRANT
            ops = [o for o in s.operands]
            size = ops[0].value if hasattr(ops[0], 'value') else int(str(ops[0]).split('(')[2].split(',')[0])
            idx = ops[1].value if hasattr(ops[1], 'value') else int(str(ops[1]).split('(')[2].split(',')[0])
            out[idx] = size
    return out

def main(app, outp):
    ents = L.entries(os.path.join(app, 'loadable.dat'))
    out = b''; dbs = {}
    for e in ents:
        meta = None
        for ext in ('.pfb', '.pfc'):
            p = os.path.join(app, e['name'] + ext)
            if os.path.exists(p): meta = json.loads(open(p, 'rb').read())
        kind = 'OB' if meta is None else meta['type']
        code = open(os.path.join(app, e['file']), 'rb').read()
        consts = base64.b64decode(meta['binary'].get('immLong', '') or '') if meta else b''
        out += obj(rid(kind, e['number']), [a_str(A_NAME, e['name'].encode()), a_u16(A_NUM, e['number']), a_blob(A_CODE, code),
                                            a_blob(A_CONST, consts), a_blob(A_CALLEE, callee_table(e['callees']))])
        g = grants(code) if any(k == 2 for k, _, _ in e['callees']) else {}
        for i, (k, n, h) in enumerate(e['callees']):
            if k == 2: dbs[n] = max(dbs.get(n, 0), g.get(i, 0))
    for n, size in sorted(dbs.items()):
        out += obj(rid('DB', n), [a_str(A_NAME, b'IDB%d' % n), a_u16(A_NUM, n), a_tsb(A_VI, 0x92000000 | n, bytes(size), b'', b'')])
    open(outp, 'wb').write(out)
    print('%s: %d blocks, %d instance DBs (%s), %d bytes' % (outp, len(ents), len(dbs), ', '.join('DB%d=%dB' % x for x in sorted(dbs.items())), len(out)))
if __name__ == '__main__':
    if len(sys.argv) != 3: sys.exit('usage: app2oms.py APP(.app file or unpacked directory) OUT.oms')
    if os.path.isdir(sys.argv[1]): main(sys.argv[1], sys.argv[2])
    else:       # a .app is a ZIP
        import tempfile, zipfile
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(sys.argv[1]) as z: z.extractall(tmp)
            main(tmp, sys.argv[2])
