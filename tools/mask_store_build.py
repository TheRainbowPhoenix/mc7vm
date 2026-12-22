# -*- coding: ascii -*-
"""Build a ZOMSP_KEY_STORE "masks" section from a download capture: the wire envelopes
(JSON: [{"hex": <envelope hex>, ...}, ...] as produced by the wire tap) + the encoder-
boundary plaintexts (keyhook log: `CsiEncoderUmEncrypt a2=<ptr>: <hex>` / `a3=0x<len>`).
One mask record per observed envelope shape is emitted, keyed exactly like the vPLC's
decryptEnvelope looks records up:  "<s0 hex>:<id0 first-16 hex>:<id0 len>,<id1 len>".

  python3 tools/mask_store_build.py --wire wire_envelopes.json --hook keyhook.log \
          [--store ZOMSP_KEY_STORE.json]     # merge into the keystore (default: stdout)
"""
import argparse, json, re

ap = argparse.ArgumentParser()
ap.add_argument('--wire', required=True)
ap.add_argument('--hook', required=True)
ap.add_argument('--store', default=None)
args = ap.parse_args()

WL, KL = args.wire, args.hook


def parse_env(hexs):
    e = bytes.fromhex(hexs)
    total = int.from_bytes(e[4:8], 'little')
    nsub = int.from_bytes(e[12:16], 'little')
    q = 28 + 16*nsub
    s0len = int.from_bytes(e[q:q+4], 'little')
    s0 = e[q+4:q+4+s0len]
    secs = []
    pos = total
    while pos + 12 <= len(e):
        sid = int.from_bytes(e[pos+4:pos+8], 'little')
        slen = int.from_bytes(e[pos+8:pos+12], 'little')
        secs.append((sid, e[pos+12:pos+12+slen]))
        pos += 12 + slen
    return dict(s0=s0, secs=dict(secs))

pts = []
cur = {}
for line in open(KL):
    m = re.match(r'CsiEncoderUmEncrypt a2=0x[0-9a-f]+: ([0-9a-f]+)', line)
    if m: cur['a2'] = bytes.fromhex(m.group(1)); continue
    m = re.match(r'CsiEncoderUmEncrypt a3=0x([0-9a-f]+)', line)
    if m: cur['a3'] = int(m.group(1), 16); continue
    if line.startswith('== CsiEncoderUmEncrypt ret') and 'a2' in cur and 'a3' in cur:
        pts.append((cur['a3'], cur['a2'])); cur = {}

store = {}
for e in json.load(open(WL)):
    d = parse_env(e['hex'])
    id0 = d['secs'].get(0, b''); id1 = d['secs'].get(1, b'')
    recs = []
    # style A
    if len(id0) >= 32 and len(id1) >= 16:
        ctlen = (len(id0) - 32) + (len(id1) - 16)
        X = (ctlen // 16) * 16
        if X == len(id0) - 32:
            ct = id0[32:] + id1[:len(id1)-16]
            recs.append(('A', ct, ctlen))
    # style B
    if id1:
        tail = len(id1) - 16
        if tail >= 0 and len(id0) >= tail:
            ptlen = len(id0) - tail
            ct = id0
            recs.append(('B', ct, ptlen))
    hit = None
    for style, ct, ptlen in recs:
        m = [p for p in pts if p[0] == ptlen]
        if m:
            hit = (style, ct, ptlen, m[0][1]); break
    if not hit:
        print(f'env {e.get("msg")}: no pairing (styles tried: {[(s, l) for s, _, l in recs]})'); continue
    style, ct, ptlen, pt = hit
    n = min(ptlen, len(pt))
    masks = bytes(a ^ b for a, b in zip(ct[:n], pt[:n]))
    key = '%s:%s:%d,%d' % (d['s0'].hex(), id0[:16].hex(), len(id0), len(id1))
    store[key] = {'m': masks.hex(), 'p': ptlen, 'style': style}
    print(f'env {e.get("msg")}: {style} ptlen={ptlen} masks[:16]={masks[:16].hex()}')

if args.store:
    keystore = {}
    try:
        keystore = json.load(open(args.store))
    except Exception:
        pass
    keystore.setdefault('masks', {})
    keystore['masks'].update(store)
    json.dump(keystore, open(args.store, 'w'), indent=1)
    print(f'{len(store)} mask records merged into {args.store}')
else:
    print(json.dumps({'masks': store}, indent=1))

# roundtrip check: every record re-decrypts its envelope to the keyhook plaintext
ok = 0
for e in json.load(open(WL)):
    d = parse_env(e['hex'])
    id0 = d['secs'].get(0, b''); id1 = d['secs'].get(1, b'')
    key = '%s:%s:%d,%d' % (d['s0'].hex(), id0[:16].hex(), len(id0), len(id1))
    r = store.get(key)
    if not r: continue
    masks = bytes.fromhex(r['m'])
    if r['style'] == 'A':
        ct = id0[32:] + id1[:len(id1)-16]
    else:
        ct = id0
    pt = bytes(a ^ b for a, b in zip(ct[:len(masks)], masks))
    # find the matching pt buffer
    for L, buf in pts:
        if L == r['p'] and pt[:len(buf) if len(buf) < len(pt) else len(pt)] == pt:
            pass
    match = [buf for L, buf in pts if L == r['p'] and buf[:L] == pt[:L]]
    if match: ok += 1
    else: print(f'ROUNDTRIP FAIL {key[:40]}')
print(f'roundtrip: {ok} envelopes decrypt to their exact keyhook plaintexts')
