# -*- coding: ascii -*-
"""Replay a z7 wire.dump (plaintext OMSp, `W <hex>` = request frames, `R <hex>` = reply frames; as written by a Z7_WIRE_DUMP build of a
server that ran a real client such as sld) against an OMSp server and compare each reply with the one recorded.
The dump starts after InitSsl/TLS, so the connection set-up comes from capreplay.Conn.
python3 tools/wirereplay.py --port P --cert server-cert.pem wire.dump [--json out.json]"""
import argparse, json, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capreplay as C

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('dump'); ap.add_argument('--port', type=int, required=True); ap.add_argument('--cert', required=True)
    ap.add_argument('--json'); a = ap.parse_args()
    reqs, reps = [], b''
    for l in open(a.dump):
        l = l.strip()
        if not l: continue
        b = bytes.fromhex(l[2:])
        if l[0] == 'W': reqs.append(b)
        else: reps += b
    rep_msgs, _ = C.message_frames(reps)
    by_seq = {}
    for v, m, _l in rep_msgs:
        h = C.head(m)
        if h and h[0] == 0x32: by_seq[(h[1], h[2])] = m
    c = C.Conn(a.port, a.cert)
    res = []
    req_msgs, _ = C.message_frames(b''.join(reqs))
    for ver, body, lens in req_msgs:
        h = C.head(body)
        if not h: continue
        raw = b''; o = 0
        for n in lens: raw += bytes([0x72, ver]) + n.to_bytes(2, 'big') + body[o:o + n]; o += n     # the recorded fragmentation, byte for byte
        c.send(raw)
        want = by_seq.get((h[1], h[2])); got = None
        idle = 0
        while got is None and idle < 6:      # keep reading while data flows: a long reply (Explore) may still be arriving
            idle = 0 if c.pump(0.5) else idle + 1
            ms, rest = C.message_frames(c.plain)
            for v, m, _l in ms:
                hh = C.head(m)
                if hh and hh[0] == 0x32 and hh[1:] == h[1:]: got = m
            if got is None and want:      # a reply that directly follows a full-fragment reply is fused with it by the splitter: look for its header
                i = c.plain.find(want[:9])
                if i >= 0 and len(c.plain) >= i + len(want): got = bytes(c.plain[i:i + len(want)])
        if got is None and want:     # the message splitter fuses a reply that directly follows a full-fragment reply: look for its header
            i = c.plain.find(want[:9])
            if i >= 0: got = c.plain[i:i + len(want)]
        if got is None and os.environ.get('WR_DEBUG'): import re; print('   replies seen:', [int.from_bytes(m.group(0)[5:9],'big') for m in re.finditer(b'\x32\x00\x00\x05\x86\x00\x00\x00.', c.plain)]); print('   unmatched buffer: %d bytes, heads %s' % (len(c.plain), [C.head(m) for v, m, _l in C.message_frames(c.plain)[0]][-4:]))
        rv_w = C.retval(want)[0] if want else None; rv_g = C.retval(got)[0] if got else None
        res.append({'fn': C.FN.get(h[1], hex(h[1])), 'seq': h[2], 'recorded_ret': rv_w, 'ours_ret': rv_g, 'same_bytes': want == got, 'got': got is not None})
        print('%-14s seq %-3d recorded %s ours %s %s' % (res[-1]['fn'], h[2], rv_w, rv_g, 'IDENTICAL' if want == got else ('same status' if rv_w == rv_g else 'DIFF')))
    if a.json: json.dump(res, open(a.json, 'w'), indent=1)
    bad = [r for r in res if r['recorded_ret'] != r['ours_ret']]
    print('%d requests, %d identical, %d status differences' % (len(res), sum(r['same_bytes'] for r in res), len(bad))); return 1 if bad else 0
sys.exit(main())
