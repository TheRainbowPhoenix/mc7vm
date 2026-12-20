# -*- coding: ascii -*-
"""Decode S7CommPlus requests/replies from capture_proxy captures into readable lines (uses omsval / capreplay; data only).

python3 tools/capdec.py CAPTURE.py [--all] [--from N] [--to N]
"""
import argparse, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capreplay as C, omsval as V

QUAL = bytes.fromhex('000004e88969001200000000896a001300896b0004000000')

def addr(r):
    """address list as written by 0x586/0x57c: an UDInt address array value"""
    v = V.decode_value(r); return v.get('v')

def objects_at(m, i):
    out = []; r = V.Reader(m, i)
    while r.i < len(m) and m[r.i] == 0xa1: out.append(V.decode_object(r))
    return out, r.i

def obj_summary(o, depth=0, lines=None, maxattr=6):
    lines = [] if lines is None else lines
    attrs = ', '.join('%d=%s' % (a, V.pretty(v)[:70]) for a, v in o['attrs'][:maxattr])
    more = '' if len(o['attrs']) <= maxattr else ' (+%d)' % (len(o['attrs']) - maxattr)
    lines.append('%sobj rid=0x%x class=%d flags=0x%x%s %s%s%s' % ('  ' * depth, o['rid'], o['class'], o['flags'],
        (' aid=%d/%d' % (o['aid'], o.get('index', 0))) if o['aid'] else '', attrs, more,
        (' links=' + ','.join('%d->0x%x' % (a, t) for a, t in o['links'])) if o['links'] else ''))
    for c in o['children']: obj_summary(c, depth + 1, lines, maxattr)
    return lines

def request(m):
    h = C.head(m); fn = h[1]; d = {'fn': C.FN.get(fn, hex(fn)), 'seq': h[2]}
    try:
        if fn in (0x5b3,): return d
        if fn == 0x4ca and m[9:13] == b'\x00\x00\x01\x20': d['what'] = 'session create'; return d
        r = V.Reader(m, 14); t = r.u32(); d['target'] = t
        if fn in (0x586, 0x57c):
            d['path'] = addr(r)
            if fn == 0x57c:
                q = r.take(len(QUAL)); d['flags'] = (r.byte(), r.byte()); d['value'] = V.decode_value(r)
        elif fn == 0x4f2:
            n = r.vlq(); d['path'] = [r.vlq() for _ in range(n)]; d['value'] = V.decode_value(r)
        elif fn == 0x542:
            items = r.vlq(); nids = r.vlq(); d['items'] = items
            if t == 0:
                addrs = []
                for _ in range(items):
                    rid = r.vlq(); k = r.vlq(); addrs.append([rid] + [r.vlq() for _ in range(k)])
                d['addrs'] = addrs
            else:
                d['addrs'] = [r.vlq() for _ in range(nids)]
            vals = []
            while True:
                idx = r.vlq()
                if idx == 0: break
                vals.append((idx, V.decode_value(r)))
            d['values'] = vals
        elif fn == 0x54c:
            items = r.vlq(); nids = r.vlq(); addrs = []
            if t == 0:
                for _ in range(items):
                    rid = r.vlq(); k = r.vlq(); addrs.append([rid] + [r.vlq() for _ in range(k)])
            else:
                addrs = [r.vlq() for _ in range(nids)]
            d['addrs'] = addrs; d['items'] = items
        elif fn in (0x4ca, 0x556, 0x560):
            j = m.find(b'\xa1', r.i)
            d['pre'] = m[r.i:j].hex() if j > 0 else m[r.i:r.i + 24].hex()
            if j > 0:
                objs, e = objects_at(m, j); d['objects'] = objs; d['post'] = m[e:].hex()[:80]
        elif fn == 0x56b:
            d['rest'] = m[r.i:].hex()[:160]
        elif fn == 0x4bb:
            d['rest'] = m[r.i:r.i + 40].hex()
        elif fn == 0x524:
            d['rest'] = m[r.i:].hex()[:60]
        elif fn == 0x4d4:
            pass
    except Exception as e:
        d['decode_error'] = '%s: %s' % (type(e).__name__, e); d['raw'] = m[14:].hex()[:200]
    return d

def reply(fn, m):
    r = V.Reader(m, 10); d = {}
    try:
        rv = r.vlq(); d['ret'] = rv
        if rv >> 63: return d
        if fn == 0x586:
            d['stream'] = r.byte(); d['value'] = V.decode_value(r)
        elif fn in (0x4ca, 0x556):
            n = r.vlq(); d['ids'] = [r.vlq() for _ in range(n)]
            j = m.find(b'\xa1', r.i)
            if j > 0:
                try: d['objects'], _ = objects_at(m, j)
                except Exception: pass
        elif fn == 0x4bb:
            d['parent'] = r.u32(); r.vlq(); d['objects'], _ = objects_at(m, r.i)
        elif fn == 0x54c:
            d['rest'] = m[r.i:].hex()[:200]
        elif fn == 0x56b:
            d['rest'] = m[r.i:].hex()[:200]
    except Exception as e:
        d['decode_error'] = '%s: %s' % (type(e).__name__, e)
    return d

def fmt_req(d):
    s = '%-18s' % d['fn']
    if 'target' in d: s += ' 0x%x' % d['target']
    if 'what' in d: s += ' ' + d['what']
    if 'path' in d: s += ' %s' % d['path']
    if 'value' in d: s += ' := ' + V.pretty(d['value'])[:140]
    if 'addrs' in d: s += ' addrs=%s' % d['addrs'][:8]
    if 'values' in d: s += ' values=' + '; '.join('%d:%s' % (i, V.pretty(v)[:90]) for i, v in d['values'][:6])
    if 'pre' in d: s += ' pre=' + d['pre']
    if 'rest' in d: s += ' ' + d['rest']
    if 'decode_error' in d: s += ' !! %s %s' % (d['decode_error'], d.get('raw', ''))
    return s

def fmt_rep(d):
    if 'ret' not in d: return '?'
    s = 'ret=0x%x' % d['ret'] if d['ret'] else 'ok'
    if 'value' in d: s += ' ' + V.pretty(d['value'])[:160]
    if 'ids' in d: s += ' ids=%s' % [hex(x) for x in d['ids']]
    if 'rest' in d: s += ' ' + d['rest']
    if 'decode_error' in d: s += ' !! ' + d['decode_error']
    return s

def session(path):
    cap = C.load(path)
    rq, _ = C.messages(b''.join(b for d, n, b in cap if d == 'peer0'))
    rs, _ = C.messages(b''.join(b for d, n, b in cap if d == 'peer1'))
    by = {}; notes = []
    for v, m in rs:
        h = C.head(m)
        if h and h[0] == 0x32: by.setdefault((h[1], h[2]), m)
        elif m[:1] == b'\x33': notes.append(m)
    out = []
    for v, m in rq:
        h = C.head(m)
        if not h or h[0] != 0x31: continue
        out.append((request(m), reply(h[1], by[(h[1], h[2])]) if (h[1], h[2]) in by else None, m, by.get((h[1], h[2]))))
    return out, notes

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('file'); ap.add_argument('--all', action='store_true')
    ap.add_argument('--objects', action='store_true'); ap.add_argument('--from', dest='a', type=int, default=0); ap.add_argument('--to', type=int, default=10 ** 9)
    a = ap.parse_args()
    out, notes = session(a.file); seen = set()
    for k, (q, p, m, mr) in enumerate(out):
        if k < a.a or k > a.to: continue
        key = (q['fn'], q.get('target'), str(q.get('path')), str(q.get('addrs')))
        if not a.all and key in seen and q['fn'] in ('GetVarSubStreamed', 'SetMultiVariables', 'GetMultiVariables'): continue
        seen.add(key)
        print('%5d %s\n        -> %s' % (k, fmt_req(q), fmt_rep(p) if p else 'NO REPLY'))
        if a.objects:
            for o in q.get('objects', []): print('\n'.join('        REQ ' + l for l in obj_summary(o)))
            if p:
                for o in p.get('objects', [])[:6]: print('\n'.join('        REP ' + l for l in obj_summary(o)[:40]))
    print('notifications: %d' % len(notes))
