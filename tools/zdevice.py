# -*- coding: ascii -*-
"""Device model for zOMSp (device.zig): the CPU object tree a PLC answers Explore / GetVariable / GetLink from.

  extract   build a readable device description (JSON) from decrypted TIA <-> PLC captures (capture_proxy .py files):
            Explore trees, read replies, the six-field hardware queries, and TIA's own downloads (complete objects), merged in
            capture order (latest value wins). Values are typed JSON (omsval); nothing is invented.
  compile   JSON -> ZDEV image for zomsp_device_load (identity overrides applied).
  show      print the tree.

python3 tools/zdevice.py extract CAPTURE.py ... -o device.json [--keep-secrets]
python3 tools/zdevice.py compile device.json -o device.zdev
python3 tools/zdevice.py show device.json [--attrs]

JSON (format zomsp-device-2):
  {"format": "zomsp-device-2", "source": "...",
   "identity": {...optional: article_number, serial_number, hardware_revision, firmware [major, minor, patch], firmware_prefix,
                station_name, plant_designation, location_id -- applied to every I&M0 / I&M1 record (3753 / 4063) of the tree},
   "live": {"exec_unit": [rid...], "cpu_common": [rid...], "dis": [rid...]}   (objects the host serves live, see the vPLC host)
   "bases": {"class": base_class, ...},
   "objects": [{"rid", "parent", "class", "flags", "aid", "index", "attrs": [[aid, VALUE]], "links": [[aid, rid]],
                "raw": [[tag, [hex chunks]]], "order": "alcr..."}]}   (parents before children; VALUE = omsval JSON)
"""
import argparse, json, os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import omsval as V

SECRET = {4711, 416}           # PKI container key material, protection configuration (password verifiers): left out by default
SESSION_LO, SESSION_HI = 0x70000000, 0x7fffffff

# ---------------------------------------------------------------------------------------------------------------- extract
class Tree:
    """first=True (default): every attribute keeps the value first observed, i.e. the PLC's state at the start of the captures;
    the downloads and writes in the captures then change it the same way when they are replayed"""
    def __init__(self, first=True):
        self.o = {}                # rid -> object dict
        self.deleted = set(); self.first = first

    def get(self, rid):
        return self.o.setdefault(rid, {'rid': rid, 'parent': None, 'class': None, 'flags': 0x20, 'aid': 0, 'index': 0,
                                       'attrs': {}, 'aorder': [], 'links': [], 'raw': [], 'order': []})

    def put_attr(self, rid, aid, value):
        x = self.get(rid)
        if aid not in x['attrs']: x['aorder'].append(aid)
        elif self.first: return
        x['attrs'][aid] = value

    def merge(self, obj, parent, header=True, replace=False, full=False):
        rid = obj['rid']
        if SESSION_LO <= rid <= SESSION_HI: return
        known = rid in self.o and self.o[rid]['class'] is not None
        x = self.get(rid); self.deleted.discard(rid)
        if self.first and known: header = False; replace = False
        if replace:
            x['attrs'] = {}; x['aorder'] = []; x['links'] = []; x['raw'] = []
        if header or x['class'] is None:
            x['class'] = obj['class']; x['flags'] = obj['flags']; x['aid'] = obj['aid']; x['index'] = obj.get('index', 0)
        if parent is not None: x['parent'] = parent
        for aid, v in obj['attrs']: self.put_attr(rid, aid, v)
        if full and not (self.first and x.get('explored')):   # a full Explore (no AID list): the attributes it lists, their order, and the field order
            x['explored'] = [aid for aid, v in obj['attrs']]; x['eorder'] = ''.join(k for k in obj['order'] if k != 'c')
        for l in obj['links']:
            if list(l) not in x['links']: x['links'].append(list(l))
        if obj.get('raw') and not (self.first and x['raw']): x['raw'] = [list(r) for r in obj['raw']]
        for c in obj['children']: self.merge(c, rid, header, replace, full)

    def struct_member(self, rid, path, value):
        x = self.o.get(rid)
        if not x or path[0] not in x['attrs']: return
        v = x['attrs'][path[0]]
        for p in path[1:-1]:
            if v.get('t') != 'Struct': return
            v = dict((k, w) for k, w in v['m']).get(p)
            if v is None: return
        if v.get('t') != 'Struct': return
        for m in v['m']:
            if m[0] == path[-1]: m[1] = value; return

def gmv_items(m):
    """GetMultiVariables reply: (index, value) items up to 0"""
    r = V.Reader(m, 10); r.vlq(); out = []
    while True:
        idx = r.vlq()
        if idx == 0: break
        out.append((idx, V.decode_value(r)))
    return out

def extract(files, keep_secrets=False):
    import capdec as D
    t = Tree()
    for f in sorted(files, key=lambda p: os.path.basename(p)):
        out, _ = D.session(f)
        session_ids = set()
        for q, p, m, mr in out:
            if p and q['fn'] == 'CreateObject' and q.get('what') == 'session create':
                session_ids.update(p.get('ids', []))
                for o in p.get('objects', []):   # session object template: name, OMS version, ServerSessionVersion (device identity)
                    if o['rid'] == 0x120:
                        x = t.get(0x120); x.update({'class': o['class'], 'flags': o['flags'], 'parent': 0})
                        for aid, v in o['attrs']:
                            if aid in (233, 301, 306): t.put_attr(0x120, aid, v)
            if not p or p.get('ret', 1) >> 63 or 'decode_error' in p: continue
            fn, target = q['fn'], q.get('target')
            if fn == 'Explore' and 'objects' in p:
                r = V.Reader(m, 18); relation = r.vlq(); rec = r.byte(); rf = r.byte(); wp = r.byte(); filt = m[r.i] != 0
                full = not filt and V.Reader(m, r.i + 1).vlq() == 0
                if relation: continue                                 # alarm instances (DAIs): runtime state, not configuration
                for o in p['objects']:
                    if filt: t.merge(o, target if not rec else None)
                    elif wp: t.merge(o, 201 if o['rid'] == 1 else None, full=full)
                    else: t.merge(o, p['parent'], full=full)
            elif fn == 'GetVarSubStreamed' and 'value' in p and target and not SESSION_LO <= target <= SESSION_HI:
                path = q.get('path') or []
                if p.get('stream'): continue                          # streamed (backup content, large blobs)
                if len(path) == 1: t.put_attr(target, path[0], p['value'])
                elif len(path) >= 2 and path[-1] < 0xfffffff0: t.struct_member(target, path, p['value'])
            elif fn == 'GetMultiVariables' and target and not SESSION_LO <= target <= SESSION_HI and q.get('addrs'):
                try:
                    for idx, v in gmv_items(mr):
                        a = q['addrs'][idx - 1]
                        if isinstance(a, int): t.put_attr(target, a, v)
                except Exception: pass
            elif fn == 'CreateObject' and q.get('objects') and target is not None:
                o = q['objects'][0]
                if SESSION_LO <= o['rid'] <= SESSION_HI or not p.get('ret', 0) == 0 and p.get('ret', 0) >> 63: continue
                t.merge(o, target, header=True, replace=True)
            elif fn == 'DeleteObject' and target and not SESSION_LO <= target <= SESSION_HI and target not in session_ids:
                t.deleted.add(target)
            elif fn in ('SetVariable',) and target in t.o and len(q.get('path') or []) == 1 and 'value' in q:
                t.put_attr(target, q['path'][0], q['value'])
    if not t.first:
        for rid in t.deleted: t.o.pop(rid, None)
    objs = []
    for rid, x in t.o.items():
        keep = lambda a: keep_secrets or a not in SECRET
        if x.get('explored'):   # full-Explore attributes in their order, then the hidden ones (read only)
            attrs = [[a, x['attrs'][a]] for a in x['explored'] if a in x['attrs'] and keep(a)]
            hidden = [[a, x['attrs'][a]] for a in x['aorder'] if a not in x['explored'] and keep(a)]
        else:
            attrs = [[a, x['attrs'][a]] for a in x['aorder'] if keep(a)]; hidden = []
        objs.append({'hidden': hidden, 'order': x.get('eorder', ''),'rid': rid, 'parent': x['parent'] if x['parent'] is not None else 0, 'class': x['class'] or 0, 'flags': x['flags'],
                     'aid': x['aid'], 'index': x['index'], 'attrs': attrs, 'links': x['links'], 'raw': x['raw'],
                     **({'class_unknown': True} if x['class'] is None else {})})
    return {'format': 'zomsp-device-2', 'objects': order(objs), 'bases': {}, 'live': {}}

def order(objs):
    """parents before children; objects whose parent is not in the tree come first.  Children go by RID, except where 'seq' gives
    the order: a class of the dictionary (rid 10000) must list its attributes first, then its relations"""
    by = {o['rid']: o for o in objs}; done = set(); out = []
    def visit(o, depth=0):
        if o['rid'] in done or depth > 32: return
        if o['parent'] in by and o['parent'] != o['rid']: visit(by[o['parent']], depth + 1)
        if o['rid'] in done: return
        done.add(o['rid']); out.append(o)
    for o in sorted(objs, key=lambda o: (o.get('seq', 0), o['rid'])): visit(o)
    return out

# ---------------------------------------------------------------------------------------------------------------- identity
def im0_fields(blob):
    """PNIO I&M0 record as PLCSIM reports it in 3753: u16 block type 0x20, u16 length, u8 u8 version, 54 bytes [P]"""
    b = bytes.fromhex(blob)
    if len(b) != 60 or b[:2] != b'\x00\x20': return None
    return b

def apply_identity(dev):
    ident = dev.get('identity') or {}
    if not ident: return
    def fixed(s, n): return s.encode('ascii')[:n].ljust(n, b' ')
    for o in dev['objects']:
        for a in o['attrs']:
            if a[0] == 3753 and a[1].get('t') == 'Blob' and 'v' in a[1]:
                b = im0_fields(a[1]['v'])
                if not b: continue
                b = bytearray(b); p = 6
                # payload: u16 vendor | 20 article | 16 serial | u16 hw rev | prefix + 3 fw bytes | u16 rev counter | u16 profile |
                #          u16 profile type | 2 im version | u16 im supported   (same layout as the older zOMSp device_config.py)
                if 'article_number' in ident: b[p + 2:p + 22] = fixed(ident['article_number'], 20)
                if 'serial_number' in ident: b[p + 22:p + 38] = fixed(ident['serial_number'], 16)
                if 'hardware_revision' in ident: b[p + 38:p + 40] = struct.pack('>H', ident['hardware_revision'])
                if 'firmware_prefix' in ident: b[p + 40] = ord(ident['firmware_prefix'][0])
                if 'firmware' in ident: b[p + 41:p + 44] = bytes(ident['firmware'])
                a[1] = {'t': 'Blob', 'k': a[1].get('k', 0), 'v': bytes(b).hex()}
            if a[0] == 306 and 'article_number' in ident:      # ServerVersion in the session create reply: "1;6ES7 ...;V2.9"
                for m in a[1].get('m', []):
                    if isinstance(m[1].get('v'), str):
                        m[1]['v'] = re.sub(r'(?<=;)6ES7 [0-9A-Z]{3}-[0-9A-Z]{5}-[0-9A-Z]{4}', ident['article_number'], m[1]['v'])
            if a[0] == 4114 and 'article_number' in ident and a[1].get('t') == 'Blob' and 'v' in a[1]:
                b = bytearray(bytes.fromhex(a[1]['v']))
                if len(b) == 60 and b[8:13] == b'6ES7 ': b[8:28] = fixed(ident['article_number'], 20); a[1]['v'] = bytes(b).hex()
            if a[0] == 4063 and a[1].get('t') == 'Blob' and 'v' in a[1]:
                b = bytearray(bytes.fromhex(a[1]['v']))
                if len(b) == 60 and b[:2] == b'\x00\x21':
                    if 'plant_designation' in ident: b[6:38] = fixed(ident['plant_designation'], 32)
                    if 'location_id' in ident: b[38:60] = fixed(ident['location_id'], 22)
                    a[1] = {'t': 'Blob', 'k': a[1].get('k', 0), 'v': bytes(b).hex()}

# ---------------------------------------------------------------------------------------------------------------- compile
def fields_of(o):
    """encoded fields (0xa3 / 0xa4 / raw sections) of one object, in their recorded order"""
    out = bytearray(); it = {'a': iter(o['attrs']), 'l': iter(o['links']), 'r': iter(o.get('raw', []))}
    order_ = o.get('order') or ('a' * len(o['attrs']) + 'l' * len(o['links']) + 'r' * len(o.get('raw', [])))
    used = {'a': 0, 'l': 0, 'r': 0}
    for k in order_:
        if k == 'c' or k not in it: continue
        x = next(it[k], None)
        if x is None: continue
        used[k] += 1
        if k == 'a': out += b'\xa3' + V.vlq(x[0]) + V.encode_value(x[1])
        elif k == 'l': out += b'\xa4' + V.vlq(x[0]) + int(x[1]).to_bytes(4, 'big')
        else:
            out += bytes([x[0]])
            for c in x[1]: c = bytes.fromhex(c); out += len(c).to_bytes(2, 'big') + c
            out += b'\x00\x00'
    for a_, v_ in o.get('hidden', []): out += b'\xa9' + V.vlq(a_) + V.encode_value(v_)
    for k, lst in (('a', o['attrs']), ('l', o['links']), ('r', o.get('raw', []))):   # anything the order string missed
        for x in lst[used[k]:]:
            if k == 'a': out += b'\xa3' + V.vlq(x[0]) + V.encode_value(x[1])
            elif k == 'l': out += b'\xa4' + V.vlq(x[0]) + int(x[1]).to_bytes(4, 'big')
    return bytes(out)

def num(x): return int(x, 0) if isinstance(x, str) else int(x)

def compile_image(dev):
    apply_identity(dev)
    objs = order([dict(o, rid=num(o['rid']), parent=num(o['parent'])) for o in dev['objects']])
    out = bytearray(b'ZDEV' + struct.pack('<II', 1, len(objs)))
    for o in objs:
        f = fields_of(o)
        out += struct.pack('<7I', o['rid'], o['parent'], num(o['class']), num(o['flags']), num(o['aid']), num(o.get('index', 0)), len(f)) + f
    bases = dev.get('bases') or {}
    out += struct.pack('<I', len(bases))
    for c, b in bases.items(): out += struct.pack('<II', num(c), num(b))
    return bytes(out)

# ---------------------------------------------------------------------------------------------------------------- wire <-> store
def wire_object(rid, cls, flags, attrs=(), links=(), aid=0):
    """build a wire PObject from (aid, encoded value) pairs"""
    out = bytearray(b'\xa1' + rid.to_bytes(4, 'big') + V.vlq(cls) + V.vlq(flags) + V.vlq(aid))
    for a, raw in attrs: out += b'\xa3' + V.vlq(a) + raw
    for a, t in links: out += b'\xa4' + V.vlq(a) + t.to_bytes(4, 'big')
    return bytes(out + b'\xa2')

def wire_to_store(pobject):
    """wire PObject (a1 rid class flags aid ...) -> our flash / payload object format (a6 rid flags ...; nested a1 class id flags):
    attribute, relation and member-table bytes are identical in both (store format: src/oms.zig)"""
    o = V.decode_object(V.Reader(pobject))
    def body(x, top):
        if top: head = b'\xa6' + x['rid'].to_bytes(4, 'big') + bytes([x['flags'] & 0xff])
        else: head = b'\xa1' + V.vlq(x['class']) + x['rid'].to_bytes(4, 'big') + bytes([x['flags'] & 0xff])
        f = bytearray()
        it = {'a': iter(x['attrs']), 'l': iter(x['links']), 'c': iter(x['children']), 'r': iter(x.get('raw', []))}
        for k in x['order']:
            y = next(it[k])
            if k == 'a': f += b'\xa3' + V.vlq(y[0]) + V.encode_value(y[1])
            elif k == 'l': f += b'\xa4' + V.vlq(y[0]) + y[1].to_bytes(4, 'big')
            elif k == 'r':
                f += bytes([y[0]])
                for c in y[1]: c = bytes.fromhex(c); f += len(c).to_bytes(2, 'big') + c
                f += b'\x00\x00'
            else: f += body(y, False)
        return head + bytes(f) + (b'' if top else b'\xa2')
    return body(o, True)

def class_of_rid(rid):
    """class of a program object from its RID (src/oms.zig classOfRid); the device tree's own class wins where it is known"""
    return (rid >> 16) & 0x7fff if rid & 0x80000000 else rid

def store_objects(data):
    """split our flash / payload stream (src/oms.zig format) into top-level objects: (rid, flags, raw bytes)"""
    out = []; i = 0
    while i < len(data):
        if data[i] == 0: i += 1; continue
        if data[i] != 0xa6: raise ValueError('store object tag 0x%x at %d' % (data[i], i))
        start = i; rid = int.from_bytes(data[i + 1:i + 5], 'big'); flags = data[i + 5]; i += 6; depth = 0
        r = V.Reader(data, i)
        while r.i < len(data):
            t = data[r.i]
            if t == 0xa6 and depth == 0: break
            if t == 0 and depth == 0: break
            r.i += 1
            if t == 0xa3: r.vlq(); V.decode_value(r)
            elif t == 0xa4: r.vlq(); r.take(4)
            elif t == 0xa1: r.vlq(); r.take(4); r.byte(); depth += 1
            elif t == 0xa2: depth = max(0, depth - 1)
            elif t == 0xaf:
                n = r.byte(); r.take(n); break   # <u8 n> <n bytes>: vPLC writes n=0, apax hwld fills it with a per-object digest [P]
            elif t in (0xab, 0xac):
                while True:
                    n = int.from_bytes(r.take(2), 'big')
                    if n == 0: break
                    r.take(n)
            else: raise ValueError('store field tag 0x%x at %d' % (t, r.i - 1))
        i = r.i
        out.append((rid, flags, data[start:i]))
    return out

def store_to_wire(raw, cls=None):
    """one store object -> wire PObject (inverse of wire_to_store)"""
    rid = int.from_bytes(raw[1:5], 'big'); flags = raw[5]
    out = bytearray(b'\xa1' + rid.to_bytes(4, 'big') + V.vlq(cls if cls is not None else class_of_rid(rid)) + V.vlq(flags) + b'\x00')
    r = V.Reader(raw, 6); depth = 0
    while r.i < len(raw):
        t = raw[r.i]; s = r.i; r.i += 1
        if t == 0xa3: r.vlq(); V.decode_value(r); out += raw[s:r.i]
        elif t == 0xa4: r.vlq(); r.take(4); out += raw[s:r.i]
        elif t == 0xa1:
            c = r.vlq(); i = r.u32(); f = r.byte(); depth += 1
            out += b'\xa1' + i.to_bytes(4, 'big') + V.vlq(c) + V.vlq(f) + b'\x00'
        elif t == 0xa2: depth -= 1; out += b'\xa2'
        elif t == 0xaf: n = r.byte(); r.take(n); break
        elif t in (0xab, 0xac):
            while True:
                n = int.from_bytes(r.take(2), 'big')
                if n == 0: break
                r.take(n)
            out += raw[s:r.i]
        else: raise ValueError('store field tag 0x%x' % t)
    out += b'\xa2' * (depth + 1)
    return bytes(out)

def object_wire(o):
    """device JSON object (no children) -> wire PObject"""
    return (b'\xa1' + num(o['rid']).to_bytes(4, 'big') + V.vlq(num(o['class'])) + V.vlq(num(o['flags'])) + V.vlq(num(o['aid'])) +
            (V.vlq(num(o.get('index', 0))) if num(o['aid']) else b'') + fields_of(o) + b'\xa2')

def subtree_wire(dev, rid):
    """wire PObject of a device JSON object with its children"""
    by = {}
    for o in dev['objects']: by.setdefault(num(o['parent']), []).append(o)
    obj = {num(o['rid']): o for o in dev['objects']}
    def build(r):
        w = object_wire(obj[r])
        kids = b''.join(build(num(c['rid'])) for c in by.get(r, []) if num(c['rid']) != r)
        return w[:-1] + kids + b'\xa2'
    return build(rid)

def json_object(pobject, parent):
    """wire PObject -> list of device JSON objects (parent first)"""
    out = []
    def walk(o, par):
        out.append({'rid': o['rid'], 'parent': par, 'class': o['class'], 'flags': o['flags'], 'aid': o['aid'], 'index': o.get('index', 0),
                    'attrs': o['attrs'], 'links': o['links'], 'raw': o.get('raw', []), 'order': ''.join(k for k in o['order'] if k != 'c')})
        for c in o['children']: walk(c, o['rid'])
    walk(V.decode_object(V.Reader(pobject)), parent)
    return out

# ---------------------------------------------------------------------------------------------------------------- cli
def show(dev, attrs=False):
    by = {}
    for o in dev['objects']: by.setdefault(num(o['parent']), []).append(o)
    rids = {num(o['rid']) for o in dev['objects']}
    def name(o):
        n = [v for a, v in o['attrs'] if a == 233]
        return n[0].get('v') if n else ''
    def walk(parent, depth):
        for o in by.get(parent, []):
            print('%s0x%x class %d%s %r (%d attrs%s)' % ('  ' * depth, num(o['rid']), num(o['class']), ' ?' if o.get('class_unknown') else '', name(o),
                  len(o['attrs']), ', %d links' % len(o['links']) if o['links'] else ''))
            if attrs:
                for a, v in o['attrs']: print('%s    %d = %s' % ('  ' * depth, a, V.pretty(v)[:100]))
            walk(num(o['rid']), depth + 1)
    for top in sorted(p for p in by if p not in rids): walk(top, 0)

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest='cmd', required=True)
    e = sub.add_parser('extract'); e.add_argument('files', nargs='+'); e.add_argument('-o', required=True); e.add_argument('--keep-secrets', action='store_true')
    c = sub.add_parser('compile'); c.add_argument('json'); c.add_argument('-o', required=True)
    s = sub.add_parser('show'); s.add_argument('json'); s.add_argument('--attrs', action='store_true')
    a = ap.parse_args()
    if a.cmd == 'extract':
        files = []
        for f in a.files:
            files += [l for l in open(f).read().split()] if f.endswith('.txt') else [f]
        dev = extract(files, a.keep_secrets); dev['source'] = '%d capture files' % len(files)
        json.dump(dev, open(a.o, 'w'), indent=1)
        print('%d objects, %d attributes, %d links -> %s' % (len(dev['objects']), sum(len(o['attrs']) for o in dev['objects']), sum(len(o['links']) for o in dev['objects']), a.o))
    elif a.cmd == 'compile':
        img = compile_image(json.load(open(a.json))); open(a.o, 'wb').write(img); print('%d bytes -> %s' % (len(img), a.o))
    else: show(json.load(open(a.json)), a.attrs)
