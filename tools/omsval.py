# -*- coding: ascii -*-
"""S7CommPlus / OMSp value (PValue) and object (PObject) codec <-> readable JSON. Lossless: encode(decode(raw)) == raw.

Value JSON:  {"t": TYPE, "v": value}            scalar
             {"t": TYPE, "a": 16|32, "v": [...]} array (flags 0x10) / address array (0x20)
             {"t": TYPE, "sparse": [[index, value], ...]}   sparse array (flags 0x40)
             {"t": "Struct", "id": N, "m": [[member_id, VALUE], ...]}
             {"t": "PackedStruct", "id": N, "hex": "..."}  (struct ids 0x9000_0000.., 0x0200_0000..: opaque packed body)
             {"t": "Blob", "v": "hex", "k": 0|1}  ;  {"t": "WString", "v": "text"}
Object JSON: {"rid": N, "class": N, "flags": N, "aid": N, "attrs": [[aid, VALUE], ...], "links": [[aid, rid], ...],
              "children": [OBJECT, ...], "order": ["a", "l", "c", ...]}   ("order" keeps the original field order)
"""
import struct

TYPES = {0: 'Null', 1: 'Bool', 2: 'USInt', 3: 'UInt', 4: 'UDInt', 5: 'ULInt', 6: 'SInt', 7: 'Int', 8: 'DInt', 9: 'LInt',
         0x0a: 'Byte', 0x0b: 'Word', 0x0c: 'DWord', 0x0d: 'LWord', 0x0e: 'Real', 0x0f: 'LReal', 0x10: 'Timestamp',
         0x11: 'Timespan', 0x12: 'RID', 0x13: 'AID', 0x14: 'Blob', 0x15: 'WString', 0x16: 'Variant', 0x17: 'Struct'}
CODES = {v: k for k, v in TYPES.items()}

class Reader:
    def __init__(self, data, offset=0): self.d = data; self.i = offset
    def byte(self):
        b = self.d[self.i]; self.i += 1; return b
    def take(self, n):
        if self.i + n > len(self.d): raise IndexError('truncated')
        b = self.d[self.i:self.i + n]; self.i += n; return b
    def vlq(self):
        v = 0
        for k in range(9):
            x = self.byte()
            if k == 8: return (v << 8) | x
            v = (v << 7) | (x & 0x7f)
            if not x & 0x80: return v
        return v
    def signed(self, bits):
        o = self.byte(); r = (o & 0x3f) - (64 if o & 0x40 else 0); n = 1; mx = 5 if bits == 32 else 9
        while o & 0x80:
            if n == mx: raise ValueError('signed overflow')
            o = self.byte(); w = 8 if (bits == 64 and n == 8) else 7
            r = (r << w) + (o & (0xff if w == 8 else 0x7f)); n += 1
            if w == 8: break
        return r
    def u32(self): return int.from_bytes(self.take(4), 'big')

def vlq(v):
    if v < 0: raise ValueError('vlq < 0')
    if v >= 1 << 56:   # 8 groups of 7 bits + a full last byte
        out = [v & 0xff]; v >>= 8
        for _ in range(8): out.append(0x80 | (v & 0x7f)); v >>= 7
        return bytes(reversed(out))
    out = [v & 0x7f]; v >>= 7
    while v: out.append(0x80 | (v & 0x7f)); v >>= 7
    return bytes(reversed(out))

def svlq(v, bits=32):
    """signed VLQ, minimal length (first byte: continuation, sign, 6 bits)"""
    for n in range(1, (5 if bits == 32 else 9) + 1):
        if bits == 64 and n == 9:
            width = 6 + 7 * 7 + 8
        else:
            width = 6 + 7 * (n - 1)
        if -(1 << width) <= v < (1 << width):
            u = v & ((1 << (width + 1)) - 1)
            if bits == 64 and n == 9:
                out = [u & 0xff]; u >>= 8
                for _ in range(7): out.append(0x80 | (u & 0x7f)); u >>= 7
                out.append(0x80 | (u & 0x7f)); return bytes(reversed(out))
            groups = [u & 0x7f]; u >>= 7
            for _ in range(n - 1): groups.append(u & 0x7f); u >>= 7
            groups.reverse()
            return bytes((g | 0x80) if k < n - 1 else g for k, g in enumerate(groups))
    raise ValueError('signed out of range')

def _scalar(r, kind):
    if kind == 0: return None
    if kind in (1, 2, 6, 0x0a):
        b = r.byte(); return (b != 0 if kind == 1 and b in (0, 1) else (b - 256 if kind == 6 and b > 127 else b))
    if kind in (3, 7, 0x0b):
        v = int.from_bytes(r.take(2), 'big'); return v - 65536 if kind == 7 and v > 32767 else v
    if kind in (4, 5, 0x13): return r.vlq()
    if kind == 8: return r.signed(32)
    if kind in (9, 0x11): return r.signed(64)
    if kind == 0x0e: return struct.unpack('>f', r.take(4))[0]
    if kind in (0x0c, 0x12): return r.u32()
    if kind == 0x0f: return struct.unpack('>d', r.take(8))[0]
    if kind in (0x0d, 0x10): return int.from_bytes(r.take(8), 'big')
    raise ValueError('scalar type 0x%x' % kind)

def _enc_scalar(kind, v):
    if kind == 0: return b''
    if kind == 1: return bytes([int(v)])
    if kind in (2, 0x0a): return bytes([v])
    if kind == 6: return bytes([v & 0xff])
    if kind in (3, 0x0b): return v.to_bytes(2, 'big')
    if kind == 7: return (v & 0xffff).to_bytes(2, 'big')
    if kind in (4, 5, 0x13): return vlq(v)
    if kind == 8: return svlq(v, 32)
    if kind in (9, 0x11): return svlq(v, 64)
    if kind == 0x0e: return struct.pack('>f', v)
    if kind in (0x0c, 0x12): return v.to_bytes(4, 'big')
    if kind == 0x0f: return struct.pack('>d', v)
    if kind in (0x0d, 0x10): return v.to_bytes(8, 'big')
    raise ValueError('scalar type 0x%x' % kind)

def _bool_exact(r, kind, v):
    return v

def decode_value(r, depth=0):
    if depth > 16: raise ValueError('depth')
    flags = r.byte(); kind = r.byte(); t = TYPES.get(kind)
    if t is None: raise ValueError('type 0x%x' % kind)
    if flags == 0x40:
        items = []
        while True:
            idx = r.vlq()
            if idx == 0: break
            if kind == 0x14: k = r.vlq(); items.append([idx, {'k': k, 'v': r.take(r.vlq()).hex()}])
            elif kind == 0x15: items.append([idx, r.take(r.vlq()).decode('utf-8', 'surrogateescape')])
            elif kind == 0x16: items.append([idx, decode_value(r, depth + 1)])
            else: items.append([idx, _scalar(r, kind)])
        return {'t': t, 'sparse': items}
    if flags in (0x10, 0x20):
        n = r.vlq(); out = []
        for _ in range(n):
            if kind == 0x14: k = r.vlq(); out.append({'k': k, 'v': r.take(r.vlq()).hex()})
            elif kind == 0x15: out.append(r.take(r.vlq()).decode('utf-8', 'surrogateescape'))
            elif kind in (0x16, 0x17): out.append(decode_value(r, depth + 1))
            elif kind == 1: out.append(r.byte())
            else: out.append(_scalar(r, kind))
        return {'t': t, 'a': flags, 'v': out}
    if flags != 0: raise ValueError('flags 0x%x' % flags)
    if kind == 0x14:
        k = r.vlq()
        if k > 1:   # blob container: root id, 9 header bytes, then id/value members up to 0 [P: TIA HW download]
            hdr = r.take(9).hex(); members = []
            while True:
                key = r.vlq()
                if key == 0: break
                members.append([key, decode_value(r, depth + 1)])
            return {'t': 'Blob', 'k': k, 'hdr': hdr, 'm': members}
        return {'t': 'Blob', 'k': k, 'v': r.take(r.vlq()).hex()}
    if kind == 0x15: return {'t': 'WString', 'v': r.take(r.vlq()).decode('utf-8', 'surrogateescape')}
    if kind == 0x16: return {'t': 'Variant', 'v': decode_value(r, depth + 1)}
    if kind == 0x17:
        sid = r.u32()
        if (0x90000000 < sid < 0x9fffffff) or (0x02000000 < sid < 0x02ffffff):
            start = r.i; r.take(8); tf = r.vlq(); ln = r.vlq()
            if tf & 0x400: ln = r.vlq()
            r.take(ln)
            return {'t': 'PackedStruct', 'id': sid, 'hex': r.d[start:r.i].hex()}
        members = []
        while True:
            key = r.vlq()
            if key == 0: break
            members.append([key, decode_value(r, depth + 1)])
        return {'t': 'Struct', 'id': sid, 'm': members}
    if kind == 1:
        b = r.byte(); return {'t': 'Bool', 'v': b}
    return {'t': t, 'v': _scalar(r, kind)}

def encode_value(j):
    t = j['t']
    if t == 'PackedStruct': return b'\x00\x17' + j['id'].to_bytes(4, 'big') + bytes.fromhex(j['hex'])
    kind = CODES[t]
    if 'sparse' in j:
        out = bytearray(b'\x40' + bytes([kind]))
        for idx, v in j['sparse']:
            out += vlq(idx)
            if kind == 0x14: b = bytes.fromhex(v['v']); out += vlq(v['k']) + vlq(len(b)) + b
            elif kind == 0x15: b = v.encode('utf-8', 'surrogateescape'); out += vlq(len(b)) + b
            elif kind == 0x16: out += encode_value(v)
            else: out += _enc_scalar(kind, v)
        return bytes(out + b'\x00')
    if 'a' in j:
        out = bytearray(bytes([j['a'], kind]) + vlq(len(j['v'])))
        for v in j['v']:
            if kind == 0x14: b = bytes.fromhex(v['v']); out += vlq(v['k']) + vlq(len(b)) + b
            elif kind == 0x15: b = v.encode('utf-8', 'surrogateescape'); out += vlq(len(b)) + b
            elif kind in (0x16, 0x17): out += encode_value(v)
            elif kind == 1: out += bytes([v])
            else: out += _enc_scalar(kind, v)
        return bytes(out)
    if kind == 0x14:
        if 'm' in j:
            out = bytearray(b'\x00\x14' + vlq(j['k']) + bytes.fromhex(j['hdr']))
            for key, v in j['m']: out += vlq(key) + encode_value(v)
            return bytes(out + b'\x00')
        b = bytes.fromhex(j['v']); return b'\x00\x14' + vlq(j.get('k', 0)) + vlq(len(b)) + b
    if kind == 0x15:
        b = j['v'].encode('utf-8', 'surrogateescape'); return b'\x00\x15' + vlq(len(b)) + b
    if kind == 0x16: return b'\x00\x16' + encode_value(j['v'])
    if kind == 0x17:
        out = bytearray(b'\x00\x17' + j['id'].to_bytes(4, 'big'))
        for key, v in j['m']: out += vlq(key) + encode_value(v)
        return bytes(out + b'\x00')
    if kind == 1: return b'\x00\x01' + bytes([int(j['v'])])
    return b'\x00' + bytes([kind]) + _enc_scalar(kind, j['v'])

def value(raw):
    r = Reader(raw); v = decode_value(r)
    if r.i != len(raw): raise ValueError('trailing bytes after value')
    return v

def decode_object(r, depth=0):
    if r.byte() != 0xa1: raise ValueError('object start')
    o = {'rid': r.u32(), 'class': r.vlq(), 'flags': r.vlq(), 'aid': r.vlq()}
    if o['aid']: o['index'] = r.vlq()     # nonzero AID (e.g. 2393) is followed by one more VLQ (0, 254) [P: PLCSIM Explore replies]
    o.update({'attrs': [], 'links': [], 'children': [], 'order': []})
    while True:
        tag = r.byte()
        if tag == 0xa2: return o
        if tag == 0xa1:
            r.i -= 1; o['children'].append(decode_object(r, depth + 1)); o['order'].append('c')
        elif tag == 0xa3:
            aid = r.vlq(); o['attrs'].append([aid, decode_value(r)]); o['order'].append('a')
        elif tag == 0xa4:
            aid = r.vlq(); o['links'].append([aid, r.u32()]); o['order'].append('l')
        elif tag in (0xab, 0xac):   # raw section: tag, then chunks (u16 BE length, bytes) up to a zero length [P: TIA downloads]
            chunks = []
            while True:
                n = int.from_bytes(r.take(2), 'big')
                if n == 0: break
                chunks.append(r.take(n).hex())
            o.setdefault('raw', []).append([tag, chunks]); o['order'].append('r')
        else: raise ValueError('object tag 0x%x at %d' % (tag, r.i - 1))

def encode_object(o):
    out = bytearray(b'\xa1' + o['rid'].to_bytes(4, 'big') + vlq(o['class']) + vlq(o['flags']) + vlq(o['aid']) + (vlq(o.get('index', 0)) if o['aid'] else b''))
    it = {'a': iter(o['attrs']), 'l': iter(o['links']), 'c': iter(o['children']), 'r': iter(o.get('raw', []))}
    order = o.get('order') or (['a'] * len(o['attrs']) + ['l'] * len(o['links']) + ['c'] * len(o['children']))
    for k in order:
        x = next(it[k])
        if k == 'a': out += b'\xa3' + vlq(x[0]) + encode_value(x[1])
        elif k == 'l': out += b'\xa4' + vlq(x[0]) + x[1].to_bytes(4, 'big')
        elif k == 'r':
            out += bytes([x[0]])
            for c in x[1]: c = bytes.fromhex(c); out += len(c).to_bytes(2, 'big') + c
            out += b'\x00\x00'
        else: out += encode_object(x)
    return bytes(out + b'\xa2')

def pretty(j, depth=0):
    """short human form of a value"""
    t = j.get('t')
    if t == 'Struct': return 'Struct#%d{%s}' % (j['id'], ', '.join('%d:%s' % (k, pretty(v)) for k, v in j['m'][:12]))
    if t == 'PackedStruct': return 'Packed#%x[%d B]' % (j['id'], len(j['hex']) // 2)
    if 'sparse' in j: return '%s{%s}' % (t, ', '.join('%d:%s' % (a, (pretty(b) if isinstance(b, dict) and 't' in b else repr(b))[:40]) for a, b in j['sparse'][:8]))
    if 'a' in j: return '%s[%d]%s' % (t, len(j['v']), [x if not isinstance(x, dict) else (pretty(x) if 't' in x else 'blob%d' % (len(x['v']) // 2)) for x in j['v'][:8]])
    if t == 'Blob' and 'm' in j: return 'BlobC#%d{%s}' % (j['k'], ', '.join('%d:%s' % (k, pretty(v)) for k, v in j['m'][:8]))
    if t == 'Blob': return 'Blob[%d]%s' % (len(j['v']) // 2, (' ' + j['v'][:48]) if j['v'] else '')
    if 'sparse' in j: return '%s{%s}' % (t, ', '.join('%d:%r' % (a, b) for a, b in j['sparse'][:8]))
    if 'a' in j: return '%s[%d]%r' % (t, len(j['v']), j['v'][:8])
    return '%s %r' % (t, j.get('v'))
