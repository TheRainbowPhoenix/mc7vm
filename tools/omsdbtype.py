# -*- coding: ascii -*-
"""Decode an optimized-DB member table (type description object, RID = ValueInitial.description_rid, stored in OMSSTORE/00000219)
and print every member's value from the DB's ValueInitial blobs (classic/retain/volatile), arrays / structs / UDTs flattened.
Usage: python3 tools/omsdbtype.py PATH/TO/fatInt [DB_NAME]

Layout from PLCSIM data [P] (TestDebug_new_udt: Array[0..3] of Int, Array[0..9] of Bool, Struct, UDT, each non-retain and retain):
  table   := 'ab 00 <u16> 00 00 80' entry* ; between entries a 2-byte filler '00 xx' may appear
  entry   := u32 lid | u32 name hash | u8 softdatatype | u8 flags | u8 b10 | u8 b11 | tail
  flags   := high nibble = base + ext, low nibble 0xa (0xe seen in other tables); base 8 in a DB's own table, 1 in a struct/UDT table
  ext 0   (16 B): u16 offset | u16 t_com   (struct / UDT table: u16 t_com | u16 offset)
  ext 1   (24 B, String): u16 a | u16 b (maxlen and byte size; the order differs between DB and struct tables) | u32 offset | u32 t_com
  ext 2   (32 B, Array):  u32 0 | u32 offset | u32 t_com | i32 lower bound | u32 count      (element type = softdatatype)
            the first u32 is u16 maxlen | u16 element size for an array of String (0 for scalars)
  ext 3   (80 B, multi-dim Array): as ext 2 with the total count, then i32 lower bound[6] | u32 count[6], innermost dimension first
  ext 4   (44 B, Struct / UDT, type 0x11): u32 0 | u32 offset | u32 t_com | u32 type RID | u64 (struct: time stamp, UDT: 0) | u64 0
  ext 5   (60 B, Array of Struct / UDT): u32 0 | offset | t_com | i32 lower bound | count | u32 classic element size |
            u32 optimized element size | u32 type RID | 16 zero bytes          (TestDebug 2026-12-19: Array[0..1] of "User_data_type_1")
  ext 6   (108 B, multi-dim Array of Struct / UDT): ext 3 fields, then classic size | optimized size | RID | 16 zero bytes  (Project4)
  multi-dim Bool arrays: each innermost row bit-packed from a byte boundary (optimized: seen; classic: assumed the same, [I])
  bit byte X: b11 in a DB table (bit 7 = retain blob), b10 in a struct table (bit 7 always set); bits 4-6 classic bit, bits 0-2 bit.
  Bool arrays are bit-packed in both layouts (element i = bit X+i); struct members are relative to the struct's offset / t_com."""
import os, sys, glob, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import omsstore
TYPES = {0x01: 'Bool', 0x02: 'Byte', 0x03: 'Char', 0x04: 'Word', 0x05: 'Int', 0x06: 'DWord', 0x07: 'DInt', 0x08: 'Real', 0x13: 'String',
         0x11: 'Struct', 0x30: 'LReal', 0x34: 'USInt', 0x35: 'UInt', 0x36: 'UDInt', 0x37: 'SInt'}
SIZE = {0x02: 1, 0x03: 1, 0x34: 1, 0x37: 1, 0x04: 2, 0x05: 2, 0x35: 2, 0x06: 4, 0x07: 4, 0x08: 4, 0x36: 4, 0x30: 8}
EXT_LEN = {0: 16, 1: 24, 2: 32, 3: 80, 4: 44, 5: 60, 6: 108}

SOURCES = None   # list of raw OMS byte buffers (a download payload) to search instead of a store directory

def find_type(store, rid):
    hdr = b'\xa6' + struct.pack('>I', rid)
    for d in (SOURCES or []):
        i = d.find(hdr)
        if i >= 0: return d, i
    if store is None: raise KeyError(hex(rid))
    for f in sorted(glob.glob(os.path.join(store, '*', '*', '*'))):   # PLCSIM: 00000219/0|1/...; vPLC flash: any class folder
        if os.path.basename(f).startswith('HIERARCHY'): continue
        d = open(f, 'rb').read(); i = d.find(hdr)
        if i >= 0: return d, i
    raise KeyError(hex(rid))

def entries(d, i):
    """raw entries of the first member table after offset i"""
    j = d.find(b'\xab\x00', i); p = d.find(b'\x80', j + 2) + 1
    out = []; prev = 0
    while p + 16 <= len(d):
        lid = struct.unpack('<I', d[p:p+4])[0]; fl = d[p+9]
        if not (prev < lid < 0x10000 and fl & 0x0f in (0x0a, 0x0e) and (fl >> 4) in (1, 2, 3, 4, 5, 6, 7, 8, 9, 0xa, 0xb, 0xc, 0xd, 0xe)):
            if prev and d[p] == 0 and p + 18 <= len(d):
                l2 = struct.unpack('<I', d[p+2:p+6])[0]
                if prev < l2 < prev + 0x40: p += 2; continue            # 2-byte filler
            break
        top = fl >> 4 >= 8; ext = (fl >> 4) - (8 if top else 1); n = EXT_LEN.get(ext)
        if n is None or p + n > len(d): break
        e = dict(lid=lid, hash=d[p+4:p+8].hex(), t=d[p+8], ext=ext, x=d[p+11] if top else d[p+10], top=top)
        if ext == 0:   # DB table: offset, t_com; struct / UDT table: t_com, offset (seen where the two layouts differ: the UDT)
            a, b = struct.unpack('<HH', d[p+12:p+16]); e['off'], e['tcom'] = (a, b) if top else (b, a)
        elif ext == 1:
            a, b = struct.unpack('<HH', d[p+12:p+16]); e['maxlen'] = min(a, b); e['off'], e['tcom'] = struct.unpack('<II', d[p+16:p+24])
        elif ext in (2, 3):
            a, b = struct.unpack('<HH', d[p+12:p+16]); e['maxlen'], e['stride'] = min(a, b), max(a, b)     # String elements; 0, 0 otherwise
            e['off'], e['tcom'], e['lb'], e['count'] = struct.unpack('<IIiI', d[p+16:p+32])
            if ext == 3:
                lbs = struct.unpack('<6i', d[p+32:p+56]); cnt = struct.unpack('<6I', d[p+56:p+80])
                e['dims'] = [(lbs[k], cnt[k]) for k in range(6) if cnt[k]][::-1]              # stored innermost first -> declaration order
        elif ext == 6:   # multi-dim array of Struct / UDT: ext 3 layout, then classic size | optimized size | RID | 16 x 0
            e['off'], e['tcom'], e['lb'], e['count'] = struct.unpack('<IIiI', d[p+16:p+32])
            lbs = struct.unpack('<6i', d[p+32:p+56]); cnt = struct.unpack('<6I', d[p+56:p+80])
            e['dims'] = [(lbs[k], cnt[k]) for k in range(6) if cnt[k]][::-1]
            e['csize'], e['osize'], e['rid'] = struct.unpack('<III', d[p+80:p+92])
        elif ext == 5: e['off'], e['tcom'], e['lb'], e['count'], e['csize'], e['osize'], e['rid'] = struct.unpack('<IIiIIII', d[p+16:p+44])
        elif ext == 4: e['off'], e['tcom'], e['rid'] = struct.unpack('<III', d[p+16:p+28])
        out.append(e); prev = lid; p += n
    return out

def flatten(store, rid, path='', off=0, tcom=0, section=None, depth=0):
    """leaf members: dict(path, type, section, offset, bit, t_com, t_com_bit, maxlen)"""
    d, i = find_type(store, rid); leaves = []
    for e in entries(d, i):
        sec = section or ('retain' if e['x'] & 0x80 else 'volatile')
        name = path + ('.' if path else '') + ('m%02x' % e['lid'])
        base, tb = off + e['off'], tcom + e['tcom']; bit, tbit = e['x'] & 7, (e['x'] >> 4) & 7
        leaf = lambda n, o, b, t, tb_, ml=0: leaves.append(dict(path=n, type=TYPES.get(e['t'], '%#x' % e['t']), section=sec, offset=o, bit=b, t_com=t, t_com_bit=tb_, maxlen=ml, hash=e['hash']))
        if e['ext'] == 4:
            if depth < 8: leaves += flatten(store, e['rid'], name, base, tb, sec, depth + 1)
        elif e['ext'] in (5, 6):                     # array of Struct / UDT: element k at offset + k * optimized size, t_com + k * classic size
            dims = e.get('dims') or [(e['lb'], e['count'])]; subs = [[]]
            for lb, n in dims: subs = [x + [lb + i] for x in subs for i in range(n)]
            for k, sub in enumerate(subs):
                if depth < 8: leaves += flatten(store, e['rid'], '%s[%s]' % (name, ','.join(map(str, sub))), base + k * e['osize'], tb + k * e['csize'], sec, depth + 1)
        elif e['ext'] in (2, 3):
            dims = e.get('dims') or [(e['lb'], e['count'])]
            subs = [[]]
            for lb, n in dims: subs = [x + [lb + i] for x in subs for i in range(n)]       # row-major, last subscript fastest
            for k, sub in enumerate(subs):
                n = '%s[%s]' % (name, ','.join(map(str, sub)))
                if e['t'] == 1:    # Bool: bit-packed; with several dimensions every innermost row starts on a byte (Project4 matric_bool)
                    inner = dims[-1][1] if len(dims) > 1 else e['count']; row, col = divmod(k, inner); rb = (inner + 7) // 8 if len(dims) > 1 else 0
                    leaf(n, base + row * rb + (bit + col) // 8, (bit + col) % 8, tb + row * rb + (tbit + col) // 8, (tbit + col) % 8)
                elif e['t'] == 0x13 and e['stride']: leaf(n, base + k * e['stride'], 0, tb + k * e['stride'], 0, e['maxlen'])
                elif e['t'] in SIZE: s_ = SIZE[e['t']]; leaf(n, base + k * s_, 0, tb + k * s_, 0)
                else: leaf(n + '?', base, 0, tb, 0)
        elif e['ext'] == 1: leaf(name, base, 0, tb, 0, e['maxlen'])
        else: leaf(name, base, bit, tb, tbit)
    return leaves

def value(m, blob):
    o, t = m['offset'], m['type']
    if o >= len(blob): return None
    if t == 'Bool': return bool(blob[o] >> m['bit'] & 1)
    if t == 'String': return '%r (max %d)' % (blob[o+2:o+2+blob[o+1]].decode('latin1'), blob[o])
    f = {'Real': '>f', 'Int': '>h', 'DInt': '>i', 'Byte': '>B', 'USInt': '>B', 'SInt': '>b', 'Word': '>H', 'UInt': '>H', 'DWord': '>I', 'UDInt': '>I', 'LReal': '>d', 'Char': '>c'}.get(t)
    if not f: return None
    v = struct.unpack(f, blob[o:o+struct.calcsize(f)])[0]
    return round(v, 4) if isinstance(v, float) else ('16#%02X' % v if t == 'Byte' else v)

def main(root, want=None):
    store = os.path.join(root, 'SIMATIC.S7S', 'OMSSTORE')
    for f in glob.glob(os.path.join(store, '00000A0E', '0', '*')):
        for o in omsstore.objects(open(f, 'rb').read()):
            A = dict(o['attrs']); name = A[0xe9][2]
            if want and name != want: continue
            vi = dict(A[0x9f4][2][2]); rid = vi[1][2]
            blobs = {'classic': vi[3][2], 'retain': vi[4][2], 'volatile': vi[5][2]}
            try: ms = flatten(store, rid)
            except KeyError as e: print('%s: no type description %s' % (name, e)); continue
            print('%s  rid=%#x  classic=%dB retain=%dB volatile=%dB  leaves=%d' % (name, rid, *(len(blobs[k]) for k in ('classic', 'retain', 'volatile')), len(ms)))
            for m in ms:
                print('  %-14s %-6s %-8s off %#05x.%d  t_com %#05x.%d  = %s' % (m['path'], m['type'], m['section'], m['offset'], m['bit'], m['t_com'], m['t_com_bit'], value(m, blobs[m['section']])))
if __name__ == '__main__': main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)


def tree(store, rid, tcom=0, off=0, section=None, depth=0):
    """Member tree of type description `rid` for path resolution: {lid: node}. Node keys: kind (scalar|string|array|struct), type,
    section, offset / bit (optimized blob), t_com / t_com_bit (classic view, absolute), maxlen, dims [(lower, count)], elem (array:
    element node factory args), children (struct).  Array elements are addressed by 1-based position (row-major) [I]."""
    d, i = find_type(store, rid); out = {}
    for e in entries(d, i):
        sec = section or ('retain' if e['x'] & 0x80 else 'volatile')
        base, tb = off + e['off'], tcom + e['tcom']; bit, tbit = e['x'] & 7, (e['x'] >> 4) & 7
        n = dict(lid=e['lid'], type=TYPES.get(e['t'], '%#x' % e['t']), t=e['t'], section=sec, offset=base, bit=bit, t_com=tb, t_com_bit=tbit)
        if e['ext'] == 4:
            n.update(kind='struct', rid=e['rid'], children=tree(store, e['rid'], tb, base, sec, depth + 1) if depth < 8 else {})
        elif e['ext'] in (5, 6):
            n.update(kind='array', dims=e.get('dims') or [(e['lb'], e['count'])], count=e['count'], elem='struct', rid=e['rid'], osize=e['osize'], csize=e['csize'])
        elif e['ext'] in (2, 3):
            n.update(kind='array', dims=e.get('dims') or [(e['lb'], e['count'])], count=e['count'], elem='string' if e['t'] == 0x13 else 'scalar',
                     maxlen=e.get('maxlen', 0), stride=e.get('stride', 0))
        elif e['ext'] == 1: n.update(kind='string', maxlen=e['maxlen'])
        else: n.update(kind='scalar')
        out[e['lid']] = n
    return out

def element(store, node, k):
    """node for element k (0-based, row-major) of an array node, or None"""
    if not 0 <= k < node['count']: return None
    sec, t = node['section'], node['t']
    if node['elem'] == 'struct':
        o, tc = node['offset'] + k * node['osize'], node['t_com'] + k * node['csize']
        return dict(kind='struct', type='Struct', t=0x11, section=sec, rid=node['rid'], offset=o, t_com=tc, children=tree(store, node['rid'], tc, o, sec, 1))
    if node['elem'] == 'string':
        s = node['stride']; return dict(kind='string', type='String', t=0x13, section=sec, maxlen=node['maxlen'], offset=node['offset'] + k * s, t_com=node['t_com'] + k * s, bit=0, t_com_bit=0)
    if t == 1:
        dims = node['dims']; inner = dims[-1][1] if len(dims) > 1 else node['count']; row, col = divmod(k, inner); rb = (inner + 7) // 8 if len(dims) > 1 else 0
        b, tb = node['bit'] + col, node['t_com_bit'] + col
        return dict(kind='scalar', type='Bool', t=1, section=sec, offset=node['offset'] + row * rb + b // 8, bit=b % 8, t_com=node['t_com'] + row * rb + tb // 8, t_com_bit=tb % 8)
    s = SIZE.get(t, 0)
    return dict(kind='scalar', type=TYPES.get(t, '%#x' % t), t=t, section=sec, offset=node['offset'] + k * s, bit=0, t_com=node['t_com'] + k * s, t_com_bit=0) if s else None
