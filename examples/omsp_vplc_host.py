# -*- coding: ascii -*-
"""vPLC behind zOMSp, served through the zOMSp provider API (zomsp_provider): every read is resolved on demand from the live
z7 shm, every client write is applied synchronously before zOMSp answers.  Object tree with Siemens' ASOM ids [D]
(OMSp_ASOM.dll NativeObjects / Class_Ids / Attribute_Ids, V16 OnlinePlusDbValuesHandler):

  theRoot 201 -> thePLCProgram 3 (class 2520) -> DB n = RID 0x8a0e0000+n (class 2574 DB)
                                              -> theIArea 80 (2595), theQArea 81 (2621), theMArea 82 (2602)
  DB  AID 233 name, 2550 ValueActual / 2548 ValueInitial = struct {1 type RID, 3 classic, 4 retain, 5 volatile, 6 StructureModified,
      <lid> members}; any member path [2550, lid, lid | element ...] through the PLCSIM type tables (tools/omsdbtype.tree);
      array element = 1-based position, row-major [I]; S7 String served as WString [I].
  areas  AID 3736 ControllerArea.ValueActual = struct {3: Blob of the area}; [3736, 3] = the area bytes [I: member 3 by analogy].
  program download (our stack): zOMSp stream object 2000/42 -> bridge -> control block -> mc7cpu (as examples/zomsp_ctl_e2e.py).

Device model (zOMSp device.zig, tools/zdevice.py): the CPU's object tree (identity, hardware objects, program objects) comes from
--device (a zdevice JSON, e.g. devices/plcsim-1517h-v29.json extracted from TIA <-> PLCSIM captures, or a compiled .zdev); without
it a minimal tree (ASRoot, PLCProgram, areas). zOMSp answers Explore / reads / GetLink from it; the host serves live attributes:
  DB values and areas (above), CPU state: DIS 2237 / OperatingState 3486 (4 STOP, 8 RUN [D: PlcSim VplcApi OperatingState]) on
  the "dis" objects, OperatingStateREQ 2167 on the "exec_unit" objects: 1 = STOP, 3 = RUN [D: hwld PlcStateHandling].
Program: --payload, else the flash, else the device's own program objects (converted to our store format, loaded into the CPU;
blocks whose code is the encrypted envelope are refused by the CPU, DBs work). TIA downloads (CreateObject / DeleteObject with
fixed RIDs, also inside a DLTransaction) change the device tree; program objects among them are converted and loaded into the
CPU, and the tree is saved to <flash>/device.zdev, which a reboot loads.

python3 examples/omsp_vplc_host.py --payload A.oms [--payload B.oms] --cert C --key K [--port 102] [--ready FILE] [--seconds S]
                                   [--inputs] [--flash DIR] [--device D.json|.zdev|bundled-name]   SIGUSR1 = power cycle (stop, warm restart, run; not on Windows)
                                   [--cpu 1500V] [--z7 Z7_REPO] [--tls-library LIBSSL]     (docs/LOADING_PROGRAMS.md)
"""
import argparse, atexit, ctypes, glob, json, mmap, os, signal, struct, subprocess, sys, tempfile, threading, time
here = os.path.dirname(os.path.abspath(__file__)); root = os.path.abspath(os.path.join(here, '..'))
sys.path.insert(0, os.path.join(root, 'tools'))
import omsstore, omsdbtype as T, zdevice as Z, omsval as V, omspdict

ap = argparse.ArgumentParser()
ap.add_argument('--payload', action='append', default=[])
ap.add_argument('--cert', required=True); ap.add_argument('--key', required=True)
ap.add_argument('--port', type=int, default=102); ap.add_argument('--ready'); ap.add_argument('--seconds', type=float, default=0)
ap.add_argument('--z7', default=os.environ.get('Z7_ROOT') or next((p for p in [os.path.join(root, '..', 'z7'), *glob.glob('/tmp/z7m/z7*')] if os.path.isdir(p)), ''), help='z7 repository (default: $Z7_ROOT, else ../z7)'); ap.add_argument('--backend', default='x64')
ap.add_argument('--inputs', action='store_true', help='drive station inputs (I0.0 start pump 1, IW64 level 50 %)')
ap.add_argument('--flash', help='flash directory (kept across runs: power cycles / reboots)')
ap.add_argument('--frame', type=int, default=1 << 16, help='fixed length of the program upload object 2000/42')
ap.add_argument('--password', help='protection: modern TLS password (ZOMSP zomsp_password); with --user also a UAC account')
ap.add_argument('--user', help='UAC user name for --password (zomsp_user_password)')
ap.add_argument('--cycle-us', type=int, default=1000, help='fixed OB cycle period in us (0: free running flat out, pins a full core - a real CPU\'s scan is bounded by a configured minimum cycle time, not by nothing; default 1000 = 1 ms, a realistic small-CPU minimum cycle time)')
ap.add_argument('--alarms', help='alarm table JSON [{"id", "name", "bit": "M10.0", "text"}]: bit edges -> DAI events (subsystem 8)')
ap.add_argument('--device', help='device description: a path (JSON or compiled .zdev) or a bundled name from devices/ (e.g. sld-1517h-166). Default: minimal tree')
ap.add_argument('--cpu', help='CPU identity to report: 1500V (virtual CPU: AX SwLoader sends it plain MC7+ code), or an article number "6ES7 xxx-xxxxx-xxxx". Default: the device\'s own')
ap.add_argument('--tls-library', help='libssl to load (default: $ZOMSP_TLS_LIBRARY, else the system one / the one Python ships on Windows)')
args = ap.parse_args()
WIN = os.name == 'nt'
import socket
with socket.socket() as probe:      # the listener allows port sharing: a forgotten second host would take connections at random ("Wrong certificate")
    probe.settimeout(1)
    if probe.connect_ex(('127.0.0.1', args.port)) == 0: raise SystemExit('port %d is already in use: is another host (or PLCSIM / TIA service) running?' % args.port)
# SwLoader takes any "6ES7 58x" article for the S7-1500V family [D: AX MlfbUtils.GetCpu1500]; this number is nominal, not an orderable one
CPU_ARTICLES = {'1500V': '6ES7 585-0AA00-0AB0'}
def tls_library():
    if args.tls_library or os.environ.get('ZOMSP_TLS_LIBRARY'): return args.tls_library or os.environ['ZOMSP_TLS_LIBRARY']
    if WIN: found = [p for d in (os.path.join(sys.base_prefix, 'DLLs'), sys.base_prefix, os.path.join(sys.base_prefix, 'Library', 'bin')) for p in sorted(glob.glob(os.path.join(d, 'libssl-*.dll')), reverse=True)]
    else: found = [p for p in ('/usr/lib/x86_64-linux-gnu/libssl.so.3', '/usr/lib64/libssl.so.3', '/usr/lib/libssl.so.3', '/lib/x86_64-linux-gnu/libssl.so.3') if os.path.exists(p)]
    if not found: raise SystemExit('no libssl found: pass --tls-library')
    return found[0]
sys.path.insert(0, os.path.join(args.z7, 'examples', 'zomsp'))
from zomsp import Server, Library, vlq

I0, Q0, M0, DB0, DBSZ, MAXDB = 0, 65536, 131072, 327680, 65536, 64
AREAS = {80: ('IArea', 2595, I0, 1024), 81: ('QArea', 2621, Q0, 1024), 82: ('MArea', 2602, M0, 8192)}
NOT_FOUND, NO_OBJECT = 0xa03388000088ffe0, 0x8020ab00199afff4

# ---- encodings ----------------------------------------------------------------------------------------------------------------------
def vlq64(v):
    if v < 1 << 56:
        out = [v & 0x7f]; v >>= 7
        while v: out.append(0x80 | v & 0x7f); v >>= 7
        return bytes(reversed(out))
    return bytes(0x80 | (v >> (8 + 7 * k)) & 0x7f for k in range(7, -1, -1)) + bytes([v & 0xff])
def svlq(v):
    """S7CommPlus signed VLQ: first group carries the sign in bit 6"""
    n = 1
    while not -(64 << 7 * (n - 1)) <= v < (64 << 7 * (n - 1)): n += 1
    return bytes(((v >> 7 * (n - 1 - k)) & 0x7f) | (0x80 if k < n - 1 else 0) for k in range(n))
def e_blob(b): return b'\x00\x14\x00' + vlq64(len(b)) + b
def e_struct(sid, parts): return b'\x00\x17' + struct.pack('>I', sid) + b''.join(vlq64(k) + v for k, v in parts) + b'\x00'
KIND = {'Bool': 1, 'USInt': 2, 'Byte': 0x0a, 'Char': 2, 'SInt': 6, 'Int': 7, 'UInt': 3, 'Word': 0x0b, 'DInt': 8, 'UDInt': 4, 'DWord': 0x0c,
        'Real': 0x0e, 'LReal': 0x0f}
FMT = {'USInt': '>B', 'Byte': '>B', 'Char': '>B', 'SInt': '>b', 'Int': '>h', 'UInt': '>H', 'Word': '>H', 'DInt': '>i', 'UDInt': '>I', 'DWord': '>I',
       'Real': '>f', 'LReal': '>d'}
def raw_of(n, view):
    if n['type'] == 'Bool': return bytes([view[n['t_com']] >> n['t_com_bit'] & 1])
    return bytes(view[n['t_com']:n['t_com'] + struct.calcsize(FMT[n['type']])])
def e_scalar_raw(typ, raw):
    k = KIND[typ]
    if k == 8: return b'\x00\x08' + svlq(struct.unpack('>i', raw)[0])
    if k == 4: return b'\x00\x04' + vlq64(struct.unpack('>I', raw)[0])
    return bytes([0, k]) + raw
def r_vlq(b, o):
    n = 0
    for i in range(9):
        c = b[o]; o += 1
        if i == 8: return n << 8 | c, o
        n = n << 7 | (c & 127)
        if not c & 128: return n, o
def r_svlq(b, o):
    c = b[o]; o += 1; v = (c & 0x3f) - (64 if c & 0x40 else 0)
    while c & 0x80: c = b[o]; o += 1; v = v << 7 | (c & 0x7f)
    return v, o

class Host:
    def __init__(self, program=None):
        self.payload = b''.join(open(p, 'rb').read() for p in args.payload)
        src = self.payload if program is None else program
        if not src and args.flash:   # reboot from an existing flash: objects and type descriptions from the store itself
            src = b''.join(open(f, 'rb').read() for f in sorted(glob.glob(os.path.join(args.flash, 'flash', 'SIMATIC.S7S', 'OMSSTORE', '*', '*', '*')))
                           if not os.path.basename(f).startswith('HIERARCHY'))
        self.src = src
        self.lock = threading.Lock(); self.writes = 0; self.reads = 0
        self.dbs = {}
        self.rebuild(src)

    def rebuild(self, src):
        T.SOURCES = [src]
        self.dbs = {}
        for o in omsstore.objects(src):
            A = dict(o['attrs']); rid = o['cls']
            if rid >> 16 != 0x8a0e or 0x9f4 not in A: continue
            vi = dict(A[0x9f4][2][2]); desc = vi[1][2] if 1 in vi else 0
            optimized = desc != 0 and vi[3][2] == b''
            std = False
            try: tree = T.tree(None, desc) if optimized else {}
            except KeyError: tree = {}
            if desc and not optimized and not tree:   # a standard (instance) DB with a member table from zymatik (st2oms): members by LID over the classic blob
                try: tree = T.tree(None, desc); std = bool(tree)
                except KeyError: tree = {}
            self.dbs[rid] = dict(rid=rid, number=A[0x9d9][2], name=A[0xe9][2], desc=desc, classic=bytes(vi[3][2]), retain=bytes(vi[4][2]),
                                 volatile=bytes(vi[5][2]), stamp=vi[6][2] if isinstance(vi.get(6, (0, 0, None))[2], int) else 0, tree=tree, std=std,
                                 leaves=T.flatten(None, desc) if optimized and tree else [])

    # -- views on the z7 shm ----------------------------------------------------------------------------------------------------------
    def db_view(self, d): return memoryview(self.mem)[DB0 + d['number'] * DBSZ: DB0 + (d['number'] + 1) * DBSZ]
    def opt_blobs(self, d, view):
        out = {'retain': bytearray(d['retain']), 'volatile': bytearray(d['volatile'])}
        for m in d['leaves']:
            b = out[m['section']]
            if m['type'] == 'Bool': b[m['offset']] = (b[m['offset']] & ~(1 << m['bit'])) | ((view[m['t_com']] >> m['t_com_bit'] & 1) << m['bit'])
            else:
                n = (m['maxlen'] + 2) if m['type'] == 'String' else struct.calcsize(FMT.get(m['type'], '>B')) if m['type'] in FMT else 0
                if n: b[m['offset']:m['offset'] + n] = view[m['t_com']:m['t_com'] + n]
        return bytes(out['retain']), bytes(out['volatile'])

    # -- member encoding / resolution -------------------------------------------------------------------------------------------------
    def e_node(self, n, view):
        k = n['kind']
        if k == 'scalar': return e_scalar_raw(n['type'], raw_of(n, view))
        if k == 'string':
            o = n['t_com']; ln = min(view[o + 1], view[o]); txt = bytes(view[o + 2:o + 2 + ln])
            return b'\x00\x15' + vlq64(len(txt)) + txt
        if k == 'struct': return e_struct(n.get('rid', 0), [(lid, self.e_node(c, view)) for lid, c in sorted(n['children'].items())])
        if k == 'array':
            els = [T.element(None, n, i) for i in range(n['count'])]
            if n['elem'] == 'scalar' and els and els[0] and els[0]['type'] in KIND:
                kind = KIND[els[0]['type']]
                body = b''.join(e_scalar_raw(e['type'], raw_of(e, view))[2:] for e in els)
                return bytes([0x10, kind]) + vlq64(len(els)) + body
            return e_struct(n.get('rid', 0), [(i + 1, self.e_node(e, view)) for i, e in enumerate(els)])   # [I] arrays of String / Struct
        raise KeyError
    def resolve(self, d, path):
        node = {'kind': 'struct', 'children': d['tree'], 'rid': 2550}
        for p in path:
            if node['kind'] == 'struct': node = node['children'].get(p)
            elif node['kind'] == 'array': node = T.element(None, node, p - 1)
            else: return None
            if node is None: return None
        return node

    def read_db(self, d, aid, path):
        view = self.db_view(d)
        if aid == 233: return b'\x00\x15' + vlq64(len(d['name'])) + d['name'].encode()
        if aid not in (2550, 2548): return None
        initial = aid == 2548
        def system(k):
            if k == 1: return b'\x00\x04' + vlq64(d['desc'])
            if k == 6: return b'\x00\x05' + vlq64(d['stamp'])
            if d['tree'] and not d['std']:
                r, v = (d['retain'], d['volatile']) if initial else self.opt_blobs(d, view)
                return e_blob({3: b'', 4: r, 5: v}[k])
            return e_blob({3: d['classic'] if initial else bytes(view[:len(d['classic'])]), 4: b'', 5: b''}[k])
        if not path:
            parts = [(k, system(k)) for k in (1, 3, 4, 5, 6)]
            if not initial: parts += [(lid, self.e_node(n, view)) for lid, n in sorted(d['tree'].items())]
            return e_struct(aid, parts)
        if path[0] in (1, 3, 4, 5, 6): return system(path[0]) if len(path) == 1 else None
        if initial: return None
        n = self.resolve(d, path)
        return self.e_node(n, view) if n else None

    def read(self, rid, aid, path):
        if rid in self.dbs: return self.read_db(self.dbs[rid], aid, path)
        if rid in AREAS:
            name, cls, base, size = AREAS[rid]
            if aid == 233: return b'\x00\x15' + vlq64(len('the' + name)) + ('the' + name).encode()
            if aid != 3736: return None
            blob = e_blob(bytes(self.mem[base:base + size]))
            if not path: return e_struct(3736, [(3, blob)])
            return blob if path == [3] else None
        return None

    # -- writes -----------------------------------------------------------------------------------------------------------------------
    def put_node(self, n, view, val):
        fl, k = val[0], val[1]
        if n['kind'] == 'scalar':
            if n['type'] == 'Bool':
                bit = val[2] & 1; view[n['t_com']] = (view[n['t_com']] & ~(1 << n['t_com_bit'])) | (bit << n['t_com_bit']); return 0
            if k == 8: v, _ = r_svlq(val, 2); raw = struct.pack('>i', v)
            elif k in (4, 5): v, _ = r_vlq(val, 2); raw = struct.pack(FMT[n['type']], v)
            else: raw = bytes(val[2:])
            if len(raw) != struct.calcsize(FMT[n['type']]): return NOT_FOUND
            view[n['t_com']:n['t_com'] + len(raw)] = raw; return 0
        if n['kind'] == 'string' and k == 0x15:
            ln, o = r_vlq(val, 2); txt = bytes(val[o:o + ln])[:n['maxlen']]
            view[n['t_com'] + 1] = len(txt); view[n['t_com'] + 2:n['t_com'] + 2 + len(txt)] = txt; return 0
        if n['kind'] == 'array' and fl == 0x10 and n['elem'] == 'scalar':
            cnt, o = r_vlq(val, 2)
            for i in range(min(cnt, n['count'])):
                e = T.element(None, n, i); w = 1 if e['type'] == 'Bool' else struct.calcsize(FMT[e['type']])
                self.put_node(e, view, bytes([0, KIND[e['type']]]) + val[o:o + w]); o += w
            return 0
        return NOT_FOUND
    def write(self, rid, aid, path, val):
        if rid in AREAS:
            name, cls, base, size = AREAS[rid]
            if aid != 3736 or path != [3] or val[1] != 0x14 or rid == 81: return NOT_FOUND   # Q is owned by the program
            _, o = r_vlq(val, 2); ln, o = r_vlq(val, o); self.mem[base:base + min(ln, size)] = val[o:o + min(ln, size)]; return 0
        d = self.dbs.get(rid)
        if not d or aid != 2550 or not path: return NOT_FOUND
        view = self.db_view(d)
        if path[0] in (3, 4, 5) and len(path) == 1:
            if val[1] != 0x14: return NOT_FOUND
            _, o = r_vlq(val, 2); ln, o = r_vlq(val, o); data = bytes(val[o:o + ln])
            if path[0] == 3 and (not d['tree'] or d['std']): view[:min(ln, len(d['classic']))] = data[:len(d['classic'])]; return 0
            if path[0] in (4, 5) and d['tree'] and not d['std']:
                sec = 'retain' if path[0] == 4 else 'volatile'
                for m in d['leaves']:
                    if m['section'] != sec: continue
                    if m['type'] == 'Bool':
                        b = data[m['offset']] >> m['bit'] & 1 if m['offset'] < len(data) else 0
                        view[m['t_com']] = (view[m['t_com']] & ~(1 << m['t_com_bit'])) | (b << m['t_com_bit'])
                    else:
                        w = (m['maxlen'] + 2) if m['type'] == 'String' else struct.calcsize(FMT[m['type']]) if m['type'] in FMT else 0
                        if w and m['offset'] + w <= len(data): view[m['t_com']:m['t_com'] + w] = data[m['offset']:m['offset'] + w]
                return 0
            return NOT_FOUND
        n = self.resolve(d, path)
        return self.put_node(n, view, val) if n else NOT_FOUND

# ---- device tree ------------------------------------------------------------------------------------------------------------------
PROGRAM_PREFIX = {0x8a0e, 0x8a11, 0x8a12, 0x8a13, 0x8a20, 0x8a24, 0x8a32, 0x8a50, 0x8a51, 0x8a57, 0x89fd}   # DB, EsInfo, FB, FC, system FB, system UDT, OB (+ cyclic, diagnostic, program-cycle classes: AX), UDT
def program_rid(rid): return rid >> 16 in PROGRAM_PREFIX or rid >> 24 in (0x90, 0x92)  # + type descriptions (0x219 children)
def program_parent(rid): return 0x219 if rid >> 24 in (0x90, 0x92) else 3

def minimal_device():
    O = lambda rid, parent, cls, name, flags=0x30: {'rid': rid, 'parent': parent, 'class': cls, 'flags': flags, 'aid': 0, 'index': 0,
                                                    'attrs': [[233, {'t': 'WString', 'v': name}]], 'links': [], 'raw': []}
    objs = [O(1, 201, 2478, 'ASRoot'), O(3, 1, 2520, 'PLCProgram'), O(0x219, 201, 534, 'TypeInfoContainer', 0x30)]
    objs += [O(rid, 3, cls, name) for rid, (name, cls, _, _) in AREAS.items()] + [O(83, 3, 2625, 'S7Counters'), O(84, 3, 2627, 'S7Timers')]
    return {'format': 'zomsp-device-2', 'objects': objs, 'bases': {}, 'live': {'exec_unit': [52], 'dis': [52], 'cpu_common': [50]}}

def zdev_objects(img):
    """ZDEV image -> [{'rid', 'parent', 'class', 'flags', 'aid', 'index', 'fields'}]"""
    n = struct.unpack_from('<I', img, 8)[0]; p = 12; out = []
    for _ in range(n):
        rid, parent, cls, fl, aid, idx, ln = struct.unpack_from('<7I', img, p)
        out.append({'rid': rid, 'parent': parent, 'class': cls, 'flags': fl, 'aid': aid, 'index': idx, 'fields': img[p + 28:p + 28 + ln]}); p += 28 + ln
    return out

def plain_fields(fields):
    """device fields with hidden attributes (0xa9) turned into ordinary ones (0xa3), for wire objects / the CPU"""
    out = bytearray(); r = V.Reader(fields)
    while r.i < len(fields):
        s0 = r.i; t = r.byte()
        if t in (0xa3, 0xa9): r.vlq(); V.decode_value(r); out += b'\xa3' + fields[s0 + 1:r.i]
        elif t == 0xa4: r.vlq(); r.take(4); out += fields[s0:r.i]
        elif t in (0xab, 0xac):
            while True:
                n = int.from_bytes(r.take(2), 'big')
                if n == 0: break
                r.take(n)
            out += fields[s0:r.i]
        else: out += fields[s0:]; break
    return bytes(out)

def wire_subtree(objs, rid):
    by = {}; idx = {o['rid']: o for o in objs}
    for o in objs: by.setdefault(o['parent'], []).append(o)
    def build(r):
        o = idx[r]
        head = b'\xa1' + r.to_bytes(4, 'big') + V.vlq(o['class']) + V.vlq(o['flags']) + V.vlq(o['aid']) + (V.vlq(o['index']) if o['aid'] else b'')
        return head + plain_fields(o['fields']) + b''.join(build(c['rid']) for c in by.get(r, []) if c['rid'] != r) + b'\xa2'
    return build(rid)

work = os.path.abspath(args.flash) if args.flash else tempfile.mkdtemp(prefix='omsp_vplc_')
os.makedirs(work, exist_ok=True)
saved = os.path.join(work, 'device.zdev')
if args.device and not os.path.exists(args.device):   # a bare name resolves to a bundled device in devices/
    for cand in (args.device + '.json', os.path.join(root, 'devices', args.device), os.path.join(root, 'devices', args.device + '.json')):
        if os.path.exists(cand): args.device = cand; break
    else: raise SystemExit('device not found: %s (bundled: %s)' % (args.device, ', '.join(sorted(f[:-5] for f in os.listdir(os.path.join(root, 'devices')) if f.endswith('.json')))))
if args.device and args.device.endswith('.zdev'): device_json, image = None, open(args.device, 'rb').read()
else: device_json, image = (json.load(open(args.device)) if args.device else minimal_device()), None
if os.path.exists(saved) and not args.payload:   # reboot: the tree as the last download / configuration left it
    image, device_json = open(saved, 'rb').read(), None
    print('device: %s (saved by the last run)' % saved, flush=True)
if args.cpu and device_json is None: print('--cpu ignored: a compiled or saved device tree (%s) keeps its identity; use a new --flash directory' % (saved if os.path.exists(saved) else args.device), flush=True)
live = (device_json or {}).get('live') or (json.load(open(os.path.join(work, 'device.live.json'))) if os.path.exists(os.path.join(work, 'device.live.json')) else {})
live = {k: [Z.num(x) for x in v] for k, v in live.items()} or minimal_device()['live']
if device_json is not None:
    if args.payload:   # our program replaces the device's program objects
        payload = b''.join(open(p, 'rb').read() for p in args.payload)
        device_json['objects'] = [o for o in device_json['objects'] if not program_rid(Z.num(o['rid']))]
        # type descriptions parented under 0x219 (TypeInfoContainer) are class 511 (AX.Simatic.OMS.Commons.ClassType.TypeInfo) on
        # a real PLC, not whatever class_of_rid()'s instance|class heuristic guesses from their rid; serving the wrong class there
        # makes a managed client's deep Explore of 0x219 fail (ClassNotFound) once it reaches one of these objects [D: ClassType.cs]
        cls = {rid: 511 for rid, fl, raw in Z.store_objects(payload) if program_parent(rid) == 0x219}
        for rid, fl, raw in Z.store_objects(payload):
            for o in Z.json_object(Z.store_to_wire(raw, cls.get(rid)), program_parent(rid)): device_json['objects'].append(o)
    if args.cpu:
        device_json.setdefault('identity', {})['article_number'] = CPU_ARTICLES.get(args.cpu.upper(), args.cpu)
        print('CPU identity: %s' % device_json['identity']['article_number'], flush=True)
    omspdict.apply(device_json)      # rid 10000: the classes a client SDK needs before it can decode anything below ASRoot
    image = Z.compile_image(device_json)
    json.dump({k: v for k, v in live.items()}, open(os.path.join(work, 'device.live.json'), 'w'))
objs = zdev_objects(image)
program = {o['rid']: Z.wire_to_store(wire_subtree(objs, o['rid'])) for o in objs if program_rid(o['rid']) and not program_rid(o['parent'])}
order_ = sorted(program, key=lambda r: (0 if r >> 24 in (0x90, 0x92) else 1, r))          # type descriptions first
program_src = b''.join(program[r] for r in order_)
print('device: %d objects, program: %d objects (%s)' % (len(objs), len(program), 'payload' if args.payload else 'device / flash'), flush=True)
def field_value(fields, aid):
    """encoded value of attribute `aid` in an object's encoded fields"""
    r = V.Reader(fields)
    while r.i < len(fields):
        t = r.byte()
        if t in (0xa3, 0xa9):
            a = r.vlq(); s = r.i; V.decode_value(r)
            if a == aid: return fields[s:r.i]
        elif t == 0xa4: r.vlq(); r.take(4)
        elif t in (0xab, 0xac):
            while True:
                n = int.from_bytes(r.take(2), 'big')
                if n == 0: break
                r.take(n)
        else: break
    return None
dis_stored = {o['rid']: field_value(o['fields'], 2237) for o in objs if o['rid'] in set(live.get('dis', []))}
host = Host(program_src if not args.payload else None)
shm, ctlp = os.path.join(work, 's7_plc_shm'), os.path.join(work, 'ctl.shm')
cpu = subprocess.Popen([os.path.join(root, 'zig-out', 'bin', 'mc7cpu.exe' if WIN else 'mc7cpu'), '--flash', os.path.join(work, 'flash'), '--shm', shm, '--max-dbs', str(MAXDB), *(['--cycle-us', str(args.cycle_us)] if args.cycle_us else []),
                        '--ctl', ctlp, '--ctl-capacity', str(1 << 20), '--backend', args.backend], stderr=open(os.path.join(work, 'mc7cpu.log'), 'a'))
atexit.register(lambda: cpu.poll() is None and cpu.kill())      # a failed start must not leave the CPU process behind
ZOMSP_LIB = os.path.abspath(os.path.join(args.z7, 'zig-out', *(('bin', 'zomsp.dll') if WIN else ('lib', 'libzomsp.so'))))
if WIN: os.add_dll_directory(os.path.dirname(ZOMSP_LIB))      # vplc_bridge.dll imports zomsp.dll
br = ctypes.CDLL(os.path.join(root, 'bridge', 'vplc_bridge.dll' if WIN else 'libvplc_bridge.so'))
br.vplc_bridge_open.restype = ctypes.c_void_p; br.vplc_bridge_open.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
br.vplc_bridge_post.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
br.vplc_bridge_attach.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
br.vplc_bridge_uploads.argtypes = br.vplc_bridge_last_result.argtypes = [ctypes.c_void_p]
for _ in range(300):
    if os.path.exists(ctlp) and os.path.getsize(ctlp) >= 4096 + (1 << 20) and os.path.exists(shm): break
    time.sleep(0.02)
time.sleep(0.2)
b = br.vplc_bridge_open(ctlp.encode(), 1 << 20)
if not host.payload and program_src and not os.path.exists(saved):
    print('download (device program): %d bytes, result %d (rejected blocks)' % (len(program_src), br.vplc_bridge_post(b, 3, program_src, len(program_src), 10000)), flush=True)
if host.payload:
    print('download: %d bytes, result %d (rejected blocks)' % (len(host.payload), br.vplc_bridge_post(b, 3, host.payload, len(host.payload), 10000)), flush=True)
f = open(shm, 'r+b'); host.mem = mmap.mmap(f.fileno(), DB0 + MAXDB * DBSZ)

lib = Library(ZOMSP_LIB)
mapping = os.path.join(work, 'omsp.shm')          # runtime object tree: rebuilt at every boot, like a CPU's
if os.path.exists(mapping): os.remove(mapping)
srv = Server(mapping, lib)
READ = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_size_t,
                        ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t))
WRITE = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_size_t,
                         ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
def c_read(user, rid, aid, path, plen, out, cap, outlen):
    if aid not in (2550, 3736): return NOT_FOUND          # live values only; names and static attributes: device model
    try:
        with host.lock: raw = host.read(rid, aid, [path[i] for i in range(plen)])
        if raw is None: return NOT_FOUND if rid in host.dbs or rid in AREAS else NO_OBJECT
        if len(raw) > cap: return 0xa0338800008cffe0      # does not fit one message
        ctypes.memmove(out, raw, len(raw)); outlen[0] = len(raw); host.reads += 1
        if os.environ.get('HOST_TRACE'): print('  read %#x %d %s -> %s' % (rid, aid, [path[i] for i in range(plen)], raw[:16].hex()), flush=True)
        return 0
    except Exception as e:
        print('read error', hex(rid), aid, e, flush=True); return NOT_FOUND
def c_write(user, rid, aid, path, plen, val, ln):
    try:
        p = [path[i] for i in range(plen)]
        with host.lock: st = host.write(rid, aid, p, bytes(val[:ln]))
        if st == 0: host.writes += 1; print('  client write %#x [%d%s]' % (rid, aid, ''.join(', %#x' % x for x in p)), flush=True)
        return st
    except Exception as e:
        print('write error', hex(rid), aid, e, flush=True); return NOT_FOUND
cb_read, cb_write = READ(c_read), WRITE(c_write)
srv.dll.zomsp_device_load.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
srv.dll.zomsp_device_export.restype = ctypes.c_ssize_t
srv.dll.zomsp_device_export.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
lib.check(srv.dll.zomsp_device_load(srv.handle, image, len(image)))
device_loaded = True
srv.dll.zomsp_device_insert.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_size_t]
srv.dll.zomsp_device_delete.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
ctl_file = open(ctlp, 'rb'); ctl_map = mmap.mmap(ctl_file.fileno(), 4096, access=mmap.ACCESS_READ)
def cpu_state(): return 8 if struct.unpack_from('<I', ctl_map, 36)[0] == 2 else 4     # OperatingState RUN 8 / STOP 4 [D]
def c_live_read(user, rid, aid, path, plen, out, cap, outlen):
    try:
        p = [path[i] for i in range(plen)]
        if aid == (2237 << 16 | 3486) and not p and rid in live.get('dis', []):
            # AX tools (plc-info, plc-control) read the member as one id: AttributeId.DIS_OperatingState = 0x08BD0D9E =
            # 2237 << 16 | 3486 [D: AX.Simatic.OMS.Commons AttributeId.cs, PlcStateHandling.GetPlcState]
            raw = b'\x00\x08' + svlq(cpu_state())
            ctypes.memmove(out, raw, len(raw)); outlen[0] = len(raw); return 0
        if aid != 2237 or rid not in dis_stored or not dis_stored[rid]: return NOT_FOUND
        if p == [3486]: raw = b'\x00\x08' + svlq(cpu_state())
        elif not p:
            v = V.value(dis_stored[rid])
            for m in v['m']:
                if m[0] == 3486: m[1] = {'t': 'DInt', 'v': cpu_state()}
            raw = V.encode_value(v)
        else: return NOT_FOUND
        ctypes.memmove(out, raw, len(raw)); outlen[0] = len(raw); return 0
    except Exception as e:
        print('live read error', e, flush=True); return NOT_FOUND
def c_live_write(user, rid, aid, path, plen, val, ln):
    if aid != 2167 or rid not in live.get('exec_unit', []): return NOT_FOUND
    v = bytes(val[:ln]); req, _ = r_svlq(v, 2) if v[1] == 8 else r_vlq(v, 2)
    cmd = {1: 5, 3: 4}.get(req)            # OperatingStateREQ 1 STOP, 3 RUN [D: hwld]
    if cmd is None: return NOT_FOUND
    if cmd == 4 and changes and threading.current_thread() is not threading.main_thread():      # start the program just loaded, not the old one
        applied.clear(); flush[0] = True; applied.wait(10)
    print('OperatingStateREQ %d -> %s: %d' % (req, 'STOP' if cmd == 5 else 'RUN', br.vplc_bridge_post(b, cmd, None, 0, 3000)), flush=True)
    return 0
cb_live_read, cb_live_write = READ(c_live_read), WRITE(c_live_write)
def nested_program(pobject):
    """program objects inside a wire PObject: {rid: store object}, each with its own children"""
    objs_in = Z.json_object(pobject, 0); wanted = {o['rid'] for o in objs_in if program_rid(o['rid'])}
    dev = {'objects': objs_in}; par = {o['rid']: o['parent'] for o in objs_in}
    return {r: Z.wire_to_store(Z.subtree_wire(dev, r)) for r in wanted if par[r] not in wanted}

changes = []; flush = [False]; applied = threading.Event()
# TIA/AX application sequences 3/4/5 (create type descriptions / create blocks / delete blocks) land in `changes` through the
# device hook below exactly as they always have (sequencer or not); what z7's `zomsp_sequences` hook adds is a real verdict at
# EndSequence instead of the blind accept this host gave before [z7 src/zomsp/zomsp.h: "phase: 0 begin, 1 end, 2 cancel on
# disconnect. Nonzero status rejects begin/end"]. On phase 1 (end) we ask the main loop (below) to flush right now instead of
# waiting out its usual 300 ms settle debounce, and wait for the real mc7cpu result of that flush before answering the client,
# so "download accepted" over OMSp means what mc7cpu's own compiler decided, not a rubber stamp.
seq_lock = threading.Lock(); seq_waiters = {}; seq_next = [0]; last_bad = [0]
def request_flush_verdict(timeout=5.0):
    """ask the main loop to flush `changes` now (if any) and return the CPU's rejected-block count, or None on timeout"""
    ev = threading.Event(); box = {}
    with seq_lock:
        sid = seq_next[0]; seq_next[0] += 1
        seq_waiters[sid] = (ev, box)
    flush[0] = True
    got = ev.wait(timeout)
    with seq_lock: seq_waiters.pop(sid, None)
    return box.get('bad') if got else None
HOOK = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
def c_hook(user, kind, rid, parent, cls, aid, data, ln):
    changes.append((kind, rid, parent, cls, ctypes.string_at(data, ln) if ln else b'', time.monotonic()))
cb_hook = HOOK(c_hook)
srv.dll.zomsp_device_hook.argtypes = [ctypes.c_void_p, HOOK, ctypes.c_void_p]
lib.check(srv.dll.zomsp_device_hook(srv.handle, cb_hook, None))
# ---- watch tables: TIS monitor / modify jobs (zOMSp keeps the job objects and notifications, the host runs them) --------------
import tisjob
class TisMemory:
    """operand access for tisjob.execute: DB sections (0 classic, 1 retain, 2 volatile) and the I/Q/M areas of the shm"""
    AREA = {1: 80, 2: 81, 3: 82}
    def section(self, op):
        d = next((x for x in host.dbs.values() if x['number'] == op['db']), None)
        if d is None: return None, None
        view = host.db_view(d)
        if op['range'] == 0: return d, (None if d['tree'] and not d['std'] else bytes(view[:len(d['classic'])]))
        if not d['tree'] or d['std']: return d, None
        r, v = host.opt_blobs(d, view)
        return d, (r if op['range'] == 1 else v)
    def read(self, op, n):
        if op['kind'] == 'area':
            if op['area'] not in self.AREA: return None
            name, cls, base, size = AREAS[self.AREA[op['area']]]
            return bytes(host.mem[base + op['byte']:base + op['byte'] + n]) if op['byte'] + n <= size else None
        d, sec = self.section(op)
        if sec is None or op['byte'] + n > len(sec): return None
        data = sec[op['byte']:op['byte'] + n]
        return bytes([data[0] >> (op['bit'] or 0) & 1]) + data[1:] if op['bit'] is not None else data
    def write(self, op, val, bits):
        if not val: return False
        if op['kind'] == 'area':
            if op['area'] not in self.AREA: return False
            name, cls, base, size = AREAS[self.AREA[op['area']]]
            if op['byte'] + len(val) > size: return False
            if bits == 1:
                bit = op['bit'] or 0; a = base + op['byte']; host.mem[a] = (host.mem[a] & ~(1 << bit) & 0xff) | ((val[0] & 1) << bit)
            else: host.mem[base + op['byte']:base + op['byte'] + len(val)] = val
            return True
        d, sec = self.section(op)
        if sec is None or op['byte'] + (1 if bits == 1 else len(val)) > len(sec): return False
        b = bytearray(sec)
        if bits == 1:
            bit = op['bit'] or 0; b[op['byte']] = (b[op['byte']] & ~(1 << bit) & 0xff) | ((val[0] & 1) << bit)
        else: b[op['byte']:op['byte'] + len(val)] = val
        if op['range'] == 0: host.db_view(d)[:len(b)] = bytes(b); return True
        return host.write(d['rid'], 2550, [4 if op['range'] == 1 else 5], e_blob(bytes(b))) == 0
tis_memory = TisMemory()
TIS = ctypes.CFUNCTYPE(ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t)
def c_tis(user, req, rl, trg, tl, out, cap):
    try:
        with host.lock: r = tisjob.execute(ctypes.string_at(req, rl), ctypes.string_at(trg, tl), tis_memory, cap)
        ctypes.memmove(out, r, len(r))
        if os.environ.get('HOST_TRACE'): print('  tis job -> %s' % r[:48].hex(), flush=True)
        return len(r)
    except Exception as e:
        print('tis error', e, flush=True); return -1
cb_tis = TIS(c_tis)
srv.dll.zomsp_tis_hook.argtypes = [ctypes.c_void_p, TIS, ctypes.c_void_p]
lib.check(srv.dll.zomsp_tis_hook(srv.handle, cb_tis, None))
for d in host.dbs.values():
    print('  DB%-3d %-26s rid %#x  %s, %d top-level members' % (d['number'], d['name'], d['rid'], 'optimized' if d['tree'] and not d['std'] else 'standard %d B' % len(d['classic']) + (' + member table' if d['std'] else ''), len(d['tree'])), flush=True)
srv.dll.zomsp_provider.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, READ, WRITE, ctypes.c_void_p]
lib.check(srv.dll.zomsp_provider(srv.handle, 80, 84, cb_read, cb_write, None))
lib.check(srv.dll.zomsp_provider(srv.handle, 0x8a0e0000, 0x8a0effff, cb_read, cb_write, None))
for rid in sorted(set(live.get('dis', [])) | set(live.get('exec_unit', []))):
    if not 80 <= rid <= 84: lib.check(srv.dll.zomsp_provider(srv.handle, rid, rid, cb_live_read, cb_live_write, None))
lib.check(br.vplc_bridge_attach(b, srv.handle, 2000, 42, args.frame))
ACT = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t)
cb_act = ACT(lambda *a: 0)       # TIA DLTransaction: accept; its objects reach the device tree / CPU through the device hook
srv.dll.zomsp_activation.argtypes = [ctypes.c_void_p, ACT, ctypes.c_void_p]; lib.check(srv.dll.zomsp_activation(srv.handle, cb_act, None))
srv.dll.zomsp_transactions.argtypes = [ctypes.c_void_p, ctypes.c_uint8]; lib.check(srv.dll.zomsp_transactions(srv.handle, 1))          # program download over OMSp (our stack)
# AX/TIA application sequences (3 create type descriptions, 4 create blocks, 5 delete blocks) carry the real program download;
# without this hook z7 accepted EndSequence blind the moment a device model existed [z7 wire.zig: "... takes the objects
# directly (TIA download into the vPLC)"]. Wire it to a real verdict: at phase 1 (end) force the pending device-tree changes
# to flush now and block for mc7cpu's actual compile result, so the client is told the truth about whether its download
# compiled, not just that zOMSp accepted the bytes.
SEQ = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint32, ctypes.c_uint8)
def c_seq(user, call, kind, phase, parameter_rid, abort):
    if phase != 1 or abort or kind not in (3, 4, 5): return 0               # begin, or disconnect-cancel: nothing to verify yet
    bad = request_flush_verdict()
    if bad is None:
        print('end sequence: no verdict from the CPU within 5s, rejecting the download to be safe', flush=True); return NOT_FOUND
    if bad: print('end sequence: CPU rejected %d block(s); telling the client the download failed' % bad, flush=True)
    return NOT_FOUND if bad else 0
cb_seq = SEQ(c_seq)
srv.dll.zomsp_sequences.argtypes = [ctypes.c_void_p, SEQ, ctypes.c_void_p]; lib.check(srv.dll.zomsp_sequences(srv.handle, cb_seq, None))
if args.password:   # protection: until a client legitimates, zOMSp answers application requests with an access error
    pw = args.password.encode()
    if args.user:
        u = args.user.encode(); lib.check(srv.dll.zomsp_user_password(srv.handle, u, len(u), pw, len(pw)))
    else: lib.check(srv.dll.zomsp_password(srv.handle, pw, len(pw)))
# ---- alarms: the host supervises alarm bits of the program (the CPU has no Program_Alarm) and publishes Diagnostic/Alarm
# instances (DAI, class 2681) to zOMSp's event store; alarm subscriptions (AlarmReference 2662 -> subsystem 8) receive them.
# DAI layout as PLCSIM sends it [P: captures 024]: 233 name, 2670 alarm id, 2671 state (135 coming / 134 going), 2672, 2673 coming
# or 2677 going {3474 state, 3475 time, 3476 associated values, 3646}, 7917 change counter, 2715 texts (LCID 0x0409 << 16 | n).
alarms = json.load(open(args.alarms)) if args.alarms else []
alarm_state = {}
if alarms:
    srv.events()
    lib.check(srv.dll.zomsp_object(srv.handle, 8, 201, 2669))                 # alarm subsystem object for AlarmReference links
    # acknowledgement: TIA / clients create an AckJob (class 3636) under the subsystem with AS_AlarmAcknfy entries (3648 domain,
    # 3649 states, 3650 alarm id) [z7 alarm.py]; the host records it (z7 table: M11.<id-1>) and republishes the DAI
    import queue, threading
    from alarm import acknowledgements, Reader as AReader
    for class_id, base in ((220, 0), (3640, 220), (3636, 3640)):
        if class_id not in srv.classes: srv.class_(class_id, base)
    if 3640 not in srv.templates:
        tdefaults = {aid: b'\x00\x15\x00' for aid in (3637, 3638, 3639)}
        tdefaults.update({3641: b'\x00\x08\x00', 3642: b'\x00\x10' + b'\x00' * 8})
        srv.template(3640, tdefaults)
    ack_jobs = queue.Queue(maxsize=16)
    def ack_parse(raw):
        _, kind, fields = AReader(raw, srv.library).object()
        if kind != 3636 or 3647 not in fields: raise ValueError('invalid AckJob')
        return acknowledgements(fields[3647], srv.library)
    def ack_validate(parent, raw):
        try: reqs = ack_parse(raw)
        except Exception: return 0x8020ab00199afff4
        ids = {0x5a4f_0000_0000_0000 | al['id'] for al in alarms}
        return 0 if parent == 8 and all(aid in ids for _, aid, _ in reqs) else 0x8020ab00199afff4
    def ack_created(rid, raw): ack_jobs.put_nowait((rid, ack_parse(raw)))
    srv.factory(3636, {3647: b'\x40\x16\x00'}, ack_created, ack_validate)
    def ack_worker():
        while True:
            rid, reqs = ack_jobs.get()
            srv.set_raw(rid, 3641, b'\x00\x08\x01')
            for domain, alarm_id, states in reqs:
                al = next(x for x in alarms if (0x5a4f_0000_0000_0000 | x['id']) == alarm_id)
                with host.lock:
                    host.mem[M0 + 11] |= 1 << ((al['id'] - 1) & 7)
                    al['_acked'] = True
                srv.event(8, al.get('domain', 1), dai(al, alarm_state[al['id']]))
                print('alarm %d %-8s acknowledged (job 0x%08x)' % (al['id'], al['name'], rid), flush=True)
            srv.set_raw(rid, 3641, b'\x00\x08\x02')
    threading.Thread(target=ack_worker, daemon=True).start()
    # Program_Alarm (SFB 108) alarms: {"program_alarm": "Main.fb.pa"} -> instance key from st2oms' PAYLOAD.alarms.json; mc7cpu reports
    # SIG edges in the control block's event ring (include/mc7ctl.h MC7CTL_ALARM_RING)
    pa_map = {}
    for _p in args.payload:
        if os.path.exists(_p + '.alarms.json'): pa_map.update(json.load(open(_p + '.alarms.json')))
    pa_by_key = {}
    for al in alarms:
        al['_count'] = 0; alarm_state[al['id']] = False
        if al.get('program_alarm'):
            al['_addr'] = None
            if al['program_alarm'] in pa_map: pa_by_key[pa_map[al['program_alarm']]] = al
            else: print('alarm %d: Program_Alarm instance %s not in the payload alarm map' % (al['id'], al['program_alarm']), flush=True)
            continue
        area, rest = al['bit'][0], al['bit'][1:]; byte, bit = (int(x) for x in rest.split('.'))
        al['_addr'] = ({'I': I0, 'Q': Q0, 'M': M0}[area] + byte, bit)
def dai(al, coming):
    al['_count'] += 1
    content = {'t': 'Struct', 'id': 3473, 'm': [[3474, {'t': 'USInt', 'v': 135 if coming else 134}], [3475, {'t': 'Timestamp', 'v': time.time_ns()}],
               [3476, {'t': 'Blob', 'a': 16, 'v': [{'k': 0, 'v': ''} for _ in range(17)]}], [3646, {'t': 'Timestamp', 'v': 0}]]}
    texts = [[0x04090001, {'k': 0, 'v': al['name'].encode().hex()}], [0x04090002, {'k': 0, 'v': al.get('text', '').encode().hex()}]]
    o = {'rid': 0x72100000 + al['id'], 'class': 2681, 'flags': 65536, 'aid': 0, 'links': [], 'children': [],
         'attrs': [[233, {'t': 'WString', 'v': 'Dai_%d' % al['id']}], [2670, {'t': 'LWord', 'v': 0x5a4f_0000_0000_0000 | al['id']}],
                   [2671, {'t': 'USInt', 'v': 135 if coming else 134}], [2672, {'t': 'UInt', 'v': 1}], [2673 if coming else 2677, content],
                   [7917, {'t': 'UDInt', 'v': al['_count']}], [2715, {'t': 'Blob', 'sparse': texts}]]}
    o['order'] = ['a'] * len(o['attrs'])
    return V.encode_object(o)
ring_seen = [None]
def poll_alarms():
    for al in alarms:
        if al['_addr'] is None: continue
        a, bit = al['_addr']; on = bool(host.mem[a] >> bit & 1)
        if on != alarm_state[al['id']]: alarm_edge(al, on, al['bit'])
    if pa_by_key:
        try:
            with open(ctlp, 'rb') as f: f.seek(1024); hdr = f.read(4 + 12 * 128)
        except OSError: return
        n = struct.unpack_from('<I', hdr, 0)[0]
        if ring_seen[0] is None: ring_seen[0] = 0
        for i in range(max(ring_seen[0], n - 128), n):
            key, st, _ms = struct.unpack_from('<III', hdr, 4 + 12 * (i % 128))
            al = pa_by_key.get(key)
            if al is not None and bool(st) != alarm_state[al['id']]: alarm_edge(al, bool(st), 'Program_Alarm ' + al['program_alarm'])
        ring_seen[0] = n
def alarm_edge(al, on, src):
            alarm_state[al['id']] = on
            raw = dai(al, on)
            srv.event(8, al.get('domain', 1), raw)
            # active alarm list (TIA's relation Explore 2667 at go-online): DAI under the subsystem while the alarm is active
            if on:
                al['_acked'] = False
                with host.lock: host.mem[M0 + 11] &= ~(1 << ((al['id'] - 1) & 7)) & 0xff
                if device_loaded: srv.dll.zomsp_device_insert(srv.handle, 8, raw, len(raw))
            elif device_loaded: srv.dll.zomsp_device_delete(srv.handle, 0x72100000 + al['id'])
            print('alarm %d %-8s %s (%s)' % (al['id'], al['name'], 'coming' if on else 'going', src), flush=True)

port = srv.start(args.cert, args.key, tls_library(), args.port)
print('zOMSp serving on 127.0.0.1:%d, mc7cpu pid %d, work dir %s, z7 shm %s' % (port, cpu.pid, work, shm), flush=True)
if args.ready: open(args.ready, 'w').write(str(port))

stop = [False]; cycle = [False]
signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__(0, True))
signal.signal(signal.SIGINT, lambda *_: stop.__setitem__(0, True))
if hasattr(signal, 'SIGBREAK'): signal.signal(signal.SIGBREAK, lambda *_: stop.__setitem__(0, True))      # Windows Ctrl+Break
if hasattr(signal, 'SIGUSR1'): signal.signal(signal.SIGUSR1, lambda *_: cycle.__setitem__(0, True))
t0 = time.monotonic(); uploads = 0
try:
    while not stop[0] and (not args.seconds or time.monotonic() - t0 < args.seconds):
        if cycle[0]:
            cycle[0] = False
            print('power cycle: stop %d warm %d run %d' % (br.vplc_bridge_post(b, 5, None, 0, 3000), br.vplc_bridge_post(b, 7, None, 0, 5000), br.vplc_bridge_post(b, 4, None, 0, 3000)), flush=True)
        if br.vplc_bridge_uploads(b) != uploads:
            uploads = br.vplc_bridge_uploads(b); print('program download over OMSp #%d: result %d' % (uploads, br.vplc_bridge_last_result(b)), flush=True)
        if changes and (flush[0] or time.monotonic() - changes[-1][5] > 0.3 or len(changes) > 4096):     # a TIA download / configuration settled, or (leak guard) continuous sub-300ms changes never going idle
            batch, changes[:] = list(changes), []
            new = {}; full = False; bad = 0
            for k, r, par, c, d, t in batch:
                if k != 2 or not d: continue
                if program_rid(r): new[r] = Z.wire_to_store(d); continue
                # AX SwLoader sends a full load as one PLCProgram (3) with SWEvents and every block inside, the types inside
                # ConfiguredTypes (0x219): take the program objects out of it [T: SwLoader 3.9.2]
                inner = nested_program(d)
                if r == 3 and inner: full = True
                new.update(inner)
            if full:        # a new PLCProgram replaces the old program: blocks it does not carry are gone
                for r in [r for r in program if r not in new and r >> 24 not in (0x90, 0x91, 0x92)]:
                    program.pop(r); srv.dll.zomsp_device_delete(srv.handle, r)
            for k, r, *_ in batch:
                if k == 3: program.pop(r, None)
            if new:
                program.update(new); send = program if full else new      # a full load replaces the CPU's program, anything else adds to it
                payload = b''.join(send[r] for r in sorted(send, key=lambda r: (0 if r >> 24 in (0x90, 0x92) else 1, r)))
                bad = br.vplc_bridge_post(b, 11 if full else 3, payload, len(payload), 10000)
                print('program download (%s): %d objects -> CPU, %d code blocks rejected%s' % ('full' if full else 'delta', len(send), bad,
                      ' (encrypted for the reported CPU type? the VM runs plain MC7+ only)' if bad > 0 else ''), flush=True)
                with host.lock: host.rebuild(b''.join(program[r] for r in sorted(program, key=lambda r: (0 if r >> 24 in (0x90, 0x92) else 1, r))))
            need = -srv.dll.zomsp_device_export(srv.handle, None, 0); buf = ctypes.create_string_buffer(need)
            if srv.dll.zomsp_device_export(srv.handle, buf, need) == need: open(saved, 'wb').write(buf.raw); print('device tree saved (%d changes)' % len(batch), flush=True)
            last_bad[0] = bad
        if flush[0]:                                                       # also wakes any EndSequence waiting on this flush (see above)
            flush[0] = False; applied.set()
            with seq_lock:
                for _sid, (_ev, _box) in list(seq_waiters.items()): _box['bad'] = last_bad[0]; _ev.set()
        if alarms: poll_alarms()
        if args.inputs: host.mem[I0] = 0x01; host.mem[I0 + 64:I0 + 66] = struct.pack('>h', 13824)
        time.sleep(0.02)
finally:
    srv.close(); br.vplc_bridge_post(b, 9, None, 0, 3000)
    try: cpu.wait(5)
    except subprocess.TimeoutExpired: cpu.terminate()
    print('host stopped: %d reads, %d writes served by the provider' % (host.reads, host.writes), flush=True)
