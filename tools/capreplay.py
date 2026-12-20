# -*- coding: ascii -*-
"""Replay TIA -> PLC requests from decrypted capture_proxy captures against an OMSp server (zOMSp + vPLC host) and compare every
reply with the one the real PLC (PLCSIM) gave.

Captures are read as data (ast.literal_eval of each bytes literal), never executed.
Per connection: COTP connect, InitSsl, TLS, then TIA's requests byte for byte, except that the PLC's session id and the ids of objects
the PLC created in that session are rewritten to ours (u32 BE and VLQ forms). Requests are sent in capture order; replies are matched
by sequence number.

python3 tools/capreplay.py --port P --cert server-cert.pem FILE.py [...] [--json out.json] [--limit N]
"""
import argparse, ast, collections, json, re, socket, ssl, struct, sys, time

FN = {0x4ca: 'CreateObject', 0x4d4: 'DeleteObject', 0x4f2: 'SetVariable', 0x524: 'GetLink', 0x542: 'SetMultiVariables',
      0x54c: 'GetMultiVariables', 0x556: 'BeginSequence', 0x560: 'EndSequence', 0x56b: 'Invoke', 0x57c: 'SetVarSubStreamed',
      0x586: 'GetVarSubStreamed', 0x4bb: 'Explore', 0x5b3: 'InitSsl', 0x59c: 'Abort'}
LINE = re.compile(r'^(peer[01])_(\d+)\s*=\s*(b".*")\s*$')

def load(path):
    out = []
    for line in open(path, encoding='utf-8', errors='replace'):
        m = LINE.match(line.strip())
        if m: out.append((m.group(1), int(m.group(2)), ast.literal_eval(m.group(3))))
    return out

def frames(data):
    """split '72 VV LL LL body' frames; returns (list of (version, body), rest)"""
    out = []; i = 0
    while i + 4 <= len(data):
        if data[i] != 0x72: raise ValueError('not a frame at %d: %s' % (i, data[i:i + 8].hex()))
        n = int.from_bytes(data[i + 2:i + 4], 'big')
        if i + 4 + n > len(data): break
        out.append((data[i + 1], data[i + 4:i + 4 + n])); i += 4 + n
    return out, data[i:]

FRAGMENT_SIZES = (963, 979)   # full fragment payloads: zOMSp 963, PLCSIM 979 [P]; a full fragment means "more follows"

def message_frames(data):
    """like messages(), but also the payload length of every frame of each message: [(version, body, [lengths])]"""
    fr, rest = frames(data); msgs = []; more = False
    for ver, body in fr:
        if not body: continue
        if ver == 0xfe: msgs.append([ver, bytearray(body), [len(body)]]); continue
        if msgs and msgs[-1][0] != 0xfe and (more or body[0] not in (0x31, 0x32, 0x33)): msgs[-1][1] += body; msgs[-1][2].append(len(body))
        else: msgs.append([ver, bytearray(body), [len(body)]])
        more = len(body) in FRAGMENT_SIZES or 970 <= len(body) <= 979
    return [(v, bytes(b), l) for v, b, l in msgs], rest

def messages(data):
    """frames -> messages. A frame continues the previous message when that message's last frame was a full fragment (its first
    byte can be anything, also 0x31..0x33) or when it does not start a 0x31/0x32/0x33 PDU."""
    fr, rest = frames(data); msgs = []; more = False
    for ver, body in fr:
        if not body: continue
        if ver == 0xfe:                        # PLC system/keep-alive frame (16 bytes), never part of a message [P]
            msgs.append([ver, bytearray(body)]); continue
        if msgs and msgs[-1][0] != 0xfe and (more or body[0] not in (0x31, 0x32, 0x33)): msgs[-1][1] += body
        else: msgs.append([ver, bytearray(body)])
        more = len(body) in FRAGMENT_SIZES
    return [(v, bytes(b)) for v, b in msgs], rest

def vlq64(b, i):
    v = 0
    for k in range(9):
        x = b[i]; i += 1
        if k == 8: return (v << 8) | x, i
        v = (v << 7) | (x & 0x7f)
        if not x & 0x80: return v, i
    return v, i

def vlq_enc(v):
    out = [v & 0x7f]; v >>= 7
    while v: out.append(0x80 | (v & 0x7f)); v >>= 7
    return bytes(reversed(out))

def head(body):
    """request/response header: (kind, function, seq)"""
    if len(body) < 9 or body[0] not in (0x31, 0x32): return None
    return body[0], int.from_bytes(body[3:5], 'big'), int.from_bytes(body[7:9], 'big')

def retval(body):
    try: return vlq64(body, 10)
    except IndexError: return None, len(body)

def created_ids(body):
    """CreateObject response: retval, count, ids (vlq)"""
    try:
        r, i = vlq64(body, 10); n, i = vlq64(body, i); ids = []
        for _ in range(min(n, 8)):
            x, i = vlq64(body, i); ids.append(x)
        return ids
    except IndexError: return []

def status_class(r):
    if r is None: return 'none'
    return 'ERR' if r >> 63 else 'ok'

GLOBAL_IDS = {}   # PLC id -> our id, across connections (a reconnect names its session in InitSsl)

class Conn:
    def __init__(self, port, cert, timeout=5.0, init_session=0):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.sendall(bytes.fromhex('030000231ee00000000100c1020600c20f53494d415449432d524f4f542d4553c0010a'))
        assert self._recv()[1] == 0xd0
        self._cotp(bytes.fromhex('7201001231000005b300000001') + init_session.to_bytes(4, 'big') + bytes.fromhex('3000000000'))
        assert self._recv()[10:12] == b'\x05\xb3'
        self.inc, self.out = ssl.MemoryBIO(), ssl.MemoryBIO()
        ctx = ssl.create_default_context(cafile=cert)
        self.tls = ctx.wrap_bio(self.inc, self.out, server_hostname='127.0.0.1')
        while True:
            try: self.tls.do_handshake(); self._flush(); break
            except ssl.SSLWantReadError:
                self._flush(); p = self._recv(); self.inc.write(p[3:])
        self.plain = b''
    def _fill(self, n):
        # bytes stay in self.raw across socket timeouts: a timeout inside a TPKT frame must not lose its first bytes
        while len(self.raw) < n:
            c = self.sock.recv(65536)
            if not c: raise EOFError('peer closed')
            self.raw += c
    def _recv(self):
        if not hasattr(self, 'raw'): self.raw = bytearray()
        self._fill(4); n = int.from_bytes(self.raw[2:4], 'big'); self._fill(n)
        p = bytes(self.raw[4:n]); del self.raw[:n]; return p
    def _cotp(self, d): self.sock.sendall(b'\x03\0' + struct.pack('>H', len(d) + 7) + b'\x02\xf0\x80' + d)
    def _flush(self):
        while self.out.pending: self._cotp(self.out.read(16000))
    def send(self, data):
        for i in range(0, len(data), 16000): self.tls.write(data[i:i + 16000])
        self._flush()
    def pump(self, wait):
        """read whatever arrives within `wait` seconds"""
        self.sock.settimeout(wait)
        try:
            p = self._recv(); self.inc.write(p[3:])
            while True:
                try:
                    c = self.tls.read(65536)
                    if not c: raise EOFError('TLS closed')
                    self.plain += c
                except ssl.SSLWantReadError: break
            self._flush(); return True
        except socket.timeout: return False
    def close(self):
        try: self.sock.close()
        except OSError: pass

def tis_result(m):
    """the TIS result (job attribute 2695 Blob) of a watch table notification, header time masked; None for other notifications"""
    try:
        i = 1 + 4 + 7; _, i = vlq64(m, i); i += 8 + 1
        while i < len(m) and m[i] == 0x92:
            i += 5
            if m[i:i + 3] == b'\x00\x14\x00':
                n, j = vlq64(m, i + 3); r = bytearray(m[j:j + n])
                if len(r) >= 16: r[8:16] = bytes(8)
                return r.hex()
            return None
    except Exception: return None
    return None

def replay(path, port, cert, limit=0, log=None):
    cap = load(path)
    plc_req = [b for d, n, b in cap if d == 'peer0']
    plc_rsp_raw = b''.join(b for d, n, b in cap if d == 'peer1')
    try: plc_msgs_f, _ = message_frames(plc_rsp_raw)
    except ValueError: plc_msgs_f = []
    plc_msgs = [(v, m) for v, m, l in plc_msgs_f]
    plc_by_seq = collections.defaultdict(list); plc_frames = {}
    for v, m, l in plc_msgs_f:
        h = head(m)
        if h and h[0] == 0x32: plc_by_seq[(h[1], h[2])].append(m); plc_frames.setdefault((h[1], h[2]), l)
    res = {'file': path, 'requests': 0, 'ok': 0, 'exact': 0, 'bytes_diff': 0, 'frames_diff': 0, 'failures': [], 'diffs': [], 'value_diff': 0, 'ours_err': 0, 'plc_err_ours_ok': 0, 'no_reply': 0, 'no_plc_reply': 0,
           'both_err': 0, 'closed': None, 'by_fn': collections.Counter(), 'fail_fn': collections.Counter(), 'examples': [],
           'notifications_plc': sum(1 for v, m in plc_msgs if m[:1] == b'\x33'), 'notifications_ours': 0,
           'tis_plc': [r for v, m in plc_msgs if m[:1] == b'\x33' for r in [tis_result(m)] if r is not None], 'tis_ours': []}
    init = next((b for d, n, b in cap if d == 'peer0'), b'')
    init_session = GLOBAL_IDS.get(int.from_bytes(init[13:17], 'big'), 0) if len(init) >= 17 and init[7:9] == b'\x05\xb3' else 0
    try: c = Conn(port, cert, init_session=init_session)
    except Exception as e:
        res['closed'] = 'connect: %r' % e; return res
    idmap = {}            # PLC id -> our id
    ours = {}             # (fn, seq) -> our reply
    our_frames = {}
    pending = collections.OrderedDict()
    def rewrite(b):
        for a, o in idmap.items():
            if a == o: continue
            b = b.replace(a.to_bytes(4, 'big'), o.to_bytes(4, 'big')).replace(vlq_enc(a), vlq_enc(o))
        return b
    def drain(wait):
        try:
            got = c.pump(wait)
            while got: got = c.pump(0.002)
        except (EOFError, OSError, ssl.SSLError):
            parse(); raise
        parse()
    def parse():
        msgs, c.plain = message_frames(c.plain)
        for v, m, lens in msgs:
            if m[:1] == b'\x33':
                res['notifications_ours'] += 1
                r = tis_result(m)
                if r is not None: res['tis_ours'].append(r)
                continue
            h = head(m)
            if h and h[0] == 0x32:
                our_frames[(h[1], h[2])] = lens
                if (h[1], h[2]) in ours and ours[(h[1], h[2])] is not None: ours[(h[1], h[2])] += m   # continuation glued wrongly
                else: ours[(h[1], h[2])] = m
    try:
        # first request in capture is InitSsl (done by Conn); skip it
        raw = None
        reqs = plc_req[1:]
        for ri, raw in enumerate(reqs):
            data = rewrite(raw)
            try: req_msgs, _ = messages(data)
            except ValueError: req_msgs = []
            c.send(data)
            for v, m in req_msgs:
                h = head(m)
                if h and h[0] == 0x31: pending[(h[1], h[2])] = m
            try: fr, _ = frames(data)
            except ValueError: fr = []
            if fr and len(fr[-1][1]) in FRAGMENT_SIZES: continue    # request continues in the next capture packet: no reply yet
            if ri + 1 < len(reqs):                                  # ... also after a shorter frame inside a long download [P]
                try: nf, _ = frames(reqs[ri + 1])
                except ValueError: nf = []
                if nf and nf[0][1][:1] not in (b'\x31', b'\x32', b'\x33'): continue
            deadline = time.monotonic() + 3.0
            while any(k not in ours for k in pending) and time.monotonic() < deadline: drain(0.05)
            for k, m in list(pending.items()):
                pending.pop(k); fn, seq = k
                res['requests'] += 1; res['by_fn'][FN.get(fn, hex(fn))] += 1
                our = ours.get(k); plc = plc_by_seq.get(k, [None])[0]
                if fn == 0x4ca and our and plc:                       # map the PLC's new object ids to ours
                    for a, o in zip(created_ids(plc), created_ids(our)): idmap[a] = o; GLOBAL_IDS[a] = o
                if fn == 0x556 and our and plc and len(plc) > 16 and len(our) > 16 and plc[11:13] == b'\x00\x12':   # transaction object id
                    idmap[int.from_bytes(plc[13:17], 'big')] = int.from_bytes(our[13:17], 'big')
                classify(res, FN.get(fn, hex(fn)), m, plc, our)
                compare(res, FN.get(fn, hex(fn)), m, plc, our, idmap, plc_frames.get(k), our_frames.get(k))
            if limit and res['requests'] >= limit: break
        drain(0.2)
    except (EOFError, OSError, ssl.SSLError) as e:
        for k, m in list(pending.items()):          # replies that arrived before the close (e.g. the logout answer)
            res['requests'] += 1; res['by_fn'][FN.get(k[0], hex(k[0]))] += 1
            classify(res, FN.get(k[0], hex(k[0])), m, plc_by_seq.get(k, [None])[0], ours.get(k))
        last = plc_req[-1] if plc_req else b''
        logout = len(last) > 12 and last[4] == 0x31 and last[7:9] == b'\x04\xd4'
        if not (logout and len(pending) <= 1 and raw is plc_req[-1]):
            res['closed'] = 'after %d requests: %r' % (res['requests'], e)
    c.close()
    res['by_fn'] = dict(res['by_fn']); res['fail_fn'] = dict(res['fail_fn'])
    return res

def compare(res, fn, req, plc, our, idmap, plc_lens, our_lens):
    """byte comparison of the whole reply (PLC ids mapped to ours) and of the frame sizes"""
    if plc is None or our is None: return
    p = plc
    for a, o in idmap.items():
        if a != o: p = p.replace(a.to_bytes(4, 'big'), o.to_bytes(4, 'big')).replace(vlq_enc(a), vlq_enc(o))
    if p == our: res['exact'] += 1
    else:
        res['bytes_diff'] += 1
        if len(res['diffs']) < 400:
            i = next((k for k in range(min(len(p), len(our))) if p[k] != our[k]), min(len(p), len(our)))
            res['diffs'].append({'fn': fn, 'req': req[14:60].hex(), 'at': i, 'plc': p[max(0, i - 8):i + 40].hex(), 'ours': our[max(0, i - 8):i + 40].hex(),
                                 'plc_len': len(p), 'our_len': len(our)})
    if plc_lens and our_lens and plc_lens != our_lens:
        res['frames_diff'] += 1
        if len(res['diffs']) < 400: res['diffs'].append({'fn': fn, 'frames_plc': plc_lens, 'frames_ours': our_lens})

def value_part(body):
    r, i = retval(body)
    return body[i:]

def classify(res, fn, req, plc, our):
    def ex(kind):
        res['fail_fn'][fn + ' ' + kind] += 1
        res['failures'].append({'fn': fn, 'kind': kind, 'req': req[14:70].hex(), 'plc': plc[9:40].hex() if plc else None, 'ours': our[9:40].hex() if our else None})
        if len([e for e in res['examples'] if e['kind'] == kind and e['fn'] == fn]) < 3:
            res['examples'].append({'fn': fn, 'kind': kind, 'req': req[:80].hex(), 'plc': plc[:80].hex() if plc else None,
                                    'ours': our[:80].hex() if our else None})
    if plc is None: res['no_plc_reply'] += 1; return
    if our is None: res['no_reply'] += 1; ex('no_reply'); return
    pr, ip = retval(plc); orr, io = retval(our)
    pc, oc = status_class(pr), status_class(orr)
    if pc == 'ok' and oc == 'ERR': res['ours_err'] += 1; ex('ours_err'); return
    if pc == 'ERR' and oc == 'ok': res['plc_err_ours_ok'] += 1; ex('plc_err_ours_ok'); return
    if pc == 'ERR' and oc == 'ERR': res['both_err'] += 1; return
    if fn == 'GetVarSubStreamed':
        pv, ov = plc[ip:], our[io:]
        if pv[:2] != ov[:2]: res['value_diff'] += 1; ex('value_type_diff'); return
    res['ok'] += 1

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('files', nargs='+'); ap.add_argument('--port', type=int, required=True)
    ap.add_argument('--cert', required=True); ap.add_argument('--json'); ap.add_argument('--limit', type=int, default=0)
    a = ap.parse_args(); allr = []
    for f in a.files:
        r = replay(f, a.port, a.cert, a.limit); allr.append(r)
        print('%-40s exact %5d frames_diff %3d ' % (f.split('/')[-1][8:30], r['exact'], r['frames_diff']) + '%-40s req %5d ok %5d diff %4d ours_err %4d plc_err %3d both_err %4d no_reply %4d notif plc/ours %d/%d %s' % (
            f.split('/')[-1], r['requests'], r['ok'], r['value_diff'], r['ours_err'], r['plc_err_ours_ok'], r['both_err'], r['no_reply'],
            r['notifications_plc'], r['notifications_ours'], r['closed'] or ''), flush=True)
    if a.json: json.dump(allr, open(a.json, 'w'), indent=1)
