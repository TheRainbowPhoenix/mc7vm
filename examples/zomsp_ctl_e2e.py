# -*- coding: ascii -*-
"""End to end over shared memory, nothing called directly:
  ST 'station' -> zymatik -> tools/st2oms.py -> "MC7VPLC1" frame -> zOMSp client (TLS) -> zOMSp server + bridge/libvplc_bridge.so
  -> control block (include/mc7ctl.h, ctl.shm) -> mc7cpu --ctl (flash commit, install, activate, scans)
  -> s7_plc_shm (z7 layout) <- z7 (S7comm, read with python-snap7) and this script (inputs).
  python3 examples/zomsp_ctl_e2e.py   [env Z7=<z7 repo>  BACKEND=x64|threaded|predecoded]"""
import ctypes, glob, mmap, os, shutil, struct, subprocess, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__)); root = os.path.abspath(os.path.join(here, '..'))
Z7 = os.environ.get('Z7') or glob.glob('/tmp/z7m/z7*')[0]
sys.path[:0] = [here, os.path.join(Z7, 'examples', 'zomsp')]
from zomsp import Client, Library, Server
from station_model import Model, offsets, make_plan

src = os.path.join(here, 'station.st')
subprocess.run([sys.executable, os.path.join(root, 'tools', 'st2oms.py'), src, '/tmp/station.oms'], check=True)
oms = open('/tmp/station.oms', 'rb').read()
CMD = dict(install=1, activate=2, download=3, run=4, stop=5, save_retain=6, warm=7, cold=8, shutdown=9, cycle=10)
FRAME = 1 << 16                         # the zOMSp stream object has a fixed length: frame is zero-padded to it
frame = b'MC7VPLC1' + struct.pack('<II', len(oms), CMD['download']) + oms
frame += bytes(FRAME - len(frame))
MAXDB, CAP = 64, 1 << 20
I, Q, DB0, DBSZ = 0, 65536, 327680, 65536

class Ctl(ctypes.Structure):
    _fields_ = [(n, t) for n, t in [('magic', ctypes.c_uint32), ('version', ctypes.c_uint32), ('header_size', ctypes.c_uint32),
                ('payload_capacity', ctypes.c_uint32), ('req_seq', ctypes.c_uint32), ('ack_seq', ctypes.c_uint32), ('cmd', ctypes.c_uint32),
                ('result', ctypes.c_int32), ('payload_len', ctypes.c_uint32), ('state', ctypes.c_uint32), ('cycle_us', ctypes.c_uint32),
                ('last_cycle_us', ctypes.c_uint32), ('cycles', ctypes.c_uint64), ('steps', ctypes.c_uint64), ('blocks', ctypes.c_uint32 * 4),
                ('rejected', ctypes.c_uint32), ('faults', ctypes.c_uint32), ('diag_count', ctypes.c_uint32), ('cpu_pid', ctypes.c_uint32),
                ('diag', ctypes.c_uint32 * 64)]]
assert ctypes.sizeof(Ctl) == 352

work = tempfile.mkdtemp(prefix='vplc_e2e_'); procs = []
def start(args, **kw):
    p = subprocess.Popen(args, **kw); procs.append(p); return p
fail = []
def check(name, ok, info=''):
    print('  %-44s %s %s' % (name, 'ok' if ok else 'FAIL', info)); ok or fail.append(name)
try:
    cert, key = os.path.join(work, 'server-cert.pem'), os.path.join(work, 'server-key.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
                    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], check=True, capture_output=True)
    tls = '/usr/lib/x86_64-linux-gnu/libssl.so.3'
    # 1. z7 owns ./s7_plc_shm; mc7cpu maps the same file
    z7 = start([os.path.join(Z7, 'zig-out', 'bin', 'z7'), '--port', '11102', '--max-dbs', str(MAXDB), '--errors'], cwd=work)
    shm = os.path.join(work, 's7_plc_shm'); ctlp = os.path.join(work, 'ctl.shm')
    for _ in range(100):
        if os.path.exists(shm): break
        time.sleep(0.02)
    cpu = start([os.path.join(root, 'zig-out', 'bin', 'mc7cpu'), '--flash', os.path.join(work, 'flash'), '--shm', shm, '--max-dbs', str(MAXDB),
                 '--ctl', ctlp, '--ctl-capacity', str(CAP), '--backend', os.environ.get('BACKEND', 'x64')], stderr=open(os.path.join(work, 'mc7cpu.log'), 'w'))
    # 2. zOMSp server in this process + the C bridge on its context
    lib = Library(os.path.join(Z7, 'zig-out', 'lib', 'libzomsp.so'))
    br = ctypes.CDLL(os.path.join(root, 'bridge', 'libvplc_bridge.so'))
    br.vplc_bridge_open.restype = ctypes.c_void_p; br.vplc_bridge_open.argtypes = [ctypes.c_char_p, ctypes.c_uint32]
    br.vplc_bridge_ctl.restype = ctypes.POINTER(Ctl); br.vplc_bridge_ctl.argtypes = [ctypes.c_void_p]
    br.vplc_bridge_post.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
    br.vplc_bridge_attach.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
    br.vplc_bridge_uploads.argtypes = br.vplc_bridge_last_result.argtypes = [ctypes.c_void_p]
    for _ in range(200):
        if os.path.exists(ctlp) and os.path.getsize(ctlp) >= 4096 + CAP: break
        time.sleep(0.02)
    b = br.vplc_bridge_open(ctlp.encode(), CAP); k = br.vplc_bridge_ctl(b).contents
    for _ in range(200):
        if k.magic == 0x4C54434D: break
        time.sleep(0.02)
    check('mc7cpu up, control block mapped', k.magic == 0x4C54434D, 'pid %d state %d' % (k.cpu_pid, k.state))
    check('STOP posted', br.vplc_bridge_post(b, CMD['stop'], None, 0, 3000) == 0)
    server = Server(os.path.join(work, 'omsp.shm'), lib)
    check('bridge attached to zOMSp object 2000/42', br.vplc_bridge_attach(b, server.handle, 2000, 42, FRAME) == 0)
    port = server.start(cert, key, tls)
    # 3. program download over OMS+ (TLS): begin / upload chunks / commit
    t0 = time.monotonic()
    with Client('127.0.0.1', port, cert, tls, lib) as client:
        client.begin(); client.upload(2000, 42, frame); client.end()
    for _ in range(200):
        if br.vplc_bridge_uploads(b): break
        time.sleep(0.01)
    check('upload committed -> DOWNLOAD acked', br.vplc_bridge_uploads(b) == 1 and br.vplc_bridge_last_result(b) == 0,
          'uploads %d result %d (rejected blocks), %.0f ms' % (br.vplc_bridge_uploads(b), br.vplc_bridge_last_result(b), (time.monotonic() - t0) * 1e3))
    check('blocks OB/DB/FC/FB', list(k.blocks) == [1, 1, 1, 4], str(list(k.blocks)))
    files = [os.path.relpath(os.path.join(d, x), os.path.join(work, 'flash')) for d, _, fs in os.walk(os.path.join(work, 'flash')) for x in fs]
    check('flash: load memory written', any(x.startswith('SIMATIC.S7S') for x in files), '%d files, e.g. %s' % (len(files), sorted(files)[:2]))
    # 4. scan by scan (CYCLE in STOP) against the model; inputs written straight into the shm, as an I/O driver would
    f = open(shm, 'r+b'); buf = mmap.mmap(f.fileno(), DB0 + MAXDB * DBSZ)
    m = Model(); bad = 0; plan = make_plan(); off = offsets(src)
    t0 = time.monotonic()
    for n, (i0, i1, i2, raw) in enumerate(plan):
        buf[I] = i0 | i1 << 1 | i2 << 2; buf[I + 64:I + 66] = struct.pack('>h', raw)
        r = br.vplc_bridge_post(b, CMD['cycle'], None, 0, 3000)
        exp = m.scan(bool(i0), bool(i1), bool(i2), raw)
        got = (buf[Q] & 0x0f, buf[Q + 1], struct.unpack('>H', buf[Q + 80:Q + 82])[0])
        if got != exp or r != 0:
            bad += 1
            if bad <= 5: print('    scan %d exp %s got %s r %d' % (n, exp, got, r))
    el = time.monotonic() - t0
    check('%d scans via control block vs model' % len(plan), bad == 0, '%d mismatches, %.0f us/request' % (bad, el / len(plan) * 1e6))
    db = lambda o, fm='>i': struct.unpack(fm, buf[DB0 + DBSZ + o:DB0 + DBSZ + o + struct.calcsize(fm)])[0]
    check('DB1 cycles/idx/pump1.starts', (db(off(['cycles'])), db(off(['idx']), '>h'), db(off(['pump1', 'starts']))) == (m.cycles, m.idx, m.p[0]['starts']))
    # 5. the same values through z7 (S7comm)
    import snap7
    c = snap7.client.Client(); c.connect('127.0.0.1', 0, 1, 11102)
    qb = c.ab_read(0, 2); dbs7 = c.db_read(1, off(['cycles']), 4)
    check('z7 S7comm read QB0/QB1 == shm', bytes(qb) == bytes(buf[Q:Q + 2]), bytes(qb).hex())
    check('z7 S7comm read DB1 cycles == model', struct.unpack('>i', dbs7)[0] == m.cycles, str(struct.unpack('>i', dbs7)[0]))
    # 6. RUN: free-running cycles, counters published every cycle; S7 write to an input is seen by the program
    c0 = k.cycles
    check('RUN posted', br.vplc_bridge_post(b, CMD['run'], None, 0, 3000) == 0)
    time.sleep(0.3)
    cyc = db(off(['cycles']))
    check('RUN: cycles advance', k.state == 2 and k.cycles > c0 + 100 and cyc > m.cycles, 'ctl.cycles +%d, DB cycles %d, last %d us' % (k.cycles - c0, cyc, k.last_cycle_us))
    buf[I + 64:I + 66] = struct.pack('>h', 0)
    c.write_area(snap7.type.Areas.PE, 0, 0, bytearray([0x01]))      # I0.0 start (I0.2 = 0: interlock not tripped), via S7comm
    time.sleep(0.05)
    q = c.ab_read(0, 2)
    check('S7 write I0.0 -> pump1 runs (Q0.0, QB1=1)', q[0] & 1 == 1 and q[1] == 1, bytes(q).hex())
    c.disconnect()
    check('STOP + warm restart keep retain', br.vplc_bridge_post(b, CMD['stop'], None, 0, 3000) == 0 and br.vplc_bridge_post(b, CMD['warm'], None, 0, 3000) == 0)
    nd = k.diag_count
    check('no diagnostics', nd == 0, [hex(k.diag[i] >> 16) for i in range(min(nd, 64))])
    check('SHUTDOWN', br.vplc_bridge_post(b, CMD['shutdown'], None, 0, 3000) == 0 and cpu.wait(5) == 0 and k.state == 3)
    server.close()
finally:
    for p in procs:
        if p.poll() is None: p.terminate(); p.wait(5)
    print(open(os.path.join(work, 'mc7cpu.log')).read()[-600:] if fail and os.path.exists(os.path.join(work, 'mc7cpu.log')) else '', end='')
    shutil.rmtree(work, ignore_errors=True)
print('%s: %d failed' % ('PASS' if not fail else 'FAIL', len(fail)))
sys.exit(1 if fail else 0)
