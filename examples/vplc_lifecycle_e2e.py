# -*- coding: ascii -*-
"""vPLC lifecycle over our own stack, observed with Siemens' Linux OMSp client (tools/omscli):
  boot 1 (download v1 + PLCSIM DB3) -> client writes retain / non-retain members -> power off
  boots 2..N from flash only: retain kept (last written values), non-retain back to start values, the program's VAR RETAIN counter
  keeps counting across power cycles; a new value is written each boot; a warm restart in RUN on the way
  live update: station v2 (same interface, new logic) downloaded over OMSp (zOMSp client, stream 2000/42) while v1 runs ->
  outputs change, DB data kept; reboot -> v2 runs from flash.
python3 examples/vplc_lifecycle_e2e.py [--boots 5]"""
import argparse, glob, os, re, signal, struct, subprocess, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__)); root = os.path.abspath(os.path.join(here, '..'))
Z7 = glob.glob('/tmp/z7m/z7*')[0]; sys.path[:0] = [here, os.path.join(Z7, 'examples', 'zomsp')]
from station_model import offsets
ap = argparse.ArgumentParser(); ap.add_argument('--boots', type=int, default=5); args = ap.parse_args()
OMSCLI = os.path.join(root, 'tools', 'omscli', 'out', 'omscli.dll')
work = tempfile.mkdtemp(prefix='vplc_life_'); flash = os.path.join(work, 'plc')
cert, key, der = (os.path.join(work, n) for n in ('cert.pem', 'key.pem', 'cert.der'))
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
                '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], check=True, capture_output=True)
subprocess.run(['openssl', 'x509', '-in', cert, '-outform', 'DER', '-out', der], check=True)
env = dict(os.environ, ST2OMS_DB_BASE='10', PYTHONPATH=os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
for v in ('v1', 'v2'):
    subprocess.run([sys.executable, os.path.join(root, 'tools', 'st2oms.py'), os.path.join(here, 'station_%s.st' % v), os.path.join(work, 'station_%s.oms' % v)],
                   check=True, env=env, capture_output=True)
off = offsets(os.path.join(here, 'station_v1.st'))
O_CYC, O_TOT, O_MODE = off(['cycles']), off(['totalCycles']), off(['mode'])
DB3, DB10 = '0x8a0e0003', '0x8a0e000a'
fail = []
def check(name, ok, info=''):
    print('  %-66s %s %s' % (name, 'ok' if ok else 'FAIL', info)); ok or fail.append(name)

class Host:
    def __init__(self, payloads):
        self.ready = os.path.join(work, 'ready'); os.path.exists(self.ready) and os.remove(self.ready)
        a = [sys.executable, os.path.join(here, 'omsp_vplc_host.py'), '--flash', flash, '--cert', cert, '--key', key, '--ready', self.ready, '--inputs']
        for p in payloads: a += ['--payload', p]
        self.log = open(os.path.join(work, 'host.log'), 'a'); self.p = subprocess.Popen(a, stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(200):
            if os.path.exists(self.ready): break
            time.sleep(0.1)
        time.sleep(0.6)
    def stop(self):   # power off: SIGTERM -> MC7CTL_SHUTDOWN -> retain.o
        self.p.send_signal(signal.SIGTERM); self.p.wait(20); self.log.close()
    def signal(self, s): self.p.send_signal(s)

def client(*cmds):
    r = subprocess.run(['dotnet', OMSCLI, '127.0.0.1', der, *cmds], capture_output=True, text=True, timeout=90)
    out = {}
    for line in r.stdout.splitlines():
        m = re.match(r'(.+?) -> (0x[0-9a-f]{16})( FAILED)?\s*(.*)$', line)
        if m: out[m.group(1)] = (m.group(3) is None, m.group(4))
    return out
def val(o, cmd):
    ok, t = o.get(cmd, (False, ''))
    if not ok: return None
    m = re.match(r'(real|int|bool) (\S+)', t)
    if m: return float(m.group(2)) if m.group(1) == 'real' else (m.group(2) == 'True') if m.group(1) == 'bool' else int(m.group(2))
    m = re.match(r'bytes\[\d+\] (.*)', t); return bytes.fromhex(m.group(1).replace(' ', '')) if m else None
def db10(o, cmd):
    b = val(o, cmd); return (struct.unpack('>i', b[O_CYC:O_CYC + 4])[0], struct.unpack('>i', b[O_TOT:O_TOT + 4])[0]) if isinstance(b, bytes) and len(b) >= O_TOT + 4 else (None, None)

RETAIN = [('entry_optim1', '2550 0x0c', 'real'), ('arr1_ret[2]', '2550 0x23 3', 'int'), ('entry_stuct_ret.real1', '2550 0x28 0x18', 'real'),
          ('udt1_ret.test5_real', '2550 0x2a 0x10', 'real')]
VOLATILE = [('entry_db_1_real', '2550 0x0b', 'real', 42.42), ('udt1.test5_real', '2550 0x29 0x10', 'real', 42.69), ('entry_arr1[2]', '2550 0x1e 3', 'int', 12)]
def setcmd(path, typ, v): return ('setreal %s %s %s' if typ == 'real' else 'setint %s %s %d') % (DB3, path, v)

print('boot 1: empty flash, download station v1 + PLCSIM DB3')
h = Host([os.path.join(work, 'station_v1.oms'), os.path.join(root, 'tests', 'data', 'plcsim_project4.oms')])
expect = {name: (11.5 if t == 'real' else 222) for name, p, t in RETAIN}
o = client(*[setcmd(p, t, expect[n]) for n, p, t in RETAIN], *[setcmd(p, t, 99) for n, p, t, s in VOLATILE], 'sleep 300',
           *['get %s %s' % (DB3, p) for n, p, t in RETAIN], 'blob %s 2550 3' % DB10)
check('boot 1: retain members written through OMSp', all(val(o, 'get %s %s' % (DB3, p)) == expect[n] for n, p, t in RETAIN))
cyc, tot_prev = db10(o, 'blob %s 2550 3' % DB10)
check('boot 1: station v1 runs (cycles = totalCycles counting)', cyc and tot_prev and cyc > 0, 'cycles %s totalCycles %s' % (cyc, tot_prev))
h.stop()
for boot in range(2, 2 + args.boots):
    h = Host([])
    o = client(*['get %s %s' % (DB3, p) for n, p, t in RETAIN], *['get %s %s' % (DB3, p) for n, p, t, s in VOLATILE], 'blob %s 2550 3' % DB10)
    got = {n: val(o, 'get %s %s' % (DB3, p)) for n, p, t in RETAIN}
    check('boot %d (flash only): retain = last written %s' % (boot, list(expect.values())[0]), all(abs(got[n] - expect[n]) < 1e-4 for n, p, t in RETAIN if got[n] is not None) and None not in got.values(), str(list(got.values())))
    vol = [val(o, 'get %s %s' % (DB3, p)) for n, p, t, s in VOLATILE]
    check('boot %d: non-retain back to start values' % boot, all(v is not None and abs(v - s) < 1e-3 for v, (n, p, t, s) in zip(vol, VOLATILE)), str(vol))
    cyc, tot = db10(o, 'blob %s 2550 3' % DB10)
    check('boot %d: VAR RETAIN totalCycles continues (%s -> %s), cycles restarted (%s)' % (boot, tot_prev, tot, cyc), tot is not None and tot > tot_prev and cyc < tot)
    tot_prev = tot
    expect = {n: (100.0 + boot + 0.25 if t == 'real' else 1000 + boot) for n, p, t in RETAIN}
    client(*[setcmd(p, t, expect[n]) for n, p, t in RETAIN], 'sleep 200')
    if boot == 3:   # warm restart while running: same expectations
        h.signal(signal.SIGUSR1); time.sleep(1.5)
        o = client('get %s 2550 0x0c' % DB3, 'get %s 2550 0x0b' % DB3)
        check('boot 3: warm restart in RUN keeps retain, resets non-retain', val(o, 'get %s 2550 0x0c' % DB3) == expect['entry_optim1'] and abs(val(o, 'get %s 2550 0x0b' % DB3) - 42.42) < 1e-3)
    o = client('blob %s 2550 3' % DB10); tot_prev = db10(o, 'blob %s 2550 3' % DB10)[1] or tot_prev
    h.stop()

print('live update: station v2 over OMSp (our stack) while v1 runs')
h = Host([])
o = client('blob 81 3736 3', 'blob %s 2550 3' % DB10); q = val(o, 'blob 81 3736 3'); c0 = db10(o, 'blob %s 2550 3' % DB10)
check('before update: v1 outputs QB1 = mode (1)', isinstance(q, bytes) and q[1] == 1, 'QB1=%s' % (q[1] if isinstance(q, bytes) else None))
from zomsp import Client, Library
lib = Library(os.path.join(Z7, 'zig-out', 'lib', 'libzomsp.so'))
oms = open(os.path.join(work, 'station_v2.oms'), 'rb').read()
frame = b'MC7VPLC1' + struct.pack('<II', len(oms), 3) + oms; frame += bytes((1 << 16) - len(frame))
t0 = time.monotonic()
with Client('127.0.0.1', 102, cert, '/usr/lib/x86_64-linux-gnu/libssl.so.3', lib) as cl:
    cl.begin(); cl.upload(2000, 42, frame); cl.end()
time.sleep(0.8)
o = client('blob 81 3736 3', 'blob %s 2550 3' % DB10, 'sleep 500', 'blob %s 2550 3' % DB10, 'get %s 2550 0x0c' % DB3)
q = val(o, 'blob 81 3736 3')
check('after update: v2 outputs QB1 = mode + 10 (11)', isinstance(q, bytes) and q[1] == 11, 'QB1=%s, %.0f ms upload' % (q[1] if isinstance(q, bytes) else None, (time.monotonic() - t0) * 1e3))
log = open(os.path.join(work, 'host.log')).read()
check('download over OMSp acknowledged by the CPU', 'program download over OMSp #1: result 0' in log)
b1 = val(o, 'blob %s 2550 3' % DB10);
c1 = (struct.unpack('>i', b1[O_CYC:O_CYC + 4])[0], struct.unpack('>i', b1[O_TOT:O_TOT + 4])[0]) if isinstance(b1, bytes) else (None, None)
check('after update: DB10 data kept (totalCycles %s -> %s did not restart)' % (c0[1], c1[1]), c1[1] is not None and c0[1] is not None and c1[1] >= c0[1])
check('after update: DB3 retain untouched', val(o, 'get %s 2550 0x0c' % DB3) == expect['entry_optim1'])
h.stop()
h = Host([])
o = client('blob 81 3736 3', 'blob %s 2550 3' % DB10, 'sleep 400', 'blob %s 2550 3' % DB10); q = val(o, 'blob 81 3736 3')
check('reboot after update: v2 runs from flash (QB1 = 11)', isinstance(q, bytes) and q[1] == 11)
h.stop()
rec = open(os.path.join(flash, 'flash', 'RData', 'retain.o'), 'rb').read()
print('  retain.o: %d bytes, head %s' % (len(rec), rec[:4].hex()))
print('%d checks failed: %s' % (len(fail), fail)); sys.exit(1 if fail else 0)
