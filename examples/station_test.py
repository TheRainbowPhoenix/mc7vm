# -*- coding: ascii -*-
"""ST project 'station' (examples/station.st) -> zymatik -> tools/st2oms.py -> vPLC CPU (C ABI) -> scan-by-scan check of every
output, the analog output and instance-DB values against an independent Python model of the ST program.
  python3 examples/station_test.py [STATION.st]"""
import ctypes, mmap, os, sys, struct, shutil, subprocess, random
here = os.path.dirname(os.path.abspath(__file__)); root = os.path.join(here, '..')
src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, 'station.st')
subprocess.run([sys.executable, os.path.join(root, 'tools', 'st2oms.py'), src, '/tmp/station.oms'], check=True)
sys.path.insert(0, here)
from station_model import Model, offsets, make_plan
off = offsets(src)
lib = ctypes.CDLL(os.path.join(root, 'zig-out', 'lib', 'libmc7vm.so'))
lib.mc7cpu_open.restype = ctypes.c_void_p
lib.mc7cpu_open.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
lib.mc7cpu_install.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
for f in ('mc7cpu_activate', 'mc7cpu_scan', 'mc7cpu_close'): getattr(lib, f).argtypes = [ctypes.c_void_p]
lib.mc7cpu_diag.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]; lib.mc7cpu_diag.restype = ctypes.c_size_t
I, Q, DB0, DBSZ = 0, 65536, 327680, 65536

buf = mmap.mmap(-1, DB0 + 4 * DBSZ); addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
flash = '/tmp/vf_station'; shutil.rmtree(flash, ignore_errors=True)
h = lib.mc7cpu_open(flash.encode(), addr, len(buf), int(os.environ.get('BACKEND', '2')), 1)
pay = open('/tmp/station.oms', 'rb').read()
print('install', lib.mc7cpu_install(h, pay, len(pay)), 'objects, activate ->', lib.mc7cpu_activate(h), 'rejected')
m = Model(); bad = 0
plan = make_plan()
for n, (i0, i1, i2, raw) in enumerate(plan):
    buf[I] = i0 | i1 << 1 | i2 << 2; buf[I + 64:I + 66] = struct.pack('>h', raw)
    lib.mc7cpu_scan(h)
    q0, mode, qw = m.scan(bool(i0), bool(i1), bool(i2), raw)
    got = (buf[Q] & 0x0f, buf[Q + 1], struct.unpack('>H', buf[Q + 80:Q + 82])[0])
    if got != (q0, mode, qw):
        bad += 1
        if bad <= 5: print('  scan %d in=%s exp Q0=%#x QB1=%d QW80=%d got Q0=%#x QB1=%d QW80=%d' % (n, (i0, i1, i2, raw), q0, mode, qw, *got))
db = buf[DB0 + DBSZ:DB0 + 2 * DBSZ]
rd = lambda o, f='>i': struct.unpack(f, db[o:o + struct.calcsize(f)])[0]
checks = [('cycles', rd(off(['cycles'])), m.cycles), ('pump1.starts', rd(off(['pump1', 'starts'])), m.p[0]['starts']),
          ('pump2.starts', rd(off(['pump2', 'starts'])), m.p[1]['starts']), ('pump1.runScans', rd(off(['pump1', 'runScans'])), m.p[0]['runScans']),
          ('idx', rd(off(['idx']), '>h'), m.idx)]
hb = off(['history'])
checks.append(('history[0..7]', [round(struct.unpack('>f', db[hb + 4 * i:hb + 4 * i + 4])[0], 3) for i in range(8)], [round(x, 3) for x in m.hist]))
for name, got, exp in checks: print('  DB1 %-15s vPLC %s  model %s  %s' % (name, got, exp, 'ok' if got == exp else 'MISMATCH'))
d = (ctypes.c_uint32 * 16)(); nd = lib.mc7cpu_diag(h, d, 16)
print('%d scans: %d output mismatches, diag %s' % (len(plan), bad, [hex(x >> 16) for x in d[:nd]]))
lib.mc7cpu_close(h)
sys.exit(1 if bad or any(g != e for _, g, e in checks) else 0)
