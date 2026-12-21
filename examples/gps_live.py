# -*- coding: ascii -*-
"""Live PLC demo: the standalone runtime (mc7plc, no Python) scans the GPS->UTM program cyclically on the z7 shared
memory file; this script is only the "outside world" (HMI / z7 client): it writes latitude/longitude into DB10 and watches
easting/northing/zone follow.  It reports the write -> updated-output latency and checks every result bit-for-bit against
the x86-template corpus.

  ZYM_ROOT=... python3 examples/gps_live.py [--cycle-us 1000] [--rounds 20] [--interactive]
"""
import os, sys, json, struct, time, subprocess, argparse
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'python')); sys.path.insert(0, HERE)
os.environ.setdefault('ZYM_ROOT', os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
import mc7vm, gps_pkg as G

ap = argparse.ArgumentParser()
ap.add_argument('--cycle-us', type=int, default=1000); ap.add_argument('--rounds', type=int, default=20)
ap.add_argument('--shm', default='/tmp/s7_plc_shm'); ap.add_argument('--bin', default=os.path.join(HERE, '..', 'zig-out', 'bin', 'mc7plc'))
ap.add_argument('--backend', default='x64'); ap.add_argument('--interactive', action='store_true')
a = ap.parse_args()

pkg = G.build(a.cycle_us)[0].save('/tmp/gps_live_pkg.json')
if os.path.exists(a.shm): os.remove(a.shm)
plc = subprocess.Popen([a.bin, pkg, '--shm', a.shm, '--max-dbs', '64', '--cycle-us', str(a.cycle_us), '--backend', a.backend, '--stats-ms', '1000'],
                       stderr=subprocess.PIPE, text=True)
time.sleep(0.3)
z7 = mc7vm.Z7Image.open(a.shm, max_dbs=64)           # the outside world's view of the SAME file
T = G.TABLE_DB
def rd(): return (z7.read('DB', G.EAST, 8, T), z7.read('DB', G.NORTH, 8, T), z7.read('DB', G.ZONE, 4, T))
def show(lat, lon, r): return 'lat %9.4f lon %10.4f -> zone %2d  E %12.3f  N %13.3f' % (lat, lon, struct.unpack('>f', r[2])[0], struct.unpack('>d', r[0])[0], struct.unpack('>d', r[1])[0])

if a.interactive:
    print('type "lat lon" (Ctrl-D to quit); the PLC updates UTM live')
    for line in sys.stdin:
        try: lat, lon = map(float, line.split())
        except ValueError: continue
        t0 = time.perf_counter_ns(); old = rd()
        z7.put('d', 'DB', G.LAT, lat, T); z7.put('d', 'DB', G.LON, lon, T)
        while rd() == old and time.perf_counter_ns() - t0 < 1e9: pass
        print(show(lat, lon, rd()), '  (%.0f us)' % ((time.perf_counter_ns() - t0) / 1e3))
    plc.terminate(); sys.exit(0)

corp = json.loads(open(os.path.join(HERE, '..', 'tests', 'data', 'gps_corpus.jsonl')).readline())
iv0 = corp['iv'][0][0]
def ref(vec, name, n): o = (corp['offs'][name] - iv0) * 2; return bytes.fromhex(vec['out'][o:o + 2 * n])
lat_us = []; bad = 0; n = 0
for rnd in range(a.rounds):
    for vec in corp['vec']:
        want = (ref(vec, 'utmEastEng', 8), ref(vec, 'utmNorthEng', 8), ref(vec, 'UTM_zone', 4))
        if rd() == want:                      # make consecutive vectors differ so a change is observable
            z7.put('d', 'DB', G.LAT, 1.0, T); z7.put('d', 'DB', G.LON, 1.0, T); time.sleep(0.01 + 2 * a.cycle_us / 1e6)
        t0 = time.perf_counter_ns()
        z7.put('d', 'DB', G.LAT, vec['lat'], T); z7.put('d', 'DB', G.LON, vec['lon'], T)
        while rd() != want and time.perf_counter_ns() - t0 < 2e9: pass
        dt = time.perf_counter_ns() - t0
        ok = rd() == want; bad += not ok; n += 1; lat_us.append(dt / 1e3)
        if rnd == 0: print(show(vec['lat'], vec['lon'], rd()), '  %7.0f us  %s' % (dt / 1e3, 'bit-identical to x86 templates' if ok else 'MISMATCH'))
lat_us.sort()
print('\n%d live updates, %d mismatches.  write->UTM latency (cycle %d us): median %.0f us, p99 %.0f us, max %.0f us' % (
      n, bad, a.cycle_us, lat_us[len(lat_us) // 2], lat_us[int(len(lat_us) * .99)], lat_us[-1]))
plc.terminate()
try: err = plc.communicate(timeout=3)[1]
except Exception: err = ''
print('PLC runtime stats (last lines):'); [print('  ' + l) for l in err.strip().splitlines()[-3:]]
sys.exit(1 if bad else 0)
