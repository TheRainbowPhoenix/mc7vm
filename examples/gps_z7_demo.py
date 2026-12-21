# -*- coding: ascii -*-
"""End-to-end: ST_GPS_UTM on the Zig VM, I/O through a z7-layout shared memory file.

  z7 side (here: a second mapping of the same file, standing in for the S7 server / a Python vPLC) writes the GPS
  coordinates into DB1; the PLC "scan" (Python glue) copies them into the block's %L frame, runs the program on mc7vm
  and writes UTM easting / northing / zone back into DB1.  Results are compared bit-for-bit with what the real x86
  templates produced (tests/data/gps_corpus.jsonl, recorded from the emulated vPLC DLL).

  ZYM_ROOT=/path/to/zymatik-master python3 gps_z7_demo.py [shm-file]
"""
import os, sys, json, struct, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'python'))
ZYM = os.environ.setdefault('ZYM_ROOT', os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
import mc7vm, block_runner
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))  # tools/utm_diff.py
import utm_diff as U

shm = sys.argv[1] if len(sys.argv) > 1 else '/tmp/s7_plc_shm'
lib = mc7vm.load()
plc = mc7vm.Plc(lib)
img = mc7vm.Z7Image.open(shm, max_dbs=4)            # the PLC's view
z7 = mc7vm.Z7Image.open(shm, max_dbs=4)             # "z7 / S7 client" view of the SAME file

# 1. compile the ST program with the Zymatik toolchain; operands remapped to the block frame (see README: "legalize")
unit, res, nb = U.remap_block()
off = {n: res.block.frame_offsets[n][0] for n in U.NAMES}

# 2. the interface map: DB1 is the data table the outside world sees
DB, LAT, LON, EAST, NORTH, ZONE = 1, 0, 8, 16, 24, 32
bind = [(off['latitude'], 8, 'in', 'DB', DB, LAT), (off['longitude'], 8, 'in', 'DB', DB, LON),
        (off['utmEastEng'], 8, 'out', 'DB', DB, EAST), (off['utmNorthEng'], 8, 'out', 'DB', DB, NORTH),
        (off['UTM_zone'], 4, 'out', 'DB', DB, ZONE)]
runner = block_runner.BlockRunner(lib, plc, nb, U.FRAME, bind)
print('basic blocks: %d, labels: %s' % (len(runner.blocks), sorted(runner.labels)))

# 3. reference = the real x86 templates (emulated DLL) recorded in the corpus
corp = json.loads(open(os.path.join(HERE, '..', 'tests', 'data', 'gps_corpus.jsonl')).readline())
iv0 = corp['iv'][0][0]
def ref(vec, name, n): o = (corp['offs'][name] - iv0) * 2; return bytes.fromhex(vec['out'][o:o + 2 * n])

good = 0
for vec in corp['vec']:
    z7.put('d', 'DB', LAT, vec['lat'], DB); z7.put('d', 'DB', LON, vec['lon'], DB)   # outside world writes inputs
    runner.scan(img)                                                                     # one PLC scan
    got = (z7.read('DB', EAST, 8, DB), z7.read('DB', NORTH, 8, DB), z7.read('DB', ZONE, 4, DB))   # outside world reads outputs
    want = (ref(vec, 'utmEastEng', 8), ref(vec, 'utmNorthEng', 8), ref(vec, 'UTM_zone', 4))
    ok = got == want; good += ok
    print('%9.4f %10.4f -> zone %2d  E=%14.4f N=%15.4f  %s' % (vec['lat'], vec['lon'], struct.unpack('>f', got[2])[0],
          struct.unpack('>d', got[0])[0], struct.unpack('>d', got[1])[0], 'bit-identical to x86 templates' if ok else 'DIFFERS'))
print('%d/%d points bit-identical to the real x86 templates' % (good, len(corp['vec'])))

t = time.time(); n = 2000
for _ in range(n): runner.scan(img)
dt = time.time() - t
print('%d scans in %.3fs = %.0f scans/s (%.1f us/scan, x64 JIT backend, Python glue included)' % (n, dt, n / dt, dt / n * 1e6))
