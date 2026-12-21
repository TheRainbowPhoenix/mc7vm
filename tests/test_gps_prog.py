# -*- coding: ascii -*-
"""The standalone GPS PLC program (OB1 -> FB_GPS_UTM with instance DB, DB10 table) vs the x86-template corpus."""
import os, sys, json, struct, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'python')); sys.path.insert(0, os.path.join(HERE, '..', 'examples'))
os.environ.setdefault('ZYM_ROOT', os.path.abspath(os.path.join(HERE, '..', 'third_party', 'zymatik')))
import mc7vm, gps_pkg as G
lib = mc7vm.load()
pk, off = G.build()
corp = [json.loads(l) for l in open(os.path.join(HERE, 'data', 'gps_corpus.jsonl'))][0]
iv0 = corp['iv'][0][0]
def ref(vec, name, n): o = (corp['offs'][name] - iv0) * 2; return bytes.fromhex(vec['out'][o:o + 2 * n])
bad = 0
for backend in ('x64', 'threaded', 'predecoded'):
    img = mc7vm.Z7Image.anon(max_dbs=16); p = mc7vm.Prog(lib, pk.d, backend)
    good = 0
    for vec in corp['vec']:
        img.put('d', 'DB', G.LAT, vec['lat'], G.TABLE_DB); img.put('d', 'DB', G.LON, vec['lon'], G.TABLE_DB)
        p.scan(img)
        got = (img.read('DB', G.EAST, 8, G.TABLE_DB), img.read('DB', G.NORTH, 8, G.TABLE_DB), img.read('DB', G.ZONE, 4, G.TABLE_DB))
        want = (ref(vec, 'utmEastEng', 8), ref(vec, 'utmNorthEng', 8), ref(vec, 'UTM_zone', 4))
        good += got == want
    t = time.time(); n = 5000
    for _ in range(n): p.scan(img)
    dt = time.time() - t
    print('%-10s %d/%d bit-identical to the x86 templates; %.1f us/scan (ctypes round trip included)' % (backend, good, len(corp['vec']), dt / n * 1e6))
    bad += len(corp['vec']) - good
print('FAILED' if bad else 'ALL PASSED'); sys.exit(1 if bad else 0)
