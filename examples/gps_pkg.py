# -*- coding: ascii -*-
"""Build the standalone GPS->UTM PLC program package.

  FB_GPS_UTM   the ST_GPS_UTM function block compiled by Zymatik; its static/in/out members live in the INSTANCE DB, reached
               like the real compiler does: `[@PB.4 + bitoff]` (pointer slot @PB.4 bound to instance DB 1); temporaries in %L.
  OB1          the cyclic organization block: copies the entry latitude / longitude from the HMI table DB10 into the FB
               instance, calls the FB (DI = DB1), copies easting / northing / zone back to DB10.

  DB10 (the table the outside world reads / writes, S7 big-endian):  0 LREAL latitude   8 LREAL longitude
                                                                     16 LREAL easting  24 LREAL northing  32 REAL zone

  ZYM_ROOT=/path/to/zymatik-master python3 gps_pkg.py out.json
"""
import os, sys, copy
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'python'))
ZYM = os.environ.setdefault('ZYM_ROOT', os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
import pkgbuild as P
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))  # tools/utm_diff.py
import utm_diff as U
from zymatik.mc7plus import ir
from zymatik.mc7plus.ir import NativePointerOffset, LocalAddress

TABLE_DB, INST_DB = 10, 1
LAT, LON, EAST, NORTH, ZONE = 0, 8, 16, 24, 32


def build(cycle_us=1000):
    unit, res, nb = U.remap_block()                       # local-frame variant (members at %L offsets)
    b = res.block
    nb = copy.deepcopy(b); nb.frame_size = U.FRAME
    off = {}
    for st in nb.statements:
        ops = []
        for o in st.operands:
            if isinstance(o, ir.SimpleAccess):
                key = (o.section, o.name) if (o.section, o.name) in b.frame_offsets else o.name
                byte = b.frame_offsets[key][0]
                off[o.name] = byte
                # instance data = real VPLC form: indirect access through pointer slot @PB.4 (bound to the instance DB), bit offset
                o = NativePointerOffset(optype=o.optype, scope_name='block', index=4, offset_bits=byte * 8)
            elif isinstance(o, ir.NativeDirect):
                w = 8 if o.pool == 'lreal' else 4
                o = LocalAddress(optype=o.optype, byte=U.TEMP_BASE[o.pool] + w * o.index, bit=0)
            ops.append(o)
        st.operands = ops
    stmts = U.legalize([s for s in nb.statements if ir.op_name(s.op) != 'NOP'])
    off = {n: b.frame_offsets[n][0] if n in b.frame_offsets else None for n in U.NAMES}
    for n in ('latitude', 'longitude', 'utmEastEng', 'utmNorthEng', 'UTM_zone'):
        if off[n] is None:
            for k, v in b.frame_offsets.items():
                if (k[1] if isinstance(k, tuple) else k) == n: off[n] = v[0]
    pk = P.Package('GPS_UTM', main='OB1', main_di=0, cycle_us=cycle_us)
    pk.add_block('FB_GPS_UTM', stmts, frame=U.FRAME, template=nb)
    T = TABLE_DB
    pk.add_block('OB1', [P.Call('FB_GPS_UTM', di=INST_DB,
                                copy_in=[(('DB', T, LAT), ('DI', off['latitude']), 8), (('DB', T, LON), ('DI', off['longitude']), 8)],
                                copy_out=[(('DI', off['utmEastEng']), ('DB', T, EAST), 8), (('DI', off['utmNorthEng']), ('DB', T, NORTH), 8),
                                          (('DI', off['UTM_zone']), ('DB', T, ZONE), 4)])], frame=0x100)
    return pk, off


if __name__ == '__main__':
    pk, off = build()
    out = sys.argv[1] if len(sys.argv) > 1 else 'gps_utm.json'
    pk.save(out)
    print('wrote %s  (blocks: %s, instance offsets: %s)' % (out, [b['name'] for b in pk.d['blocks']],
          {k: off[k] for k in ('latitude', 'longitude', 'utmEastEng', 'utmNorthEng', 'UTM_zone')}))
