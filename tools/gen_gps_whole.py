# -*- coding: ascii -*-
"""GPS lat/long -> UTM (ST_GPS_UTM.st) as ONE whole-program record: the program's IF/ELSE is now lowered to the AX block form
(JMP{COND} T; JMP E; LABEL T ...), which the vPLC DLL's compile accepts, so no branch following by the harness is needed any more:
the DLL record interpreter follows the real jumps.  Record format = progs corpus (prog/code/const/stream/blobs/iv/vec).
Usage: ZYM_VPLC_DLL_BIN=... python3 gen_gps_whole.py OUT.jsonl"""
import os, sys, json, struct, copy
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM); sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))  # tools/utm_diff.py
import utm_diff as U
from zymatik.mc7plus import ir
from zymatik.mc7plus.asm import assemble_ir
from x86exec import Vplc
import dllc, importlib.util
_sp = importlib.util.spec_from_file_location('gen_ops_corpus', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'gen_ops_corpus.py'))
_m = importlib.util.module_from_spec(_sp); _sp.loader.exec_module(_m); capture = _m.capture

def main(outp):
    unit, res, nb = U.remap_block()
    offs = {n: res.block.frame_offsets[n][0] for n in U.NAMES}
    names = [ir.op_name(s.op) for s in nb.statements]
    print('statements', len(names), 'JMP', names.count('JMP'), 'LABEL', names.count('LABEL'))
    a = assemble_ir(copy.deepcopy(nb)); code = bytes(a.code); const = bytes(a.constants)
    iv = [[min(offs.values()), max(offs.values()) + 8], [U.TEMP_BASE['lreal'], U.TEMP_BASE['real'] + 0x100], [U.CONV_BASE, U.CONV_BASE + 0x100]]
    v = dllc.vplc(fresh=True); v.setup_frame(bytes(U.FRAME), size=U.FRAME)
    c = v.compile(code, aux=const, hdr=v.default_header(U.FRAME))
    rec = {'prog': 'gps_utm_whole', 'code': code.hex(), 'const': const.hex(), 'status': c['status'], 'detail': c['detail'], 'iv': iv, 'offs': offs}
    if c['status'] == 0:
        rec.update(capture(v, c))
        rec['stream'] = dllc.walk_stream(v, c['state'][7]); rec.pop('capture_error', None)   # multi-chunk: capture() cannot read it linearly
        print('compiled: stream words', len(rec['stream']), 'end' if any(w >> 24 == 3 for w in rec['stream']) else 'NO END RECORD')
    else:
        print('DLL compile status', c['status'], c['detail'])
    vec = []
    if c['status'] == 0 and any(w >> 24 == 3 for w in rec['stream']):
        for lat, lon in U.POINTS:
            fr = bytearray(U.FRAME)
            struct.pack_into('>d', fr, offs['longitude'], lon); struct.pack_into('>d', fr, offs['latitude'], lat)
            v.setup_frame(bytes(fr), size=U.FRAME)
            r = v.run_records(c['state'][7], rlo=0, maxins=4000000)
            rf = bytes(v.mu.mem_read(v.frame, U.FRAME))
            vec.append({'in': ''.join(bytes(fr[x:y]).hex() for x, y in iv), 'out': ''.join(rf[x:y].hex() for x, y in iv),
                        'rlo_out': r['rlo'] & 1, 'fault': int(bool(r['fault'])), 'lat': lat, 'lon': lon,
                        'zone_out': struct.unpack('>d', rf[offs['easting']:offs['easting'] + 8])[0] if 'easting' in offs else 0})
    rec['vec'] = vec
    open(outp, 'w').write(json.dumps(rec) + '\n')
    print('vectors', len(vec), 'err kinds', sorted(set(x['fault'] for x in vec)))
if __name__ == '__main__': main(sys.argv[1])
