# -*- coding: ascii -*-
"""GPS lat/long -> UTM ST program (ST_GPS_UTM.st, TIA paste) as a whole-program corpus entry: the Python toolchain
compiles it, operands are remapped to %L exactly like tools/x86_oracle/utm_diff.py, the expected frames come from the
REAL x86 templates (emulated DLL; IF/ELSE sequenced by the harness from the real compare) and the Python VM.
Usage: ZYM_VPLC_DLL_BIN=... python3 gen_gps_corpus.py OUT.jsonl"""
import os, sys, json, struct, copy
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM); sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'tools'))  # tools/utm_diff.py
import utm_diff as U
from zymatik.mc7plus import ir
from zymatik.mc7plus.asm import assemble_ir
from zymatik.vm.engine import PLC, Frame
from x86exec import Vplc
import importlib.util
_sp = importlib.util.spec_from_file_location('gen_ops_corpus', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'gen_ops_corpus.py'))
_m = importlib.util.module_from_spec(_sp); _sp.loader.exec_module(_m); capture = _m.capture

def segments(nb):
    """Split the straight-line program at the IF/ELSE exactly like utm_diff.run_real: the Python assembler / DLL compile
    step does not link conditional jumps (report section 12), so the branch is followed from the REAL compare result."""
    S = [st for st in nb.statements if ir.op_name(st.op) not in ('RET', 'LABEL')]
    names = [ir.op_name(st.op) for st in S]
    i = names.index('LD_CMP')
    j = i + 1
    k = j + 1; then = []
    while not (names[k] == 'JMP' and S[k].statement_condition == 0): then.append(S[k]); k += 1
    k += 1; els = []
    while names[k] in ('MOVE',) and len(els) < 1: els.append(S[k]); k += 1
    return [S[:i + 1], then, els, S[k:]], S[j].statement_condition


def asm(nb, stmts):
    b = copy.deepcopy(nb); b.statements = list(stmts)
    a = assemble_ir(b)
    return bytes(a.code), bytes(a.constants)


def main(outp):
    unit, res, nb = U.remap_block()
    offs = {n: res.block.frame_offsets[n][0] for n in U.NAMES}
    segs, jc = segments(nb)
    iv = [[min(offs.values()), max(offs.values()) + 8], [U.TEMP_BASE['lreal'], U.TEMP_BASE['real'] + 0x100], [U.CONV_BASE, U.CONV_BASE + 0x100]]
    rec = {'prog': 'gps_utm_segments', 'iv': iv, 'offs': offs, 'jc': jc, 'segs': []}
    for sg in segs:
        code, const = asm(nb, sg)
        rec['segs'].append({'code': code.hex(), 'const': const.hex()})
    v0 = Vplc(); v0.setup_frame(bytes(U.FRAME), size=U.FRAME)
    vec = []
    for lat, lon in U.POINTS:
        fr = bytearray(U.FRAME)
        struct.pack_into('>d', fr, offs['longitude'], lon); struct.pack_into('>d', fr, offs['latitude'], lat)
        m = U.run_real(nb, bytes(fr))
        vec.append({'in': ''.join(bytes(fr[x:y]).hex() for x, y in iv), 'out': ''.join(m[x:y].hex() for x, y in iv), 'lat': lat, 'lon': lon})
    rec['vec'] = vec
    open(outp, 'w').write(json.dumps(rec) + '\n')
    print('segments', len(segs), 'wrote', len(vec), 'vectors')

if __name__ == '__main__':
    main(sys.argv[1])
