"""zymatik -> mc7vm runtime checks: compile each ST program with zymatik, run it once on mc7run (threaded and x64 backends)
and compare instance variables with the expected values.  python3 tools/zym_semantics.py   (ZYM_ROOT = the zymatik checkout)"""
import os, sys, subprocess, tempfile
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM)
from zymatik.st.compiler import compile_source
S = os.path.join(ROOT, 'examples', 'gap_survey', 'semantics')
CASES = [   # file, {variable: (bytes, expected)}
    ('iec_fbs.st', {'ok': (2, 127)}),          # CTU / CTD counting and reset, R_TRIG, F_TRIG, RS, SR
    ('counter_q.st', {'ok': (2, 1)}),          # q := c1.Q reads the counter status bit, not its flags byte
    ('slices.st', {'ok': (2, 31)}),            # w.%X3, w.%B1, d.%B0, w.%X0 := TRUE, d.%W1; literal moves sized by the target
    ('array_of_struct.st', {'ok': (2, 1)}),    # arr[i] := a, arr[i].x, arr[1].y (member offset), array of UDT size
    ('norm_scale.st', {'ok': (2, 15)}),        # NORM_X / SCALE_X operand order and type selectors
    ('array_bounds.st', {'s': (4, 45), 't': (4, 215)}),   # ARRAY[1..5], ARRAY[-2..2] OF DINT, Int result into DInt element
    (os.path.join(ZYM, 'tests', 'corpus', 'src2', 'b06_array2d.st'), {'diag': (2, 66), 'total': (4, 264)}),   # 2-D, FOR bounds
]
bad = 0
for f, exp in CASES:
    p = f if os.path.isabs(f) else os.path.join(S, f)
    u = compile_source(open(p).read()).units[-1]
    d = tempfile.mkdtemp(); b, c = os.path.join(d, 'c.bin'), os.path.join(d, 'c.const')
    open(b, 'wb').write(u.code); open(c, 'wb').write(u.constants)
    for be in ('threaded', 'x64'):
        out = subprocess.run([os.path.join(ROOT, 'zig-out', 'bin', 'mc7run'), '--backend', be, '--const', c, b], capture_output=True, text=True)
        pb = [l for l in (out.stdout + out.stderr).splitlines() if l.startswith('pb4')]
        got = {}
        if pb:
            mem = bytes.fromhex(pb[-1].split('= ')[1])
            for v, (n, _) in exp.items():
                o = u.block.frame_offsets[v][0]; got[v] = int.from_bytes(mem[o:o + n], 'big', signed=True)
        ok = all(got.get(v) == e for v, (_, e) in exp.items())
        bad += not ok
        print('%-4s %-20s %-8s %s' % ('ok' if ok else 'BAD', os.path.basename(p), be, got))
print('zym_semantics: %d runs, %d bad' % (2 * len(CASES), bad))
sys.exit(1 if bad else 0)
