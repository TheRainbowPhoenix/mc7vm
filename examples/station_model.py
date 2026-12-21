# -*- coding: ascii -*-
"""Shared by station_test.py (direct C calls) and zomsp_ctl_e2e.py (zOMSp -> control block -> mc7cpu): the ST program 'station'
written independently in Python, the input plan, and instance-DB offsets from the zymatik frame layout."""
import os, random, struct, sys

def offsets(src):
    sys.path.insert(0, os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
    from zymatik.st import compiler
    units = {u.name: u for u in compiler.compile_file(src).units}
    def off(path):   # byte offset of Station.<a>.<b> in the instance DB
        blk, o = units['Station'].block, 0
        for i, name in enumerate(path):
            pos = blk.frame_offsets[name]; o += pos[0]
            if i + 1 < len(path): blk = units[{'pump1': 'Motor', 'pump2': 'Motor', 'levelSw': 'Hysteresis', 'alarmBlink': 'Blinker'}[name]].block
        return o
    return off

class Model:   # the ST program, written independently in Python
    def __init__(s):
        s.p = [dict(run=False, starts=0, runScans=0, last=False) for _ in range(2)]
        s.hq = False; s.cnt = 0; s.bq = False; s.cycles = 0; s.idx = 0; s.hist = [0.0] * 8
    def motor(s, m, start, stop, il):
        if stop or not il: m['run'] = False
        elif start: m['run'] = True
        if m['run'] and not m['last']: m['starts'] += 1
        if m['run']: m['runScans'] += 1
        m['last'] = m['run']
    def scan(s, i0, i1, i2, raw):
        f32 = lambda x: struct.unpack('>f', struct.pack('>f', x))[0]
        level = f32(f32(f32(float(raw)) * f32(100.0)) / f32(27648.0))
        if level >= 80.0: s.hq = True
        elif level <= 20.0: s.hq = False
        s.motor(s.p[0], i0 or s.hq, i1, not i2)
        s.motor(s.p[1], s.hq and level > 90.0, i1 or level < 30.0, not i2)
        s.cnt += 1
        if s.cnt >= 5: s.cnt = 0; s.bq = not s.bq
        mode = 2 if s.p[0]['run'] and s.p[1]['run'] else 1 if (s.p[0]['run'] or s.p[1]['run']) else 0
        q0 = s.p[0]['run'] | s.p[1]['run'] << 1 | (i2 and s.bq) << 2 | (mode > 0) << 3
        s.hist[s.idx] = level; s.idx = (s.idx + 1) % 8; s.cycles += 1
        x = f32(level * f32(10.0)); qw = int(round(x)) if abs(x - int(x)) != 0.5 else int(x) + (int(x) % 2) * (1 if x > 0 else -1)
        return q0, mode, qw & 0xffff


def make_plan():
    rng = random.Random(7)
    plan = [(0, 0, 0, 0)] * 10 + [(1, 0, 0, 0)] * 3 + [(0, 0, 0, 0)] * 10 + [(0, 1, 0, 0)] * 2 + [(0, 0, 0, 27648 * 85 // 100)] * 15 + \
           [(0, 0, 0, 27648 * 95 // 100)] * 10 + [(0, 0, 1, 27648 * 95 // 100)] * 12 + [(0, 0, 0, 27648 * 25 // 100)] * 10 + \
           [(0, 0, 0, 27648 * 10 // 100)] * 10 + [(rng.random() < .2, rng.random() < .05, rng.random() < .05, rng.randrange(0, 27649)) for _ in range(400)]
    return plan
