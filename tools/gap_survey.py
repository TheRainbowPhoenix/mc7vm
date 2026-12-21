# -*- coding: ascii -*-
"""Gap survey: compile ST / SCL / LAD sources with zymatik, load and run every block once on mc7vm, and report what is left.

  python3 tools/gap_survey.py [--json OUT.json] [FILES...]      (default: the built-in source list below)

Per block: zymatik compile error | mc7vm compile reject (operator, reason) | run fault (Unimplemented template id + operator) | ok.
Run = one pass of the block with a zero %L frame and a zero @PB.4 instance (mc7run --backend threaded).  A fault on a zero frame
can be data-dependent (e.g. a pointer the caller should bind); rejects and Unimplemented are not.
The SIMATIC AX system libraries ship as encrypted compiled bodies; they are not decrypted here.  examples/gap_survey/ax_style.st
holds ST counterparts of their functions (math, conversion, counters, timers, edge detection, bit access, bistable).
"""
import sys, os, re, json, glob, subprocess, tempfile, collections
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM)
from zymatik.st.compiler import compile_source
MC7RUN = os.path.join(ROOT, 'zig-out', 'bin', 'mc7run')

DEFAULT = ([os.path.join(ROOT, 'examples/gap_survey/ax_style.st'), os.path.join(ROOT, 'examples/station.st'),
            os.path.join(ROOT, 'examples/alarm_demo/alarm_fb.st'), '/mnt/user-data/uploads/4ae8c490-ST_GPS_UTM.st']
           + sorted(glob.glob(os.path.join(ZYM, 'tests/st/*.st'))) + sorted(glob.glob(os.path.join(ZYM, 'tests/corpus/src2/b*.st')))
           + sorted(glob.glob(os.path.join(ZYM, 'examples/pumping_station/Program blocks/*.scl')))
           + sorted(glob.glob(os.path.join(ZYM, 'tests/fld/*.xml'))) + sorted(glob.glob(os.path.join(ZYM, 'tests/fbdplc_testdata/blocks/*.xml')))
           + sorted(glob.glob(os.path.join(ZYM, 'examples/pumping_station/Program blocks/*.xml'))))

BLOCK = re.compile(r'(?is)^\s*(FUNCTION_BLOCK|FUNCTION|PROGRAM|TYPE|ORGANIZATION_BLOCK|DATA_BLOCK)\b.*?^\s*END_(FUNCTION_BLOCK|FUNCTION|PROGRAM|TYPE|ORGANIZATION_BLOCK|DATA_BLOCK)\s*;?', re.M)


def vm_check(code, consts):
    """(status, detail) for one compiled block: ('ok', ''), ('reject', op/reason), ('fault', what)"""
    d = tempfile.mkdtemp(prefix='gap_')
    b, cf = os.path.join(d, 'c.bin'), os.path.join(d, 'c.const')
    open(b, 'wb').write(code); open(cf, 'wb').write(consts)
    r = subprocess.run([MC7RUN, '--trace', '--backend', 'threaded', '--const', cf, b], capture_output=True, text=True, timeout=60)
    out = r.stdout + r.stderr
    if 'load failed' in out or 'reject: status' in out:
        why = []
        for pat in (r'select -1: op (\w+)', r'verdict (\w+)', r'blob fail (\w+)', r'never (\w+)', r'operand \d+ kind (\w+) dt (\d+)'):
            why += re.findall(pat, out)
        st = re.findall(r'reject: status (\d+/\d+)', out)
        return 'reject', '%s %s' % (','.join(sorted(set(w if isinstance(w, str) else ':'.join(w) for w in why))) or '?', st[-1] if st else '')
    m = re.search(r'unimplemented template (\d+) (\w+)', out)
    if m and m.group(2) == 'CALL': return 'callee', 'CALL(%s): calls a block / system block; run it linked (st2oms + mc7cpu)' % m.group(1)
    if m: return 'unimpl', '%s(%s)' % (m.group(2), m.group(1))
    m = re.search(r'fault=(\S+)', out)
    if m and m.group(1) not in ('null',): return 'fault', m.group(1)
    return 'ok', ''


def units_of(path):
    """[(block name, code, consts)] or raise"""
    if path.endswith('.xml'):
        from zymatik.fld.frontend import compile_xml_file
        from zymatik.mc7plus.asm import assemble_text
        out = []
        for lu in compile_xml_file(path).units:
            asm = lu.asm.rstrip() + ('' if lu.asm.rstrip().endswith('RET TRUE') else '\nRET TRUE')
            enc = assemble_text(asm + '\n')
            out.append((lu.name, bytes(enc.code), bytes(enc.constants)))
        return out
    r = compile_source(open(path, encoding='utf-8-sig', errors='replace').read())
    return [(u.name, bytes(u.code), bytes(u.constants)) for u in r.units]


def survey(paths):
    rows = []
    for p in paths:
        if not os.path.exists(p): continue
        name = os.path.relpath(p, ZYM) if p.startswith(ZYM) else os.path.relpath(p, ROOT) if p.startswith(ROOT) else os.path.basename(p)
        try:
            us = units_of(p)
        except Exception as e:
            # whole file failed: retry block by block (TYPE declarations kept) to find the failing feature
            src = open(p, encoding='utf-8-sig', errors='replace').read()
            blocks = [m.group(0) for m in BLOCK.finditer(src)]
            types = [b for b in blocks if re.match(r'(?is)\s*TYPE\b', b)]
            if len(blocks) <= 1 or p.endswith('.xml'):
                rows.append((name, '*', 'zymatik', '%s: %s' % (type(e).__name__, str(e).splitlines()[0][:110] if str(e) else ''))); continue
            us = []
            for b in blocks:
                if b in types: continue
                bn = re.match(r'(?is)\s*\w+\s+"?(\w+)', b).group(1)
                try:
                    us += [(u.name, bytes(u.code), bytes(u.constants)) for u in compile_source('\n'.join(types + [b])).units if u.name == bn]
                except Exception as e2:
                    try:   # with the other blocks (callees)
                        us += [(u.name, bytes(u.code), bytes(u.constants)) for u in compile_source('\n'.join(x for x in blocks)).units if u.name == bn]
                    except Exception:
                        rows.append((name, bn, 'zymatik', '%s: %s' % (type(e2).__name__, str(e2).splitlines()[0][:110] if str(e2) else '')))
        for bn, code, consts in us:
            st, why = vm_check(code, consts)
            rows.append((name, bn, st, why))
    return [reclassify(r) for r in rows]


def reclassify(row):
    """zymatik errors that are not compiler gaps: 'project' = the block needs its TIA project (global DB layouts, DATA_BLOCK /
    ORGANIZATION_BLOCK files: zymatik.project.TiaProject compiles them); 'fragment' = test input without a block interface or
    not a source file (a TIA interface table pasted as text)."""
    f, b, st, why = row
    if st != 'zymatik':
        return row
    path = os.path.join(ZYM, f) if os.path.exists(os.path.join(ZYM, f)) else os.path.join(ROOT, f) if os.path.exists(os.path.join(ROOT, f)) else f
    try:
        src = open(path, encoding='utf-8-sig', errors='replace').read()
    except OSError:
        src = ''
    if 'symbolic global access' in why or (re.search(r'(?im)^\s*(DATA_BLOCK|ORGANIZATION_BLOCK)\b', src) and 'declaration found' in why):
        return (f, b, 'project', why)
    if ('no frame offset' in why and f.endswith('.xml') and '<Interface' not in src) or \
            ('declaration found' in why and not re.search(r'(?im)^\s*(FUNCTION|FUNCTION_BLOCK|PROGRAM)\b', src)):
        return (f, b, 'fragment', why)
    return row


def main():
    args = sys.argv[1:]
    out = None
    if '--json' in args:
        i = args.index('--json'); out = args[i + 1]; del args[i:i + 2]
    rows = survey(args or DEFAULT)
    w = max(len(r[0]) + len(r[1]) for r in rows) + 3
    for f, b, st, why in rows: print('%-*s %-8s %s' % (w, f + ' : ' + b, st, why))
    c = collections.Counter(r[2] for r in rows)
    print('\nblocks: %d   ' % len(rows) + '  '.join('%s %d' % kv for kv in sorted(c.items())))
    print('  (project = needs its TIA project: global DBs / DATA_BLOCK / OB files; fragment = test input without an interface)')
    agg = collections.Counter()
    for f, b, st, why in rows:
        if st in ('reject', 'unimpl'):
            for k in re.findall(r'[A-Z][A-Z0-9_]+', why.split(' ')[0]): agg[(st, k)] += 1
    if agg:
        print('missing in mc7vm (by operator):')
        for (st, k), n in agg.most_common(): print('  %-7s %-28s %d block(s)' % (st, k, n))
    zc = collections.Counter(re.sub(r'\d+', 'N', why)[:70] for f, b, st, why in rows if st == 'zymatik')
    if zc:
        print('zymatik compile errors:')
        for k, n in zc.most_common(): print('  %3d  %s' % (n, k))
    if out: json.dump([dict(file=f, block=b, status=s, why=y) for f, b, s, y in rows], open(out, 'w'), indent=1)


if __name__ == '__main__':
    main()
