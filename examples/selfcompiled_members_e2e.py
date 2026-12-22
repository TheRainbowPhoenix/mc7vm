# -*- coding: ascii -*-
"""A program zymatik compiles from ST (tools/st2oms.py) now carries a member table (OffsetInfo type description) for its instance DB:
members of a self-compiled DB are read and written by member path [2550, lid, ...] through Siemens' Linux client, like a TIA DB.
python3 examples/selfcompiled_members_e2e.py   (Z7_ROOT = z7 checkout, ZYM_ROOT = zymatik checkout)"""
import glob, os, re, signal, subprocess, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__)); root = os.path.abspath(os.path.join(here, '..'))
Z7 = os.environ.get('Z7_ROOT') or glob.glob('/tmp/z7m/z7*')[0]
work = tempfile.mkdtemp(prefix='selfmem_')
ST = '''FUNCTION_BLOCK Counter
VAR_INPUT en : BOOL; step : INT; END_VAR
VAR_OUTPUT total : DINT; END_VAR
VAR cnt : DINT; END_VAR
IF en THEN cnt := cnt + TO_DINT(step); END_IF;
total := cnt;
END_FUNCTION_BLOCK
PROGRAM Main
VAR run : BOOL; name : STRING[10]; tmp : ARRAY[0..3] OF INT; c1 : Counter; speed : REAL; w : WORD; END_VAR
VAR RETAIN keep : DINT; END_VAR
c1(en := run, step := 2);
keep := c1.total;
END_PROGRAM
'''
open(os.path.join(work, 'p.st'), 'w').write(ST)
env = dict(os.environ, PYTHONPATH=os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(root, 'third_party', 'zymatik')))
subprocess.run([sys.executable, os.path.join(root, 'tools', 'st2oms.py'), os.path.join(work, 'p.st'), os.path.join(work, 'p.oms')], check=True, env=env, capture_output=True)
cert, key, der = (os.path.join(work, n) for n in ('cert.pem', 'key.pem', 'cert.der'))
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
                '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], check=True, capture_output=True)
subprocess.run(['openssl', 'x509', '-in', cert, '-outform', 'DER', '-out', der], check=True)
ready = os.path.join(work, 'ready')
p = subprocess.Popen([sys.executable, os.path.join(here, 'omsp_vplc_host.py'), '--z7', Z7, '--flash', os.path.join(work, 'plc'), '--cert', cert, '--key', key,
                      '--ready', ready, '--payload', os.path.join(work, 'p.oms'), '--cycle-us', '1000'], stdout=open(os.path.join(work, 'host.log'), 'w'), stderr=subprocess.STDOUT)
for _ in range(200):
    if os.path.exists(ready): break
    time.sleep(0.1)
time.sleep(0.5)
DB = '0x8a0e0001'; fail = []
def run(*c):
    r = subprocess.run(['dotnet', os.path.join(root, 'tools', 'omscli', 'out', 'omscli.dll'), '127.0.0.1', der, *c], capture_output=True, text=True, timeout=90)
    return {m.group(1): m.group(2) for m in (re.match(r'(.+?) -> 0x0{16}\s*(.*)$', l) for l in r.stdout.splitlines()) if m}
def check(n, ok, i=''): print('  %-60s %s %s' % (n, 'ok' if ok else 'FAIL', i)); ok or fail.append(n)
try:
    # member LIDs in declaration order from 9: run, name, tmp[], c1 {en, step, total, cnt}, speed, w, keep (retain)
    g = lambda s: 'get %s 2550 %s' % (DB, s)
    o = run('setreal %s 2550 0x0d 12.5' % DB, 'setint %s 2550 0x0b 3 77' % DB, 'sleep 500', g('0x0d'), g('0x0b 3'), g('0x0c 0x0a'), g('0x0a'), g('0x0f'))
    check('REAL member by LID written and read back', o.get(g('0x0d'), '').startswith('real 12.5'), o.get(g('0x0d')))
    check('array element of INT', o.get(g('0x0b 3'), '').startswith('int 77'), o.get(g('0x0b 3')))
    check('member of a nested FB instance (c1.step, driven by the program)', o.get(g('0x0c 0x0a'), '').startswith('int 2'), o.get(g('0x0c 0x0a')))
    check('STRING member readable', g('0x0a') in o, o.get(g('0x0a')))
    check('retain DINT member readable', o.get(g('0x0f'), '').startswith('dint'), o.get(g('0x0f')))
    # browse-by-name inputs: the interface attributes of the DB object, as AGLink reads them
    sys.path.insert(0, os.path.join(root, 'tools')); sys.path.insert(0, os.environ.get('ZYM_ROOT', '/home/claude/zym/zymatik-master'))
    from zymatik.plf import blockinterface as BI
    r = subprocess.run(['dotnet', os.path.join(root, 'tools', 'omscli', 'out', 'omscli.dll'), '127.0.0.1', der, 'blob %s 2544' % DB, 'blob %s 2449' % DB], capture_output=True, text=True, timeout=90)
    got = {}
    for l in r.stdout.splitlines():
        m = re.match(r'blob \S+ (\d+) -> \S+ bytes\[\d+\] ([0-9A-F -]+)$', l)
        if m: got[int(m.group(1))] = bytes.fromhex(m.group(2).replace('-', ' ').replace(' ', ''))
    check('aid 2544 (BlockInterface) readable from the DB object', 2544 in got, r.stdout[:200])
    if 2544 in got:
        xml = BI.unpack(got[2544]).decode()
        check('names resolve to the LIDs used above (speed=0x0d, w=0x0e, keep=0x0f)', all(re.search('Name="%s"[^>]*LID="%d"' % (n, l), xml) for n, l in (('speed', 13), ('w', 14), ('keep', 15))), xml[:160])
    check('aid 2449 (IdentES) readable', 2449 in got and BI.unpack(got[2449]).startswith(b'<IdentES'))
finally:
    p.send_signal(signal.SIGTERM); p.wait(20)
print('%d checks failed: %s' % (len(fail), fail)); sys.exit(1 if fail else 0)
