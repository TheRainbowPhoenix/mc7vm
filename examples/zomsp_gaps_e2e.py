# -*- coding: ascii -*-
"""Regression for the zOMSp gap list, observed with Siemens' own Linux OMSp client (tools/omscli = OMSp_managed_linux.dll,
the client hwld 4.0.0 uses) against our stack (zOMSp + omsp_vplc_host.py + mc7cpu):
  logout returns 0; DB blobs above the old 1024-byte limit (fragmented frames); nested members (struct, UDT, arrays);
  writes to nested members read back; I/Q/M areas (rid 80/81/82); subscription on a DB member notifies on change;
  protection: unauthenticated read denied, session survives, login then read works.
python3 examples/zomsp_gaps_e2e.py"""
import os, re, subprocess, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__)); root = os.path.abspath(os.path.join(here, '..'))
OMSCLI = os.path.join(root, 'tools', 'omscli', 'out', 'omscli.dll')
work = tempfile.mkdtemp(prefix='zomsp_gaps_')
cert, key, der = (os.path.join(work, n) for n in ('cert.pem', 'key.pem', 'cert.der'))
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
                '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], check=True, capture_output=True)
subprocess.run(['openssl', 'x509', '-in', cert, '-outform', 'DER', '-out', der], check=True)
DB3 = '0x8a0e0003'
fail = []
def check(name, ok, info=''):
    print('  %-60s %s %s' % (name, 'ok' if ok else 'FAIL', info)); ok or fail.append(name)

def host(*extra):
    ready = os.path.join(work, 'ready'); os.path.exists(ready) and os.remove(ready)
    log = open(os.path.join(work, 'host.log'), 'a')
    p = subprocess.Popen([sys.executable, os.path.join(here, 'omsp_vplc_host.py'), '--cert', cert, '--key', key, '--ready', ready,
                          '--payload', os.path.join(root, 'tests', 'data', 'plcsim_project4.oms'), *extra], stdout=log, stderr=subprocess.STDOUT)
    for _ in range(200):
        if os.path.exists(ready): break
        time.sleep(0.1)
    time.sleep(0.6)
    return p
def client(*cmds):
    r = subprocess.run(['dotnet', OMSCLI, '127.0.0.1', der, *cmds], capture_output=True, text=True, timeout=120)
    return r.stdout
def line(out, prefix):
    return next((l for l in out.splitlines() if l.startswith(prefix)), '')
def okline(out, prefix):
    l = line(out, prefix); return bool(l) and 'FAILED' not in l

print('open host (DB3 from PLCSIM project 4)')
h = host()
try:
    writer = subprocess.Popen(['sh', '-c', 'sleep 3; dotnet %s 127.0.0.1 %s "setreal %s 2550 0x0b 5.5"' % (OMSCLI, der, DB3)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)   # concurrent writer while the subscription runs
    o = client('blob %s 2550 4' % DB3, 'blob %s 2550 5' % DB3, 'get %s 2550 0x28 0x18' % DB3, 'get %s 2550 0x23 3' % DB3, 'get %s 2550 0x2a 0x10' % DB3,
               'setreal %s 2550 0x28 0x18 7.25' % DB3, 'setint %s 2550 0x23 3 321' % DB3, 'sleep 300',
               'get %s 2550 0x28 0x18' % DB3, 'get %s 2550 0x23 3' % DB3,
               'blob 80 3736 3', 'blob 81 3736 3', 'blob 82 3736 3', 'subscribe 6000 %s 2550 0x0b' % DB3)
    writer.wait(60)
    sizes = [int(re.search(r'bytes\[(\d+)\]', line(o, c)).group(1)) for c in ('blob %s 2550 4' % DB3, 'blob %s 2550 5' % DB3)]
    check('optimized DB3 retain / volatile parts (556 / 788 bytes)', sizes == [556, 788], str(sizes))
    check('nested: struct member entry_stuct_ret.real1', okline(o, 'get %s 2550 0x28 0x18' % DB3), line(o, 'get %s 2550 0x28 0x18' % DB3)[-30:])
    check('nested: array element arr1_ret[2]', okline(o, 'get %s 2550 0x23 3' % DB3))
    check('nested: UDT member udt1_ret.test5_real', okline(o, 'get %s 2550 0x2a 0x10' % DB3))
    writes = [l for l in o.splitlines() if l.startswith('get %s 2550 0x28 0x18' % DB3) or l.startswith('get %s 2550 0x23 3' % DB3)]
    check('nested writes read back (7.25, 321)', len(writes) == 4 and 'real 7.25' in writes[2] and 'int 321' in writes[3], str([w[-12:] for w in writes]))
    for rid, name, size in ((80, 'I', 1024), (81, 'Q', 1024), (82, 'M', 8192)):
        l = line(o, 'blob %d 3736 3' % rid)
        check('area %s (rid %d) ValueActual, %d bytes' % (name, rid, size), 'bytes[%d]' % size in l)
    changed = [l.split()[-1] for l in o.splitlines() if 'notify' in l and 'changed=1' in l]
    check('subscription on DB member: initial value, then change from another client', changed[:1] == ['42.42'] and '5.5' in changed, str(changed))
    check('logout returns 0', line(o, 'session.logout').endswith('0x0000000000000000'), line(o, 'session.logout'))
finally:
    h.terminate(); h.wait(20)

print('protected host (modern TLS password)')
h = host('--password', 'gaps-disposable')
try:
    o = client('get %s 2550 0x0b' % DB3, 'login gaps-disposable', 'get %s 2550 0x0b' % DB3)
    gets = [l for l in o.splitlines() if l.startswith('get %s 2550 0x0b' % DB3)]
    check('unauthenticated read denied (0x80208300199aff9c)', gets and '0x80208300199aff9c' in gets[0], gets[0][-40:] if gets else '')
    check('session survives, login, then read works', len(gets) == 2 and 'FAILED' not in gets[1], gets[-1][-30:] if gets else '')
    check('logout after login returns 0', line(o, 'session.logout').endswith('0x0000000000000000'))
finally:
    h.terminate(); h.wait(20)
print('%d checks failed: %s' % (len(fail), fail))
sys.exit(1 if fail else 0)
