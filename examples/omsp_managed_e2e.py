# -*- coding: ascii -*-
"""Siemens' Linux OMSp client (OMSp_managed_linux.dll + libwrapper_native.so from ax-as-s7-hwld 4.0.0, driven by tools/omscli)
against zOMSp + vPLC (examples/omsp_vplc_host.py): login as hwld does, TIA's DB read / write path, per-member LID access,
a running ST program, warm restart with retain.

  python3 examples/omsp_managed_e2e.py      (needs: dotnet 10, tools/omscli built, zig-out/bin/mc7cpu, bridge/libvplc_bridge.so,
                                              a z7 build with the nested-Blob GetBlobRemote change, openssl; port 102 free)"""
import glob, os, re, signal, struct, subprocess, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__)); root = os.path.abspath(os.path.join(here, '..'))
sys.path[:0] = [here, os.path.join(root, 'tools')]
from station_model import offsets
import omsstore
OMSCLI = os.environ.get('OMSCLI', os.path.join(root, 'tools', 'omscli', 'out', 'omscli.dll'))
work = tempfile.mkdtemp(prefix='omsp_e2e_')
cert, key, der = (os.path.join(work, n) for n in ('cert.pem', 'key.pem', 'cert.der'))
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
                '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], check=True, capture_output=True)
subprocess.run(['openssl', 'x509', '-in', cert, '-outform', 'DER', '-out', der], check=True)
env = dict(os.environ, ST2OMS_DB_BASE='10', PYTHONPATH=os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
station = os.path.join(work, 'station.oms')
subprocess.run([sys.executable, os.path.join(root, 'tools', 'st2oms.py'), os.path.join(here, 'station.st'), station], check=True, env=env, capture_output=True)
plcsim = os.path.join(root, 'tests', 'data', 'plcsim_db3.oms')
init = {}
for o in omsstore.objects(open(plcsim, 'rb').read()):
    A = dict(o['attrs'])
    if o['cls'] == 0x8a0e0003: init = dict(A[0x9f4][2][2])

ready = os.path.join(work, 'ready'); log = open(os.path.join(work, 'host.log'), 'w')
host = subprocess.Popen([sys.executable, os.path.join(here, 'omsp_vplc_host.py'), '--payload', station, '--payload', plcsim, '--cert', cert, '--key', key,
                         '--ready', ready, '--inputs'], stdout=log, stderr=subprocess.STDOUT)
fail = []
def check(name, ok, info=''):
    print('  %-58s %s %s' % (name, 'ok' if ok else 'FAIL', info)); ok or fail.append(name)
def client(*cmds):
    r = subprocess.run(['dotnet', OMSCLI, '127.0.0.1', der, *cmds], capture_output=True, text=True, timeout=90)
    out = {}
    for line in r.stdout.splitlines():
        m = re.match(r'(.+?) -> (0x[0-9a-f]{16})( FAILED)?\s*(.*)$', line)
        if m: out.setdefault(m.group(1), []).append((m.group(3) is None, m.group(4)))
    return r.stdout, out
def first(out, cmd): return (out.get(cmd) or [(False, '')])[0]
def blob(text):
    m = re.match(r'bytes\[(\d+)\] (.*)$', text); return bytes.fromhex(m.group(2).replace(' ...', '').replace(' ', '')) if m else b''
try:
    for _ in range(100):
        if os.path.exists(ready): break
        time.sleep(0.1)
    time.sleep(0.5)
    DB3, DB10 = '0x8a0e0003', '0x8a0e000a'
    print('session + reads (TIA OnlinePlusDbValuesHandler path):')
    txt, o = client('get %s 233' % DB3, 'get %s 2550 1' % DB3, 'get %s 2550 6' % DB3, 'blob %s 2550 3' % DB3, 'blob %s 2550 4' % DB3, 'blob %s 2550 5' % DB3,
                    'get %s 2550 0x0b' % DB3, 'get %s 2550 0x0c' % DB3, 'get %s 2550 0x09' % DB3, 'get %s 2550 0x16' % DB3, 'explore %s' % DB3)
    check('TLS login with pinned certificate (hwld sequence)', 'session.login 0x0000000000000000' in txt and 'certificates_ok=True address_ok=True' in txt)
    check('DB3 name (AID 233)', first(o, 'get %s 233' % DB3) == (True, "string 'DB_GLOBAL_Data_block_1'"))
    check('ValueActual.1 = type description RID 0x92000003', first(o, 'get %s 2550 1' % DB3) == (True, 'u32 %d' % 0x92000003))
    check('ValueActual.6 = StructureModified (PLCSIM value)', first(o, 'get %s 2550 6' % DB3) == (True, 'u64 %d' % init[6][2]), first(o, 'get %s 2550 6' % DB3)[1])
    ok3, b3 = first(o, 'blob %s 2550 3' % DB3); ok4, b4 = first(o, 'blob %s 2550 4' % DB3); ok5, b5 = first(o, 'blob %s 2550 5' % DB3)
    check('GetBlobRemote [2550,3] classic (empty for optimized)', ok3 and b3.startswith('bytes[0]'), b3[:20])
    check('GetBlobRemote [2550,4] retain == PLCSIM start values (all bytes)', ok4 and blob(b4) == bytes(init[4][2]), b4[:24])
    check('GetBlobRemote [2550,5] volatile == PLCSIM start values (all bytes)', ok5 and blob(b5) == bytes(init[5][2]), b5[:24])
    check('LID read entry_db_1_real [2550,0x0b] = 42.42', first(o, 'get %s 2550 0x0b' % DB3) == (True, 'real 42.42'))
    check('LID read entry_optim1 [2550,0x0c] = 67.67 (retain)', first(o, 'get %s 2550 0x0c' % DB3) == (True, 'real 67.67'))
    check('LID read entry_db_0_bool [2550,0x09] = FALSE', first(o, 'get %s 2550 0x09' % DB3) == (True, 'bool False'))
    check('LID read entry_bool_optim_1 [2550,0x16] = TRUE', first(o, 'get %s 2550 0x16' % DB3) == (True, 'bool True'))
    check('Explore DB object (known delta: ClassNotFound -14, the client resolves ASOM classes from the type model (Explore of rid 10000) and zOMSp serves rid 10000 without the type tree)', first(o, 'explore %s' % DB3)[0], first(o, 'explore %s' % DB3)[1])
    print('writes:')
    rb = bytearray(blob(b4) or b'')
    full4 = [l for l in txt.splitlines() if l.startswith('blob %s 2550 4' % DB3)]
    txt, o = client('setreal %s 2550 0x0b 12.5' % DB3, 'sleep 300', 'get %s 2550 0x0b' % DB3, 'get %s 2550 0x0f' % DB3)
    check('SetVariableSubrange LID [2550,0x0b] := 12.5, read back after CPU cycles', first(o, 'setreal %s 2550 0x0b 12.5' % DB3)[0] and first(o, 'get %s 2550 0x0b' % DB3) == (True, 'real 12.5'),
          first(o, 'get %s 2550 0x0b' % DB3)[1])
    check('neighbour entry_db_2_real unchanged (42.69)', first(o, 'get %s 2550 0x0f' % DB3) == (True, 'real 42.69'))
    # TIA "write actual values": the whole retain blob; entry_optim1 (retain offset 0) := 1.25
    new4 = bytearray(init[4][2]); new4[0:4] = struct.pack('>f', 1.25)
    txt, o = client('setblob %s 2550 4 %s' % (DB3, new4.hex()), 'sleep 300', 'get %s 2550 0x0c' % DB3, 'blob %s 2550 4' % DB3)
    check('write retain blob [2550,4] (TIA write path): entry_optim1 = 1.25', first(o, 'get %s 2550 0x0c' % DB3) == (True, 'real 1.25'), first(o, 'setblob %s 2550 4 %s' % (DB3, new4.hex()))[1][:40])
    print('running program (ST station, instance DB10, I0.0 = start pump 1 driven by the host):')
    txt, o = client('blob %s 2550 3' % DB10, 'sleep 400', 'blob %s 2550 3' % DB10)
    off = offsets(os.path.join(here, 'station.st'))
    vals = [blob(t) for ok, t in o.get('blob %s 2550 3' % DB10, [])]
    if len(vals) == 2 and all(len(v) > off(['cycles']) + 4 for v in vals):
        c0, c1 = (struct.unpack('>i', v[off(['cycles']):off(['cycles']) + 4])[0] if off(['cycles']) + 4 <= len(v) else -1 for v in vals)
        check('DB10 classic blob: Station.cycles advances between two reads', c1 > c0 > 0, '%d -> %d' % (c0, c1))
        run = vals[1][off(['pump1', 'run'])] & 1
        check('DB10: pump1.run = TRUE (program reacts to I0.0)', run == 1, str(run))
    else: check('DB10 classic blob read', False, str(o.get('blob %s 2550 3' % DB10)))
    print('warm restart (retain survives, the rest back to start values):')
    host.send_signal(signal.SIGUSR1); time.sleep(1.5)
    txt, o = client('get %s 2550 0x0c' % DB3, 'get %s 2550 0x0b' % DB3)
    check('after warm restart entry_optim1 (retain) = 1.25', first(o, 'get %s 2550 0x0c' % DB3) == (True, 'real 1.25'), first(o, 'get %s 2550 0x0c' % DB3)[1])
    check('after warm restart entry_db_1_real (non-retain) = 42.42', first(o, 'get %s 2550 0x0b' % DB3) == (True, 'real 42.42'), first(o, 'get %s 2550 0x0b' % DB3)[1])
    check('Logout status (known delta: zOMSp answers DeleteSession differently)', 'session.logout 0x0000000000000000' in txt,
          re.search(r'session.logout (\S+)', txt).group(1) if 'session.logout' in txt else '')
finally:
    host.send_signal(signal.SIGTERM)
    try: host.wait(10)
    except subprocess.TimeoutExpired: host.kill()
    log.close()
    if fail: print(open(os.path.join(work, 'host.log')).read()[-1500:])
print('%d checks failed: %s' % (len(fail), fail))
real = [f for f in fail if 'known delta' not in f]
print('%d unexpected failures, %d known zOMSp deltas' % (len(real), len(fail) - len(real)))
sys.exit(1 if real else 0)
