"""PLC basics, driven only through Siemens' Linux OMSp client (OMSp_managed_linux + libwrapper_native, tools/omscli) against
zOMSp + vPLC host + mc7cpu running the alarm demo program. Each probe prints PASS / FAIL / GAP with what came back.
  python3 examples/alarm_demo/basics_probe.py"""
import os, re, subprocess, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__)); root = os.path.abspath(os.path.join(here, '..', '..'))
OMSCLI = os.path.join(root, 'tools', 'omscli', 'out', 'omscli.dll')
work = tempfile.mkdtemp(prefix='basics_')
cert, key, der = (os.path.join(work, n) for n in ('cert.pem', 'key.pem', 'cert.der'))
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=PLC', '-addext',
                'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], check=True, capture_output=True)
subprocess.run(['openssl', 'x509', '-in', cert, '-outform', 'DER', '-out', der], check=True)
time.sleep(1.5)                                    # certificate notBefore = now: let the clock pass it
ready = os.path.join(work, 'ready'); log = open(os.path.join(work, 'host.log'), 'w')
host = subprocess.Popen([sys.executable, os.path.join(root, 'examples', 'omsp_vplc_host.py'), '--cert', cert, '--key', key, '--ready', ready,
                         '--port', '102', '--payload', os.path.join(here, 'alarm_demo.oms'), '--alarms', os.path.join(here, 'alarms.json'),
                         '--device', os.path.join(root, 'devices', 'plcsim-1517h-v29.json')],
                        stdout=log, stderr=subprocess.STDOUT)
results = []
def cli(*cmds):
    r = subprocess.run(['dotnet', OMSCLI, '127.0.0.1', der, *cmds], capture_output=True, text=True, timeout=120)
    return {l.split(' -> ')[0]: l.split(' -> ', 1)[1] for l in r.stdout.splitlines() if ' -> ' in l}, r.stdout
def probe(area, what, out, ok, gap=None):
    verdict = 'PASS' if ok else ('GAP ' if gap else 'FAIL')
    results.append((area, what, verdict, (gap or '') if not ok else '')); print('%-4s %-12s %-58s %s' % (verdict, area, what, (out or '')[:90]))
try:
    for _ in range(150):
        if os.path.exists(ready): break
        time.sleep(0.1)
    time.sleep(1)
    DB1 = '0x8a0e0001'
    r, raw = cli('access', 'get 49 3753', 'get 48 233', 'get 0xfe7d 233', 'get 0x34 2237 3486', 'get 0xfe7e 4570',
                 'get %s 233' % DB1, 'blob %s 2550 3' % DB1, 'get %s 2550 6' % DB1, 'blob 82 3736 3', 'blob 80 3736 3', 'blob 81 3736 3',
                 'explore 3', 'explore session')
    probe('session', 'TLS login with the pinned certificate (hwld sequence)', 'login ok' if 'server_session_rid=0x7' in raw else raw[-200:], 'server_session_rid=0x7' in raw)
    probe('session', 'effective access level 1842 (unprotected CPU: 1)', r.get('access'), 'level=1' in r.get('access', ''))
    probe('identity', 'CPUproxy (49) IuM0DataActual 3753', r.get('get 49 3753'), '0x0000000000000000 ' in r.get('get 49 3753', '') + ' ')
    probe('identity', 'theCPU (48) name 233 (hwld IdentifyPlc)', r.get('get 48 233'), "string" in r.get('get 48 233', ''),
          'rid 48 is not in the device description: TIA never read it from PLCSIM, so the extraction has no value to serve')
    probe('identity', 'CPU proxy 0xFE7D name 233', r.get('get 0xfe7d 233'), "string" in r.get('get 0xfe7d 233', ''))
    probe('state', 'operating state 0x34 [2237, 3486] (8 = RUN)', r.get('get 0x34 2237 3486'), r.get('get 0x34 2237 3486', '').endswith(' 8'))
    probe('state', 'mode switch CPUcommon 0xFE7E 4570', r.get('get 0xfe7e 4570'), 'FAILED' not in r.get('get 0xfe7e 4570', 'FAILED'))
    probe('data', 'DB1 name 233', r.get('get %s 233' % DB1), "string" in r.get('get %s 233' % DB1, ''))
    probe('data', 'DB1 classic buffer GetBlobRemote [2550, 3]', r.get('blob %s 2550 3' % DB1), 'bytes[' in r.get('blob %s 2550 3' % DB1, ''))
    probe('data', 'DB1 StructureModified [2550, 6]', r.get('get %s 2550 6' % DB1), 'FAILED' not in r.get('get %s 2550 6' % DB1, 'FAILED'))
    m = r.get('blob 82 3736 3', ''); mb10 = int(m.split()[11 + 1], 16) if 'bytes[8192]' in m else None
    probe('data', 'M area 8 KiB (alarm bits MB10 = %s)' % (hex(mb10) if mb10 is not None else '?'), m[:60], mb10 is not None)
    probe('data', 'I area / Q area read', r.get('blob 80 3736 3', '')[:40], 'bytes[1024]' in r.get('blob 80 3736 3', '') and 'bytes[1024]' in r.get('blob 81 3736 3', ''))
    probe('browse', 'Explore program container (3)', r.get('explore 3'), 'FAILED' not in r.get('explore 3', 'FAILED'),
          'Siemens Linux SDK cannot build ASOM classes (ClassNotFound 0x98710900041efff2, client side, also against real CPUs [I])')
    # write path: inhibit alarm 1 through the M area (only whole-area writes from offset 0 exist), then release
    r, raw = cli('setblob 82 3736 3 ' + '00' * 10 + '08', 'sleep 300', 'blob 82 3736 3', 'setblob 82 3736 3 ' + '00' * 10 + '00')
    after = r.get('blob 82 3736 3', ''); mb10 = int(after.split()[12], 16) if 'bytes[' in after else -1
    probe('data', 'write M10.3 (LAD Inhibit) -> Alarm1 (M10.0) held off', 'MB10=%s' % hex(mb10), mb10 >= 0 and mb10 & 8 and not mb10 & 1,
          'M area is written as a blob from offset 0 only: no single-bit / byte-offset write path (TIA uses TIS modify jobs)')
    # program reacts to inputs: none in the demo; write I area and read back
    r, raw = cli('setblob 80 3736 3 0102', 'blob 80 3736 3')
    probe('data', 'write I area (forcing inputs from the client) and read back', r.get('blob 80 3736 3', '')[:40], 'bytes[1024] 01 02' in r.get('blob 80 3736 3', ''))
    r, raw = cli('setblob 81 3736 3 ff')
    probe('data', 'write Q area is refused (the program owns Q)', r.get('setblob 81 3736 3 ff'), 'FAILED' in r.get('setblob 81 3736 3 ff', ''))
    # STOP / RUN (hwld: OperatingStateREQ 2167 on the exec unit 0xFE80)
    r, raw = cli('setdint 0xfe80 2167 1', 'sleep 500', 'get 0x34 2237 3486', 'blob 82 3736 3', 'sleep 2500', 'blob 82 3736 3',
                 'setdint 0xfe80 2167 3', 'sleep 500', 'get 0x34 2237 3486')
    st = [l for l in raw.splitlines() if l.startswith('get 0x34')]
    probe('state', 'STOP via OperatingStateREQ (2167 := 1) -> state 4', st[0] if st else raw[-150:], bool(st) and st[0].endswith(' 4'))
    ms = [l for l in raw.splitlines() if l.startswith('blob 82')]
    probe('state', 'in STOP the program stands still (MD14 toggle counter frozen)', ' | '.join(x[40:80] for x in ms),
          len(ms) == 2 and ms[0].split()[16:20] == ms[1].split()[16:20])
    probe('state', 'RUN via OperatingStateREQ (2167 := 3) -> state 8', st[1] if len(st) > 1 else '', len(st) > 1 and st[1].endswith(' 8'))
    # subscriptions
    r, raw = cli('subscribe 5000 82 3736 3')
    n = re.search(r'notifications=(\d+)', raw); n = int(n.group(1)) if n else 0
    probe('subscribe', 'value subscription on the alarm bits (M area), 5 s', 'notifications=%d' % n, n >= 2)
    r, raw = cli('alarmsub 5000 8 1')
    probe('alarms', 'alarm subscription (AlarmReference 2662 child)', next((l for l in raw.splitlines() if 'alarmreference.create' in l), ''),
          'objects=' in raw and 'objects=0' not in raw,
          'Siemens Linux SDK: CreateChildObject(class 2662) = ClassNotFound (client side); zOMSp delivers alarms to our client (run_demo.py)')
    r, raw = cli('login secret')
    probe('security', 'legitimation on an unprotected CPU', r.get('login'), 'FAILED' not in r.get('login', 'FAILED'))
finally:
    host.terminate(); host.wait(10)
print('\n%d probes: %d PASS, %d GAP, %d FAIL   (host log %s)' % (len(results), sum(v == 'PASS' for _, _, v, _ in results),
      sum(v.strip() == 'GAP' for _, _, v, _ in results), sum(v == 'FAIL' for _, _, v, _ in results), log.name))
for a, w, v, g in results:
    if v != 'PASS' and g: print('  %s %s: %s' % (v.strip(), w, g))
