"""Alarm demo: LAD FB + ST FB toggle two alarm bits in the vPLC; the host publishes them as alarm instances (DAI); three readers:
  1. z7 tables: the M area of z7's shared process image (s7_plc_shm), read directly, no protocol;
  2. zOMSp alarm subscription through our own Zig C client (z7 libzomsp client): AlarmReference 2662 -> subsystem 8;
  3. Siemens' Linux OMSp client (OMSp_managed_linux + libwrapper_native, tools/omscli): value subscription on the alarm bits and an
     alarm subscription built the way the SDK allows.
  python3 examples/alarm_demo/run_demo.py [--seconds 20]"""
import argparse, json, mmap, os, re, struct, subprocess, sys, tempfile, threading, time
here = os.path.dirname(os.path.abspath(__file__)); root = os.path.abspath(os.path.join(here, '..', '..'))
Z7 = (__import__('glob').glob('/tmp/z7m/z7*') or [''])[0]
sys.path.insert(0, os.path.join(Z7, 'examples', 'zomsp')); sys.path.insert(0, os.path.join(root, 'tools'))
from zomsp import Client, Library
from alarm import subscribe, notification, pobject, ack_value, encode
import omsval as V
ap = argparse.ArgumentParser(); ap.add_argument('--seconds', type=float, default=20); ap.add_argument('--port', type=int, default=102)
args = ap.parse_args()
OMSCLI = os.path.join(root, 'tools', 'omscli', 'out', 'omscli.dll'); TLS = '/usr/lib/x86_64-linux-gnu/libssl.so.3'
work = tempfile.mkdtemp(prefix='alarm_demo_')
cert, key, der = (os.path.join(work, n) for n in ('cert.pem', 'key.pem', 'cert.der'))
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=PLC', '-addext',
                'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], check=True, capture_output=True)
subprocess.run(['openssl', 'x509', '-in', cert, '-outform', 'DER', '-out', der], check=True)
time.sleep(1.5)                                    # certificate notBefore = now: let the clock pass it
payload = os.path.join(here, 'alarm_demo.oms')
if not os.path.exists(payload):
    subprocess.run([sys.executable, os.path.join(here, 'gen_lad.py')], check=True)
    subprocess.run([sys.executable, os.path.join(root, 'tools', 'st2oms.py'), os.path.join(here, 'alarm_fb.st'), payload], check=True,
                   env=dict(os.environ, ST2OMS_LAD=os.path.join(here, 'alarm_lad.xml')))
ready = os.path.join(work, 'ready'); log = open(os.path.join(work, 'host.log'), 'w')
host = subprocess.Popen([sys.executable, os.path.join(root, 'examples', 'omsp_vplc_host.py'), '--cert', cert, '--key', key, '--ready', ready,
                         '--port', str(args.port), '--payload', payload, '--alarms', os.path.join(here, 'alarms.json'),
                         '--device', os.path.join(root, 'devices', 'plcsim-1517h-v29.json')], stdout=log, stderr=subprocess.STDOUT)
try:
    for _ in range(150):
        if os.path.exists(ready): break
        time.sleep(0.1)
    port = int(open(ready).read()); text = open(log.name).read()
    shm = re.search(r'z7 shm (\S+)', text).group(1)
    M0 = 131072
    z7 = mmap.mmap(os.open(shm, os.O_RDONLY), 0, prot=mmap.PROT_READ)
    def table(): b = z7[M0 + 10]; return {'Alarm1': b & 1, 'Alarm2': b >> 1 & 1, 'Phase': b >> 2 & 1, 'Both': b >> 4 & 1, 'Latched': b >> 5 & 1}
    print('vPLC up on port %d; z7 process image %s' % (port, shm))

    # 3. Siemens client, in parallel: value subscription on MB10 (area M, ValueActual 3736 member 3) and the alarm subscription
    sie = {}
    def siemens(name, cmds):
        sie[name] = subprocess.run(['dotnet', OMSCLI, '127.0.0.1', der] + cmds, capture_output=True, text=True, timeout=args.seconds + 60).stdout
    th = [threading.Thread(target=siemens, args=('values', ['subscribe %d 82 3736 3' % int(args.seconds * 1000)])),
          threading.Thread(target=siemens, args=('alarms', ['alarmsub %d 8 1' % int(args.seconds * 1000)]))]
    for t in th: t.start()

    # 2. our client: alarm subscription
    lib = Library(os.path.join(Z7, 'zig-out', 'lib', 'libzomsp.so'))
    events, samples = [], []
    with Client('127.0.0.1', port, cert, TLS, lib) as client:
        sub, ref = subscribe(client, subsystem=8, domain=1)
        print('zOMSp alarm subscription 0x%08x, AlarmReference 0x%08x (subsystem 8, domain 1)' % (sub, ref))
        t0 = time.monotonic(); last = None
        while time.monotonic() - t0 < args.seconds:
            try: raw = client.notification(wait=True)
            except RuntimeError as e: print("  notification:", e); break
            tab = table()
            if tab != last: samples.append((round(time.monotonic() - t0, 2), tab)); last = tab
            if raw is None: time.sleep(0.02); continue
            seq, missed, evs = notification(raw, lib)
            for reference, status, flags, (rid, cls, fields) in evs:
                o = V.decode_object(V.Reader(b'\xa1' + struct.pack('>I', rid) + V.vlq(cls) + b'\x84\x80\x00\x00' +
                                             b''.join(b'\xa3' + V.vlq(a) + v for a, v in fields.items()) + b'\xa2'))
                A = dict(o['attrs']); st = A[2671]['v']
                texts = {k: bytes.fromhex(v['v']).decode() for k, v in A[2715]['sparse']} if 2715 in A else {}
                bit = {'Dai_1': 'Alarm1', 'Dai_2': 'Alarm2'}.get(A[233]['v'])
                events.append((round(time.monotonic() - t0, 2), A[233]['v'], 'coming' if st == 135 else 'going', A[7917]['v'], table()[bit]))
                print('  t=%5.2fs seq %4d %-6s %-6s (#%d) %-45s | z7 table %s=%d' % (events[-1][0], seq, A[233]['v'], events[-1][2], A[7917]['v'],
                      texts.get(0x04090002, '')[:45], bit, table()[bit]))
        # acknowledge the active alarms with an AckJob (class 3636) under the subsystem; the host marks M11.x in the z7 table
        active = [i for i, n in ((1, 'Alarm1'), (2, 'Alarm2')) if table()[n]]
        if active:
            job, = client.create(8, pobject(3636, {3647: ack_value([(1, 0x5a4f_0000_0000_0000 | i, 1) for i in active]), 3639: encode('demo')}))
            time.sleep(0.3)
            print('AckJob 0x%08x for alarms %s -> z7 table MB11 = %02x' % (job, active, z7[M0 + 11]))
            client.delete(job)
        try: client.delete(sub)
        except RuntimeError as e: print("  delete subscription:", e)
    for t in th: t.join()
    print('\nz7 table changes (M10):', len(samples), 'states;  zOMSp alarm events:', len(events),
          '; consistent with the table at receipt:', sum(1 for e in events if (e[2] == 'coming') == bool(e[4])))
    seen = []
    for l in sie.get('values', '').splitlines():
        if 'notify #' in l and 'bytes[8192]' in l:
            mb10 = int(l.split('bytes[8192]')[1].split()[10], 16)
            if not seen or seen[-1] != mb10: seen.append(mb10)
    print('Siemens client value subscription: MB10 sequence %s (bit0 Alarm1, bit1 Alarm2, bit2 Phase)' % ' '.join('%02x' % x for x in seen))
    for name in ('values', 'alarms'):
        out = sie.get(name, '')
        print('\nSiemens Linux client (%s):' % name)
        lines = [l for l in out.splitlines() if l.strip()]
        for l in lines[:6] + (['  ...'] if len(lines) > 14 else []) + lines[-8:] if len(lines) > 14 else lines: print('  ' + l[:150])
finally:
    host.terminate(); host.wait(10); print('\nhost log:', log.name)
