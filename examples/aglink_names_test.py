"""Fast offline check that z7/mc7vm's served objects carry what an AGLink-style client needs to browse a DB by name:
the DB object carries BlockInterface XML (aid 2544) whose Member LIDs are the LIDs of the 0x219 member table [T: layout from a real store].
usage: python3 examples/aglink_names_test.py [PROJECT.st]   (ZYM_ROOT = zymatik checkout)"""
import os, re, sys, struct, tempfile, subprocess
H = os.path.dirname(os.path.abspath(__file__)) + '/../tools'
sys.path.insert(0, H); sys.path.insert(0, os.environ.get('ZYM_ROOT', '/home/claude/zym/zymatik-master'))
import omsstore
from zymatik.plf import blockinterface as BI

st = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), 'station.st')
out = tempfile.mktemp(suffix='.oms')
subprocess.run([sys.executable, H + '/st2oms.py', st, out], check=True, env=dict(os.environ, ZYM_ROOT=os.environ.get('ZYM_ROOT', '/home/claude/zym/zymatik-master')), capture_output=True)
objs = omsstore.objects(open(out, 'rb').read())
fails = 0
def check(c, m):
    global fails
    print(('ok   ' if c else 'FAIL ') + m); fails += not c
dbs = [o for o in objs if 2544 in dict(o['attrs'])]
check(bool(dbs), 'a DB object carries aid 2544')
for o in dbs:
    A = dict(o['attrs'])
    xml = BI.unpack(bytes(A[2544][2])).decode()
    names = {m.group(1): int(m.group(2)) for m in re.finditer(r'Name="([^"]+)" RID="0x[0-9A-F]+" StdO="\d+" LID="(\d+)"', xml)}
    check(names, 'cls %08x: %d named members, e.g. %s' % (int(o['cls'], 16) if isinstance(o['cls'], str) else o['cls'], len(names), list(names.items())[:3]))
    check(len(set(names.values())) == len(names), 'LIDs unique')
    es = BI.unpack(bytes(A[2449][2])).decode()
    check(es.startswith('<IdentES'), 'IdentES present')
    check(BI.dictid_of(bytes(A[2544][2])) == BI.DICTID_BLOCKINTERFACE and BI.dictid_of(bytes(A[2449][2])) == BI.DICTID_IDENTES, 'DICTIDs match the real captures')
    rid = int(re.search(r'BlockRID="0x([0-9A-F]+)"', xml).group(1), 16)
    clsv = lambda t: t['cls'] if isinstance(t['cls'], int) else int(t['cls'], 16)
    check(any(clsv(t) == rid for t in objs), 'type description 0x%08X (BlockRID) is in the same payload' % rid)
print('failed: %d' % fails); sys.exit(1 if fails else 0)
