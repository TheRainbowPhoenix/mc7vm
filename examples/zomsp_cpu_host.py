# -*- coding: ascii -*-
"""What a zOMSp host does with the vPLC CPU, through the C ABI only (libmc7vm.so):
  zomsp_stream(complete=...)  -> the downloaded object bytes  -> mc7cpu_install   (flash commit + passive install)
  zomsp_activation(callback)  -> mc7cpu_activate             (compile FC/FB/OB, lay out new DBs)
  cycle thread                -> mc7cpu_scan                 (PII, OBs, PIQ, DB projection on the z7 shm)
  shutdown                    -> mc7cpu_close                (retain.o = power-off)
Here the zOMSp callbacks are simulated: the payload comes from tools/app2oms.py.
  python3 examples/zomsp_cpu_host.py FLASH_DIR PAYLOAD.oms"""
import ctypes, mmap, os, sys, struct, shutil
here = os.path.dirname(os.path.abspath(__file__))
lib = ctypes.CDLL(os.path.join(here, '..', 'zig-out', 'lib', 'libmc7vm.so'))
lib.mc7cpu_open.restype = ctypes.c_void_p
lib.mc7cpu_open.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
for f in ('mc7cpu_install',): getattr(lib, f).argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
for f in ('mc7cpu_activate', 'mc7cpu_scan', 'mc7cpu_save_retain'): getattr(lib, f).argtypes = [ctypes.c_void_p]
lib.mc7cpu_close.argtypes = [ctypes.c_void_p]
lib.mc7cpu_diag.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]; lib.mc7cpu_diag.restype = ctypes.c_size_t

DB0, DBSZ, MAXDB = 327680, 65536, 32
def objects(payload):
    """split a payload into objects (a6 <rid> ...) to simulate several download transactions"""
    out, i = [], 0
    while i < len(payload):
        j = payload.find(b'\xaf\x00\xa6', i)
        j = len(payload) if j < 0 else j + 2
        out.append(payload[i:j]); i = j
    return out

def main(flash, payload_path):
    shutil.rmtree(flash, ignore_errors=True)
    buf = mmap.mmap(-1, DB0 + MAXDB * DBSZ)               # stands in for z7's s7_plc_shm mapping
    addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
    h = lib.mc7cpu_open(flash.encode(), addr, len(buf), 2, 1)
    objs = objects(open(payload_path, 'rb').read())
    blocks = [o for o in objs if o[1:3] != b'\x8a\x0e']; dbs = [o for o in objs if o[1:3] == b'\x8a\x0e']
    # transaction 1: the code blocks only -> activation compiles them; OB123 runs but its instance DBs are missing
    print('install #1 (blocks):', lib.mc7cpu_install(h, b''.join(blocks), len(b''.join(blocks))), 'objects; activate ->', lib.mc7cpu_activate(h), 'rejected')
    lib.mc7cpu_scan(h)
    d = (ctypes.c_uint32 * 64)(); n = lib.mc7cpu_diag(h, d, 64)
    print('  scan without instance DBs: diag', sorted({'%#06x' % (x >> 16) for x in d[:n]}))
    # transaction 2: the instance DBs
    print('install #2 (DBs):', lib.mc7cpu_install(h, b''.join(dbs), len(b''.join(dbs))), 'objects; activate ->', lib.mc7cpu_activate(h), 'rejected')
    for _ in range(300): lib.mc7cpu_scan(h)
    cnt = struct.unpack('>H', buf[DB0 + 6 * DBSZ + 6:DB0 + 6 * DBSZ + 8])[0]
    print('  300 cycles: z7 DB6.DBW6 =', cnt)
    lib.mc7cpu_close(h)                                    # power off -> retain.o
    h = lib.mc7cpu_open(flash.encode(), addr, len(buf), 2, 0)   # power on: boot from flash alone (no download)
    for _ in range(5): lib.mc7cpu_scan(h)
    print('  rebooted from flash, 5 cycles: z7 DB6.DBW6 =', struct.unpack('>H', buf[DB0 + 6 * DBSZ + 6:DB0 + 6 * DBSZ + 8])[0], '(non-retentive DB: restarts from 0)')
    lib.mc7cpu_close(h)
if __name__ == '__main__': main(sys.argv[1], sys.argv[2])
