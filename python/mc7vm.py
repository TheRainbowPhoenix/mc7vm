# -*- coding: ascii -*-
"""ctypes binding for libmc7vm (the Zig MC7+ VM) + a z7-compatible flat memory image.

    lib  = mc7vm.load()                       # finds libmc7vm.so (MC7VM_LIB env var, ../zig-out/lib, cwd)
    img  = mc7vm.Z7Image.open('s7_plc_shm')   # the SAME file z7 mmaps (or Z7Image.anon() for a private image)
    plc  = mc7vm.Plc(lib)                     # per-PLC state (fail-safe signature context)
    mod  = lib.module(code, consts)           # compiled MC7+ block (code/consts from zymatik assemble_ir)
    res  = plc.run(mod, img, local_frame)     # -> Result(rlo, fault, steps)

Memory model = z7 storage.zig: inputs @0, outputs @65536, merkers @131072, timers @196608, counters @262144,
DB n @ 327680 + n*65536, every area 65536 bytes, S7 (big endian) byte order.  The VM resolves operand areas
0x81/0x82/0x83 directly inside this image; the local frame (%L, area 0x86) is a separate bytearray owned by the caller
(that is the block's instance/temp data - keep it between scans to get PLC "static" semantics).
"""
import ctypes, mmap, os, struct, sys, collections

I, Q, M, T, C, DB0, AREA = 0, 65536, 131072, 196608, 262144, 327680, 65536
AREA_BASE = {'I': I, 'Q': Q, 'M': M, 'T': T, 'C': C}
Result = collections.namedtuple('Result', 'rlo fault steps err')


class _Cfg(ctypes.Structure):
    _fields_ = [('rlo', ctypes.c_uint8), ('fault', ctypes.c_uint8), ('steps', ctypes.c_uint64), ('err', ctypes.c_uint32)]


class Lib:
    BACKENDS = {'threaded': 0, 'predecoded': 1, 'x64': 2}

    def __init__(self, path):
        L = self.L = ctypes.CDLL(path)
        L.mc7vm_load.restype = ctypes.c_void_p
        L.mc7vm_load.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
        L.mc7vm_free.argtypes = [ctypes.c_void_p]
        L.mc7vm_last_status.restype = ctypes.c_uint32
        L.mc7vm_state_new.restype = ctypes.c_void_p
        L.mc7vm_state_free.argtypes = [ctypes.c_void_p]
        L.mc7vm_state_set_dsig.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        L.mc7vm_template_implemented.argtypes = [ctypes.c_uint32]
        L.mc7vm_run_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                   ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64, ctypes.POINTER(_Cfg)]

    def module(self, code, consts=b'', backend='x64'):
        m = self.L.mc7vm_load(self.BACKENDS[backend], bytes(code), len(code), bytes(consts), len(consts))
        if not m:
            raise ValueError('mc7vm_load rejected the block (status %d)' % self.L.mc7vm_last_status())
        return Module(self, m)

    def template_implemented(self, tid):
        return bool(self.L.mc7vm_template_implemented(tid))


class Module:
    def __init__(self, lib, h): self.lib, self.h = lib, h
    def __del__(self):
        try: self.lib.L.mc7vm_free(self.h)
        except Exception: pass


def load(path=None):
    here = os.path.dirname(os.path.abspath(__file__))
    # Linux: zig-out/lib/libmc7vm.so; Windows: zig-out/bin/mc7vm.dll (zig build -Dtarget=x86_64-windows)
    names = ['mc7vm.dll'] if os.name == 'nt' else ['libmc7vm.so']
    cands = [path, os.environ.get('MC7VM_LIB')]
    for n in names:
        cands += [os.path.join(here, '..', 'zig-out', 'lib', n), os.path.join(here, '..', 'zig-out', 'bin', n), os.path.join(here, n), n]
    for p in cands:
        if p and os.path.exists(p):
            return Lib(os.path.abspath(p))
    raise FileNotFoundError('%s not found (run `zig build`, or set MC7VM_LIB)' % names[0])


class Z7Image:
    """The z7 flat shared-memory image.  `open()` maps the same file z7 uses ("s7_plc_shm", 327680 + max_dbs*65536 bytes),
    so Python/VM and z7 (S7 server side) see identical bytes with no copying."""
    def __init__(self, buf, mm=None):
        self.mm = mm; self.buf = buf
        self.ptr = ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf)); self.size = len(buf)

    @classmethod
    def open(cls, path='s7_plc_shm', max_dbs=2048):
        size = DB0 + max_dbs * AREA
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o666)
        if os.fstat(fd).st_size < size: os.ftruncate(fd, size)
        mm = mmap.mmap(fd, size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE); os.close(fd)
        return cls(mm, mm)

    @classmethod
    def anon(cls, max_dbs=16):
        return cls(bytearray(DB0 + max_dbs * AREA))

    def addr(self, area, off, db=0):
        base = DB0 + db * AREA if area == 'DB' else AREA_BASE[area]
        if not (0 <= off < AREA): raise IndexError(off)
        return base + off

    def read(self, area, off, n, db=0):
        a = self.addr(area, off, db); return bytes(self.buf[a:a + n])

    def write(self, area, off, data, db=0):
        a = self.addr(area, off, db); self.buf[a:a + len(data)] = data

    # typed big-endian accessors (S7 byte order)
    def get(self, fmt, area, off, db=0): return struct.unpack('>' + fmt, self.read(area, off, struct.calcsize(fmt), db))[0]
    def put(self, fmt, area, off, v, db=0): self.write(area, off, struct.pack('>' + fmt, v), db)


class Plc:
    """Per-PLC execution state (fail-safe signature context) + the run call."""
    def __init__(self, lib):
        self.lib = lib; self.st = lib.L.mc7vm_state_new()
    def __del__(self):
        try: self.lib.L.mc7vm_state_free(self.st)
        except Exception: pass
    def set_dsig(self, sig): self.lib.L.mc7vm_state_set_dsig(self.st, sig)

    def run(self, mod, img, local, rlo=False, max_steps=5_000_000):
        """Run one compiled block on `img` with %L = `local` (bytearray, modified in place)."""
        cfg = _Cfg(int(bool(rlo)), 0, 0, 0)
        lp = (ctypes.c_char * len(local)).from_buffer(local)
        self.lib.L.mc7vm_run_ex(mod.h, self.st, img.ptr, img.size, ctypes.addressof(lp), len(local), max_steps, ctypes.byref(cfg))
        return Result(bool(cfg.rlo), bool(cfg.fault), cfg.steps, cfg.err)


class _ProgOut(ctypes.Structure):
    _fields_ = [('steps', ctypes.c_uint64), ('nodes', ctypes.c_uint32), ('calls', ctypes.c_uint32)]


class Prog:
    """A program package (see pkgbuild.py) loaded into the native executor.  scan(img) = one PLC cycle, all in Zig."""
    def __init__(self, lib, pkg, backend='x64'):
        L = lib.L; self.lib = lib
        L.mc7vm_prog_load.restype = ctypes.c_void_p
        L.mc7vm_prog_load.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_size_t]
        L.mc7vm_prog_free.argtypes = [ctypes.c_void_p]
        L.mc7vm_prog_cycle_us.restype = ctypes.c_uint32; L.mc7vm_prog_cycle_us.argtypes = [ctypes.c_void_p]
        L.mc7vm_prog_scan.restype = ctypes.c_uint32
        L.mc7vm_prog_scan.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
        data = pkg if isinstance(pkg, (bytes, bytearray)) else (open(pkg, 'rb').read() if isinstance(pkg, str) else __import__('json').dumps(pkg).encode())
        self.h = L.mc7vm_prog_load(Lib.BACKENDS[backend], bytes(data), len(data))
        if not self.h: raise ValueError('program package rejected')
        self.out = _ProgOut()

    def __del__(self):
        try: self.lib.L.mc7vm_prog_free(self.h)
        except Exception: pass

    def scan(self, img):
        rc = self.lib.L.mc7vm_prog_scan(self.h, img.ptr, img.size, ctypes.byref(self.out))
        if rc: raise RuntimeError('scan fault %d' % rc)
        return self.out
