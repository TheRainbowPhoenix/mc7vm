# -*- coding: ascii -*-
"""Oracle helpers: assemble MC7+ text (Zymatik real-encoder port) or take real compiler .bin, run the REAL x86 compile,
capture the record stream / operand blobs, optionally execute on the REAL interpreter.
Block header declares every native slot area (the compiler bounds-checks slot numbers against it)."""
import os, sys, struct
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM); sys.path.insert(0, os.path.join(ZYM, 'tools', 'x86_oracle'))
os.environ.setdefault('ZYM_VPLC_DLL_BIN', '/mnt/user-data/uploads/Siemens_Simatic_PlcSim_Vplc1200_dll_ida.bin')
from x86exec import Vplc
from zymatik.mc7plus.asm import assemble_text
from zymatik.mc7plus.asm import operand_type as OT

_v = None
def vplc(fresh=False):
    global _v
    if fresh and _v is not None:
        import gc; _v = None; gc.collect()
    if _v is None: _v = Vplc()
    return _v

def header(v, val=0x100):
    hdr = v.heap + 0x30000; h = bytearray(0x100)
    for off in range(16, 48, 2): struct.pack_into('>H', h, off, val)
    v.mu.mem_write(hdr, bytes(h)); return hdr

def words(v, a, n): return list(struct.unpack('<%dI' % n, bytes(v.mu.mem_read(a, 4 * n))))

_COLS = None
def hash_preimage(target):
    """8 bytes whose sub_101F3110 identity hash (a GF(2)-linear CRC, 0 for all-zero input) equals `target`."""
    global _COLS
    v = vplc(); p = v.heap + 0x60000
    def h(bs):
        v.mu.mem_write(p, bytes(bs)); return v.call(0x101F3110, [0, p, p + 8])
    if _COLS is None:
        _COLS = []
        for i in range(64):
            b = bytearray(8); b[i // 8] |= 1 << (i % 8); _COLS.append(h(b))
    basis = []
    for i, c in enumerate(_COLS):
        val, mask = c, 1 << i
        for bv, bm in basis:
            if val ^ bv < val: val ^= bv; mask ^= bm
        if val: basis.append((val, mask)); basis.sort(reverse=True)
    val, mask = target, 0
    for bv, bm in basis:
        if val ^ bv < val: val ^= bv; mask ^= bm
    assert val == 0
    return mask.to_bytes(8, 'little')

def link_table(entries):
    """Callee table passed to mc7p_compile_block as `mc7_cursor` (= state->source_meta_1): BE32 total size, then 12-byte records
    {kind u8 @+4 (2/18 FC-like, 3/19, 4, 5), BE u16 id @+6, 8-byte identity @+8 whose hash must equal the CALL_INDEX hash operand}.
    entries = [(kind, id16, hash32)]."""
    t = bytearray(4 + 12 * len(entries) + 12)
    struct.pack_into('>I', t, 0, 12 * len(entries) + 12)
    for i, (kind, ident, h) in enumerate(entries):
        t[12 * i + 4] = kind; struct.pack_into('>H', t, 12 * i + 6, ident); t[12 * i + 8:12 * i + 16] = hash_preimage(h)
    return bytes(t)

_LEN = {0: 2, 1: 1, 2: 1, 3: 1, 4: 1, 5: 4, 6: 3, 7: 5, 8: 4, 9: 4, 0xa: 2, 0xb: 4, 0xc: 3, 0xd: 3, 0xe: 3, 0xf: 2, 0x10: 2, 0x11: 2,
        0x12: 3, 0x13: 3, 0x14: 1, 0x15: 1, 0x16: 1, 0x17: 1, 0x18: 4}
def walk_stream(v, first, limit=8192):
    """Long record streams are split into chunks joined by class-0xff relative links; read the stream the way the interpreter does."""
    out = []; a = first
    while len(out) < limit:
        w = struct.unpack('<I', bytes(v.mu.mem_read(a, 4)))[0]; cls = w >> 24
        if w == 0: break   # unwritten (compile aborted before the end marker)
        if cls == 0xff:
            d = w & 0xffffff
            if d & 0x800000: d |= 0xff000000
            out.append(w); a = a + 4 + 4 * struct.unpack('<i', struct.pack('<I', d))[0]; continue
        n = _LEN.get(cls, 1)
        out += list(struct.unpack('<%dI' % n, bytes(v.mu.mem_read(a, 4 * n)))); a += 4 * n
        if cls == 0x03: break
    return out

def compile_bin(code, consts=b'', frame=b'', table=None):
    v = vplc(); v.setup_frame(bytes(frame), 0x100)
    if table is None:
        c = v.compile(code, aux=bytes(consts).ljust(0x4000, b'\0'), hdr=header(v))
    else:
        c = compile_linked(v, code, consts, table)
    s = c['state']
    out = {'status': c['status'], 'detail': c['detail'], 'state': s, 'stream': [], 'blobs': []}
    if c['status'] == 0:
        out['stream'] = walk_stream(v, s[7])
        out['blobs'] = words(v, s[8], (s[13] - s[8]) >> 2) if s[13] > s[8] else []
    return out

def compile_text(text, bt=OT.Block_FB):
    a = assemble_text(text, bt)
    r = compile_bin(bytes(a.code), bytes(a.constants)); r['code'] = bytes(a.code).hex(); return r

PB_BASE = 0xde6      # ctx offset of @PB.n slot: ctx + 3350 + 52*n  (n=4 -> 0xde6)
def slot_off(cls, n):  # cls 'B' (0xb8) or 'A' (0xa8, @PL/@PG/@PC)
    return (3350 if cls == 'B' else 456) + 52 * n

def bind_slot(v, off, buf_addr, size, flags=0x40, bitoff=0, no=0):
    """Write a 52-byte pointer slot into the execution context (layout recovered from sub_10290FA0)."""
    s = bytearray(52); s[0] = flags; struct.pack_into('<H', s, 4, no)
    struct.pack_into('<I', s, 8, size); struct.pack_into('<I', s, 12, bitoff); struct.pack_into('<I', s, 16, buf_addr)
    v.mu.mem_write(v.ctx + off, bytes(s))

def run_with_slots(code, slots, consts=b''):
    """slots: {ctx_off: (bytes, flags)} -> returns (result, {ctx_off: bytes after})"""
    v = vplc(); v.setup_frame(b'', 0x100)
    c = v.compile(code, aux=bytes(consts).ljust(0x4000, b'\0'), hdr=header(v))
    assert c['status'] == 0, c['status']
    addr = v.heap + 0x50000; bufs = {}
    for off, (data, fl) in slots.items():
        v.mu.mem_write(addr, bytes(data)); bufs[off] = (addr, len(data))
        bind_slot(v, off, addr, len(data), fl); addr += 0x1000
    r = v.run_records(c['state'][7], rlo=1)
    return r, {o: bytes(v.mu.mem_read(a, n)) for o, (a, n) in bufs.items()}


def compile_linked(v, code, consts, table):
    from x86exec import COMPILE
    import struct as st
    from unicorn.x86_const import UC_X86_REG_EDX
    mu = v.mu; v.reset_compiler()
    ca = v.heap + 0x10000; mu.mem_write(ca, code + b'\0' * 16)
    auxp = v.heap + 0x20000; aux = bytes(consts).ljust(0x4000, b'\0'); mu.mem_write(auxp, aux + b'\0' * 16)
    tp = v.heap + 0x70000; mu.mem_write(tp, table)
    r = v.call(COMPILE, [ca, len(code), auxp, len(aux), 0, header(v), tp, 0, 0, 0, 0, v.heap + 0x200])
    e = mu.reg_read(UC_X86_REG_EDX)
    return {'status': (e >> 24) & 0x7F, 'off': (r >> 8) & 0xFFFFFF, 'detail': r & 0xFF, 'state': st.unpack('<31I', mu.mem_read(0x4330B600, 0x7C))}
