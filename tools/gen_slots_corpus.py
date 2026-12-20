# -*- coding: ascii -*-
"""Real-form operand corpus: native slots (@SL/@SB), pointer-slot indirect operands ([@PB.n + bit], [@PB.n + @SL.k]) and the real
TIA-compiler FB/FC blocks, compiled AND executed on the REAL x86 DLL (unicorn).  The DLL has no direct DB/DI operand; block data
is reached only through pointer slots, so each vector binds a 256-byte window to @PB.4 (class B n=4) and @PL.1 (class A n=1).
Usage: python3 gen_slots_corpus.py OUT.jsonl [REAL_BIN ...]"""
import sys, json, random, struct
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import dllc
from zymatik.mc7plus.asm import assemble_text, operand_type as OT

WIN = 0x100
NAT = [(0x78, 0x1c8), (0x856, 0xa56)]     # native slot storage windows compared/seeded (SL area, SB area)
SLOTS = {'B4': (dllc.slot_off('B', 4), 0xb8000004), 'A1': (dllc.slot_off('A', 1), 0xa8000001)}

def rb(rng, n):
    return bytes(rng.getrandbits(8) if rng.random() < 0.6 else rng.choice((0, 1, 0x7f, 0x80, 0xff)) for _ in range(n))

def scrub_denormals(b, name):
    """Float programs: replace denormal Real/LReal patterns (found: the emulated DLL keeps denormals in Real ADD/SUB and flushes in
    MUL/LReal, unlike the Zig handlers' DAZ -- a documented open item, kept out of this corpus) by the same pattern with mantissa 0."""
    if 'Real' not in name: return b
    b = bytearray(b)
    for i in range(0, len(b) - 3, 4):
        w = struct.unpack_from('>I', b, i)[0]
        if (w >> 23) & 0xff == 0 and (w & 0x7fffff): struct.pack_into('>I', b, i, w & 0x80000000)
    for i in range(0, len(b) - 7, 8):
        w = struct.unpack_from('>Q', b, i)[0]
        if (w >> 52) & 0x7ff == 0 and (w & 0xfffffffffffff): struct.pack_into('>Q', b, i, w & (1 << 63))
    return bytes(b)

def cases():
    c = []
    T = {'Int': (2, 'Slot16', 'SLOT16'), 'DInt': (4, 'Slot32', 'SLOT32'), 'Real': (4, 'Slot32', 'SLOT32'), 'LReal': (8, 'Slot64', 'SLOT64'),
         'Byte': (1, 'Slot8', 'SLOT8'), 'Word': (2, 'Slot16', 'SLOT16'), 'DWord': (4, 'Slot32', 'SLOT32'), 'LInt': (8, 'Slot64', 'SLOT64')}
    for t, (sz, _, sl) in T.items():
        ind = lambda b, k=0: '[@PB.4 + %d]' % (b * 8)
        ia = lambda b: '[@PL.1 + %d]' % (b * 8)
        S = lambda sc, n: '@%s.%s.%d' % (sc, sl, n)
        ops3 = ['ADD', 'SUB', 'MUL'] if t not in ('Byte', 'Word', 'DWord') else ['AND', 'OR', 'XOR']
        for op in ops3:
            c.append(('%s_%s_ind3' % (op, t), '%s :%s %s %s %s' % (op, t, ind(16), ind(0), ind(8))))
            c.append(('%s_%s_indA' % (op, t), '%s :%s %s %s %s' % (op, t, ia(16), ia(0), ind(8))))
            c.append(('%s_%s_slot3' % (op, t), '%s :%s %s %s %s' % (op, t, S('SL', 2), S('SL', 0), S('SL', 1))))
            c.append(('%s_%s_sb3' % (op, t), '%s :%s %s %s %s' % (op, t, S('SB', 2), S('SB', 0), S('SB', 1))))
            c.append(('%s_%s_mix1' % (op, t), '%s :%s %s %s %s' % (op, t, S('SL', 2), ind(0), ind(8))))
            c.append(('%s_%s_mix2' % (op, t), '%s :%s %s %s %s' % (op, t, ind(16), S('SL', 0), S('SB', 1))))
            c.append(('%s_%s_dyn' % (op, t), '%s :%s %s [@PB.4 + @SL.SLOT32.1] %s' % (op, t, ind(16), ind(8))))
        c.append(('MOVE_%s_i2s' % t, 'MOVE :%s %s %s' % (t, S('SL', 3), ind(8))))
        c.append(('MOVE_%s_s2i' % t, 'MOVE :%s %s %s' % (t, ind(24), S('SL', 3))))
        c.append(('MOVE_%s_i2i' % t, 'MOVE :%s %s %s' % (t, ind(24), ind(0))))
        c.append(('MOVE_%s_dyn2i' % t, 'MOVE :%s %s [@PB.4 + @SB.SLOT32.2]' % (t, ind(24))))
        c.append(('MOVE_%s_i2dyn' % t, 'MOVE :%s [@PB.4 + @SL.SLOT32.1] %s' % (t, ind(24))))
        c.append(('MOVE_%s_imm' % t, 'MOVE :%s %s %s' % (t, ind(40), 'DW#16#12345678' if sz == 4 else ('B#16#5A' if sz == 1 else ('W#16#1234' if sz == 2 else 'LW#16#0102030405060708')))))
    for t in ('Real', 'LReal'):
        sl = T[t][2]
        for op in ('SQRT', 'NEG', 'ABS'):
            c.append(('%s_%s_ind' % (op, t), '%s :%s [@PB.4 + 128] [@PB.4 + 64]' % (op, t)))
            c.append(('%s_%s_slot' % (op, t), '%s :%s @SL.%s.2 @SL.%s.0' % (op, t, sl, sl)))
    for t in ('DInt', 'Int'):
        c.append(('NEG_%s_ind' % t, 'NEG :%s [@PB.4 + 128] [@PB.4 + 64]' % t))
    return c

def run_vectors(v, first, code, rng, name, n=6):
    vec = []
    for i in range(n):
        win = {k: scrub_denormals(rb(rng, WIN), name) for k in SLOTS}
        if i == 0: win = {k: bytes(WIN) for k in SLOTS}
        if name.startswith('LDOK'):   # LD_OK probes: classify special float patterns at the start of the PB4 window
            w4 = bytearray(win['B4'])
            if name == 'LDOK_L':
                pats = [0, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000, 1, 0x8000000000000001, 0x3ff0000000000000, 0x0010000000000000, 0x8000000000000000, 0x7fefffffffffffff]
                struct.pack_into('>Q', w4, 0, pats[i % len(pats)])
            else:
                pats = [0, 0x7f800000, 0xff800000, 0x7fc00000, 1, 0x80400000, 0x3f800000, 0x00800000, 0x80000000, 0x7f7fffff]
                struct.pack_into('>I', w4, 0, pats[i % len(pats)])
            win['B4'] = bytes(w4)
        nat = {a: bytearray(rb(rng, b - a)) for a, b in NAT}
        # bit-index slots used by the dynamic forms: @SL.Slot32.1 (0xdc) and @SB.Slot32.2 (0x916+8): valid small bit offsets, BE
        struct.pack_into('>I', nat[0x78], 0xdc - 0x78, 8 * rng.randrange(0, 0x20))
        struct.pack_into('>I', nat[0x856], 0x916 + 8 - 0x856, 8 * rng.randrange(0, 0x20))
        v.setup_frame(bytes(0x100), 0x100)
        for a, d in nat.items(): v.mu.mem_write(v.ctx + a, bytes(d))
        addr = v.heap + 0x50000
        bufs = {}
        for k, (off, _) in SLOTS.items():
            v.mu.mem_write(addr, win[k]); dllc.bind_slot(v, off, addr, WIN, 0x40); bufs[k] = addr; addr += 0x1000
        r = v.run_records(first, rlo=i & 1, maxins=400000)
        vec.append({'pb4': win['B4'].hex(), 'pl1': win['A1'].hex(), 'nat0': bytes(nat[0x78]).hex(), 'nat1': bytes(nat[0x856]).hex(), 'rlo': i & 1,
                    'o_pb4': bytes(v.mu.mem_read(bufs['B4'], WIN)).hex(), 'o_pl1': bytes(v.mu.mem_read(bufs['A1'], WIN)).hex(),
                    'o_nat0': bytes(v.mu.mem_read(v.ctx + 0x78, 0x150)).hex(), 'o_nat1': bytes(v.mu.mem_read(v.ctx + 0x856, 0x200)).hex(),
                    'rlo_out': r['rlo'] & 1, 'fault': int(bool(r['fault'])), 'err_kind': r['err_kind']})
    return vec

def main(out, reals):
    v = dllc.vplc(); rng = random.Random(7); f = open(out, 'w'); ok = bad = 0
    items = []
    for name, txt in cases():
        try:
            a = assemble_text('NOP\nLABEL 1\n' + txt + '\nRET TRUE', OT.Block_FB)
        except Exception as e:
            print('asm-skip', name, str(e)[:60]); continue
        items.append((name, bytes(a.code), bytes(a.constants)))
        if '[@P' in txt:
            # same program with the indirect operands' access bits patched: granted (0x9s/0x8s fast forms) and granted+type-safe
            for suf, (b1, b2) in (('_g', (0x23, 0x0a)), ('_gts', (0x27, 0x0e))):
                code = bytearray(a.code)
                for j in range(len(code) - 1):
                    if code[j] in (0xe0, 0xf8):
                        if code[j + 1] == 0x21: code[j + 1] = b1
                        elif code[j + 1] == 0x08: code[j + 1] = b2
                items.append((name + suf, bytes(code), bytes(a.constants)))
    for p in reals: items.append((p.rsplit('/', 1)[-1].split('.')[0], open(p, 'rb').read(), b''))
    for name, code, cst in items:
        c = dllc.compile_bin(code, cst)
        rec = {'prog': name, 'code': code.hex(), 'const': cst.hex(), 'status': c['status'], 'detail': c['detail']}
        if c['status'] == 0 and len(c['stream']) > 3:
            s = c['state']; rec.update({'stream': c['stream'], 'blobs': c['blobs'], 'first': s[7], 'blob_base': s[8]})
            if any(w > 0x40000000 for w in c['stream']):   # absolute jump targets: a shared, dirty compiler state breaks label resolution
                import gc; v = dllc.vplc(); gc.collect()
            v.setup_frame(bytes(0x100), 0x100)
            c2 = v.compile(code, aux=cst.ljust(0x4000, b'\0'), hdr=dllc.header(v))
            rec['vec'] = run_vectors(v, c2['state'][7], code, rng, name)
            ok += 1
        else:
            bad += 1
            print('dll-rejected/short', name, c['status'], len(c['stream']))
        f.write(json.dumps(rec) + '\n')
    print('programs', ok, 'rejected', bad)

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2:])
