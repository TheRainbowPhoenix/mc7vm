# -*- coding: ascii -*-
"""Denormal / special-value float corpus (Real, LReal) from the emulated DLL, same schema as slots_corpus (see gen_slots_corpus.py).
Operands via [@PB.4 + bit]: dst bit 128, A bit 0, B bit 64.  Usage: python3 gen_denorm_corpus.py OUT.jsonl"""
import sys, json, struct, itertools
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import dllc, gen_slots_corpus as G
from zymatik.mc7plus.asm import assemble_text, operand_type as OT

R = [0, 0x80000000, 0x00000001, 0x80000001, 0x00822100, 0x807fffff, 0x007fffff, 0x00800000, 0x80800000, 0x3f800000, 0xbf800000, 0x3f000000, 0x40000000, 0x7f7fffff, 0x7f800000, 0xff800000, 0x7fc00000, 0x34000000]
L = [0, 1 << 63, 1, (1 << 63) | 1, 0x0008000000000000, 0x000fffffffffffff, 0x0010000000000000, 0x8010000000000000, 0x3ff0000000000000, 0xbff0000000000000, 0x3fe0000000000000, 0x4000000000000000, 0x7fefffffffffffff, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000, 0x3cb0000000000000]

def progs():
    p = []
    for t, fmt in (('Real', '>I'), ('LReal', '>Q')):
        for op in ('ADD', 'SUB', 'MUL', 'DIV'):
            p.append(('%s@%s' % (op, t), '%s :%s [@PB.4 + 128] [@PB.4 + 0] [@PB.4 + 64]' % (op, t), t, 2))
        for op in ('NEG', 'ABS', 'SQRT'):
            p.append(('%s@%s' % (op, t), '%s :%s [@PB.4 + 128] [@PB.4 + 0]' % (op, t), t, 1))
        for op in ('EQ', 'NE', 'GT', 'LT', 'GE', 'LE'):
            p.append(('%s@%s' % (op, t), '%s :%s [@PB.4 + 0] [@PB.4 + 64]' % (op, t), t, 2))
    p.append(('CONV@RealToLReal', 'CONVERT :Real :LReal [@PB.4 + 128] [@PB.4 + 0]', 'Real', 1))
    p.append(('CONV@LRealToReal', 'CONVERT :LReal :Real [@PB.4 + 128] [@PB.4 + 0]', 'LReal', 1))
    return p

def main(out):
    v = dllc.vplc(); f = open(out, 'w'); n = 0
    for name, txt, t, arity in progs():
        try: a = assemble_text('NOP\nLABEL 1\n' + txt, OT.Block_FB)
        except Exception as e: print('asm-skip', name, str(e)[:50]); continue
        code, cst = bytes(a.code), bytes(a.constants)
        c = dllc.compile_bin(code, cst)
        rec = {'prog': name, 'code': code.hex(), 'const': cst.hex(), 'status': c['status'], 'detail': c['detail']}
        if c['status'] != 0 or len(c['stream']) <= 3: print('rejected', name, c['status']); continue
        rec.update({'stream': c['stream'], 'blobs': c['blobs'], 'first': c['state'][7], 'blob_base': c['state'][8]})
        v.setup_frame(bytes(0x100), 0x100)
        c2 = v.compile(code, aux=cst.ljust(0x4000, b'\0'), hdr=dllc.header(v))
        pool, fmt, w = (R, '>I', 4) if t == 'Real' else (L, '>Q', 8)
        pairs = list(itertools.product(pool, pool)) if arity == 2 else [(x, 0) for x in pool]
        vec = []
        for A, B in pairs:
            win = bytearray(G.WIN); struct.pack_into(fmt, win, 0, A); struct.pack_into(fmt, win, 8, B)
            v.setup_frame(bytes(0x100), 0x100)
            addr = v.heap + 0x50000; v.mu.mem_write(addr, bytes(win)); dllc.bind_slot(v, dllc.slot_off('B', 4), addr, G.WIN, 0x40)
            pl = bytes(G.WIN); v.mu.mem_write(addr + 0x1000, pl); dllc.bind_slot(v, dllc.slot_off('A', 1), addr + 0x1000, G.WIN, 0x40)
            nat0 = bytes(0x150); nat1 = bytes(0x200)
            r = v.run_records(c2['state'][7], rlo=0, maxins=100000)
            vec.append({'pb4': bytes(win).hex(), 'pl1': pl.hex(), 'nat0': nat0.hex(), 'nat1': nat1.hex(), 'rlo': 0,
                        'o_pb4': bytes(v.mu.mem_read(addr, G.WIN)).hex(), 'o_pl1': pl.hex(),
                        'o_nat0': bytes(v.mu.mem_read(v.ctx + 0x78, 0x150)).hex(), 'o_nat1': bytes(v.mu.mem_read(v.ctx + 0x856, 0x200)).hex(),
                        'rlo_out': r['rlo'] & 1, 'fault': int(bool(r['fault'])), 'err_kind': r['err_kind']})
        rec['vec'] = vec; n += len(vec)
        f.write(json.dumps(rec) + '\n')
    print('vectors', n)

if __name__ == '__main__': main(sys.argv[1])
