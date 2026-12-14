# -*- coding: ascii -*-
"""Pointer-slot grant ops (ADDOFF_GRANT, NADDR_INDEX_GRANT) compiled and executed on the REAL x86 DLL (unicorn); same schema as slots_corpus.
Per vector: @PB.4 <- 256-byte window, @PL.1 <- 256-byte window, @SL.Slot32.0/.1 (bit offset / byte size operands) seeded from `OFFS` x `SIZES`.
Usage: python3 gen_ptr_corpus.py OUT.jsonl [name-prefix ...]"""
import sys, json, random, struct
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
import dllc, gen_slots_corpus as G
from zymatik.mc7plus.asm import assemble_text, operand_type as OT

SL32 = 0xd8      # @SL.Slot32.n at 0xd8 + 4n
OFFS = (0, 8, 64, 128, 3, 7, 12, 200 * 8, 0x20 * 8, 0x10 * 8 + 4, 0xff * 8, 0x100 * 8, 0xfff8)
SIZES = (0, 1, 2, 4, 16, 32, 0x80, 0xf0, 0xff, 0x100, 0x101, 0x1000)
USE = 'MOVE :Word @SL.Slot16.8 [@PL.4 + 0]\nMOVE :Word [@PL.4 + 16] @SL.Slot16.9\nMOVE :Word @SL.Slot16.10 [@PL.4 + 128]'
P = {
 'AG_CONST': 'ADDOFF_GRANT @PL.4 @PB.4 64 16\n' + USE,
 'AG_CONST0': 'ADDOFF_GRANT @PL.4 @PB.4 0 256\n' + USE,
 'AG_DYN': 'ADDOFF_GRANT @PL.4 @PB.4 @SL.Slot32.0 @SL.Slot32.1\n' + USE,
 'AG_DYN_B': 'ADDOFF_GRANT @PB.5 @PB.4 @SL.Slot32.0 @SL.Slot32.1\n' + USE.replace('@PL.4', '@PB.5'),
 'AG_FROM_PL': 'ADDOFF_GRANT @PL.4 @PL.1 @SL.Slot32.0 @SL.Slot32.1\n' + USE,
 'AG_OVER_PL1': 'ADDOFF_GRANT @PL.1 @PB.4 @SL.Slot32.0 @SL.Slot32.1\nMOVE :Word @SL.Slot16.8 [@PL.1 + 0]\nMOVE :Word [@PL.1 + 16] @SL.Slot16.9',
 'AG_UNB_OVER': 'ADDOFF_GRANT @PL.1 @PB.7 @SL.Slot32.0 @SL.Slot32.1\nMOVE :Word @SL.Slot16.8 [@PL.1 + 0]\nMOVE :Word [@PL.1 + 16] @SL.Slot16.9',
 'AG_UNBOUND_SRC': 'ADDOFF_GRANT @PL.4 @PB.7 @SL.Slot32.0 @SL.Slot32.1\n' + USE,
 'AG_CHAIN': 'ADDOFF_GRANT @PL.4 @PB.4 @SL.Slot32.0 @SL.Slot32.1\nADDOFF_GRANT @PL.5 @PL.4 32 4\nMOVE :Word [@PL.5 + 0] @SL.Slot16.9\nMOVE :Word @SL.Slot16.8 [@PL.5 + 8]',
 'AG_SELF': 'ADDOFF_GRANT @PL.4 @PB.4 @SL.Slot32.0 @SL.Slot32.1\nADDOFF_GRANT @PL.4 @PL.4 16 2\nMOVE :Word [@PL.4 + 0] @SL.Slot16.9\nMOVE :Word @SL.Slot16.8 [@PL.4 + 8]',
}
def clear_slots(v):
    for cls in 'AB':
        for n in range(16): v.mu.mem_write(v.ctx + dllc.slot_off(cls, n), bytes(52))

def vectors(v, first, rng, name, n):
    vec = []
    pairs = [(o, s) for o in OFFS for s in SIZES]; rng.shuffle(pairs)
    for i in range(n):
        o, s = pairs[i % len(pairs)] if 'DYN' in name or 'CHAIN' in name or 'SELF' in name or 'UNB' in name or 'UNB_OVER' in name or 'OVER' in name or 'FROM' in name else (0, 0)
        win = {k: G.rb(rng, G.WIN) for k in G.SLOTS}
        nat = {a: bytearray(G.rb(rng, b - a)) for a, b in G.NAT}
        struct.pack_into('>I', nat[0x78], SL32 - 0x78, o); struct.pack_into('>I', nat[0x78], SL32 + 4 - 0x78, s)
        v.setup_frame(bytes(0x100), 0x100); clear_slots(v)
        for a, d in nat.items(): v.mu.mem_write(v.ctx + a, bytes(d))
        addr = v.heap + 0x50000; bufs = {}
        for k, (off, _) in G.SLOTS.items():
            ro = (i % 5 == 4) and k == 'B4'
            v.mu.mem_write(addr, win[k]); dllc.bind_slot(v, off, addr, G.WIN, 0xc0 if ro else 0x40); bufs[k] = addr; addr += 0x1000
        r = v.run_records(first, rlo=i & 1, maxins=400000)
        vec.append({'pb4': win['B4'].hex(), 'pl1': win['A1'].hex(), 'nat0': bytes(nat[0x78]).hex(), 'nat1': bytes(nat[0x856]).hex(), 'rlo': i & 1,
                    'o_pb4': bytes(v.mu.mem_read(bufs['B4'], G.WIN)).hex(), 'o_pl1': bytes(v.mu.mem_read(bufs['A1'], G.WIN)).hex(),
                    'o_nat0': bytes(v.mu.mem_read(v.ctx + 0x78, 0x150)).hex(), 'o_nat1': bytes(v.mu.mem_read(v.ctx + 0x856, 0x200)).hex(),
                    'rlo_out': r['rlo'] & 1, 'fault': int(bool(r['fault'])), 'err_kind': r['err_kind'], 'off': o, 'size': s, 'ro': int(i % 5 == 4),
                    'slot_a4': bytes(v.mu.mem_read(v.ctx + dllc.slot_off('A', 4), 52)).hex(), 'err': r.get('err', 0)})
    return vec

def main(out, only):
    v = dllc.vplc(); f = open(out, 'w'); rng = random.Random(11)
    for name, txt in P.items():
        if only and not any(name.startswith(o) for o in only): continue
        variants = [(name, txt)]
        for nm, tx in variants:
            a = assemble_text('NOP\nLABEL 1\n' + tx + '\nMOVE :Word @SL.Slot16.11 4660\nRET TRUE', OT.Block_FB)
            code, cst = bytes(a.code), bytes(a.constants)
            c = dllc.compile_bin(code, cst)
            rec = {'prog': nm, 'code': code.hex(), 'const': cst.hex(), 'status': c['status'], 'detail': c['detail']}
            if c['status'] != 0 or len(c['stream']) <= 3:
                print('rejected/short', nm, c['status'], len(c['stream'])); f.write(json.dumps(rec) + '\n'); continue
            rec.update({'stream': c['stream'], 'blobs': c['blobs'], 'first': c['state'][7], 'blob_base': c['state'][8]})
            v.setup_frame(bytes(0x100), 0x100)
            c2 = v.compile(code, aux=cst.ljust(0x4000, b'\0'), hdr=dllc.header(v))
            rec['vec'] = vectors(v, c2['state'][7], rng, nm, 40)
            f.write(json.dumps(rec) + '\n'); print('ok', nm, len(c['stream']), len(rec['vec']))
main(sys.argv[1], sys.argv[2:])
