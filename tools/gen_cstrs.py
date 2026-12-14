# -*- coding: ascii -*-
"""Const-string corpus: ST programs whose STRING literals live in the constant pool (operand area 0x08).
The oracle cannot resolve area 8 by itself (its resolver walks the CPU call-frame stack -> block object, which the
standalone DLL does not have: it returns the invalid address 0x9f000000 and the block aborts).  HARNESS MODEL: a unicorn code hook at the
area-8 case of sub_10291930 (0x10291d87) returns  pool_base + (bit_offset >> 3)  and jumps to the shared epilogue (0x10291960);
the companion area-size query (sub_10292240 case 8, 0x1029240e) returns the pool length,
exactly what the real resolver returns for a bound block (see handler 0x10291dcc..0x10291de8).  Everything else (the string compare / copy
handlers, the JIT'd records) runs unmodified.
Usage: ZYM_VPLC_DLL_BIN=... python3 gen_cstrs.py OUT.jsonl"""
import os, sys, json, random, copy, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_progs as G
from gen_progs import *
from unicorn import UC_HOOK_CODE
from unicorn.x86_const import *

AREA8, EPILOGUE = 0x10291d87, 0x10291960
SIZE8, SIZE_EPI = 0x1029240e, 0x1029240b   # area-size query sub_10292240, area-8 case: returns the pool size in bytes
SRCS = {
 'c_b13': open(os.path.join(P.SRC, 'b13_string.st'), encoding='utf-8-sig').read(),
 'c_copy': "PROGRAM C1\nVAR_INPUT cmd : String; END_VAR\nVAR_OUTPUT echo : String; END_VAR\n echo := 'HELLO';\nEND_PROGRAM\n",
 'c_cmp': ("PROGRAM C2\nVAR_INPUT cmd : String; END_VAR\nVAR_OUTPUT a,b,c,d,e,f : Bool; END_VAR\n"
           " a := cmd = 'AB'; b := cmd <> 'AB'; c := cmd > 'M'; d := cmd >= 'abc'; e := cmd < 'abc'; f := cmd <= '';\nEND_PROGRAM\n"),
 'c_if': ("PROGRAM C3\nVAR_INPUT cmd : String; END_VAR\nVAR_OUTPUT echo : String; n : Int; END_VAR\n"
          " IF cmd = 'ONE' THEN echo := 'uno'; n := 1; END_IF;\n IF cmd = 'TWO' THEN echo := 'dos-dos'; n := 2; END_IF;\nEND_PROGRAM\n"),
 # IF/ELSE: the DLL's compile silently stops after the first statement (no end record) for ANY IF..ELSE / ELSIF built by the ST compiler,
 # int or string; root cause not established.  Kept without vectors as a recorded compile disagreement (our compile accepts it).
 'c_if_else': ("PROGRAM C4\nVAR_INPUT cmd : String; END_VAR\nVAR_OUTPUT n : Int; END_VAR\n IF cmd = 'ONE' THEN n := 1; ELSE n := 2; END_IF;\nEND_PROGRAM\n"),
}

def normalise(raw):
    """Pool as the string handlers see it.  The assembler's pool holds a literal as [n][chars (n-1)][0] (ParseString: leading byte-len incl. +1,
trailing 0); the DLL's string handlers read S7 strings [max][cur][chars].  Same size, so the conversion is done in place at the literal
boundaries: [max=n-1][cur=n-1][chars].  ASSUMPTION (documented in README): the real runtime resolver presents literals that way.  Mirrors
mem.normalizeConstStrings in Zig."""
    p = bytearray(raw); i = 0
    while i < len(p):
        n = p[i]
        if n != 0 and i + n < len(p) and p[i + n] == 0:
            p[i:i + n + 1] = bytes([n - 1, n - 1]) + bytes(raw[i + 1:i + n])
            i += n + 1
        else:
            i += 1
    return bytes(p)

def install(v, pool):
    pool = normalise(pool)
    base = v.heap + 0x90000
    v.mu.mem_write(base, bytes(pool) + b'\0' * 0x400)
    def hk(uc, addr, size, ud):
        ebp = uc.reg_read(UC_X86_REG_EBP)
        off = struct.unpack('<I', uc.mem_read(ebp + 0xc, 4))[0]
        uc.reg_write(UC_X86_REG_EAX, base + (off >> 3)); uc.reg_write(UC_X86_REG_EIP, EPILOGUE)
    def hs(uc, addr, size, ud):
        uc.reg_write(UC_X86_REG_EAX, len(pool)); uc.reg_write(UC_X86_REG_EIP, SIZE_EPI)
    v.mu.hook_add(UC_HOOK_CODE, hs, begin=SIZE8, end=SIZE8)
    return v.mu.hook_add(UC_HOOK_CODE, hk, begin=AREA8, end=AREA8)

def main(out):
    f = open(out, 'w')
    for name, src in SRCS.items():
        res = compile_source(src).units[0]; nb = remap(res)
        v = Vplc(); a = assemble_ir(copy.deepcopy(nb)); code = bytes(a.code); const = bytes(a.constants)
        v.setup_frame(bytes(FRAME), size=FRAME)
        c = v.compile(code, aux=const, hdr=v.default_header(FRAME))
        rec = {'prog': name, 'code': code.hex(), 'const': const.hex(), 'bind_consts': 1, 'status': c['status'], 'detail': c['detail']}
        if c['status'] != 0: print('compile failed', name, c); f.write(json.dumps(rec) + '\n'); continue
        rec.update(G.capture(v, c))
        import dllc; rec['stream'] = dllc.walk_stream(v, c['state'][7])   # G.capture stops at the first chunk's end; follow the 0xff links
        install(v, const)
        if not any(w >> 24 == 3 for w in rec['stream']):
            print(name, 'DLL stream has no end record (silent drop) -> no vectors'); f.write(json.dumps(rec) + '\n'); continue
        # layout of the remapped frame: find string/other fields by scanning IR operands is fragile -> interface vector covers the whole used frame
        used = 0x400
        iv = [(0, used)]; rec['iv'] = iv
        rng = random.Random(7); vec = []
        words = [b'', b'RUN', b'STOP', b'AB', b'ABC', b'A', b'M', b'N', b'abc', b'abd', b'ab', b'ONE', b'TWO', b'ONEX', b'HELLO', b'\x00', b'\xff']
        for k in range(200):
            fr = bytearray(FRAME)
            w = rng.choice(words)
            for base in range(0, used - 8, 2):
                pass
            mx = rng.choice([254, 254, 254, 3, 4, 5, 2, 0, 20]); n = len(w) if rng.random() < 0.85 else rng.randint(0, 255)
            fr[4] = mx; fr[5] = n; fr[6:6 + len(w)] = w
            fr[260] = rng.choice([254, 254, 2, 4, 0, 5]); fr[261] = rng.choice([0, 0, 1, 3])
            for q in (516, 517, 518, 519, 520, 524): fr[q] = rng.choice([0, 0, 1])
            v.setup_frame(bytes(fr), size=FRAME)
            r = v.run_records(c['state'][7], rlo=0, maxins=400000)
            rf = bytes(v.mu.mem_read(v.frame, FRAME))
            vec.append({'in': ''.join(bytes(fr[x:y]).hex() for x, y in iv), 'out': ''.join(rf[x:y].hex() for x, y in iv),
                        'rlo_out': r['rlo'] & 1, 'fault': int(bool(r['fault'])), 'err': r['err_kind']})
        rec['vec'] = vec
        f.write(json.dumps(rec) + '\n')
        print(name, 'ok', len(const), 'const bytes; err kinds', sorted(set(x['err'] for x in vec)))
    f.close()
if __name__ == '__main__': main(sys.argv[1])
