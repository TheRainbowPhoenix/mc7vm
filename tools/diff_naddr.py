"""NADDR family base set: real vPLC 1200 DLL (unicorn, dllc) vs mc7vm on the same MC7+ text, %L frame of 0x100 bytes.
Compares the frame after the run and the RLO.  python3 -I tools/diff_naddr.py"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'python'))
os.environ.setdefault('ZYM_VPLC_DLL_BIN', '/tmp/plcsim_bundle/dll/vplc1200_dll_ida.bin')
import dllc, mc7vm
lib = mc7vm.load(); plc = mc7vm.Plc(lib); IMG = mc7vm.Z7Image.anon()
G = 'NADDR_GRANT{WRITE} %d @PL.0 W#16#0 B#16#86 DW#16#%X'
PROGS = [
 'NADDR_GRANT{WRITE} 8 @PL.0 W#16#0 B#16#86 DW#16#200;MOVE :DWord %LD8 [@PL.0 + 32]',
 'NADDR_GRANT{WRITE} 8 @PL.0 W#16#0 B#16#86 DW#16#200;MOVE :DWord [@PL.0 + 0] %LD8',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#7F8;IS_GRANTED @PL.0;ST %L20.0',
 'NADDR_GRANT 4 @PL.0 W#16#0 B#16#86 DW#16#7E0;IS_GRANTED @PL.0;ST %L20.0;MOVE :DWord %LD8 [@PL.0 + 0]',
 'NADDR @PL.0 W#16#0 B#16#86 DW#16#200;NADDR_GRANT_LEN 4 @PL.0;MOVE :DWord %LD8 [@PL.0 + 0]',
 'NADDR @PL.0 W#16#0 B#16#86 DW#16#200;IS_GRANTED @PL.0;ST %L20.0;IS_NIL @PL.0;ST %L20.1',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200;MOVE_NADDR @PL.1 @PL.0;MOVE :DWord %LD8 [@PL.1 + 32]',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200;MOVE_NADDR_GRANT 4 @PL.1 @PL.0;MOVE :DWord %LD8 [@PL.1 + 0];IS_GRANTED @PL.1;ST %L20.0',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200;IS_GRANTED @PL.0;ST %L20.0;IS_NIL @PL.0;ST %L20.1;NADDR_NIL @PL.0;IS_NIL @PL.0;ST %L20.2;IS_GRANTED @PL.0;ST %L20.3',
 'IS_NIL @PL.1;ST %L20.0;IS_GRANTED @PL.1;ST %L20.1',
 'NADDR @PL.0 W#16#5 B#16#84 DW#16#208;MOVE_NADDR_3 %LW10 %LB12 %LD14 @PL.0',
 'NADDR @PL.0 W#16#5 B#16#84 DW#16#208;NADDR_OFFSET @PL.0 DW#16#18;NADDR_DB @PL.0 W#16#7;MOVE_NADDR_3 %LW10 %LB12 %LD14 @PL.0',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200;NADDR_OFFSET @PL.0 DW#16#240;IS_GRANTED @PL.0;ST %L20.0;MOVE_NADDR_3 %LW10 %LB12 %LD14 @PL.0',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200;NADDR_OFFSET @PL.0 DW#16#240;MOVE :DWord %LD8 [@PL.0 + 0]',
 'NADDR @PL.0 W#16#0 B#16#86 %LD40;NADDR_GRANT_LEN 2 @PL.0;MOVE :Word %LW8 [@PL.0 + 0]',
 'NADDR_DIRECT @PL.0 %LB64;MOVE_NADDR_3 %LW10 %LB12 %LD14 @PL.0;IS_GRANTED @PL.0;ST %L20.0',
 'NADDR @PL.0 W#16#5 B#16#84 DW#16#208;NADDR_AREA @PL.0 B#16#83;MOVE_NADDR_3 %LW10 %LB12 %LD14 @PL.0',
 'NADDR @PL.0 W#16#0 B#16#86 DW#16#200;NADDR_AREA @PL.0 B#16#83;MOVE_NADDR_3 %LW10 %LB12 %LD14 @PL.0',
 'NADDR @PL.0 W#16#5 B#16#84 DW#16#208;NADDR_AREA @PL.0 B#16#86;MOVE_NADDR_3 %LW10 %LB12 %LD14 @PL.0',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200;MOVE_OFFSET %LD10 @PL.0;MOVE_AREA %LB14 @PL.0;MOVE_DBNO %LW16 @PL.0;MOVE_DBLEN %LD18 @PL.0',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200;IS_DB_READONLY @PL.0;ST %L20.0;IS_CLASSIC @PL.0;ST %L20.1',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200;MOVE_NADDR_4 %LW10 %LB12 %LD14 %LD18 @PL.0',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200;MOVE_NADDR_5 %LW10 %LB12 %LD14 %LD18 %LD22 @PL.0',
 'NADDR @PL.0 W#16#0 B#16#86 DW#16#200;KEEP_GRANTED @PL.0;IS_GRANTED @PL.0;ST %L20.0',
 'NADDR_GRANT 8 @PL.0 W#16#0 B#16#86 DW#16#200;KEEP_GRANTED @PL.0;IS_GRANTED @PL.0;ST %L20.0',
 'NADDR @PL.0 W#16#0 B#16#86 DW#16#200;LD_BOOL [@PL.0 + 4];ST %L20.0',
 'NADDR_GRANT{WRITE} 8 @PL.0 W#16#0 B#16#86 DW#16#200;LD_BOOL [@PL.0 + 4];ST %L20.0;LD_BOOL [@PL.0 + 0];ST %L20.1',
 'NADDR_GRANT{WRITE} 8 @PL.0 W#16#0 B#16#86 DW#16#200;LD_BOOL TRUE;ST [@PL.0 + 3];LD_BOOL FALSE;ST [@PL.0 + 12]',
 'NADDR_GRANT{WRITE} 8 @PL.0 W#16#0 B#16#86 DW#16#200;LD_BOOL TRUE;A_BOOL [@PL.0 + 12];O_BOOL [@PL.0 + 13];ST %L20.0',
 'NADDR_GRANT{WRITE} 8 @PL.0 W#16#0 B#16#86 DW#16#200;LDN_BOOL [@PL.0 + 20];XN_BOOL [@PL.0 + 37];ST %L20.0',
]
def dll(text):
    v = dllc.vplc(fresh=True); fr = bytearray(0x100)
    for i in range(0x40): fr[0x40 + i] = 0x10 + i
    a = dllc.assemble_text(text, dllc.OT.Block_FC); v.setup_frame(bytes(fr), 0x100)
    c = v.compile(bytes(a.code), aux=bytes(a.constants).ljust(0x4000, b'\0'), hdr=dllc.header(v))
    if c['status']: return None, a, fr
    r = v.run_records(c['state'][7], rlo=1)
    return (bytes(v.mu.mem_read(v.frame, 0x100)), r['rlo'] & 1, r['fault']), a, fr
bad = 0
for p in PROGS:
    text = p.replace(';', '\n') + '\n'
    d, a, fr = dll(text)
    if d is None: print('DLL refuses:', p); continue
    try: mod = lib.module(bytes(a.code), bytes(a.constants))
    except Exception as e: print('mc7vm refuses (%s): %s' % (e, p)); bad += 1; continue
    m = bytearray(fr); r = plc.run(mod, IMG, m, rlo=True)
    ok = d[0] == bytes(m) and d[1] == int(r.rlo)
    if not ok: bad += 1
    print('%-4s %s' % ('ok' if ok else 'BAD', p), '' if ok else '| dll rlo %d %s | vm rlo %d %s fault %s' % (d[1], [(i, d[0][i]) for i in range(0x100) if d[0][i] != fr[i]], int(r.rlo), [(i, m[i]) for i in range(0x100) if m[i] != fr[i]], r.err))
print('naddr: %d programs, %d mismatches' % (len(PROGS), bad))
