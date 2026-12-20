"""{LD,A,O,X}_CMP on Offset / ARef / Pointer / Any (selector codes 18..21): real vPLC 1200 DLL (unicorn, dllc) vs mc7vm.
python3 -I tools/diff_cmpraw.py"""
import sys, os, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'python'))
os.environ.setdefault('ZYM_VPLC_DLL_BIN', '/tmp/plcsim_bundle/dll/vplc1200_dll_ida.bin')
import dllc, mc7vm
lib = mc7vm.load(); plc = mc7vm.Plc(lib); IMG = mc7vm.Z7Image.anon(); R = random.Random(5)
N = int(os.environ.get('N', 12)); tot = bad = 0
for ty in ('Offset', 'ARef', 'Pointer', 'Any'):
    conds = ('=EQ', '=NE') if ty == 'Any' else ('=EQ', '=NE', '=GT', '=LT', '=GE', '=LE')
    for op in ('LD', 'A', 'O', 'X'):
        for cond in conds:
            for ind in (False, True):
                a = '[@PL.0 + 0]' if ind else '%LB0'
                text = ('NADDR_GRANT 16 @PL.0 W#16#0 B#16#86 DW#16#0\n' if ind else '') + '%s_CMP %s :%s %s %%LB16\nST %%L40.0\n' % (op, cond, ty, a)
                asm = dllc.assemble_text(text, dllc.OT.Block_FC)
                try: mod = lib.module(bytes(asm.code), bytes(asm.constants))
                except Exception as e: print('mc7vm refuses', ty, op, cond, e); bad += 1; continue
                for _ in range(N):
                    fr = bytearray(0x100)
                    for i in range(10): fr[i] = R.choice([0, 0x10, 0x84, 0xff]); fr[16 + i] = fr[i]
                    for _k in range(R.randint(0, 2)): fr[16 + R.randrange(10)] = R.choice([0, 0x10, 0x85, 0xff])
                    for rlo in (0, 1):
                        v = dllc.vplc(fresh=True); v.setup_frame(bytes(fr), 0x100)
                        c = v.compile(bytes(asm.code), aux=bytes(asm.constants).ljust(0x4000, b'\0'), hdr=dllc.header(v))
                        if c['status']: print('DLL refuses', text); break
                        v.run_records(c['state'][7], rlo=rlo); d = bytes(v.mu.mem_read(v.frame, 0x100))
                        m = bytearray(fr); plc.run(mod, IMG, m, rlo=bool(rlo)); tot += 1
                        if d[40] != m[40]:
                            bad += 1
                            if bad < 10: print('  ', ty, op, cond, ind, rlo, fr[:10].hex(), fr[16:26].hex(), 'dll', d[40], 'vm', m[40])
print('raw compares: %d cases, %d mismatches' % (tot, bad))
