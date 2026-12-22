# -*- coding: ascii -*-
"""ST project -> vPLC download payload (concatenated OMS objects), with the AX entry convention:
  * every FUNCTION -> FC n, FUNCTION_BLOCK / PROGRAM -> FB n (numbered in source order), plaintext MC7+ from zymatik,
    CalleeList in the DLL format (kind FC 2 / FB 3 / DB 6, 8-byte identity = zymatik signature reversed);
  * one standard instance DB per PROGRAM (DB 1..), size = the PROGRAM's instance frame, retentive ranges (VAR RETAIN, nested
    multi-instances included) in the vPLC attribute 0x7f00;
  * an entry OB123 ('defaultEntryFunction', as AX generates it) that calls every PROGRAM with its instance DB:
    CALL_INDEX i h ; NADDR_INDEX_GRANT{WRITE} size dbIdx hDB @PC.4 B#16#8B 0 ; CALL_EXECUTE ; CALL_FRAME_CLEAR.
  python3 tools/st2oms.py PROJECT.st OUT.oms        (needs the zymatik checkout: ZYM_ROOT)"""
import os, re, sys, json, struct
sys.path.insert(0, os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik')))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from zymatik.st import compiler
from zymatik.st.semantic import analyze_source
from zymatik.st.calls import build_callee_abi
from zymatik.mc7plus.asm import assemble_text
import app2oms as A

def _cols():
    s = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'cpu.zig')).read()
    return [int(x, 16) for x in re.search(r'hash_cols = \[64\]u32\{([^}]*)\}', s).group(1).replace(' ', '').split(',') if x]
COLS = _cols()
def H(ident8):
    r = 0
    for i in range(64):
        if ident8[i // 8] >> (i % 8) & 1: r ^= COLS[i]
    return r

def table(ents):   # [(dll_kind, number, identity8)]
    t = bytearray(4 + 12 * len(ents) + 12); struct.pack_into('>I', t, 0, 12 * len(ents) + 12)
    for i, (k, n, ident) in enumerate(ents):
        t[12 * i + 4] = k; struct.pack_into('>H', t, 12 * i + 6, n); t[12 * i + 8:12 * i + 16] = ident
    return bytes(t)

def retain_ranges(name, units, sigs, base=0):
    """[(byte offset, length)] of retentive data inside an instance of FB `name` placed at `base`"""
    u = units.get(name)
    if u is None: return []
    b = u.block; out = []
    rf = getattr(b, 'instance_retain_from', None)
    if rf is not None: out.append((base + rf, b.instance_frame_size - rf))
    for sec in ('Static', 'Retain', 'Input', 'Output'):
        for mname, dtype in (sigs.get(name, {}).get('sections', {}).get(sec, []) or []):
            t = str(dtype).strip().strip('"')
            if t in units and units[t].kind == 'FB':
                pos = b.frame_offsets.get((sec, mname)) or b.frame_offsets.get(mname)
                if pos: out += retain_ranges(t, units, sigs, base + pos[0])
    return out

def string_headers(name, units, sigs, base=0):
    """[(byte offset, max)] of STRING members inside an instance of FB `name` placed at `base` (the DB start value carries the max)"""
    u = units.get(name)
    if u is None: return []
    b = u.block; out = []
    for sec in ('Static', 'Retain', 'Input', 'Output'):
        for mname, dtype in (sigs.get(name, {}).get('sections', {}).get(sec, []) or []):
            t = str(dtype).strip().strip('"'); pos = b.frame_offsets.get((sec, mname)) or b.frame_offsets.get(mname)
            if not pos: continue
            mm = re.match(r'(?i)^STRING\s*(?:\[\s*(\d+)\s*\])?$', t)
            if mm: out.append((base + pos[0], int(mm.group(1) or 254)))
            elif t in units and units[t].kind == 'FB': out += string_headers(t, units, sigs, base + pos[0])
    return out

def alarm_instances(name, units, sigs, base=0, path=''):
    """[(path, byte offset)] of Program_Alarm (SFB 108) instances inside an instance of FB `name` placed at `base`"""
    u = units.get(name)
    if u is None: return []
    b = u.block; out = []
    for sec in ('Static', 'Retain', 'Input', 'Output'):
        for mname, dtype in (sigs.get(name, {}).get('sections', {}).get(sec, []) or []):
            t = str(dtype).strip().strip('"'); pos = b.frame_offsets.get((sec, mname)) or b.frame_offsets.get(mname)
            if not pos: continue
            if t.upper() == 'PROGRAM_ALARM': out.append((path + mname, base + pos[0]))
            elif t in units and units[t].kind == 'FB': out += alarm_instances(t, units, sigs, base + pos[0], path + mname + '.')
    return out

def main(src, outp):
    text = open(src).read()
    model = analyze_source(text); sigs = model.signatures
    r = compiler.compile_file(src)
    units = {u.name: u for u in r.units}
    kinds = {u.name: u.kind for u in model.units}              # FUNCTION / FUNCTION_BLOCK / PROGRAM
    num = {}; nfc = nfb = 0
    for u in r.units:
        if u.kind == 'FC': nfc += 1; num[u.name] = nfc
        else: nfb += 1; num[u.name] = nfb
    ident = lambda n: bytes.fromhex(build_callee_abi(n, sigs[n]).signature.hex())[::-1]
    out = b''
    for u in r.units:
        ents = [((4 if c['kind'] == 'SFC' else 5), c['number'], bytes(8)) if c.get('system') else
                (2 if units[c['name']].kind == 'FC' else 3, num[c['name']], bytes.fromhex(c['signature'])[::-1])
                for c in sorted(u.block.callee_list, key=lambda c: c['index'])]   # system blocks: SFC 4 / SFB 5, resolved by number
        out += A.obj(A.rid(u.kind, num[u.name]), [A.a_str(A.A_NAME, u.name.encode()), A.a_u16(A.A_NUM, num[u.name]),
                                                 A.a_blob(A.A_CODE, u.code), A.a_blob(A.A_CONST, u.constants), A.a_blob(A.A_CALLEE, table(ents))])
    progs = [n for n in units if kinds.get(n) == 'PROGRAM']
    # LAD / FBD function blocks from a TIA Openness (SimaticML) export (env ST2OMS_LAD=file.xml): compiled with zymatik's FLD front
    # end, numbered after the ST FBs, called by OB123 after the PROGRAMs with their own instance DB, like a PROGRAM.
    lad_ident = {}
    if os.environ.get('ST2OMS_LAD'):
        from zymatik.fld.frontend import compile_xml_file
        for lu in compile_xml_file(os.environ['ST2OMS_LAD']).units:
            if lu.kind != 'FB': raise SystemExit('LAD unit %s: only FBs are supported (got %s)' % (lu.name, lu.kind))
            asm = lu.asm.rstrip() + ('' if lu.asm.rstrip().endswith('RET TRUE') else '\nRET TRUE')
            enc = assemble_text(asm + '\n')
            nfb += 1; num[lu.name] = nfb
            lad_ident[lu.name] = struct.pack('>Q', 0x4c41_4446_4200_0000 | nfb)[::-1]       # 'LADFB' + number: callee identity
            class _U: pass
            u = _U(); u.name, u.kind, u.code, u.constants, u.block = lu.name, 'FB', bytes(enc.code), bytes(enc.constants), lu.block
            u.block.instance_frame_size = max(getattr(lu.block, 'instance_frame_size', 0) or 0, 4)
            units[lu.name] = u; r.units.append(u); kinds[lu.name] = 'PROGRAM'; progs.append(lu.name)
            out += A.obj(A.rid('FB', nfb), [A.a_str(A.A_NAME, lu.name.encode()), A.a_u16(A.A_NUM, nfb), A.a_blob(A.A_CODE, u.code),
                                            A.a_blob(A.A_CONST, u.constants), A.a_blob(A.A_CALLEE, table([]))])
            print('  LAD  %-12s FB%d  %d B code  (%s)' % (lu.name, nfb, len(u.code), os.environ['ST2OMS_LAD']))
    ident_st = ident
    ident = lambda n: lad_ident[n] if n in lad_ident else ident_st(n)
    ob_ents, lines = [], ['NOP', 'LABEL 1']
    for i, p in enumerate(progs):
        ob_ents.append((3, num[p], ident(p)))
    alarm_map = {}
    from zymatik.plf import offsetinfo as OI
    oi = OI.Builder(signatures=sigs, udts=getattr(model, 'udts', None))     # member tables (OffsetInfo type descriptions) for the instance DBs
    for i, p in enumerate(progs):
        dbn = int(os.environ.get("ST2OMS_DB_BASE", "1")) + i; size = units[p].block.instance_frame_size   # instance DB number (default DB1)
        sm = 0x5650_4c43_0000_0000 | dbn                          # 'VPLC' + DB number: StructureModified -> identity
        db_ident = struct.pack('>Q', sm)
        ob_ents.append((6, dbn, db_ident))
        lines += ['CALL_INDEX %d DW#16#%08X' % (i, H(ident(p))),
                  'NADDR_INDEX_GRANT{WRITE} %d %d DW#16#%08X @PC.4 B#16#8B DW#16#0' % (size, len(progs) + i, H(db_ident)),
                  'CALL_EXECUTE', 'CALL_FRAME_CLEAR']
        rr = retain_ranges(p, units, sigs) if p not in lad_ident else []
        init = bytearray(size)
        for off, mx in (string_headers(p, units, sigs) if p not in lad_ident else []):
            if off < size: init[off] = mx
        init = bytes(init)
        attrs = [A.a_str(A.A_NAME, (p + '_DB').encode()), A.a_u16(A.A_NUM, dbn), A.a_tsb(A.A_VI, 0x92000000 | dbn, init, b'', b''),
                 b'\xa3' + A.vlq(0x1e35) + b'\x00\x10' + struct.pack('>Q', sm)]
        if rr: attrs.append(A.a_blob(0x7f00, b''.join(struct.pack('>II', o, l) for o, l in rr)))
        tobj = b''
        if p not in lad_ident:   # the DB's description_rid (0x92000000 | n) now exists: members by LID instead of a dangling RID
            oi.next_sub = 0x91800000 + 0x100 * dbn     # sub types stay clear of the small RIDs (0x91000001 ..) a PLCSIM / TIA type store uses
            tobj = oi.description(0x92000000 | dbn, units[p].block, size)
            # symbol names for browse-by-name clients (AGLink): BlockInterface XML (aid 2544) + IdentES (aid 2449) on the DB object itself [T]
            from zymatik.plf import blockinterface as BI
            attrs.append(A.a_blob(2544, BI.pack(BI.interface_xml(0x92000000 | dbn, oi.last_members, size), BI.DICTID_BLOCKINTERFACE)))
            attrs.append(A.a_blob(2449, BI.pack(BI.ident_es_xml(db_optimized=True), BI.DICTID_IDENTES)))
        out += A.obj(A.rid('DB', dbn), attrs)
        if p not in lad_ident:
            out += b''.join(o for _r, o in oi.objects) + tobj; oi.objects.clear()
        if p not in lad_ident:   # Program_Alarm keys as mc7cpu reports them (byte offset of the instance in the z7 image)
            alarm_map.update({'%s.%s' % (p, ap): 327680 + 65536 * dbn + off for ap, off in alarm_instances(p, units, sigs)})
        print('  PROGRAM %-10s FB%d  instance DB%d %4d B  retain ranges %s' % (p, num[p], dbn, size, rr))
    if oi.skipped: print('  members without a type-description entry (no layout known): %s' % '; '.join(oi.skipped))
    lines.append('RET TRUE')
    ob = assemble_text('\n'.join(lines) + '\n')
    out = A.obj(A.rid('OB', 123), [A.a_str(A.A_NAME, b'defaultEntryFunction'), A.a_u16(A.A_NUM, 123), A.a_blob(A.A_CODE, bytes(ob.code)),
                                   A.a_blob(A.A_CONST, b''), A.a_blob(A.A_CALLEE, table(ob_ents))]) + out
    open(outp, 'wb').write(out)
    if alarm_map:
        json.dump(alarm_map, open(outp + '.alarms.json', 'w'), indent=1); print('  Program_Alarm instances -> %s.alarms.json: %s' % (outp, alarm_map))
    for u in r.units: print('  %-3s%-3d %-12s %4d B code, %d callees' % (u.kind, num[u.name], u.name, len(u.code), len(getattr(u.block, 'callee_list', []) or [])))
    print('%s: %d blocks + OB123 + %d instance DBs, %d bytes' % (outp, len(r.units), len(progs), len(out)))
if __name__ == '__main__': main(sys.argv[1], sys.argv[2])
