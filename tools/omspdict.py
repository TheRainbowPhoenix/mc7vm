"""Class dictionary for zOMSp device trees.

A Siemens client SDK (OMSp_managed / libwrapper_native: sld, plc-info, plc-control) learns the PLC's classes at connect, from a deep
Explore of rid 10000.  Without them it cannot decode ASRoot, PLCProgram or any block (ClassNotFound -14), and the session is unusable
afterwards.  Rules found with the real SDK [T]:
  - rid 10000 is an object model: class 216 under 226 -> type package (215) -> classes (202) -> attributes, then relations
  - its model_namespace_id (605) must match the PAOM version in the session's ServerVersion (317), else the classes are not found
  - all attributes of a class come first (the SDK stops at the first child that is none), hence 'seq'
  - an association has one "many" end (max cardinality > 1, flag 2) and one single end
"""
import json, os, sys
PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'devices', 'omsp_class_dictionary.json')
# read by SwLoader at the end of a load, seldom in a capture.  Sizes are nominal and usage is not measured: static placeholders [I]
MEMORY = {0x32: [(4570, 'DInt', 2), (4554, 'UDInt', 2 << 20), (4555, 'UDInt', 8 << 20), (4556, 'UDInt', 0), (4557, 'UDInt', 0), (2416, 'UDInt', 700 << 10), (2417, 'UDInt', 0)],
          0x33: [(2116, 'UDInt', 24 << 20), (2117, 'UDInt', 0)]}
num = lambda x: int(x, 0) if isinstance(x, str) else int(x)

def apply(dev, path=PATH):
    """add the dictionary (and what a capture leaves out) to a device JSON tree, in place; a tree with its own rid 10000 is left alone"""
    objs = dev['objects']; by = {num(o['rid']): o for o in objs}
    if 10000 in by: return dev
    d = json.load(open(path)); native = {int(k): v for k, v in d['native_classes'].items()}
    for rid, o in by.items():
        if not num(o['class']) and rid in native: o['class'] = native[rid]      # the capture read attributes only, never the object
    if 0x32 in by and 0x33 not in by:
        by[0x33] = {'rid': 0x33, 'parent': 0x30 if 0x30 in by else 1, 'class': 2121, 'flags': 0x30, 'aid': 2393 if 0x30 in by else 0, 'index': 0,
                    'attrs': [[233, {'t': 'WString', 'v': 'Card reader/writer_1'}]], 'links': [], 'raw': []}
        objs.append(by[0x33])
    for rid, lst in MEMORY.items():
        if rid not in by: continue
        have = {num(a) for a, _ in by[rid]['attrs']}
        by[rid]['attrs'] += [[a, {'t': t, 'v': v}] for a, t, v in lst if a not in have]
    model = d['objects']; idx = {o['rid']: o for o in model}
    base = {o['rid']: next((v['v'] for a, v in o['attrs'] if a == 238), 0) for o in model if o['class'] == 202}
    own = {}
    for o in model:
        if o['class'] not in (202, 204, 205, 215, 216, 390): own.setdefault(o['parent'], set()).add(o['rid'])
    lost = {}
    for o in objs:
        c = num(o['class'])
        if c not in base: 
            if c > 1900: lost.setdefault(c, set())
            continue
        known = set()
        while c in base: known |= own.get(c, set()); c = base[c]
        for a, _ in o['attrs']:
            if num(a) > 1000 and num(a) not in known: lost.setdefault(num(o['class']), set()).add(num(a))
    if lost: print('class dictionary: not covered (a client fails on these): %s; run tools/omspdict_gen/gen.py' % {k: sorted(v) for k, v in lost.items()}, file=sys.stderr, flush=True)
    clash = [r for r in by if r in idx and r != 0]
    if clash: print('class dictionary: RIDs used by the device too: %s' % clash[:8], file=sys.stderr, flush=True)
    objs += [o for o in model if o['rid'] not in by]
    return dev
