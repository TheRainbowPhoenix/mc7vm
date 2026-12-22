# -*- coding: ascii -*-
"""Wrap a vPLC download payload's plaintext MC7+ `Code` attributes (aid 0xa14) into real
class-0x712 EncryptionData envelopes -- the writer half of the mask scheduler (the CPU's
decryptEnvelope is the reader). One encoder instance per block, exactly like the real
codegen: a fresh S32 constant and a fresh per-byte XOR mask schedule per envelope, the
payload self-padded, sections framed as the live sld capture verified:

    core  = magic | u32 total | u32 ver=1 | u32 n_sub=2 | u32 0x32 | u32 0x400 | u32 0
            | 2 * { u64 key_id | u32 kind | u32 0 } | u32 60 | s0(60 B session anchor)
    id0   = S32(32) | ct[0:X]          X = (ctlen // 16) * 16
    id1   = ct[X:ctlen] | MAC(16)      ct = pt XOR masks, position-preserving
    term  = magic | u32 index | 0

The mask schedule goes to a JSON mask store under the record key the CPU looks up:
  {"masks": {"<s0hex>:<id0 first-16 hex>:<id0 len>,<id1 len>": {"m": masks-hex, "p": ptlen, "s": "A"}}}

  python3 tools/mask_wrap.py IN.oms OUT.oms --store MASKS.json [--seed N]
Without --store only the envelope is written (the records are printed to stderr). The
tool never touches non-code attributes; DBs and type descriptions pass through byte-exact.
"""
import argparse, json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app2oms as A

MAGIC = bytes.fromhex('efbeadde')
KID0, KID1 = 0x9379cc342363e499, 0xc6c007a4b14e18ee  # the profile/content key-id shapes seen on the wire
A_CODE = A.A_CODE


def vlq(v):
    return A.vlq(v)


def parse_attrs(buf, i, out):
    """walk one object's attribute area from `i` to the 'af 00' closer; yields (start, end, aid, kind, payload-span)"""
    while i + 2 <= len(buf):
        if buf[i] != 0xa3:
            raise ValueError('not an attribute tag at %d: %02x' % (i, buf[i]))
        j = i + 1
        aid = 0
        while True:
            b = buf[j]; j += 1
            aid = (aid << 7) | (b & 0x7f)
            if not b & 0x80: break
        kind = struct.unpack('>H', buf[j:j+2])[0]; j += 2
        if kind == 0x15:            # string
            ln = 0
            while True:
                b = buf[j]; j += 1
                ln = (ln << 7) | (b & 0x7f)
                if not b & 0x80: break
            end = j + ln
        elif kind == 0x03:          # u16
            end = j + 2
        elif kind == 0x10:          # u64 (the 'VPLC'+DB-number StructureModified identities)
            end = j + 8
        elif kind == 0x14 and buf[j] == 0:   # blob
            j += 1
            ln = 0
            while True:
                b = buf[j]; j += 1
                ln = (ln << 7) | (b & 0x7f)
                if not b & 0x80: break
            end = j + ln
        elif kind == 0x17:          # TypeSafeBLOB (struct 1533): fixed head, 3 members, closer
            j += 4                 # struct id
            n = buf[j]; j += 1     # member count vlq (1)
            j += 2 + 4             # 00 12 + desc rid
            cnt = buf[j]; j += 1   # 6
            j += 3                 # 00 05 00
            for _ in range(3):
                j += 1             # member id vlq (single byte for 3/4/5)
                assert buf[j:j+2] == b'\x00\x14' and buf[j+2] == 0
                ln = 0; j += 3
                while True:
                    b = buf[j]; j += 1
                    ln = (ln << 7) | (b & 0x7f)
                    if not b & 0x80: break
                j += ln
            end = j + 1            # final 00 closer
        else:
            raise ValueError('unsupported attr kind 0x%04x at %d' % (kind, j))
        out.append((i, end, aid, (i, j, end)))
        i = end
        if i + 2 <= len(buf) and buf[i] == 0xaf:
            return i + 2
    raise ValueError('object not closed')


def wrap_code(code, s0=None, rng=None):
    """plaintext MC7+ -> (envelope bytes, mask record) with a fresh encoder instance"""
    rng = rng or __import__('random').SystemRandom()
    s0 = s0 or bytes(rng.getrandbits(8) for _ in range(60))
    s32 = bytes(rng.getrandbits(8) for _ in range(32))
    ctlen = len(code)
    X = (ctlen // 16) * 16
    masks = bytes(rng.getrandbits(8) for _ in range(ctlen))
    ct = bytes(p ^ m for p, m in zip(code, masks))
    mac = bytes(rng.getrandbits(8) for _ in range(16))
    core = bytearray(MAGIC)
    nsub, ktb = 2, b''
    for kid, kind in ((KID0, 0x104), (KID1, 0x101)):
        ktb += struct.pack('<Q', kid) + struct.pack('<II', kind, 0)
    body_len = 4 + 24 + 16 * nsub + 4 + len(s0)
    core += struct.pack('<IIIII I'.replace(' ', ''), body_len, 1, nsub, 0x32, 0x400, 0)
    core += ktb + struct.pack('<I', len(s0)) + s0
    id0 = s32 + ct[:X]
    id1 = ct[X:] + mac
    secs = MAGIC + struct.pack('<II', 0, len(id0)) + id0
    secs += MAGIC + struct.pack('<II', 1, len(id1)) + id1
    secs += MAGIC + struct.pack('<II', 2, 0)
    env = bytes(core) + secs
    key = '%s:%s:%d,%d' % (s0.hex(), id0[:16].hex(), len(id0), len(id1))  # id0[:16] = S32[:16], like the CPU's lookup
    rec = {'m': masks.hex(), 'p': ctlen, 's': 'A'}
    return env, key, rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('inoms'); ap.add_argument('outoms')
    ap.add_argument('--store', help='mask store JSON to merge the records into (created when absent)')
    ap.add_argument('--seed', type=int, default=None, help='deterministic schedules for tests')
    a = ap.parse_args()
    import random
    rng = random.Random(a.seed) if a.seed is not None else random.SystemRandom()

    buf = open(a.inoms, 'rb').read()
    out = bytearray(); i = 0; records = {}; wrapped = 0
    while i < len(buf):
        assert buf[i] == 0xa6, 'object tag expected at %d' % i
        j = i + 1 + 4 + 1                     # a6 rid(4) 20
        attrs = []
        obj_end = parse_attrs(buf, j, attrs)
        obj = bytearray(buf[i:j])             # a6 rid 20 head, byte-exact
        for (s, e, aid, span) in attrs:
            if aid == A_CODE:
                code = buf[span[1]:span[2]]
                if code and code[:4] != MAGIC:
                    env, key, rec = wrap_code(code, rng=rng)
                    records[key] = rec
                    head_len = span[1] - span[0] - len(vlq(len(code)))  # framing incl. '00 14 00', minus the old length
                    obj += buf[span[0]:span[0] + head_len]
                    obj += vlq(len(env)) + env
                    wrapped += 1
                    continue
            obj += buf[s:e]                    # attr unchanged (head + payload)
        obj += buf[obj_end - 2:obj_end]        # the 'af 00' object closer
        out += obj
        i = obj_end
    open(a.outoms, 'wb').write(bytes(out))
    if a.store:
        store = {}
        if os.path.exists(a.store):
            store = json.load(open(a.store))
        store.setdefault('masks', {}).update(records)
        json.dump(store, open(a.store, 'w'), indent=1)
    print('wrapped %d code attributes -> %s ; %d mask records%s' % (
        wrapped, a.outoms, len(records), ' -> ' + a.store if a.store else ''))


if __name__ == '__main__':
    main()
