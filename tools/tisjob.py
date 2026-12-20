"""TIS (watch table) job execution for the vPLC host: decodes the token string of a TisMonitorJob / TisModifyJob (object attribute
2693, class 2709) and builds the result buffer the client reads from attribute 2695.

Token string [D: AX.Simatic.Monitor TIS/Protocol/Tokens/TisTokens.cs; PlcSim VariableService/Tis/Encoding; P: TIA captures]:
  0x40|lc  TisRequest        result buffer size (lc+1 bytes, big endian)
  0x32     JobType           + type (1 monitor, 3 modify, 5 block stack, 6 watch)
  0x36     JobTypeSeqNr      + type, sequence number (written to the last result byte)
  0x0b     Signature         + block type, then 0x5c|lc BlockNumber and 0x37 TimeStamp (8 bytes)
  per address:
  0x80|lc  MonitorAddress    result offset of the value          0x8c|lc ModifyAddress  result offset of the validity flag
  0x84|lc  ValidityOffset    result offset of the validity flag  0x88|lc ValidCountOffset (with RepeatCount)
  0x04     DataAddress       + width code (0 bit, 1 byte, 2 word, 3 dword, 4 lword)
  0x6c|lc  RepeatCount       0xf0|lc SignatureIndex
  0x05     Operand           + MC7 address: 0x60|area bit / 0x80|area byte (area<<2: 1 I, 2 Q, 3 M, 4 PI, 5 PQ, low 2 bits lc)
                             or 0xC0 bit / 0xD0 byte DB address (dblc<<2 | offlc), db = number<<2 | range (0 classic, 1 retain,
                             2 volatile), then the offset (bit or byte)
  0x06     Value             (modify) then the immediate: 0x06|lc, length (lc+1 bytes), value bytes
Result: 16-byte header (job type, abort, job number u16, session u32, time 8 bytes), values / validity counts / validity flags at
the offsets the request names, and for JobTypeSeqNr requests the sequence number in the last byte.
Validity flags [D: ValidityFlags.cs]: 0x0F valid, 0x02 access, 0x03 range, 0x00 invalid.
"""
WIDTH = {0: 1, 1: 8, 2: 16, 3: 32, 4: 64}
VALID, ACCESS, RANGE, INVALID = 0x0F, 0x02, 0x03, 0x00

def _l1(req, i):
    """L1 token: low 2 bits = length coding -> (value, next)"""
    n = (req[i] & 3) + 1
    return int.from_bytes(req[i + 1:i + 1 + n], 'big'), i + 1 + n

def address(req, i):
    """MC7 operand address -> (dict, next)"""
    b = req[i]
    if b & 0xE0 in (0x60, 0x80):          # I/Q/M/PI/PQ
        area = (b & 0x1C) >> 2; n = (b & 3) + 1
        off = int.from_bytes(req[i + 1:i + 1 + n], 'big')
        bit = b & 0xE0 == 0x60
        return dict(kind='area', area=area, byte=off >> 3 if bit else off, bit=off & 7 if bit else None), i + 1 + n
    if b & 0xF0 in (0xC0, 0xD0):          # DB
        dn = ((b >> 2) & 3) + 1; on = (b & 3) + 1
        db = int.from_bytes(req[i + 1:i + 1 + dn], 'big'); off = int.from_bytes(req[i + 1 + dn:i + 1 + dn + on], 'big')
        bit = b & 0xF0 == 0xC0
        return dict(kind='db', db=db >> 2, range=db & 3, byte=off >> 3 if bit else off, bit=off & 7 if bit else None), i + 1 + dn + on
    raise ValueError('unsupported operand 0x%02x' % b)

def parse(req):
    """token string -> dict(size, type, seq, signatures, items)"""
    out = dict(size=0, type=None, seq=None, signatures=[], items=[]); i = 0; cur = None
    while i < len(req):
        t = req[i]
        if t & 0xFC == 0x40: out['size'], i = _l1(req, i)
        elif t == 0x32: out['type'] = req[i + 1]; i += 2
        elif t == 0x36: out['type'], out['seq'] = req[i + 1], req[i + 2]; i += 3
        elif t == 0x0b:
            sig = dict(block_type=req[i + 1]); i += 2
            if i < len(req) and req[i] & 0xFC == 0x5c: sig['number'], i = _l1(req, i)
            if i < len(req) and req[i] == 0x37: sig['stamp'] = req[i + 1:i + 9]; i += 9
            out['signatures'].append(sig)
        elif t & 0xFC in (0x80, 0x8c):
            cur = dict(mode='monitor' if t & 0xFC == 0x80 else 'modify', repeat=None, count_at=None, width=8)
            v, i = _l1(req, i)
            if cur['mode'] == 'monitor': cur['value_at'] = v
            else: cur['valid_at'] = v
            out['items'].append(cur)
        elif t & 0xFC == 0x84: cur['valid_at'], i = _l1(req, i)
        elif t & 0xFC == 0x88: cur['count_at'], i = _l1(req, i)
        elif t == 0x04: cur['width'] = WIDTH[req[i + 1]]; i += 2
        elif t & 0xFC == 0x6c: cur['repeat'], i = _l1(req, i)
        elif t & 0xF0 == 0xf0: cur['signature'], i = _l1(req, i)
        elif t == 0x05: cur['operand'], i = address(req, i + 1)
        elif t == 0x06 and i + 1 < len(req) and req[i + 1] & 0xFE == 0x06:     # Value token, then the immediate (0x06|lc, length)
            i += 1; t = req[i]; n = (t & 1) + 1; ln = int.from_bytes(req[i + 1:i + 1 + n], 'big'); cur['value'] = bytes(req[i + 1 + n:i + 1 + n + ln]); i += 1 + n + ln
        else: raise ValueError('unsupported TIS token 0x%02x at %d' % (t, i))
    return out

def execute(req, trigger, memory, size=None):
    """run a job. memory: object with read(operand, nbytes) -> bytes|None and write(operand, data) -> bool.
    Returns the result buffer."""
    try: job = parse(req)
    except (ValueError, KeyError, IndexError):
        # program status / block stack jobs (types 5, 6: tokens 0x24, 0x16, 0x44.. 0x90) trace code execution, which the vPLC
        # does not record: header only, no values [I]
        job = dict(size=_l1(req, 0)[0] if req and req[0] & 0xFC == 0x40 else 0, type=None, seq=None, items=[])
    n = size if size is not None else job['size']
    res = bytearray(n)
    if len(trigger) >= 9:
        res[0] = trigger[1]; res[2:4] = trigger[3:5]; res[4:8] = trigger[5:9]
    for it in job['items']:
        op = it.get('operand')
        bits = it['width']; nbytes = max(bits // 8, 1); rep = it['repeat'] or 1
        flag = INVALID
        if op is not None:
            if it['mode'] == 'monitor':
                data = memory.read(op, nbytes * rep)
                if data is not None:
                    if bits == 1: data = bytes([data[0] >> (op['bit'] or 0) & 1])
                    at = it['value_at']; res[at:at + len(data)] = data[:max(0, n - at)]
                    flag = VALID
                    if it['count_at'] is not None:
                        # field width from the repeat count [D: ResultDataElementBuilder]; PLCSIM writes 1 for a valid range
                        # (also for a 256-byte String) [P: 14 683 results]
                        w = 1 if rep <= 0xff else 2 if rep <= 0xffff else 4
                        res[it['count_at']:it['count_at'] + w] = (1).to_bytes(w, 'big')
                else: flag = ACCESS
            else:
                val = it.get('value', b'')
                flag = VALID if memory.write(op, val, bits) else ACCESS
        if it.get('valid_at') is not None and it['valid_at'] < n: res[it['valid_at']] = flag
    if job['seq'] is not None and n: res[n - 1] = job['seq']
    return bytes(res)

if __name__ == '__main__':      # self check with the requests of a TIA session [P]
    mon = bytes.fromhex('41012832010b065c0137992a75707aeb15e680108501200403f00005d00604801485012189011c04016d0100f00005d0060e8101148501220400f00005d0060d')
    j = parse(mon); assert j['size'] == 0x128 and j['type'] == 1 and len(j['items']) == 3, j
    assert j['items'][0]['operand'] == dict(kind='db', db=1, range=2, byte=4, bit=None) and j['items'][0]['width'] == 32
    assert j['items'][1]['repeat'] == 256 and j['items'][1]['count_at'] == 0x11c and j['items'][2]['width'] == 1
    mod = bytes.fromhex('40153603010b065c0137992a75707aeb15e68c1004016c14f00005d0060e060614fe1243616e20596f75205365652054686973203f')
    j = parse(mod); assert j['size'] == 0x15 and j['seq'] == 1 and j['items'][0]['value'][:2] == b'\xfe\x12', j
    class M:
        def __init__(s): s.b = bytearray(64)
        def read(s, op, n): return bytes(s.b[op['byte']:op['byte'] + n])
        def write(s, op, v, bits): s.b[op['byte']:op['byte'] + len(v)] = v; return True
    m = M(); r = execute(mod, bytes.fromhex('110300000f50f15cd33100'), m)
    assert r.hex() == '030000' + '0f50f15cd3' + '00' * 8 + '0f000000' + '01', r.hex()
    assert m.b[14:16] == b'\xfe\x12'
    print('tisjob ok')
