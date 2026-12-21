# -*- coding: ascii -*-
"""Package builder: Zymatik IR -> JSON program package for the native executor (mc7plc / mc7vm_prog_*).

    pk = Package('gps', main='OB1', cycle_us=1000)
    pk.add_block('FB_GPS', frame=0x3000, stmts=nb.statements)          # IR statements (already legalized)
    pk.add_block('OB1', frame=0x100, stmts=[Open(1), Call('FB_GPS', di=1, copy_in=[...], copy_out=[...])])
    pk.save('gps.json')

Control flow is cut at LABEL / JMP / JMP_STW / RET / Call into basic blocks ("nodes"); the executor takes the branch from
the status the VM left (RLO; BR/OV/OS jump conditions are a Python-VM extension - JMP_STW does not exist in the VPLC).  Pseudo statements: Open(db) = bind DB n to @PB.5 (host), Call(...) = explicit call descriptor
(Zymatik's own CALL IR carries the parameter wiring only as a sidecar, so the glue states it explicitly).

Address specs for Call copies: ('L', off) ('I'|'Q'|'M', off) ('DB', db, off) ('DI', off).
"""
import copy, json, os, sys
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM)
from zymatik.mc7plus import ir
from zymatik.mc7plus.ir import Condition
from zymatik.mc7plus.asm import assemble_ir

COND = {Condition.UNDEF: 'always', Condition.RLO: 'rlo', Condition.NOT_RLO: 'nrlo', Condition.BR: 'br',
        Condition.NOT_BR: 'nbr', Condition.OV: 'ov', Condition.NOT_OV: 'nov', Condition.OS: 'os', Condition.NOT_OS: 'nos'}
NEG = {'rlo': 'nrlo', 'nrlo': 'rlo', 'br': 'nbr', 'nbr': 'br', 'ov': 'nov', 'nov': 'ov', 'os': 'nos', 'nos': 'os'}


class Open:
    """Host-level: binds data block `db` to pointer slot @PB.5 for the following code (operands `[@PB.5 + bitoff]`).  The VPLC has no DB register / OPN DB."""
    def __init__(self, db): self.db = db


class Call:
    def __init__(self, block, di=-1, en='always', copy_in=(), copy_out=()):
        self.block, self.di, self.en, self.copy_in, self.copy_out = block, di, en, list(copy_in), list(copy_out)


def addr(a):
    t = a[0]
    if t == 'DB': return {'a': 'DB', 'db': a[1], 'off': a[2]}
    return {'a': t, 'off': a[1]}


def jump_cond(st):
    n = ir.op_name(st.op)
    if n == 'JMP':
        if st.cond:
            return 'nrlo' if st.negated else 'rlo'
        c = COND.get(st.statement_condition)
        if c is None: raise NotImplementedError('JMP condition %r' % st.statement_condition)
        return NEG[c] if (st.negated and c in NEG) else c
    if n == 'JMP_STW':
        c = COND.get(st.statement_condition)
        if c is None: raise NotImplementedError('JMP_STW condition %r' % st.statement_condition)
        return NEG[c] if (st.negated and c in NEG) else c
    raise NotImplementedError(n)


def split(items):
    """-> list of nodes {'stmts','db','term'} ; jump targets are label names resolved by the caller."""
    nodes = []; labels = {}; cur = {'stmts': [], 'db': -1, 'term': None}

    def close(term):
        nonlocal cur
        cur['term'] = term; nodes.append(cur); cur = {'stmts': [], 'db': -1, 'term': None}
    for it in items:
        if isinstance(it, Open):
            if cur['stmts']: close({'k': 'next'})
            cur['db'] = it.db
        elif isinstance(it, Call):
            close({'k': 'call', 'block': it.block, 'di': it.di, 'en': it.en,
                   'copy_in': [{'src': addr(s), 'dst': addr(d), 'n': n} for s, d, n in it.copy_in],
                   'copy_out': [{'src': addr(s), 'dst': addr(d), 'n': n} for s, d, n in it.copy_out]})
        else:
            n = ir.op_name(it.op)
            if n == 'LABEL':
                if cur['stmts'] or cur['db'] >= 0: close({'k': 'next'})
                labels[it.operands[0].name] = len(nodes)
            elif n in ('JMP', 'JMP_STW'):
                close({'k': 'jmp', 'cond': jump_cond(it), 'label': it.operands[-1].name})
            elif n in ('RET', 'RET_RLO'):
                close({'k': 'ret'})
            elif n.startswith('JMP') or n == 'JL':
                raise NotImplementedError('control-flow op ' + n)
            elif n == 'NOP':
                continue
            else:
                cur['stmts'].append(it)
    if cur['stmts'] or cur['db'] >= 0 or any(v == len(nodes) for v in labels.values()):
        close({'k': 'ret'})
    return nodes, labels


class Package:
    def __init__(self, name, main='OB1', main_di=0, cycle_us=1000, dsig=0):
        self.d = {'name': name, 'main': main, 'main_di': main_di, 'cycle_us': cycle_us, 'dsig': dsig, 'blocks': []}

    def add_block(self, name, items, frame=0x100, template=None):
        """items: IR statements / Open / Call.  template: an IR block (for assemble_ir metadata), required if any IR."""
        nodes, labels = split(list(items))
        out = []
        for nd in nodes:
            e = {'term': dict(nd['term'])}
            if nd['db'] >= 0: e['db'] = nd['db']
            if nd['stmts']:
                nb = copy.deepcopy(template) if template is not None else _empty_block()
                nb.statements = list(nd['stmts']); nb.frame_size = frame
                a = assemble_ir(nb)
                e['code'] = bytes(a.code).hex(); e['const'] = bytes(a.constants).hex()
            t = e['term']
            if t['k'] == 'jmp': t['to'] = labels[t.pop('label')]
            out.append(e)
        self.d['blocks'].append({'name': name, 'frame': frame, 'nodes': out})
        return self

    def save(self, path):
        with open(path, 'w') as f: json.dump(self.d, f)
        return path


def _empty_block():
    from zymatik.mc7plus.ir import BlockIR
    return BlockIR(name="pkg", kind="FC")
