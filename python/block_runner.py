# -*- coding: ascii -*-
"""Glue between the Zymatik toolchain (IR / assembler), the Zig VM and the z7 image.

A compiled PLC block is a list of IR statements.  The DLL-faithful VM executes *straight-line* code only (its compile
step does not link conditional jumps), so the glue splits the block into basic blocks at JMP/LABEL, runs each one on
mc7vm and takes the branch in Python from the RLO the VM returns - exactly what the x86 harness does.

    runner = BlockRunner(lib, plc, nb, frame_size, bindings)
    runner.scan(img)          # copy z7 -> %L (inputs), run, copy %L -> z7 (outputs)

`bindings` = [(frame_offset, size, direction, area, db, byte_offset)], direction 'in' | 'out' | 'inout'.
The %L frame persists between scans (it is the block's instance data = PLC statics).
"""
import copy, sys, os
ZYM = os.path.abspath(os.environ.get('ZYM_ROOT') or os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'third_party', 'zymatik'))
sys.path.insert(0, ZYM)
from zymatik.mc7plus import ir
from zymatik.mc7plus.ir import Condition
from zymatik.mc7plus.asm import assemble_ir


def basic_blocks(stmts):
    """-> (blocks, labels): blocks = list of {'stmts': [...], 'jmp': None | (cond, label)}; labels: name -> block index."""
    blocks = [{'stmts': [], 'jmp': None}]; labels = {}
    for st in stmts:
        n = ir.op_name(st.op)
        if n == 'LABEL':
            if blocks[-1]['stmts'] or blocks[-1]['jmp']: blocks.append({'stmts': [], 'jmp': None})
            labels[st.operands[0].name] = len(blocks) - 1
        elif n == 'JMP':
            if st.cond: c = ('NOT_RLO' if st.negated else 'RLO')
            elif st.statement_condition == Condition.UNDEF: c = 'ALWAYS'
            elif st.statement_condition == Condition.RLO: c = 'RLO'
            elif st.statement_condition == Condition.NOT_RLO: c = 'NOT_RLO'
            else: raise NotImplementedError('jump condition %d needs the status word (BR/OV/OS), not exported by the VM yet' % st.statement_condition)
            blocks[-1]['jmp'] = (c, st.operands[0].name); blocks.append({'stmts': [], 'jmp': None})
        elif n in ('RET', 'RET_RLO'):
            blocks[-1]['jmp'] = ('RET', None); blocks.append({'stmts': [], 'jmp': None})
        elif n.startswith('JMP') or n == 'JL':
            raise NotImplementedError('control-flow op ' + n)
        else:
            blocks[-1]['stmts'].append(st)
    return blocks, labels


class BlockRunner:
    def __init__(self, lib, plc, nb, frame_size, bindings, backend='x64'):
        self.lib, self.plc, self.bindings = lib, plc, bindings
        self.frame = bytearray(frame_size)               # %L: persistent instance / temp data
        self.blocks, self.labels = basic_blocks([s for s in nb.statements])
        self.mods = []
        for b in self.blocks:
            if b['stmts']:
                nb2 = copy.deepcopy(nb); nb2.statements = list(b['stmts']); a = assemble_ir(nb2)
                b['mod'] = lib.module(bytes(a.code), bytes(a.constants), backend)
            else:
                b['mod'] = None
        self.steps = 0

    def scan(self, img, max_blocks=100000):
        for off, size, d, area, db, boff in self.bindings:
            if d in ('in', 'inout'): self.frame[off:off + size] = img.read(area, boff, size, db)
        rlo = False; i = 0; hops = 0
        while i < len(self.blocks):
            b = self.blocks[i]
            if b['mod'] is not None:
                r = self.plc.run(b['mod'], img, self.frame, rlo); rlo = r.rlo; self.steps += r.steps
                if r.fault: raise RuntimeError('VM fault in basic block %d' % i)
            j = b['jmp']; i += 1
            if j:
                c, lbl = j
                if c == 'RET': break
                if c == 'ALWAYS' or (c == 'RLO' and rlo) or (c == 'NOT_RLO' and not rlo):
                    i = self.labels[lbl]
            hops += 1
            if hops > max_blocks: raise RuntimeError('block hop limit')
        for off, size, d, area, db, boff in self.bindings:
            if d in ('out', 'inout'): img.write(area, boff, bytes(self.frame[off:off + size]), db)
        return rlo
