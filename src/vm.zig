//! MC7+ record-stream interpreter ("threaded" backend) -- same record stream and same template-id table
//! as the vPLC DLL.  Handlers are keyed by template id; they are generated at comptime from the
//! operator/type/condition rows of the DLL's own metadata (src/gen/tmpl.zig).
const std = @import("std");
const dec = @import("decode.zig");
const enc = @import("gen/enc.zig");
const tmpl = @import("gen/tmpl.zig");
const compile = @import("compile.zig");
const mem_mod = @import("mem.zig");

pub const Memory = mem_mod.Memory;

pub const Fault = error{ Abort, Unimplemented, BadOperand, OutOfRange, StepLimit };

pub const Result = struct {
    rlo: bool,
    fault: ?Fault = null,
    /// true when a template handler is missing (execution stopped there)
    steps: u64 = 0,
    /// the block was ended by a reported program error (pointer window overrun, unbound slot, ...: DLL err 9516 class); an orderly
    /// return for the caller, but the CPU logs it (cpu.zig)
    aborted: bool = false,
};

/// Operand reference decoded from an operand blob.
pub const Ref = struct {
    kind: enum { bit, mem, imm } = .mem,
    area: u16 = 0, // see Memory.area
    /// dynamic pointer-slot offset (blob desc 0x6x / 0x8x): where the BIG-ENDIAN bit index lives (area, byte offset); dyn_area 0 = static
    dyn_area: u16 = 0,
    dyn_off: u32 = 0,
    off: u32 = 0, // byte offset (mem) or bit address (bit)
    size: u8 = 0, // bytes
    imm: u64 = 0,
    /// blob header bits 24..30 (e.g. condition class of string compares, bit 4 = NEGATED of JMP_BOOL / JMP_CMP_IN)
    aux: u8 = 0,
};

pub const Ctx = struct {
    mem: *Memory,
    rlo: bool = false,
    /// error / status word bits touched by handlers
    err: u32 = 0,
    fault: ?Fault = null,
    /// scratch for the loop-guard (backward jump) template
    loops: u32 = 0,
    blob: []const u32 = &.{},
    /// first descriptor dword of the current operand blob (CONVERT keeps its dest/src type codes in the unused bytes)
    xdesc: u32 = 0,
    /// statement flag {ENO}: after the op RLO := 'no overflow' (verified on the DLL for ADD/SUB/MUL Int and MOVE; floats unverified -> always ok)
    eno: bool = false,
    eno_ok: bool = true,
    /// remaining step budget (native backend)
    budget: u64 = std.math.maxInt(u64),
    /// PYTHON-VM EXTENSION (NOT the VPLC): status-word bits BR / OV / OS.  The VPLC has no status word: LD_STW/A_STW/GET_STW/SET_STW/
    /// JMP_STW have no templates in the DLL (nor in the ARM firmware's tables) and its math errors abort the block with an error kind
    /// instead of setting flags.  These bits exist only so packages built by the Python toolchain keep their BR/OV/OS jumps working;
    /// they follow the Python VM / S7 semantics (OV+OS, BR=false on division by zero, OV+OS on float domain errors).  Nothing in the
    /// VPLC-faithful path reads them.  Carried across basic blocks by the program executor.
    br: bool = true,
    ov: bool = false,
    os: bool = false,
};

/// Block calls: CALL_INDEX (templates 1134..1137 by callee kind) prepares a call frame for callee (index, hash); the caller then fills @SC / @PC;
/// CALL_EXECUTE (106) runs the callee, RLO := the callee's returned RLO; CALL_FRAME_CLEAR (107) ends the sequence (RLO &= "a call was prepared").
/// EVIDENCE: the control flow follows the DLL handlers' disassembly (frame flags, RLO write-back); the callee lookup goes through the executive's block
/// table, which the oracle does not have -- a host-supplied `mem.CallHost` stands in for it.  Not oracle-verified at run time.
fn clearCallFrame(m: *mem_mod.Memory) void {
    @memset(m.native[mem_mod.sc_base..][0..mem_mod.sc_len], 0);
    for (256..384) |i| m.pslots[i] = .{};
}
fn callIndex(c: *Ctx, o: []const Ref, tid: u32) Fault!void {
    if (o.len < 3) return error.BadOperand;
    const m = c.mem;
    const idx: u32 = @intCast(((o[0].imm & 0xffff) -| 4) / 12);
    const hash: u32 = @truncate(o[1].imm);
    const h = m.call_host orelse return error.Abort;
    if (!h.resolve(h.ctx, idx, hash, tid)) return error.Abort; // unknown callee: the DLL raises error 0x253e
    clearCallFrame(m);
    m.call = .{ .pending = true, .index = idx, .hash = hash };
}
fn callExecute(c: *Ctx) Fault!void {
    const m = c.mem;
    if (!m.call.pending) return; // handler: no prepared call -> nothing to do
    const h = m.call_host orelse return error.Abort;
    c.rlo = try h.run(h.ctx, m, c.rlo, m.call.index);
}
fn callClear(c: *Ctx) Fault!void {
    const m = c.mem;
    c.rlo = c.rlo and m.call.pending;
    m.call = .{};
    clearCallFrame(m);
}

/// ADDOFF_GRANT dst src off size (template 1157, from the DLL handler): derive a pointer slot from another one.
/// Operands: dst / src slot structs (blob descriptor 0x5x, payload = ctx byte offset of the 52-byte slot struct), bit offset, byte size (BE).
/// src bound: off%8 != 0 -> block aborted (error 0x252d), dst unbound; off/8 + size > src size -> dst unbound; else dst := src window
/// [off/8, off/8+size) (flags, i.e. read-only, copied).  src unbound: dst unbound.
fn addoffGrant(c: *Ctx, o: []const Ref) Fault!void {
    if (o.len < 4) return error.BadOperand;
    const dst: usize = slotIdxCtx(o[0].off);
    const src: usize = slotIdxCtx(o[1].off);
    const off = try getInt(u32, c, o[2]);
    const size = try getInt(u32, c, o[3]);
    const s = c.mem.pslots[src];
    if (!s.bound) {
        c.mem.pslots[dst] = .{};
        return;
    }
    if (off & 7 != 0) {
        c.mem.pslots[dst] = .{};
        return error.Abort;
    }
    const first: usize = off / 8;
    if (first + @as(usize, size) > s.data.len) {
        c.mem.pslots[dst] = .{};
        return;
    }
    c.mem.pslots[dst] = .{ .data = s.data[first..][0..size], .bound = true, .ro = s.ro };
}

pub const Handler = *const fn (*Ctx, []const Ref) Fault!void;

// ---------------------------------------------------------------- operand access

fn sizeOf(code: u8) u8 {
    return code;
}

fn slotIdxWord(w: u32) u16 {
    const n: u16 = @intCast(w & 0xff);
    return if ((w >> 24) & 0xF8 == 0xA8) 128 + n else n;
}
fn slotIdxCtx(off: u32) u16 {
    if (off >= 10038) return 256 + @as(u16, @intCast(@min((off - 10038) / 52, 127)));
    return if (off >= 3350) @intCast((off - 3350) / 52) else 128 + @as(u16, @intCast((off -| 456) / 52));
}
fn setPtr(r: *Ref, idx: u16, bitoff: u32, size: u8) void {
    r.area = 0x8000 + idx;
    r.size = size;
    if (size == 0) {
        r.kind = .bit;
        r.off = bitoff;
    } else {
        r.kind = .mem;
        r.off = bitoff >> 3;
    }
}

/// Dispatch a handler; resolves dynamic pointer-slot offsets (desc 0x6x/0x8x: BE bit index read from a slot) first.
pub inline fn invoke(h: Handler, c: *Ctx, refs: []const Ref) Fault!void {
    if (!c.eno) return invokeRaw(h, c, refs);
    c.eno_ok = true;
    try invokeRaw(h, c, refs);
    c.rlo = c.eno_ok;
}

inline fn invokeRaw(h: Handler, c: *Ctx, refs: []const Ref) Fault!void {
    var dyn = false;
    for (refs) |r| {
        if (r.dyn_area != 0) dyn = true;
    }
    if (!dyn) return h(c, refs) catch |e| return ptrFault(e, refs);
    var tmp: [16]Ref = undefined;
    @memcpy(tmp[0..refs.len], refs);
    for (tmp[0..refs.len]) |*r| {
        if (r.dyn_area == 0) continue;
        const a = c.mem.area(r.dyn_area) orelse return error.Abort;
        if (r.dyn_off + 4 > a.len) return error.Abort;
        const bit = std.mem.readInt(u32, a[r.dyn_off..][0..4], .big);
        if (bit > 0x7FFFFF) return error.Abort;
        r.off = if (r.kind == .bit) bit else bit >> 3;
        r.dyn_area = 0;
    }
    return h(c, tmp[0..refs.len]) catch |e| return ptrFault(e, refs);
}

/// A bad pointer-slot access (unbound slot, window overrun, write to a read-only slot) is a reported DLL error (slow path, err 9516 etc.):
/// the block is aborted (err_kind), it is not a machine fault.
fn ptrFault(e: Fault, refs: []const Ref) Fault {
    if (e == error.OutOfRange or e == error.BadOperand) {
        for (refs) |r| {
            if (r.area >= 0x8000 and r.area < 0x8180) return error.Abort;
        }
    }
    return e;
}

/// Templates whose blob starts with static operands (mode-3 idents) in front of the statement address [D: DLL compile]:
/// NADDR_GRANT 39, NADDR_GRANT_LEN 49, MOVE_NADDR_GRANT 54 (the length).  They reach the handler as leading immediate refs.
pub fn staticLead(id: u32) usize {
    return switch (id) {
        39, 49, 54 => 1,
        else => 0,
    };
}
/// parseBlob for a template record: static leading operands first (as immediates), then the operand list
pub fn parseRecord(blob: []const u32, lead: usize, id: u32, out: []Ref) usize {
    const sl = staticLead(id);
    for (0..@min(sl, out.len)) |k| out[k] = .{ .kind = .imm, .imm = blob[lead + k], .size = 4 };
    return sl + parseBlob(blob, lead + sl, out[sl..]);
}
/// Parse the operand list of a blob (skipping `lead` leading words).
pub fn parseBlob(blob: []const u32, lead: usize, out: []Ref) usize {
    const hdr = blob[lead + 1];
    // NADDR_DIRECT_GRANT private blob [size, 0, flags, 0x101, slot word, 0x8e000000 | bit offset] (see compile.zig): four immediates
    if (lead == 0 and hdr == 0 and out.len >= 4 and blob.len >= 6 and blob[3] == 0x101 and (blob[2] == 2 or blob[2] == 0x40000002) and blob[5] >> 24 == 0x8e) {
        for ([_]u32{ blob[0], blob[2], blob[4], blob[5] & 0xffffff }, 0..) |v, i| out[i] = .{ .kind = .imm, .imm = v };
        return 4;
    }
    const cnt: usize = hdr & 0xffff;
    const nd = @max(1, (cnt + 3) / 4);
    var pi: usize = lead + 2 + nd;
    // string operands (descriptor 9) are preceded by one zero pad word in the payload area
    const has_str = for (0..cnt) |k| {
        if (@as(u8, @truncate(blob[lead + 2 + k / 4] >> @intCast(8 * (k % 4)))) & 0x0f == 9) break true;
    } else false;
    if (has_str) pi += 1;
    var n: usize = 0;
    var i: usize = 0;
    while (i < cnt and n < out.len) : (i += 1) {
        const d: u8 = @truncate(blob[lead + 2 + i / 4] >> @intCast(8 * (i % 4)));
        const p = blob[pi];
        pi += 1;
        var r = Ref{};
        switch (d >> 4) {
            0x0 => {
                if (d == 0 and p >> 24 == 0x93) {
                    r.kind = .bit;
                    r.area = 0x7002;
                    r.off = 32 * (p & 0xffffff);
                } else if (d != 0 and p >> 24 == 0x93) {
                    r.kind = .mem;
                    r.area = 0x7002;
                    r.off = 4 * (p & 0xffffff);
                    r.size = d & 15;
                } else if (d == 0 and (p >> 24 == 0xa0 or p >> 24 == 0xb0 or p >> 24 == 0x94)) {
                    // bool slots: bit n of the native slot storage, 8 bytes below the first scalar slot (SL 0x78, SB 0x856, SC 0x2276;
                    // SB position verified against the DLL, SL/SC by analogy)
                    r.kind = .bit;
                    r.area = 0x7001;
                    const base: u32 = switch (p >> 24) {
                        0xa0 => 0x70,
                        0xb0 => 0x84e,
                        else => 0x226e,
                    };
                    r.off = base * 8 + (p & 0xffffff);
                } else if (d == 0 and p >> 24 == 0x92) {
                    r.kind = .bit;
                    r.area = 0x7002;
                    r.off = p & 0xffffff;
                } else if (d == 0) {
                    r.kind = .bit;
                    r.area = @truncate(p >> 24);
                    r.off = p & 0xffffff;
                } else {
                    // raw (array/pointer) form: payload is a bit address
                    r.kind = .mem;
                    r.area = @truncate(p >> 24);
                    r.off = (p & 0xffffff) >> 3;
                    r.size = d & 15;
                }
            },
            0x2 => {
                r.kind = .mem;
                r.area = @truncate(p >> 24);
                r.off = p & 0xffffff;
                r.size = d & 15;
            },
            0x5 => {
                // native slot (@SL/@SB): payload = ctx-relative byte offset into the slot storage (S7 big-endian data)
                r.kind = .mem;
                r.area = 0x7001;
                r.off = p;
                r.size = d & 15;
            },
            0x7, 0x9 => {
                // pointer-slot operand, static bit offset.  0x7: payload = slot word (class 0xA8/0xB8 | n), next = bit offset
                // 0x9: payload = ctx byte offset of the slot struct, next = bit offset
                const q = blob[pi];
                pi += 1;
                setPtr(&r, if (d >> 4 == 7) slotIdxWord(p) else slotIdxCtx(p), q, d & 15);
            },
            0x6, 0x8 => {
                // pointer-slot operand, dynamic bit offset (BE u32 read from a native/global slot at run time)
                const q = blob[pi];
                pi += 1;
                setPtr(&r, if (d >> 4 == 6) slotIdxWord(p) else slotIdxCtx(p), 0, d & 15);
                if (d >> 4 == 6) {
                    r.dyn_off = switch (q >> 24) {
                        0x93 => 4 * (q & 0xffffff),
                        0xa3 => 216 + 4 * (q & 0xffffff),
                        0xb3 => 2326 + 4 * (q & 0xffffff),
                        else => 0,
                    };
                    r.dyn_area = if (q >> 24 == 0x93) 0x7002 else 0x7001;
                } else {
                    r.dyn_off = q;
                    r.dyn_area = 0x7001;
                }
            },
            0x4 => {
                r.kind = .mem;
                r.area = 0x86;
                r.off = p;
                r.size = d & 15;
            },
            0xb => {
                r.kind = .imm;
                r.size = d & 15;
                if (r.size == 0) {
                    r.imm = if (p != 0) 1 else 0;
                } else if (r.size == 8) {
                    const lo = blob[pi];
                    pi += 1;
                    const b = std.mem.toBytes(p) ++ std.mem.toBytes(lo);
                    r.imm = std.mem.readInt(u64, &b, .big);
                } else {
                    const b = std.mem.toBytes(p);
                    r.imm = std.mem.readInt(u32, &b, .little);
                    // payload bytes are big-endian value bytes zero-padded to a dword
                    var v: u64 = 0;
                    for (0..r.size) |k| v = (v << 8) | b[k];
                    r.imm = v;
                }
            },
            else => {},
        }
        r.aux = @truncate((hdr >> 24) & 0x7f);
        out[n] = r;
        n += 1;
    }
    return n;
}

inline fn areaSlice(c: *Ctx, area: u16) ![]u8 {
    return c.mem.area(area) orelse (if (area == 0x08) error.Abort else error.BadOperand);
}

/// RET <operand>: the block returns with RLO := the operand's bit value (verified on the DLL: `RET %M0.0` returns M0.0; `RET TRUE` returns 1).
/// Address of stream word 0 as the DLL sees it (JMP_IN stores `code_base + 4*word` as the return address, JMP_OUT jumps back to it).
/// The DLL's value is a heap address; tests set it to the corpus' `first`.
pub var code_base: u32 = 0x42cd0648;
/// JMP_OUT (template 988) only follows addresses inside the executive's code window [0x42cd0648, 0x432d0648) (DLL sub_101eefe0); any other
/// address is fatal for the block.  The DLL oracle harness keeps block code on the heap (outside the window), so JMP_OUT always aborts there.
pub const code_window = [2]u32{ 0x42cd0648, 0x432d0648 };

fn jclassTaken(c: *const Ctx, cls: u8) bool {
    return cls == 0x0c or (cls == 0x0d and c.rlo) or (cls == 0x0e and !c.rlo);
}

/// JMP_IN{COND} (template 987): when taken, stores the return address (BE) into the local32 operand; true = jump to the label.
pub fn jinStep(c: *Ctx, cls: u8, refs: []const Ref, ret_word: u32) Fault!bool {
    if (!jclassTaken(c, cls)) return false;
    try setInt(u32, c, refs[0], code_base +% 4 *% ret_word);
    return true;
}

/// JMP_OUT{COND} (template 988): when taken, returns the word index the local32 operand points at (error.Abort for a wild address).
pub fn joutStep(c: *Ctx, cls: u8, refs: []const Ref, nwords: usize) Fault!?u32 {
    if (!jclassTaken(c, cls)) return null;
    const v = try getInt(u32, c, refs[0]);
    if (v < code_window[0] or v >= code_window[1]) return error.Abort;
    if (v < code_base or (v - code_base) % 4 != 0) return error.Abort;
    const w = (v - code_base) / 4;
    if (w >= nwords) return error.Abort;
    return w;
}

/// compare-and-jump record (class 0x12) step: run the handler (it reports "jump" in RLO), restore RLO; true = jump taken
pub fn jcmpStep(h: Handler, c: *Ctx, refs: []const Ref) Fault!bool {
    const saved = c.rlo;
    try invoke(h, c, refs);
    const taken = c.rlo;
    c.rlo = saved;
    return taken;
}

pub fn retOperand(c: *Ctx, refs: []const Ref) void {
    c.rlo = if (refs.len > 0) (getBit(c, refs[0]) catch false) else false;
}

inline fn flagOv(c: *Ctx) void {
    c.ov = true;
    c.os = true;
}
inline fn flagDiv0(c: *Ctx) void {
    c.ov = true;
    c.os = true;
    c.br = false;
}

/// big-endian unsigned read of a memory operand using the size from its blob descriptor (1/2/4/8 bytes)
fn getCountRef(c: *Ctx, r: Ref) Fault!u64 {
    if (r.kind == .imm) return r.imm;
    if (r.kind != .mem) return error.BadOperand;
    const a = try areaSlice(c, r.area);
    const n: usize = if (r.size == 0) 1 else r.size;
    if (n > 8 or r.off + n > a.len) return error.OutOfRange;
    var v: u64 = 0;
    for (a[r.off..][0..n]) |b| v = (v << 8) | b;
    return v;
}

fn setSized(c: *Ctx, r: Ref, v: u64) Fault!void {
    if (r.kind != .mem) return error.BadOperand;
    if (c.mem.isRo(r.area)) return error.BadOperand;
    const a = try areaSlice(c, r.area);
    const n: usize = if (r.size == 0) 1 else r.size;
    if (n > 8 or r.off + n > a.len) return error.OutOfRange;
    var i: usize = 0;
    while (i < n) : (i += 1) a[r.off + i] = @truncate(v >> @intCast(8 * (n - 1 - i)));
}

fn bitAt(r: Ref, i: u64) Ref {
    var q = r;
    q.off = r.off + @as(u32, @intCast(i));
    return q;
}

fn getBit(c: *Ctx, r: Ref) Fault!bool {
    switch (r.kind) {
        .imm => return r.imm != 0,
        .bit => {
            const a = try areaSlice(c, r.area);
            const byte = r.off >> 3;
            if (byte >= a.len) return error.OutOfRange;
            return (a[byte] >> @intCast(r.off & 7)) & 1 != 0;
        },
        .mem => return (try getInt(u8, c, r)) != 0,
    }
}

fn setBit(c: *Ctx, r: Ref, v: bool) Fault!void {
    if (r.kind == .mem and r.size == 1) return setInt(u8, c, r, @intFromBool(v)); // BBool (byte-backed bool) extension
    if (r.kind != .bit) return error.BadOperand;
    if (c.mem.isRo(r.area)) return error.BadOperand;
    const a = try areaSlice(c, r.area);
    const byte = r.off >> 3;
    if (byte >= a.len) return error.OutOfRange;
    const m: u8 = @as(u8, 1) << @intCast(r.off & 7);
    if (v) a[byte] |= m else a[byte] &= ~m;
}

fn getInt(comptime T: type, c: *Ctx, r: Ref) Fault!T {
    const U = @Int(.unsigned, @bitSizeOf(T));
    if (r.kind == .imm) return @bitCast(@as(U, @truncate(r.imm)));
    if (r.kind != .mem) return error.BadOperand;
    const a = try areaSlice(c, r.area);
    const n = @sizeOf(T);
    if (r.off + n > a.len) return error.OutOfRange;
    return @bitCast(std.mem.readInt(U, a[r.off..][0..n], .big));
}

fn setInt(comptime T: type, c: *Ctx, r: Ref, v: T) Fault!void {
    const U = @Int(.unsigned, @bitSizeOf(T));
    if (r.kind != .mem) return error.BadOperand;
    if (c.mem.isRo(r.area)) return error.BadOperand;
    const a = try areaSlice(c, r.area);
    const n = @sizeOf(T);
    if (r.off + n > a.len) return error.OutOfRange;
    std.mem.writeInt(U, a[r.off..][0..n], @bitCast(v), .big);
}

fn getF(comptime T: type, c: *Ctx, r: Ref) Fault!T {
    const U = @Int(.unsigned, @bitSizeOf(T));
    return daz(T, @as(T, @bitCast(try getInt(U, c, r))));
}

/// raw float read: NO denormals-are-zero (the DLL's ADD/SUB templates keep denormal inputs; MUL/DIV/compare etc. use getF)
fn getFraw(comptime T: type, c: *Ctx, r: Ref) Fault!T {
    const U = @Int(.unsigned, @bitSizeOf(T));
    return @as(T, @bitCast(try getInt(U, c, r)));
}

fn setF(comptime T: type, c: *Ctx, r: Ref, v: T) Fault!void {
    const U = @Int(.unsigned, @bitSizeOf(T));
    try setInt(U, c, r, @bitCast(v));
}

// ---------------------------------------------------------------- type mapping

fn Ty(comptime code: u8) ?type {
    return switch (code) {
        1 => bool,
        2 => u8,
        3 => u16,
        4 => u32,
        5 => u64,
        6 => u8,
        7 => u16,
        8 => u32,
        9 => u64,
        10 => i8,
        11 => i16,
        12 => i32,
        13 => i64,
        14 => f32,
        15 => f64,
        38 => i8,
        39 => u8,
        40 => i16,
        41 => u16,
        42 => i32,
        43 => u32,
        else => null,
    };
}

// ---------------------------------------------------------------- handlers

const Op = enum { call_index, call_exec, call_clear, addoff, ld_ok, jmp_bool, jmp_rng, str_copy, cmp_str, fill_bool_blk, move_bool_blk, ffbs, ld, ldn, a, an, o, on, x, xn, st, stn, set, clr, s, r, ld_cmp, a_cmp, o_cmp, x_cmp, move, add, sub, mul, div, mod, neg, abs, min, max, and_, or_, xor_, convert, bit_ld, bit_set, bit_st, bit_get, swap, a_st, st_ld, a_st_ld, move_f, slq, srq, sl, sr, rl, rr, fp, fn_, edge_p, edge_n, st_fp, st_fn, in_, sel, limit, block, math1, rnd, pow_r, zero_dest, rlq, rrq, st_blk, stn_blk, noop, stack_entry, ofi, get_slice, set_slice, crc, fop, cu_iec, cd_iec, s_iec, r_iec, cv, pv, none };

const Var = struct { comb: u8 = 0, neg: bool = false };

fn variant(name: []const u8) Var {
    var v = Var{};
    var rest = name;
    if (std.mem.startsWith(u8, rest, "LDN_")) { v.neg = true; v.comb = 0; }
    else if (std.mem.startsWith(u8, rest, "LD_")) v.comb = 0
    else if (std.mem.startsWith(u8, rest, "AN_")) { v.neg = true; v.comb = 1; }
    else if (std.mem.startsWith(u8, rest, "A_")) v.comb = 1
    else if (std.mem.startsWith(u8, rest, "ON_")) { v.neg = true; v.comb = 2; }
    else if (std.mem.startsWith(u8, rest, "O_")) v.comb = 2
    else if (std.mem.startsWith(u8, rest, "XN_")) { v.neg = true; v.comb = 3; }
    else if (std.mem.startsWith(u8, rest, "X_")) v.comb = 3;
    _ = &rest;
    return v;
}

fn combine(c: *Ctx, comb: u8, neg: bool, h0: bool) void {
    const h = if (neg) !h0 else h0;
    switch (comb) {
        0 => c.rlo = h,
        1 => c.rlo = c.rlo and h,
        2 => c.rlo = c.rlo or h,
        else => c.rlo = c.rlo != h,
    }
}

fn classify(name: []const u8) Op {
    const m = std.mem.eql;
    if (m(u8, name, "LD_OK")) return .ld_ok;
    if (m(u8, name, "ADDOFF_GRANT")) return .addoff;
    if (m(u8, name, "CALL_INDEX")) return .call_index;
    if (m(u8, name, "CALL_EXECUTE")) return .call_exec;
    if (m(u8, name, "CALL_FRAME_CLEAR")) return .call_clear;
    if (m(u8, name, "JMP_BOOL")) return .jmp_bool;
    if (m(u8, name, "JMP_CMP_IN")) return .jmp_rng;
    if (m(u8, name, "STR_COPY")) return .str_copy;
    if (m(u8, name, "LD_CMP_STR") or m(u8, name, "A_CMP_STR") or m(u8, name, "O_CMP_STR") or m(u8, name, "X_CMP_STR")) return .cmp_str;
    if (m(u8, name, "FILL_BOOL_BLOCK")) return .fill_bool_blk;
    if (m(u8, name, "MOVE_BOOL_BLOCK")) return .move_bool_blk;
    if (m(u8, name, "FIND_FIRST_BIT_SET")) return .ffbs;
    if (m(u8, name, "LD_BOOL")) return .ld;
    if (m(u8, name, "LDN_BOOL")) return .ldn;
    if (m(u8, name, "A_BOOL")) return .a;
    if (m(u8, name, "AN_BOOL")) return .an;
    if (m(u8, name, "O_BOOL")) return .o;
    if (m(u8, name, "ON_BOOL")) return .on;
    if (m(u8, name, "X_BOOL")) return .x;
    if (m(u8, name, "XN_BOOL")) return .xn;
    if (m(u8, name, "ST")) return .st;
    if (m(u8, name, "STN")) return .stn;
    if (m(u8, name, "SET")) return .set;
    if (m(u8, name, "CLR")) return .clr;
    if (m(u8, name, "S_BOOL")) return .s;
    if (m(u8, name, "R_BOOL")) return .r;
    if (m(u8, name, "LD_CMP") or m(u8, name, "JMP_CMP")) return .ld_cmp;
    if (m(u8, name, "POW_R")) return .pow_r;
    inline for (.{ "ROUND", "CEIL", "FLOOR", "TRUNC" }) |mn| {
        if (m(u8, name, mn)) return .rnd;
    }
    inline for (.{ "SQRT", "SQR", "LOGN", "EXP", "SIN", "COS", "TAN", "ASIN", "ACOS", "ATAN", "FRAC" }) |mn| {
        if (m(u8, name, mn)) return .math1;
    }
    if (m(u8, name, "A_CMP")) return .a_cmp;
    if (m(u8, name, "O_CMP")) return .o_cmp;
    if (m(u8, name, "X_CMP")) return .x_cmp;
    if (m(u8, name, "MOVE")) return .move;
    if (m(u8, name, "ADD")) return .add;
    if (m(u8, name, "SUB")) return .sub;
    if (m(u8, name, "MUL")) return .mul;
    if (m(u8, name, "DIV")) return .div;
    if (m(u8, name, "MOD")) return .mod;
    if (m(u8, name, "NEG")) return .neg;
    if (m(u8, name, "ABS")) return .abs;
    if (m(u8, name, "MIN")) return .min;
    if (m(u8, name, "MAX")) return .max;
    if (m(u8, name, "AND")) return .and_;
    if (m(u8, name, "OR")) return .or_;
    if (m(u8, name, "XOR")) return .xor_;
    if (m(u8, name, "CONVERT")) return .convert;
    if (m(u8, name, "LD_BIT")) return .bit_ld;
    if (m(u8, name, "SET_BIT")) return .bit_set;
    if (m(u8, name, "ST_BIT")) return .bit_st;
    if (m(u8, name, "BIT")) return .bit_get;
    if (m(u8, name, "SWAP")) return .swap;
    if (m(u8, name, "A_ST")) return .a_st;
    if (m(u8, name, "ST_LD")) return .st_ld;
    if (m(u8, name, "A_ST_LD")) return .a_st_ld;
    if (m(u8, name, "MOVE_F")) return .move_f;
    if (m(u8, name, "SLQ")) return .slq;
    if (m(u8, name, "RLQ")) return .rlq;
    if (m(u8, name, "RRQ")) return .rrq;
    if (m(u8, name, "ST_BLOCK")) return .st_blk;
    if (m(u8, name, "STN_BLOCK")) return .stn_blk;
    if (m(u8, name, "F_GET_DSIG") or m(u8, name, "F_SET_DSIG")) return .fop;
    if (m(u8, name, "GET_ERRORID") or m(u8, name, "GET_STACK_DEPTH") or m(u8, name, "STATION")) return .noop;
    if (m(u8, name, "GET_STACK_ENTRY")) return .stack_entry;
    if (std.mem.startsWith(u8, name, "OFFSET_FOR_INDEX")) return .ofi;
    if (m(u8, name, "GET_SLICE")) return .get_slice;
    if (m(u8, name, "SET_SLICE")) return .set_slice;
    if (m(u8, name, "F_CMP") or m(u8, name, "F_MUL") or m(u8, name, "F_SR") or m(u8, name, "F_TRMOVE_BLOCK")) return .fop;
    if (m(u8, name, "CRC16") or m(u8, name, "CRC24") or m(u8, name, "CRC32")) return .crc;
    if (m(u8, name, "CU_IEC")) return .cu_iec;
    if (m(u8, name, "CD_IEC")) return .cd_iec;
    if (m(u8, name, "S_IEC")) return .s_iec;
    if (m(u8, name, "R_IEC")) return .r_iec;
    if (m(u8, name, "CV")) return .cv;
    if (m(u8, name, "PV")) return .pv;
    if (m(u8, name, "SRQ")) return .srq;
    if (m(u8, name, "SL")) return .sl;
    if (m(u8, name, "SR")) return .sr;
    if (m(u8, name, "RL")) return .rl;
    if (m(u8, name, "RR")) return .rr;
    if (m(u8, name, "FP")) return .fp;
    if (m(u8, name, "FN")) return .fn_;
    if (std.mem.endsWith(u8, name, "_FP") and name.len > 3 and !m(u8, name, "ST_FP")) return .edge_p;
    if (std.mem.endsWith(u8, name, "_FN") and name.len > 3 and !m(u8, name, "ST_FN")) return .edge_n;
    if (m(u8, name, "ST_FP")) return .st_fp;
    if (m(u8, name, "ST_FN")) return .st_fn;
    if (std.mem.endsWith(u8, name, "_IN") and name.len > 3) return .in_;
    if (std.mem.endsWith(u8, name, "_BLOCK") and !m(u8, name, "ST_BLOCK") and !m(u8, name, "STN_BLOCK")) return .block;
    if (m(u8, name, "SEL")) return .sel;
    if (m(u8, name, "LIMIT")) return .limit;
    return .none;
}

fn getAnyUnsigned(c: *Ctx, r: Ref) Fault!u64 {
    return switch (r.size) {
        1 => try getInt(u8, c, r),
        2 => try getInt(u16, c, r),
        4 => try getInt(u32, c, r),
        8 => try getInt(u64, c, r),
        else => error.BadOperand,
    };
}

const CT = enum { i8_, u8_, i16, u16, i32, u32, i64, u64, f32_, f64_ };

fn convType(code: u8) ?CT {
    return switch (code) {
        1 => .i16,
        2 => .i32,
        3 => .u8_,
        4 => .u16,
        5 => .u32,
        0 => .i8_,
        7 => .i64,
        8 => .f32_,
        9 => .f64_,
        else => null,
    };
}

fn runConvert(c: *Ctx, o: []const Ref) Fault!void {
    const dt = convType(@truncate(c.xdesc >> 16)) orelse return error.Unimplemented;
    const st = convType(@truncate(c.xdesc >> 24)) orelse return error.Unimplemented;
    var iv: i128 = 0;
    var fv: f64 = 0;
    var src_f = false;
    switch (st) {
        .i8_ => iv = try getInt(i8, c, o[1]),
        .u8_ => iv = try getInt(u8, c, o[1]),
        .i16 => iv = try getInt(i16, c, o[1]),
        .u16 => iv = try getInt(u16, c, o[1]),
        .i32 => iv = try getInt(i32, c, o[1]),
        .u32 => iv = try getInt(u32, c, o[1]),
        .i64 => iv = try getInt(i64, c, o[1]),
        .u64 => iv = try getInt(u64, c, o[1]),
        .f32_ => {
            fv = try getFraw(f32, c, o[1]);
            src_f = true;
        },
        .f64_ => {
            fv = try getFraw(f64, c, o[1]);
            src_f = true;
        },
    }
    if (dt == .f32_ or dt == .f64_) {
        const f: f64 = if (src_f) fv else @floatFromInt(iv);
        if (dt == .f32_) try setF(f32, c, o[0], canon(f32, @floatCast(f))) else try setF(f64, c, o[0], canon(f64, f));
        return;
    }
    var ok = true;
    if (src_f) {
        if (std.math.isNan(fv) or std.math.isInf(fv)) {
            ok = false;
        } else {
            const r = @round(fv);
            const rr = if (@abs(fv - @trunc(fv)) == 0.5) 2.0 * @round(fv / 2.0) else r;
            if (@abs(rr) > 1.0e30) ok = false else iv = @intFromFloat(rr);
        }
    }
    inline for (.{ .{ CT.i8_, i8 }, .{ CT.u8_, u8 }, .{ CT.i16, i16 }, .{ CT.u16, u16 }, .{ CT.i32, i32 }, .{ CT.u32, u32 }, .{ CT.i64, i64 }, .{ CT.u64, u64 } }) |pair| {
        if (dt == pair[0]) {
            const T = pair[1];
            const v: T = if (src_f) (if (ok and iv >= std.math.minInt(T) and iv <= std.math.maxInt(T)) @intCast(iv) else 0) else @as(T, @bitCast(@as(@Int(.unsigned, @bitSizeOf(T)), @truncate(@as(u128, @bitCast(iv))))));
            try setInt(T, c, o[0], v);
        }
    }
}

fn sliceOp(comptime U: type, comptime set: bool, c: *Ctx, o: []const Ref) Fault!void {
    const bits = @bitSizeOf(U);
    const sb: u7 = @intCast(@as(u32, o[1].size) * 8);
    const sones: u64 = if (sb >= 64) ~@as(u64, 0) else (@as(u64, 1) << @intCast(sb)) - 1;
    const src: u64 = (try getAnyUnsigned(c, o[1])) & sones;
    const a = try getAnyUnsigned(c, o[2]);
    const b = try getAnyUnsigned(c, o[3]);
    const dones: u64 = if (bits >= 64) ~@as(u64, 0) else (@as(u64, 1) << bits) - 1;
    const mask: u64 = if (b >= sb) sones else if (b == 0) 0 else (@as(u64, 1) << @intCast(b)) - 1;
    if (!set) {
        const r: u64 = if (a >= bits) 0 else ((src >> @intCast(a)) & mask) & dones;
        try setInt(U, c, o[0], @truncate(r));
    } else {
        if (a >= bits or b == 0) return;
        const m: u64 = (mask << @intCast(a)) & dones;
        const d: u64 = try getInt(U, c, o[0]);
        try setInt(U, c, o[0], @truncate((d & ~m) | (((src & mask) << @intCast(a)) & m)));
    }
}

/// CRC over `ln` bytes of an array (array base = o[1], element index `start`); table-driven MSB first, no reflection,
/// running value starts from the current dest. Polynomials 0x4EAB / 0x5D6DCB / 0xF4ACFB13 are the ones the DLL's table
/// generator (sub_102613F0, run at load) uses; the worker is sub_10260F80.
fn crcOp(comptime width: u8, c: *Ctx, o: []const Ref) Fault!void {
    const poly: u32 = switch (width) {
        16 => 0x4EAB, // polynomials from the DLL's table generator sub_102613F0
        24 => 0x5D6DCB,
        else => 0xF4ACFB13,
    };
    const sgn = struct {
        fn v(r: Ref, u: u64) i64 {
            return switch (r.size) {
                1 => @as(i8, @bitCast(@as(u8, @truncate(u)))),
                2 => @as(i16, @bitCast(@as(u16, @truncate(u)))),
                4 => @as(i32, @bitCast(@as(u32, @truncate(u)))),
                else => @bitCast(u),
            };
        }
    }.v;
    // sub_10260F80: the start operand is read UNSIGNED for 1/2-byte types (SInt/Int start -128 means 128), the length signed
    const pos: i64 = if (o[2].size <= 2) @intCast(try getAnyUnsigned(c, o[2]) & (if (o[2].size == 1) @as(u64, 0xff) else 0xffff)) else sgn(o[2], try getAnyUnsigned(c, o[2]));
    const ln: i64 = sgn(o[3], try getAnyUnsigned(c, o[3]));
    if (ln == 0) return;
    const a = try areaSlice(c, o[1].area);
    const cnt: u64 = if (ln == std.math.minInt(i64)) std.math.maxInt(u64) else @abs(ln);
    const first: i64 = if (ln > 0) pos else pos +| ln +| 1;
    if (first < 0) return;
    const base: u64 = @as(u64, o[1].off) +| @as(u64, @intCast(first));
    if (base +| cnt > a.len) return;
    const mask: u32 = @truncate((@as(u64, 1) << width) - 1);
    var reg: u32 = @truncate(try getAnyUnsigned(c, o[0]));
    reg &= mask;
    var k: u64 = 0;
    while (k < cnt) : (k += 1) {
        const idx: usize = @intCast(base + (if (ln > 0) k else cnt - 1 - k));
        const byte: u32 = a[idx];
        reg ^= byte << (width - 8);
        var j: u8 = 0;
        while (j < 8) : (j += 1) {
            reg = if (reg & (@as(u32, 1) << (width - 1)) != 0) (reg << 1) ^ poly else reg << 1;
            reg &= mask;
        }
    }
    switch (o[0].size) {
        2 => try setInt(u16, c, o[0], @truncate(reg)),
        else => try setInt(u32, c, o[0], reg),
    }
}


// ---- fail-safe (F-) signature operators (F_CMP, F_MUL, F_SR, F_TRMOVE_BLOCK): arithmetic recovered from the DLL's
// templates 0x448/0x449 (F_MUL), 0x44A.. (F_CMP), 0x460/0x461 (F_SR), 0x456 (F_TRMOVE_BLOCK).  Every constant read from
// the execution context (Ctx.f_ctx) is zero in the reference environment.

/// F_SET_DSIG (template 0x426): stores the 64-bit data signature and derives the per-context constants used by the
/// other F_ operators, byte-for-byte as the DLL does at execution-context offsets 0x46..0x69 (little endian).
pub fn fSetDsig(m: *Memory, s: u64) void {
    const w = std.mem.writeInt;
    const lo: u32 = @truncate(s);
    const inv: u64 = s ^ 0xffffffffffffff00;
    w(u64, m.f_ctx[0x46..][0..8], s, .little);
    w(u32, m.f_ctx[0x5e..][0..4], lo, .little);
    w(u64, m.f_ctx[0x4e..][0..8], inv, .little);
    w(u64, m.f_ctx[0x56..][0..8], s +% inv +% 0x100, .little);
    w(u32, m.f_ctx[0x62..][0..4], lo ^ 0xffffff00, .little);
    w(u32, m.f_ctx[0x66..][0..4], (lo ^ 0xffffff00) +% lo +% 0x100, .little);
}
fn fctx32(c: *Ctx, off: usize) u32 {
    return std.mem.readInt(u32, c.mem.f_ctx[off..][0..4], .little);
}
fn fctx64(c: *Ctx, off: usize) u64 {
    return std.mem.readInt(u64, c.mem.f_ctx[off..][0..8], .little);
}
fn pw(comptime T: type, c: *Ctx, r: Ref, k: u32) Fault!T {
    var q = r;
    q.off += k * @sizeOf(T);
    q.size = @sizeOf(T);
    return getInt(T, c, q);
}
fn fOp(comptime name: []const u8, c: *Ctx, o: []const Ref) Fault!void {
    if (comptime std.mem.eql(u8, name, "F_SET_DSIG") or std.mem.eql(u8, name, "F_GET_DSIG")) {
        // the templates always move 8 bytes (big endian) whatever the operand's declared type
        const a = try areaSlice(c, o[0].area);
        if (@as(u64, o[0].off) + 8 > a.len) return error.OutOfRange;
        const p = a[o[0].off..][0..8];
        if (comptime std.mem.eql(u8, name, "F_SET_DSIG")) {
            fSetDsig(c.mem, std.mem.readInt(u64, p, .big));
        } else {
            std.mem.writeInt(u64, p, std.mem.readInt(u64, c.mem.f_ctx[0x46..][0..8], .little), .big);
        }
        return;
    }
    const wide = o.len > 1 and o[1].size == 8; // F_CMP has a DInt result for both widths: the operand decides
    if (std.mem.eql(u8, name, "F_TRMOVE_BLOCK")) {
        if (wide or o.len < 5) return error.Unimplemented;
        const cnt: u32 = @truncate(try getAnyUnsigned(c, o[4]));
        const v: u32 = try getInt(u32, c, o[3]);
        const k = fctx32(c, 0x5e);
        var i: u32 = 0;
        // bounds: the three arrays must lie inside their area (otherwise the template does nothing)
        const nb: u64 = @as(u64, cnt) * 4;
        inline for (.{ 0, 1, 2 }) |ai| {
            const a = try areaSlice(c, o[ai].area);
            if (@as(u64, o[ai].off) + nb > a.len) return;
        }
        while (i < cnt) : (i += 1) {
            const b = try pw(u32, c, o[2], i);
            const a = try pw(u32, c, o[1], i);
            const r = v +% 0x264 +% (a -% k) +% b;
            var d = o[0];
            d.off += i * 4;
            try setInt(u32, c, d, r);
        }
        return;
    }
    if (!wide) {
        const mulc: u32 = 0x10dfc0e3;
        if (std.mem.eql(u8, name, "F_MUL")) {
            const a = try getInt(u32, c, o[1]);
            const b = try getInt(u32, c, o[2]);
            const k = fctx32(c, 0x5e);
            const A = try pw(u32, c, o[3], 0);
            const B = try pw(u32, c, o[3], 1);
            const C = try pw(u32, c, o[3], 2);
            const D = try pw(u32, c, o[3], 3);
            const r = ((((A +% k) *% a +% (B +% k) *% b +% C) -% (D +% k) *% k) -% a *% b) *% mulc +% 0x146;
            return setInt(u32, c, o[0], r);
        }
        if (std.mem.eql(u8, name, "F_SR")) {
            const src = try getInt(u32, c, o[1]);
            const p0 = try pw(u32, c, o[2], 0);
            const p1 = try pw(u32, c, o[2], 1);
            const p2 = try pw(u32, c, o[2], 2);
            const p3 = try pw(u32, c, o[2], 3);
            const k5e = fctx32(c, 0x5e);
            const k62 = fctx32(c, 0x62);
            const w2s: u32 = (k5e +% k62) *% p1 +% p2 +% k62 +% src;
            const sh: u5 = @truncate(p0);
            const w4s: u32 = (((w2s *% (0 -% mulc)) & p1) *% 0x7b35) >> sh;
            const q: i32 = @divTrunc(@as(i32, @bitCast(w4s)), 0x7b35);
            const r = p3 +% 0x2a5 +% (((w2s >> sh) +% @as(u32, @bitCast(q *% 0x7b35))) -% w4s -% k62);
            return setInt(u32, c, o[0], r);
        }
        if (std.mem.eql(u8, name, "F_CMP")) {
            const a = try getInt(u32, c, o[1]);
            const b = try getInt(u32, c, o[2]);
            const K = fctx32(c, 0x66);
            const k62 = fctx32(c, 0x62);
            const P0 = try pw(u32, c, o[3], 0);
            var u8_: u32 = (P0 -% b) +% a +% K *% 2;
            const w7s: u32 = (u8_ -% (u8_ & 1) *% 0x7b34) >> 1;
            const w4s = try pw(u32, c, o[3], if (w7s < 0x40000000) 2 else 1);
            const p3 = try pw(u32, c, o[3], 3);
            u8_ = u8_ +% p3;
            u8_ = (u8_ -% (u8_ & 1) *% 0x7b34) >> 1;
            const w5s = try pw(u32, c, o[3], if (u8_ < 0x40000000) 5 else 4);
            const w6s = try pw(u32, c, o[3], 6);
            const m1: u32 = 0x10e0c0e3;
            const m2: u32 = @as(u32, 0) -% 0x10dfc0e3;
            const t = w6s +% ((K *% m1 +% w5s *% m2 +% u8_ *% m2) >> 16) +% ((K *% m1 +% w4s *% m2 +% w7s *% m2) >> 16);
            const r = (((t >> 1) -% (t & 1) *% 0x3d9a) -% k62) -% 0x352;
            return setInt(u32, c, o[0], r);
        }
        return error.Unimplemented;
    }
    // 64-bit variants
    const mulc: u64 = 0x091f737d10dfc0e3;
    if (std.mem.eql(u8, name, "F_MUL")) {
        const a = try getInt(u64, c, o[1]);
        const b = try getInt(u64, c, o[2]);
        const k = fctx64(c, 0x46);
        const A = try pw(u64, c, o[3], 0);
        const B = try pw(u64, c, o[3], 1);
        const C = try pw(u64, c, o[3], 2);
        const D = try pw(u64, c, o[3], 3);
        const r = (((C +% (B +% k) *% b) +% (A +% k) *% a) -% (D +% k) *% k -% a *% b) *% mulc +% 0x153;
        return setInt(u64, c, o[0], r);
    }
    if (std.mem.eql(u8, name, "F_SR")) {
        const src = try getInt(u64, c, o[1]);
        const p0 = try pw(u64, c, o[2], 0);
        const p1 = try pw(u64, c, o[2], 1);
        const p2 = try pw(u64, c, o[2], 2);
        const p3 = try pw(u64, c, o[2], 3);
        const k46 = fctx64(c, 0x46);
        const k4e = fctx64(c, 0x4e);
        const A: u64 = (k46 +% k4e) *% p1 +% p2 +% k4e +% src;
        const B: u64 = A *% (0 -% mulc);
        // the DLL's 64-bit logical shift helper (sub_107F5290): count taken from the low byte of p0, >= 64 gives 0
        const cl: u8 = @truncate(p0);
        const w4s: u64 = if (cl >= 64) 0 else (((B & p1) *% 0x7b35) >> @as(u6, @intCast(cl)));
        const y: u64 = if (cl >= 64) 0 else (A >> @as(u6, @intCast(cl)));
        const q: i64 = @divTrunc(@as(i64, @bitCast(w4s)), 0x7b35);
        const z: u64 = (y +% @as(u64, @bitCast(q *% 0x7b35))) -% w4s -% k4e;
        const r: u64 = z +% p3 +% 0x2bf;
        return setInt(u64, c, o[0], r);
    }
    if (std.mem.eql(u8, name, "F_CMP")) {
        const a = try getInt(u64, c, o[1]);
        const b = try getInt(u64, c, o[2]);
        const K = fctx64(c, 0x56);
        const Klo: u32 = @truncate(K);
        const P0 = try pw(u64, c, o[3], 0);
        const l4: u64 = a +% K *% 2 +% (P0 -% b);
        const s1: u64 = (l4 -% (l4 & 1) *% 0x7b34) >> 1;
        const Ps = try pw(u64, c, o[3], if (s1 < 0x4000000000000000) 2 else 1);
        const w1: u64 = ((Ps -% K) +% s1) *% (0 -% mulc);
        const t1: u32 = (@as(u32, @truncate(w1 >> 32)) +% (Klo << 16)) >> 16;
        const P3 = try pw(u64, c, o[3], 3);
        const s2: u64 = ((((P3 +% l4) & 1) *% (@as(u64, 0) -% 0x7b34)) +% P3 +% l4) >> 1;
        const Pt = try pw(u64, c, o[3], if (s2 < 0x4000000000000000) 5 else 4);
        const w2: u64 = (s2 +% (Pt -% K)) *% (0 -% mulc);
        const t2: u32 = (@as(u32, @truncate(w2 >> 32)) +% (Klo << 16)) >> 16;
        const P6 = try pw(u64, c, o[3], 6);
        const p6lo: u32 = @truncate(P6);
        const p6hi: u32 = @truncate(P6 >> 32);
        const v11 = p6lo +% t2;
        const c1: u32 = @intFromBool(v11 < p6lo);
        const v8_ = v11 +% t1;
        const c2: u32 = @intFromBool(v8_ < v11);
        const hi: u32 = p6hi +% c1 +% c2;
        const r: u32 = (((v8_ >> 1) | (hi << 31)) -% (v8_ & 1) *% 0x3d9a) -% fctx32(c, 0x4e) -% 0x345;
        return setInt(u32, c, o[0], r);
    }
    return error.Unimplemented;
}

/// IEC counter struct (byte 0 flags: CU 1, CD 2, R 4, LD 8, QU 0x10, QD 0x20; PV at +sz, CV at +2*sz)
fn iecOp(comptime T: type, comptime op: Op, c: *Ctx, o: []const Ref) Fault!void {
    if (@typeInfo(T) != .int) return error.Unimplemented;
    const sz = @sizeOf(T);
    const sr: Ref = if (op == .cv or op == .pv) o[1] else o[0];
    const a = try areaSlice(c, sr.area);
    const base = sr.off;
    if (base + 3 * sz > a.len) return error.OutOfRange;
    var cr = sr;
    var f = a[base];
    cr.off = base + sz;
    var pv = try getInt(T, c, cr);
    cr.off = base + 2 * sz;
    var cv = try getInt(T, c, cr);
    if (op == .cv or op == .pv) {
        try setInt(T, c, o[0], if (op == .cv) cv else pv);
        return;
    }
    if (op == .cu_iec or op == .s_iec) {
        pv = try getInt(T, c, o[1]);
        cr.off = base + sz;
        try setInt(T, c, cr, pv);
    }
    const bit: u3 = switch (op) {
        .cu_iec => 0,
        .cd_iec => 1,
        .r_iec => 2,
        else => 3,
    };
    const rlo: u8 = @intFromBool(c.rlo);
    const prev = (f >> bit) & 1;
    f = (f & ~(@as(u8, 1) << bit)) | (rlo << bit);
    switch (op) {
        .cu_iec => if (rlo != 0 and prev == 0) {
            cv = if (cv == std.math.maxInt(T)) cv else cv + 1;
        },
        .cd_iec => if (rlo != 0 and prev == 0) {
            cv = if (cv == std.math.minInt(T)) cv else cv - 1;
        },
        .s_iec => if (rlo != 0) {
            cv = pv;
        },
        else => if (rlo != 0) {
            cv = 0;
        },
    }
    if (op != .cd_iec) f = (f & ~@as(u8, 0x10)) | (if (cv >= pv) @as(u8, 0x10) else 0);
    if (op != .cu_iec) f = (f & ~@as(u8, 0x20)) | (if (cv <= 0) @as(u8, 0x20) else 0);
    a[base] = f;
    cr.off = base + 2 * sz;
    try setInt(T, c, cr, cv);
}

/// Transcendentals in double precision like the DLL's CRT wrappers (f64 call, then rounded to the operand type), via the
/// platform-independent correctly-rounded src/xmath.zig.
const libm = struct {
    const x = @import("xmath.zig");
    fn f_sin(v: f64) f64 { return x.sin(v); }
    fn f_cos(v: f64) f64 { return x.cos(v); }
    fn f_tan(v: f64) f64 { return x.tan(v); }
    fn f_asin(v: f64) f64 { return x.asin(v); }
    fn f_acos(v: f64) f64 { return x.acos(v); }
    fn f_atan(v: f64) f64 { return x.atan(v); }
    fn f_exp(v: f64) f64 { return x.exp(v); }
    fn f_log(v: f64) f64 { return x.log(v); }
    fn f_pow(v: f64, w: f64) f64 { return x.pow(v, w); }
};

/// like canon but keeps the sign of a NaN (the x87 'real indefinite' is a NEGATIVE quiet NaN)
fn canonKeepNegNan(comptime T: type, r: T) T {
    if (std.math.isNan(r)) return r;
    return canon(T, r);
}

fn canon(comptime T: type, r: T) T {
    if (std.math.isNan(r)) return std.math.nan(T);
    if (r == 0) return 0; // -0.0 is stored as +0.0
    if (!std.math.isNormal(r) and !std.math.isInf(r)) return 0; // FTZ
    return r;
}

/// DAZ: the DLL runs with denormals-are-zero
fn daz(comptime T: type, x: T) T {
    if (x != 0 and !std.math.isNormal(x) and !std.math.isInf(x) and !std.math.isNan(x)) return std.math.copysign(@as(T, 0), x); // flushes to a SIGNED zero (1 / -denormal = -inf on the DLL)
    return x;
}

/// STRING operand: [max][len][chars].  Valid when len <= max (a view into the area, bounds checked).
const StrView = struct { mx: u8, len: u8, at: []u8 };
fn strView(c: *Ctx, r: Ref) Fault!?StrView {
    if (r.kind != .mem) return error.BadOperand;
    const a = try areaSlice(c, r.area);
    if (r.off + 2 > a.len) return error.Abort;
    const mx = a[r.off];
    const ln = a[r.off + 1];
    if (ln > mx) return error.Abort; // DLL: invalid header (len > max) -> error state 4 and the block aborts (checked with following statements, tools/gen_cstrs.py)
    if (r.off + 2 + @as(usize, mx) > a.len) return error.Abort;
    return StrView{ .mx = mx, .len = ln, .at = a[r.off .. r.off + 2 + @as(usize, mx)] };
}

/// STR_COPY dest, src (DLL template 1016): nothing happens when either string header is invalid; otherwise len := min(src.len, dest.max).
fn strCopy(c: *Ctx, o: []const Ref) Fault!void {
    const d = (try strView(c, o[0])) orelse return;
    const sv = (try strView(c, o[1])) orelse return;
    if (c.mem.isRo(o[0].area)) return error.BadOperand;
    const n = @min(sv.len, d.mx);
    std.mem.copyForwards(u8, d.at[2..][0..n], sv.at[2..][0..n]);
    d.at[1] = n;
}

/// integer operand of a string function (L / P): its width follows the statement's integer type (type_ parameter)
fn strInt(c: *Ctx, r: Ref) Fault!i64 {
    if (r.kind == .imm) return @as(i64, @as(i16, @bitCast(@as(u16, @truncate(r.imm)))));
    return switch (r.size) {
        1 => try getInt(u8, c, r),
        4 => try getInt(i32, c, r),
        8 => try getInt(i64, c, r),
        else => try getInt(i16, c, r),
    };
}
const StrFn = enum { len, left, right, mid, concat, insert, delete, replace, find };
/// a String (W = 1: u8 max, u8 len, chars) or WString (W = 2: u16 max, u16 len, u16 chars, big-endian) operand
const GStr = struct {
    mx: usize,
    len: usize,
    at: []u8,
    fn char(g: GStr, comptime W: usize, i: usize) u16 {
        return if (W == 1) g.at[2 + i] else std.mem.readInt(u16, g.at[4 + 2 * i ..][0..2], .big);
    }
};
fn gstrView(c: *Ctx, r: Ref, comptime W: usize) Fault!?GStr {
    if (W == 1) {
        const v = (try strView(c, r)) orelse return null;
        return .{ .mx = v.mx, .len = v.len, .at = v.at };
    }
    if (r.kind != .mem) return error.BadOperand;
    const a = try areaSlice(c, r.area);
    if (r.off + 4 > a.len) return error.Abort;
    const mx: usize = std.mem.readInt(u16, a[r.off..][0..2], .big);
    const ln: usize = std.mem.readInt(u16, a[r.off + 2 ..][0..2], .big);
    if (ln > mx) return error.Abort; // [I: as String]
    if (r.off + 4 + 2 * mx > a.len) return error.Abort;
    return .{ .mx = mx, .len = ln, .at = a[r.off .. r.off + 4 + 2 * mx] };
}
fn gstrChars(g: GStr, comptime W: usize, out: []u16) []u16 {
    for (0..g.len) |i| out[i] = g.char(W, i);
    return out[0..g.len];
}
/// STR_LEN / LEFT / RIGHT / MID / CONCAT / INSERT / DELETE / REPLACE / FIND (templates 996..1013: String even, WString odd).  Operands in
/// row order: dest, then the inputs.  String semantics checked against the DLL under unicorn (tools/diff_str_fn.py): results are cut to
/// the destination's max length; inputs are read before the destination is written (aliasing safe).  WString: the same on 16-bit chars.
fn strFn(comptime f: StrFn) Handler {
    return strFnW(f, 1);
}
fn strFnW(comptime f: StrFn, comptime W: usize) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            var xb: [16384]u16 = undefined;
            var yb: [16384]u16 = undefined;
            if (f == .len or f == .find) {
                const a = (try gstrView(c, o[1], W)) orelse return;
                var r: i64 = @intCast(a.len);
                if (f == .find) {
                    const b = (try gstrView(c, o[2], W)) orelse return;
                    const x = gstrChars(a, W, &xb);
                    const y = gstrChars(b, W, &yb);
                    r = if (y.len == 0) 0 else if (std.mem.indexOf(u16, x, y)) |i| @intCast(i + 1) else 0;
                }
                return switch (o[0].size) {
                    1 => setInt(u8, c, o[0], @intCast(r)),
                    4 => setInt(i32, c, o[0], @intCast(r)),
                    8 => setInt(i64, c, o[0], r),
                    else => setInt(i16, c, o[0], @intCast(r)),
                };
            }
            const d = (try gstrView(c, o[0], W)) orelse return;
            if (c.mem.isRo(o[0].area)) return error.BadOperand;
            const a = (try gstrView(c, o[1], W)) orelse return;
            var buf: [32768]u16 = undefined;
            var n: usize = 0;
            const x = gstrChars(a, W, &xb);
            switch (f) {
                .concat => {
                    const b = (try gstrView(c, o[2], W)) orelse return;
                    const y = gstrChars(b, W, &yb);
                    @memcpy(buf[0..x.len], x);
                    @memcpy(buf[x.len..][0..y.len], y);
                    n = x.len + y.len;
                },
                .left, .right => {
                    const l = try strInt(c, o[2]);
                    var k: usize = if (l <= 0) 0 else @min(@as(usize, @intCast(l)), x.len);
                    if (f == .right) k = @min(k, d.mx); // RIGHT keeps the rightmost chars that fit
                    @memcpy(buf[0..k], if (f == .left) x[0..k] else x[x.len - k ..]);
                    n = k;
                },
                // MID / DELETE: dest, IN, P, L; REPLACE: dest, IN1, IN2, P, L [D: V16 Mid.cs / Delete.cs / Replace.cs AddReference order]
                .mid => {
                    const p = try strInt(c, o[2]);
                    const l = try strInt(c, o[3]);
                    if (l > 0 and p > 0 and p <= x.len) {
                        const st: usize = @intCast(p - 1);
                        const k = @min(@as(usize, @intCast(l)), x.len - st);
                        @memcpy(buf[0..k], x[st..][0..k]);
                        n = k;
                    }
                },
                .insert => {
                    const b = (try gstrView(c, o[2], W)) orelse return;
                    const y = gstrChars(b, W, &yb);
                    const p = try strInt(c, o[3]);
                    if (p >= 0) {
                        const at: usize = @min(@as(usize, @intCast(p)), x.len);
                        @memcpy(buf[0..at], x[0..at]);
                        @memcpy(buf[at..][0..y.len], y);
                        @memcpy(buf[at + y.len ..][0 .. x.len - at], x[at..]);
                        n = x.len + y.len;
                    }
                },
                .delete => {
                    const p = try strInt(c, o[2]);
                    const l = try strInt(c, o[3]);
                    if (l >= 0 and p > 0) {
                        @memcpy(buf[0..x.len], x);
                        n = x.len;
                        if (p <= x.len) {
                            const st: usize = @intCast(p - 1);
                            const k = @min(@as(usize, @intCast(l)), x.len - st);
                            std.mem.copyForwards(u16, buf[st .. x.len - k], x[st + k ..]);
                            n = x.len - k;
                        }
                    }
                },
                .replace => {
                    const b = (try gstrView(c, o[2], W)) orelse return;
                    const y = gstrChars(b, W, &yb);
                    const p = try strInt(c, o[3]);
                    const l = try strInt(c, o[4]);
                    if (l >= 0 and p > 0) {
                        const st: usize = @min(@as(usize, @intCast(p - 1)), x.len);
                        const k: usize = @min(@as(usize, @intCast(l)), x.len - st);
                        @memcpy(buf[0..st], x[0..st]);
                        @memcpy(buf[st..][0..y.len], y);
                        @memcpy(buf[st + y.len ..][0 .. x.len - st - k], x[st + k ..]);
                        n = x.len - k + y.len;
                    }
                },
                else => unreachable,
            }
            const m = @min(n, d.mx);
            if (W == 1) {
                for (0..m) |i| d.at[2 + i] = @truncate(buf[i]);
                d.at[1] = @intCast(m);
            } else {
                for (0..m) |i| std.mem.writeInt(u16, d.at[4 + 2 * i ..][0..2], buf[i], .big);
                std.mem.writeInt(u16, d.at[2..4], @intCast(m), .big);
            }
        }
    }.run;
}

/// {LD,A,O,X}_CMP_STR: bytewise unsigned lexicographic compare (shorter prefix is smaller); an invalid string makes the result FALSE
/// (the condition class travels in blob header bits 24+, handed over in Ref.imm of the string operands).
fn strCmp(c: *Ctx, o: []const Ref, comptime kind: u8) Fault!void {
    const cc: u8 = o[0].aux;
    var h = false;
    const a = try strView(c, o[0]);
    const b = try strView(c, o[1]);
    if (a != null and b != null) {
        const x = a.?.at[2..][0..a.?.len];
        const y = b.?.at[2..][0..b.?.len];
        const ord = std.mem.order(u8, x, y);
        h = switch (cc) {
            1 => ord == .eq,
            2 => ord != .eq,
            3 => ord == .gt,
            4 => ord == .lt,
            5 => ord != .lt,
            6 => ord != .gt,
            else => false,
        };
    }
    switch (kind) {
        'L' => c.rlo = h,
        'A' => c.rlo = c.rlo and h,
        'O' => c.rlo = c.rlo or h,
        else => c.rlo = c.rlo != h,
    }
}

/// *_CMP / JMP_CMP on Offset (code 18), ARef (19), Pointer (20), Any (21): byte strings of 3 / 4 / 6 / 10 bytes.  Measured on the DLL
/// (tools/diff_cmpraw.py): all bytes count for EQ / NE; LT..GE order the tail big-endian (Offset: signed 24 bit; ARef bytes 1-3,
/// Pointer 3-5 = the area / DB part must be equal, else no order relation holds); Any has EQ / NE only [T].
fn rawCmp(comptime op: Op, comptime tc: u8, comptime cls: u8, c: *Ctx, o: []const Ref) Fault!void {
    const n: usize = switch (tc) {
        18 => 3,
        19 => 4,
        20 => 6,
        else => 10,
    };
    const ord: usize = switch (tc) {
        18 => 0,
        19 => 1,
        20 => 3,
        else => 10,
    };
    if (o.len < 2) return error.BadOperand;
    const x = try rawBytes(c, o[0], n);
    const y = try rawBytes(c, o[1], n);
    const head_eq = std.mem.eql(u8, x[0..ord], y[0..ord]);
    // Offset: a signed 24-bit value (DLL: 0x84ff00 < 0) [T]
    const ordv = if (tc == 18) std.math.order(@as(i24, @bitCast(std.mem.readInt(u24, x[0..3], .big))), @as(i24, @bitCast(std.mem.readInt(u24, y[0..3], .big)))) else std.mem.order(u8, x[ord..n], y[ord..n]);
    const h = switch (cls) {
        1 => head_eq and ordv == .eq,
        2 => !(head_eq and ordv == .eq),
        3 => head_eq and ordv == .gt,
        4 => head_eq and ordv == .lt,
        5 => head_eq and ordv != .lt,
        6 => head_eq and ordv != .gt,
        else => false,
    };
    switch (op) {
        .ld_cmp => c.rlo = h,
        .a_cmp => c.rlo = c.rlo and h,
        .o_cmp => c.rlo = c.rlo or h,
        else => c.rlo = c.rlo != h,
    }
}
fn rawBytes(c: *Ctx, r: Ref, n: usize) Fault![]u8 {
    if (r.kind == .imm) return error.BadOperand;
    const a = try areaSlice(c, r.area);
    const off: usize = if (r.kind == .bit) r.off >> 3 else r.off;
    if (off + n > a.len) return error.OutOfRange;
    return a[off..][0..n];
}

fn cmpHolds(comptime cls: u8, a: anytype, b: anytype) bool {
    return switch (cls) {
        1 => a == b,
        2 => a != b,
        3 => a > b,
        4 => a < b,
        5 => a >= b,
        6 => a <= b,
        else => false,
    };
}

fn Gen(comptime op: Op, comptime tc: u8, comptime cls: u8, comptime vr: Var, comptime bname: []const u8) type {
    return struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            if (comptime op == .addoff) return addoffGrant(c, o);
            if (comptime op == .call_index) return callIndex(c, o, 1103 + @as(u32, tc));
            if (comptime op == .call_exec) return callExecute(c);
            if (comptime op == .call_clear) return callClear(c);
            if (comptime op == .str_copy) return strCopy(c, o);
            if (comptime op == .cmp_str) return strCmp(c, o, comptime bname[0]);
            if (comptime tc == 0) return runNoType(c, o);
            if (comptime isCmp(op) and tc >= 18 and tc <= 21) return rawCmp(op, tc, cls, c, o);
            if (comptime Ty(tc) == null) return error.Unimplemented;
            return runTyped(Ty(tc).?, c, o);
        }

        fn runTyped(comptime T: type, c: *Ctx, o: []const Ref) Fault!void {
            switch (op) {
                .fill_bool_blk, .move_bool_blk => {
                    // (dst bit, src bit, count): the count is read once; bits are copied one at a time, forward, reading live (overlap = DLL behaviour)
                    const n = try getCountRef(c, o[2]);
                    var i: u64 = 0;
                    const v = if (op == .fill_bool_blk) (getBit(c, o[1]) catch |e| if (e == error.OutOfRange) false else return e) else false;
                    // like the DLL, bits that fall outside the area are dropped without a fault
                    while (i < n) : (i += 1) {
                        const bv = if (op == .fill_bool_blk) v else getBit(c, bitAt(o[1], i)) catch |e| {
                            if (e == error.OutOfRange) break;
                            return e;
                        };
                        setBit(c, bitAt(o[0], i), bv) catch |e| {
                            if (e == error.OutOfRange) break;
                            return e;
                        };
                    }
                },
                .ffbs => {
                    // FIND_FIRST_BIT_SET: dest := index (0 based) of the lowest set bit of src, 0 when none (sizes from the operand descriptors)
                    const src = try getCountRef(c, o[1]);
                    const r: u64 = if (src == 0) 0 else @ctz(src);
                    try setSized(c, o[0], r);
                },
                .ld_cmp, .a_cmp, .o_cmp, .x_cmp => {
                    if (T == bool) return error.Unimplemented;
                    const x = if (@typeInfo(T) == .float) try getF(T, c, o[0]) else try getInt(T, c, o[0]);
                    const y = if (@typeInfo(T) == .float) try getF(T, c, o[1]) else try getInt(T, c, o[1]);
                    const h = cmpHolds(cls, x, y);
                    switch (op) {
                        .ld_cmp => c.rlo = h,
                        .a_cmp => c.rlo = c.rlo and h,
                        .o_cmp => c.rlo = c.rlo or h,
                        else => c.rlo = c.rlo != h,
                    }
                },
                .move => {
                    if (T == bool) return error.Unimplemented;
                    try setInt(@Int(.unsigned, @bitSizeOf(T)), c, o[0], try getInt(@Int(.unsigned, @bitSizeOf(T)), c, o[1]));
                },
                .add, .sub, .mul, .div, .mod, .and_, .or_, .xor_, .min, .max => {
                    if (T == bool) return error.Unimplemented;
                    const isf = @typeInfo(T) == .float;
                    if (isf and (op == .mod or op == .and_ or op == .or_ or op == .xor_)) return error.Unimplemented;
                    const raw = comptime (op == .add or op == .sub);
                    const x = if (isf) (if (raw) try getFraw(T, c, o[1]) else try getF(T, c, o[1])) else try getInt(T, c, o[1]);
                    const y = if (isf) (if (raw) try getFraw(T, c, o[2]) else try getF(T, c, o[2])) else try getInt(T, c, o[2]);
                    // float {ENO}: on the DLL the Real/LReal ADD/SUB/MUL/DIV templates leave RLO = 0 whatever the operands (verified on ctl corpus ENO_*)
                    if (c.eno and isf) c.eno_ok = false;
                    if (c.eno and !isf) switch (op) {
                        .add => c.eno_ok = @addWithOverflow(x, y)[1] == 0,
                        .sub => c.eno_ok = @subWithOverflow(x, y)[1] == 0,
                        .mul => c.eno_ok = @mulWithOverflow(x, y)[1] == 0,
                        else => {},
                    };
                    const r: T = switch (op) {
                        .add => if (isf) x + y else x +% y,
                        .sub => if (isf) x - y else x -% y,
                        .mul => if (isf) x * y else x *% y,
                        .div => if (isf) blk: {
                            if (y == 0) flagDiv0(c);
                            break :blk x / y;
                        } else blk: {
                            if (y == 0) {
                                c.err |= 1;
                                flagDiv0(c);
                                break :blk 0;
                            }
                            if (@typeInfo(T).int.signedness == .signed and x == std.math.minInt(T) and y == -1) break :blk x;
                            break :blk @divTrunc(x, y);
                        },
                        .mod => blk: {
                            if (y == 0) {
                                c.err |= 1;
                                flagDiv0(c);
                                break :blk 0;
                            }
                            if (@typeInfo(T).int.signedness == .signed and y == -1) break :blk 0;
                            break :blk @rem(x, y);
                        },
                        .and_ => x & y,
                        .or_ => x | y,
                        .xor_ => x ^ y,
                        .min => if (isf and (std.math.isNan(x) or std.math.isNan(y))) std.math.nan(T) else @min(x, y),
                        .max => if (isf and (std.math.isNan(x) or std.math.isNan(y))) std.math.nan(T) else @max(x, y),
                        else => unreachable,
                    };
                    if (isf) try setF(T, c, o[0], canon(T, r)) else try setInt(T, c, o[0], r);
                },
                .neg, .abs => {
                    if (T == bool) return error.Unimplemented;
                    const isf = @typeInfo(T) == .float;
                    const x = if (isf) try getF(T, c, o[1]) else try getInt(T, c, o[1]);
                    const r: T = if (op == .neg) (if (isf) (if (x == 0) @as(T, 0) else -x) else (0 -% x)) else (if (isf) @abs(x) else if (@typeInfo(T).int.signedness == .signed) (if (x < 0) 0 -% x else x) else x);
                    if (isf) try setF(T, c, o[0], r) else try setInt(T, c, o[0], r);
                },
                .bit_ld, .bit_get, .bit_set, .bit_st => {
                    if (T == bool or @typeInfo(T) == .float) return error.Unimplemented;
                    const bits = @bitSizeOf(T);
                    const U = @Int(.unsigned, bits);
                    switch (op) {
                        .bit_ld => {
                            const x: U = @bitCast(try getInt(T, c, o[0]));
                            const n = try getAnyUnsigned(c, o[1]);
                            c.rlo = n < bits and (x >> @intCast(n)) & 1 != 0;
                        },
                        .bit_get => {
                            const x: U = @bitCast(try getInt(T, c, o[1]));
                            const n = try getAnyUnsigned(c, o[2]);
                            try setBit(c, o[0], n < bits and (x >> @intCast(n)) & 1 != 0);
                        },
                        .bit_set => {
                            var x: U = @bitCast(try getInt(T, c, o[0]));
                            const b = try getBit(c, o[1]);
                            const n = try getAnyUnsigned(c, o[2]);
                            if (n < bits) {
                                const m: U = @as(U, 1) << @intCast(n);
                                if (b) x |= m else x &= ~m;
                                try setInt(U, c, o[0], x);
                            }
                        },
                        else => {
                            var x: U = @bitCast(try getInt(T, c, o[0]));
                            const n = try getAnyUnsigned(c, o[1]);
                            if (n < bits) {
                                const m: U = @as(U, 1) << @intCast(n);
                                if (c.rlo) x |= m else x &= ~m;
                                try setInt(U, c, o[0], x);
                            }
                        },
                    }
                },
                .swap => {
                    if (T == bool or @typeInfo(T) == .float) return error.Unimplemented;
                    const U = @Int(.unsigned, @bitSizeOf(T));
                    const x: U = @bitCast(try getInt(T, c, o[1]));
                    try setInt(U, c, o[0], @byteSwap(x));
                },
                .move_f => {
                    if (T == bool) {
                        try setBit(c, o[0], try getBit(c, o[1]));
                    } else {
                        const U = @Int(.unsigned, @bitSizeOf(T));
                        try setInt(U, c, o[0], try getInt(U, c, o[1]));
                    }
                },
                .slq, .srq, .rlq, .rrq => {
                    if (T == bool or @typeInfo(T) == .float) return error.Unimplemented;
                    const bits = @bitSizeOf(T);
                    const U = @Int(.unsigned, bits);
                    const x: U = @bitCast(try getInt(T, c, o[2]));
                    const n = try getAnyUnsigned(c, o[3]);
                    var q = try getBit(c, o[0]);
                    var r: U = 0;
                    if (op == .rlq or op == .rrq) {
                        if (n >= 1) {
                            const rn: u32 = @intCast(n % bits);
                            r = if (op == .rlq) std.math.rotl(U, x, rn) else std.math.rotr(U, x, rn);
                            q = if (op == .rlq) (r & 1) != 0 else (r >> @intCast(bits - 1)) != 0;
                        } else r = x;
                    } else if (op == .slq) {
                        if (n >= 1) q = n <= bits and (x >> @intCast(bits - n)) & 1 != 0;
                        r = if (n >= bits) 0 else x << @intCast(n);
                    } else {
                        if (n >= 1) q = n <= bits and (x >> @intCast(n - 1)) & 1 != 0;
                        r = if (n >= bits) 0 else x >> @intCast(n);
                    }
                    try setBit(c, o[0], q);
                    try setInt(U, c, o[1], r);
                },
                .convert => try runConvert(c, o),
                .math1 => {
                    if (@typeInfo(T) != .float) return error.Unimplemented;
                    const x = daz(T, try getF(T, c, o[1]));
                    const nn: T = -std.math.nan(T);
                    var r: T = undefined;
                    if (comptime std.mem.eql(u8, bname, "SQRT")) {
                        if (x < 0) flagOv(c);
                        r = if (x < 0) (if (T == f64) nn else std.math.nan(T)) else @sqrt(x);
                    } else if (comptime std.mem.eql(u8, bname, "SQR")) {
                        r = x * x;
                    } else if (comptime std.mem.eql(u8, bname, "LOGN")) {
                        if (x == x and x <= 0) flagOv(c);
                        r = if (x != x) x else if (x <= 0) nn else @floatCast(libm.f_log(x));
                    } else if (comptime std.mem.eql(u8, bname, "EXP")) {
                        if (x > 709.782712893384 and !std.math.isInf(x)) {
                            flagOv(c);
                            return error.Abort;
                        } // dest untouched, block aborted
                        r = @floatCast(libm.f_exp(x));
                    } else if (comptime std.mem.eql(u8, bname, "SIN")) {
                        r = if (std.math.isInf(x)) x else @floatCast(libm.f_sin(x));
                    } else if (comptime std.mem.eql(u8, bname, "COS")) {
                        r = if (std.math.isInf(x)) x else @floatCast(libm.f_cos(x));
                    } else if (comptime std.mem.eql(u8, bname, "TAN")) {
                        r = if (std.math.isInf(x)) x else @floatCast(libm.f_tan(x));
                    } else if (comptime std.mem.eql(u8, bname, "ASIN")) {
                        if (x == x and !std.math.isInf(x) and @abs(x) > 1.0) flagOv(c);
                        if (std.math.isInf(x)) r = x else if (T == f32 and x > 1.0 and x <= 1.703125) return error.Abort else r = @floatCast(libm.f_asin(x));
                    } else if (comptime std.mem.eql(u8, bname, "ACOS")) {
                        if (x == x and !std.math.isInf(x) and @abs(x) > 1.0) flagOv(c);
                        if (std.math.isInf(x)) r = x else if (T == f32 and x > 1.0 and x <= 1.703125) return error.Abort else r = @floatCast(libm.f_acos(x));
                    } else if (comptime std.mem.eql(u8, bname, "ATAN")) {
                        r = @floatCast(libm.f_atan(x));
                    } else { // FRAC
                        r = if (x != x or std.math.isInf(x)) std.math.nan(T) else if (@abs(x) >= 4503599627370496.0) 0 else x - @trunc(x);
                    }
                    try setF(T, c, o[0], canonKeepNegNan(T, r));
                },
                .rnd => {
                    const SrcT = if (cls == 14) f32 else f64;
                    const xr = try getF(SrcT, c, o[1]);
                    const mode = comptime if (std.mem.eql(u8, bname, "ROUND")) 0 else if (std.mem.eql(u8, bname, "CEIL")) 1 else if (std.mem.eql(u8, bname, "FLOOR")) 2 else 3;
                    if (@typeInfo(T) == .float) {
                        var r: T = @floatCast(xr);
                        if (!(std.math.isNan(xr) or std.math.isInf(xr) or @abs(xr) >= 4503599627370496.0)) {
                            r = if (@abs(xr) < std.math.floatMin(T)) 0 else switch (mode) {
                                0 => @floatCast(@round(@as(f64, xr) - 0 )),
                                1 => @floatCast(@ceil(@as(f64, xr))),
                                else => @floatCast(@floor(@as(f64, xr))),
                            };
                            if (mode == 0) { // ties to even
                                const xf: f64 = xr;
                                const fl = @floor(xf);
                                const d = xf - fl;
                                r = @floatCast(if (d > 0.5) fl + 1 else if (d < 0.5) fl else if (@mod(fl, 2.0) == 0) fl else fl + 1);
                            }
                        }
                        try setF(T, c, o[0], r);
                    } else {
                        const bits = @bitSizeOf(T);
                        const U = @Int(.unsigned, bits);
                        const raw_f32: u32 = @bitCast(@as(f32, @floatCast(xr)));
                        var out: U = 0;
                        const lim: f64 = std.math.pow(f64, 2.0, @floatFromInt(bits - 1));
                        const xd: f64 = xr;
                        if (SrcT == f32 and (std.math.isNan(xd) or !(xd >= -lim and xd < lim))) {
                            out = @truncate(@as(u64, raw_f32));
                            if (bits == 64) out = raw_f32;
                        } else if (std.math.isNan(xd) or std.math.isInf(xd)) {
                            out = if (bits == 64) @truncate(@as(u64, @bitCast(@as(f64, xd)))) else 0;
                        } else {
                            const fl = @floor(xd);
                            const dd = xd - fl;
                            const v: f64 = switch (mode) {
                                0 => if (dd > 0.5) fl + 1 else if (dd < 0.5) fl else if (@mod(fl, 2.0) == 0) fl else fl + 1,
                                1 => @ceil(xd),
                                2 => fl,
                                else => @trunc(xd),
                            };
                            if (v >= -9.2233720368547758e18 and v < 9.2233720368547758e18) {
                                const iv: i64 = @intFromFloat(v);
                                out = @truncate(@as(u64, @bitCast(iv)));
                            } else out = 0;
                        }
                        try setInt(U, c, o[0], out);
                    }
                },
                .pow_r => {
                    if (@typeInfo(T) != .float) return error.Unimplemented;
                    const lim: T = std.math.floatMin(T);
                    var x = try getF(T, c, o[1]);
                    const y = try getF(T, c, o[2]);
                    if (x == x and x != 0 and @abs(x) < lim) x = 0;
                    var r: T = undefined;
                    if (std.math.isNan(x) or std.math.isNan(y)) {
                        r = std.math.nan(T);
                    } else if (y == 0) {
                        r = 1;
                    } else if (x < 0) {
                        r = std.math.nan(T);
                    } else if (x == 0 and y < 0) {
                        return error.Abort;
                    } else {
                        const rd = libm.f_pow(x, y);
                        if (std.math.isInf(rd) and !std.math.isInf(x) and !std.math.isInf(y)) return error.Abort;
                        r = @floatCast(rd);
                    }
                    try setF(T, c, o[0], canon(T, r));
                },
                .ofi => {
                    if (T == bool or @typeInfo(T) == .float) return error.Unimplemented;
                    const init = comptime std.mem.indexOf(u8, bname, "_INIT") != null;
                    const two = comptime std.mem.endsWith(u8, bname, "_2");
                    const d: i32 = if (init) 0 else try getInt(i32, c, o[0]);
                    const lo = try getInt(i32, c, o[1]);
                    const hi = try getInt(i32, c, o[2]);
                    const st = try getInt(i32, c, o[3]);
                    const ixu = try getAnyUnsigned(c, o[4]);
                    const sgn = comptime @typeInfo(T).int.signedness == .signed;
                    const ix64: i64 = switch (o[4].size) {
                        1 => if (sgn) @as(i8, @bitCast(@as(u8, @truncate(ixu)))) else @as(u8, @truncate(ixu)),
                        2 => if (sgn) @as(i16, @bitCast(@as(u16, @truncate(ixu)))) else @as(u16, @truncate(ixu)),
                        4 => if (sgn) @as(i32, @bitCast(@as(u32, @truncate(ixu)))) else @as(u32, @truncate(ixu)),
                        else => if (sgn) @as(i64, @bitCast(ixu)) else if (ixu > std.math.maxInt(i64)) std.math.maxInt(i64) else @as(i64, @intCast(ixu)),
                    };
                    const ix: i64 = std.math.clamp(ix64, std.math.minInt(i32), std.math.maxInt(i32));
                    var r: i32 = ((d +% @as(i32, @truncate(ix))) -% lo) *% st;
                    const oor = ix64 < lo or ix64 > hi;
                    if (two) {
                        if (oor or (!init and d < 0)) r = -8388608;
                    } else if (oor) c.rlo = false;
                    try setInt(i32, c, o[0], r);
                },
                .cu_iec, .cd_iec, .s_iec, .r_iec, .cv, .pv => try iecOp(T, op, c, o),
                .crc => try crcOp(comptime if (std.mem.eql(u8, bname, "CRC16")) 16 else if (std.mem.eql(u8, bname, "CRC24")) 24 else 32, c, o),
                .fop => try fOp(bname, c, o),
                .addoff => unreachable,
                .ld_ok => {
                    // LD_OK :Real/:LReal  RLO := operand is a finite non-denormal number (exponent 0 with mantissa != 0 and exponent all-ones are NOT ok)
                    if (@typeInfo(T) != .float) return error.Unimplemented;
                    const U = @Int(.unsigned, @bitSizeOf(T));
                    const bitsv = try getInt(U, c, o[0]);
                    const mant_bits = std.math.floatMantissaBits(T);
                    const exp_all: U = (@as(U, 1) << (@bitSizeOf(T) - 1 - mant_bits)) - 1;
                    const e: U = (bitsv >> mant_bits) & exp_all;
                    const mant: U = bitsv & ((@as(U, 1) << mant_bits) - 1);
                    c.rlo = !(e == exp_all or (e == 0 and mant != 0));
                },
                .jmp_rng => {
                    // JMP_CMP_IN (class 0x12): the handler's verdict "jump" is delivered in RLO (the record walker restores RLO afterwards)
                    if (T == bool) return error.Unimplemented;
                    const isf = @typeInfo(T) == .float;
                    const lo = if (isf) try getF(T, c, o[0]) else try getInt(T, c, o[0]);
                    const v = if (isf) try getF(T, c, o[1]) else try getInt(T, c, o[1]);
                    const hi = if (isf) try getF(T, c, o[2]) else try getInt(T, c, o[2]);
                    c.rlo = (!(lo > hi) and !(lo > v) and !(v > hi)) != (o[0].aux & 0x10 != 0);
                },
                .in_ => {
                    if (T == bool) return error.Unimplemented;
                    const isf = @typeInfo(T) == .float;
                    const lo = if (isf) try getF(T, c, o[0]) else try getInt(T, c, o[0]);
                    const v = if (isf) try getF(T, c, o[1]) else try getInt(T, c, o[1]);
                    const hi = if (isf) try getF(T, c, o[2]) else try getInt(T, c, o[2]);
                    combine(c, vr.comb, vr.neg, v >= lo and v <= hi);
                },
                .block => try runBlock(T, c, o),
                .limit => {
                    if (T == bool) return error.Unimplemented;
                    const isf = @typeInfo(T) == .float;
                    const lo = if (isf) try getF(T, c, o[1]) else try getInt(T, c, o[1]);
                    const v = if (isf) try getF(T, c, o[2]) else try getInt(T, c, o[2]);
                    const hi = if (isf) try getF(T, c, o[3]) else try getInt(T, c, o[3]);
                    const r = if (isf and (std.math.isNan(lo) or std.math.isNan(v) or std.math.isNan(hi))) std.math.nan(T) else if (lo > hi) v else @min(@max(v, lo), hi);
                    if (isf) try setF(T, c, o[0], if (T == f32) canon(T, r) else if (std.math.isNan(r)) std.math.nan(T) else r) else try setInt(T, c, o[0], r);
                },
                .sel => {
                    if (T == bool) return error.Unimplemented;
                    const g = try getBit(c, o[1]);
                    const src = if (g) o[3] else o[2];
                    const U = @Int(.unsigned, @bitSizeOf(T));
                    try setInt(U, c, o[0], try getInt(U, c, src));
                },
                .sl, .sr, .rl, .rr => {
                    if (T == bool or @typeInfo(T) == .float) return error.Unimplemented;
                    const bits = @bitSizeOf(T);
                    const x = try getInt(T, c, o[1]);
                    const n32: u32 = @truncate(try getAnyUnsigned(c, o[2]));
                    const U = @Int(.unsigned, bits);
                    const xu: U = @bitCast(x);
                    const r: T = switch (op) {
                        .sl => if (n32 >= bits) 0 else @bitCast(xu << @intCast(n32)),
                        .sr => if (@typeInfo(T).int.signedness == .signed and bits < 32 and n32 >= 32) x else if (n32 >= bits) (if (@typeInfo(T).int.signedness == .signed and x < 0) -1 else 0) else x >> @intCast(n32),
                        .rl => @bitCast(std.math.rotl(U, xu, n32 % bits)),
                        else => @bitCast(std.math.rotr(U, xu, n32 % bits)),
                    };
                    try setInt(T, c, o[0], r);
                },
                else => return error.Unimplemented,
            }
        }

        fn runBlock(comptime T: type, c: *Ctx, o: []const Ref) Fault!void {
            // the DLL walks past the end of the frame without faulting: out-of-area elements are dropped
            runBlockInner(T, c, o) catch |e| if (e != error.OutOfRange) return e;
        }

        fn runBlockInner(comptime T: type, c: *Ctx, o: []const Ref) Fault!void {
            const kind = comptime blockOp(bname);
            if (T == bool) return error.Unimplemented;
            const isf = @typeInfo(T) == .float;
            const nidx = o.len - 1;
            const n: u32 = @truncate(try getAnyUnsigned(c, o[nidx]));
            
            const sz = @sizeOf(T);
            const U = @Int(.unsigned, @bitSizeOf(T));
            var i: u32 = 0;
            const nn: u32 = @min(n, 0x20000);
            while (i < nn) : (i += 1) {
                var d = o[0];
                d.off += i * sz;
                switch (kind) {
                    .move => {
                        var sr = o[1];
                        sr.off += i * sz;
                        try setInt(U, c, d, try getInt(U, c, sr));
                    },
                    .fill => try setInt(U, c, d, try getInt(U, c, o[1])),
                    .none => return error.Unimplemented,
                    else => {
                        var a = o[1];
                        a.off += i * sz;
                        var b = o[2];
                        b.off += i * sz;
                        const x = if (isf) try getF(T, c, a) else try getInt(T, c, a);
                        const y = if (isf) try getF(T, c, b) else try getInt(T, c, b);
                        const r: T = switch (kind) {
                            .add => if (isf) x + y else x +% y,
                            .sub => if (isf) x - y else x -% y,
                            .mul => if (isf) x * y else x *% y,
                            .div => if (isf) x / y else (if (y == 0) 0 else @divTrunc(x, y)),
                            .and_ => if (isf) return error.Unimplemented else x & y,
                            .or_ => if (isf) return error.Unimplemented else x | y,
                            .xor_ => if (isf) return error.Unimplemented else x ^ y,
                            else => unreachable,
                        };
                        if (isf) try setF(T, c, d, canon(T, r)) else try setInt(T, c, d, r);
                    }
                }
            }
        }

        fn runNoType(c: *Ctx, o: []const Ref) Fault!void {
            switch (op) {
                .jmp_bool => c.rlo = (try getBit(c, o[0])) != (o[0].aux & 0x10 != 0),
                .ld => c.rlo = try getBit(c, o[0]),
                .ldn => c.rlo = !(try getBit(c, o[0])),
                .a => c.rlo = c.rlo and (try getBit(c, o[0])),
                .an => c.rlo = c.rlo and !(try getBit(c, o[0])),
                .o => c.rlo = c.rlo or (try getBit(c, o[0])),
                .on => c.rlo = c.rlo or !(try getBit(c, o[0])),
                .x => c.rlo = c.rlo != (try getBit(c, o[0])),
                .xn => c.rlo = c.rlo == (try getBit(c, o[0])),
                .st => try setBit(c, o[0], c.rlo),
                .stn => try setBit(c, o[0], !c.rlo),
                .s => if (c.rlo) try setBit(c, o[0], true),
                .r => if (c.rlo) try setBit(c, o[0], false),
                .set => try setBit(c, o[0], true),
                .clr => try setBit(c, o[0], false),
                .a_st => {
                    c.rlo = c.rlo and (try getBit(c, o[0]));
                    try setBit(c, o[1], c.rlo);
                },
                .st_ld => {
                    try setBit(c, o[0], c.rlo);
                    c.rlo = try getBit(c, o[1]);
                },
                .a_st_ld => {
                    c.rlo = c.rlo and (try getBit(c, o[0]));
                    try setBit(c, o[1], c.rlo);
                    c.rlo = try getBit(c, o[2]);
                },
                .zero_dest => switch (o[0].size) {
                    1 => try setInt(u8, c, o[0], 0),
                    2 => try setInt(u16, c, o[0], 0),
                    4 => try setInt(u32, c, o[0], 0),
                    else => try setInt(u64, c, o[0], 0),
                },
                .noop => {
                    if (comptime std.mem.eql(u8, bname, "GET_ERRORID")) c.rlo = false;
                },
                .stack_entry => {
                    for (o[0..3]) |r| switch (r.size) {
                        1 => try setInt(u8, c, r, 0),
                        2 => try setInt(u16, c, r, 0),
                        4 => try setInt(u32, c, r, 0),
                        else => {},
                    };
                },
                .bit_set, .bit_st => switch (o[0].size) {
                    1 => try runTyped(u8, c, o),
                    2 => try runTyped(u16, c, o),
                    4 => try runTyped(u32, c, o),
                    8 => try runTyped(u64, c, o),
                    else => return error.BadOperand,
                },
                .st_blk, .stn_blk => {
                    const n0 = try getAnyUnsigned(c, o[1]);
                    const neg = switch (o[1].size) {
                        1 => false,
                        4 => n0 >= 0x80000000,
                        else => false,
                    };
                    const n: u64 = if (neg) 0 else n0;
                    const v = if (op == .st_blk) c.rlo else !c.rlo;
                    var i: u32 = 0;
                    while (i < @min(n, 0x80000)) : (i += 1) {
                        var d = o[0];
                        d.off += i;
                        setBit(c, d, v) catch break;
                    }
                },
                .get_slice, .set_slice => switch (o[0].size) {
                    1 => try sliceOp(u8, op == .set_slice, c, o),
                    2 => try sliceOp(u16, op == .set_slice, c, o),
                    4 => try sliceOp(u32, op == .set_slice, c, o),
                    8 => try sliceOp(u64, op == .set_slice, c, o),
                    else => return error.BadOperand,
                },
                .crc => try crcOp(comptime if (std.mem.eql(u8, bname, "CRC16")) 16 else if (std.mem.eql(u8, bname, "CRC24")) 24 else 32, c, o),
                .fop => try fOp(bname, c, o),
                .fp, .fn_ => {
                    const prev = try getBit(c, o[0]);
                    const pulse = if (op == .fp) (c.rlo and !prev) else (!c.rlo and prev);
                    try setBit(c, o[0], c.rlo);
                    c.rlo = pulse;
                },
                .edge_p, .edge_n => {
                    const src = try getBit(c, o[1]);
                    const prev = try getBit(c, o[0]);
                    const pulse = if (op == .edge_p) (src and !prev) else (!src and prev);
                    try setBit(c, o[0], src);
                    combine(c, vr.comb, vr.neg, pulse);
                },
                .st_fp, .st_fn => {
                    const prev = try getBit(c, o[1]);
                    const pulse = if (op == .st_fp) (c.rlo and !prev) else (!c.rlo and prev);
                    try setBit(c, o[1], c.rlo);
                    try setBit(c, o[0], pulse);
                },
                else => return error.Unimplemented,
            }
        }
    };
}

fn blockOp(comptime name: []const u8) enum { add, sub, mul, div, and_, or_, xor_, move, fill, none } {
    const m = std.mem.startsWith;
    if (m(u8, name, "ADD_")) return .add;
    if (m(u8, name, "SUB_")) return .sub;
    if (m(u8, name, "MUL_")) return .mul;
    if (m(u8, name, "DIV_")) return .div;
    if (m(u8, name, "AND_")) return .and_;
    if (m(u8, name, "OR_")) return .or_;
    if (m(u8, name, "XOR_")) return .xor_;
    if (m(u8, name, "MOVE_")) return .move;
    if (m(u8, name, "FILL_")) return .fill;
    return .none;
}

pub const unimplHandler: Handler = &unimpl;
fn unimpl(_: *Ctx, _: []const Ref) Fault!void {
    return error.Unimplemented;
}

pub const max_templates = 1174;

/// Host stub points: install a handler for any template id to stub / extend what runs behind the VM
/// (like z7, the VM is a proxy: unimplemented or host-owned templates can be forwarded to the frontend).
/// template id of the most recent Unimplemented fault (diagnostics)
pub var last_unimpl: usize = 0;

pub var overrides: [max_templates]?Handler = @splat(null);

/// NADDR_DIRECT_GRANT (template 37): refs = size (bytes), flags (0x40000000 = write), slot word (0xa8|0xb8 class, n), bit offset into the local frame.
/// Binds the pointer slot to local[off/8 .. off/8+size) (read-only unless the write flag is set); out of the frame: slot unbound.
fn naddrDirect(c: *Ctx, o: []const Ref) Fault!void {
    if (o.len < 4) return error.BadOperand;
    const size: usize = @intCast(o[0].imm);
    const idx: usize = slotIdxWord(@intCast(o[2].imm));
    const first: usize = @intCast(o[3].imm / 8);
    if (idx >= c.mem.pslots.len) return error.BadOperand;
    if (first + size > c.mem.local.len) {
        c.mem.pslots[idx] = .{};
        return;
    }
    c.mem.pslots[idx] = .{ .data = c.mem.local[first..][0..size], .bound = true, .ro = o[1].imm & 0x40000000 == 0 };
}

/// NADDR_INDEX_GRANT (template 1123; VM EXTENSION -- the DLL refuses it with status 0x60/0): size idx hash @PC.n type off.  ASSUMPTION from how the
/// S7-1500 OB123 uses it: bind the call-frame pointer slot to bytes [off, off+size) of instance data block `idx` of the host's z7 DB region
/// (writable).  Missing DB / window out of range: slot unbound.  `hash`/`type` are not interpreted.
fn naddrIndex(c: *Ctx, o: []const Ref) Fault!void {
    if (o.len < 6) return error.BadOperand;
    const size: usize = @intCast(o[0].imm);
    const db: u16 = @intCast(o[1].imm);
    const idx: usize = slotIdxCtx(o[3].off);
    const off: usize = @intCast(o[5].imm);
    if (idx >= c.mem.pslots.len) return error.BadOperand;
    const hash: u32 = @truncate(o[2].imm);
    const cpu_grant = if (c.mem.call_host) |h| h.grant != null else false;
    // with a CPU attached its block table is the only source (unresolvable -> unbound, the CPU logs it); else the z7-DB-index extension
    const via_cpu: ?[]u8 = if (cpu_grant) c.mem.call_host.?.grant.?(c.mem.call_host.?.ctx, db, hash) else null;
    const d = via_cpu orelse (if (cpu_grant) null else c.mem.dbSlice(db)) orelse {
        c.mem.pslots[idx] = .{};
        return;
    };
    if (off + size > d.len) {
        c.mem.pslots[idx] = .{};
        return;
    }
    c.mem.pslots[idx] = .{ .data = d[off..][0..size], .bound = true, .ro = false };
}

/// CALL of a system function (templates 102..105, the DLL's CALL row): o[0] = block number, o[1] = result destination.
/// SFC 64 TIME_TCK: a millisecond counter, wraps at 2^31 like the CPU's (Time = DInt ms, 0 .. 2^31-1).
/// TIA-style system block call `CALL :Block_SFC|Block_SFB <UDInt callee idx> <UInt block number>` (templates 104 SFC / 105 SFB) [D: PlusExpand.cs
/// ExpandCallBegin; DLL handler 102/104 looks the block up by its Word number and calls the C++ system-block object, else diag 0x253f].
/// Parameters travel in the caller's call frame exactly like an FC call (calls.py build_callee_abi slot allocation: Ret_Val first, then
/// Input/Output in declaration order; InOut / struct outputs as @PC pointers from 2; SFB instance at @PC.4).  Built-ins below; every other
/// number goes to the host (mem.CallHost.sys) so the vPLC can implement Program_Alarm / RDREC / TSEND on its side.
fn sysCall(comptime sfb: bool) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            if (o.len < 2) return error.BadOperand;
            const n: u16 = @truncate(try getInt(u32, c, o[1]) & 0xffff);
            const m = c.mem;
            if (!sfb) switch (n) {
                64 => { // TIME_TCK: RET_VAL Time (Slot32.0) = ms tick
                    m.scSet(i32, 0, @intCast(nowMs() & 0x7fffffff));
                    return;
                },
                1 => { // RD_SYS_T: RET_VAL Int (Slot16.0), OUT DTL via @PC.2 (system time = UTC)
                    m.scSet(i16, 0, 0);
                    if (m.pc(2)) |d| writeDtl(d, realNs());
                    return;
                },
                else => {},
            };
            const h = m.call_host orelse return error.Unimplemented;
            const f = h.sys orelse return error.Unimplemented;
            if (!try f(h.ctx, m, sfb, n)) return error.Unimplemented;
        }
    }.run;
}
/// DTL (12 B): YEAR UInt, MONTH, DAY, WEEKDAY (1 = Sunday), HOUR, MINUTE, SECOND USInt, NANOSECOND UDInt
pub fn writeDtl(d: []u8, ns: i128) void {
    if (d.len < 12) return;
    const secs: u64 = @intCast(@divFloor(ns, 1_000_000_000));
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    std.mem.writeInt(u16, d[0..2], yd.year, .big);
    d[2] = md.month.numeric();
    d[3] = md.day_index + 1;
    d[4] = @intCast((es.getEpochDay().day + 4) % 7 + 1); // 1970-01-01 was a Thursday (5)
    d[5] = ds.getHoursIntoDay();
    d[6] = ds.getMinutesIntoHour();
    d[7] = ds.getSecondsIntoMinute();
    std.mem.writeInt(u32, d[8..12], @intCast(@mod(ns, 1_000_000_000)), .big);
}

fn realNs() i128 {
    return @import("os.zig").realNs();
}
pub fn nowMsPub() u32 {
    return nowMs();
}
fn nowMs() u32 {
    return @truncate(@import("os.zig").monoNs() / 1_000_000);
}
fn field(r: Ref, off: u32, size: u8) Ref {
    var f = r;
    f.off += off;
    f.size = size;
    f.kind = .mem;
    return f;
}
/// IEC timers (TON / TOF / TP / TA = TONR, R_TA, LD_Q, ET): the DLL compiles them to fixed templates 679..686 (class 26/27, no type
/// selection). Instance layout used here [I: the IEC_TIMER member offsets of the firmware are not decoded]: +0 start time (ms),
/// +4 PT, +8 ET, +12 IN of the last call, +13 Q, +14 running. Time base: the CPU's monotonic millisecond clock (TIME_TCK).
fn iecTimer(comptime kind: enum { ton, tof, tp, ta }) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            if (o.len < 1) return error.BadOperand;
            const inst = o[0];
            const in = c.rlo;
            const now = nowMs();
            const pt: u32 = if (o.len > 1) @bitCast(try getInt(i32, c, o[1])) else @bitCast(try getInt(i32, c, field(inst, 4, 4)));
            try setInt(i32, c, field(inst, 4, 4), @bitCast(pt));
            var start: u32 = @bitCast(try getInt(i32, c, field(inst, 0, 4)));
            const prev = (try getInt(u8, c, field(inst, 12, 1))) != 0;
            var running = (try getInt(u8, c, field(inst, 14, 1))) != 0;
            var et: u32 = @bitCast(try getInt(i32, c, field(inst, 8, 4)));
            var q = false;
            switch (kind) {
                .ton => {
                    if (in and !prev) start = now;
                    et = if (in) @min(now -% start, pt) else 0;
                    q = in and et >= pt;
                },
                .tof => {
                    if (!in and prev) start = now;
                    et = if (in) 0 else @min(now -% start, pt);
                    q = in or (prev or running) and et < pt;
                    running = !in and et < pt;
                },
                .tp => {
                    if (in and !prev and !running) {
                        start = now;
                        running = true;
                    }
                    if (running) {
                        et = @min(now -% start, pt);
                        if (et >= pt) running = false;
                    } else if (!in) et = 0;
                    q = running;
                },
                .ta => { // TONR: accumulates while IN, holds when IN drops, R_TA resets
                    if (in and !prev) start = now -% et;
                    if (in) et = @min(now -% start, pt);
                    q = et >= pt;
                },
            }
            try setInt(i32, c, field(inst, 0, 4), @bitCast(start));
            try setInt(i32, c, field(inst, 8, 4), @bitCast(et));
            try setInt(u8, c, field(inst, 12, 1), @intFromBool(in));
            try setInt(u8, c, field(inst, 13, 1), @intFromBool(q));
            try setInt(u8, c, field(inst, 14, 1), @intFromBool(running));
            c.rlo = q;
        }
    }.run;
}
fn timerReset(c: *Ctx, o: []const Ref) Fault!void { // R_TA [inst]: reset when RLO
    if (o.len < 1) return error.BadOperand;
    if (!c.rlo) return;
    try setInt(i32, c, field(o[0], 8, 4), 0);
    try setInt(u8, c, field(o[0], 13, 1), 0);
    try setInt(u8, c, field(o[0], 14, 1), 0);
}
fn timerQ(c: *Ctx, o: []const Ref) Fault!void { // LD_Q [inst]
    if (o.len < 1) return error.BadOperand;
    c.rlo = (try getInt(u8, c, field(o[0], 13, 1))) != 0;
}
fn timerEt(c: *Ctx, o: []const Ref) Fault!void { // ET [dst, inst]
    if (o.len < 2) return error.BadOperand;
    try setInt(i32, c, o[0], try getInt(i32, c, field(o[1], 8, 4)));
}

fn boolCombine(c: *Ctx, comptime k: u8, comptime neg: bool, v: bool) void {
    const h = if (neg) !v else v;
    switch (k) {
        'L' => c.rlo = h,
        'A' => c.rlo = c.rlo and h,
        'O' => c.rlo = c.rlo or h,
        else => c.rlo = c.rlo != h,
    }
}
/// {LD,A,O,X}{N}_Q [instance]: IEC timer Q combined into the RLO (templates 686..693; LD_Q = timerQ)
fn timerQOp(comptime k: u8, comptime neg: bool) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            if (o.len < 1) return error.BadOperand;
            boolCombine(c, k, neg, (try getInt(u8, c, field(o[0], 13, 1))) != 0);
        }
    }.run;
}
/// {LD,A,O,X}{N}_OK [Real|LReal]: the value is a valid floating-point number (zero or normal: NaN, +-Inf and denormals fail, checked against the DLL), combined into the RLO
/// (templates 578..585 Real, 586..593 LReal)
fn okOp(comptime T: type, comptime k: u8, comptime neg: bool) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            if (o.len < 1) return error.BadOperand;
            const x = try getFraw(T, c, o[0]);
            boolCombine(c, k, neg, x == 0 or std.math.isNormal(x)); // DLL: NaN, +-Inf and denormals are not OK
        }
    }.run;
}

/// MOVE_STRUCT / *_CMP_STRUCT map id: the DLL normalises it first (sub_10274000): 0x0201xxxx -> 0x0200xxxx, 0x0218xxxx -> 0x0208xxxx,
/// 0x021Axx / 0x021Bxxxx clear bit 20, 0x99..0x9F xxxxxx clear bit 27 [D].  A changed id takes the type-mapped copy (layout
/// conversion through the CPU's type objects); an unchanged one the direct path.
fn structMapNorm(id: u32) u32 {
    if (id -% 0x2010000 <= 0xffff) return id & 0x200ffff;
    if (id -% 0x2180000 <= 0xffff) return id & 0x208ffff;
    if (id -% 0x21a0000 <= 0xff or id -% 0x21b0000 <= 0xffff) return id & 0xffefffff;
    if (id +% 0x67000000 <= 0x6ffffff) return id & 0x97ffffff;
    return id;
}
/// bytes moved / compared for an elementary map id 0x0200_00tt, measured on the DLL (tools/diff_struct.py: MOVE_STRUCT of a 64-byte
/// pattern, count of bytes written) [T].  0 = the DLL moves nothing.
const struct_elem_size = [_]u8{ 0, 1, 1, 1, 2, 2, 4, 4, 4, 2, 4, 4, 0, 0, 0, 0, 0, 0, 0, 1, 6, 0, 10, 2, 2, 2, 0, 0, 2, 2, 6, 16, 2, 2, 2, 2, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8, 1, 2, 4, 1, 1, 2, 4, 8, 4, 2, 2, 0, 8, 8, 8, 12, 28, 3, 12, 24 };
/// size of the data a struct map id stands for: elementary ids from the measured table, everything else (UDT / system types) from the
/// host's type registry (mem.CallHost.type_size; the CPU's type objects).  null = unknown: the DLL then moves / compares nothing.
fn structSize(c: *Ctx, id: u32) ?usize {
    const n = structMapNorm(id);
    if (n >> 16 == 0x0200 and n & 0xffff < struct_elem_size.len and n == id) {
        const z = struct_elem_size[n & 0xffff];
        return if (z == 0) null else z;
    }
    const l = structLayout(c, id) orelse return null;
    return l.size;
}
/// layout of a UDT / struct id from the CPU's type objects.  A direct id (0x91.. UDT, 0x92.. struct) is the optimized layout; an id the
/// DLL normalises (0x99..0x9F -> 0x91..0x97, 0x0201 -> 0x0200, ...) takes its "mapped" path, taken here as the same type in the
/// classic (standard-access) layout [I: the mapped copy sub_10272440 is not decoded; standard DBs and classic instances use it].
fn structLayout(c: *Ctx, id: u32) ?mem_mod.TypeLayout {
    const h = c.mem.call_host orelse return null;
    const n = structMapNorm(id);
    if (h.type_layout) |f| return f(h.ctx, n, n != id);
    if (n == id) if (h.type_size) |f| if (f(h.ctx, id)) |z| return .{ .size = z, .leaves = &.{} };
    return null;
}
fn structBytes(c: *Ctx, r: Ref, n: usize) Fault![]u8 {
    if (r.kind == .imm) return error.BadOperand;
    const a = try areaSlice(c, r.area);
    const off: usize = if (r.kind == .bit) r.off >> 3 else r.off; // struct operands come as bit addresses (descriptor 0)
    if (off + n > a.len) return error.OutOfRange;
    return a[off..][0..n];
}
/// MOVE_STRUCT [map id] dest src (template 740).  [T] elementary ids: bytes and count match the DLL; [I] UDT ids are copied byte for
/// byte, i.e. as if source and destination had the same layout (the DLL's mapped copy between optimized and standard layouts is
/// not implemented).
fn moveStruct(c: *Ctx, o: []const Ref) Fault!void {
    if (o.len < 3) return error.BadOperand;
    const id = try getInt(u32, c, o[0]);
    if (c.mem.isRo(o[1].area)) return error.BadOperand;
    if (id == 0x02000013 or id == 0x0200003e) {
        // String / WString ids: the DLL only zeroes the destination's current length (measured with valid and invalid sources;
        // a real string assignment is STR_COPY, which TIA uses instead) [T: observed, meaning not decoded]
        const w: usize = if (id == 0x0200003e) 2 else 1;
        const d = try structBytes(c, o[1], 2 * w);
        @memset(d[w..], 0);
        return;
    }
    const n = structSize(c, id) orelse return;
    const d = try structBytes(c, o[1], n);
    const s = try structBytes(c, o[2], n);
    std.mem.copyForwards(u8, d, s);
}

/// RESET_STRUCT [map id] dest (template 744): the DLL resets to the type's start values from its type object; with an elementary id
/// (no type object) it changes nothing [T].  UDT ids: start values from the DB's initial value when the struct lies in a DB, else 0 [I].
fn resetStruct(c: *Ctx, o: []const Ref) Fault!void {
    if (o.len < 2) return error.BadOperand;
    const id = try getInt(u32, c, o[0]);
    if (id >> 16 == 0x0200) return;
    const n = structSize(c, id) orelse return;
    if (c.mem.isRo(o[1].area)) return error.BadOperand;
    const d = try structBytes(c, o[1], n);
    // start values: in a DB, the DB's initial value at the same place (the type's start values as the DB was built) [I]; elsewhere 0
    if (c.mem.call_host) |h| if (h.start_values) |f| if (f(h.ctx, d)) |init| {
        @memcpy(d, init);
        return;
    };
    @memset(d, 0);
}
/// {LD,A,O,X}_CMP_STRUCT [map id] a b [logic * 2 + NE] (template 741, shared by the four ops: the 4th blob operand selects the logic
/// op and EQ / NE).  Bytewise equality over the type's size.  [T] for the elementary ids except 0x0a, 0x13, 0x3e, 0x41, 0x43, where
/// the DLL compares by value (EQ is FALSE even for equal bytes): those give "not equal" here.
fn cmpStruct(c: *Ctx, o: []const Ref) Fault!void {
    if (o.len < 4) return error.BadOperand;
    const id = try getInt(u32, c, o[0]);
    const t = id & 0xffff;
    const elem = id >> 16 == 0x0200;
    const host_n: ?usize = if (elem) null else if (structLayout(c, id)) |l| l.size else null;
    // not compared: String / WString / 0x43 ids, and type ids the CPU does not know that do not normalise to an elementary id:
    // RLO := FALSE whatever the logic op [T, standalone DLL without type objects]
    if ((elem and (t == 0x13 or t == 0x3e or t == 0x43)) or (!elem and host_n == null and structMapNorm(id) >> 16 != 0x0200)) {
        c.rlo = false;
        return;
    }
    var eq = elem; // elementary id the DLL moves nothing for: equal; id normalising to an elementary one (mapped path): not equal [T]
    if (elem) {
        if (structSize(c, id)) |n| eq = std.mem.eql(u8, try structBytes(c, o[1], n), try structBytes(c, o[2], n));
    } else if (host_n) |n| {
        // UDT / struct: member by member (padding and unused Bool bits do not count) [I: the DLL's compare of UDT ids is not decoded]
        const x = try structBytes(c, o[1], n);
        const y = try structBytes(c, o[2], n);
        const lay = structLayout(c, id).?;
        if (lay.leaves.len == 0) eq = std.mem.eql(u8, x, y) else {
            eq = true;
            for (lay.leaves) |lf| {
                if (lf.size == 0) {
                    if (lf.off >= n) continue;
                    if ((x[lf.off] ^ y[lf.off]) >> lf.bit & 1 != 0) eq = false;
                } else if (lf.off + lf.size <= n and !std.mem.eql(u8, x[lf.off..][0..lf.size], y[lf.off..][0..lf.size])) eq = false;
                if (!eq) break;
            }
        }
    }
    if (elem and (t == 0x0a or t == 0x41)) eq = false;
    const sel: u32 = @truncate(o[3].imm);
    const h = if (sel & 1 != 0) !eq else eq;
    switch (sel >> 1) {
        0 => boolCombine(c, 'L', false, h),
        1 => boolCombine(c, 'A', false, h),
        2 => boolCombine(c, 'O', false, h),
        else => boolCombine(c, 'X', false, h),
    }
}

// ---- native addresses (NADDR family), base set.  Semantics from the DLL under unicorn (tools/diff_naddr.py) [T]:
//   NADDR ptr db area off           ptr := ungranted address {area, db, bit offset}
//   NADDR_GRANT len ptr db area off same, then granted for `len` bytes when [off/8, off/8+len) lies inside the area; else ungranted
//   NADDR_GRANT_LEN len ptr         grant the address already in ptr
//   MOVE_NADDR dst src / MOVE_NADDR_GRANT len dst src   copy (and re-grant with `len`)
//   NADDR_NIL ptr; IS_NIL ptr / IS_GRANTED ptr -> RLO; NADDR_OFFSET / NADDR_DB ptr v; MOVE_NADDR_3 db area off <- ptr
// Areas: 0x81 I, 0x82 Q, 0x83 M, 0x86 L (frame), 0x84 DB n (the CPU's / z7's DB n).
fn naddrArea(c: *Ctx, area: u16, db: u16) ?[]u8 {
    return switch (area) {
        0x84 => blk: { // DB n as the code sees it (the CPU's DB: optimized work memory or classic bytes), else z7 DB n
            if (c.mem.call_host) |h| if (h.db_window) |f| if (f(h.ctx, db)) |w| break :blk w;
            break :blk c.mem.dbSlice(db);
        },
        0x81, 0x82, 0x83, 0x86 => c.mem.area(area),
        else => null,
    };
}
fn naddrGrantSlot(c: *Ctx, idx: usize, len: usize) void {
    const s = &c.mem.pslots[idx];
    const d = naddrArea(c, s.area, s.db) orelse {
        s.bound = false;
        return;
    };
    const first: usize = s.boff / 8;
    if (s.boff % 8 != 0 or first + len > d.len) {
        s.bound = false;
        return;
    }
    s.data = d[first..][0..len];
    s.bound = true;
    s.ro = false;
    s.ungranted = false;
}
fn ptrIdx(r: Ref) Fault!usize {
    const i: usize = slotIdxCtx(r.off);
    return i;
}
fn immU(c: *Ctx, r: Ref) Fault!u32 {
    return getInt(u32, c, r) catch @truncate(r.imm);
}
fn naddrOp(comptime k: enum { naddr, grant, grant_len, nil, offset, db, move, move_grant, is_nil, is_granted, move3 }) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            switch (k) {
                .naddr, .grant => {
                    const b: usize = if (k == .grant) 1 else 0;
                    if (o.len < 4 + b) return error.BadOperand;
                    const i = try ptrIdx(o[b]);
                    c.mem.pslots[i] = .{ .area = @truncate(try immU(c, o[b + 2])), .db = @truncate(try immU(c, o[b + 1])), .boff = try immU(c, o[b + 3]) };
                    if (k == .grant) naddrGrantSlot(c, i, try immU(c, o[0]));
                },
                .grant_len => naddrGrantSlot(c, try ptrIdx(o[1]), try immU(c, o[0])),
                .nil => c.mem.pslots[try ptrIdx(o[0])] = .{},
                .offset => {
                    // the DLL clears the grant flag but keeps base and size: accesses still go through at the new offset [T]
                    const i = try ptrIdx(o[0]);
                    const s = &c.mem.pslots[i];
                    const was = s.bound;
                    const len = s.data.len;
                    s.boff = try immU(c, o[1]);
                    if (was) {
                        naddrGrantSlot(c, i, len);
                        s.ungranted = s.bound;
                    }
                },
                .db => {
                    const s = &c.mem.pslots[try ptrIdx(o[0])];
                    s.db = @truncate(try immU(c, o[1]));
                    s.bound = false;
                },
                .move => c.mem.pslots[try ptrIdx(o[0])] = c.mem.pslots[try ptrIdx(o[1])],
                .move_grant => {
                    const d = try ptrIdx(o[1]);
                    c.mem.pslots[d] = c.mem.pslots[try ptrIdx(o[2])];
                    naddrGrantSlot(c, d, try immU(c, o[0]));
                },
                .is_nil => {
                    const s = c.mem.pslots[try ptrIdx(o[0])];
                    c.rlo = !s.bound and s.area == 0;
                },
                .is_granted => c.rlo = c.mem.pslots[try ptrIdx(o[0])].bound and !c.mem.pslots[try ptrIdx(o[0])].ungranted,
                .move3 => {
                    if (o.len < 4) return error.BadOperand;
                    const s = c.mem.pslots[try ptrIdx(o[3])];
                    try setInt(u16, c, o[0], s.db);
                    try setInt(u8, c, o[1], @truncate(s.area));
                    try setInt(u32, c, o[2], s.boff);
                },
            }
        }
    }.run;
}

// ---- NORMALIZE (NORM_X) / SCALE (SCALE_X), templates 780..789 / 838..847 by the integer / float type code 6..15
// (USInt UInt UDInt ULInt SInt Int DInt LInt Real LReal).  Model fitted to the DLL under unicorn (tools/diff_math.py) [T]:
//   NORMALIZE OUT := (VALUE - MIN) / (MAX - MIN); inputs at their own type, arithmetic in OUT's precision (LReal inputs: in LReal).
//     MAX - MIN not > 0 or not finite, or VALUE NaN: OUT := VALUE's raw bits (zero-extended / low bytes).
//   SCALE OUT := VALUE * (MAX - MIN) + MIN, rounded half to even; arithmetic in VALUE's precision (LReal for 64-bit / LReal OUT).
//     MAX <= MIN, VALUE or result not finite, or out of OUT's range: OUT := VALUE's raw low bytes; 64-bit OUT positive overflow 0,
//     LInt / ULInt OUT positive overflow below 2^69 / 2^70: 0 and RLO 0; DInt OUT from an LReal VALUE below 2^37: 0x80000000.
const NumT = enum { usint, uint, udint, ulint, sint, int, dint, lint, real, lreal };
fn numOf(tc: u8) NumT {
    return @enumFromInt(tc - 6);
}
fn numSize(t: NumT) usize {
    return switch (t) {
        .usint, .sint => 1,
        .uint, .int => 2,
        .udint, .dint, .real => 4,
        .ulint, .lint, .lreal => 8,
    };
}
fn numRead(c: *Ctx, r: Ref, t: NumT) Fault!f64 {
    return switch (t) {
        .usint => @floatFromInt(try getInt(u8, c, r)),
        .uint => @floatFromInt(try getInt(u16, c, r)),
        .udint => @floatFromInt(try getInt(u32, c, r)),
        .ulint => @floatFromInt(try getInt(u64, c, r)),
        .sint => @floatFromInt(try getInt(i8, c, r)),
        .int => @floatFromInt(try getInt(i16, c, r)),
        .dint => @floatFromInt(try getInt(i32, c, r)),
        .lint => @floatFromInt(try getInt(i64, c, r)),
        .real => try getFraw(f32, c, r),
        .lreal => try getFraw(f64, c, r),
    };
}
fn numRaw(c: *Ctx, r: Ref, n: usize) Fault!u64 {
    return switch (n) {
        1 => try getInt(u8, c, r),
        2 => try getInt(u16, c, r),
        4 => try getInt(u32, c, r),
        else => try getInt(u64, c, r),
    };
}
fn numSetRaw(c: *Ctx, r: Ref, n: usize, v: u64) Fault!void {
    return switch (n) {
        1 => setInt(u8, c, r, @truncate(v)),
        2 => setInt(u16, c, r, @truncate(v)),
        4 => setInt(u32, c, r, @truncate(v)),
        else => setInt(u64, c, r, v),
    };
}
fn normalizeOp(comptime tc: u8) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            if (o.len < 4) return error.BadOperand;
            const it = comptime numOf(tc);
            const ow: usize = if (o[0].size == 8) 8 else 4;
            const mn = try numRead(c, o[1], it);
            const va = try numRead(c, o[2], it);
            const mx = try numRead(c, o[3], it);
            const f64calc = ow == 8 or it == .lreal;
            const rng: f64 = if (f64calc) mx - mn else @as(f32, @floatCast(mx)) - @as(f32, @floatCast(mn));
            if (!(rng > 0) or !std.math.isFinite(rng) or !std.math.isFinite(va)) {
                const raw = try numRaw(c, o[2], numSize(it));
                return numSetRaw(c, o[0], ow, raw);
            }
            const r: f64 = if (f64calc) (va - mn) / rng else @as(f32, @floatCast(va)) - @as(f32, @floatCast(mn));
            const res: f64 = if (f64calc) r else @as(f32, @floatCast(r)) / @as(f32, @floatCast(rng));
            if (ow == 4) try setInt(u32, c, o[0], @bitCast(@as(f32, @floatCast(res)))) else try setInt(u64, c, o[0], @bitCast(res));
        }
    }.run;
}
fn scaleOp(comptime tc: u8) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            if (o.len < 4) return error.BadOperand;
            const it = comptime numOf(tc); // OUT / MIN / MAX type
            const vw: usize = if (o[3].size == 8) 8 else 4; // VALUE: Real / LReal
            const ow = numSize(it);
            // the checks see the operands as stored, the arithmetic with denormals as zero [T]
            const mx_raw = try numRead(c, o[2], it);
            const mn_raw = try numRead(c, o[1], it);
            const va_raw = try numRead(c, o[3], if (vw == 8) .lreal else .real);
            const mn = if (it == .real) try getF(f32, c, o[1]) else if (it == .lreal) try getF(f64, c, o[1]) else mn_raw;
            const mx = if (it == .real) try getF(f32, c, o[2]) else if (it == .lreal) try getF(f64, c, o[2]) else mx_raw;
            const va = if (vw == 8) try getF(f64, c, o[3]) else try getF(f32, c, o[3]);
            const f64calc = vw == 8 or ow == 8;
            const r: f64 = if (f64calc) va * (mx - mn) + mn else @as(f32, @floatCast(va)) * (@as(f32, @floatCast(mx)) - @as(f32, @floatCast(mn))) + @as(f32, @floatCast(mn));
            const raw = struct {
                fn f(cc: *Ctx, oo: []const Ref, vww: usize, oww: usize) Fault!void {
                    const v = try numRaw(cc, oo[3], vww);
                    return numSetRaw(cc, oo[0], oww, v);
                }
            }.f;
            if (!(mx_raw > mn_raw) or !std.math.isFinite(va_raw) or !std.math.isFinite(r)) return raw(c, o, vw, ow);
            switch (it) {
                .real => return setInt(u32, c, o[0], @bitCast(@as(f32, @floatCast(r)))),
                .lreal => return setInt(u64, c, o[0], @bitCast(r)),
                else => {},
            }
            const q = @round(r) - (if (@abs(r - @trunc(r)) == 0.5 and @mod(@round(r), 2) != 0) std.math.sign(r) else 0); // half to even
            const lo: f64, const hi: f64 = switch (it) {
                .usint => .{ 0, 255 },
                .uint => .{ 0, 65535 },
                .udint => .{ 0, 4294967295 },
                .ulint => .{ 0, 18446744073709549568.0 }, // largest f64 below 2^64
                .sint => .{ -128, 127 },
                .int => .{ -32768, 32767 },
                .dint => .{ -2147483648, 2147483647 },
                else => .{ -9223372036854775808.0, 9223372036854774784.0 }, // largest f64 below 2^63
            };
            if (q < lo or q > hi) {
                // positive overflow just past the range (measured, tools/diff_math.py + 2^k probes): LInt below 2^69 / ULInt below 2^70
                // -> 0 and RLO := 0; DInt from an LReal VALUE below 2^37 -> 0x80000000 (x86 indefinite) [T; 2^37 interpolated]
                if (q > hi and it == .lint and r < 0x1p69) {
                    c.rlo = false;
                    return numSetRaw(c, o[0], 8, 0);
                }
                if (q > hi and it == .ulint and r < 0x1p70) {
                    c.rlo = false;
                    return numSetRaw(c, o[0], 8, 0);
                }
                if (q > hi and it == .dint and vw == 8 and r < 0x1p37) return setInt(u32, c, o[0], 0x80000000);
                // LReal VALUE: Int OUT accepts up to 65535 (written truncated, an unsigned range check) and UDInt OUT is converted through a
                // 64-bit integer and truncated [T]
                if (vw == 8 and it == .int and q > hi and q <= 65535) return numSetRaw(c, o[0], 2, @intFromFloat(q));
                if (vw == 8 and it == .udint and r >= 0 and r < 0x1p63) return numSetRaw(c, o[0], 4, @bitCast(@as(i64, @intFromFloat(q))));
                return raw(c, o, vw, ow);
            }
            const u: u64 = switch (it) {
                .usint, .uint, .udint, .ulint => @intFromFloat(q),
                else => @bitCast(@as(i64, @intFromFloat(q))),
            };
            return numSetRaw(c, o[0], ow, u);
        }
    }.run;
}

/// POW_I dest base exp (792: unsigned exponent, 793: signed; base / dest Real or LReal by the coding = the operand size):
/// a correctly rounded pow (the CRT's), NaN ** 0 = NaN, overflow and 0 ** negative -> 0 with RLO := 0 [T: tools/diff_math.py POW_I]
fn powI(comptime signed: bool) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            if (o.len < 3) return error.BadOperand;
            const e: i128 = switch (o[2].size) {
                1 => if (signed) try getInt(i8, c, o[2]) else try getInt(u8, c, o[2]),
                2 => if (signed) try getInt(i16, c, o[2]) else try getInt(u16, c, o[2]),
                4 => if (signed) try getInt(i32, c, o[2]) else try getInt(u32, c, o[2]),
                else => if (signed) try getInt(i64, c, o[2]) else try getInt(u64, c, o[2]),
            };
            const w8 = o[0].size == 8;
            if (!w8) { // Real: denormal base as zero, computed in LReal: LReal overflow -> 0 and RLO := 0, else rounded (+-inf possible) [T]
                const bf = try getF(f32, c, o[1]);
                if (std.math.isNan(bf)) return setF(f32, c, o[0], bf);
                const e32: i128 = @intFromFloat(@as(f32, @floatFromInt(e))); // the exponent goes through Real: (-1) ** (2^32 - 1) = 1 [T]
                const r64 = powDD(bf, e32);
                if (std.math.isInf(r64) and !std.math.isInf(bf)) {
                    c.rlo = false;
                    return setF(f32, c, o[0], 0);
                }
                return setF(f32, c, o[0], @floatCast(r64));
            }
            const b = try getFraw(f64, c, o[1]);
            var r: f64 = if (std.math.isNan(b)) b else powDD(b, e);
            if (std.math.isInf(r) and !std.math.isInf(b)) { // LReal overflow (and 0 ** negative): 0, RLO := 0 [T]
                c.rlo = false;
                r = 0;
            }
            return setF(f64, c, o[0], r);
        }
    }.run;
}
/// base ** e for an integer e, correctly rounded in practice: exponentiation by squaring in double-double (the DLL's results match
/// a correctly rounded pow, e.g. (-1e10) ** 15 = 0xdf138d352e5096af)
fn powDD(base: f64, e: i128) f64 {
    const DD = struct {
        hi: f64,
        lo: f64,
        fn mul(x: @This(), y: @This()) @This() {
            const p = x.hi * y.hi;
            if (!std.math.isFinite(p)) return .{ .hi = p, .lo = 0 };
            var err = @mulAdd(f64, x.hi, y.hi, -p);
            err += x.hi * y.lo + x.lo * y.hi;
            const s0 = p + err;
            return .{ .hi = s0, .lo = err - (s0 - p) };
        }
    };
    var n: u128 = @intCast(if (e < 0) -e else e);
    var b = DD{ .hi = base, .lo = 0 };
    var r = DD{ .hi = 1, .lo = 0 };
    while (n != 0) : (n >>= 1) {
        if (n & 1 != 0) r = r.mul(b);
        if (n > 1) b = b.mul(b);
    }
    if (e >= 0) return r.hi + r.lo;
    if (r.hi == 0) return std.math.inf(f64);
    if (!std.math.isFinite(r.hi)) return 0;
    const q = 1 / r.hi;
    const resid = @mulAdd(f64, -q, r.hi, 1) - q * r.lo;
    return q + resid * q;
}
fn powSq(comptime T: type, base: T, e: i128) T {
    var n: u128 = @intCast(if (e < 0) -e else e);
    var b = base;
    var r: T = 1;
    while (n != 0) : (n >>= 1) {
        if (n & 1 != 0) r *= b;
        b *= b;
    }
    return if (e < 0) 1 / r else r;
}

/// NADDR family, second set [T: DLL under unicorn, tools/diff_naddr.py]:
///   NADDR_DIRECT ptr <memory operand>   address of the operand, not granted;  NADDR_AREA ptr area (DB number := 0)
///   MOVE_OFFSET / MOVE_AREA / MOVE_DBNO / MOVE_DBLEN dst ptr;  MOVE_NADDR_4/5/6 db area offset size [0 [0]] <- ptr
///   IS_DB_READONLY ptr (FALSE), IS_CLASSIC ptr (TRUE unless an optimized DB [I]), KEEP_GRANTED ptr (no effect seen)
fn naddr2(comptime k: enum { direct, area, m_off, m_area, m_dbno, m_dblen, is_ro, is_classic, m4, m5, m6, keep }) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            switch (k) {
                .direct => {
                    if (o.len < 2) return error.BadOperand;
                    const r = o[1];
                    const boff: u32 = if (r.kind == .bit) r.off else r.off * 8;
                    c.mem.pslots[try ptrIdx(o[0])] = .{ .area = r.area, .db = 0, .boff = boff };
                },
                .area => {
                    const s = &c.mem.pslots[try ptrIdx(o[0])];
                    s.area = @truncate(try immU(c, o[1]));
                    s.db = 0; // the DLL clears the DB number [T]
                    s.bound = false;
                },
                .keep => {},
                .is_ro => c.rlo = false,
                .is_classic => {
                    const s = c.mem.pslots[try ptrIdx(o[0])];
                    c.rlo = true;
                    if (s.area == 0x84) if (c.mem.call_host) |h| if (h.db_window) |f| if (f(h.ctx, s.db)) |w| {
                        if (c.mem.dbSlice(s.db)) |z| c.rlo = w.ptr == z.ptr;
                    };
                },
                else => {
                    const s = c.mem.pslots[try ptrIdx(o[o.len - 1])];
                    const dblen: u32 = if (s.area == 0x84) (if (naddrArea(c, 0x84, s.db)) |w| @intCast(w.len) else 0) else 0;
                    const size: u32 = if (s.bound) @intCast(s.data.len) else 0;
                    switch (k) {
                        .m_off => try setInt(u32, c, o[0], s.boff),
                        .m_area => try setInt(u8, c, o[0], @truncate(s.area)),
                        .m_dbno => try setInt(u16, c, o[0], s.db),
                        .m_dblen => try setInt(u32, c, o[0], dblen),
                        else => {
                            if (o.len < 5) return error.BadOperand;
                            try setInt(u16, c, o[0], s.db);
                            try setInt(u8, c, o[1], @truncate(s.area));
                            try setInt(u32, c, o[2], s.boff);
                            try setInt(u32, c, o[3], size);
                            if (k != .m4 and o.len >= 6) try setInt(u32, c, o[4], 0);
                            if (k == .m6 and o.len >= 7) try setInt(u64, c, o[5], 0);
                        },
                    }
                },
            }
        }
    }.run;
}

/// STR_GET dest str idx / STR_SET str char idx / STR_CHAR dest str char (String 1028 / 1030 / 1014, WString +1) [T: DLL, 1-based index]:
/// GET reads str[idx] for 1 <= idx <= len (else nothing); SET writes str[idx] for idx <= len, appends at idx = len + 1 (within max),
/// else nothing; CHAR := position of the first occurrence of char, 0 when absent.
fn strChar(comptime k: enum { get, set, find }, comptime W: usize) Handler {
    return &struct {
        fn run(c: *Ctx, o: []const Ref) Fault!void {
            if (o.len < 3) return error.BadOperand;
            const sref = if (k == .set) o[0] else o[1];
            const g = (try gstrView(c, sref, W)) orelse return;
            switch (k) {
                .get => {
                    const i = try strInt(c, o[2]);
                    if (i < 1 or i > g.len) return;
                    const ch = g.char(W, @intCast(i - 1));
                    if (W == 1) try setInt(u8, c, o[0], @truncate(ch)) else try setInt(u16, c, o[0], ch);
                },
                .set => {
                    if (c.mem.isRo(sref.area)) return error.BadOperand;
                    const i = try strInt(c, o[2]);
                    const ch: u16 = if (W == 1) try getInt(u8, c, o[1]) else try getInt(u16, c, o[1]);
                    if (i < 1 or i > g.len + 1 or i > g.mx) return;
                    const at: usize = @intCast(i - 1);
                    if (W == 1) g.at[2 + at] = @truncate(ch) else std.mem.writeInt(u16, g.at[4 + 2 * at ..][0..2], ch, .big);
                    if (at == g.len) {
                        if (W == 1) g.at[1] = @intCast(g.len + 1) else std.mem.writeInt(u16, g.at[2..4], @intCast(g.len + 1), .big);
                    }
                },
                .find => {
                    const ch: u16 = if (W == 1) try getInt(u8, c, o[2]) else try getInt(u16, c, o[2]);
                    var pos: i64 = 0;
                    for (0..g.len) |i| if (g.char(W, i) == ch) {
                        pos = @intCast(i + 1);
                        break;
                    };
                    return switch (o[0].size) {
                        1 => setInt(u8, c, o[0], @intCast(pos)),
                        4 => setInt(i32, c, o[0], @intCast(pos)),
                        8 => setInt(i64, c, o[0], pos),
                        else => setInt(i16, c, o[0], @intCast(pos)),
                    };
                },
            }
        }
    }.run;
}

pub fn handlerFor(id: usize) Handler {
    switch (id) {
        36 => return naddr2(.direct),
        1028 => return strChar(.get, 1),
        1029 => return strChar(.get, 2),
        1030 => return strChar(.set, 1),
        1031 => return strChar(.set, 2),
        1014 => return strChar(.find, 1),
        1015 => return strChar(.find, 2),
        47 => return naddr2(.area),
        57 => return naddr2(.m_off),
        58 => return naddr2(.m_area),
        59 => return naddr2(.m_dbno),
        60 => return naddr2(.m_dblen),
        63 => return naddr2(.is_ro),
        66 => return naddr2(.is_classic),
        1037 => return naddr2(.m4),
        1038 => return naddr2(.m5),
        1039 => return naddr2(.m6),
        1140 => return naddr2(.keep),
        else => {},
    }
    if (id == 792) return powI(false);
    if (id == 793) return powI(true);
    if (id >= 780 and id <= 789) return switch (id - 780) {
        inline 0...9 => |k| normalizeOp(6 + k),
        else => unreachable,
    };
    if (id >= 838 and id <= 847) return switch (id - 838) {
        inline 0...9 => |k| scaleOp(6 + k),
        else => unreachable,
    };
    switch (id) {
        740 => return &moveStruct,
        38 => return naddrOp(.naddr),
        39 => return naddrOp(.grant),
        44 => return naddrOp(.nil),
        46 => return naddrOp(.offset),
        48 => return naddrOp(.db),
        49 => return naddrOp(.grant_len),
        53 => return naddrOp(.move),
        54 => return naddrOp(.move_grant),
        64 => return naddrOp(.is_nil),
        65 => return naddrOp(.is_granted),
        1036 => return naddrOp(.move3),
        741 => return &cmpStruct,
        744 => return &resetStruct,
        687 => return timerQOp('L', true),
        688 => return timerQOp('A', false),
        689 => return timerQOp('A', true),
        690 => return timerQOp('O', false),
        691 => return timerQOp('O', true),
        692 => return timerQOp('X', false),
        693 => return timerQOp('X', true),
        578 => return okOp(f32, 'L', false),
        579 => return okOp(f32, 'L', true),
        580 => return okOp(f32, 'A', false),
        581 => return okOp(f32, 'A', true),
        582 => return okOp(f32, 'O', false),
        583 => return okOp(f32, 'O', true),
        584 => return okOp(f32, 'X', false),
        585 => return okOp(f32, 'X', true),
        586 => return okOp(f64, 'L', false),
        587 => return okOp(f64, 'L', true),
        588 => return okOp(f64, 'A', false),
        589 => return okOp(f64, 'A', true),
        590 => return okOp(f64, 'O', false),
        591 => return okOp(f64, 'O', true),
        592 => return okOp(f64, 'X', false),
        593 => return okOp(f64, 'X', true),
        else => {},
    }
    switch (id) { // STRING functions (String variants; the WString ids +1 stay unimplemented)
        996 => return strFn(.len),
        998 => return strFn(.left),
        1000 => return strFn(.right),
        1002 => return strFn(.mid),
        1004 => return strFn(.concat),
        1006 => return strFn(.insert),
        1008 => return strFn(.delete),
        1010 => return strFn(.replace),
        1012 => return strFn(.find),
        997 => return strFnW(.len, 2),
        999 => return strFnW(.left, 2),
        1001 => return strFnW(.right, 2),
        1003 => return strFnW(.mid, 2),
        1005 => return strFnW(.concat, 2),
        1007 => return strFnW(.insert, 2),
        1009 => return strFnW(.delete, 2),
        1011 => return strFnW(.replace, 2),
        1013 => return strFnW(.find, 2),
        else => {},
    }
    if (id == 102 or id == 104) return sysCall(false);
    if (id == 103 or id == 105) return sysCall(true);
    switch (id) {
        679 => return iecTimer(.ton),
        680 => return iecTimer(.tof),
        681 => return iecTimer(.tp),
        682 => return iecTimer(.ta),
        683 => return &timerReset,
        684 => return &timerEt,
        686 => return &timerQ,
        else => {},
    }
    if (id == 37) return &naddrDirect;
    if (id == 1123) return &naddrIndex;
    if (id >= max_templates) return &unimpl;
    return overrides[id] orelse table[id];
}

fn isCmp(op: Op) bool {
    return op == .ld_cmp or op == .a_cmp or op == .o_cmp or op == .x_cmp;
}

pub const table: [max_templates]Handler = blk: {
    @setEvalBranchQuota(2_000_000);
    var t: [max_templates]Handler = @splat(&unimpl);
    t[0] = &Gen(.ld, 0, 0, .{}, "LD_BOOL").run;
    for (tmpl.rows) |row| {
        const op = classify(row.name);
        if (op == .none) continue;
        if (row.imm >= 0 and row.imm < max_templates) {
            t[@intCast(row.imm)] = &Gen(op, 0, 0, variant(row.name), row.name).run;
        }
        const bool_blk = op == .fill_bool_blk or op == .move_bool_blk;
        for (row.sel) |s| {
            // the *_BOOL_BLOCK count type is ignored by the DLL (always selector 1); the other ids belong to FILL_BLOCK/MOVE_BLOCK
            if (bool_blk and s.code != 1) continue;
            if (s.sub.len > 0) {
                for (s.sub) |kv| {
                    if (kv[1] < max_templates) t[kv[1]] = &Gen(op, s.code, @intCast(kv[0]), variant(row.name), row.name).run;
                }
            } else if (s.id != 0 and s.id < max_templates and !isCmp(op)) {
                t[s.id] = &Gen(op, s.code, 0, variant(row.name), row.name).run;
            }
        }
    }
    for (tmpl.rows) |row| {
        const op = classify(row.name);
        if (op == .none) continue;
        for (row.sel3) |tr| {
            if (op == .str_copy and tr[2] != 1016) continue; // WString variants stay unimplemented
            if (tr[2] < max_templates) t[tr[2]] = &Gen(op, @intCast(tr[0]), if (op == .rnd) @intCast(tr[1]) else 0, variant(row.name), row.name).run;
        }
    }
    break :blk t;
};

// ---------------------------------------------------------------- record walker

/// RET handling.  false (default): a taken RET leaves the block, as the real runtime does.  true: follow the record's skip word exactly like
/// the x86 oracle's interpreter does on the *unfinalised* stream the compile step leaves in memory (skip word = 0 / uninitialised there, so
/// statements after a RET keep running).  The DLL-corpus tests set this; see README "RET".
pub var ret_oracle: bool = false;

/// target word index of a taken RET record at `pc` (skip word = signed 24 bit)
pub fn retTarget(pc: usize, skip_word: u32) usize {
    const d: i32 = @as(i32, @bitCast(skip_word << 8)) >> 8;
    const t: i64 = @as(i64, @intCast(pc)) + 4 + d + 1;
    return if (t < 0) std.math.maxInt(usize) else @intCast(t);
}

/// debug: print every executed record (mc7run --trace)
pub var trace: bool = false;

pub const Program = struct {
    words: []const u32,
    blobs: []const u32,
};

/// Execute a compiled program on `mem` (threaded-code walk over the record stream, exactly like the DLL's
/// interpreter loop at 0x107E59F0: dispatch handler_table[template_id](blob)).
pub fn run(p: Program, c: *Ctx, max_steps: u64) Result {
    var pc: usize = 1; // word 0 is the stream header
    var refs: [16]Ref = undefined;
    var steps: u64 = 0;
    while (true) {
        steps += 1;
        if (steps > max_steps) return .{ .rlo = c.rlo, .fault = error.StepLimit, .steps = steps };
        if (pc >= p.words.len) return .{ .rlo = c.rlo, .steps = steps };
        const w = p.words[pc];
        const cls = w >> 24;
        if (trace) std.debug.print("pc {d} w {x} rlo {}\n", .{ pc, w, c.rlo });
        switch (cls) {
            0x03, 0x01 => return .{ .rlo = c.rlo, .steps = steps },
            0x00 => pc += 2, // interpreter: class 0 skips two words (reached when a RET's pc+5 lands in a slot word)
            0x02, 0x04 => pc += 1,
            0x05, 0x06, 0x08, 0x09, 0x0b, 0x0c, 0x0d, 0x0e, 0x12 => {
                const id_at: usize = switch (cls) {
                    0x05 => pc + 3,
                    else => pc + 2,
                };
                const slot_rel: u32 = p.words[id_at - 1];
                const id = p.words[id_at];
                const slot = id_at + 1 + slot_rel / 4;
                const boff = p.words[slot];
                const blob = p.blobs[boff..];
                if ((cls == 0x0c or cls == 0x0d or cls == 0x0e) and (id == 987 or id == 988)) {
                    // JMP_IN / JMP_OUT (class 0x0c/0x0d like backward jumps, different template): subroutine-style jump with a stored return address
                    const nj = parseBlob(blob, if (id == 987) 2 else 0, &refs);
                    _ = nj;
                    if (id == 987) {
                        const take = jinStep(c, @intCast(cls), refs[0..1], blob[1]) catch |e| return .{ .rlo = c.rlo, .fault = e, .steps = steps };
                        pc = if (take) blob[0] else pc + 3;
                    } else {
                        const t = joutStep(c, @intCast(cls), refs[0..1], p.words.len) catch |e| return .{ .rlo = c.rlo, .fault = e, .steps = steps };
                        pc = if (t) |w2| w2 else pc + 3;
                    }
                    continue;
                }
                if (cls == 0x0d or cls == 0x0e) {
                    // conditional backward jump: taken when RLO (0x0d) / !RLO (0x0e); same [pad][sac, target] blob as 0x0c
                    if (c.rlo == (cls == 0x0d)) {
                        c.loops += 1;
                        pc = blob[1];
                    } else pc += 3;
                    continue;
                }
                if (cls == 0x0c) {
                    // loop-guard blob (DLL layout): [sac, absolute target] (template 977); no operands
                    c.loops += 1;
                    pc = blob[1];
                    continue;
                }
                const lead: usize = (if (cls == 0x12) @as(usize, 1) else 0);
                const n = parseRecord(blob, lead, id, &refs);
                const hl = lead + staticLead(id);
                c.xdesc = blob[hl + 2];
                c.eno = blob[hl + 1] & 0x80000000 != 0;
                if (cls == 0x05) {
                    // S_BOOL / R_BOOL style conditional call: handler decides
                }
                if (id >= max_templates) return .{ .rlo = c.rlo, .fault = error.Unimplemented, .steps = steps };
                const handler = handlerFor(id);
                if (cls == 0x0b) {
                    // RET (template 816): hdr bit27 = conditional, bit28 = the RLO value for which it does NOT return; otherwise RLO := operand
                    // and the interpreter continues at pc+4+signext24(skip word)+1 (it only ends the block when that lands past the stream).
                    // RET_RLO (817) keeps RLO.  (Verified against the DLL on B06: the chunked stream keeps executing after a RET.)
                    const hdr = blob[1];
                    const taken = id == 817 or hdr & 0x8000000 == 0 or c.rlo != ((hdr >> 28) & 1 != 0);
                    if (taken) {
                        if (id != 817) retOperand(c, refs[0..n]);
                        const tgt = if (ret_oracle) retTarget(pc, p.words[pc + 3]) else std.math.maxInt(usize);
                        if (tgt >= p.words.len) return .{ .rlo = c.rlo, .steps = steps };
                        pc = tgt;
                    } else pc += 4;
                    continue;
                }
                if (cls == 0x12) {
                    // compare-and-jump (JMP_BOOL / JMP_CMP / JMP_CMP_IN): the DLL handler returns the target or 0 and never touches RLO;
                    // here the handler reports "jump" in RLO and the previous RLO is restored
                    const target = blob[0];
                    const saved = c.rlo;
                    invoke(handler, c, refs[0..n]) catch |e| { if (e == error.Unimplemented) last_unimpl = id; return .{ .rlo = c.rlo, .fault = e, .steps = steps }; };
                    const taken = c.rlo;
                    c.rlo = saved;
                    pc = if (taken) target else pc + 3;
                    continue;
                }
                invoke(handler, c, refs[0..n]) catch |e| { if (e == error.Unimplemented) last_unimpl = id; return .{ .rlo = c.rlo, .fault = e, .steps = steps }; };
                pc += if (cls == 0x05 or cls == 0x08 or cls == 0x09) 4 else 3;
            },
            0x0a => {
                // CALL_FRAME_CLEAR: [cls|sac, 107], no operand blob
                invoke(handlerFor(p.words[pc + 1]), c, refs[0..0]) catch |e| return .{ .rlo = c.rlo, .fault = e, .steps = steps };
                pc += 2;
            },
            0x0f => pc = p.words[pc + 1],
            0x10 => pc = if (c.rlo) p.words[pc + 1] else pc + 2,
            0x11 => pc = if (!c.rlo) p.words[pc + 1] else pc + 2,
            0x14 => {
                c.rlo = true;
                pc += 1;
            },
            0x15 => {
                c.rlo = false;
                pc += 1;
            },
            0x16 => {
                c.rlo = !c.rlo;
                pc += 1;
            },
            0x17 => pc += 1,
            0xff => {
                const d: i32 = @as(i32, @bitCast(w << 8)) >> 8;
                pc = @intCast(@as(i64, @intCast(pc + 1)) + d);
            },
            else => return .{ .rlo = c.rlo, .fault = error.Unimplemented, .steps = steps },
        }
    }
}
