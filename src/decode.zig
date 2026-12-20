//! MC7+ wire decoder (port of zymatik.mc7plus.asm.disasm, table driven).
//!
//! The wire tables (instruction code bytes, flag bits, type-coding bits, operand modes) are generated
//! from the same enc_table the Python assembler/disassembler use (tools/gen_tables.py).  The output is
//! a flat `Program`: statements + operands, each operand keeping the wire form it was decoded from.
const std = @import("std");
const enc = @import("gen/enc.zig");

pub const OT = struct {
    pub const Void: u8 = 0;
    pub const Bool: u8 = 1;
    pub const Byte: u8 = 2;
    pub const Char: u8 = 3;
    pub const Word: u8 = 4;
    pub const Int: u8 = 5;
    pub const DWord: u8 = 6;
    pub const DInt: u8 = 7;
    pub const Real: u8 = 8;
    pub const String: u8 = 19;
    pub const Pointer: u8 = 20;
    pub const Any: u8 = 22;
    pub const LReal: u8 = 48;
    pub const ULInt: u8 = 49;
    pub const LInt: u8 = 50;
    pub const LWord: u8 = 51;
    pub const USInt: u8 = 52;
    pub const UInt: u8 = 53;
    pub const UDInt: u8 = 54;
    pub const SInt: u8 = 55;
    pub const WString: u8 = 62;
    pub const Undef: u8 = 255;
};

pub const Scope = struct {
    pub const NativeLocal: u8 = 5;
    pub const NativeGlobal: u8 = 6;
    pub const NativeCall: u8 = 7;
    pub const NativeBlock: u8 = 8;
    pub const NativeSystem: u8 = 10;
};

pub const Area = struct {
    pub const Input: u16 = 2;
    pub const Output: u16 = 3;
    pub const Memory: u16 = 4;
    pub const Data: u16 = 5;
    pub const Local: u16 = 7;
    pub const TsLocal: u16 = 77;
};

pub const DecodeError = error{ Disasm, OutOfMemory };

pub const Kind = enum(u8) { imm, mem, slot, ptr, db, ind, type_, cond };

/// One decoded operand.  Field use depends on `kind`:
///  imm : dt, value, is_real, complex (ANY payload / string / raw), cx
///  mem : area (MC7PlusArea), off (BIT offset), dt, hdr (wire header byte: 0x60/0x80 direct, 0xA0/0xA4 address)
///  slot: scope, num, range, dt        ptr: scope, num, area
///  db  : num, off, range(area), dt    ind: base_scope, base_num, type_safe, granted, dt, ind_slot/off
///  type_: dt                          cond: value
pub const Operand = struct {
    kind: Kind,
    dt: u8 = 0,
    value: u64 = 0,
    is_real: bool = false,
    cx: Cx = .none,
    complex: []const u8 = &.{},
    area: u16 = 0,
    off: u64 = 0,
    hdr: u8 = 0,
    scope: u8 = 0,
    num: u32 = 0,
    range: u16 = 0,
    // indirect
    base_scope: u8 = 0,
    base_num: u32 = 0,
    type_safe: bool = false,
    granted: bool = false,
    ind_is_slot: bool = false,
    ind_scope: u8 = 0,
    ind_num: u32 = 0,
    ind_off: u64 = 0,
    /// number of wire bytes the operand occupied
    wire_len: u8 = 0,
};

pub const Cx = enum(u8) { none, bytes, latin1, utf16 };

pub const Stmt = struct {
    op: u16,
    sac: u32,
    len: u32,
    flags: u8,
    first: u32,
    count: u16,
    score: u8 = 0,
};

pub const Program = struct {
    stmts: []Stmt,
    operands: []Operand,
    pub fn deinit(self: *Program, a: std.mem.Allocator) void {
        a.free(self.stmts);
        a.free(self.operands);
    }
    pub fn ops(self: *const Program, s: Stmt) []const Operand {
        return self.operands[s.first .. s.first + s.count];
    }
};

const Reader = struct {
    code: []const u8,
    pos: usize,
    constants: []const u8,
    fn take(self: *Reader, n: usize) DecodeError![]const u8 {
        if (self.pos + n > self.code.len) return error.Disasm;
        const b = self.code[self.pos .. self.pos + n];
        self.pos += n;
        return b;
    }
    fn peek(self: *Reader) i32 {
        return if (self.pos < self.code.len) @as(i32, self.code[self.pos]) else -1;
    }
};

fn be(b: []const u8) u64 {
    var v: u64 = 0;
    for (b) |x| v = (v << 8) | x;
    return v;
}

fn lookup(comptime tbl: anytype, k: u8) ?u16 {
    inline for (tbl) |e| if (e.k == k) return e.v;
    return null;
}

fn decodeImmediate(r: *Reader, predef: u8, final_operand: bool) DecodeError!Operand {
    const start = r.pos;
    const v0 = (try r.take(1))[0];
    var o = Operand{ .kind = .imm };
    if (v0 <= 2) {
        o.dt = if (predef != OT.Undef) predef else OT.DInt;
        o.value = v0;
        o.wire_len = @intCast(r.pos - start);
        return o;
    }
    if (v0 == 3) {
        o.dt = predef;
        o.value = 0xFFFFFFFFFFFFFFFF;
        o.wire_len = 1;
        return o;
    }
    if (v0 == 4) {
        const payload = try r.take(10);
        o.dt = OT.Any;
        o.cx = .bytes;
        o.complex = payload;
        o.wire_len = 11;
        return o;
    }
    const kind = v0 & 0xF8;
    const L: usize = v0 & 7;
    if (kind == 0x30) {
        // 0.0 is `30 00` (the DLL reads L+1 bytes); legacy bare `30` (0.0 followed by an opcode) is still read
        const next_is_opcode = L == 0 and final_operand and r.peek() >= 0xF0 and r.peek() <= 0xFC;
        var payload: []const u8 = &.{};
        if (L > 0 or (r.peek() > 0 or !legacy_real0) and !next_is_opcode) payload = try r.take(L + 1);
        var raw: [8]u8 = @splat(0);
        @memcpy(raw[0..payload.len], payload);
        if (predef == OT.LReal or L + 1 > 4) {
            o.dt = OT.LReal;
            o.value = be(raw[0..8]);
        } else {
            o.dt = OT.Real;
            o.value = be(raw[0..4]);
        }
        o.is_real = true;
        o.wire_len = @intCast(r.pos - start);
        return o;
    }
    if (kind == 0x20 or kind == 0x28) {
        const payload = try r.take(L + 1);
        var v = be(payload);
        if (kind == 0x28) {
            const sh: u7 = @intCast((L + 1) * 8);
            if (sh < 64) v |= @as(u64, 0xFFFFFFFFFFFFFFFF) << @as(u6, @intCast(sh));
        }
        o.dt = predef;
        o.value = v;
        o.wire_len = @intCast(r.pos - start);
        return o;
    }
    return error.Disasm;
}

fn decodeMemory(r: *Reader, dt_out: ?u8) DecodeError!Operand {
    const start = r.pos;
    const hdr = (try r.take(1))[0];
    var o = Operand{ .kind = .mem, .hdr = hdr };
    if ((hdr & 0xF0) == 0xA0) {
        const L: usize = hdr & 3;
        const direct_bit = (hdr & 4) == 0;
        const area_byte = (try r.take(1))[0];
        const off = be(try r.take(L + 1));
        o.area = lookup(enc.area_by_address, area_byte) orelse return error.Disasm;
        o.dt = if (direct_bit) OT.Bool else (dt_out orelse OT.Void);
        o.off = if (direct_bit) off else off * 8;
        o.wire_len = @intCast(r.pos - start);
        return o;
    }
    const kind = hdr & 0xE0;
    if (kind == 0x60 or kind == 0x80) {
        const ad: u8 = (hdr >> 2) & 7;
        const L: usize = hdr & 3;
        const off = be(try r.take(L + 1));
        o.area = lookup(enc.area_by_direct, ad) orelse return error.Disasm;
        const direct_bit = kind == 0x60;
        var dt: u8 = if (direct_bit) OT.Bool else (dt_out orelse OT.Void);
        if (!direct_bit and dt == OT.Bool) dt = OT.Void;
        o.dt = dt;
        o.off = if (direct_bit) off else off * 8;
        o.wire_len = @intCast(r.pos - start);
        return o;
    }
    return error.Disasm;
}

fn decodeNative(r: *Reader) DecodeError!Operand {
    const start = r.pos;
    const hdr = (try r.take(1))[0];
    if (hdr >= 0x08 and hdr <= 0x0F) {
        const code = hdr & 7;
        const area = lookup(enc.area_by_direct, code) orelse return error.Disasm;
        return Operand{ .kind = .ptr, .scope = Scope.NativeSystem, .num = 0, .area = area, .dt = OT.Pointer, .wire_len = 1 };
    }
    if (hdr < 0x40 or hdr > 0x5F) return error.Disasm;
    const loc: u8 = (hdr >> 2) & 7;
    const L: usize = hdr & 3;
    const payload = try r.take(L + 1);
    const number: u32 = @intCast(if (L == 0) (payload[payload.len - 1] >> 2) else (be(payload) >> 2));
    const sc = payload[payload.len - 1] & 3;
    const scope: u8 = switch (sc) {
        0 => Scope.NativeGlobal,
        1 => Scope.NativeLocal,
        2 => Scope.NativeBlock,
        else => Scope.NativeCall,
    };
    var o = Operand{ .kind = .slot, .scope = scope, .num = number, .wire_len = @intCast(r.pos - start) };
    if (loc == 6) {
        o.kind = .ptr;
        o.area = 0;
        o.dt = OT.Pointer;
        return o;
    }
    const rt: [2]u8 = switch (loc) {
        0 => .{ 2, OT.Bool },
        1 => .{ 3, OT.Byte },
        2 => .{ 4, OT.Word },
        3 => .{ 5, OT.DWord },
        4 => .{ 6, OT.LWord },
        5 => .{ 7, OT.Real },
        else => return error.Disasm,
    };
    o.range = rt[0];
    o.dt = rt[1];
    return o;
}

fn decodeDb(r: *Reader, dt_out: ?u8) DecodeError!Operand {
    const start = r.pos;
    const hdr = (try r.take(1))[0];
    const kind = hdr & 0xF8;
    var o = Operand{ .kind = .db };
    if (kind == 0xA8) {
        const L: usize = hdr & 7;
        const payload = try r.take(L + 1);
        o.num = @intCast(be(payload) >> 2);
        o.range = lookup(enc.db_direct_range, payload[payload.len - 1] & 3) orelse return error.Disasm;
        o.dt = dt_out orelse OT.Void;
        o.off = 0;
        o.wire_len = @intCast(r.pos - start);
        return o;
    }
    if (kind == 0xC0 or kind == 0xD0) {
        const L: usize = (hdr >> 2) & 3;
        const L2: usize = hdr & 3;
        const payload = try r.take(L + 1);
        o.num = @intCast(be(payload) >> 2);
        o.range = lookup(enc.db_direct_range, payload[payload.len - 1] & 3) orelse return error.Disasm;
        const off = be(try r.take(L2 + 1));
        const direct_bit = kind == 0xC0;
        o.dt = if (direct_bit) OT.Bool else (dt_out orelse OT.Void);
        o.off = if (direct_bit) off else off * 8;
        o.wire_len = @intCast(r.pos - start);
        return o;
    }
    if (kind == 0xB0 or kind == 0xB8) {
        const L: usize = (hdr >> 2) & 3;
        const L2: usize = hdr & 3;
        const range_code = (try r.take(1))[0];
        const payload = try r.take(L + 1);
        o.num = @intCast(be(payload));
        const off = be(try r.take(L2 + 1));
        o.range = lookup(enc.db_ext_range, range_code) orelse return error.Disasm;
        const direct_bit = kind == 0xB0;
        o.dt = if (direct_bit) OT.Bool else (dt_out orelse OT.Void);
        o.off = if (direct_bit) off else off * 8;
        o.wire_len = @intCast(r.pos - start);
        return o;
    }
    return error.Disasm;
}

fn scopeOf(sc: u8) u8 {
    return switch (sc & 3) {
        0 => Scope.NativeGlobal,
        1 => Scope.NativeLocal,
        2 => Scope.NativeBlock,
        else => Scope.NativeCall,
    };
}

fn decodeIndirect(r: *Reader, dt_out: ?u8) DecodeError!Operand {
    const start = r.pos;
    const hdr = (try r.take(1))[0];
    const kind = hdr & 0xF8;
    if (kind != 0xE0 and kind != 0xE8 and kind != 0xF0 and kind != 0xF8) return error.Disasm;
    const L: usize = (hdr >> 2) & 1;
    const payload = try r.take(L + 1);
    const ptr_no: u32 = @intCast(be(payload) >> 3);
    const access = payload[payload.len - 1] & 7;
    var o = Operand{ .kind = .ind };
    o.base_scope = if (access & 1 != 0) Scope.NativeBlock else Scope.NativeLocal;
    o.base_num = ptr_no;
    o.type_safe = access & 4 != 0;
    o.granted = access & 2 != 0;
    o.dt = if (kind == 0xF0) OT.Bool else (dt_out orelse OT.Void);
    if (kind == 0xE0) {
        const L2: usize = hdr & 3;
        const p2 = try r.take(L2 + 1);
        o.ind_is_slot = true;
        o.ind_num = @intCast(be(p2) >> 2);
        o.ind_scope = scopeOf(p2[p2.len - 1]);
    } else if (kind == 0xE8) {
        o.ind_off = 0;
    } else {
        const L2: usize = hdr & 3;
        const off = be(try r.take(L2 + 1));
        o.ind_off = if (kind == 0xF0) off else off * 8;
    }
    o.wire_len = @intCast(r.pos - start);
    return o;
}

fn decodeImmediateLongRef(r: *Reader, predef: u8) DecodeError!Operand {
    const start = r.pos;
    const hdr = (try r.take(1))[0];
    _ = try r.take(1); // area byte
    const L: usize = hdr & 3;
    const off: usize = @intCast(be(try r.take(L + 1)));
    const buf = r.constants;
    var o = Operand{ .kind = .imm, .dt = predef, .off = off, .wire_len = @intCast(r.pos - start) };
    if (predef == OT.String) {
        const ln: usize = if (off < buf.len) buf[off] else 0;
        o.cx = .latin1;
        o.complex = if (ln != 0 and off + 1 <= buf.len) buf[off + 1 .. @min(buf.len, off + ln)] else &.{};
    } else if (predef == OT.WString) {
        const ln: usize = if (off + 1 < buf.len) buf[off + 1] else 0;
        o.cx = .utf16;
        o.complex = if (ln != 0 and off + 2 <= buf.len) buf[off + 2 .. @min(buf.len, off + 2 + ln * 2)] else &.{};
    } else {
        o.cx = .bytes;
        o.complex = if (off < buf.len) buf[off..] else &.{};
    }
    return o;
}

fn decodeIdent(r: *Reader, p: enc.Param, dt_out: ?u8, final_operand: bool) DecodeError!Operand {
    const h = r.peek();
    if (h < 0) return error.Disasm;
    const hdr: u8 = @intCast(h);
    const mode: u8 = p.mode;
    if (hdr <= 4 or (hdr & 0xF8) == 0x20 or (hdr & 0xF8) == 0x28 or (hdr & 0xF8) == 0x30)
        return decodeImmediate(r, p.predef, final_operand);
    if (hdr >= 0xA4 and hdr <= 0xA7 and dt_out != null and (dt_out.? == OT.String or dt_out.? == OT.WString))
        return decodeImmediateLongRef(r, dt_out.?);
    if (hdr >= 0x40 and hdr <= 0x5F) return decodeNative(r);
    const pointer_mode = mode == @intFromEnum(enc.Mode.pointer_) or mode == @intFromEnum(enc.Mode.sysptr_);
    if (pointer_mode and !(hdr >= 0x60)) return decodeNative(r);
    if ((hdr >= 0x60 and hdr <= 0x9F) or (hdr >= 0xA0 and hdr <= 0xA7)) return decodeMemory(r, dt_out);
    if (hdr >= 0xA8 and hdr <= 0xDF) return decodeDb(r, dt_out);
    if (hdr >= 0xE0) return decodeIndirect(r, dt_out);
    return error.Disasm;
}

fn flagMask(e: enc.Enc, byte: usize) u8 {
    var m: u8 = 0;
    for (e.params) |p| {
        if (p.kind == .flag and p.a == byte) m |= @as(u8, 1) << @intCast(p.b);
    }
    return m;
}

fn codingMask(e: enc.Enc, byte: usize) u8 {
    var m: u8 = 0;
    for (e.params) |p| {
        if (p.kind == .coding and p.a == byte and p.coding.len > 0) {
            var mx: u8 = 0;
            for (p.coding) |c| mx = @max(mx, c.enc);
            const width: u4 = @intCast(8 - @clz(mx));
            const bits: u16 = (@as(u16, 1) << width) - 1;
            m |= @intCast((bits << @as(u4, @intCast(p.b))) & 0xFF);
        }
    }
    return m;
}

fn typeFromByte(b: u8) ?u8 {
    for (enc.data_type_byte) |e| if (e.b == b) return e.t;
    for (enc.block_type_byte) |e| if (e.b == b) return e.t;
    return null;
}

pub const Cand = struct { op: u16, e: *const enc.Enc };

/// All operations whose masked InstrCode matches code[pos..]
pub fn candidates(code: []const u8, pos: usize, out: *std.ArrayList(Cand), a: std.mem.Allocator) !void {
    out.clearRetainingCapacity();
    if (pos >= code.len) return;
    for (&enc.encs, 0..) |*me, i| {
        if (me.*) |*e| {
            if (e.code.len > 0 and pos + e.code.len <= code.len) {
                var ok = true;
                for (e.code, 0..) |want, k| {
                    const got = code[pos + k];
                    const mask = flagMask(e.*, k) | codingMask(e.*, k);
                    if ((got & ~mask) != want) {
                        ok = false;
                        break;
                    }
                }
                if (ok) try out.append(a, .{ .op = @intCast(i), .e = e });
            }
        }
    }
}

const Best = struct { end: usize, score: u32, op: u16, ops: std.ArrayList(Operand), e: *const enc.Enc };

fn tryCandidate(a: std.mem.Allocator, c: Cand, code: []const u8, pos: usize, constants: []const u8, ops: *std.ArrayList(Operand)) !?usize {
    const e = c.e;
    var r = Reader{ .code = code, .pos = pos + e.code.len, .constants = constants };
    var pending: ?u8 = null;
    var multiple_count: ?u64 = null;
    var dt_out: ?u8 = null;
    // non-flag params in order
    var nparams: usize = 0;
    for (e.params) |p| if (p.kind != .flag) {
        nparams += 1;
    };
    var pidx: usize = 0;
    for (e.params) |p| {
        if (p.kind == .flag) continue;
        defer pidx += 1;
        if (p.kind == .type_ or p.kind == .coding) {
            if (p.kind == .coding and p.coding.len > 0) {
                var mx: u8 = 0;
                for (p.coding) |cd| mx = @max(mx, cd.enc);
                const width: u4 = @intCast(8 - @clz(mx));
                const mask: u16 = (@as(u16, 1) << width) - 1;
                const bits: u8 = @intCast((@as(u16, code[pos + p.a]) >> @as(u4, @intCast(p.b))) & mask);
                var found: ?u8 = null;
                for (p.coding) |cd| if (cd.enc == bits and found == null) {
                    found = cd.t; // first match: several types can share a coding value (STR_LEN: String / 3 / 2 all 0)
                };
                if (found == null) return null;
                try ops.append(a, .{ .kind = .type_, .dt = found.? });
                pending = found.?;
                continue;
            }
            const tb = (r.take(1) catch return null)[0];
            const tt = typeFromByte(tb) orelse return null;
            try ops.append(a, .{ .kind = .type_, .dt = tt });
            pending = null;
            continue;
        }
        if (p.kind == .cond) {
            const cb = (r.take(1) catch return null)[0];
            if (cb >= 32) return null;
            try ops.append(a, .{ .kind = .cond, .value = enc.cond_by_rel[cb] });
            continue;
        }
        // ident
        dt_out = null;
        if (p.ref != -1) {
            if (pending) |pp| dt_out = pp;
        } else {
            dt_out = p.predef;
        }
        var repeat: u64 = 1;
        const is_repeat = e.multi and pidx == nparams - 1;
        if (is_repeat and multiple_count != null) repeat = multiple_count.?;
        var rep: u64 = 0;
        while (rep < repeat) : (rep += 1) {
            const is_final = pidx == nparams - 1 and rep == repeat - 1;
            const op = decodeIdent(&r, p, dt_out, is_final) catch return null;
            try ops.append(a, op);
        }
        if (p.mode == @intFromEnum(enc.Mode.len_) and ops.items.len > 0) {
            const last = ops.items[ops.items.len - 1];
            if (last.kind == .imm) multiple_count = last.value;
        }
        // a STRING/WSTRING type stays valid for the next ident too (LD_CMP_STR compares two strings of one type)
        if (pending) |pp| {
            if (pp != OT.String and pp != OT.WString) pending = null;
        }
    }
    return r.pos;
}

fn flagsOf(e: enc.Enc, code: []const u8, pos: usize) u8 {
    var f: u8 = 0;
    for (e.params) |p| if (p.kind == .flag) {
        if (pos + p.a < code.len and (code[pos + p.a] >> @intCast(p.b)) & 1 != 0) f |= @as(u8, 1) << @intCast(p.flag);
    };
    return f;
}

fn flagScore(e: enc.Enc, code: []const u8, pos: usize) u32 {
    // sum popcount(code[pos+bp] & mask) over distinct byte positions
    var s: u32 = 0;
    var seen: [8]bool = @splat(false);
    for (e.params) |p| if (p.kind == .flag) {
        if (p.a < 8 and !seen[p.a]) {
            seen[p.a] = true;
            if (pos + p.a < code.len) s += @popCount(code[pos + p.a] & flagMask(e, p.a));
        }
    };
    return s;
}

/// Decode one statement (all candidate encodings are tried; the longest valid one wins, ties by flag score).
pub fn decodeStatement(a: std.mem.Allocator, code: []const u8, pos: usize, constants: []const u8, out_ops: *std.ArrayList(Operand)) DecodeError!Stmt {
    var cands = std.ArrayList(Cand).empty;
    defer cands.deinit(a);
    try candidates(code, pos, &cands, a);
    var best_end: usize = 0;
    var best_score: u32 = 0;
    var best_op: ?Cand = null;
    var best_ops = std.ArrayList(Operand).empty;
    defer best_ops.deinit(a);
    var tmp = std.ArrayList(Operand).empty;
    defer tmp.deinit(a);
    for (cands.items) |c| {
        tmp.clearRetainingCapacity();
        const end_opt = try tryCandidate(a, c, code, pos, constants, &tmp);
        if (end_opt) |end| {
            const score = flagScore(c.e.*, code, pos);
            if (best_op == null or end > best_end or (end == best_end and score > best_score)) {
                best_op = c;
                best_end = end;
                best_score = score;
                best_ops.clearRetainingCapacity();
                try best_ops.appendSlice(a, tmp.items);
            }
        }
    }
    const bo = best_op orelse return error.Disasm;
    const first: u32 = @intCast(out_ops.items.len);
    try out_ops.appendSlice(a, best_ops.items);
    return Stmt{
        .op = bo.op,
        .sac = @intCast(pos),
        .len = @intCast(best_end - pos),
        .flags = flagsOf(bo.e.*, code, pos),
        .first = first,
        .count = @intCast(best_ops.items.len),
        .score = @intCast(@min(best_score, 255)),
    };
}

/// Legacy blobs (old Zymatik encoder) hold a bare `30` for 0.0; new ones hold `30 00` (what the DLL reads).
threadlocal var legacy_real0: bool = false;

pub fn decodeAll(a: std.mem.Allocator, code: []const u8, constants: []const u8) DecodeError!Program {
    legacy_real0 = false;
    return decodeAllInner(a, code, constants) catch {
        legacy_real0 = true;
        defer legacy_real0 = false;
        return decodeAllInner(a, code, constants);
    };
}

fn decodeAllInner(a: std.mem.Allocator, code: []const u8, constants: []const u8) DecodeError!Program {
    var stmts = std.ArrayList(Stmt).empty;
    errdefer stmts.deinit(a);
    var ops = std.ArrayList(Operand).empty;
    errdefer ops.deinit(a);
    var pos: usize = 0;
    while (pos < code.len) {
        const s = try decodeStatement(a, code, pos, constants, &ops);
        try stmts.append(a, s);
        pos += s.len;
    }
    return .{ .stmts = try stmts.toOwnedSlice(a), .operands = try ops.toOwnedSlice(a) };
}

pub fn opName(op: u16) []const u8 {
    return @tagName(@as(enc.Op, @enumFromInt(op)));
}

// ------------------------------------------------------------------ canonical text (cross-checked with Python)
pub fn fmtOperand(w: *std.Io.Writer, o: Operand) !void {
    switch (o.kind) {
        .imm => {
            try w.print("I {d} {d} {d} ", .{ o.dt, o.value, @as(u8, @intFromBool(o.is_real)) });
            switch (o.cx) {
                .none => try w.writeAll("-"),
                .bytes => {
                    try w.writeAll("b");
                    for (o.complex) |b| try w.print("{x:0>2}", .{b});
                },
                .latin1 => {
                    try w.writeAll("s");
                    for (o.complex) |b| try w.print("{x:0>2}", .{b});
                },
                .utf16 => {
                    try w.writeAll("u");
                    for (o.complex) |b| try w.print("{x:0>2}", .{b});
                },
            }
        },
        .mem => try w.print("M {d} {d} {d}", .{ o.area, o.off, o.dt }),
        .slot => try w.print("S {d} {d} {d} {d}", .{ o.scope, o.num, o.range, o.dt }),
        .ptr => try w.print("P {d} {d} {d}", .{ o.scope, o.num, o.area }),
        .db => try w.print("D {d} {d} {d} {d}", .{ o.num, o.off, o.range, o.dt }),
        .ind => {
            try w.print("X {d} {d} {d} {d} {d} {d} | ", .{ o.base_scope, o.base_num, @as(u8, @intFromBool(o.type_safe)), @as(u8, @intFromBool(o.granted)), o.dt, o.area });
            if (o.ind_is_slot) try w.print("S {d} {d}", .{ o.ind_scope, o.ind_num }) else try w.print("I {d}", .{o.ind_off});
        },
        .type_ => try w.print("T {d}", .{o.dt}),
        .cond => try w.print("C {d}", .{o.value}),
    }
}

pub fn fmtStmt(w: *std.Io.Writer, p: *const Program, s: Stmt) !void {
    try w.print("{s} @{d} +{d} [", .{ opName(s.op), s.sac, s.len });
    var first = true;
    var i: u8 = 0;
    while (i < 8) : (i += 1) {
        if (s.flags & (@as(u8, 1) << @intCast(i)) != 0) {
            if (!first) try w.writeAll(",");
            try w.print("{d}", .{i});
            first = false;
        }
    }
    try w.writeAll("] ");
    for (p.ops(s), 0..) |o, k| {
        if (k > 0) try w.writeAll(" ; ");
        try fmtOperand(w, o);
    }
}
