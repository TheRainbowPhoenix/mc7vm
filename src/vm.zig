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
};

/// Operand reference decoded from an operand blob.
pub const Ref = struct {
    kind: enum { bit, mem, imm } = .mem,
    area: u16 = 0, // see Memory.area
    off: u32 = 0, // byte offset (mem) or bit address (bit)
    size: u8 = 0, // bytes
    imm: u64 = 0,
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
    /// remaining step budget (native backend)
    budget: u64 = std.math.maxInt(u64),
    /// Status-word bits.  NOT observable on the reference DLL (its templates never raise OV/OS in the corpus), so these
    /// follow the Python VM / S7 semantics: OV+OS (OS sticky) and BR=false on division by zero, OV+OS on float domain
    /// errors (SQRT<0, LN<=0, ASIN/ACOS outside [-1,1], EXP overflow).  Carried across basic blocks by the program executor.
    br: bool = true,
    ov: bool = false,
    os: bool = false,
};

pub const Handler = *const fn (*Ctx, []const Ref) Fault!void;

// ---------------------------------------------------------------- operand access

fn sizeOf(code: u8) u8 {
    return code;
}

/// Parse the operand list of a blob (skipping `lead` leading words).
pub fn parseBlob(blob: []const u32, lead: usize, out: []Ref) usize {
    const hdr = blob[lead + 1];
    const cnt: usize = hdr & 0xffff;
    const nd = @max(1, (cnt + 3) / 4);
    var pi: usize = lead + 2 + nd;
    var n: usize = 0;
    var i: usize = 0;
    while (i < cnt and n < out.len) : (i += 1) {
        const d: u8 = @truncate(blob[lead + 2 + i / 4] >> @intCast(8 * (i % 4)));
        const p = blob[pi];
        pi += 1;
        var r = Ref{};
        switch (d >> 4) {
            0x0 => {
                if (d == 0) {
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
            0x6 => {
                // absolute DB access (DBPI): payload = byte offset / bit address, next word = DB number
                const dbn: u16 = @truncate(blob[pi]);
                pi += 1;
                r.area = 0x1000 + dbn;
                if (d & 15 == 0) {
                    r.kind = .bit;
                    r.off = p;
                } else {
                    r.kind = .mem;
                    r.off = p;
                    r.size = d & 15;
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
        out[n] = r;
        n += 1;
    }
    return n;
}

inline fn areaSlice(c: *Ctx, area: u16) ![]u8 {
    return c.mem.area(area) orelse error.BadOperand;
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
    if (r.kind != .bit) return error.BadOperand;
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
    const a = try areaSlice(c, r.area);
    const n = @sizeOf(T);
    if (r.off + n > a.len) return error.OutOfRange;
    std.mem.writeInt(U, a[r.off..][0..n], @bitCast(v), .big);
}

fn getF(comptime T: type, c: *Ctx, r: Ref) Fault!T {
    const U = @Int(.unsigned, @bitSizeOf(T));
    return daz(T, @as(T, @bitCast(try getInt(U, c, r))));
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

const Op = enum { ld, ldn, a, an, o, on, x, xn, st, stn, set, clr, s, r, ld_cmp, a_cmp, o_cmp, x_cmp, move, add, sub, mul, div, mod, neg, abs, min, max, and_, or_, xor_, convert, bit_ld, bit_set, bit_st, bit_get, swap, a_st, st_ld, a_st_ld, move_f, slq, srq, sl, sr, rl, rr, fp, fn_, edge_p, edge_n, st_fp, st_fn, in_, sel, limit, block, math1, rnd, pow_r, zero_dest, rlq, rrq, st_blk, stn_blk, noop, stack_entry, ofi, get_slice, set_slice, crc, fop, cu_iec, cd_iec, s_iec, r_iec, cv, pv, none };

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
        6 => .i8_,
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
            fv = try getF(f32, c, o[1]);
            src_f = true;
        },
        .f64_ => {
            fv = try getF(f64, c, o[1]);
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
    if (x != 0 and !std.math.isNormal(x) and !std.math.isInf(x) and !std.math.isNan(x)) return 0;
    return x;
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
            if (comptime tc == 0) return runNoType(c, o);
            if (comptime Ty(tc) == null) return error.Unimplemented;
            return runTyped(Ty(tc).?, c, o);
        }

        fn runTyped(comptime T: type, c: *Ctx, o: []const Ref) Fault!void {
            switch (op) {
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
                    const x = if (isf) try getF(T, c, o[1]) else try getInt(T, c, o[1]);
                    const y = if (isf) try getF(T, c, o[2]) else try getInt(T, c, o[2]);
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

pub fn handlerFor(id: usize) Handler {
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
        for (row.sel) |s| {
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
            if (tr[2] < max_templates) t[tr[2]] = &Gen(op, @intCast(tr[0]), if (op == .rnd) @intCast(tr[1]) else 0, variant(row.name), row.name).run;
        }
    }
    break :blk t;
};

// ---------------------------------------------------------------- record walker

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
        const w = p.words[pc];
        const cls = w >> 24;
        switch (cls) {
            0x03 => return .{ .rlo = c.rlo, .steps = steps },
            0x05, 0x06, 0x0b, 0x0c, 0x12 => {
                const id_at: usize = switch (cls) {
                    0x05 => pc + 3,
                    else => pc + 2,
                };
                const slot_rel: u32 = p.words[id_at - 1];
                const id = p.words[id_at];
                const slot = id_at + 1 + slot_rel / 4;
                const boff = p.words[slot];
                const lead: usize = if (cls == 0x12 or cls == 0x0c) 1 else 0;
                const blob = p.blobs[boff..];
                const n = parseBlob(blob, lead, &refs);
                c.xdesc = blob[lead + 2];
                if (cls == 0x05) {
                    // S_BOOL / R_BOOL style conditional call: handler decides
                }
                if (id >= max_templates) return .{ .rlo = c.rlo, .fault = error.Unimplemented, .steps = steps };
                const handler = handlerFor(id);
                if (cls == 0x0b) {
                    // RET_RLO (817): return keeping RLO.  RET (816): return with RLO cleared (corpus: m_ret).
                    if (id != 817) c.rlo = false;
                    return .{ .rlo = c.rlo, .steps = steps };
                }
                if (cls == 0x12) {
                    // compare-and-jump: handler sets RLO; jump when RLO
                    const target = blob[0];
                    handler(c, refs[0..n]) catch |e| { if (e == error.Unimplemented) last_unimpl = id; return .{ .rlo = c.rlo, .fault = e, .steps = steps }; };
                    pc = if (c.rlo) target else pc + 3;
                    continue;
                }
                if (cls == 0x0c) {
                    c.loops += 1;
                    pc = blob[0];
                    continue;
                }
                handler(c, refs[0..n]) catch |e| { if (e == error.Unimplemented) last_unimpl = id; return .{ .rlo = c.rlo, .fault = e, .steps = steps }; };
                pc += if (cls == 0x05) 4 else 3;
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
