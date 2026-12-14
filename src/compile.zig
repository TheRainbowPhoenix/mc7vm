//! MC7+ -> threaded-code record stream, the same structure the vPLC DLL's `mc7p_compile_block` produces.
//!
//! Layout (all u32 words, little endian):
//!   word 0                      0x02000000   stream header
//!   records                     class = top byte, low 24 bits = source byte offset (class 0x10..0x17 or'd with 0x5a0000)
//!     0x03  tail                0x03000000 | code_length
//!     0x05  conditional call    [cls|sac, 1, slotoff, template_id]               (S_BOOL / R_BOOL)
//!     0x06  call                [cls|sac, slotoff, template_id]
//!     0x0b  return-style call   [cls|sac, slotoff, template_id, skip]            (RET / RET_RLO)
//!     0x0c  loop-guarded jump   [cls|sac, slotoff, template_id]                   (backward JMP)
//!     0x0f  jump                [cls|sac, target]  0x10 jump if RLO, 0x11 jump if !RLO
//!     0x12  compare-and-jump    [cls|sac, slotoff, template_id]                  (JMP_CMP)
//!     0x14/15/16                SET / CLR / NOT of RLO (one word)
//!     0x17  label / nop marker  (one word)
//!     0xff  chunk link          relative jump (dwords, 24-bit signed) to the next chunk
//!   `slotoff` is the byte distance from the word following the template-id word to a 32-bit pointer slot at
//!   the end of the 0x400-byte chunk; the slot holds the offset of the operand blob in the blob arena.
//! Operand blob: [target?][source offset][count | write<<16][descriptor bytes (4 per dword, at least one)][payloads]
const std = @import("std");
const dec = @import("decode.zig");
const enc = @import("gen/enc.zig");
const tmpl = @import("gen/tmpl.zig");
const select = @import("select.zig");

pub const chunk_words: usize = 256;
pub var debug: bool = false;

pub const Status = struct { code: u8 = 0, detail: u8 = 0 };

pub const Compiled = struct {
    /// code arena: chunks of `chunk_words` words (chunk 0 starts at word 0 with the 0x02000000 header)
    words: []u32,
    blobs: []u32,
    /// number of words used by the first chunk stream up to and including the tail (single-chunk programs)
    stream_len: usize,
    status: Status = .{},
    code_len: u32 = 0,
    fail_op: u16 = 0,
    pub fn deinit(self: *Compiled, a: std.mem.Allocator) void {
        a.free(self.words);
        a.free(self.blobs);
    }
};

pub const Opts = struct {
    /// byte offset base for descriptors on I/Q/M areas (descriptor form 0x2s stores (area<<24)|byte)
    strict_types: bool = true,
};

const Fixup = struct { word: u32, label: u64, sac: u32 };

pub const CompileError = error{OutOfMemory};

const Emit = struct {
    a: std.mem.Allocator,
    words: std.ArrayList(u32) = .empty,
    blobs: std.ArrayList(u32) = .empty,
    chunk_base: usize = 0,
    chunk_recs: usize = 0, // record words used in current chunk
    chunk_slots: usize = 0,
    labels: std.AutoHashMapUnmanaged(u64, u32) = .empty,
    fixups: std.ArrayList(Fixup) = .empty,

    fn deinit(self: *Emit) void {
        self.words.deinit(self.a);
        self.blobs.deinit(self.a);
        self.labels.deinit(self.a);
        self.fixups.deinit(self.a);
    }

    fn newChunk(self: *Emit) !void {
        const base = self.words.items.len;
        try self.words.appendNTimes(self.a, 0, chunk_words);
        self.chunk_base = base;
        self.chunk_recs = 0;
        self.chunk_slots = 0;
    }

    /// make sure `rec_words` + `nslots` fit in the current chunk (plus the 4-byte chunk link), else link a new chunk.
    fn reserve(self: *Emit, rec_words: usize, nslots: usize) !void {
        const used = self.chunk_recs + self.chunk_slots;
        if ((used + rec_words + nslots + 1) * 4 > chunk_words * 4) {
            const jump_at = self.chunk_base + self.chunk_recs;
            const next_base = self.words.items.len;
            // relative to the word after the link, in dwords
            const disp: i64 = @as(i64, @intCast(next_base)) - @as(i64, @intCast(jump_at + 1));
            self.words.items[jump_at] = 0xff000000 | (@as(u32, @bitCast(@as(i32, @intCast(disp)))) & 0xffffff);
            try self.newChunk();
        }
    }

    fn put(self: *Emit, w: u32) void {
        self.words.items[self.chunk_base + self.chunk_recs] = w;
        self.chunk_recs += 1;
    }

    fn here(self: *const Emit) u32 {
        return @intCast(self.chunk_base + self.chunk_recs);
    }

    fn allocSlot(self: *Emit, blob_off: u32) u32 {
        const idx = self.chunk_base + chunk_words - 1 - self.chunk_slots;
        self.words.items[idx] = blob_off;
        self.chunk_slots += 1;
        return @intCast(idx);
    }

    /// slot offset field for a record whose template-id word is at `id_word` (global index)
    fn slotOff(slot_word: u32, id_word: u32) u32 {
        return (slot_word - (id_word + 1)) * 4;
    }

    fn blobOff(self: *const Emit) u32 {
        return @intCast(self.blobs.items.len);
    }
};

fn sizeCode(t: u8) ?u8 {
    return switch (t) {
        dec.OT.Bool => 0,
        dec.OT.Byte, dec.OT.Char, dec.OT.SInt, dec.OT.USInt => 1,
        dec.OT.Word, dec.OT.Int, dec.OT.UInt => 2,
        dec.OT.DWord, dec.OT.DInt, dec.OT.UDInt, dec.OT.Real => 4,
        dec.OT.LWord, dec.OT.LInt, dec.OT.ULInt, dec.OT.LReal => 8,
        else => null,
    };
}

fn areaWire(area: u16) ?u8 {
    return switch (area) {
        dec.Area.Input => 0x81,
        dec.Area.Output => 0x82,
        dec.Area.Memory => 0x83,
        dec.Area.Data => 0x84, // DB register
        dec.Area.XData, dec.Area.Father => 0x85, // DI register (instance data)
        dec.Area.Local, dec.Area.TsLocal => 0x86,
        else => null,
    };
}

pub const Unsupported = error{ UnsupportedForm, UnsupportedType };

const Enc1 = struct { desc: u8, n: u8, pay: [2]u32 };

fn encodeOperand(o: dec.Operand, t: ?u8, raw: bool, iec_size: u8) Unsupported!Enc1 {
    if (iec_size != 0 and o.kind == .mem and o.area == dec.Area.Local) {
        return Enc1{ .desc = 0x40 | iec_size, .n = 1, .pay = .{ @intCast(o.off / 8), 0 } };
    }
    if (raw and o.kind == .mem and o.dt != dec.OT.Bool) {
        const aw = areaWire(o.area) orelse return error.UnsupportedForm;
        const sz = sizeCode(t orelse o.dt) orelse return error.UnsupportedType;
        return Enc1{ .desc = sz, .n = 1, .pay = .{ (@as(u32, aw) << 24) | @as(u32, @intCast(o.off)), 0 } };
    }
    switch (o.kind) {
        .imm => {
            if (o.cx != .none) return error.UnsupportedForm;
            const ty = t orelse o.dt;
            const sz = sizeCode(ty) orelse return error.UnsupportedType;
            var r = Enc1{ .desc = 0xb0 | sz, .n = 1, .pay = .{ 0, 0 } };
            if (ty == dec.OT.Bool) {
                r.pay[0] = if (o.value != 0) 0x80 else 0;
                return r;
            }
            var bytes: [8]u8 = @splat(0);
            var v = o.value;
            if (o.is_real and sz == 4 and o.dt == dec.OT.LReal) v >>= 32;
            // a short (<=4 byte) real literal is stored top-aligned in 32 bits; an LReal operand needs the 64-bit pattern
            if (o.is_real and sz == 8 and o.dt == dec.OT.Real) v <<= 32;
            var i: usize = 0;
            while (i < sz) : (i += 1) bytes[i] = @truncate(v >> @intCast(8 * (sz - 1 - i)));
            r.pay[0] = std.mem.readInt(u32, bytes[0..4], .little);
            if (sz == 8) {
                r.pay[1] = std.mem.readInt(u32, bytes[4..8], .little);
                r.n = 2;
            }
            return r;
        },
        .mem => {
            const aw = areaWire(o.area) orelse return error.UnsupportedForm;
            if (o.dt == dec.OT.Bool) {
                return Enc1{ .desc = 0, .n = 1, .pay = .{ (@as(u32, aw) << 24) | @as(u32, @intCast(o.off & 0xffffff)), 0 } };
            }
            if (o.off % 8 != 0) return error.UnsupportedForm;
            const ty = t orelse o.dt;
            const sz = sizeCode(ty) orelse return error.UnsupportedType;
            const byte: u32 = @intCast(o.off / 8);
            if (aw == 0x86) return Enc1{ .desc = 0x40 | sz, .n = 1, .pay = .{ byte, 0 } };
            return Enc1{ .desc = 0x20 | sz, .n = 1, .pay = .{ (@as(u32, aw) << 24) | byte, 0 } };
        },
        .db => {
            // absolute DB access: DB number rides in a second payload word (descriptor 0x6x)
            if (o.range != dec.Area.Data) return error.UnsupportedForm;
            if (o.dt == dec.OT.Bool) return Enc1{ .desc = 0x60, .n = 2, .pay = .{ @intCast(o.off), o.num } };
            if (o.off % 8 != 0) return error.UnsupportedForm;
            const sz = sizeCode(t orelse o.dt) orelse return error.UnsupportedType;
            return Enc1{ .desc = 0x60 | sz, .n = 2, .pay = .{ @intCast(o.off / 8), o.num } };
        },
        else => return error.UnsupportedForm,
    }
}

const Parts = struct {
    types: [4]u8 = .{ 0, 0, 0, 0 },
    ntypes: usize = 0,
    cond: ?u16 = null,
    idents: [16]struct { o: dec.Operand, t: ?u8, w: bool, mode: u8 = 0 } = undefined,
    nidents: usize = 0,
    any_write: bool = false,
    has_array: bool = false,
};

fn splitOperands(e: enc.Enc, ops: []const dec.Operand) Parts {
    var p = Parts{};
    var oi: usize = 0;
    var nparams: usize = 0;
    for (e.params) |q| if (q.kind != .flag) {
        nparams += 1;
    };
    oi = 0;
    p.ntypes = 0;
    var pidx: usize = 0;
    for (e.params) |q| {
        if (q.kind == .flag) continue;
        defer pidx += 1;
        switch (q.kind) {
            .type_, .coding => {
                if (oi < ops.len) {
                    if (p.ntypes < 4) {
                        p.types[p.ntypes] = ops[oi].dt;
                        p.ntypes += 1;
                    }
                    oi += 1;
                }
            },
            .cond => {
                if (oi < ops.len) {
                    p.cond = @intCast(ops[oi].value);
                    oi += 1;
                }
            },
            .ident => {
                const last = pidx == nparams - 1;
                var count: usize = 1;
                if (last and e.multi) count = ops.len - oi;
                var c: usize = 0;
                while (c < count and oi < ops.len) : (c += 1) {
                    if (p.nidents < p.idents.len) {
                        const t: ?u8 = if (q.ref >= 0) (if (@as(usize, @intCast(q.ref)) < p.ntypes) p.types[@intCast(q.ref)] else null) else (if (q.predef != 255) q.predef else null);
                        const w = q.dir & 2 != 0;
                        p.idents[p.nidents] = .{ .o = ops[oi], .t = t, .w = w, .mode = q.mode };
                        p.nidents += 1;
                        if (w) p.any_write = true;
                        if (q.mode == 16) p.has_array = true;
                    }
                    oi += 1;
                }
            },
            .flag => {},
        }
    }
    return p;
}

fn rowOf(op: u16) ?*const tmpl.Row {
    for (&tmpl.rows) |*r| if (r.op == op) return r;
    return null;
}

pub fn condClass(c: u16) ?u8 {
    return switch (c) {
        9 => 1,
        10 => 2,
        11 => 3,
        12 => 4,
        13 => 5,
        14 => 6,
        else => null,
    };
}

fn opIs(op: u16, comptime name: []const u8) bool {
    return op == @intFromEnum(@field(enc.Op, name));
}

fn isBlockOp(op: u16) bool {
    return opIs(op, "ADD_BLOCK") or opIs(op, "MOVE_BLOCK") or opIs(op, "FILL_BLOCK");
}

fn convCode(t: u8) u8 {
    return switch (t) {
        dec.OT.Int => 1,
        dec.OT.DInt => 2,
        dec.OT.SInt => 6,
        dec.OT.UInt => 4,
        dec.OT.UDInt => 5,
        dec.OT.USInt => 3,
        dec.OT.LInt => 7,
        dec.OT.Real => 8,
        dec.OT.LReal => 9,
        else => 0,
    };
}

fn buildBlob(em: *Emit, s: dec.Stmt, p: Parts, target: ?u32, skip_last_ident: bool) Unsupported!u32 {
    const off = em.blobOff();
    const n = if (skip_last_ident and p.nidents > 0) p.nidents - 1 else p.nidents;
    // collect encodings first (so errors leave the arena untouched)
    var encs: [16]Enc1 = undefined;
    for (0..n) |i| {
        const id = p.idents[i];
        const iec: u8 = if (id.mode == 15) 3 * (sizeCode(if (p.ntypes > 0) p.types[0] else 0) orelse return error.UnsupportedType) else 0;
        encs[i] = try encodeOperand(id.o, id.t, p.has_array or isBlockOp(s.op), iec);
    }
    if (target) |t| em.blobs.append(em.a, t) catch return error.UnsupportedForm;
    var wmask: u32 = 0;
    for (0..p.nidents) |i| if (p.idents[i].w) {
        wmask |= @as(u32, 1) << @intCast(i);
    };
    const wr: u32 = wmask << 16;
    em.blobs.append(em.a, s.sac) catch return error.UnsupportedForm;
    em.blobs.append(em.a, @as(u32, @intCast(n)) | wr) catch return error.UnsupportedForm;
    const nd = @max(1, (n + 3) / 4);
    var d: usize = 0;
    while (d < nd) : (d += 1) {
        var w: u32 = 0;
        var k: usize = 0;
        while (k < 4) : (k += 1) {
            const idx = d * 4 + k;
            if (idx < n) w |= @as(u32, encs[idx].desc) << @intCast(8 * k);
        }
        if (d == 0 and opIs(s.op, "CONVERT") and n == 2 and p.ntypes >= 2) {
            w |= @as(u32, convCode(p.types[0])) << 16;
            w |= @as(u32, convCode(p.types[1])) << 24;
        }
        em.blobs.append(em.a, w) catch return error.UnsupportedForm;
    }
    for (0..n) |i| {
        em.blobs.append(em.a, encs[i].pay[0]) catch return error.UnsupportedForm;
        if (encs[i].n == 2) em.blobs.append(em.a, encs[i].pay[1]) catch return error.UnsupportedForm;
    }
    return off;
}

fn fail(code: u8, detail: u8) Status {
    return .{ .code = code, .detail = detail };
}

/// Compile a decoded program.  On a compile error `status` is set and the arenas are empty.
pub fn compile(a: std.mem.Allocator, prog: *const dec.Program, code_len: usize) CompileError!Compiled {
    var em = Emit{ .a = a };
    defer em.deinit();
    try em.newChunk();
    em.put(0x02000000);
    var status = Status{};
    var fail_op: u16 = 0;

    stmts: for (prog.stmts) |s| {
        const row = rowOf(s.op);
        const ops = prog.ops(s);
        const e = enc.encs[s.op] orelse {
            status = fail(3, 0);
            break :stmts;
        };
        const sac: u32 = s.sac;
        fail_op = s.op;
        // ---- markers / RLO ops
        if (opIs(s.op, "NOP") or opIs(s.op, "LABEL")) {
            try em.reserve(1, 0);
            if (opIs(s.op, "LABEL") and ops.len > 0) try em.labels.put(a, ops[ops.len - 1].value, em.here());
            em.put(0x175a0000 | sac);
            continue;
        }
        if (opIs(s.op, "SET_RLO")) { try em.reserve(1, 0); em.put(0x145a0000 | sac); continue; }
        if (opIs(s.op, "CLR_RLO")) { try em.reserve(1, 0); em.put(0x155a0000 | sac); continue; }
        if (opIs(s.op, "NOT")) { try em.reserve(1, 0); em.put(0x165a0000 | sac); continue; }
        if (opIs(s.op, "JMP")) {
            if (ops.len == 0) { status = fail(0x10, 1); break :stmts; }
            const lab = ops[ops.len - 1].value;
            const cond = s.flags & (1 << 2) != 0; // COND flag
            const neg = s.flags & (1 << 1) != 0; // NEGATED flag
            if (em.labels.get(lab)) |tgt| {
                // backward jump goes through the loop-guard template (id 977)
                var p = Parts{};
                p.any_write = false;
                try em.reserve(3, 1);
                const boff = em.blobOff();
                try em.blobs.append(a, tgt);
                try em.blobs.append(a, sac);
                try em.blobs.append(a, 0);
                try em.blobs.append(a, 0);
                em.put(0x0c000000 | sac);
                const slot_at = em.chunk_slots;
                _ = slot_at;
                const slot = em.allocSlot(boff);
                em.put(Emit.slotOff(slot, em.here() + 1));
                em.put(977);
                continue;
            }
            try em.reserve(2, 0);
            const cls: u32 = if (cond) (if (neg) 0x115a0000 else 0x105a0000) else 0x0f000000;
            em.put(cls | sac);
            try em.fixups.append(a, .{ .word = em.here(), .label = lab, .sac = sac });
            em.put(0);
            continue;
        }
        const parts = splitOperands(e, ops);
        // ---- template selection
        const row_ptr = row orelse {
            status = fail(3, 0);
            break :stmts;
        };
        var tid: i32 = -1;
        {
            const t1: ?u8 = if (parts.ntypes == 0) null else if (opIs(s.op, "CONVERT")) parts.types[parts.ntypes - 1] else parts.types[0];
            const t2: ?u8 = if (parts.ntypes > 1) parts.types[1] else null;
            const cc: ?u8 = if (parts.cond) |c| condClass(c) else null;
            tid = select.selectTemplate(row_ptr, t1, t2, cc) orelse 0;
        }
        if (tid == -1) {
            if (debug) std.debug.print("  select -1: op {s} ntypes {d} types {any}\n", .{ e.name, parts.ntypes, parts.types });
            status = fail(5, 1);
            break :stmts;
        }
        if (tid < 0) {
            status = fail(3, 0);
            break :stmts;
        }
        const id: u32 = @intCast(tid);
        // ---- record shape per emitter class
        if (opIs(s.op, "JMP_CMP")) {
            if (ops.len == 0) { status = fail(0x10, 1); break :stmts; }
            const lab = ops[ops.len - 1].value;
            try em.reserve(3, 1);
            const boff = buildBlob(&em, s, parts, 0, true) catch {
                status = fail(7, 1);
                break :stmts;
            };
            // the leading blob dword is the jump target: patched below via a blob fixup
            const first_here = em.here();
            em.put(0x125a0000 | sac);
            const slot = em.allocSlot(boff);
            em.put(Emit.slotOff(slot, em.here() + 1));
            em.put(id);
            try em.fixups.append(a, .{ .word = boff | 0x80000000, .label = lab, .sac = first_here });
            continue;
        }
        const kind: enum { call, cond_call, ret } = if (id == 12 or id == 13) .cond_call else if (opIs(s.op, "RET") or opIs(s.op, "RET_RLO")) .ret else .call;
        const rec_words: usize = switch (kind) {
            .call => 3,
            .cond_call, .ret => 4,
        };
        try em.reserve(rec_words, 1);
        const boff = buildBlob(&em, s, parts, null, false) catch |err| {
            if (debug) {
                std.debug.print("  blob fail {s} {s}\n", .{ e.name, @errorName(err) });
                for (ops) |o| std.debug.print("    kind {s} area {d} off {d} dt {d} val {d}\n", .{ @tagName(o.kind), o.area, o.off, o.dt, o.value });
            }
            status = if (err == error.UnsupportedType) fail(5, 1) else fail(7, 1);
            break :stmts;
        };
        switch (kind) {
            .call => {
                em.put(0x06000000 | sac);
                const slot = em.allocSlot(boff);
                em.put(Emit.slotOff(slot, em.here() + 1));
                em.put(id);
            },
            .cond_call => {
                em.put(0x05000000 | sac);
                em.put(1);
                const slot = em.allocSlot(boff);
                em.put(Emit.slotOff(slot, em.here() + 1));
                em.put(id);
            },
            .ret => {
                em.put(0x0b000000 | sac);
                const slot = em.allocSlot(boff);
                em.put(Emit.slotOff(slot, em.here() + 1));
                em.put(id);
                em.put(if (opIs(s.op, "RET_RLO")) 0x00ffffff else 2);
            },
        }
    }

    if (status.code == 0) {
        try em.reserve(1, 0);
        em.put(0x03000000 | @as(u32, @intCast(code_len)));
        // resolve fixups
        for (em.fixups.items) |f| {
            const tgt = em.labels.get(f.label) orelse {
                status = fail(0x17, 0);
                break;
            };
            if (f.word & 0x80000000 != 0) {
                em.blobs.items[f.word & 0x7fffffff] = tgt;
            } else em.words.items[f.word] = tgt;
        }
    }
    if (status.code != 0) {
        return .{ .words = try a.alloc(u32, 0), .blobs = try a.alloc(u32, 0), .stream_len = 0, .status = status, .code_len = @intCast(code_len), .fail_op = fail_op };
    }
    const words = try em.words.toOwnedSlice(a);
    const blobs = try em.blobs.toOwnedSlice(a);
    return .{ .words = words, .blobs = blobs, .stream_len = 0, .status = status, .code_len = @intCast(code_len) };
}
