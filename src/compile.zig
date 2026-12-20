//! MC7+ -> threaded-code record stream, the same structure the vPLC DLL's `mc7p_compile_block` produces.
//!
//! Layout (all u32 words, little endian):
//!   word 0                      0x02000000   stream header
//!   records                     class = top byte, low 24 bits = source byte offset (class 0x10..0x17 or'd with 0x5a0000)
//!     0x03  tail                0x03000000 | code_length
//!     0x05  conditional call    [cls|sac, 1, slotoff, template_id]               (S_BOOL / R_BOOL)
//!     0x06  call                [cls|sac, slotoff, template_id]
//!     0x0b  return-style call   [cls|sac, slotoff, template_id, skip]            (RET / RET_RLO)
//!     0x0c  loop-guarded jump   [cls|sac, slotoff, template_id]                   (backward JMP; 0x0d = backward JMP{COND}, 0x0e = negated)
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
/// VM extension switch: IEC timer instructions (see the statement loop)
pub var ext_timers: bool = true;
fn isTimerOp(name: []const u8) bool {
    for ([_][]const u8{ "TON", "TOF", "TP", "TA", "R_TA", "LD_Q", "LDN_Q", "A_Q", "AN_Q", "O_Q", "ON_Q", "X_Q", "XN_Q", "ET" }) |n| if (std.mem.eql(u8, name, n)) return true;
    return false;
}
/// NADDR base set (vm.zig naddrOp): the recorded verdicts (7/1) came from probes whose block header declared no pointer slots; with
/// the slots declared (tools/dllc.py header) the DLL compiles and runs every shape in tools/diff_naddr.py [T]
fn isNaddrBase(name: []const u8) bool {
    for ([_][]const u8{ "NADDR", "NADDR_GRANT", "NADDR_GRANT_LEN", "NADDR_NIL", "NADDR_OFFSET", "NADDR_DB", "MOVE_NADDR", "MOVE_NADDR_GRANT", "IS_NIL", "IS_GRANTED", "MOVE_NADDR_3", "NADDR_DIRECT", "NADDR_AREA", "MOVE_OFFSET", "MOVE_AREA", "MOVE_DBNO", "MOVE_DBLEN", "IS_DB_READONLY", "IS_CLASSIC", "MOVE_NADDR_4", "MOVE_NADDR_5", "MOVE_NADDR_6", "KEEP_GRANTED" }) |n| if (std.mem.eql(u8, name, n)) return true;
    return false;
}
/// true = behave exactly like the DLL's compiler: reject the VM-extension ops (BBOOL family, MOVE_BOOL_18/81, JMP_BBOOL) the DLL has no template for
pub var strict_dll: bool = false;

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
        dec.OT.Byte, dec.OT.Char, dec.OT.SInt, dec.OT.USInt, 40 => 1, // 40 = BBool
        dec.OT.Word, dec.OT.Int, dec.OT.UInt => 2,
        dec.OT.DWord, dec.OT.DInt, dec.OT.UDInt, dec.OT.Real => 4,
        dec.OT.LWord, dec.OT.LInt, dec.OT.ULInt, dec.OT.LReal => 8,
        11 => 4, // Time: IEC timer type parameter (TON :Time)
        64 => 8, // LTime (TON :LTime)
        61 => 2, // WChar (STR_GET / STR_SET / STR_CHAR on WString)
        // operands of the raw compares (*_CMP / JMP_CMP :Offset / ARef / Pointer / Any): descriptor size = byte count (DLL compile) [T]
        80, 38 => if (cmp_raw) 3 else null,
        60 => if (cmp_raw) 4 else null,
        20 => if (cmp_raw) 6 else null,
        22 => if (cmp_raw) 10 else null,
        else => blk: {
            if (debug) std.debug.print("  no size code for type {d}\n", .{t});
            break :blk null;
        },
    };
}

fn areaWire(area: u16) ?u8 {
    return switch (area) {
        dec.Area.Input => 0x81,
        dec.Area.Output => 0x82,
        dec.Area.Memory => 0x83,
        dec.Area.Local, dec.Area.TsLocal => 0x86,
        else => null,
    };
}

pub const Unsupported = error{ UnsupportedForm, UnsupportedType };

var ind_bit_ok: bool = false;
var struct_op: bool = false;
var cmp_raw: bool = false;
const naddr_write_flag: u8 = 0x10;
/// block-call sequence state while compiling (CALL_INDEX .. CALL_EXECUTE .. CALL_FRAME_CLEAR): 0 closed, 1 after CALL_INDEX, 2 after CALL_EXECUTE.
/// The DLL accepts @SC / @PC operands only inside a sequence (elsewhere it silently stops the stream) and rejects mis-ordered sequences (status 67).
var call_state: u8 = 0;
/// the block contains a TIA-style system CALL (`CALL :Block_SFC|SFB idx num`): its parameters travel in the @SC call frame without a
/// CALL_INDEX bracket (PlusExpand ExpandCallBegin), so @SC / @PC operands are accepted anywhere in it [I: DLL acceptance not verified]
var sys_frame: bool = false;

/// Callee table the DLL's compile resolves CALL_INDEX against (`mc7_cursor`, see tools/dllc.py link_table): entry position = the CALL_INDEX index operand;
/// `kind` (2/18 FC-like, 3/19 FB-like, 4, 5) selects the template (1135/1134/1137/1136), `id` goes into the third operand.  null = no table given:
/// every index resolves to an FC-like callee with id index+1.
pub const Callee = struct { hash: u32, kind: u8, id: u16 };
pub var callees: ?[]const Callee = null;
/// second leading blob word (JMP_IN: the return address = word index of the record after the jump)
var pending_ret: ?u32 = null;
const Enc1 = struct { desc: u8, n: u8, pay: [2]u32 };

fn encodeOperand(o: dec.Operand, t: ?u8, raw: bool, iec_size: u8) Unsupported!Enc1 {
    if ((t orelse o.dt) == 0 and o.kind == .mem) {
        // untyped (struct) operand of MOVE_STRUCT / *_CMP_STRUCT: descriptor 0, area byte << 24 | bit address
        // (DLL compile of LD_CMP_STRUCT %LB10 %LB40: 0x86000050 / 0x86000140)
        const aw = areaWire(o.area) orelse return error.UnsupportedForm;
        return Enc1{ .desc = 0, .n = 1, .pay = .{ (@as(u32, aw) << 24) | @as(u32, @intCast(o.off)), 0 } };
    }
    if ((t orelse o.dt) == dec.OT.String or (t orelse o.dt) == dec.OT.WString) {
        // STRING operands (descriptor 9): %L strings carry the raw bit address, literals point into the constant pool (area 8, bit offset)
        if (o.kind == .imm and o.cx == .latin1) return Enc1{ .desc = 0x09, .n = 1, .pay = .{ 0x08000000 | @as(u32, @intCast(o.off * 8)), 0 } };
        if (o.kind == .mem) {
            const aw = areaWire(o.area) orelse return error.UnsupportedForm;
            return Enc1{ .desc = 0x09, .n = 1, .pay = .{ (@as(u32, aw) << 24) | @as(u32, @intCast(o.off)), 0 } };
        }
        if (o.kind != .ind) return error.UnsupportedForm; // string behind a pointer slot: descriptor 0x?9, handled below
    }
    if (iec_size != 0 and o.kind == .mem and o.area == dec.Area.Local) {
        return Enc1{ .desc = 0x40 | iec_size, .n = 1, .pay = .{ @intCast(o.off / 8), 0 } };
    }
    if (iec_size != 0 and o.kind == .mem and o.off % 8 == 0) { // IEC counter/timer struct in %I/%Q/%M: descriptor 0x2s with the area-coded byte address
        const aw = areaWire(o.area) orelse return error.UnsupportedForm;
        return Enc1{ .desc = 0x20 | iec_size, .n = 1, .pay = .{ (@as(u32, aw) << 24) | @as(u32, @intCast(o.off / 8)), 0 } };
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
        .slot => {
            // native slot operand (@SL/@SB: descriptor 0x5s, payload = ctx byte offset; @SG: descriptor 0x0s, area byte 0x93).
            // Bases recovered from the DLL's own compile of @SL.SlotNN.n / @SB.SlotNN.n / @SG.Slot32.n.
            if (o.dt == dec.OT.Bool and (t == null or t.? == dec.OT.Bool)) {
                // bool slots (@SL/@SB/@SG/@SC .SlotBit.n): descriptor 0, payload = area byte << 24 | bit number (recovered from the DLL's compile)
                const ab: u32 = switch (o.scope) {
                    dec.Scope.NativeLocal => 0xa0,
                    dec.Scope.NativeBlock => 0xb0,
                    dec.Scope.NativeGlobal => 0x92,
                    dec.Scope.NativeCall => if (call_state != 0 or sys_frame) @as(u32, 0x94) else return error.UnsupportedForm,
                    else => return error.UnsupportedForm,
                };
                return Enc1{ .desc = 0, .n = 1, .pay = .{ (ab << 24) | o.num, 0 } };
            }
            const sz = sizeCode(t orelse o.dt) orelse return error.UnsupportedType;
            if (sz == 0) return error.UnsupportedForm;
            if (o.range == 7 and sz == 4) {
                // SlotReal is a pool of its own (not an alias of Slot32), 8-byte stride: DLL compile of MOVE :DWord @SL/@SB.SlotReal.n
                // -> 0x19c / 0xc1a + 8n; the call frame is the block frame + 0x1a20 (as for every pool)
                const base: u32 = switch (o.scope) {
                    dec.Scope.NativeLocal => 0x19c,
                    dec.Scope.NativeBlock => 0xc1a,
                    dec.Scope.NativeCall => if (call_state != 0 or sys_frame) @as(u32, 0xc1a + 0x1a20) else return error.UnsupportedForm,
                    else => return error.UnsupportedForm,
                };
                return Enc1{ .desc = 0x54, .n = 1, .pay = .{ base + o.num * 8, 0 } };
            }
            switch (o.scope) {
                dec.Scope.NativeLocal => {
                    const base: u32 = switch (sz) {
                        1 => 0x78,
                        2 => 0x98,
                        4 => 0xd8,
                        else => 0x158,
                    };
                    return Enc1{ .desc = 0x50 | sz, .n = 1, .pay = .{ base + o.num * sz, 0 } };
                },
                dec.Scope.NativeBlock => {
                    const base: u32 = switch (sz) {
                        1 => 0x856,
                        2 => 0x896,
                        4 => 0x916,
                        else => 0xa16,
                    };
                    return Enc1{ .desc = 0x50 | sz, .n = 1, .pay = .{ base + o.num * sz, 0 } };
                },
                dec.Scope.NativeGlobal => {
                    if (sz != 4) return error.UnsupportedForm; // the DLL drops @SG.Slot8/16/64
                    return Enc1{ .desc = 0x04, .n = 1, .pay = .{ 0x93000000 | o.num, 0 } };
                },
                dec.Scope.NativeCall => {
                    // call-frame slots: only inside a CALL_INDEX .. CALL_FRAME_CLEAR sequence (the DLL drops the statement elsewhere)
                    if (call_state == 0 and !sys_frame) return error.UnsupportedForm;
                    const base: u32 = switch (sz) {
                        1 => 0x2276,
                        2 => 0x22b6,
                        4 => 0x2336,
                        else => 0x2436,
                    };
                    return Enc1{ .desc = 0x50 | sz, .n = 1, .pay = .{ base + o.num * sz, 0 } };
                },
                else => return error.UnsupportedForm,
            }
        },
        .ptr => {
            // pointer-slot struct operand (@PL.n / @PB.n as ADDOFF_GRANT dst/src): descriptor 0x51, payload = ctx byte offset of the 52-byte
            // slot struct.  The DLL's compile drops @PG / @PC here (stream ends).
            switch (o.scope) {
                dec.Scope.NativeLocal => return Enc1{ .desc = 0x51, .n = 1, .pay = .{ 456 + 52 * o.num, 0 } },
                dec.Scope.NativeBlock => return Enc1{ .desc = 0x51, .n = 1, .pay = .{ 3350 + 52 * o.num, 0 } },
                dec.Scope.NativeCall => {
                    if (call_state == 0 and !sys_frame) return error.UnsupportedForm;
                    return Enc1{ .desc = 0x51, .n = 1, .pay = .{ 10038 + 52 * o.num, 0 } };
                },
                else => return error.UnsupportedForm,
            }
        },
        .ind => {
            // pointer-slot indirect operand [@PB.n + off] / [@PL.n + off] / [@PB.n + @SL.k].  Recovered from the DLL's compile:
            //   granted (access bit 1): descriptor 0x9s / 0x8s -- payload = CTX BYTE OFFSET of the slot struct (@PB = 3350+52n,
            //     @PL = 456+52n), then the bit offset / the ctx offset of the native slot holding the BE bit index;
            //   not granted: descriptor 0x7s / 0x6s -- payload = slot word (0xA8/0xB8 | 2 if type_safe, | n), then the bit offset / index word.
            // untyped (struct) operand of the *_STRUCT ops: size code 0 (DLL: MOVE_STRUCT [@PL.1 + 0] -> descriptor 0x70 / 0x71 written)
            const sz = (if ((t orelse o.dt) == dec.OT.String or (t orelse o.dt) == dec.OT.WString) @as(u8, 9) else if (struct_op and (t orelse o.dt) == 0) @as(u8, 0) else sizeCode(t orelse o.dt)) orelse return error.UnsupportedType;
            _ = ind_bit_ok; // bit-sized indirect operands: the DLL compiles and runs them ([T] tools/diff_naddr.py LD / A / O / ST on [@PL.0 + bit])
            const blk = o.base_scope == dec.Scope.NativeBlock;
            if (o.granted) {
                const ctxoff: u32 = (if (blk) @as(u32, 3350) else 456) + 52 * o.base_num;
                if (!o.ind_is_slot) return Enc1{ .desc = 0x90 | sz, .n = 2, .pay = .{ ctxoff, @intCast(o.ind_off) } };
                const isz: u32 = 4;
                const idx: u32 = switch (o.ind_scope) {
                    dec.Scope.NativeLocal => 0xd8 + isz * o.ind_num,
                    dec.Scope.NativeBlock => 0x916 + isz * o.ind_num,
                    else => return error.UnsupportedForm,
                };
                return Enc1{ .desc = 0x80 | sz, .n = 2, .pay = .{ ctxoff, idx } };
            }
            const cls: u32 = (if (blk) @as(u32, 0xb8000000) else 0xa8000000) | (if (o.type_safe) @as(u32, 0x02000000) else 0);
            const slotw = cls | o.base_num;
            if (o.ind_is_slot) {
                const iw: u32 = @as(u32, switch (o.ind_scope) {
                    dec.Scope.NativeLocal => 0xa3000000,
                    dec.Scope.NativeBlock => 0xb3000000,
                    dec.Scope.NativeGlobal => 0x93000000,
                    else => return error.UnsupportedForm,
                }) | o.ind_num;
                return Enc1{ .desc = 0x60 | sz, .n = 2, .pay = .{ slotw, iw } };
            }
            return Enc1{ .desc = 0x70 | sz, .n = 2, .pay = .{ slotw, @intCast(o.ind_off) } };
        },
        else => return error.UnsupportedForm,
    }
}

/// Verdict key of a statement: NAME|type params|ident operand types|cond class  (see tools/gen_verdicts.py)
pub var last_key: [160]u8 = undefined;
pub var last_key_len: usize = 0;
pub var record_keys: bool = false;

fn verdictKey(buf: []u8, name: []const u8, p: Parts) []const u8 {
    var w = std.Io.Writer.fixed(buf);
    w.print("{s}|", .{name}) catch return buf[0..0];
    for (p.types[0..p.ntypes], 0..) |t, i| w.print("{s}{d}", .{ if (i > 0) "," else "", t }) catch return buf[0..0];
    w.writeAll("|") catch return buf[0..0];
    for (p.idents[0..p.nidents], 0..) |id, i| w.print("{s}{d}", .{ if (i > 0) "," else "", if (id.o.kind == .imm) @as(u8, 0) else id.o.dt }) catch return buf[0..0];
    w.print("|{d}", .{if (p.cond) |c| (condClass(c) orelse 0) else 0}) catch return buf[0..0];
    return w.buffered();
}

/// Operators the DLL refuses for EVERY operand shape tried (ops corpus: all locals/types; hold-out: %M, %L-bit, immediates): one (status, detail) each.
/// tools: derived by python from the two corpora (see README); generalises the recorded verdict table to forms it was not recorded for.
const never_text = @embedFile("gen/never.txt");
fn neverFor(name: []const u8, has_imm: bool) ?[2]u8 {
    var it = std.mem.splitScalar(u8, never_text, '\n');
    while (it.next()) |line| {
        var f = std.mem.splitScalar(u8, line, '|');
        const n = f.next() orelse continue;
        if (!std.mem.eql(u8, n, name)) continue;
        const st = std.fmt.parseInt(u8, f.next() orelse continue, 10) catch continue;
        const dt = std.fmt.parseInt(u8, f.next() orelse continue, 10) catch continue;
        const sti = std.fmt.parseInt(u8, f.next() orelse continue, 10) catch continue; // status when an immediate operand is present
        const dti = std.fmt.parseInt(u8, f.next() orelse continue, 10) catch continue;
        return if (has_imm) .{ sti, dti } else .{ st, dt };
    }
    return null;
}

const verdict_text = @embedFile("gen/verdicts.txt");
var verdict_map: ?std.StringHashMapUnmanaged([2]u8) = null;

/// DLL compile verdict recorded for exactly this statement shape (status, detail), if the DLL rejected it.
fn verdictFor(key: []const u8) ?[2]u8 {
    if (verdict_map == null) {
        var m: std.StringHashMapUnmanaged([2]u8) = .empty;
        var it = std.mem.splitScalar(u8, verdict_text, '\n');
        while (it.next()) |line| {
            if (line.len == 0) continue;
            var f = std.mem.splitScalar(u8, line, '\t');
            const k = f.next() orelse continue;
            const st = std.fmt.parseInt(u8, f.next() orelse continue, 10) catch continue;
            const dt = std.fmt.parseInt(u8, f.next() orelse continue, 10) catch continue;
            m.put(std.heap.page_allocator, k, .{ st, dt }) catch continue;
        }
        verdict_map = m;
    }
    return verdict_map.?.get(key);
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

/// Byte-backed bool ops (BBOOL family, MOVE_BOOL_18/81, JMP_BBOOL) have no DLL template (the VPLC rejects them): VM EXTENSION, executed with
/// the template of their plain Bool counterpart; a BBool operand is a byte (nonzero = true, written as 0/1).
fn bboolBase(op: u16) u16 {
    const name = @tagName(@as(enc.Op, @enumFromInt(op)));
    if (std.mem.eql(u8, name, "MOVE_BOOL_18") or std.mem.eql(u8, name, "MOVE_BOOL_81")) return @intFromEnum(enc.Op.MOVE_BOOL);
    if (std.mem.eql(u8, name, "JMP_BBOOL")) return @intFromEnum(enc.Op.JMP_BOOL);
    if (std.mem.endsWith(u8, name, "_BBOOL")) {
        var buf: [48]u8 = undefined;
        const stem = name[0 .. name.len - 6];
        const withbool = std.fmt.bufPrint(&buf, "{s}_BOOL", .{stem}) catch return op;
        if (std.meta.stringToEnum(enc.Op, withbool)) |b| if (rowOf(@intFromEnum(b)) != null) return @intFromEnum(b);
        if (std.meta.stringToEnum(enc.Op, stem)) |b| return @intFromEnum(b);
    }
    return op;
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
        dec.OT.SInt => 0, // DLL: SInt is code 0 (blob desc 0x5151 for SInt<-SInt)
        dec.OT.UInt => 4,
        dec.OT.UDInt => 5,
        dec.OT.USInt => 3,
        dec.OT.LInt => 7,
        dec.OT.Real => 8,
        dec.OT.LReal => 9,
        else => 0,
    };
}

/// Operand positions (blob order) where the DLL's compile refuses an immediate: recorded per (operator, position) from tools/gen_constpos.py
/// -- independent of the operand types (verified over every accepted type group), so it generalises where a per-shape table would not.
/// Written operands, the destination array of *_BLOCK ops, CRC data arrays, IEC structs etc.
const constpos_text = @embedFile("gen/constpos.txt");
/// A Bool-typed statement with an immediate operand is refused by the DLL for these operators (hold-out corpus, every immediate position).
fn boolImmStatus(name: []const u8, p: Parts) ?[2]u8 {
    const tab = [_]struct { n: []const u8, v: [2]u8 }{
        .{ .n = "ADDOFF", .v = .{ 7, 1 } },     .{ .n = "ADDOFF_GRANT", .v = .{ 7, 1 } },
        .{ .n = "LD_CMP", .v = .{ 5, 1 } },     .{ .n = "A_CMP", .v = .{ 5, 1 } },
        .{ .n = "O_CMP", .v = .{ 5, 1 } },      .{ .n = "MOVE", .v = .{ 5, 1 } },
        .{ .n = "ST_BLOCK", .v = .{ 5, 2 } },   .{ .n = "STN_BLOCK", .v = .{ 5, 2 } },
    };
    for (tab) |t| {
        if (!std.mem.eql(u8, t.n, name)) continue;
        const is_bool = (p.ntypes > 0 and p.types[0] == dec.OT.Bool) or (std.mem.eql(u8, name, "ADDOFF_GRANT") and p.nidents > 0 and p.idents[0].o.dt == dec.OT.Bool);
        return if (is_bool) t.v else null;
    }
    return null;
}

fn constRejected(name: []const u8, pos: usize) bool {
    var it = std.mem.splitScalar(u8, constpos_text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '|');
        const n = f.next() orelse continue;
        if (!std.mem.eql(u8, n, name)) continue;
        const p = std.fmt.parseInt(usize, f.next() orelse continue, 10) catch continue;
        if (p == pos) return true;
    }
    return false;
}

fn buildBlob(em: *Emit, s: dec.Stmt, p: Parts, target: ?u32, skip_last_ident: bool) Unsupported!u32 {
    const off = em.blobOff();
    const n = if (skip_last_ident and p.nidents > 0) p.nidents - 1 else p.nidents;
    // collect encodings first (so errors leave the arena untouched)
    ind_bit_ok = opIs(s.op, "JMP_BOOL");
    struct_op = std.mem.endsWith(u8, dec.opName(s.op), "_STRUCT");
    defer struct_op = false;
    cmp_raw = opIs(s.op, "LD_CMP") or opIs(s.op, "A_CMP") or opIs(s.op, "O_CMP") or opIs(s.op, "X_CMP") or opIs(s.op, "JMP_CMP");
    defer cmp_raw = false;
    var encs: [16]Enc1 = undefined;
    for (0..n) |i| {
        const id = p.idents[i];
        if (id.o.kind == .imm and constRejected(dec.opName(s.op), i)) return error.UnsupportedForm;
        const iec: u8 = if (id.mode == 15) 3 * (sizeCode(if (p.ntypes > 0) p.types[0] else 0) orelse return error.UnsupportedType) else 0;
        // F_* (fail-safe) ops: only the mode-16 operand (the signature/state array) uses the raw bit-address form
        const rawf = if (opIs(s.op, "F_MUL")) id.mode == 16 else if (opIs(s.op, "F_SR")) false else (p.has_array or isBlockOp(s.op));
        // IEC timer PT ('src' ident with Undef predef): its type is the statement's type parameter (Time / LTime)
        const t_eff: ?u8 = if ((id.t == null or id.t.? == 255) and id.o.dt == 255 and p.ntypes > 0) p.types[0] else id.t;
        var o_eff = id.o;
        if (o_eff.dt == 255 and t_eff != null) o_eff.dt = t_eff.?;
        encs[i] = encodeOperand(o_eff, t_eff, rawf, iec) catch |err| {
            if (debug) std.debug.print("  operand {d} kind {s} dt {d} t {any}: {s}\n", .{ i, @tagName(id.o.kind), id.o.dt, id.t, @errorName(err) });
            return err;
        };
    }
    if (target) |t| em.blobs.append(em.a, t) catch return error.UnsupportedForm;
    // NADDR_GRANT / NADDR_GRANT_LEN / MOVE_NADDR_GRANT: the length (a mode-3 static operand) is a leading blob word in front of the
    // statement address, not an operand; no write mask; {WRITE} = 0x40000000 in the count word (DLL compile, tools/gen_struct_corpus.py)
    const lead_grant = opIs(s.op, "NADDR_GRANT") or opIs(s.op, "NADDR_GRANT_LEN") or opIs(s.op, "MOVE_NADDR_GRANT");
    if (lead_grant) {
        if (n == 0 or p.idents[0].o.kind != .imm) return error.UnsupportedForm;
        em.blobs.append(em.a, @truncate(p.idents[0].o.value)) catch return error.UnsupportedForm;
    }
    if (pending_ret) |r| {
        em.blobs.append(em.a, r) catch return error.UnsupportedForm;
        pending_ret = null;
    }
    var wmask: u32 = 0;
    for (0..p.nidents) |i| if (p.idents[i].w) {
        wmask |= @as(u32, 1) << @intCast(i);
    };
    var n_all = n;
    if (lead_grant) {
        for (1..n) |i| encs[i - 1] = encs[i];
        n_all = n - 1;
        wmask = 0;
    }
    if (struct_op) {
        // DLL blobs (tools/dllc.py): a written struct operand carries descriptor bit 0 (0x01 direct, 0x71 indirect); MOVE_STRUCT has a
        // 4th operand, a written byte immediate 0xff (descriptor 0xb1) -> write mask 0xa
        // MOVE_STRUCT / RESET_STRUCT: every struct operand carries descriptor bit 0 (0x01 / 0x71); CMP_STRUCT: none
        if (!std.mem.endsWith(u8, dec.opName(s.op), "_CMP_STRUCT")) for (0..n) |i| if (encs[i].desc == 0 or encs[i].desc == 0x70) {
            encs[i].desc |= 1;
        };
        if (opIs(s.op, "MOVE_STRUCT") and n == 3) {
            encs[3] = .{ .desc = 0xb1, .n = 1, .pay = .{ 0xff, 0 } };
            n_all = 4;
            wmask |= 1 << 3;
        }
    }
    if (opIs(s.op, "JMP_IN")) wmask = 0; // the DLL does not flag the local32 operand as written
    const wr: u32 = (wmask << 16) | (if ((opIs(s.op, "JMP_BOOL") or opIs(s.op, "JMP_CMP_IN")) and s.flags & 2 != 0) @as(u32, 0x10000000) else 0) | (if (opIs(s.op, "LD_CMP_STR")) (@as(u32, if (p.cond) |c| (condClass(c) orelse 0) else 0) << 24) else 0);
    em.blobs.append(em.a, s.sac) catch return error.UnsupportedForm;
    em.blobs.append(em.a, @as(u32, @intCast(n_all)) | wr | (if (lead_grant and s.flags & naddr_write_flag != 0) @as(u32, 0x40000000) else 0) | (if (s.flags & 8 != 0) @as(u32, 0x80000000) else 0)) catch return error.UnsupportedForm; // flag ENO = index 3 = {ENO}
    const nd = @max(1, (n_all + 3) / 4);
    var d: usize = 0;
    while (d < nd) : (d += 1) {
        var w: u32 = 0;
        var k: usize = 0;
        while (k < 4) : (k += 1) {
            const idx = d * 4 + k;
            if (idx < n_all) w |= @as(u32, encs[idx].desc) << @intCast(8 * k);
        }
        if (d == 0 and opIs(s.op, "CONVERT") and n == 2 and p.ntypes >= 2) {
            w |= @as(u32, convCode(p.types[0])) << 16;
            w |= @as(u32, convCode(p.types[1])) << 24;
        }
        em.blobs.append(em.a, w) catch return error.UnsupportedForm;
    }
    // string operands (descriptor 9) are preceded by one zero word in the payload area
    for (encs[0..n_all]) |e1| if ((e1.desc & 0x0f) == 9) {
        em.blobs.append(em.a, 0) catch return error.UnsupportedForm;
        break;
    };
    for (0..n_all) |i| {
        em.blobs.append(em.a, encs[i].pay[0]) catch return error.UnsupportedForm;
        if (encs[i].n == 2) em.blobs.append(em.a, encs[i].pay[1]) catch return error.UnsupportedForm;
    }
    return off;
}

fn fail(code: u8, detail: u8) Status {
    if (debug) std.debug.print("  reject: status {d}/{d}\n", .{ code, detail });
    return .{ .code = code, .detail = detail };
}

/// Compile a decoded program.  On a compile error `status` is set and the arenas are empty.
pub fn compile(a: std.mem.Allocator, prog: *const dec.Program, code_len: usize) CompileError!Compiled {
    var em = Emit{ .a = a };
    defer em.deinit();
    call_state = 0;
    sys_frame = false;
    for (prog.stmts) |s0| {
        if (opIs(s0.op, "CALL")) sys_frame = true;
    }
    var ci_word: u32 = 0;
    var ce_word: ?u32 = null;
    try em.newChunk();
    em.put(0x02000000);
    var status = Status{};
    var fail_op: u16 = 0;

    stmts: for (prog.stmts) |s| {
        const row = rowOf(bboolBase(s.op));
        const ops = prog.ops(s);
        const e = enc.encs[s.op] orelse {
            status = fail(3, 0);
            break :stmts;
        };
        const sac: u32 = s.sac;
        fail_op = s.op;
        if (strict_dll and bboolBase(s.op) != s.op) {
            status = fail(3, 0);
            break :stmts;
        }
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
        if (call_state != 0 and (opIs(s.op, "JMP") or opIs(s.op, "LABEL"))) {
            status = fail(67, 0); // no jumps / labels inside a call sequence
            break :stmts;
        }
        if (opIs(s.op, "NADDR_DIRECT_GRANT")) {
            // NADDR_DIRECT_GRANT{WRITE} size @PL.n %TsLocalBx : bind pointer slot n to the local frame window [x, x+size).  Template 37 with a private
            // blob [size, 0, flags (2 | 0x40000000 if WRITE), 0x101, slot word, 0x8e000000 | bit offset] (recovered from the DLL's compile).
            if (ops.len != 3 or ops[0].kind != .imm or ops[1].kind != .ptr or ops[2].kind != .mem or (ops[2].area != dec.Area.TsLocal and ops[2].area != dec.Area.Local)) {
                status = fail(7, 1);
                break :stmts;
            }
            const cls: u32 = switch (ops[1].scope) {
                dec.Scope.NativeLocal => 0xa8000000,
                dec.Scope.NativeBlock => 0xb8000000,
                else => {
                    status = fail(7, 1);
                    break :stmts;
                },
            };
            try em.reserve(3, 1);
            const boff = em.blobOff();
            try em.blobs.appendSlice(a, &[_]u32{ @truncate(ops[0].value), 0, if (s.flags & naddr_write_flag != 0) 0x40000002 else 2, 0x101, cls | ops[1].num, 0x8e000000 | @as(u32, @intCast(ops[2].off)) });
            em.put(0x06000000 | sac);
            const slot = em.allocSlot(boff);
            em.put(Emit.slotOff(slot, em.here() + 1));
            em.put(37);
            continue;
        }
        if (opIs(s.op, "NADDR_INDEX_GRANT") and strict_dll) {
            // the DLL's compile refuses it (status 0x60/0: template 1123 is not wired up in the vPLC 1200 build).  Without strict_dll it is a VM
            // EXTENSION (see vm.zig naddrIndex) so the S7-1500 block OB123 can run.
            status = fail(0x60, 0);
            break :stmts;
        }
        if (opIs(s.op, "CALL_INDEX")) {
            if (call_state != 0 or ops.len < 2 or ops[0].kind != .imm or ops[1].kind != .imm) { status = fail(67, 0); break :stmts; }
            const idx: u32 = @intCast(ops[0].value);
            const hash: u32 = @truncate(ops[1].value);
            const ce: Callee = if (callees) |t| (if (idx < t.len and t[idx].hash == hash) t[idx] else { status = fail(0x60, 2); break :stmts; }) else .{ .hash = hash, .kind = 2, .id = @intCast(idx + 1) };
            const tid: u32 = switch (ce.kind) {
                2, 18 => 1135,
                3, 19 => 1134,
                4 => 1137,
                5 => 1136,
                else => { status = fail(0x60, 3); break :stmts; },
            };
            try em.reserve(4, 1);
            const boff = em.blobOff();
            try em.blobs.appendSlice(a, &[_]u32{ sac, 3, 0x00b2b4b4, @byteSwap(0x60070000 | (4 + 12 * idx)), @byteSwap(hash), @as(u32, ce.id & 0xff) << 8 | ce.id >> 8 });
            ci_word = em.here();
            em.put(0x08000000 | sac);
            const slot = em.allocSlot(boff);
            em.put(Emit.slotOff(slot, em.here() + 1));
            em.put(tid);
            em.put(0); // distance to the matching CALL_FRAME_CLEAR, patched there (0 while none follows)
            ce_word = null;
            call_state = 1;
            continue;
        }
        if (opIs(s.op, "CALL_EXECUTE")) {
            if (call_state != 1) { status = fail(67, 0); break :stmts; }
            try em.reserve(4, 1);
            const boff = em.blobOff();
            try em.blobs.appendSlice(a, &[_]u32{ sac, 0, 0 });
            ce_word = em.here();
            em.put(0x09000000 | sac);
            const slot = em.allocSlot(boff);
            em.put(Emit.slotOff(slot, em.here() + 1));
            em.put(106);
            em.put(0);
            call_state = 2;
            continue;
        }
        if (opIs(s.op, "CALL_FRAME_CLEAR")) {
            if (call_state != 2) { status = fail(67, 0); break :stmts; }
            try em.reserve(2, 0);
            const at = em.here();
            em.put(0x0a000000 | sac);
            em.put(107);
            // CALL_INDEX: word distance from its 4th record word to this record; CALL_EXECUTE: RET-style skip (target = pc + 5 + d)
            em.words.items[ci_word + 3] = at - (ci_word + 3);
            em.words.items[ce_word.? + 3] = (at -% (ce_word.? + 5)) & 0xffffff;
            call_state = 0;
            continue;
        }
        if (opIs(s.op, "JMP")) {
            if (ops.len == 0) { status = fail(0x10, 1); break :stmts; }
            // A JMP carrying a statement-condition byte (cond operand) but no COND flag is what Zymatik's SCL front end emits for IF..ELSE /
            // ELSIF / loops ("IF jump (RLO false)"); the DLL's compile silently stops at it (no end record).  The AX form is
            // JMP{COND} -> then-label; JMP -> else/end-label.  Root cause verified in tools/gen_cstrs.py (c_if_else) and /tmp bisect: see README.
            for (ops) |o| if (o.kind == .cond) {
                status = fail(99, 0);
                break :stmts;
            };
            const lab = ops[ops.len - 1].value;
            const cond = s.flags & (1 << 2) != 0; // COND flag
            const neg = s.flags & (1 << 1) != 0; // NEGATED flag
            if (neg and !cond) { // legacy JMP{NEGATED}: the DLL's compile stops silently here (c_if_else)
                status = fail(99, 0);
                break :stmts;
            }
            if (em.labels.get(lab)) |tgt| {
                // backward jump goes through the loop-guard template (id 977)
                var p = Parts{};
                p.any_write = false;
                try em.reserve(3, 1);
                // DLL layout: one stray (unwritten, 0) word, then the handler's blob [sac, absolute target] (template 977 stores blob[0] as the
                // statement id and returns blob[1] as the next record pointer); target is the stream word index here
                try em.blobs.append(a, 0);
                const boff = em.blobOff();
                try em.blobs.append(a, sac);
                try em.blobs.append(a, tgt);
                em.put((if (cond) (if (neg) @as(u32, 0x0e000000) else 0x0d000000) else 0x0c000000) | sac);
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
        {
            var kb: [160]u8 = undefined;
            const key = verdictKey(&kb, e.name, parts);
            if (record_keys) {
                @memcpy(last_key[0..key.len], key);
                last_key_len = key.len;
            }
            var has_imm = false;
            for (parts.idents[0..parts.nidents]) |id| {
                if (id.o.kind == .imm) has_imm = true;
            }
            if (if (has_imm) boolImmStatus(e.name, parts) else null) |v| {
                if (debug) std.debug.print("  boolImm {s} nidents {d} dt0 {d} ntypes {d}\n", .{ e.name, parts.nidents, if (parts.nidents > 0) parts.idents[0].o.dt else 0, parts.ntypes });
                status = fail(v[0], v[1]);
                break :stmts;
            }
            // IEC timers: TIA V16 emits TON / TOF / TP with the type parameter Time, then ET and LD_Q [D: Compiler/Instructions/
            // IECTimer.cs]. The DLL probes in never.txt refused every shape tried (5/1, 5/2), none with the Time type [I: probe
            // artifact]. mc7cpu runs them natively (vm.zig iecTimer, templates 679..686) while `ext_timers` is on (default); off
            // gives the measured DLL verdicts.
            const timer_ext = (ext_timers and isTimerOp(e.name)) or isNaddrBase(e.name);
            if (if (timer_ext) null else (neverFor(e.name, has_imm) orelse verdictFor(key))) |v| {
                if (debug) std.debug.print("  verdict {s} key {s} -> {d}/{d}\n", .{ e.name, key, v[0], v[1] });
                status = fail(v[0], v[1]);
                break :stmts;
            }
        }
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
            // DLL quirks (recorded in ops_corpus): MOVE_BOOL has no type parameter and always takes selector 1; the *_BOOL_BLOCK count
            // type (USInt/UInt/UDInt/ULInt) does not influence the template; FIND_FIRST_BIT_SET selects on its SECOND type.
            var sel1 = t1;
            var sel2 = t2;
            if (opIs(s.op, "MOVE_BOOL") or opIs(s.op, "MOVE_BOOL_18") or opIs(s.op, "MOVE_BOOL_81")) sel1 = select.codeToType(1);
            if (opIs(s.op, "FILL_BOOL_BLOCK") or opIs(s.op, "MOVE_BOOL_BLOCK")) sel1 = select.codeToType(1);
            if (opIs(s.op, "STR_LEN") or opIs(s.op, "STR_FIND") or opIs(s.op, "STR_CHAR") or opIs(s.op, "STR_GET") or opIs(s.op, "NORMALIZE") or opIs(s.op, "POW_I")) {
                // the selector is the 2nd type parameter (NORMALIZE: the input type after the Real/LReal coding; POW_I: the exponent type) // result type first, the String/WString coding selects
                sel1 = t2;
                sel2 = null;
            }
            if (opIs(s.op, "FIND_FIRST_BIT_SET")) {
                sel1 = t2;
                sel2 = null;
            }
            tid = select.selectTemplate(row_ptr, sel1, sel2, cc) orelse 0;
            // CALL of a system block (DLL selector codes 31..34 = the CALL block kinds; templates 102..105): our encoder's
            // type byte for Block_SFC does not land on the DLL code space, so a CALL takes the SFC template (104) [I: id]
            if (tid == -1 and opIs(s.op, "CALL")) tid = if (parts.ntypes > 0 and parts.types[0] == 53) 105 else 104; // decoded type code 53 = Block_SFB, 52 = Block_SFC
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
        if (opIs(s.op, "JMP_IN") or opIs(s.op, "JMP_OUT")) {
            // subroutine-style jump (templates 987 / 988): class 0x0c, or 0x0d for {COND}; JMP_IN blob = [target][return address][sac, n, desc, payload]
            const is_in = opIs(s.op, "JMP_IN");
            if (is_in and ops.len == 0) { status = fail(0x10, 1); break :stmts; }
            const jparts = splitOperands(e, ops);
            const cond = s.flags & (1 << 2) != 0;
            try em.reserve(3, 1);
            const here = em.here();
            pending_ret = if (is_in) here + 3 else null;
            const jboff = buildBlob(&em, s, jparts, if (is_in) 0 else null, is_in) catch {
                pending_ret = null;
                status = fail(7, 1);
                break :stmts;
            };
            em.put((if (cond) @as(u32, 0x0d000000) else 0x0c000000) | sac);
            const jslot = em.allocSlot(jboff);
            em.put(Emit.slotOff(jslot, em.here() + 1));
            em.put(if (is_in) 987 else 988);
            if (is_in) try em.fixups.append(a, .{ .word = jboff | 0x80000000, .label = ops[ops.len - 1].value, .sac = here });
            continue;
        }
        if (opIs(s.op, "JMP_CMP") or opIs(s.op, "JMP_BOOL") or opIs(s.op, "JMP_BBOOL") or opIs(s.op, "JMP_CMP_IN")) {
            if (ops.len == 0) { status = fail(0x10, 1); break :stmts; }
            const lab = ops[ops.len - 1].value;
            try em.reserve(3, 1);
            const boff = buildBlob(&em, s, parts, 0, true) catch |err| {
                if (debug) {
                    std.debug.print("  jmp blob fail {s} {s}\n", .{ e.name, @errorName(err) });
                    for (ops) |o| std.debug.print("    kind {s} area {d} off {d} dt {d} val {d}\n", .{ @tagName(o.kind), o.area, o.off, o.dt, o.value });
                }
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
            if (debug) std.debug.print("  blob fail {s} {s} types {any}\n", .{ e.name, @errorName(err), parts.types });
            status = if (err == error.UnsupportedType) fail(5, 1) else fail(7, 1);
            break :stmts;
        };
        if (std.mem.endsWith(u8, e.name, "_CMP_STRUCT")) {
            // the DLL's blob carries a 4th immediate operand (descriptor 0xb4): logic op * 2 + (condition NE), LD 0 / A 1 / O 2 / X 3
            // (dllc.py compile of LD/A/O/X_CMP_STRUCT =EQ/=NE) [T]
            const lop: u32 = if (e.name[0] == 'A') 1 else if (e.name[0] == 'O') 2 else if (e.name[0] == 'X') 3 else 0;
            const ccl: ?u8 = if (parts.cond) |c| condClass(c) else null;
            const v: u32 = lop * 2 + @intFromBool((ccl orelse 1) == 2);
            const cnt = em.blobs.items[boff + 1] & 0xffff;
            if (cnt != 3) { status = fail(7, 1); break :stmts; }
            em.blobs.items[boff + 1] += 1;
            em.blobs.items[boff + 2] |= 0xb4 << 24;
            try em.blobs.append(a, @byteSwap(v));
        }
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
                em.put(if (opIs(s.op, "RET_RLO")) 0x00ffffff else 0); // DLL: skip word is always 0 (the interpreter's pc+5 lands in the next record's slot word, class 0 = skip 2)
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
