//! Memory provider.  Wire areas: 0x81 inputs, 0x82 outputs, 0x83 merkers, 0x86 local frame (big endian).
//! The default `Z7Layout` slices one flat shared-memory image exactly like z7's `storage.zig`
//! (inputs @0, outputs @65536, merkers @131072, timers @196608, counters @262144, DBs @327680 + n*65536),
//! so the VM can run directly on a z7 / vPLC data image.  Any other backing can be supplied by filling the slices.
const std = @import("std");

pub const z7 = struct {
    pub const inputs: usize = 0;
    pub const outputs: usize = 65536;
    pub const merkers: usize = 131072;
    pub const timers: usize = 196608;
    pub const counters: usize = 262144;
    pub const db_start: usize = 327680;
    pub const db_size: usize = 65536;
    pub const area_size: usize = 65536;
};

/// Host side of block calls (CALL_INDEX / CALL_EXECUTE).  The DLL resolves callees through the CPU's block table, which is not part of the
/// oracle; a host (see calls.zig) provides the table.  `resolve`: is there a callee for (index, hash) of the template kind `tid`?
/// `run`: execute it on the caller's prepared call frame, return its RLO.
pub const CallError = error{ Abort, Unimplemented, BadOperand, OutOfRange, StepLimit };
pub const CallHost = struct {
    ctx: ?*anyopaque = null,
    resolve: *const fn (ctx: ?*anyopaque, index: u32, hash: u32, tid: u32) bool,
    run: *const fn (ctx: ?*anyopaque, caller: *Memory, rlo: bool, index: u32) CallError!bool,
    /// NADDR_INDEX_GRANT: data window of the callee-table entry `index` (an instance DB), null = not resolvable.  Optional: without it
    /// the VM-extension fallback binds z7 DB `index` (tests).  The CPU (cpu.zig) resolves it through the block's CalleeList.
    grant: ?*const fn (ctx: ?*anyopaque, index: u32, hash: u32) ?[]u8 = null,
    /// TIA-style system block CALL (`CALL :Block_SFC|SFB idx number`) the VM has no built-in for: the host implements it on the caller's
    /// call frame (@SC slots / @PC pointer slots, same ABI as FC calls).  Returns false when it does not know the block (-> diag 0x253f).
    sys: ?*const fn (ctx: ?*anyopaque, m: *Memory, sfb: bool, number: u16) CallError!bool = null,
    /// byte size of the data a MOVE_STRUCT / *_CMP_STRUCT map id (UDT / system type id) stands for; null = unknown type
    type_size: ?*const fn (ctx: ?*anyopaque, id: u32) ?usize = null,
    /// layout of a type id: size and leaf members (classic == true: the standard layout, else optimized); null = unknown type
    type_layout: ?*const fn (ctx: ?*anyopaque, id: u32, classic: bool) ?TypeLayout = null,
    /// DB n as the running code sees it (standard DB: its classic bytes = z7 DB n; optimized DB: its work memory); null = no DB n
    db_window: ?*const fn (ctx: ?*anyopaque, n: u16) ?[]u8 = null,
    /// start values for `dest` (RESET_STRUCT): the bytes of the DB's initial value at the same place when `dest` lies in a DB
    start_values: ?*const fn (ctx: ?*anyopaque, dest: []const u8) ?[]const u8 = null,
};
/// a leaf member of a struct / UDT: byte offset, bit (Bool), byte size (0 = Bool bit)
pub const Leaf = struct { off: u32, bit: u3 = 0, size: u32 };
pub const TypeLayout = struct { size: usize, leaves: []const Leaf };
pub const CallFrame = struct { pending: bool = false, index: u32 = 0, hash: u32 = 0 };
/// @SC slot storage (ctx offsets, blob descriptor 0x5x): 0x2276 Slot8, 0x22b6 Slot16, 0x2336 Slot32, 0x2436 Slot64 .. 0x2636; the callee sees the same bytes as its
/// @SB slots (0x856 ..).
pub const sc_base: usize = 0x2276;
/// SB pools Slot8 0x856 .. Slot64 0xa16 .. SlotReal 0xc1a + 8n (DLL compile), up to the @PB slot structs at 3350 (0xd16)
pub const sc_len: usize = 0xd16 - 0x856;
pub const sb_base: usize = 0x856;

/// @SC call-frame slot accessors for system blocks (ctx offsets as the compile emits them, big-endian like every slot).
pub const sc_bit: usize = 0x226e;
pub const sc8: usize = 0x2276;
pub const sc16: usize = 0x22b6;
pub const sc32: usize = 0x2336;
pub const sc64: usize = 0x2436;

/// A native pointer slot.  `data` / `bound` / `ro` are the granted window; `area` / `db` / `boff` the native address the NADDR family
/// builds before a grant (the DLL's 52-byte slot: +0 flags 0x40 granted, +2 area, +4 DB number, +8 size, +12 bit offset, +16 base).
pub const PSlot = struct { data: []u8 = &.{}, bound: bool = false, ro: bool = false, area: u16 = 0, db: u16 = 0, boff: u32 = 0, ungranted: bool = false };

/// Presents the assembler's constant pool to the string handlers.  The pool stores a literal as [n][chars (n-1)][0] (leading length byte
/// incl. +1, trailing 0); the string handlers (as run by the DLL) read S7 strings [max][cur][chars].  Both forms have the same size, so
/// literals are rewritten in place as [n-1][n-1][chars] and every pool offset stays valid.  ASSUMPTION about the real runtime resolver
/// (the standalone oracle has none), mirrored by tools/gen_cstrs.py `normalise`.  `buf` must hold the raw pool; it is converted in place.
pub fn normalizeConstStrings(buf: []u8) void {
    var i: usize = 0;
    while (i < buf.len) {
        const n: usize = buf[i];
        if (n != 0 and i + n < buf.len and buf[i + n] == 0) {
            var k: usize = n - 1;
            while (k > 0) : (k -= 1) buf[i + 1 + k] = buf[i + k]; // shift the chars right by one
            buf[i] = @intCast(n - 1);
            buf[i + 1] = @intCast(n - 1);
            i += n + 1;
        } else i += 1;
    }
}

pub const Memory = struct {
    input: []u8 = &.{},
    output: []u8 = &.{},
    merker: []u8 = &.{},
    local: []u8 = &.{},
    /// constant pool (area 0x08; string literals).  Unbound in the DLL oracle harness: a read then aborts the block like the DLL.
    consts: []u8 = &.{},
    /// z7 data-block region (flat image from `z7.db_start`, DB n = dbs[n*65536 ..][0..65536]).  The real VPLC has NO direct DB/DI
    /// operand: block data is reached only through pointer slots (see `pslots`); `dbs` is the host's backing store for binding them.
    dbs: []u8 = &.{},
    /// The DLL's per-thread execution context ("ctx", tls+264) as far as operands reach it, all S7 big-endian:
    ///   native: ctx-relative storage of the native slots @SL/@SB (blob descriptor 0x5x holds the ctx byte offset)
    ///   sg:     the exec-state global slots @SG (area byte 0x93, dword index n)
    native: [0x2c00]u8 = @splat(0),
    sg: [0x400]u8 = @splat(0),
    /// Pointer slots (52-byte structs in the DLL at ctx+456+52n [@PL/@PG/@PC, class 0xA8] and ctx+3350+52n [@PB, class 0xB8]).
    /// Index n = class B, 128+n = class A.  `data` is the bound window (slot +16 base, +8 size); `ro` = slot flag 0x80.
    /// Index n = class B (@PB), 128+n = class A (@PL/@PG), 256+n = class C (@PC: the call frame's pointer slots, ctx+10038+52n).
    pslots: [384]PSlot = @splat(.{}),

    call: CallFrame = .{},
    call_host: ?*const CallHost = null,
    /// optional host hook for areas the VM does not own (data blocks, peripherals): returns a slice or null
    host: ?*const fn (ctx: ?*anyopaque, area: u8) ?[]u8 = null,
    host_ctx: ?*anyopaque = null,
    /// The execution context's fail-safe signature state (DLL tls ctx +0x46..+0x69, written by F_SET_DSIG, read by
    /// F_GET_DSIG / F_MUL / F_CMP / F_SR / F_TRMOVE_BLOCK).  Persists across runs like the DLL's per-thread context.
    f_ctx: [0x80]u8 = @splat(0),

    /// Area codes (VPLC-real): 0x81 I, 0x82 Q, 0x83 M, 0x86 %L frame.  VM-internal pseudo areas: 0x7001 native slot ctx storage,
    /// 0x7002 @SG globals, 0x8000+i = window of pointer slot i.
    pub fn scGetBit(m: *const Memory, n: usize) bool {
        return m.native[sc_bit + n / 8] >> @intCast(n % 8) & 1 != 0;
    }
    pub fn scSetBit(m: *Memory, n: usize, v: bool) void {
        const b: u8 = @as(u8, 1) << @intCast(n % 8);
        if (v) m.native[sc_bit + n / 8] |= b else m.native[sc_bit + n / 8] &= ~b;
    }
    pub fn scSet(m: *Memory, comptime T: type, n: usize, v: T) void {
        const base = switch (@sizeOf(T)) { 1 => sc8, 2 => sc16, 4 => sc32, else => sc64 };
        std.mem.writeInt(T, m.native[base + n * @sizeOf(T) ..][0..@sizeOf(T)], v, .big);
    }
    pub fn scGet(m: *const Memory, comptime T: type, n: usize) T {
        const base = switch (@sizeOf(T)) { 1 => sc8, 2 => sc16, 4 => sc32, else => sc64 };
        return std.mem.readInt(T, m.native[base + n * @sizeOf(T) ..][0..@sizeOf(T)], .big);
    }
    /// @PC.n (the caller's outgoing pointer slot n), null when unbound
    pub fn pc(m: *Memory, n: usize) ?[]u8 {
        const s = m.pslots[256 + n];
        return if (s.bound) s.data else null;
    }

    pub fn area(self: *Memory, a: u16) ?[]u8 {
        return switch (a) {
            0x81 => self.input,
            0x82 => self.output,
            0x83 => self.merker,
            0x86 => self.local,
            0x08 => if (self.consts.len > 0) self.consts else null,
            0x7001 => &self.native,
            0x7002 => &self.sg,
            else => if (a >= 0x8000 and a < 0x8180) self.slotWindow(a - 0x8000) else if (a < 0x100) (if (self.host) |h| h(self.host_ctx, @truncate(a)) else null) else null,
        };
    }

    /// Data window of pointer slot n: the granted window, else (an address set by NADDR but not granted) the native address
    /// itself from its byte offset on -- the DLL reads and writes through such a pointer ([T] tools/diff_naddr.py).
    fn slotWindow(self: *Memory, n: usize) ?[]u8 {
        const s = self.pslots[n];
        if (s.bound) return s.data;
        if (s.boff % 8 != 0) return null;
        const d: []u8 = switch (s.area) {
            0x81 => self.input,
            0x82 => self.output,
            0x83 => self.merker,
            0x86 => self.local,
            0x84 => blk: {
                if (self.call_host) |h| if (h.db_window) |f| if (f(h.ctx, s.db)) |w| break :blk w;
                break :blk self.dbSlice(s.db) orelse return null;
            },
            else => return null,
        };
        const first: usize = s.boff / 8;
        return if (first <= d.len) d[first..] else null;
    }

    /// Bind pointer slot `@PB.n` (class B) / `@PL|@PG|@PC.n` (class A) to a data window, like the DLL's NADDR_*/ADDOFF_GRANT write the
    /// 52-byte slot struct (base+size, flag 0x40 = bound, 0x80 = read-only).
    pub fn bindSlot(self: *Memory, class_a: bool, n: u8, data: []u8, ro: bool) void {
        self.pslots[(if (class_a) @as(usize, 128) else 0) + n] = .{ .data = data, .bound = true, .ro = ro };
    }
    pub fn unbindSlot(self: *Memory, class_a: bool, n: u8) void {
        self.pslots[(if (class_a) @as(usize, 128) else 0) + n] = .{};
    }

    pub fn isRo(self: *const Memory, a: u16) bool {
        return a >= 0x8000 and a < 0x8180 and self.pslots[a - 0x8000].ro;
    }

    pub fn dbSlice(self: *Memory, n: u16) ?[]u8 {
        const lo = @as(usize, n) * z7.db_size;
        if (lo + z7.db_size > self.dbs.len) return null;
        return self.dbs[lo..][0..z7.db_size];
    }

    /// Build a memory view over a z7 flat image (must be at least `z7.db_start` bytes).
    pub fn fromZ7(flat: []u8, local: []u8) Memory {
        return .{
            .input = flat[z7.inputs..][0..z7.area_size],
            .output = flat[z7.outputs..][0..z7.area_size],
            .merker = flat[z7.merkers..][0..z7.area_size],
            .local = local,
            .dbs = if (flat.len > z7.db_start) flat[z7.db_start..] else &.{},
        };
    }
};
