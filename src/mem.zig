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

pub const Memory = struct {
    input: []u8 = &.{},
    output: []u8 = &.{},
    merker: []u8 = &.{},
    local: []u8 = &.{},
    /// z7 data-block region (flat image from `z7.db_start`, DB n = dbs[n*65536 ..][0..65536]) and the two DB registers:
    /// wire area 0x84 = the DB register (S7 `DB`), 0x85 = the instance-DB register (S7 `DI`).  Set per block by the caller / program executor.
    dbs: []u8 = &.{},
    db_reg: u16 = 0,
    di_reg: u16 = 0,
    /// optional host hook for areas the VM does not own (data blocks, peripherals): returns a slice or null
    host: ?*const fn (ctx: ?*anyopaque, area: u8) ?[]u8 = null,
    host_ctx: ?*anyopaque = null,
    /// The execution context's fail-safe signature state (DLL tls ctx +0x46..+0x69, written by F_SET_DSIG, read by
    /// F_GET_DSIG / F_MUL / F_CMP / F_SR / F_TRMOVE_BLOCK).  Persists across runs like the DLL's per-thread context.
    f_ctx: [0x80]u8 = @splat(0),

    /// Area codes: 0x81 I, 0x82 Q, 0x83 M, 0x84 DB register, 0x85 DI register, 0x86 %L, 0x1000+n = absolute DB n (DBPI access).
    pub fn area(self: *Memory, a: u16) ?[]u8 {
        return switch (a) {
            0x81 => self.input,
            0x82 => self.output,
            0x83 => self.merker,
            0x86 => self.local,
            0x84 => self.dbSlice(self.db_reg),
            0x85 => self.dbSlice(self.di_reg),
            else => if (a >= 0x1000) self.dbSlice(a - 0x1000) else if (a < 0x100) (if (self.host) |h| h(self.host_ctx, @truncate(a)) else null) else null,
        };
    }

    fn dbSlice(self: *Memory, n: u16) ?[]u8 {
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
