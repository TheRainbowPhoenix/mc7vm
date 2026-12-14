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
    /// optional host hook for areas the VM does not own (data blocks, peripherals): returns a slice or null
    host: ?*const fn (ctx: ?*anyopaque, area: u8) ?[]u8 = null,
    host_ctx: ?*anyopaque = null,
    /// The execution context's fail-safe signature state (DLL tls ctx +0x46..+0x69, written by F_SET_DSIG, read by
    /// F_GET_DSIG / F_MUL / F_CMP / F_SR / F_TRMOVE_BLOCK).  Persists across runs like the DLL's per-thread context.
    f_ctx: [0x80]u8 = @splat(0),

    pub fn area(self: *Memory, a: u8) ?[]u8 {
        return switch (a) {
            0x81 => self.input,
            0x82 => self.output,
            0x83 => self.merker,
            0x86 => self.local,
            else => if (self.host) |h| h(self.host_ctx, a) else null,
        };
    }

    /// Build a memory view over a z7 flat image (must be at least `z7.db_start` bytes).
    pub fn fromZ7(flat: []u8, local: []u8) Memory {
        return .{
            .input = flat[z7.inputs..][0..z7.area_size],
            .output = flat[z7.outputs..][0..z7.area_size],
            .merker = flat[z7.merkers..][0..z7.area_size],
            .local = local,
        };
    }
};
