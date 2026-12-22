//! vPLC control block in shared memory: the Zig side of include/mc7ctl.h (layout checked at compile time).
const std = @import("std");

pub const magic: u32 = 0x4C54434D;
pub const version: u32 = 1;
pub const header_size: u32 = 4096;
pub const ndiag = 64;
pub const frame_magic = "MC7VPLC1";

pub const Cmd = enum(u32) { none = 0, install = 1, activate = 2, download = 3, run = 4, stop = 5, save_retain = 6, warm_restart = 7, cold_restart = 8, shutdown = 9, cycle = 10, replace = 11, _ };
pub const State = enum(u32) { boot = 0, stop = 1, run = 2, off = 3 };

pub const Ctl = extern struct {
    magic: u32,
    version: u32,
    header_size: u32,
    payload_capacity: u32,
    req_seq: u32,
    ack_seq: u32,
    cmd: u32,
    result: i32,
    payload_len: u32,
    state: u32,
    cycle_us: u32,
    last_cycle_us: u32,
    cycles: u64,
    steps: u64,
    blocks: [4]u32,
    rejected: u32,
    faults: u32,
    diag_count: u32,
    cpu_pid: u32,
    diag: [ndiag]u32,

    pub const alarm_ring: usize = 1024;
    pub const alarm_n: u32 = 128;
    /// Program_Alarm event ring in the header page (include/mc7ctl.h MC7CTL_ALARM_RING)
    pub fn pushAlarm(c: *Ctl, key: u32, state: bool, ms: u32) void {
        const base: [*]u8 = @ptrCast(c);
        const cnt: *u32 = @ptrCast(@alignCast(base + alarm_ring));
        const n = cnt.*;
        const r: [*]u32 = @ptrCast(@alignCast(base + alarm_ring + 4 + 12 * @as(usize, n % alarm_n)));
        r[0] = key;
        r[1] = @intFromBool(state);
        r[2] = ms;
        @atomicStore(u32, cnt, n + 1, .release);
    }
    pub fn payload(c: *Ctl) []u8 {
        const base: [*]u8 = @ptrCast(c);
        return base[header_size..][0..c.payload_capacity];
    }
    /// pending request (acquire); null when none
    pub fn pending(c: *Ctl) ?Cmd {
        const r = @atomicLoad(u32, &c.req_seq, .acquire);
        if (r == c.ack_seq) return null;
        return @enumFromInt(c.cmd);
    }
    pub fn ack(c: *Ctl, result: i32) void {
        c.result = result;
        @atomicStore(u32, &c.ack_seq, @atomicLoad(u32, &c.req_seq, .acquire), .release);
    }
    pub fn pushDiag(c: *Ctl, d: u32) void {
        c.diag[c.diag_count % ndiag] = d;
        @atomicStore(u32, &c.diag_count, c.diag_count + 1, .release);
    }
};
comptime {
    std.debug.assert(@offsetOf(Ctl, "req_seq") == 16);
    std.debug.assert(@offsetOf(Ctl, "payload_len") == 32);
    std.debug.assert(@offsetOf(Ctl, "cycles") == 48);
    std.debug.assert(@offsetOf(Ctl, "blocks") == 64);
    std.debug.assert(@offsetOf(Ctl, "diag") == 96);
    std.debug.assert(@sizeOf(Ctl) == 352);
}

/// Unframe a zOMSp program upload ("MC7VPLC1" | u32 LE len | u32 LE cmd | payload | padding).
pub fn unframe(b: []const u8) ?struct { cmd: Cmd, payload: []const u8 } {
    if (b.len < 16 or !std.mem.eql(u8, b[0..8], frame_magic)) return null;
    const n = std.mem.readInt(u32, b[8..12], .little);
    if (16 + @as(usize, n) > b.len) return null;
    return .{ .cmd = @enumFromInt(std.mem.readInt(u32, b[12..16], .little)), .payload = b[16..][0..n] };
}
