//! Platform layer: clocks, sleeping, file-backed shared memory and executable memory for the x64 JIT.
//! Linux (raw syscalls, no libc needed) and Windows (kernel32 / KUSER_SHARED_DATA).
const std = @import("std");
const builtin = @import("builtin");
pub const is_windows = builtin.os.tag == .windows;

const k32 = struct {
    extern "kernel32" fn VirtualAlloc(addr: ?*anyopaque, size: usize, typ: u32, protect: u32) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn VirtualProtect(addr: *anyopaque, size: usize, protect: u32, old: *u32) callconv(.winapi) i32;
    extern "kernel32" fn VirtualFree(addr: *anyopaque, size: usize, typ: u32) callconv(.winapi) i32;
    extern "kernel32" fn FlushInstructionCache(proc: ?*anyopaque, addr: ?*const anyopaque, size: usize) callconv(.winapi) i32;
    extern "kernel32" fn GetCurrentProcess() callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) u32;
    extern "kernel32" fn Sleep(ms: u32) callconv(.winapi) void;
    extern "kernel32" fn CreateFileA(name: [*:0]const u8, access: u32, share: u32, sa: ?*anyopaque, disp: u32, flags: u32, tmpl: ?*anyopaque) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn CreateFileMappingA(file: ?*anyopaque, sa: ?*anyopaque, protect: u32, hi: u32, lo: u32, name: ?[*:0]const u8) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn MapViewOfFile(map: ?*anyopaque, access: u32, hi: u32, lo: u32, len: usize) callconv(.winapi) ?*anyopaque;
    const MEM_COMMIT = 0x1000;
    const MEM_RESERVE = 0x2000;
    const MEM_RELEASE = 0x8000;
    const PAGE_READWRITE = 0x04;
    const PAGE_EXECUTE_READ = 0x20;
    const INVALID: usize = std.math.maxInt(usize);
};

/// 100 ns units of KUSER_SHARED_DATA's KSYSTEM_TIME (read until High1 == High2, as the kernel publishes it)
fn ksys(t: *const volatile std.os.windows.KSYSTEM_TIME) u64 {
    while (true) {
        const hi = t.High1Time;
        const lo = t.LowPart;
        if (hi == t.High2Time) return (@as(u64, @bitCast(@as(i64, hi))) << 32) | lo;
    }
}

/// monotonic nanoseconds
pub fn monoNs() u64 {
    if (is_windows) return ksys(&std.os.windows.SharedUserData.InterruptTime) * 100;
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

/// wall clock, nanoseconds since 1970-01-01 UTC
pub fn realNs() i128 {
    if (is_windows) return (@as(i128, ksys(&std.os.windows.SharedUserData.SystemTime)) - 116444736000000000) * 100;
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    return @as(i128, ts.sec) * 1_000_000_000 + ts.nsec;
}

pub fn sleepNs(ns: u64) void {
    if (is_windows) return k32.Sleep(@intCast(@max(1, ns / 1_000_000)));
    const req = std.os.linux.timespec{ .sec = @intCast(ns / 1_000_000_000), .nsec = @intCast(ns % 1_000_000_000) };
    _ = std.os.linux.nanosleep(&req, null);
}

pub fn getpid() u32 {
    if (is_windows) return k32.GetCurrentProcessId();
    return @intCast(std.os.linux.getpid());
}

/// map `path` (created / extended to `len` bytes) shared read-write
pub fn mapFile(path: [:0]const u8, len: usize) ![]u8 {
    if (is_windows) {
        const h = k32.CreateFileA(path.ptr, 0xC0000000, 3, null, 4, 0x80, null); // GENERIC_READ|WRITE, share R|W, OPEN_ALWAYS
        if (h == null or @intFromPtr(h) == k32.INVALID) return error.OpenFailed;
        const m = k32.CreateFileMappingA(h, null, k32.PAGE_READWRITE, @intCast(len >> 32), @truncate(len), null) orelse return error.MmapFailed;
        const p = k32.MapViewOfFile(m, 0x6, 0, 0, len) orelse return error.MmapFailed; // FILE_MAP_READ|WRITE
        return @as([*]u8, @ptrCast(p))[0..len];
    }
    const lx = std.os.linux;
    const fd_rc = lx.open(path.ptr, .{ .ACCMODE = .RDWR, .CREAT = true }, 0o666);
    if (lx.errno(fd_rc) != .SUCCESS) return error.OpenFailed;
    const fd: i32 = @intCast(fd_rc);
    if (lx.errno(lx.ftruncate(fd, @intCast(len))) != .SUCCESS) return error.TruncFailed;
    const addr = lx.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
    if (lx.errno(addr) != .SUCCESS) return error.MmapFailed;
    return @as([*]u8, @ptrFromInt(addr))[0..len];
}

/// executable copy of `code` (W^X: written, then flipped to read+execute)
pub fn execAlloc(code: []const u8) ![]align(4096) u8 {
    const len = std.mem.alignForward(usize, @max(code.len, 1), 4096);
    if (is_windows) {
        const p = k32.VirtualAlloc(null, len, k32.MEM_COMMIT | k32.MEM_RESERVE, k32.PAGE_READWRITE) orelse return error.MmapFailed;
        const ptr: [*]align(4096) u8 = @ptrCast(@alignCast(p));
        @memcpy(ptr[0..code.len], code);
        var old: u32 = 0;
        if (k32.VirtualProtect(p, len, k32.PAGE_EXECUTE_READ, &old) == 0) {
            _ = k32.VirtualFree(p, 0, k32.MEM_RELEASE);
            return error.MprotectFailed;
        }
        _ = k32.FlushInstructionCache(k32.GetCurrentProcess(), p, len);
        return ptr[0..len];
    }
    const lx = std.os.linux;
    const addr = lx.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    if (lx.errno(addr) != .SUCCESS) return error.MmapFailed;
    const ptr: [*]align(4096) u8 = @ptrFromInt(addr);
    @memcpy(ptr[0..code.len], code);
    if (lx.errno(lx.mprotect(ptr, len, .{ .READ = true, .EXEC = true })) != .SUCCESS) {
        _ = lx.munmap(ptr, len);
        return error.MprotectFailed;
    }
    return ptr[0..len];
}

pub fn execFree(mem: []align(4096) u8) void {
    if (is_windows) {
        _ = k32.VirtualFree(mem.ptr, 0, k32.MEM_RELEASE);
        return;
    }
    _ = std.os.linux.munmap(mem.ptr, mem.len);
}
