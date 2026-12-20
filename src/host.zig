//! Host OS services shared by the VM and command-line runtimes.
//! Windows uses Win32 file mappings and clocks; Linux retains the existing shared
//! mmap layout and monotonic clock. The VM core does not require libc.
const std = @import("std");
const builtin = @import("builtin");

const c = struct {
    extern "c" fn open(path: [*:0]const u8, flags: c_int, mode: c_uint) c_int;
    extern "c" fn ftruncate(fd: c_int, len: i64) c_int;
    extern "c" fn mmap(addr: ?*anyopaque, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) ?*anyopaque;
    extern "c" fn munmap(addr: *anyopaque, len: usize) c_int;
    extern "c" fn close(fd: c_int) c_int;
    extern "c" fn getpid() c_int;
    extern "c" fn clock_nanosleep(clk: c_int, flags: c_int, req: *const Timespec, rem: ?*Timespec) c_int;
    const Timespec = extern struct { sec: i64, nsec: i64 };
};

const win = struct {
    const Handle = std.os.windows.HANDLE;
    const FileTime = extern struct { low: u32, high: u32 };
    extern "kernel32" fn QueryPerformanceCounter(value: *i64) callconv(.winapi) i32;
    extern "kernel32" fn QueryPerformanceFrequency(value: *i64) callconv(.winapi) i32;
    extern "kernel32" fn GetSystemTimePreciseAsFileTime(value: *FileTime) callconv(.winapi) void;
    extern "kernel32" fn GetCurrentProcessId() callconv(.winapi) u32;
    extern "kernel32" fn CreateFileW(path: [*:0]const u16, access: u32, share: u32, security: ?*anyopaque, disposition: u32, flags: u32, template: ?Handle) callconv(.winapi) ?Handle;
    extern "kernel32" fn GetFileSizeEx(file: Handle, size: *i64) callconv(.winapi) i32;
    extern "kernel32" fn SetFilePointerEx(file: Handle, distance: i64, position: ?*i64, method: u32) callconv(.winapi) i32;
    extern "kernel32" fn SetEndOfFile(file: Handle) callconv(.winapi) i32;
    extern "kernel32" fn CreateFileMappingW(file: Handle, security: ?*anyopaque, protect: u32, size_high: u32, size_low: u32, name: ?[*:0]const u16) callconv(.winapi) ?Handle;
    extern "kernel32" fn MapViewOfFile(mapping: Handle, access: u32, offset_high: u32, offset_low: u32, len: usize) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn UnmapViewOfFile(addr: *anyopaque) callconv(.winapi) i32;
    extern "kernel32" fn CloseHandle(handle: Handle) callconv(.winapi) i32;

    extern "kernel32" fn CreateWaitableTimerExW(security: ?*anyopaque, name: ?[*:0]const u16, flags: u32, access: u32) callconv(.winapi) ?Handle;
    extern "kernel32" fn SetWaitableTimer(timer: Handle, due: *const i64, period: i32, completion: ?*anyopaque, arg: ?*anyopaque, resume_: i32) callconv(.winapi) i32;
    extern "kernel32" fn WaitForSingleObject(handle: Handle, milliseconds: u32) callconv(.winapi) u32;
    extern "kernel32" fn Sleep(milliseconds: u32) callconv(.winapi) void;
};

/// Monotonic nanoseconds, independent of changes to the wall clock.
pub fn nowNs() u64 {
    if (builtin.os.tag == .windows) {
        var count: i64 = 0;
        var freq: i64 = 0;
        if (win.QueryPerformanceCounter(&count) == 0 or win.QueryPerformanceFrequency(&freq) == 0 or freq <= 0) unreachable;
        return @intCast(@divTrunc(@as(i128, count) * 1_000_000_000, freq));
    }
    const linux = std.os.linux;
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

/// Nanoseconds since the Unix epoch (UTC), not the Windows FILETIME epoch.
pub fn realNs() i128 {
    if (builtin.os.tag == .windows) {
        var ft: win.FileTime = undefined;
        win.GetSystemTimePreciseAsFileTime(&ft);
        const ticks = (@as(u64, ft.high) << 32) | ft.low;
        return (@as(i128, ticks) - 116444736000000000) * 100;
    }
    const linux = std.os.linux;
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return @as(i128, ts.sec) * 1_000_000_000 + ts.nsec;
}

pub fn pid() u32 {
    if (builtin.os.tag == .windows) return win.GetCurrentProcessId();
    return @intCast(c.getpid());
}

/// Pace scans against an absolute monotonic deadline. Windows timers use relative
/// 100 ns units; fall back to a normal timer or millisecond sleep if necessary.
pub fn sleepUntil(deadline: u64) void {
    if (builtin.os.tag == .windows) {
        const now = nowNs();
        if (now >= deadline) return;
        const remaining = deadline - now;
        const access = 0x00100002; // SYNCHRONIZE | TIMER_MODIFY_STATE
        if (win.CreateWaitableTimerExW(null, null, 2, access) orelse win.CreateWaitableTimerExW(null, null, 0, access)) |timer| {
            defer _ = win.CloseHandle(timer);
            const due: i64 = -@as(i64, @intCast(remaining / 100 + @intFromBool(remaining % 100 != 0)));
            if (win.SetWaitableTimer(timer, &due, 0, null, null, 0) != 0 and win.WaitForSingleObject(timer, 0xffffffff) == 0) return;
        }
        const after = nowNs();
        if (after >= deadline) return;
        const ns = deadline - after;
        win.Sleep(@intCast(@min(ns / 1_000_000 + @intFromBool(ns % 1_000_000 != 0), 0xfffffffe)));
        return;
    }
    const ts = c.Timespec{ .sec = @intCast(deadline / 1_000_000_000), .nsec = @intCast(deadline % 1_000_000_000) };
    // EINTR: continue sleeping until the same absolute deadline.
    while (c.clock_nanosleep(1, 1, &ts, null) == 4) {}
}

/// Shared read/write file view, preserving the z7 byte layout on both systems.
/// Closing the file and section handles after mapping does not invalidate the view.
pub const Mapping = struct {
    bytes: []u8,

    pub fn open(a: std.mem.Allocator, path: []const u8, len: usize) !Mapping {
        if (len == 0 or len > std.math.maxInt(i64)) return error.InvalidMappingLength;
        if (builtin.os.tag == .windows) {
            const path_w = try std.unicode.wtf8ToWtf16LeAllocZ(a, path);
            defer a.free(path_w);
            // GENERIC_READ|GENERIC_WRITE, FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
            // OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL.
            const file = win.CreateFileW(path_w.ptr, 0xc0000000, 7, null, 4, 0x80, null) orelse return error.OpenFailed;
            if (@intFromPtr(file) == std.math.maxInt(usize)) return error.OpenFailed;
            defer _ = win.CloseHandle(file);
            var old_len: i64 = undefined;
            if (win.GetFileSizeEx(file, &old_len) == 0) return error.TruncFailed;
            // Windows does not permit resizing a file with an active mapped view.
            // Avoid resizing an already correctly sized shared image.
            if (old_len != @as(i64, @intCast(len))) {
                if (win.SetFilePointerEx(file, @intCast(len), null, 0) == 0 or win.SetEndOfFile(file) == 0) return error.TruncFailed;
            }
            const section = win.CreateFileMappingW(file, null, 4, 0, 0, null) orelse return error.MmapFailed; // PAGE_READWRITE
            defer _ = win.CloseHandle(section);
            const p = win.MapViewOfFile(section, 6, 0, 0, len) orelse return error.MmapFailed; // FILE_MAP_READ | FILE_MAP_WRITE
            return .{ .bytes = @as([*]u8, @ptrCast(p))[0..len] };
        }
        const path_z = try a.dupeSentinel(u8, path, 0);
        defer a.free(path_z);
        const fd = c.open(path_z.ptr, 2 | 0o100, 0o666); // O_RDWR | O_CREAT
        if (fd < 0) return error.OpenFailed;
        defer _ = c.close(fd);
        if (c.ftruncate(fd, @intCast(len)) != 0) return error.TruncFailed;
        const p = c.mmap(null, len, 3, 1, fd, 0) orelse return error.MmapFailed; // PROT_READ|WRITE, MAP_SHARED
        if (@intFromPtr(p) == std.math.maxInt(usize)) return error.MmapFailed;
        return .{ .bytes = @as([*]u8, @ptrCast(p))[0..len] };
    }

    pub fn deinit(self: Mapping) void {
        if (builtin.os.tag == .windows) {
            _ = win.UnmapViewOfFile(@ptrCast(self.bytes.ptr));
        } else {
            _ = c.munmap(@ptrCast(self.bytes.ptr), self.bytes.len);
        }
    }
};
