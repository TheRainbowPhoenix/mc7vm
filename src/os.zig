//! Platform layer: clocks, sleeping, file-backed shared memory and executable memory for the x64 JIT.
//! Linux (syscalls / mmap) and Windows (kernel32 / Win64 executable memory).
const std = @import("std");
const builtin = @import("builtin");
pub const is_windows = builtin.os.tag == .windows;

const k32 = struct {
    extern "kernel32" fn VirtualAlloc(addr: ?*anyopaque, size: usize, typ: u32, protect: u32) callconv(.winapi) ?*anyopaque;
    extern "kernel32" fn VirtualProtect(addr: *anyopaque, size: usize, protect: u32, old: *u32) callconv(.winapi) i32;
    extern "kernel32" fn VirtualFree(addr: *anyopaque, size: usize, typ: u32) callconv(.winapi) i32;
    extern "kernel32" fn FlushInstructionCache(proc: ?*anyopaque, addr: ?*const anyopaque, size: usize) callconv(.winapi) i32;
    extern "kernel32" fn GetCurrentProcess() callconv(.winapi) ?*anyopaque;
    const MEM_COMMIT = 0x1000;
    const MEM_RESERVE = 0x2000;
    const MEM_RELEASE = 0x8000;
    const PAGE_READWRITE = 0x04;
    const PAGE_EXECUTE_READ = 0x20;
};

// Keep the tested Unicode file mapping and precision clock/timer implementation.
const host = @import("host.zig");
pub const monoNs = host.nowNs;
pub const realNs = host.realNs;
pub const getpid = host.pid;
pub const sleepUntil = host.sleepUntil;
pub const Mapping = host.Mapping;

pub fn sleepNs(ns: u64) void {
    host.sleepUntil(host.nowNs() +| ns);
}

/// Shared mapping; callers using this compatibility helper must unmap the result.
pub fn mapFile(path: [:0]const u8, len: usize) ![]u8 {
    return (try Mapping.open(std.heap.page_allocator, path, len)).bytes;
}

pub fn unmapFile(bytes: []u8) void {
    (Mapping{ .bytes = bytes }).deinit();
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
