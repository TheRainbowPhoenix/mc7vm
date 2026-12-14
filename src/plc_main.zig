//! mc7plc: standalone cyclic PLC runtime.  Loads a program package (JSON from python/pkgbuild.py), maps the z7 shared
//! memory file (same layout/size as z7's storage.zig) and scans the organization block every cycle - no Python involved.
//!   mc7plc PKG.json [--shm s7_plc_shm] [--max-dbs 64] [--backend x64|threaded|predecoded] [--cycle-us N] [--seconds S]
//!                   [--stats-ms 1000]
//! --cycle-us 0 free-runs (as fast as possible); otherwise the scan is paced against an absolute monotonic clock.
const std = @import("std");
const mc7 = @import("mc7vm");

const c = struct {
    extern "c" fn open(path: [*:0]const u8, flags: c_int, mode: c_uint) c_int;
    extern "c" fn ftruncate(fd: c_int, len: i64) c_int;
    extern "c" fn mmap(addr: ?*anyopaque, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) ?*anyopaque;
    extern "c" fn clock_gettime(clk: c_int, ts: *Ts) c_int;
    extern "c" fn clock_nanosleep(clk: c_int, flags: c_int, req: *const Ts, rem: ?*Ts) c_int;
    const Ts = extern struct { sec: i64, nsec: i64 };
};

fn nowNs() u64 {
    var ts: c.Ts = undefined;
    _ = c.clock_gettime(1, &ts); // CLOCK_MONOTONIC
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn sleepUntil(ns: u64) void {
    const ts = c.Ts{ .sec = @intCast(ns / 1_000_000_000), .nsec = @intCast(ns % 1_000_000_000) };
    _ = c.clock_nanosleep(1, 1, &ts, null); // TIMER_ABSTIME
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const a = init.gpa;
    var args = std.process.Args.Iterator.init(init.minimal.args);
    _ = args.next();
    var pkg: ?[]const u8 = null;
    var shm: []const u8 = "s7_plc_shm";
    var max_dbs: usize = 64;
    var kind: mc7.backend.Kind = .x64;
    var cycle_override: ?u32 = null;
    var seconds: f64 = 0;
    var stats_ms: u64 = 1000;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--shm")) shm = args.next() orelse return else if (std.mem.eql(u8, arg, "--max-dbs")) {
            max_dbs = try std.fmt.parseInt(usize, args.next() orelse "64", 0);
        } else if (std.mem.eql(u8, arg, "--backend")) {
            const v = args.next() orelse "x64";
            kind = if (std.mem.eql(u8, v, "threaded")) .threaded else if (std.mem.eql(u8, v, "predecoded")) .predecoded else .x64;
        } else if (std.mem.eql(u8, arg, "--cycle-us")) {
            cycle_override = try std.fmt.parseInt(u32, args.next() orelse "1000", 0);
        } else if (std.mem.eql(u8, arg, "--seconds")) {
            seconds = try std.fmt.parseFloat(f64, args.next() orelse "0");
        } else if (std.mem.eql(u8, arg, "--stats-ms")) {
            stats_ms = try std.fmt.parseInt(u64, args.next() orelse "1000", 0);
        } else pkg = arg;
    }
    const pp = pkg orelse {
        std.debug.print("usage: mc7plc PKG.json [--shm FILE] [--max-dbs N] [--backend x64|threaded|predecoded] [--cycle-us N] [--seconds S] [--stats-ms N]\n", .{});
        return;
    };
    const json = try std.Io.Dir.cwd().readFileAlloc(io, pp, a, .limited(1 << 28));
    defer a.free(json);
    var prog = mc7.prog.Program.load(a, kind, json) catch |e| {
        std.debug.print("package load failed: {s}\n", .{@errorName(e)});
        return;
    };
    defer prog.deinit();

    const total = mc7.mem.z7.db_start + max_dbs * mc7.mem.z7.db_size;
    const shm_z = try a.alloc(u8, shm.len + 1);
    defer a.free(shm_z);
    @memcpy(shm_z[0..shm.len], shm);
    shm_z[shm.len] = 0;
    const fd = c.open(@ptrCast(shm_z.ptr), 2 | 0o100, 0o666); // O_RDWR|O_CREAT
    if (fd < 0) return error.OpenFailed;
    if (c.ftruncate(fd, @intCast(total)) != 0) return error.TruncFailed;
    const p = c.mmap(null, total, 3, 1, fd, 0) orelse return error.MmapFailed; // PROT_READ|WRITE, MAP_SHARED
    if (@intFromPtr(p) == std.math.maxInt(usize)) return error.MmapFailed;
    const flat: []u8 = @as([*]u8, @ptrCast(p))[0..total];

    const cycle_ns: u64 = @as(u64, cycle_override orelse prog.cycle_us) * 1000;
    std.debug.print("mc7plc: {s}  backend={s}  shm={s} ({d} KiB, {d} DBs)  cycle={d} us\n", .{ prog.parsed.value.name, @tagName(kind), shm, total / 1024, max_dbs, cycle_ns / 1000 });
    const t_start = nowNs();
    var next = t_start + cycle_ns;
    var win_start = t_start;
    var win_scans: u64 = 0;
    var win_busy: u64 = 0;
    var win_max: u64 = 0;
    var overruns: u64 = 0;
    var total_scans: u64 = 0;
    while (true) {
        const t0 = nowNs();
        const st = prog.scan(flat) catch |e| {
            std.debug.print("scan fault: {s} (vm fault {any})\n", .{ @errorName(e), prog.last_err });
            return;
        };
        const t1 = nowNs();
        const dt = t1 - t0;
        win_busy += dt;
        win_max = @max(win_max, dt);
        win_scans += 1;
        total_scans += 1;
        if (cycle_ns != 0) {
            if (t1 > next) {
                overruns += 1;
                next = t1;
            }
            sleepUntil(next);
            next += cycle_ns;
        }
        const now = nowNs();
        if ((now - win_start) / 1_000_000 >= stats_ms) {
            const secs = @as(f64, @floatFromInt(now - win_start)) / 1e9;
            std.debug.print("{d:>9.0} scans/s  avg {d:>6.2} us  max {d:>7.2} us  overruns {d}  (last: {d} nodes, {d} calls, {d} vm steps)\n", .{
                @as(f64, @floatFromInt(win_scans)) / secs,
                @as(f64, @floatFromInt(win_busy)) / @as(f64, @floatFromInt(win_scans)) / 1000.0,
                @as(f64, @floatFromInt(win_max)) / 1000.0,
                overruns,
                st.nodes,
                st.calls,
                st.steps,
            });
            win_start = now;
            win_scans = 0;
            win_busy = 0;
            win_max = 0;
        }
        if (seconds > 0 and @as(f64, @floatFromInt(now - t_start)) / 1e9 >= seconds) break;
    }
    std.debug.print("mc7plc: stopped after {d} scans\n", .{total_scans});
}
