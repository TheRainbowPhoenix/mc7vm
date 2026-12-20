//! mc7cpu: the vPLC CPU as a process.  Load memory = a PLCSIM-layout flash directory, data = the z7 shm file.
//!   mc7cpu --flash DIR [--download FILE.oms] [--shm FILE] [--max-dbs N] [--backend x64|threaded|predecoded]
//!          [--cycles N | --seconds S] [--cycle-us N] [--cold] [--dump-db N]
//! Flow (DLL reference, see docs/VPLC_RUNTIME.md): download -> flash commit (passive -> active) -> boot: install objects into the CPU
//! block table -> activate (compile FC, FB, OB) -> startup (DB work memory over z7; warm restart from retain.o) -> cycles -> retain.o.
const std = @import("std");
const mc7 = @import("mc7vm");

const c = struct {
    extern "c" fn open(path: [*:0]const u8, flags: c_int, mode: c_uint) c_int;
    extern "c" fn ftruncate(fd: c_int, len: i64) c_int;
    extern "c" fn mmap(addr: ?*anyopaque, len: usize, prot: c_int, flags: c_int, fd: c_int, off: i64) ?*anyopaque;
    extern "c" fn getpid() c_int;
    extern "c" fn clock_gettime(clk: c_int, ts: *Ts) c_int;
    extern "c" fn clock_nanosleep(clk: c_int, flags: c_int, req: *const Ts, rem: ?*Ts) c_int;
    const Ts = extern struct { sec: i64, nsec: i64 };
};
fn nowNs() u64 {
    var ts: c.Ts = undefined;
    _ = c.clock_gettime(1, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn mapFile(path: [:0]const u8, len: usize) ![]u8 {
    const fd = c.open(path.ptr, 2 | 0o100, 0o666);
    if (fd < 0) return error.OpenFailed;
    if (c.ftruncate(fd, @intCast(len)) != 0) return error.TruncFailed;
    const p = c.mmap(null, len, 3, 1, fd, 0) orelse return error.MmapFailed;
    if (@intFromPtr(p) == std.math.maxInt(usize)) return error.MmapFailed;
    return @as([*]u8, @ptrCast(p))[0..len];
}

/// Execute one control-block request (include/mc7ctl.h).  Returns the result word.
fn command(a: std.mem.Allocator, k: *mc7.ctl.Ctl, cmd: mc7.ctl.Cmd, cpu: *mc7.cpu.Cpu, flash: *mc7.store.Flash, flat: []u8, running: *bool, agg: *mc7.cpu.ScanStat) !i32 {
    switch (cmd) {
        .install, .download => {
            const pay = k.payload()[0..@min(k.payload_len, k.payload_capacity)];
            const nobj = try flash.commit(pay); // load memory first (passive -> active), then the CPU tables
            try cpu.install(pay);
            if (cmd == .install) return @intCast(nobj);
            const rej = try cpu.activate();
            try cpu.startup(flat, &.{}, false);
            return @intCast(rej);
        },
        .activate => {
            const rej = try cpu.activate();
            try cpu.startup(flat, &.{}, false);
            return @intCast(rej);
        },
        .run => running.* = true,
        .stop => running.* = false,
        .save_retain => try flash.writeRetain(cpu),
        .warm_restart, .cold_restart => {
            if (cmd == .warm_restart) try flash.writeRetain(cpu);
            const img = if (cmd == .warm_restart) try flash.readRetain() else try a.alloc(u8, 0);
            defer a.free(img);
            try cpu.startup(flat, img, true);
        },
        .shutdown => try flash.writeRetain(cpu),
        .cycle => {
            const st = try cpu.scan(flat);
            agg.obs += st.obs;
            agg.calls += st.calls;
            agg.faults += st.faults;
            agg.steps += st.steps;
            return @intCast(st.faults);
        },
        .none => {},
        _ => return -2,
    }
    return 0;
}

fn publish(k: *mc7.ctl.Ctl, cpu: *mc7.cpu.Cpu, rejected: u32, agg: *const mc7.cpu.ScanStat, last_us: u32, running: bool, seen: *u64) void {
    k.cycles = @atomicLoad(u64, &k.cycles, .monotonic) + @as(u64, if (running) 1 else 0);
    k.steps = agg.steps;
    k.faults = agg.faults;
    k.rejected = rejected;
    k.last_cycle_us = last_us;
    var nb: [4]u32 = .{ 0, 0, 0, 0 };
    for (cpu.blocks.items) |b| nb[@intFromEnum(b.kind)] += 1;
    nb[1] = @intCast(cpu.dbs.items.len);
    k.blocks = nb;
    const fresh = cpu.diag_total - seen.*;
    const have = cpu.diag.items.len;
    const take: usize = @intCast(@min(fresh, have));
    for (cpu.diag.items[have - take ..]) |d| k.pushDiag(@as(u32, d.code) << 16 | @as(u32, @intFromEnum(d.kind)) << 14 | d.number);
    seen.* = cpu.diag_total;
    for (cpu.alarm_events.items) |e| k.pushAlarm(e.key, e.state, e.ms);
    cpu.alarm_events.clearRetainingCapacity();
    @atomicStore(u32, &k.state, @intFromEnum(if (running) mc7.ctl.State.run else mc7.ctl.State.stop), .release);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const a = init.gpa;
    var args = std.process.Args.Iterator.init(init.minimal.args);
    _ = args.next();
    var flash_dir: ?[]const u8 = null;
    var download: ?[]const u8 = null;
    var shm: []const u8 = "s7_plc_shm";
    var max_dbs: usize = 64;
    var kind: mc7.backend.Kind = .x64;
    var cycles: u64 = 1;
    var seconds: f64 = 0;
    var cycle_us: u64 = 0;
    var cold = false;
    var dump_db: ?u16 = null;
    var ctl_path: ?[]const u8 = null;
    var ctl_capacity: usize = 4 << 20;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--flash")) flash_dir = args.next() else if (std.mem.eql(u8, arg, "--download")) download = args.next() else if (std.mem.eql(u8, arg, "--shm")) {
            shm = args.next() orelse shm;
        } else if (std.mem.eql(u8, arg, "--max-dbs")) {
            max_dbs = try std.fmt.parseInt(usize, args.next() orelse "64", 0);
        } else if (std.mem.eql(u8, arg, "--backend")) {
            const v = args.next() orelse "x64";
            kind = if (std.mem.eql(u8, v, "threaded")) .threaded else if (std.mem.eql(u8, v, "predecoded")) .predecoded else .x64;
        } else if (std.mem.eql(u8, arg, "--cycles")) {
            cycles = try std.fmt.parseInt(u64, args.next() orelse "1", 0);
        } else if (std.mem.eql(u8, arg, "--seconds")) {
            seconds = try std.fmt.parseFloat(f64, args.next() orelse "0");
        } else if (std.mem.eql(u8, arg, "--cycle-us")) {
            cycle_us = try std.fmt.parseInt(u64, args.next() orelse "0", 0);
        } else if (std.mem.eql(u8, arg, "--ctl")) {
            ctl_path = args.next();
        } else if (std.mem.eql(u8, arg, "--ctl-capacity")) {
            ctl_capacity = try std.fmt.parseInt(usize, args.next() orelse "4194304", 0);
        } else if (std.mem.eql(u8, arg, "--trace")) {
            mc7.vm.trace = true;
        } else if (std.mem.eql(u8, arg, "--cold")) {
            cold = true;
        } else if (std.mem.eql(u8, arg, "--dump-db")) {
            dump_db = try std.fmt.parseInt(u16, args.next() orelse "1", 0);
        }
    }
    const root = flash_dir orelse {
        std.debug.print("usage: mc7cpu --flash DIR [--download FILE.oms] [--shm FILE] [--max-dbs N] [--backend K] [--cycles N | --seconds S] [--cycle-us N] [--cold] [--dump-db N]\n" ++
            "              [--ctl FILE [--ctl-capacity BYTES]]   control block (include/mc7ctl.h): runs until MC7CTL_SHUTDOWN (or --seconds)\n", .{});
        return;
    };
    var flash = mc7.store.Flash{ .a = a, .io = io, .root = root };
    try flash.format();
    if (download) |p| {
        const payload = try std.Io.Dir.cwd().readFileAlloc(io, p, a, .limited(64 << 20));
        defer a.free(payload);
        const n = try flash.commit(payload);
        std.debug.print("download: {d} objects committed to {s}\n", .{ n, root });
    }

    // shm (same layout/size as z7's storage.zig)
    const total = mc7.mem.z7.db_start + max_dbs * mc7.mem.z7.db_size;
    const shm_z = try a.dupeSentinel(u8, shm, 0);
    defer a.free(shm_z);
    const flat = try mapFile(shm_z, total);
    var ctl: ?*mc7.ctl.Ctl = null;
    if (ctl_path) |cp| {
        const cz = try a.dupeSentinel(u8, cp, 0);
        defer a.free(cz);
        const m = try mapFile(cz, mc7.ctl.header_size + ctl_capacity);
        const k: *mc7.ctl.Ctl = @ptrCast(@alignCast(m.ptr));
        if (k.magic != mc7.ctl.magic or k.version != mc7.ctl.version) {
            @memset(m[0..mc7.ctl.header_size], 0);
            k.* = std.mem.zeroes(mc7.ctl.Ctl);
            k.version = mc7.ctl.version;
            k.header_size = mc7.ctl.header_size;
        }
        k.payload_capacity = @intCast(ctl_capacity);
        k.ack_seq = @atomicLoad(u32, &k.req_seq, .acquire); // requests from before this start are dropped
        k.cpu_pid = @intCast(c.getpid());
        k.cycle_us = @intCast(cycle_us);
        k.state = @intFromEnum(mc7.ctl.State.boot);
        @atomicStore(u32, &k.magic, mc7.ctl.magic, .release);
        ctl = k;
        if (seconds == 0) cycles = std.math.maxInt(u64);
    }

    var cpu = mc7.cpu.Cpu.init(a, kind);
    defer cpu.deinit();
    const nobj = try flash.load(&cpu);
    var rejected = try cpu.activate();
    const retain = if (cold) try a.alloc(u8, 0) else try flash.readRetain();
    defer a.free(retain);
    try cpu.startup(flat, retain, true);
    var nb: [4]u32 = .{ 0, 0, 0, 0 };
    for (cpu.blocks.items) |b| nb[@intFromEnum(b.kind)] += 1;
    std.debug.print("boot: {d} object files, OB {d} FC {d} FB {d} DB {d}, compile rejected {d}, {s} restart, backend {s}\n", .{ nobj, nb[0], nb[2], nb[3], cpu.dbs.items.len, rejected, if (retain.len == 0) "cold" else "warm", @tagName(kind) });

    const t0 = nowNs();
    var n: u64 = 0;
    var agg: mc7.cpu.ScanStat = .{};
    var running = true;
    var diag_seen: u64 = cpu.diag_total;
    if (ctl) |k| publish(k, &cpu, rejected, &agg, 0, running, &diag_seen);
    while (true) {
        const ts = nowNs();
        if (ctl) |k| if (k.pending()) |cmd| {
            const r = command(a, k, cmd, &cpu, &flash, flat, &running, &agg) catch -1;
            k.ack(r);
            if (cmd == .download or cmd == .activate) rejected = @intCast(@max(r, 0));
            if (cmd == .shutdown) {
                publish(k, &cpu, rejected, &agg, 0, false, &diag_seen);
                k.state = @intFromEnum(mc7.ctl.State.off);
                break;
            }
        };
        if (running) {
            const s = try cpu.scan(flat);
            agg.obs += s.obs;
            agg.calls += s.calls;
            agg.faults += s.faults;
            agg.steps += s.steps;
            n += 1;
        }
        if (ctl) |k| publish(k, &cpu, rejected, &agg, @intCast((nowNs() - ts) / 1000), running, &diag_seen);
        if (seconds > 0) {
            if (@as(f64, @floatFromInt(nowNs() - t0)) / 1e9 >= seconds) break;
        } else if (n >= cycles) break;
        const period: u64 = if (cycle_us > 0) cycle_us else if (!running) 250 else 0; // STOP: poll the control block every 250 us
        if (period > 0) {
            const next = ts + period * 1000;
            const now = nowNs();
            if (next > now) {
                const d = next - now;
                const req = c.Ts{ .sec = @intCast(d / 1_000_000_000), .nsec = @intCast(d % 1_000_000_000) };
                _ = c.clock_nanosleep(1, 0, &req, null);
            }
        }
    }
    const el = @as(f64, @floatFromInt(nowNs() - t0)) / 1e9;
    n = @max(n, 1);
    std.debug.print("ran {d} cycles in {d:.3} s: {d} OB runs, {d} calls, {d} faults, {d} steps ({d:.1} us/cycle)\n", .{ n, el, agg.obs, agg.calls, agg.faults, agg.steps, el * 1e6 / @as(f64, @floatFromInt(n)) });
    for (cpu.diag.items) |d| std.debug.print("  diag {d} {s}{d}\n", .{ d.code, @tagName(d.kind), d.number });
    if (dump_db) |dn| {
        const base = mc7.mem.z7.db_start + @as(usize, dn) * mc7.mem.z7.db_size;
        std.debug.print("z7 DB{d}[0..64]:", .{dn});
        for (flat[base..][0..64], 0..) |b, i| {
            if (i % 16 == 0) std.debug.print("\n  {x:0>4}:", .{i});
            std.debug.print(" {x:0>2}", .{b});
        }
        std.debug.print("\n", .{});
    }
    try flash.writeRetain(&cpu); // power-off: retentive data to retain.o
}
