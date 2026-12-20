//! mc7run: small runner for compiled MC7+ code blocks.
//!   mc7run [--backend threaded|predecoded|x64] [--const FILE] [--rlo 0|1] [--local N] [--z7 FILE] [--dump N] CODE.bin
//! Loads CODE.bin, compiles it with the DLL-compatible compiler, runs it once on a z7-layout memory image
//! (optionally loaded from / saved back to --z7 FILE) and prints RLO, fault and the first N bytes of %L.
const std = @import("std");
const mc7 = @import("mc7vm");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const a = init.gpa;
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, a);
    defer args.deinit();
    _ = args.next();
    var kind: mc7.backend.Kind = .x64;
    var const_path: ?[]const u8 = null;
    var code_path: ?[]const u8 = null;
    var z7_path: ?[]const u8 = null;
    var rlo = false;
    var local_n: usize = 0x3000;
    var dump_n: usize = 64;
    var repeat: usize = 0;
    var seed: u64 = 0;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--backend")) {
            const v = args.next() orelse return error.MissingValue;
            kind = if (std.mem.eql(u8, v, "threaded")) .threaded else if (std.mem.eql(u8, v, "predecoded")) .predecoded else .x64;
        } else if (std.mem.eql(u8, arg, "--const")) const_path = args.next() else if (std.mem.eql(u8, arg, "--z7")) z7_path = args.next() else if (std.mem.eql(u8, arg, "--rlo")) {
            rlo = std.mem.eql(u8, args.next() orelse "0", "1");
        } else if (std.mem.eql(u8, arg, "--trace")) {
            mc7.vm.trace = true;
            mc7.compile.debug = true;
        } else if (std.mem.eql(u8, arg, "--local")) {
            local_n = try std.fmt.parseInt(usize, args.next() orelse "0", 0);
        } else if (std.mem.eql(u8, arg, "--seed")) {
            seed = try std.fmt.parseInt(u64, args.next() orelse "0", 0);
        } else if (std.mem.eql(u8, arg, "--repeat")) {
            repeat = try std.fmt.parseInt(usize, args.next() orelse "0", 0);
        } else if (std.mem.eql(u8, arg, "--dump")) {
            dump_n = try std.fmt.parseInt(usize, args.next() orelse "0", 0);
        } else code_path = arg;
    }
    const cp = code_path orelse {
        std.debug.print("usage: mc7run [--backend threaded|predecoded|x64] [--const FILE] [--rlo 0|1] [--local N] [--z7 FILE] [--dump N] CODE.bin\n", .{});
        return;
    };
    const cwd = std.Io.Dir.cwd();
    const code = try cwd.readFileAlloc(io, cp, a, .limited(1 << 24));
    defer a.free(code);
    const consts = if (const_path) |p| try cwd.readFileAlloc(io, p, a, .limited(1 << 24)) else try a.alloc(u8, 0);
    defer a.free(consts);
    var module = mc7.backend.Module.load(a, kind, code, consts) catch |e| {
        std.debug.print("load failed: {s}\n", .{@errorName(e)});
        return;
    };
    defer module.deinit();
    const flat_len = mc7.mem.z7.db_start;
    const flat = try a.alloc(u8, flat_len);
    defer a.free(flat);
    @memset(flat, 0);
    if (z7_path) |p| {
        const img = cwd.readFileAlloc(io, p, a, .limited(1 << 28)) catch null;
        if (img) |bytes| {
            defer a.free(bytes);
            @memcpy(flat[0..@min(flat_len, bytes.len)], bytes[0..@min(flat_len, bytes.len)]);
        }
    }
    const local = try a.alloc(u8, local_n);
    defer a.free(local);
    @memset(local, 0);
    var memory = mc7.mem.Memory.fromZ7(flat, local);
    const pb4 = try a.alloc(u8, 0x3000);
    defer a.free(pb4);
    @memset(pb4, 0);
    if (seed != 0) {
        var prng = std.Random.DefaultPrng.init(seed);
        const rnd = prng.random();
        rnd.bytes(pb4[0..0x400]);
        rnd.bytes(local[0..@min(local.len, 0x100)]);
    }
    memory.bindSlot(false, 4, pb4, false);
    var ctx = mc7.vm.Ctx{ .mem = &memory, .rlo = rlo };
    const r = module.run(&ctx, 10_000_000);
    std.debug.print("backend={s} rlo={d} fault={any} steps={d}\n", .{ @tagName(module.kind), @intFromBool(r.rlo), r.fault, r.steps });
    if (r.fault) |fe| if (fe == error.Unimplemented) std.debug.print("unimplemented template {d} {s}\n", .{ mc7.vm.last_unimpl, templateName(mc7.vm.last_unimpl) });
    std.debug.print("local[0..{d}] = {x}\n", .{ dump_n, local[0..@min(dump_n, local.len)] });
    std.debug.print("pb4[0..{d}] = {x}\n", .{ dump_n, pb4[0..@min(dump_n, pb4.len)] });
    if (repeat > 0) {
        const t0 = mc7.os.monoNs();
        var tot: u64 = 0;
        for (0..repeat) |_| {
            var cx = mc7.vm.Ctx{ .mem = &memory, .rlo = rlo };
            tot += module.run(&cx, 10_000_000).steps;
        }
        const ns: u64 = mc7.os.monoNs() - t0;
        std.debug.print("bench {s}: {d} runs, {d} steps, {d} ns/step\n", .{ @tagName(module.kind), repeat, tot, ns / @max(tot, 1) });
    }
    if (z7_path) |p| try cwd.writeFile(io, .{ .sub_path = p, .data = flat });
}

fn templateName(id: usize) []const u8 {
    for (mc7.tmpl.rows) |row| {
        if (row.imm == @as(i32, @intCast(id))) return row.name;
        for (row.sel) |sl| {
            if (sl.id == id) return row.name;
            for (sl.sub) |kv| if (kv[1] == id) return row.name;
        }
        for (row.sel3) |tr| if (tr[2] == id) return row.name;
    }
    return "?";
}
