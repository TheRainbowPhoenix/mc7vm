//! Byte-backed bool EXTENSION ops (BBOOL family, MOVE_BOOL_18/81, JMP_BBOOL): the real DLL has no templates for them (it rejects the
//! blocks), so these are VM extensions with the Python VM's semantics.  Vectors: tools/gen_ext_vec.py (expected windows from an independent
//! model, not from the DLL), run on every backend with a 256-byte window bound to @PB.4.
const std = @import("std");
const mc7 = @import("mc7vm");

fn unhex(a: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

fn runKind(kind: mc7.backend.Kind) !void {
    const a = std.testing.allocator;
    var it = std.mem.splitScalar(u8, @embedFile("data/ext_vec.jsonl"), '\n');
    var ok: usize = 0;
    var n: usize = 0;
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        const code = try unhex(a, obj.get("code").?.string);
        defer a.free(code);
        var module = try mc7.backend.Module.load(a, kind, code, &.{});
        defer module.deinit();
        for (obj.get("vec").?.array.items) |v| {
            const pb = try unhex(a, v.object.get("pb4").?.string);
            defer a.free(pb);
            const want = try unhex(a, v.object.get("want").?.string);
            defer a.free(want);
            const flat = try a.alloc(u8, mc7.mem.z7.db_start);
            defer a.free(flat);
            @memset(flat, 0);
            const local = try a.alloc(u8, 0x3000);
            defer a.free(local);
            @memset(local, 0);
            var memory = mc7.mem.Memory.fromZ7(flat, local);
            memory.bindSlot(false, 4, pb, false);
            var ctx = mc7.vm.Ctx{ .mem = &memory };
            const r = module.run(&ctx, 100_000);
            n += 1;
            if (r.fault == null and std.mem.eql(u8, pb, want)) ok += 1 else std.debug.print("ext {s} [{s}] vector {d} differs (fault {any})\n", .{ obj.get("prog").?.string, @tagName(module.kind), n, r.fault });
        }
    }
    std.debug.print("ext [{s}]: {d}/{d} vectors match the model\n", .{ @tagName(kind), ok, n });
    try std.testing.expectEqual(n, ok);
}

test "BBOOL extension ops: threaded" {
    try runKind(.threaded);
}
test "BBOOL extension ops: predecoded" {
    try runKind(.predecoded);
}
test "BBOOL extension ops: x64 JIT" {
    try runKind(.x64);
}

// ---- NADDR_INDEX_GRANT (VM extension; the DLL refuses it): OB123 grants @PC.4 an instance-data window per call; the host callee tags it.
fn obResolve(_: ?*anyopaque, _: u32, _: u32, _: u32) bool {
    return true;
}
var ob_calls: u32 = 0;
fn obRun(_: ?*anyopaque, caller: *mc7.mem.Memory, _: bool, _: u32) mc7.mem.CallError!bool {
    const s = caller.pslots[256 + 4];
    if (!s.bound or s.data.len == 0) return error.Abort;
    ob_calls += 1;
    s.data[0] = @intCast(ob_calls);
    return true;
}

test "OB123: NADDR_INDEX_GRANT binds @PC.4 to instance data per call (all backends)" {
    const a = std.testing.allocator;
    const hex = std.mem.trim(u8, @embedFile("data/ob123.hex"), "\n ");
    const code = try unhex(a, hex);
    defer a.free(code);
    var tab: [14]mc7.compile.Callee = undefined;
    for (&tab, 0..) |*t, i| t.* = .{ .hash = 0x96FC5F08, .kind = 2, .id = @intCast(i + 1) };
    mc7.compile.callees = &tab;
    defer mc7.compile.callees = null;
    for ([_]mc7.backend.Kind{ .threaded, .predecoded, .x64 }) |kind| {
        var module = try mc7.backend.Module.load(a, kind, code, &.{});
        defer module.deinit();
        const flat = try a.alloc(u8, mc7.mem.z7.db_start + 40 * mc7.mem.z7.db_size);
        defer a.free(flat);
        @memset(flat, 0);
        const local = try a.alloc(u8, 0x3000);
        defer a.free(local);
        @memset(local, 0);
        var memory = mc7.mem.Memory.fromZ7(flat, local);
        const host = mc7.mem.CallHost{ .resolve = obResolve, .run = obRun };
        memory.call_host = &host;
        ob_calls = 0;
        var ctx = mc7.vm.Ctx{ .mem = &memory };
        const r = module.run(&ctx, 100_000);
        try std.testing.expect(r.fault == null);
        try std.testing.expectEqual(@as(u32, 14), ob_calls);
        for (0..14) |i| try std.testing.expectEqual(@as(u8, @intCast(i + 1)), memory.dbs[(14 + i) * mc7.mem.z7.db_size]);
    }
}
