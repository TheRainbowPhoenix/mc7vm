//! Block-call run-time scenarios (tests/data/calls_run.jsonl, tools/gen_calls_run.py): caller + callee blocks, compiled by OUR compiler
//! (every block was also accepted by the DLL's compiler).  The expected results come from an independent model of the programs, NOT from the DLL
//! (the oracle has no CPU block table, so CALL_EXECUTE cannot run there): this checks the VM's call model, not DLL parity.
const std = @import("std");
const mc7 = @import("mc7vm");
const vm = mc7.vm;
const compile = mc7.compile;

fn unhex(a: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

fn runKind(kind: mc7.backend.Kind) !void {
    const a = std.testing.allocator;
    var it = std.mem.splitScalar(u8, @embedFile("data/calls_run.jsonl"), '\n');
    var n_ok: usize = 0;
    var n: usize = 0;
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        const name = obj.get("name").?.string;
        // compile-time callee table = the table the DLL compiled against
        var tab: std.ArrayList(compile.Callee) = .empty;
        defer tab.deinit(a);
        for (obj.get("table").?.array.items) |e| try tab.append(a, .{ .kind = @intCast(e.array.items[0].integer), .id = @intCast(e.array.items[1].integer), .hash = @intCast(e.array.items[2].integer) });
        compile.callees = tab.items;
        defer compile.callees = null;
        var mods: std.ArrayList(*mc7.backend.Module) = .empty;
        defer {
            for (mods.items) |m| {
                m.deinit();
                a.destroy(m);
            }
            mods.deinit(a);
        }
        var entries: std.ArrayList(mc7.calls.Entry) = .empty;
        defer entries.deinit(a);
        for (obj.get("callees").?.array.items) |c| {
            const code = try unhex(a, c.object.get("code").?.string);
            defer a.free(code);
            const cst = try unhex(a, c.object.get("const").?.string);
            defer a.free(cst);
            const m = try a.create(mc7.backend.Module);
            m.* = try mc7.backend.Module.load(a, kind, code, cst);
            try mods.append(a, m);
            try entries.append(a, .{ .hash = @intCast(c.object.get("hash").?.integer), .kind = @intCast(c.object.get("kind").?.integer), .module = m });
        }
        const code = try unhex(a, obj.get("code").?.string);
        defer a.free(code);
        const cst = try unhex(a, obj.get("const").?.string);
        defer a.free(cst);
        var caller = try mc7.backend.Module.load(a, kind, code, cst);
        defer caller.deinit();
        var table = mc7.calls.CallTable{ .entries = entries.items };
        const host = table.host();
        for (obj.get("vec").?.array.items) |v| {
            var win: [256]u8 = undefined;
            var want: [256]u8 = undefined;
            _ = try std.fmt.hexToBytes(&win, v.object.get("win").?.string);
            _ = try std.fmt.hexToBytes(&want, v.object.get("out").?.string);
            var io: [512]u8 = @splat(0);
            var qo: [512]u8 = @splat(0);
            var mo: [512]u8 = @splat(0);
            var local: [0x100]u8 = @splat(0);
            var memory = vm.Memory{ .input = &io, .output = &qo, .merker = &mo, .local = &local };
            memory.bindSlot(false, 4, &win, false);
            memory.call_host = &host;
            var ctx = vm.Ctx{ .mem = &memory, .rlo = v.object.get("rlo").?.integer != 0 };
            const res = caller.run(&ctx, 20_000_000);
            n += 1;
            const want_rlo = v.object.get("rlo_out").?.integer != 0;
            const ok = res.fault == null and std.mem.eql(u8, &win, &want) and (res.rlo == want_rlo);
            if (ok) n_ok += 1 else std.debug.print("CALLS {s} [{s}] fault {any} rlo {} want {} win-eq {}\n", .{ name, @tagName(kind), res.fault, res.rlo, want_rlo, std.mem.eql(u8, &win, &want) });
        }
    }
    std.debug.print("calls run [{s}]: {d}/{d} vectors\n", .{ @tagName(kind), n_ok, n });
    try std.testing.expectEqual(n, n_ok);
}

test "block calls (CALL_INDEX / @SC / @PC / CALL_EXECUTE) run: all backends" {
    inline for (.{ mc7.backend.Kind.threaded, .predecoded, .x64, .x64_win64 }) |k| try runKind(k);
}
