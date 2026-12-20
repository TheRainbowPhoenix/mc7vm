//! Real-form operands: native slots (@SL/@SB), pointer-slot indirect operands, and real TIA-compiled blocks, against the x86 DLL
//! (unicorn).  tests/data/slots_corpus.jsonl is produced by tools/gen_slots_corpus.py: the DLL's compile output (record stream +
//! operand blobs) and execution results with a 256-byte window bound to @PB.4 (class B n=4) and @PL.1 (class A n=1).
const std = @import("std");
const mc7 = @import("mc7vm");
const decode = mc7.decode;
const compile = mc7.compile;
const vm = mc7.vm;

fn unhex(a: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

const NAT0: usize = 0x78;
const NAT1: usize = 0x856;

fn runKind(comptime data: []const u8, kind: mc7.backend.Kind) !void {
    mc7.vm.ret_oracle = true;
    defer mc7.vm.ret_oracle = false;
    const a = std.testing.allocator;
    var it = std.mem.splitScalar(u8, data, '\n');
    var progs: usize = 0;
    var cmp_ok: usize = 0;
    var cmp_bad: usize = 0;
    var vec_ok: usize = 0;
    var vec_n: usize = 0;
    var shown: usize = 0;
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        if (obj.get("stream") == null) continue;
        const name = obj.get("prog").?.string;
        const code = try unhex(a, obj.get("code").?.string);
        defer a.free(code);
        const cst = try unhex(a, obj.get("const").?.string);
        defer a.free(cst);
        progs += 1;
        // synthetic programs end in `RET TRUE` (the DLL returns RLO=1 there, the corpus `RET` convention clears it); only real blocks compare RLO
        const cmp_rlo = std.mem.indexOfScalar(u8, name, '@') != null;
        if (kind == .threaded) {
            // compile-level: operand blobs must equal the DLL's words exactly
            var prog = decode.decodeAll(a, code, cst) catch {
                cmp_bad += 1;
                continue;
            };
            defer prog.deinit(a);
            var c = try compile.compile(a, &prog, code.len);
            defer c.deinit(a);
            const want = obj.get("blobs").?.array.items;
            var same = c.status.code == 0 and want.len == c.blobs.len;
            if (same) for (want, c.blobs) |w, g| {
                const wv: u32 = @intCast(w.integer);
                const first: u32 = @intCast(obj.get("first").?.integer);
                if (wv != g and !(wv > 0x40000000 and (wv -% first) / 4 == g)) same = false;
            };
            // record stream (class + template id words; slot offsets are relative so they compare exactly)
            const wst = obj.get("stream").?.array.items;
            const first: u32 = @intCast(obj.get("first").?.integer);
            var stream_same = wst.len <= c.words.len;
            if (stream_same) for (wst, 0..) |w, i| {
                const wv: u32 = @intCast(w.integer);
                // absolute jump targets in the DLL stream are word indices relative to the first record here
                if (wv != c.words[i] and !(wv > 0x40000000 and (wv -% first) / 4 == c.words[i])) stream_same = false;
            };
            if (!stream_same and shown < 12) {
                shown += 1;
                std.debug.print("STREAMDIFF {s} want len {d} got len {d} status {d}/{d}\n", .{ name, wst.len, c.words.len, c.status.code, c.status.detail });
                for (wst, 0..) |w, i| {
                    if (i < c.words.len and @as(u32, @intCast(w.integer)) != c.words[i]) std.debug.print("STREAM {s} word {d}: want {x} got {x}\n", .{ name, i, w.integer, c.words[i] });
                }
            }
            if (!stream_same) same = false;
            if (same) cmp_ok += 1 else {
                cmp_bad += 1;
                if (shown < 12) {
                    shown += 1;
                    std.debug.print("BLOB {s}: status {d} want {d} words got {d}: {any}\n", .{ name, c.status.code, want.len, c.blobs.len, c.blobs });
                    for (want, 0..) |w, i| {
                        if (i < c.blobs.len and @as(u32, @intCast(w.integer)) != c.blobs[i]) std.debug.print("   blob[{d}] want {x} got {x}\n", .{ i, w.integer, c.blobs[i] });
                    }
                }
            }
        }
        var module = mc7.backend.Module.load(a, kind, code, cst) catch continue;
        defer module.deinit();
        if (obj.get("first")) |fv| mc7.vm.code_base = @intCast(fv.integer); // JMP_IN stores code addresses
        for (obj.get("vec").?.array.items) |v| {
            const vo = v.object;
            var pb4: [0x100]u8 = undefined;
            var pl1: [0x100]u8 = undefined;
            _ = try std.fmt.hexToBytes(&pb4, vo.get("pb4").?.string);
            const pb4_in = pb4;
            _ = try std.fmt.hexToBytes(&pl1, vo.get("pl1").?.string);
            var io: [512]u8 = @splat(0);
            var qo: [512]u8 = @splat(0);
            var mo: [512]u8 = @splat(0);
            var local: [0x100]u8 = @splat(0);
            var memory = vm.Memory{ .input = &io, .output = &qo, .merker = &mo, .local = &local };
            memory.bindSlot(false, 4, &pb4, if (vo.get("ro")) |r| r.integer != 0 else false);
            memory.bindSlot(true, 1, &pl1, false);
            const n0 = try unhex(a, vo.get("nat0").?.string);
            defer a.free(n0);
            const n1 = try unhex(a, vo.get("nat1").?.string);
            defer a.free(n1);
            @memcpy(memory.native[NAT0..][0..n0.len], n0);
            @memcpy(memory.native[NAT1..][0..n1.len], n1);
            var ctx = vm.Ctx{ .mem = &memory, .rlo = vo.get("rlo").?.integer != 0 };
            const res = module.run(&ctx, 20_000_000);
            var o4: [0x100]u8 = undefined;
            var o5: [0x100]u8 = undefined;
            _ = try std.fmt.hexToBytes(&o4, vo.get("o_pb4").?.string);
            _ = try std.fmt.hexToBytes(&o5, vo.get("o_pl1").?.string);
            const on0 = try unhex(a, vo.get("o_nat0").?.string);
            defer a.free(on0);
            const on1 = try unhex(a, vo.get("o_nat1").?.string);
            defer a.free(on1);
            vec_n += 1;
            const ok = std.mem.eql(u8, &pb4, &o4) and std.mem.eql(u8, &pl1, &o5) and
                std.mem.eql(u8, memory.native[NAT0..][0..on0.len], on0) and std.mem.eql(u8, memory.native[NAT1..][0..on1.len], on1) and
                (res.fault != null) == (vo.get("fault").?.integer != 0) and (res.fault != null or !cmp_rlo or res.rlo == (vo.get("rlo_out").?.integer != 0));
            if (ok) vec_ok += 1 else if (shown < 12) {
                shown += 1;
                if (!std.mem.eql(u8, &pb4, &o4)) std.debug.print("   {s} A {x} B {x} ours {x} dll {x}\n", .{ name, pb4_in[0..8], pb4_in[8..16], pb4[16..24], o4[16..24] });
                if (!std.mem.eql(u8, &pb4, &o4)) for (0..0x100) |ix| {
                    if (pb4[ix] != o4[ix]) std.debug.print("   {s} pb4[{x}] got {x:0>2} want {x:0>2}\n", .{ name, ix, pb4[ix], o4[ix] });
                };
                for (on0, 0..) |wb, ix| {
                    if (memory.native[NAT0 + ix] != wb) std.debug.print("   {s} nat0[{x}] ours {x:0>2} dll {x:0>2}\n", .{ name, ix, memory.native[NAT0 + ix], wb });
                }
                for (on1, 0..) |wb, ix| {
                    if (memory.native[NAT1 + ix] != wb) std.debug.print("   {s} nat1[{x}] ours {x:0>2} dll {x:0>2}\n", .{ name, NAT1 + ix, memory.native[NAT1 + ix], wb });
                }
                std.debug.print("  pb4 {} pl1 {} n0 {} n1 {}\n", .{ std.mem.eql(u8, &pb4, &o4), std.mem.eql(u8, &pl1, &o5), std.mem.eql(u8, memory.native[NAT0..][0..on0.len], on0), std.mem.eql(u8, memory.native[NAT1..][0..on1.len], on1) });
                std.debug.print("EXEC {s} [{s}] fault={any} dllfault={d} rlo {any}/{any} in {any}\n", .{ name, @tagName(kind), res.fault, vo.get("fault").?.integer, res.rlo, vo.get("rlo_out").?.integer, vo.get("rlo").?.integer });
            }
        }
    }
    std.debug.print("slots [{s}]: {d} programs; blob-exact {d} / mismatched {d}; vectors exact {d}/{d}\n", .{ @tagName(kind), progs, cmp_ok, cmp_bad, vec_ok, vec_n });
    try std.testing.expectEqual(vec_n, vec_ok);
    if (kind == .threaded) try std.testing.expectEqual(@as(usize, 0), cmp_bad);
}

test "real-form operands (native slots, pointer-slot indirect) vs DLL: threaded" {
    try runKind(@embedFile("data/ptr_corpus.jsonl"), .threaded);
    try runKind(@embedFile("data/slots_corpus.jsonl"), .threaded);
}
test "real-form operands vs DLL: predecoded" {
    try runKind(@embedFile("data/ptr_corpus.jsonl"), .predecoded);
    try runKind(@embedFile("data/slots_corpus.jsonl"), .predecoded);
}
test "real-form operands vs DLL: x64" {
    try runKind(@embedFile("data/ptr_corpus.jsonl"), .x64);
    try runKind(@embedFile("data/slots_corpus.jsonl"), .x64);
}

test "float special values / denormals vs DLL: threaded" {
    try runKind(@embedFile("data/denorm_corpus.jsonl"), .threaded);
}
test "float special values / denormals vs DLL: predecoded" {
    try runKind(@embedFile("data/denorm_corpus.jsonl"), .predecoded);
}
test "float special values / denormals vs DLL: x64" {
    try runKind(@embedFile("data/denorm_corpus.jsonl"), .x64);
}

test "array indexing / dynamic pointer-slot operands / loops vs DLL (all backends)" {
    inline for (.{ mc7.backend.Kind.threaded, .predecoded, .x64 }) |k| try runKind(@embedFile("data/ctl_corpus.jsonl"), k);
}






