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

const Stat = struct { pass: usize = 0, fail: usize = 0, unimpl: usize = 0 };
var stats: std.StringHashMapUnmanaged(Stat) = .empty;

fn statFor(name: []const u8) *Stat {
    const gp = stats.getOrPut(std.heap.page_allocator, std.heap.page_allocator.dupe(u8, name) catch unreachable) catch unreachable;
    if (!gp.found_existing) gp.value_ptr.* = .{};
    return gp.value_ptr;
}

const FRAME = 0x3000;

fn runCorpus(comptime data: []const u8, label: []const u8, _: *usize, kind: mc7.backend.Kind) !void {
    mc7.vm.ret_oracle = true;
    defer mc7.vm.ret_oracle = false;
    const a = std.testing.allocator;
    var it = std.mem.splitScalar(u8, data, '\n');
    var total_pass: usize = 0;
    var total: usize = 0;
    stats.clearRetainingCapacity();
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        if (obj.get("status").?.integer != 0) continue;
        const vecv = obj.get("vec") orelse continue;
        const name = if (obj.get("op")) |o| o.string else obj.get("prog").?.string;
        const code = try unhex(a, obj.get("code").?.string);
        defer a.free(code);
        const cst = try unhex(a, obj.get("const").?.string);
        defer a.free(cst);
        var module = mc7.backend.Module.load(a, kind, code, cst) catch continue;
        defer module.deinit();
        // intervals
        var ivs: std.ArrayList([2]usize) = .empty;
        defer ivs.deinit(a);
        if (obj.get("iv")) |iv| {
            for (iv.array.items) |p| try ivs.append(a, .{ @intCast(p.array.items[0].integer), @intCast(p.array.items[1].integer) });
        } else {
            const first = vecv.array.items[0].object.get("in").?.string;
            try ivs.append(a, .{ 0, first.len / 2 });
        }
        for (vecv.array.items) |v| {
            const vo = v.object;
            const inp = try unhex(a, vo.get("in").?.string);
            defer a.free(inp);
            const want_out = try unhex(a, vo.get("out").?.string);
            defer a.free(want_out);
            var frame: [FRAME]u8 = @splat(0);
            var pos: usize = 0;
            for (ivs.items) |iv| {
                @memcpy(frame[iv[0]..iv[1]], inp[pos .. pos + (iv[1] - iv[0])]);
                pos += iv[1] - iv[0];
            }
            var io: [512]u8 = @splat(0);
            var qo: [512]u8 = @splat(0);
            var mo: [512]u8 = @splat(0);
            var memory = vm.Memory{ .input = &io, .output = &qo, .merker = &mo, .local = frame[0 .. if (std.mem.eql(u8, label, "ops")) 0x100 else FRAME] };
            var pool: [256]u8 = @splat(0);
            if (obj.get("bind_consts") != null) { // const-string corpus: constant pool bound (harness model of the resolver, see mem.normalizeConstStrings)
                @memcpy(pool[0..cst.len], cst);
                mc7.mem.normalizeConstStrings(pool[0..cst.len]);
                memory.consts = pool[0 .. cst.len];
            }
            memory.bindSlot(false, 4, memory.local, false); // real TIA blocks reach their data through @PB.4 (aliased onto the frame in the corpus)
            if (vo.get("dsig")) |d| vm.fSetDsig(&memory, @bitCast(d.integer));
            var ctx = vm.Ctx{ .mem = &memory, .rlo = (if (vo.get("rlo")) |rv| rv.integer != 0 else false) };
            const res = module.run(&ctx, 20_000_000);
            var ok = true;
            pos = 0;
            for (ivs.items) |iv| {
                if (!std.mem.eql(u8, frame[iv[0]..iv[1]], want_out[pos .. pos + (iv[1] - iv[0])])) ok = false;
                pos += iv[1] - iv[0];
            }
            if (res.rlo != ((if (vo.get("rlo_out")) |rv| rv.integer != 0 else false))) ok = false;
            const want_fault = (if (vo.get("fault")) |rv| rv.integer != 0 else false);
            if ((res.fault != null) != want_fault) ok = false;
            const st = statFor(name);
            total += 1;
            if (ok) {
                st.pass += 1;
                total_pass += 1;
            } else if (res.fault != null and res.fault.? == error.Unimplemented) {
                st.unimpl += 1;
                if (kind == .threaded and st.unimpl == 1) std.debug.print("U|{s}|{d}\n", .{ name, vm.last_unimpl });
            } else {
                st.fail += 1;
                if (kind == .threaded and st.fail <= 3 and (std.mem.startsWith(u8, name, "gps") or std.mem.startsWith(u8, name, "c_"))) {
                    var p2: usize = 0;
                    var shown_d: usize = 0;
                    if (vo.get("lat")) |lv| std.debug.print("D|{s}|lat {any} lon {any}\n", .{ name, lv, vo.get("lon").? });
                    for (ivs.items) |iv| {
                        var o: usize = iv[0];
                        while (o < iv[1]) : (o += 8) {
                            const e = want_out[p2 + (o - iv[0]) ..][0..@min(8, iv[1] - o)];
                            if (!std.mem.eql(u8, frame[o..][0..e.len], e) and shown_d < 6) {
                                shown_d += 1;
                                std.debug.print("D|{s}|in {x}|off {x}|want {x}|got {x}|rlo {d}|fault {any}\n", .{ name, inp[4..14], o, e, frame[o..][0..e.len], @intFromBool(res.rlo), res.fault });
                            }
                        }
                        p2 += iv[1] - iv[0];
                    }
                    if (shown_d == 0) std.debug.print("D|{s}|data equal; rlo {d} fault {any}\n", .{ name, @intFromBool(res.rlo), res.fault });
                }
                if (kind == .threaded and st.fail <= 24 and !std.mem.startsWith(u8, name, "gps") and !std.mem.startsWith(u8, name, "c_")) {
                    std.debug.print("F|{s}|{s}|{d}|{s}|{s}|{x}|{d}|{any}\n", .{ name, if (obj.get("types")) |t| (std.json.Stringify.valueAlloc(std.heap.page_allocator, t, .{}) catch "") else "", (if (vo.get("rlo")) |rv| rv.integer else 0), vo.get("in").?.string, vo.get("out").?.string, frame[0..want_out.len], @intFromBool(res.rlo), res.fault });
                }
            }
        }
    }
    var names: std.ArrayList([]const u8) = .empty;
    defer names.deinit(std.heap.page_allocator);
    var itr = stats.iterator();
    while (itr.next()) |e| try names.append(std.heap.page_allocator, e.key_ptr.*);
    std.mem.sort([]const u8, names.items, {}, struct {
        fn lt(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.lt);
    var okn: usize = 0;
    var line_buf: std.ArrayList(u8) = .empty;
    defer line_buf.deinit(std.heap.page_allocator);
    for (names.items) |n| {
        const s = stats.get(n).?;
        if (s.fail == 0 and s.unimpl == 0) {
            okn += 1;
        } else {
            try line_buf.print(std.heap.page_allocator, " {s}:{d}/{d}/{d}", .{ n, s.pass, s.fail, s.unimpl });
        }
    }
    std.debug.print("{s} [{s}]: {d}/{d} vectors exact; ops fully passing {d}/{d}\n  not passing (pass/fail/unimplemented):{s}\n", .{ label, @tagName(kind), total_pass, total, okn, names.items.len, line_buf.items });
    if (std.mem.eql(u8, label, "strs") or std.mem.eql(u8, label, "cstrs") or std.mem.eql(u8, label, "gps_whole")) try std.testing.expectEqual(total, total_pass); // string corpora must be exact
}

test "execute ops corpus vs DLL record interpreter (all backends)" {
    var shown: usize = 0;
    inline for (.{ mc7.backend.Kind.threaded, .predecoded, .x64 }) |k| try runCorpus(@embedFile("data/ops_corpus.jsonl"), "ops", &shown, k);
}
test "execute whole programs vs DLL record interpreter (all backends)" {
    var shown: usize = 0;
    inline for (.{ mc7.backend.Kind.threaded, .predecoded, .x64 }) |k| try runCorpus(@embedFile("data/progs_corpus.jsonl"), "progs", &shown, k);
}
test "execute string operators (STR_COPY, *_CMP_STR) vs DLL record interpreter (all backends)" {
    var shown: usize = 0;
    inline for (.{ mc7.backend.Kind.threaded, .predecoded, .x64 }) |k| try runCorpus(@embedFile("data/strs_corpus.jsonl"), "strs", &shown, k);
}
test "execute const-string programs (literals in the bound constant pool) vs DLL record interpreter (all backends)" {
    var shown: usize = 0;
    inline for (.{ mc7.backend.Kind.threaded, .predecoded, .x64 }) |k| try runCorpus(@embedFile("data/cstrs_corpus.jsonl"), "cstrs", &shown, k);
}
test "execute the whole GPS->UTM program (real IF/ELSE jumps, no harness branching) vs DLL record interpreter (all backends)" {
    var shown: usize = 0;
    inline for (.{ mc7.backend.Kind.threaded, .predecoded, .x64 }) |k| try runCorpus(@embedFile("data/gps_whole_corpus.jsonl"), "gps_whole", &shown, k);
}
test "execute reference bins (bins2) vs DLL record interpreter (all backends)" {
    var shown: usize = 0;
    inline for (.{ mc7.backend.Kind.threaded, .predecoded, .x64 }) |k| try runCorpus(@embedFile("data/bins_corpus.jsonl"), "bins", &shown, k);
}
test "GPS lat/long -> UTM program (ST_GPS_UTM.st) vs the real x86 templates (all backends)" {
    // The compile step does not link conditional jumps (DLL behaviour, report section 12), so like the x86 harness the
    // IF/ELSE is followed from the real compare result: segments s0 (..compare), s1 (THEN), s2 (ELSE), s3 (rest).
    const a = std.heap.page_allocator;
    const line = std.mem.sliceTo(@embedFile("data/gps_corpus.jsonl"), '\n');
    const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
    const obj = parsed.value.object;
    const jc = obj.get("jc").?.integer;
    var total: usize = 0;
    var good: usize = 0;
    inline for (.{ mc7.backend.Kind.threaded, .predecoded, .x64 }) |kind| {
        var mods: [4]mc7.backend.Module = undefined;
        for (obj.get("segs").?.array.items, 0..) |sg, k| {
            const code = try unhex(a, sg.object.get("code").?.string);
            const cst = try unhex(a, sg.object.get("const").?.string);
            mods[k] = try mc7.backend.Module.load(a, kind, code, cst);
        }
        defer for (&mods) |*m| m.deinit();
        const ivs = obj.get("iv").?.array.items;
        for (obj.get("vec").?.array.items) |v| {
            const inp = try unhex(a, v.object.get("in").?.string);
            const want = try unhex(a, v.object.get("out").?.string);
            var frame: [FRAME]u8 = @splat(0);
            var pos: usize = 0;
            for (ivs) |iv| {
                const s0: usize = @intCast(iv.array.items[0].integer);
                const s1: usize = @intCast(iv.array.items[1].integer);
                @memcpy(frame[s0..s1], inp[pos .. pos + (s1 - s0)]);
                pos += s1 - s0;
            }
            var io: [512]u8 = @splat(0);
            var qo: [512]u8 = @splat(0);
            var mo: [512]u8 = @splat(0);
            var memory = vm.Memory{ .input = &io, .output = &qo, .merker = &mo, .local = &frame };
            var ctx = vm.Ctx{ .mem = &memory };
            const r0 = mods[0].run(&ctx, 400000);
            const take_else = if (jc == 2) !r0.rlo else r0.rlo;
            ctx.rlo = false;
            _ = mods[if (take_else) 2 else 1].run(&ctx, 400000);
            _ = mods[3].run(&ctx, 400000);
            var ok = true;
            pos = 0;
            for (ivs) |iv| {
                const s0: usize = @intCast(iv.array.items[0].integer);
                const s1: usize = @intCast(iv.array.items[1].integer);
                if (!std.mem.eql(u8, frame[s0..s1], want[pos .. pos + (s1 - s0)])) {
                    ok = false;
                    if (kind == .threaded) {
                        var o: usize = s0;
                        while (o < s1) : (o += 8) {
                            const e = want[pos + (o - s0) ..][0..@min(8, s1 - o)];
                            if (!std.mem.eql(u8, frame[o..][0..e.len], e)) std.debug.print("GPSDIFF off {x} want {x} got {x}\n", .{ o, e, frame[o..][0..e.len] });
                        }
                    }
                }
                pos += s1 - s0;
            }
            total += 1;
            if (ok) good += 1 else if (kind == .threaded) std.debug.print("GPSFAIL lat {any}\n", .{v.object.get("lat").?});
        }
    }
    std.debug.print("gps_utm [3 backends]: {d}/{d} points bit-identical to the real x86 templates (all frame bytes)\n", .{ good, total });
    try std.testing.expectEqual(total, good);
}









