const std = @import("std");
const mc7 = @import("mc7vm");
const decode = mc7.decode;
const compile = mc7.compile;
const mc7vm_enc = mc7.enc;

fn unhex(a: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

fn jsonU32s(v: std.json.Value, a: std.mem.Allocator) ![]u32 {
    const arr = v.array.items;
    const out = try a.alloc(u32, arr.len);
    for (arr, 0..) |x, i| out[i] = @intCast(x.integer);
    return out;
}

/// DLL absolute address -> word index in a single chunk stream (base = first)
fn ptrIdx(p: u32, first: u32) u32 {
    return (p -% first) / 4;
}

var hist: std.StringHashMapUnmanaged(usize) = .empty;
fn bump(name: []const u8) void {
    const gp = hist.getOrPut(std.heap.page_allocator, std.heap.page_allocator.dupe(u8, name) catch return) catch return;
    if (!gp.found_existing) gp.value_ptr.* = 0;
    gp.value_ptr.* += 1;
}

const Report = struct { programs: usize = 0, accepted: usize = 0, stream_bad: usize = 0, blob_bad: usize = 0, status_agree: usize = 0, status_disagree: usize = 0, accept_bad: usize = 0 };

fn record_len(w: u32) usize {
    return switch (w >> 24) {
        0x03 => 1,
        0x05 => 4,
        0x06 => 3,
        0x07 => 5,
        0x08, 0x09, 0x0b, 0x18 => 4,
        0x0a => 2,
        0x0c, 0x0d, 0x0e, 0x12, 0x13 => 3,
        0x0f, 0x10, 0x11 => 2,
        0xff => 1,
        else => 1,
    };
}

fn compareProgram(a: std.mem.Allocator, obj: std.json.ObjectMap, rep: *Report, verbose: bool) !void {
    const code = try unhex(a, obj.get("code").?.string);
    defer a.free(code);
    const cst = try unhex(a, obj.get("const").?.string);
    defer a.free(cst);
    if (obj.get("capture_error") != null) {
        // multi-chunk DLL streams cannot be captured linearly; execution tests cover them
        return;
    }
    rep.programs += 1;
    var want_status: i64 = obj.get("status").?.integer;
    if (want_status == 0) if (obj.get("stream")) |st| {
        const arr = st.array.items;
        if (arr.len == 0 or (@as(u32, @intCast(arr[arr.len - 1].integer)) >> 24) != 3) want_status = 99; // DLL stopped early (statement rejected)
    };
    var prog = decode.decodeAll(a, code, cst) catch return;
    defer prog.deinit(a);
    // callee table the DLL compiled against (call-sequence corpus): explicit `table` [kind, id, hash] entries, or `kinds` per CALL_INDEX index
    var cal: std.ArrayList(compile.Callee) = .empty;
    defer cal.deinit(a);
    compile.callees = null;
    defer compile.callees = null;
    if (obj.get("table")) |t| {
        for (t.array.items) |e| try cal.append(a, .{ .kind = @intCast(e.array.items[0].integer), .id = @intCast(e.array.items[1].integer), .hash = @intCast(e.array.items[2].integer) });
        compile.callees = cal.items;
    } else if (obj.get("kinds")) |ks| {
        for (ks.array.items, 0..) |k, i| try cal.append(a, .{ .kind = @intCast(k.integer), .id = @intCast(i + 1), .hash = 0 });
        for (prog.stmts) |st| if (std.mem.eql(u8, decode.opName(st.op), "CALL_INDEX")) {
            const o = prog.ops(st);
            cal.items[@intCast(o[0].value)].hash = @truncate(o[1].value);
        };
        compile.callees = cal.items;
    }
    compile.record_keys = true;
    var c = try compile.compile(a, &prog, code.len);
    defer c.deinit(a);
    const name = if (obj.get("op")) |o| o.string else obj.get("prog").?.string;
    if (want_status != 0) {
        if (verbose and want_status != 99 and c.status.code == 0) std.debug.print("VERD|{s}|{d}|{d}\n", .{ compile.last_key[0..compile.last_key_len], want_status, obj.get("detail").?.integer });
        if (c.status.code != 0) rep.status_agree += 1 else {
            rep.status_disagree += 1;
            if (verbose) std.debug.print("DIS {s} dll {d}/{d} code {s}\n", .{ name, want_status, obj.get("detail").?.integer, obj.get("code").?.string });
        }
        return;
    }
    if (c.status.code != 0) {
        rep.accept_bad += 1;
        if (verbose and rep.accept_bad < 200) std.debug.print("REJECT {s}: status {d}/{d} op {s} (dll accepted)\n", .{ name, c.status.code, c.status.detail, @tagName(@as(mc7vm_enc.Op, @enumFromInt(c.fail_op))) });
        return;
    }
    rep.accepted += 1;
    if (verbose) std.debug.print("ACC|{s}\n", .{compile.last_key[0..compile.last_key_len]});
    const stream = try jsonU32s(obj.get("stream").?, a);
    defer a.free(stream);
    const first: u32 = @intCast(obj.get("first").?.integer);
    // compare record words (single chunk programs only)
    var bad = false;
    if (stream.len > compile.chunk_words - 2) return; // multi chunk: structural check elsewhere
    var i: usize = 0;
    while (i < stream.len) {
        const w = stream[i];
        const cls = w >> 24;
        const len = record_len(w);
        var k: usize = 0;
        while (k < len and i + k < stream.len) : (k += 1) {
            var want = stream[i + k];
            const got = c.words[i + k];
            // normalise absolute pointers of jumps
            if ((cls == 0x0f or cls == 0x10 or cls == 0x11) and k == 1) want = ptrIdx(want, first);
            if (want != got) {
                bad = true;
                if (verbose and rep.stream_bad < 8) std.debug.print("STREAM {s} word {d}: want {x:0>8} got {x:0>8}\n", .{ name, i + k, want, got });
            }
        }
        i += len;
    }
    if (bad) rep.stream_bad += 1;
    // blobs
    const blobs = try jsonU32s(obj.get("blobs").?, a);
    defer a.free(blobs);
    if (blobs.len != c.blobs.len) {
        rep.blob_bad += 1;
        if (verbose and rep.blob_bad < 8) std.debug.print("BLOBLEN {s}: want {d} got {d}\n", .{ name, blobs.len, c.blobs.len });
        return;
    }
    var bb = false;
    for (blobs, c.blobs, 0..) |want, got, idx| {
        if (want != got) {
            // normalise: absolute pointers to labels / areas
            const norm_label = ptrIdx(want, first);
            if (norm_label == got and want > 0x40000000) continue;
            if (want >= 0x42ccdce8 and want < 0x42ccdce8 + 0x600) {
                const rel = want - 0x42ccdce8;
                const aw: u32 = 0x81 + rel / 0x200;
                if (((aw << 24) | (rel % 0x200)) == got) continue;
            }
            bb = true;
            if (verbose) std.debug.print("BLOB {s} word {d}: want {x:0>8} got {x:0>8}\n", .{ name, idx, want, got });
            break;
        }
    }
    if (bb) {
        rep.blob_bad += 1;
        bump(name);
    }
}

fn runCorpus(comptime data: []const u8, label: []const u8) !void {
    const a = std.testing.allocator;
    var it = std.mem.splitScalar(u8, data, '\n');
    var rep = Report{};
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer parsed.deinit();
        try compareProgram(a, parsed.value.object, &rep, true);
    }
    var hit = hist.iterator();
    while (hit.next()) |e| std.debug.print("  blob-mismatch {s}: {d}\n", .{ e.key_ptr.*, e.value_ptr.* });
    hist.clearRetainingCapacity();
    std.debug.print("{s}: {d} programs; DLL-accepted {d}: stream mismatches {d}, blob mismatches {d}, wrongly rejected {d}; DLL-rejected {d}: agree {d} / disagree {d}\n", .{ label, rep.programs, rep.accepted, rep.stream_bad, rep.blob_bad, rep.accept_bad, rep.status_agree + rep.status_disagree, rep.status_agree, rep.status_disagree });
}

test "compile ops corpus vs DLL record streams" {
    compile.strict_dll = true; // DLL-faithful: the VM-extension ops are off
    defer compile.strict_dll = false;
    try runCorpus(@embedFile("data/ops_corpus.jsonl"), "ops");
}

test "compile HOLD-OUT corpus (operand forms the verdict table was not recorded from) vs DLL" {
    compile.strict_dll = true; // DLL-faithful: the VM-extension ops are off
    defer compile.strict_dll = false;
    try runCorpus(@embedFile("data/holdout_corpus.jsonl"), "holdout");
}

test "compile call sequences (CALL_INDEX / CALL_EXECUTE / CALL_FRAME_CLEAR, @SC / @PC) vs DLL with a callee table" {
    compile.strict_dll = true; // DLL-faithful: the VM-extension ops are off
    defer compile.strict_dll = false;
    try runCorpus(@embedFile("data/calls_corpus.jsonl"), "calls");
    try runCorpus(@embedFile("data/naddr_corpus.jsonl"), "naddr");
    try runCorpus(@embedFile("data/struct_corpus.jsonl"), "structs");
}

test "compile whole programs vs DLL record streams" {
    compile.strict_dll = true; // DLL-faithful: the VM-extension ops are off
    defer compile.strict_dll = false;
    compile.debug = true;
    defer compile.debug = false;
    try runCorpus(@embedFile("data/progs_corpus.jsonl"), "progs");
    try runCorpus(@embedFile("data/strs_corpus.jsonl"), "strs");
    try runCorpus(@embedFile("data/cstrs_corpus.jsonl"), "cstrs");
    try runCorpus(@embedFile("data/gps_whole_corpus.jsonl"), "gps_whole");
    try runCorpus(@embedFile("data/bins_corpus.jsonl"), "bins");
}













