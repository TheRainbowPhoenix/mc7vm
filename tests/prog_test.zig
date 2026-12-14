const std = @import("std");
const mc7 = @import("mc7vm");

fn unhex(a: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

/// The standalone GPS program (OB1 -> FB with instance DB, DB10 table) on every backend vs the x86-template corpus,
/// through the same z7 flat image layout the mc7plc runtime uses.  No Python involved.
fn gpsProg(kind: mc7.backend.Kind) !void {
    const a = std.testing.allocator;
    const pkg = @embedFile("data/gps_prog.json");
    const vecs = @embedFile("data/gps_prog_vec.jsonl");
    var prog = try mc7.prog.Program.load(a, kind, pkg);
    defer prog.deinit();
    const total = mc7.mem.z7.db_start + 16 * mc7.mem.z7.db_size;
    const flat = try a.alloc(u8, total);
    defer a.free(flat);
    @memset(flat, 0);
    const t = mc7.mem.z7.db_start + 10 * mc7.mem.z7.db_size;
    var it = std.mem.splitScalar(u8, vecs, '\n');
    var n: usize = 0;
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const p = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer p.deinit();
        const o = p.value.object;
        const lat = try unhex(a, o.get("lat").?.string);
        defer a.free(lat);
        const lon = try unhex(a, o.get("lon").?.string);
        defer a.free(lon);
        @memcpy(flat[t..][0..8], lat);
        @memcpy(flat[t + 8 ..][0..8], lon);
        const st = try prog.scan(flat);
        try std.testing.expectEqual(@as(u32, 1), st.calls);
        const e = try unhex(a, o.get("e").?.string);
        defer a.free(e);
        const nn = try unhex(a, o.get("n").?.string);
        defer a.free(nn);
        const z = try unhex(a, o.get("z").?.string);
        defer a.free(z);
        try std.testing.expectEqualSlices(u8, e, flat[t + 16 ..][0..8]);
        try std.testing.expectEqualSlices(u8, nn, flat[t + 24 ..][0..8]);
        try std.testing.expectEqualSlices(u8, z, flat[t + 32 ..][0..4]);
        n += 1;
    }
    try std.testing.expect(n >= 17);
}

test "GPS program vs x86 corpus: threaded" {
    try gpsProg(.threaded);
}
test "GPS program vs x86 corpus: predecoded" {
    try gpsProg(.predecoded);
}
test "GPS program vs x86 corpus: x64" {
    try gpsProg(.x64);
}
