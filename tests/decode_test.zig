const std = @import("std");
const mc7 = @import("mc7vm");
const decode = mc7.decode;

const ref = @embedFile("data/decode_ref.jsonl");

fn unhex(a: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

test "decoder matches the Python disassembler (bins2 references + operator corpus)" {
    const a = std.testing.allocator;
    var it = std.mem.splitScalar(u8, ref, '\n');
    var n: usize = 0;
    var bad: usize = 0;
    while (it.next()) |line| {
        if (line.len == 0) continue;
        const parsed = try std.json.parseFromSlice(std.json.Value, a, line, .{});
        defer parsed.deinit();
        const obj = parsed.value.object;
        const code = try unhex(a, obj.get("code").?.string);
        defer a.free(code);
        const cst = try unhex(a, obj.get("const").?.string);
        defer a.free(cst);
        const want = obj.get("dec").?.array.items;
        var prog = decode.decodeAll(a, code, cst) catch |e| {
            std.debug.print("decode error {} in {s}\n", .{ e, obj.get("src").?.string });
            bad += 1;
            continue;
        };
        defer prog.deinit(a);
        n += 1;
        if (prog.stmts.len != want.len) {
            std.debug.print("{s}: stmt count {d} != {d}\n", .{ obj.get("src").?.string, prog.stmts.len, want.len });
            bad += 1;
            continue;
        }
        for (prog.stmts, want) |s, w| {
            var aw = std.Io.Writer.Allocating.init(a);
            defer aw.deinit();
            try decode.fmtStmt(&aw.writer, &prog, s);
            const got = aw.written();
            // Python prints "[...] " with a trailing space even with no operands; strip
            if (!std.mem.eql(u8, std.mem.trimEnd(u8, got, " "), std.mem.trimEnd(u8, w.string, " "))) {
                std.debug.print("{s}\n  got  {s}\n  want {s}\n", .{ obj.get("src").?.string, got, w.string });
                bad += 1;
                break;
            }
        }
        if (bad > 8) break;
    }
    std.debug.print("decoded {d} programs, {d} mismatches\n", .{ n, bad });
    try std.testing.expectEqual(@as(usize, 0), bad);
}





