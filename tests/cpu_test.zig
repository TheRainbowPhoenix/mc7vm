//! vPLC CPU (cpu.zig): block table, activation, calls through CalleeList, instance DBs, process image, optimized-DB projection, retain.
const std = @import("std");
const mc7 = @import("mc7vm");
const Cpu = mc7.cpu.Cpu;
const z7 = mc7.mem.z7;

test {
    _ = mc7.oms;
    _ = mc7.cpu;
}

extern "c" fn fopen(path: [*:0]const u8, mode: [*:0]const u8) ?*anyopaque;
extern "c" fn fclose(f: *anyopaque) c_int;
extern "c" fn fwrite(ptr: [*]const u8, size: usize, n: usize, f: *anyopaque) usize;
extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;

fn image(a: std.mem.Allocator, dbs: usize) ![]u8 {
    const f = try a.alloc(u8, z7.db_start + dbs * z7.db_size);
    @memset(f, 0);
    return f;
}

test "cpu: lab .app (OB123 + 18 FC + 19 FB + 14 instance DBs) runs identically on all backends" {
    const a = std.testing.allocator;
    const payload = @embedFile("data/lab.oms");
    var ref: ?[]u8 = null;
    defer if (ref) |r| a.free(r);
    for ([_]mc7.backend.Kind{ .threaded, .predecoded, .x64, .x64_win64 }) |kind| {
        var cpu = Cpu.init(a, kind);
        defer cpu.deinit();
        try cpu.install(payload);
        try std.testing.expectEqual(@as(u32, 0), try cpu.activate());
        try std.testing.expectEqual(@as(usize, 14), cpu.dbs.items.len);
        const flat = try image(a, 32);
        defer a.free(flat);
        try cpu.startup(flat, &.{}, true);
        for (0..50) |_| {
            const s = try cpu.scan(flat);
            try std.testing.expectEqual(@as(u32, 1), s.obs);
            try std.testing.expectEqual(@as(u32, 34), s.calls);
            try std.testing.expectEqual(@as(u32, 0), s.faults);
        }
        try std.testing.expectEqual(@as(usize, 0), cpu.diag.items.len);
        const db6 = flat[z7.db_start + 6 * z7.db_size ..];
        try std.testing.expectEqual(@as(u16, 50), std.mem.readInt(u16, db6[6..8], .big)); // B05's cycle counter in its instance DB6
        if (ref) |r| try std.testing.expectEqualSlices(u8, r, flat) else ref = try a.dupe(u8, flat);
    }
}

test "cpu: missing instance DBs are reported (0x253e) and their FBs do not run on foreign memory" {
    const a = std.testing.allocator;
    const payload = @embedFile("data/lab.oms");
    const first_db = std.mem.indexOf(u8, payload, &.{ 0xa6, 0x8a, 0x0e }).?;
    var cpu = Cpu.init(a, .x64);
    defer cpu.deinit();
    try cpu.install(payload[0..first_db]);
    _ = try cpu.activate();
    const flat = try image(a, 32);
    defer a.free(flat);
    try cpu.startup(flat, &.{}, true);
    _ = try cpu.scan(flat);
    var seen = false;
    for (cpu.diag.items) |d| seen = seen or d.code == 0x253e;
    try std.testing.expect(seen);
    for (flat[z7.db_start..]) |b| try std.testing.expectEqual(@as(u8, 0), b);
}

test "cpu: PLCSIM optimized DB3 -> z7 classic view at the TIA standard addresses, z7 writes in RUN, warm / cold restart" {
    const a = std.testing.allocator;
    var cpu = Cpu.init(a, .x64);
    defer cpu.deinit();
    try cpu.install(@embedFile("data/plcsim_db3.oms"));
    const flat = try image(a, 8);
    defer a.free(flat);
    try cpu.startup(flat, &.{}, true);
    _ = try cpu.scan(flat);
    const z = flat[z7.db_start + 3 * z7.db_size ..];
    const rf = struct {
        fn f(b: []const u8, o: usize) f32 {
            return @bitCast(std.mem.readInt(u32, b[o..][0..4], .big));
        }
    }.f;
    const want = [_]f32{ 42.42, 67.67, 69.69, 96.96, 42.69, 69.69 };
    for (want, 0..) |w, i| try std.testing.expectApproxEqAbs(w, rf(z, 2 + 4 * i), 1e-4);
    try std.testing.expectEqualSlices(u8, "\xfe\x0bHello World", z[26..39]);
    try std.testing.expectEqualSlices(u8, "\xfe\x0cHello Retain", z[282..296]);
    try std.testing.expectEqual(@as(u8, 0xc6), z[538]);
    // a client writes through z7 while the CPU runs: retain Real at DBD6, non-retain Real at DBD2
    std.mem.writeInt(u32, z[6..10], @bitCast(@as(f32, 12.5)), .big);
    std.mem.writeInt(u32, z[2..6], @bitCast(@as(f32, 7.5)), .big);
    _ = try cpu.scan(flat);
    try std.testing.expectApproxEqAbs(@as(f32, 12.5), rf(z, 6), 1e-6);
    var area: [10248]u8 = undefined;
    _ = cpu.retainImage(&area);
    // warm restart: retain survives, the rest back to start values
    var warm = Cpu.init(a, .x64);
    defer warm.deinit();
    try warm.install(@embedFile("data/plcsim_db3.oms"));
    try warm.startup(flat, &area, true);
    _ = try warm.scan(flat);
    try std.testing.expectApproxEqAbs(@as(f32, 12.5), rf(z, 6), 1e-6);
    try std.testing.expectApproxEqAbs(@as(f32, 42.42), rf(z, 2), 1e-4);
    // cold restart: everything from the start values
    var cold = Cpu.init(a, .x64);
    defer cold.deinit();
    try cold.install(@embedFile("data/plcsim_db3.oms"));
    try cold.startup(flat, &.{}, true);
    _ = try cold.scan(flat);
    try std.testing.expectApproxEqAbs(@as(f32, 67.67), rf(z, 6), 1e-4);
}

test "cpu: PLCSIM optimized DB3 with arrays, structs and a UDT (TestDebug_new_udt) -> z7 standard layout, writes, warm restart" {
    const a = std.testing.allocator;
    var cpu = Cpu.init(a, .x64);
    defer cpu.deinit();
    try cpu.install(@embedFile("data/plcsim_udt.oms"));
    const flat = try image(a, 8);
    defer a.free(flat);
    try cpu.startup(flat, &.{}, true);
    _ = try cpu.scan(flat);
    const z = flat[z7.db_start + 3 * z7.db_size ..];
    const rd = struct {
        fn f(b: []const u8, o: usize) f32 {
            return @bitCast(std.mem.readInt(u32, b[o..][0..4], .big));
        }
        fn i(b: []const u8, o: usize) i16 {
            return std.mem.readInt(i16, b[o..][0..2], .big);
        }
    };
    // entry_arr1 / entry_arr1_ret: Array[0..3] of Int = 10..13 at DBW540 / DBW550
    for (0..4) |k| try std.testing.expectEqual(@as(i16, @intCast(10 + k)), rd.i(z, 0x21c + 2 * k));
    for (0..4) |k| try std.testing.expectEqual(@as(i16, @intCast(10 + k)), rd.i(z, 0x226 + 2 * k));
    // entry_arr2 / entry_arr2_ret: Array[0..9] of Bool F,T,F,T,T,F,F,T,T,F bit-packed at DBX548.0 / DBX558.0
    try std.testing.expectEqualSlices(u8, &.{ 0x9a, 0x01 }, z[0x224..0x226]);
    try std.testing.expectEqualSlices(u8, &.{ 0x9a, 0x01 }, z[0x22e..0x230]);
    // entry_struct (DB 560..823) and entry_stuct_ret (824..1087): Real 42.42, Int 67, String 'st3', Byte 16#42, 8 Bool false
    for ([_]usize{ 0x230, 0x338 }) |b| {
        try std.testing.expectApproxEqAbs(@as(f32, 42.42), rd.f(z, b), 1e-4);
        try std.testing.expectEqual(@as(i16, 67), rd.i(z, b + 4));
        try std.testing.expectEqualSlices(u8, "\xfe\x03st3", z[b + 6 .. b + 11]);
        try std.testing.expectEqual(@as(u8, 0x42), z[b + 262]);
        try std.testing.expectEqual(@as(u8, 0), z[b + 263]);
    }
    // udt1 (1088..1097) / udt1_ret (1098..1107): Bool, Bool, Int 42, Array[0..1] of Byte 16#BE 16#2B, Real 42.69
    try std.testing.expectEqual(@as(u8, 0x03), z[0x440]);
    try std.testing.expectEqual(@as(u8, 0x02), z[0x44a]); // udt1_ret.test1_bool is false in this snapshot
    for ([_]usize{ 0x440, 0x44a }) |b| {
        try std.testing.expectEqual(@as(i16, 42), rd.i(z, b + 2));
        try std.testing.expectEqualSlices(u8, &.{ 0xbe, 0x2b }, z[b + 4 .. b + 6]);
        try std.testing.expectApproxEqAbs(@as(f32, 42.69), rd.f(z, b + 6), 1e-4);
    }
    // a client writes array elements, a struct member and a UDT member through z7 while the CPU runs
    std.mem.writeInt(i16, z[0x220..0x222], 1234, .big); // entry_arr1[2]
    std.mem.writeInt(i16, z[0x22a..0x22c], -77, .big); // entry_arr1_ret[2]
    z[0x225] |= 0x02; // entry_arr2[9] := TRUE
    std.mem.writeInt(i16, z[0x33c..0x33e], 99, .big); // entry_stuct_ret.int1
    std.mem.writeInt(u32, z[0x450..0x454], @bitCast(@as(f32, 1.5)), .big); // udt1_ret.test5_real
    _ = try cpu.scan(flat);
    try std.testing.expectEqual(@as(i16, 1234), rd.i(z, 0x220));
    try std.testing.expectEqual(@as(u8, 0x03), z[0x225]);
    var area: [16384]u8 = undefined;
    _ = cpu.retainImage(&area);
    // warm restart: retain members keep the written values, non-retain ones are back at their start values
    var warm = Cpu.init(a, .x64);
    defer warm.deinit();
    try warm.install(@embedFile("data/plcsim_udt.oms"));
    try warm.startup(flat, &area, true);
    _ = try warm.scan(flat);
    try std.testing.expectEqual(@as(i16, 12), rd.i(z, 0x220));
    try std.testing.expectEqual(@as(u8, 0x01), z[0x225]);
    try std.testing.expectEqual(@as(i16, -77), rd.i(z, 0x22a));
    try std.testing.expectEqual(@as(i16, 99), rd.i(z, 0x33c));
    try std.testing.expectApproxEqAbs(@as(f32, 1.5), rd.f(z, 0x450), 1e-6);
}

test "cpu: PLCSIM DB3 with Array of String[10], Array of UDT and Array[0..1, 0..2] of Int (TestDebug 2026-12-19) -> z7, writes" {
    const a = std.testing.allocator;
    var cpu = Cpu.init(a, .threaded);
    defer cpu.deinit();
    try cpu.install(@embedFile("data/plcsim_arrays.oms"));
    const flat = try image(a, 8);
    defer a.free(flat);
    try cpu.startup(flat, &.{}, true);
    _ = try cpu.scan(flat);
    const z = flat[z7.db_start + 3 * z7.db_size ..];
    const ri = struct {
        fn f(b: []const u8, o: usize) i16 {
            return std.mem.readInt(i16, b[o..][0..2], .big);
        }
    }.f;
    // str10_arr2: Array[0..2] of String[10], 12 bytes per element
    try std.testing.expectEqualSlices(u8, "\x0a\x0aHelloWorld", z[0x454..0x460]);
    try std.testing.expectEqualSlices(u8, "\x0a\x09SecondTxt", z[0x460..0x46b]);
    try std.testing.expectEqualSlices(u8, "\x0a\x0aHereWeGoAg", z[0x46c..0x478]);
    // Static_1: Array[0..1] of "User_data_type_1", 10 bytes per element in the standard layout (12 optimized)
    for ([_]usize{ 0x478, 0x482 }) |b| {
        try std.testing.expectEqual(@as(u8, 0x01), z[b]);
        try std.testing.expectEqual(@as(i16, 69), ri(z, b + 2));
        try std.testing.expectEqualSlices(u8, &.{ 0xde, 0xad }, z[b + 4 .. b + 6]);
        try std.testing.expectApproxEqAbs(@as(f32, 42.67), @as(f32, @bitCast(std.mem.readInt(u32, z[b + 6 ..][0..4], .big))), 1e-4);
    }
    // matrix_int: Array[0..1, 0..2] of Int, row-major
    const want = [_]i16{ 100, 101, 102, 110, 111, 112 };
    for (want, 0..) |w, k| try std.testing.expectEqual(w, ri(z, 0x48c + 2 * k));
    // client writes go into the optimized blobs and come back out
    std.mem.writeInt(i16, z[0x494..0x496], -5, .big); // matrix_int[1,1]
    std.mem.writeInt(i16, z[0x484..0x486], 7, .big); // Static_1[1].test3_int
    @memcpy(z[0x462..0x464], "XY"); // str10_arr2[1] first two chars
    _ = try cpu.scan(flat);
    _ = try cpu.scan(flat);
    try std.testing.expectEqual(@as(i16, -5), ri(z, 0x494));
    try std.testing.expectEqual(@as(i16, 7), ri(z, 0x484));
    try std.testing.expectEqual(@as(i16, 69), ri(z, 0x47a));
    try std.testing.expectEqualSlices(u8, "\x0a\x09XYcondTxt", z[0x460..0x46b]);
}

test "cpu: PLCSIM Project4 DB3: Array[0..1, 0..9] of Bool and Array[0..1, 0..1] of UDT -> z7, writes" {
    const a = std.testing.allocator;
    var cpu = Cpu.init(a, .predecoded);
    defer cpu.deinit();
    try cpu.install(@embedFile("data/plcsim_project4.oms"));
    const flat = try image(a, 8);
    defer a.free(flat);
    try cpu.startup(flat, &.{}, true);
    _ = try cpu.scan(flat);
    const z = flat[z7.db_start + 3 * z7.db_size ..];
    // matric_bool: rows T,F,T,F,F,T,T,F,F,T and T,T,F,F,F,T,T,F,F,T, each row from a byte boundary
    try std.testing.expectEqualSlices(u8, &.{ 0x65, 0x02, 0x63, 0x02 }, z[0x498..0x49c]);
    // Static_2: 4 x User_data_type_1 (10 bytes each, standard layout): true/false, 67, 16#DE 16#AF, 42.67
    for (0..4) |k| {
        const b = 0x49c + 10 * k;
        try std.testing.expectEqual(@as(u8, 0x01), z[b]);
        try std.testing.expectEqual(@as(i16, 67), std.mem.readInt(i16, z[b + 2 ..][0..2], .big));
        try std.testing.expectEqualSlices(u8, &.{ 0xde, 0xaf }, z[b + 4 .. b + 6]);
        try std.testing.expectApproxEqAbs(@as(f32, 42.67), @as(f32, @bitCast(std.mem.readInt(u32, z[b + 6 ..][0..4], .big))), 1e-4);
    }
    // the earlier members still where they were (matrix_int, Static_1, str10_arr2)
    try std.testing.expectEqual(@as(i16, 112), std.mem.readInt(i16, z[0x496..0x498], .big));
    try std.testing.expectEqual(@as(i16, 69), std.mem.readInt(i16, z[0x47a..0x47c], .big));
    try std.testing.expectEqualSlices(u8, "\x0a\x0aHelloWorld", z[0x454..0x460]);
    // writes: matric_bool[1,8] := TRUE, Static_2[1,1].test3_int := -3
    z[0x49b] |= 0x01;
    std.mem.writeInt(i16, z[0x4bc..0x4be], -3, .big);
    _ = try cpu.scan(flat);
    _ = try cpu.scan(flat);
    try std.testing.expectEqual(@as(u8, 0x03), z[0x49b]);
    try std.testing.expectEqual(@as(i16, -3), std.mem.readInt(i16, z[0x4bc..0x4be], .big));
    try std.testing.expectEqual(@as(i16, 67), std.mem.readInt(i16, z[0x4b2..0x4b4], .big));
}

test "cpu: PLCSIM retain.o record 2 (Project4): restored by layout, rewritten byte-identical with PLCSIM's block-list CRC" {
    const a = std.testing.allocator;
    const file = @embedFile("data/plcsim_project4_retain.o");
    // record 2 payload: walk [type][ver][u16 LE len][data][pad 4]
    var o: usize = 4;
    var rec: []const u8 = &.{};
    while (o + 4 <= file.len) {
        const l = std.mem.readInt(u16, file[o + 2 ..][0..2], .little);
        if (file[o] == 2) {
            rec = file[o + 4 ..][0..l];
            break;
        }
        o += 4 + ((@as(usize, l) + 3) & ~@as(usize, 3));
    }
    try std.testing.expectEqual(@as(usize, 10248), rec.len);
    var cpu = Cpu.init(a, .threaded);
    defer cpu.deinit();
    try cpu.install(@embedFile("data/plcsim_project4.oms"));
    try std.testing.expect(cpu.isPlcsimRetain(rec));
    // a retained value changed in PLCSIM's layout: entry_optim1 (retain offset 0) := 3.5
    var edited: [10248]u8 = undefined;
    @memcpy(&edited, rec);
    std.mem.writeInt(u32, edited[8..12], @bitCast(@as(f32, 3.5)), .big);
    const flat = try image(a, 8);
    defer a.free(flat);
    try cpu.startup(flat, &edited, true);
    _ = try cpu.scan(flat);
    const z = flat[z7.db_start + 3 * z7.db_size ..];
    try std.testing.expectApproxEqAbs(@as(f32, 3.5), @as(f32, @bitCast(std.mem.readInt(u32, z[6..10], .big))), 1e-6);
    // power-off image in PLCSIM's layout, CRC taken over from the file
    var out: [10248]u8 = undefined;
    _ = cpu.retainImagePlcsim(&out, rec[0..4].*);
    try std.testing.expectEqualSlices(u8, &edited, &out);
    // unchanged data -> exactly PLCSIM's bytes
    var fresh = Cpu.init(a, .threaded);
    defer fresh.deinit();
    try fresh.install(@embedFile("data/plcsim_project4.oms"));
    try fresh.startup(flat, rec, true);
    _ = fresh.retainImagePlcsim(&out, rec[0..4].*);
    try std.testing.expectEqualSlices(u8, rec, &out);
}

test "cpu: process image - OB1 (user FC1 logic) and OB123 (M4.0 variant), outputs owned by the program" {
    const a = std.testing.allocator;
    var cpu = Cpu.init(a, .threaded);
    defer cpu.deinit();
    try cpu.install(@embedFile("data/io_ob.oms"));
    try std.testing.expectEqual(@as(u32, 0), try cpu.activate());
    const flat = try image(a, 1);
    defer a.free(flat);
    try cpu.startup(flat, &.{}, true);
    const I = z7.inputs;
    const Q = z7.outputs;
    const M = z7.merkers;
    flat[I] = 0b11; // I0.0, I0.1
    flat[Q + 4] = 1; // a client writes Q4.0: overwritten from the PIQ at the end of the cycle
    _ = try cpu.scan(flat);
    try std.testing.expectEqual(@as(u8, 0), flat[Q + 4] & 1);
    try std.testing.expectEqual(@as(u8, 0), (flat[Q] >> 1) & 1); // Q0.1 reset by AN Q4.0 (as TIA would)
    try std.testing.expectEqual(@as(u8, 0), (flat[Q] >> 2) & 1); // Q0.2: M4.0 = 0
    flat[M + 4] = 1;
    _ = try cpu.scan(flat);
    try std.testing.expectEqual(@as(u8, 1), (flat[Q] >> 2) & 1);
    flat[I] = 0b01;
    _ = try cpu.scan(flat);
    try std.testing.expectEqual(@as(u8, 0), (flat[Q] >> 2) & 1);
}

test "cpu: ST project 'station' (zymatik -> st2oms): pumps, CASE, ARRAY ring buffer, analog in/out, all backends" {
    const a = std.testing.allocator;
    for ([_]mc7.backend.Kind{ .threaded, .predecoded, .x64, .x64_win64 }) |kind| {
        var cpu = Cpu.init(a, kind);
        defer cpu.deinit();
        try cpu.install(@embedFile("data/station.oms"));
        try std.testing.expectEqual(@as(u32, 0), try cpu.activate());
        const flat = try image(a, 2);
        defer a.free(flat);
        try cpu.startup(flat, &.{}, true);
        const I = z7.inputs;
        const Q = z7.outputs;
        std.mem.writeInt(i16, flat[I + 64 ..][0..2], 13824, .big); // %IW64 -> level 50.0 %
        flat[I] = 1; // start pump1
        for (0..3) |_| _ = try cpu.scan(flat);
        try std.testing.expectEqual(@as(u8, 0b1001), flat[Q] & 0x0f); // Q0.0 pump1, Q0.3 any pump running
        try std.testing.expectEqual(@as(u8, 1), flat[Q + 1]); // %QB1 mode
        try std.testing.expectEqual(@as(i16, 500), std.mem.readInt(i16, flat[Q + 80 ..][0..2], .big)); // %QW80 level * 10
        flat[I] = 0b10; // stop
        _ = try cpu.scan(flat);
        try std.testing.expectEqual(@as(u8, 0), flat[Q] & 1);
        try std.testing.expectEqual(@as(u8, 0), flat[Q + 1]);
        const db1 = flat[z7.db_start + z7.db_size ..];
        for (0..4) |i| try std.testing.expectEqual(@as(f32, 50.0), @as(f32, @bitCast(std.mem.readInt(u32, db1[4 + 4 * i ..][0..4], .big)))); // history[0..3]
        try std.testing.expectEqual(@as(usize, 0), cpu.diag.items.len);
    }
}

test "cpu: UDT type layout from the type objects; MOVE_STRUCT / CMP_STRUCT of a UDT through pointers into an optimized DB" {
    const a = std.testing.allocator;
    var cpu = Cpu.init(a, .predecoded);
    defer cpu.deinit();
    try cpu.install(@embedFile("data/plcsim_project4.oms"));
    // "User_data_type_1" (Bool, Bool, Int, Array[0..1] of Byte, Real): optimized 12 / classic 10 bytes, as stored in the DB's
    // Array-of-UDT entries (PLCSIM_STORE_FORMAT.md 5c)
    const t = cpu.typeInfo(0x91000001) orelse return error.NoType;
    try std.testing.expectEqual(@as(u32, 12), t.size);
    try std.testing.expectEqual(@as(u32, 10), t.csize);
    try std.testing.expectEqual(@as(usize, 6), t.leaves.len);
    const flat = try image(a, 8);
    defer a.free(flat);
    try cpu.startup(flat, &.{}, true);
    _ = try cpu.scan(flat);
    const z = flat[z7.db_start + 3 * z7.db_size ..];
    try std.testing.expectEqual(@as(i16, 69), std.mem.readInt(i16, z[0x47a..0x47c], .big)); // Static_1[0].int before
    for ([_]mc7.backend.Kind{ .threaded, .x64, .x64_win64 }) |kind| {
        // NADDR_GRANT{WRITE} 12 @PL.0 DB3 0x160 (Static_2[1,1]) / @PL.1 DB3 0x124 (Static_1[0]); MOVE_STRUCT DW#16#91000001 [@PL.1] [@PL.0];
        // LD_CMP_STRUCT =EQ DW#16#91000001 [@PL.1] [@PL.0]; ST %Q0.0   (tools/dllc.py; the DLL compiles it, status 0)
        const code = try hex(a, "f912200c580120032084210b00f912200c580520032084210920f0082391000001e808e800f8b0002391000001e808e8001a6800");
        defer a.free(code);
        var m = try mc7.backend.Module.load(a, kind, code, &.{});
        defer m.deinit();
        std.mem.writeInt(i16, z[0x47a..0x47c], 69, .big);
        _ = try cpu.scan(flat);
        cpu.piq[0] = 0;
        const r = cpu.runModule(flat, &m);
        try std.testing.expect(r.fault == null);
        try std.testing.expectEqual(@as(u8, 1), cpu.piq[0] & 1); // equal after the move
        _ = try cpu.scan(flat);
        try std.testing.expectEqual(@as(i16, 67), std.mem.readInt(i16, z[0x47a..0x47c], .big)); // Static_1[0].int = Static_2[1,1].int
        try std.testing.expectApproxEqAbs(@as(f32, 42.67), @as(f32, @bitCast(std.mem.readInt(u32, z[0x47e..0x482], .big))), 1e-4);
        // RESET_STRUCT DW#16#91000001 [@PL.1] -> Static_1[0] back to its start values (the DB's initial value there): int 69
        const rcode = try hex(a, "f912200c580520032084210920f00c2391000001e808");
        defer a.free(rcode);
        var rm = try mc7.backend.Module.load(a, kind, rcode, &.{});
        defer rm.deinit();
        try std.testing.expect(cpu.runModule(flat, &rm).fault == null);
        _ = try cpu.scan(flat);
        try std.testing.expectEqual(@as(i16, 69), std.mem.readInt(i16, z[0x47a..0x47c], .big));
    }
}

fn hex(a: std.mem.Allocator, h: []const u8) ![]u8 {
    const out = try a.alloc(u8, h.len / 2);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

test "cpu: mask scheduler - real sld-captured 0x712 envelopes decrypt to their exact encoder plaintexts" {
    const a = std.testing.allocator;
    const cases = try std.json.parseFromSlice(std.json.Value, a, @embedFile("data/mask_capture.json"), .{});
    defer cases.deinit();
    var cpu = Cpu.init(a, .threaded);
    defer cpu.deinit();
    cpu.mask_store = @embedFile("data/capture_masks.json");
    try cpu.install(@embedFile("data/capture.oms"));
    const arr = cases.value.array;
    try std.testing.expectEqual(arr.items.len, cpu.blocks.items.len);
    try std.testing.expectEqual(arr.items.len, cpu.blocks.items.len);
    for (arr.items, 0..) |case_v, i| {
        const case_obj = case_v.object;
        const want_hex = case_obj.get("pt").?.string;
        const want = try a.alloc(u8, want_hex.len / 2);
        defer a.free(want);
        _ = std.fmt.hexToBytes(want, want_hex) catch unreachable;
        var got: ?[]const u8 = null;
        for (cpu.blocks.items) |bb| if (bb.number == 1000 + @as(u16, @intCast(i))) { got = bb.code; break; };
        try std.testing.expect(got != null);
        try std.testing.expectEqualSlices(u8, want, got.?); // decrypted == what the encoder fed, byte-exact
    }
}

test "cpu: mask scheduler - no schedule record rejects the block, no cleartext fallback" {
    const a = std.testing.allocator;
    var cpu = Cpu.init(a, .threaded);
    defer cpu.deinit();
    cpu.mask_store = "{\"masks\":{}}";
    try cpu.install(@embedFile("data/capture.oms"));
    for (cpu.blocks.items) |b|
        try std.testing.expect(std.mem.startsWith(u8, b.code, &.{ 0xef, 0xbe, 0xad, 0xde })); // envelope left in place
}

test "cpu: encrypted station download (wrapped Code attributes) decrypts and runs identically to plaintext, all backends" {
    const a = std.testing.allocator;
    for ([_]mc7.backend.Kind{ .threaded, .predecoded, .x64, .x64_win64 }) |kind| {
        var cpu = Cpu.init(a, kind);
        defer cpu.deinit();
        cpu.mask_store = @embedFile("data/station_masks.json");
        try cpu.install(@embedFile("data/station_encrypted.oms"));
        try std.testing.expectEqual(@as(u32, 0), try cpu.activate());
        const flat = try image(a, 2);
        defer a.free(flat);
        try cpu.startup(flat, &.{}, true);
        const I = z7.inputs;
        const Q = z7.outputs;
        std.mem.writeInt(i16, flat[I + 64 ..][0..2], 13824, .big); // %IW64 -> level 50.0 %
        flat[I] = 1; // start pump1
        for (0..3) |_| _ = try cpu.scan(flat);
        try std.testing.expectEqual(@as(u8, 0b1001), flat[Q] & 0x0f); // Q0.0 pump1, Q0.3 any pump running
        try std.testing.expectEqual(@as(u8, 1), flat[Q + 1]); // %QB1 mode
        try std.testing.expectEqual(@as(i16, 500), std.mem.readInt(i16, flat[Q + 80 ..][0..2], .big)); // %QW80 level * 10
        flat[I] = 0b10; // stop
        _ = try cpu.scan(flat);
        try std.testing.expectEqual(@as(u8, 0), flat[Q] & 1);
        try std.testing.expectEqual(@as(u8, 0), flat[Q + 1]);
        const db1 = flat[z7.db_start + z7.db_size ..];
        for (0..4) |i| try std.testing.expectEqual(@as(f32, 50.0), @as(f32, @bitCast(std.mem.readInt(u32, db1[4 + 4 * i ..][0..4], .big)))); // history[0..3]
        try std.testing.expectEqual(@as(usize, 0), cpu.diag.items.len);
    }
}

test "cpu: encrypted lab download (38 wrapped blocks) decrypts and runs identically to plaintext" {
    const a = std.testing.allocator;
    var cpu = Cpu.init(a, .threaded);
    defer cpu.deinit();
    cpu.mask_store = @embedFile("data/lab_masks.json");
    try cpu.install(@embedFile("data/lab_encrypted.oms"));
    try std.testing.expectEqual(@as(u32, 0), try cpu.activate());
    try std.testing.expectEqual(@as(usize, 14), cpu.dbs.items.len);
    const flat = try image(a, 32);
    defer a.free(flat);
    try cpu.startup(flat, &.{}, true);
    for (0..50) |_| {
        const s = try cpu.scan(flat);
        try std.testing.expectEqual(@as(u32, 1), s.obs);
        try std.testing.expectEqual(@as(u32, 34), s.calls);
        try std.testing.expectEqual(@as(u32, 0), s.faults);
    }
    try std.testing.expectEqual(@as(usize, 0), cpu.diag.items.len);
    const db6 = flat[z7.db_start + 6 * z7.db_size ..];
    try std.testing.expectEqual(@as(u16, 50), std.mem.readInt(u16, db6[6..8], .big)); // B05's cycle counter in its instance DB6
}

test "cpu: mask scheduler - ZOMSP_KEY_STORE env file path decrypts (no override)" {
    const a = std.testing.allocator;
    // write the mask store to a temp file and point ZOMSP_KEY_STORE at it
    const path = "/tmp/zomsp_ks_masktest.json";
    const payload = @embedFile("data/capture_masks.json");
    {
        const wf = fopen(path, "wb") orelse return error.NoKeyStore;
        _ = fwrite(payload.ptr, 1, payload.len, wf);
        _ = fclose(wf);
    }
    _ = setenv("ZOMSP_KEY_STORE", path, 1);
    defer _ = setenv("ZOMSP_KEY_STORE", "", 1);
    var cpu = Cpu.init(a, .threaded);
    defer cpu.deinit();
    cpu.mask_store = null; // exercise the env/file path, not the override
    try cpu.install(@embedFile("data/capture.oms"));
    const cases = try std.json.parseFromSlice(std.json.Value, a, @embedFile("data/mask_capture.json"), .{});
    defer cases.deinit();
    for (cases.value.array.items, 0..) |case_v, i| {
        const want_hex = case_v.object.get("pt").?.string;
        var want: [512]u8 = undefined;
        const wlen = want_hex.len / 2;
        _ = std.fmt.hexToBytes(want[0..wlen], want_hex) catch unreachable;
        var got: ?[]const u8 = null;
        for (cpu.blocks.items) |bb| if (bb.number == 1000 + @as(u16, @intCast(i))) { got = bb.code; break; };
        try std.testing.expect(got != null);
        try std.testing.expectEqualSlices(u8, want[0..wlen], got.?);
    }
}
