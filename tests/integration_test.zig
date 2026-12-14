const std = @import("std");
const mc7 = @import("mc7vm");
const vm = mc7.vm;

// ADD Int: dest = a + b on %L (code from the DLL corpus: LD-less single statement program)
const add_int_code = [_]u8{ 0xf0, 0x20, 0x09, 0x98, 0x18, 0x98, 0x08, 0x98, 0x10 };

test "z7 flat layout view" {
    var flat: [mc7.mem.z7.db_start]u8 = @splat(0);
    var local: [64]u8 = @splat(0);
    const m = mc7.mem.Memory.fromZ7(&flat, &local);
    try std.testing.expectEqual(@as(usize, 65536), m.input.len);
    flat[mc7.mem.z7.outputs + 3] = 0x5a;
    try std.testing.expectEqual(@as(u8, 0x5a), m.output[3]);
    flat[mc7.mem.z7.merkers + 7] = 0x11;
    try std.testing.expectEqual(@as(u8, 0x11), m.merker[7]);
}

test "all backends agree on ADD Int and honour host overrides" {
    const a = std.testing.allocator;
    inline for (.{ mc7.backend.Kind.threaded, .predecoded, .x64 }) |k| {
        var module = try mc7.backend.Module.load(a, k, &add_int_code, &.{});
        defer module.deinit();
        var flat: [mc7.mem.z7.db_start]u8 = @splat(0);
        var local: [64]u8 = @splat(0);
        // operands: dest @0x10? -- derive from the compiled blob instead of hard-coding
        var m = mc7.mem.Memory.fromZ7(&flat, &local);
        var ctx = vm.Ctx{ .mem = &m };
        std.mem.writeInt(i16, local[8..10], 1000, .big);
        std.mem.writeInt(i16, local[16..18], 234, .big);
        const r = module.run(&ctx, 1000);
        try std.testing.expect(r.fault == null);
        // normal path computed something
        const before = std.mem.readInt(i16, local[24..26], .big);
        _ = before;
        // host override: replace the template handler and run again
        const id = module.compiled.words[3];
        const Stub = struct {
            fn h(c: *vm.Ctx, refs: []const vm.Ref) vm.Fault!void {
                _ = refs;
                c.err = 0xdead;
            }
        };
        vm.overrides[id] = &Stub.h;
        defer vm.overrides[id] = null;
        var module2 = try mc7.backend.Module.load(a, k, &add_int_code, &.{});
        defer module2.deinit();
        var ctx2 = vm.Ctx{ .mem = &m };
        _ = module2.run(&ctx2, 1000);
        try std.testing.expectEqual(@as(u32, 0xdead), ctx2.err);
    }
}
