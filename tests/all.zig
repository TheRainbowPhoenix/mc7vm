comptime {
    _ = @import("decode_test.zig");
    _ = @import("compile_test.zig");
    _ = @import("exec_test.zig");
    _ = @import("integration_test.zig");
    _ = @import("prog_test.zig");
    _ = @import("slots_test.zig");
    _ = @import("calls_test.zig");
    _ = @import("ext_test.zig");
    _ = @import("cpu_test.zig");
}

test { _ = @import("mc7vm").xmath; }
