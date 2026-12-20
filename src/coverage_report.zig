//! Prints, per MC7+ operator of the DLL's table: template ids the DLL defines, how many mc7cpu implements, special (handlerFor) ids.
const std = @import("std");
const vm = @import("vm.zig");
const tmpl = @import("gen/tmpl.zig");
pub fn main() void {
    for (tmpl.rows) |row| {
        var ids: [256]u32 = undefined;
        var n: usize = 0;
        if (row.imm >= 0) {
            ids[n] = @intCast(row.imm);
            n += 1;
        }
        for (row.sel) |s| {
            if (s.sub.len > 0) {
                for (s.sub) |kv| if (n < ids.len) {
                    ids[n] = kv[1];
                    n += 1;
                };
            } else if (s.id != 0 and n < ids.len) {
                ids[n] = s.id;
                n += 1;
            }
        }
        for (row.sel3) |tr| if (n < ids.len) {
            ids[n] = tr[2];
            n += 1;
        };
        var impl: usize = 0;
        for (ids[0..n]) |id| {
            if (id < vm.max_templates and vm.handlerFor(id) != vm.unimplHandler) impl += 1;
        }
        std.debug.print("{s}|{d}|{d}|{d}\n", .{ row.name, row.class, n, impl });
    }
}
