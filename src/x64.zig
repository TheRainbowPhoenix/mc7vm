//! x86-64 native backend: translates the instruction list of a loaded module into machine code
//! ("call-threaded" JIT).  Control flow (jumps, labels, RET) is native; every template instruction becomes a
//! call of its handler through a C-ABI trampoline, exactly the dispatch the DLL's threaded interpreter performs
//! (handler_table[template_id](operands)) minus the record decoding.  Executable memory comes from mmap.
const std = @import("std");
const linux = std.os.linux;
const vm = @import("vm.zig");
const backend = @import("backend.zig");

pub const Native = struct {
    mem: []align(4096) u8,
    entry: *const fn (*vm.Ctx) callconv(.c) u32,

    pub fn deinit(self: *Native) void {
        _ = linux.munmap(self.mem.ptr, self.mem.len);
    }

    pub fn run(self: *const Native, c: *vm.Ctx, max_steps: u64) vm.Result {
        c.budget = max_steps;
        c.fault = null;
        const r = self.entry(c);
        _ = r;
        return .{ .rlo = c.rlo, .fault = c.fault, .steps = max_steps - c.budget };
    }

    const Asm = struct {
        a: std.mem.Allocator,
        buf: std.ArrayList(u8) = .empty,
        fn b(self: *Asm, bytes: []const u8) !void {
            try self.buf.appendSlice(self.a, bytes);
        }
        fn imm64(self: *Asm, v: u64) !void {
            try self.buf.appendSlice(self.a, &std.mem.toBytes(v));
        }
        fn rel32(self: *Asm) !usize {
            const at = self.buf.items.len;
            try self.buf.appendSlice(self.a, &.{ 0, 0, 0, 0 });
            return at;
        }
        fn patch(self: *Asm, at: usize, target: usize) void {
            const rel: i32 = @intCast(@as(i64, @intCast(target)) - @as(i64, @intCast(at + 4)));
            @memcpy(self.buf.items[at..][0..4], &std.mem.toBytes(rel));
        }
        fn callAbs(self: *Asm, f: usize) !void {
            try self.b(&.{ 0x48, 0xB8 }); // mov rax, imm64
            try self.imm64(f);
            try self.b(&.{ 0xFF, 0xD0 }); // call rax
        }
    };

    // ---- trampolines (C ABI) the generated code calls
    fn tCall(c: *vm.Ctx, ins: *const backend.Instr) callconv(.c) u32 {
        c.xdesc = ins.xdesc;
        ins.handler(c, ins.refs) catch |e| {
            c.fault = e;
            return 1;
        };
        return 0;
    }
    fn tRlo(c: *vm.Ctx) callconv(.c) u32 {
        return @intFromBool(c.rlo);
    }
    fn tSet(c: *vm.Ctx, v: u32) callconv(.c) void {
        c.rlo = v != 0;
    }
    fn tNot(c: *vm.Ctx) callconv(.c) void {
        c.rlo = !c.rlo;
    }
    /// per-instruction step accounting; returns 1 when the budget is exhausted
    fn tTick(c: *vm.Ctx) callconv(.c) u32 {
        if (c.budget == 0) {
            c.fault = error.StepLimit;
            return 1;
        }
        c.budget -= 1;
        return 0;
    }
    fn tLoop(c: *vm.Ctx) callconv(.c) u32 {
        c.loops += 1;
        return tTick(c);
    }

    pub fn build(a: std.mem.Allocator, instrs: []const backend.Instr) !Native {
        var as = Asm{ .a = a };
        defer as.buf.deinit(a);
        const starts = try a.alloc(usize, instrs.len);
        defer a.free(starts);
        const Fix = struct { at: usize, idx: u32 };
        var fixes: std.ArrayList(Fix) = .empty;
        defer fixes.deinit(a);
        var fault_fix: std.ArrayList(usize) = .empty;
        defer fault_fix.deinit(a);
        var ok_fix: std.ArrayList(usize) = .empty;
        defer ok_fix.deinit(a);
        // prologue: push rbx; push r12; sub rsp,8; mov rbx,rdi
        try as.b(&.{ 0x53, 0x41, 0x54, 0x48, 0x83, 0xEC, 0x08, 0x48, 0x89, 0xFB });
        for (instrs, 0..) |*ins, i| {
            starts[i] = as.buf.items.len;
            // step accounting for every instruction
            try as.b(&.{ 0x48, 0x89, 0xDF }); // mov rdi, rbx
            try as.callAbs(@intFromPtr(&tTick));
            try as.b(&.{ 0x85, 0xC0, 0x0F, 0x85 }); // test eax,eax ; jnz fault
            try fault_fix.append(a, try as.rel32());
            switch (ins.kind) {
                .call, .jcmp => {
                    try as.b(&.{ 0x48, 0x89, 0xDF, 0x48, 0xBE });
                    try as.imm64(@intFromPtr(ins));
                    try as.callAbs(@intFromPtr(&tCall));
                    try as.b(&.{ 0x85, 0xC0, 0x0F, 0x85 });
                    try fault_fix.append(a, try as.rel32());
                    if (ins.kind == .jcmp) {
                        try as.b(&.{ 0x48, 0x89, 0xDF });
                        try as.callAbs(@intFromPtr(&tRlo));
                        try as.b(&.{ 0x85, 0xC0, 0x0F, 0x85 }); // jnz target
                        try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                    }
                },
                .jmp => {
                    try as.b(&.{0xE9});
                    try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                },
                .jmp_if, .jmp_ifn => {
                    try as.b(&.{ 0x48, 0x89, 0xDF });
                    try as.callAbs(@intFromPtr(&tRlo));
                    try as.b(&.{ 0x85, 0xC0, 0x0F, if (ins.kind == .jmp_if) 0x85 else 0x84 });
                    try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                },
                .loop => {
                    try as.b(&.{ 0x48, 0x89, 0xDF });
                    try as.callAbs(@intFromPtr(&tLoop));
                    try as.b(&.{ 0x85, 0xC0, 0x0F, 0x85 });
                    try fault_fix.append(a, try as.rel32());
                    try as.b(&.{0xE9});
                    try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                },
                .ret_rlo, .tail => {
                    try as.b(&.{0xE9});
                    try ok_fix.append(a, try as.rel32());
                },
                .ret_clr => { // RET: clear RLO and leave
                    try as.b(&.{ 0x48, 0x89, 0xDF, 0xBE, 0, 0, 0, 0 });
                    try as.callAbs(@intFromPtr(&tSet));
                    try as.b(&.{0xE9});
                    try ok_fix.append(a, try as.rel32());
                },
                .rlo_set, .rlo_clr => {
                    try as.b(&.{ 0x48, 0x89, 0xDF, 0xBE });
                    try as.b(&std.mem.toBytes(@as(u32, if (ins.kind == .rlo_set) 1 else 0)));
                    try as.callAbs(@intFromPtr(&tSet));
                },
                .rlo_not => {
                    try as.b(&.{ 0x48, 0x89, 0xDF });
                    try as.callAbs(@intFromPtr(&tNot));
                },
                .nop => {},
                .unsupported => {
                    try as.b(&.{0xE9});
                    try fault_fix.append(a, try as.rel32());
                },
            }
        }
        // fault exit
        const fault_at = as.buf.items.len;
        try as.b(&.{ 0xB8, 1, 0, 0, 0, 0xEB, 0x02 }); // mov eax,1 ; jmp +2
        const ok_at = as.buf.items.len;
        try as.b(&.{ 0x31, 0xC0 }); // xor eax,eax
        // epilogue
        try as.b(&.{ 0x48, 0x83, 0xC4, 0x08, 0x41, 0x5C, 0x5B, 0xC3 });
        for (fixes.items) |f| as.patch(f.at, starts[f.idx]);
        for (fault_fix.items) |f| as.patch(f, fault_at);
        for (ok_fix.items) |f| as.patch(f, ok_at);
        // executable memory
        const len = std.mem.alignForward(usize, as.buf.items.len, 4096);
        const addr = linux.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        if (linux.errno(addr) != .SUCCESS) return error.MmapFailed;
        const ptr: [*]align(4096) u8 = @ptrFromInt(addr);
        @memcpy(ptr[0..as.buf.items.len], as.buf.items);
        const rc = linux.mprotect(ptr, len, .{ .READ = true, .EXEC = true });
        if (linux.errno(rc) != .SUCCESS) {
            _ = linux.munmap(ptr, len);
            return error.MprotectFailed;
        }
        return .{ .mem = ptr[0..len], .entry = @ptrCast(ptr) };
    }
};
