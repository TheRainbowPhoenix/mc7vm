//! x86-64 native backend: translates the instruction list of a loaded module into machine code
//! ("call-threaded" JIT).  Control flow (jumps, labels, RET) is native; every template instruction becomes a
//! call of its handler through a C-ABI trampoline, exactly the dispatch the DLL's threaded interpreter performs
//! (handler_table[template_id](operands)) minus the record decoding.  Executable memory comes from os.execAlloc
//! (mmap on Linux, VirtualAlloc on Windows).
//! Two calling conventions: System V (Linux, macOS: args in rdi / rsi) and Microsoft x64 (Windows: args in rcx / rdx, 32 bytes of
//! shadow space reserved by the caller).  `Native` is the host's; `NativeFor(.win64)` also builds and runs on Linux (its trampolines
//! are declared with the Win64 convention), which is how the Windows code path is tested here.
const std = @import("std");
const builtin = @import("builtin");
const os = @import("os.zig");
const vm = @import("vm.zig");
const backend = @import("backend.zig");

pub const Abi = enum { sysv, win64 };
pub const host_abi: Abi = if (builtin.os.tag == .windows) .win64 else .sysv;
pub const Native = NativeFor(host_abi);

pub fn NativeFor(comptime abi: Abi) type {
    const cc: std.builtin.CallingConvention = switch (abi) {
        .sysv => .{ .x86_64_sysv = .{} },
        .win64 => .{ .x86_64_win = .{} },
    };
    // instruction bytes that differ between the conventions
    const E = struct {
        const arg0_rbx: []const u8 = if (abi == .sysv) &.{ 0x48, 0x89, 0xDF } else &.{ 0x48, 0x89, 0xD9 }; // mov rdi|rcx, rbx
        const arg1_imm64: []const u8 = if (abi == .sysv) &.{ 0x48, 0xBE } else &.{ 0x48, 0xBA }; // mov rsi|rdx, imm64
        const arg1_imm32: []const u8 = if (abi == .sysv) &.{0xBE} else &.{0xBA}; // mov esi|edx, imm32
        // push rbx; push r12; sub rsp, 8 | 40 (16-byte alignment; Win64: + 32 bytes shadow space); mov rbx, rdi | rcx
        const prologue: []const u8 = if (abi == .sysv) &.{ 0x53, 0x41, 0x54, 0x48, 0x83, 0xEC, 0x08, 0x48, 0x89, 0xFB } else &.{ 0x53, 0x41, 0x54, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0xCB };
        const epilogue: []const u8 = if (abi == .sysv) &.{ 0x48, 0x83, 0xC4, 0x08, 0x41, 0x5C, 0x5B, 0xC3 } else &.{ 0x48, 0x83, 0xC4, 0x28, 0x41, 0x5C, 0x5B, 0xC3 };
    };
    return struct {
    const Self = @This();
    mem: []align(4096) u8,
    entry: *const fn (*vm.Ctx) callconv(cc) u32,

    pub fn deinit(self: *Self) void {
        os.execFree(self.mem);
    }

    pub fn run(self: *const Self, c: *vm.Ctx, max_steps: u64) vm.Result {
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
        fn imm32(self: *Asm, v: u32) !void {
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
    fn tCall(c: *vm.Ctx, ins: *const backend.Instr) callconv(cc) u32 {
        c.xdesc = ins.xdesc;
        c.eno = ins.eno;
        vm.invoke(ins.handler, c, ins.refs) catch |e| {
            c.fault = e;
            return 1;
        };
        return 0;
    }
    fn tJcmp(c: *vm.Ctx, ins: *const backend.Instr) callconv(cc) u32 {
        c.xdesc = ins.xdesc;
        c.eno = ins.eno;
        const taken = vm.jcmpStep(ins.handler, c, ins.refs) catch |e| {
            c.fault = e;
            return 1;
        };
        return if (taken) 2 else 0;
    }
    fn tJin(c: *vm.Ctx, ins: *const backend.Instr) callconv(cc) u32 {
        c.xdesc = ins.xdesc;
        const take = vm.jinStep(c, ins.cls, ins.refs, ins.ret_word) catch |e| {
            c.fault = e;
            return 1;
        };
        return if (take) 2 else 0;
    }
    /// JMP_OUT: computed jump.  Returns the target instruction index, 0xFFFFFFFE = not taken (fall through), 0xFFFFFFFF = fault
    fn tJout(c: *vm.Ctx, ins: *const backend.Instr) callconv(cc) u32 {
        c.xdesc = ins.xdesc;
        const t = vm.joutStep(c, ins.cls, ins.refs, ins.nwords) catch |e| {
            c.fault = e;
            return 0xFFFFFFFF;
        };
        if (t) |wi| {
            const ti = ins.wmap[wi];
            if (ti == std.math.maxInt(u32)) {
                c.fault = error.Abort;
                return 0xFFFFFFFF;
            }
            return ti;
        }
        return 0xFFFFFFFE;
    }
    fn tRlo(c: *vm.Ctx) callconv(cc) u32 {
        return @intFromBool(c.rlo);
    }
    fn tRet(c: *vm.Ctx, ins: *const backend.Instr) callconv(cc) u32 {
        return backend.Module.retStep(ins, c);
    }
    fn tSet(c: *vm.Ctx, v: u32) callconv(cc) void {
        c.rlo = v != 0;
    }
    fn tNot(c: *vm.Ctx) callconv(cc) void {
        c.rlo = !c.rlo;
    }
    /// per-instruction step accounting; returns 1 when the budget is exhausted
    fn tTick(c: *vm.Ctx) callconv(cc) u32 {
        if (c.budget == 0) {
            c.fault = error.StepLimit;
            return 1;
        }
        c.budget -= 1;
        return 0;
    }
    fn tStepFault(c: *vm.Ctx) callconv(cc) void {
        c.fault = error.StepLimit;
    }
    const off_budget: u32 = @offsetOf(vm.Ctx, "budget");
    const off_rlo: u32 = @offsetOf(vm.Ctx, "rlo");
    fn tLoop(c: *vm.Ctx) callconv(cc) u32 {
        c.loops += 1;
        return tTick(c);
    }

    /// conditional loop-guard (classes 0x0d / 0x0e): 0 = not taken, 1 = budget fault, 2 = taken
    fn tLoopIf(c: *vm.Ctx, want: u32) callconv(cc) u32 {
        if (c.rlo != (want != 0)) return 0;
        return if (tLoop(c) != 0) 1 else 2;
    }

    pub fn build(a: std.mem.Allocator, instrs: []const backend.Instr) !Self {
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
        var step_fix: std.ArrayList(usize) = .empty;
        defer step_fix.deinit(a);
        var jt_fix: std.ArrayList(usize) = .empty;
        defer jt_fix.deinit(a);
        // prologue: push rbx; push r12; sub rsp,8; mov rbx,rdi
        try as.b(E.prologue);
        for (instrs, 0..) |*ins, i| {
            starts[i] = as.buf.items.len;
            // step accounting for every instruction
            // inline: cmp qword [rbx+budget],0 ; je step_fault ; dec qword [rbx+budget]
            try as.b(&.{ 0x48, 0x83, 0xBB });
            try as.imm32(off_budget);
            try as.b(&.{ 0x00, 0x0F, 0x84 });
            try step_fix.append(a, try as.rel32());
            try as.b(&.{ 0x48, 0xFF, 0x8B });
            try as.imm32(off_budget);
            switch (ins.kind) {
                .call => {
                    try as.b(E.arg0_rbx);
                    try as.b(E.arg1_imm64);
                    try as.imm64(@intFromPtr(ins));
                    try as.callAbs(@intFromPtr(&tCall));
                    try as.b(&.{ 0x85, 0xC0, 0x0F, 0x85 });
                    try fault_fix.append(a, try as.rel32());
                },
                .jin => { // 0 = fall through, 1 = fault, 2 = jump
                    try as.b(E.arg0_rbx);
                    try as.b(E.arg1_imm64);
                    try as.imm64(@intFromPtr(ins));
                    try as.callAbs(@intFromPtr(&tJin));
                    try as.b(&.{ 0x83, 0xF8, 0x02, 0x0F, 0x84 });
                    try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                    try as.b(&.{ 0x83, 0xF8, 0x01, 0x0F, 0x84 });
                    try fault_fix.append(a, try as.rel32());
                },
                .jout => {
                    try as.b(E.arg0_rbx);
                    try as.b(E.arg1_imm64);
                    try as.imm64(@intFromPtr(ins));
                    try as.callAbs(@intFromPtr(&tJout));
                    try as.b(&.{ 0x83, 0xF8, 0xFF, 0x0F, 0x84 }); // cmp eax,-1 ; je fault
                    try fault_fix.append(a, try as.rel32());
                    try as.b(&.{ 0x83, 0xF8, 0xFE, 0x74, 0x10 }); // cmp eax,-2 ; je +16 (fall through)
                    try as.b(&.{ 0x48, 0x8D, 0x0D }); // lea rcx,[rip+table]
                    try jt_fix.append(a, try as.rel32());
                    try as.b(&.{ 0x48, 0x63, 0x04, 0x81, 0x48, 0x01, 0xC8, 0xFF, 0xE0 }); // movsxd rax,[rcx+rax*4] ; add rax,rcx ; jmp rax
                },
                .jcmp => { // 0 = fall through, 1 = fault, 2 = jump
                    try as.b(E.arg0_rbx);
                    try as.b(E.arg1_imm64);
                    try as.imm64(@intFromPtr(ins));
                    try as.callAbs(@intFromPtr(&tJcmp));
                    try as.b(&.{ 0x83, 0xF8, 0x02, 0x0F, 0x84 });
                    try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                    try as.b(&.{ 0x83, 0xF8, 0x01, 0x0F, 0x84 });
                    try fault_fix.append(a, try as.rel32());
                },
                .jmp => {
                    try as.b(&.{0xE9});
                    try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                },
                .jmp_if, .jmp_ifn => {
                    try as.b(&.{ 0x80, 0xBB }); // cmp byte [rbx+rlo],0
                    try as.imm32(off_rlo);
                    try as.b(&.{ 0x00, 0x0F, if (ins.kind == .jmp_if) 0x85 else 0x84 });
                    try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                },
                .loop => {
                    try as.b(E.arg0_rbx);
                    try as.callAbs(@intFromPtr(&tLoop));
                    try as.b(&.{ 0x85, 0xC0, 0x0F, 0x85 });
                    try fault_fix.append(a, try as.rel32());
                    try as.b(&.{0xE9});
                    try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                },
                .loop_if, .loop_ifn => {
                    try as.b(E.arg0_rbx);
                    try as.b(E.arg1_imm32);
                    try as.imm32(if (ins.kind == .loop_if) 1 else 0);
                    try as.callAbs(@intFromPtr(&tLoopIf));
                    try as.b(&.{ 0x83, 0xF8, 0x02, 0x0F, 0x84 });
                    try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                    try as.b(&.{ 0x83, 0xF8, 0x01, 0x0F, 0x84 });
                    try fault_fix.append(a, try as.rel32());
                },
                .tail => {
                    try as.b(&.{0xE9});
                    try ok_fix.append(a, try as.rel32());
                },
                .ret_rlo, .ret_clr => { // RET: 0 = fall through, 1 = leave, 2 = continue at target
                    try as.b(E.arg0_rbx);
                    try as.b(E.arg1_imm64);
                    try as.imm64(@intFromPtr(ins));
                    try as.callAbs(@intFromPtr(&tRet));
                    try as.b(&.{ 0x83, 0xF8, 0x01, 0x0F, 0x84 });
                    try ok_fix.append(a, try as.rel32());
                    try as.b(&.{ 0x83, 0xF8, 0x02, 0x0F, 0x84 });
                    if (ins.target == std.math.maxInt(u32)) try ok_fix.append(a, try as.rel32()) else try fixes.append(a, .{ .at = try as.rel32(), .idx = ins.target });
                },
                .rlo_set, .rlo_clr => { // mov byte [rbx+rlo], imm8
                    try as.b(&.{ 0xC6, 0x83 });
                    try as.imm32(off_rlo);
                    try as.b(&.{if (ins.kind == .rlo_set) 1 else 0});
                },
                .rlo_not => { // xor byte [rbx+rlo], 1
                    try as.b(&.{ 0x80, 0xB3 });
                    try as.imm32(off_rlo);
                    try as.b(&.{1});
                },
                .nop => {},
                .unsupported => {
                    try as.b(&.{0xE9});
                    try fault_fix.append(a, try as.rel32());
                },
            }
        }
        // step-budget exhausted: record the fault, then leave
        const step_at = as.buf.items.len;
        try as.b(E.arg0_rbx);
        try as.callAbs(@intFromPtr(&tStepFault));
        // fault exit
        const fault_at = as.buf.items.len;
        try as.b(&.{ 0xB8, 1, 0, 0, 0, 0xEB, 0x02 }); // mov eax,1 ; jmp +2
        const ok_at = as.buf.items.len;
        try as.b(&.{ 0x31, 0xC0 }); // xor eax,eax
        // epilogue
        try as.b(E.epilogue);
        for (fixes.items) |f| as.patch(f.at, starts[f.idx]);
        for (fault_fix.items) |f| as.patch(f, fault_at);
        for (step_fix.items) |f| as.patch(f, step_at);
        for (ok_fix.items) |f| as.patch(f, ok_at);
        if (jt_fix.items.len != 0) { // jump table of rel32 offsets (instruction index -> native code), for JMP_OUT
            while (as.buf.items.len % 4 != 0) try as.b(&.{0xCC});
            const table_at = as.buf.items.len;
            for (jt_fix.items) |f| as.patch(f, table_at);
            for (starts) |st| {
                const off: i32 = @intCast(@as(i64, @intCast(st)) - @as(i64, @intCast(table_at)));
                try as.b(&std.mem.toBytes(off));
            }
        }
        // executable memory
        const mem = try os.execAlloc(as.buf.items);
        return .{ .mem = mem, .entry = @ptrCast(mem.ptr) };
    }
};
}
