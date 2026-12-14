//! Execution backends.  All backends consume the same compiled record stream (compile.zig) and the same
//! template-id handler table (vm.zig), so they are interchangeable behind `Module.run`:
//!   .threaded   walk the record stream and parse operand blobs on every call (what the DLL's interpreter does;
//!               the reference-faithful "slow" path, also the fallback when no JIT is available)
//!   .predecoded same stream, but operand blobs / jump targets are resolved once at load time (fast interpreter)
//!   .x64        native x86-64 code generated from the stream (call-threaded; see x64.zig).  Only available on
//!               x86_64 hosts with executable memory; `Module.load` falls back to .predecoded otherwise.
//! A further backend (arm64) plugs in by adding a `Kind` and an emitter with the same `load/run` contract.
const std = @import("std");
const builtin = @import("builtin");
const dec = @import("decode.zig");
const compile = @import("compile.zig");
const vm = @import("vm.zig");

pub const Kind = enum { threaded, predecoded, x64 };

pub const LoadError = error{ OutOfMemory, DecodeFailed, CompileRejected };

pub const Instr = struct {
    kind: enum { call, jmp, jmp_if, jmp_ifn, jcmp, ret_rlo, ret_clr, rlo_set, rlo_clr, rlo_not, loop, nop, tail, unsupported },
    target: u32 = 0, // instruction index
    handler: vm.Handler = undefined,
    refs: []vm.Ref = &.{},
    xdesc: u32 = 0,
    boff: u32 = 0,
};

pub const Module = struct {
    a: std.mem.Allocator,
    kind: Kind,
    code_len: u32,
    compiled: compile.Compiled,
    instrs: []Instr = &.{},
    refs_arena: []vm.Ref = &.{},
    x64: ?@import("x64.zig").Native = null,
    status: compile.Status = .{},

    pub fn deinit(self: *Module) void {
        if (self.x64) |*n| n.deinit();
        self.a.free(self.instrs);
        self.a.free(self.refs_arena);
        self.compiled.deinit(self.a);
    }

    /// Compile MC7+ code (`code`, `consts` = constant pool) to a module.  Mirrors `mc7p_compile_block`:
    /// on rejection `status` carries the DLL-style compile status and `error.CompileRejected` is returned.
    pub fn load(a: std.mem.Allocator, kind: Kind, code: []const u8, consts: []const u8) LoadError!Module {
        var prog = dec.decodeAll(a, code, consts) catch return error.DecodeFailed;
        defer prog.deinit(a);
        var c = compile.compile(a, &prog, code.len) catch return error.OutOfMemory;
        if (c.status.code != 0) {
            c.deinit(a);
            return error.CompileRejected;
        }
        var m = Module{ .a = a, .kind = kind, .code_len = @intCast(code.len), .compiled = c };
        errdefer m.deinit();
        if (kind != .threaded) try m.predecode();
        if (kind == .x64) {
            if (builtin.cpu.arch == .x86_64 and builtin.os.tag == .linux) {
                const x = @import("x64.zig");
                m.x64 = x.Native.build(a, m.instrs) catch null;
            }
            if (m.x64 == null) m.kind = .predecoded;
        }
        return m;
    }

    fn predecode(self: *Module) LoadError!void {
        const w = self.compiled.words;
        const b = self.compiled.blobs;
        // pass 1: record word index -> instruction index
        var map = try self.a.alloc(u32, w.len + 1);
        defer self.a.free(map);
        @memset(map, std.math.maxInt(u32));
        var list: std.ArrayList(Instr) = .empty;
        errdefer list.deinit(self.a);
        var nrefs: usize = 0;
        var pc: usize = 1;
        while (true) {
            map[pc] = @intCast(list.items.len);
            const word = w[pc];
            const cls = word >> 24;
            var ins = Instr{ .kind = .nop };
            var adv: usize = 1;
            switch (cls) {
                0x03 => ins.kind = .tail,
                0x05, 0x06, 0x0b, 0x0c, 0x12 => {
                    const id_at: usize = if (cls == 0x05) pc + 3 else pc + 2;
                    const slot = id_at + 1 + w[id_at - 1] / 4;
                    const boff = w[slot];
                    const id = w[id_at];
                    const lead: usize = if (cls == 0x12 or cls == 0x0c) 1 else 0;
                    var tmp: [16]vm.Ref = undefined;
                    const n = vm.parseBlob(b[boff..], lead, &tmp);
                    nrefs += n;
                    ins.xdesc = b[boff + lead + 2];
                    ins.handler = vm.handlerFor(id);
                    ins.kind = switch (cls) {
                        0x0b => if (id == 817) .ret_rlo else .ret_clr,
                        0x0c => .loop,
                        0x12 => .jcmp,
                        else => .call,
                    };
                    if (cls == 0x12 or cls == 0x0c) ins.target = b[boff]; // word index, fixed in pass 2
                    adv = switch (cls) {
                        0x05, 0x0b => 4,
                        else => 3,
                    };
                    ins.refs.len = n;
                    ins.boff = boff;
                    ins.xdesc = b[boff + lead + 2];
                    ins.target = if (cls == 0x12 or cls == 0x0c) b[boff] else 0;
                },
                0x0f => {
                    ins.kind = .jmp;
                    ins.target = w[pc + 1];
                    adv = 2;
                },
                0x10 => {
                    ins.kind = .jmp_if;
                    ins.target = w[pc + 1];
                    adv = 2;
                },
                0x11 => {
                    ins.kind = .jmp_ifn;
                    ins.target = w[pc + 1];
                    adv = 2;
                },
                0x14 => ins.kind = .rlo_set,
                0x15 => ins.kind = .rlo_clr,
                0x16 => ins.kind = .rlo_not,
                0x17 => ins.kind = .nop,
                0xff => {
                    const d: i32 = @as(i32, @bitCast(word << 8)) >> 8;
                    pc = @intCast(@as(i64, @intCast(pc + 1)) + d);
                    continue;
                },
                else => ins.kind = .unsupported,
            }
            try list.append(self.a, ins);
            if (ins.kind == .tail or ins.kind == .unsupported) break;
            pc += adv;
        }
        // pass 2: arena + target fixups
        self.refs_arena = try self.a.alloc(vm.Ref, nrefs);
        var ai: usize = 0;
        for (list.items) |*ins| {
            switch (ins.kind) {
                .call, .jcmp, .loop, .ret_clr, .ret_rlo => {
                    const boff: usize = ins.boff;
                    const lead: usize = if (ins.kind == .jcmp or ins.kind == .loop) 1 else 0;
                    const n = ins.refs.len;
                    _ = vm.parseBlob(b[boff..], lead, self.refs_arena[ai..][0..n]);
                    ins.refs = self.refs_arena[ai..][0..n];
                    ai += n;
                },
                else => {},
            }
            switch (ins.kind) {
                .jmp, .jmp_if, .jmp_ifn, .jcmp, .loop => ins.target = map[ins.target],
                else => {},
            }
        }
        self.instrs = try list.toOwnedSlice(self.a);
    }

    pub fn run(self: *const Module, c: *vm.Ctx, max_steps: u64) vm.Result {
        var r = self.runInner(c, max_steps);
        // a handler that aborts the block (EXP overflow, ...) is an orderly return, not a fault
        if (r.fault != null and r.fault.? == error.Abort) r.fault = null;
        return r;
    }

    fn runInner(self: *const Module, c: *vm.Ctx, max_steps: u64) vm.Result {
        if (self.kind == .threaded) return vm.run(.{ .words = self.compiled.words, .blobs = self.compiled.blobs }, c, max_steps);
        if (self.x64) |*n| return n.run(c, max_steps);
        return self.runPredecoded(c, max_steps);
    }

    fn runPredecoded(self: *const Module, c: *vm.Ctx, max_steps: u64) vm.Result {
        var i: usize = 0;
        var steps: u64 = 0;
        const ins = self.instrs;
        while (true) {
            steps += 1;
            if (steps > max_steps) return .{ .rlo = c.rlo, .fault = error.StepLimit, .steps = steps };
            const x = ins[i];
            switch (x.kind) {
                .call => {
                    c.xdesc = x.xdesc;
                    x.handler(c, x.refs) catch |e| return .{ .rlo = c.rlo, .fault = e, .steps = steps };
                    i += 1;
                },
                .jcmp => {
                    c.xdesc = x.xdesc;
                    x.handler(c, x.refs) catch |e| return .{ .rlo = c.rlo, .fault = e, .steps = steps };
                    i = if (c.rlo) x.target else i + 1;
                },
                .loop => {
                    c.loops += 1;
                    i = x.target;
                },
                .jmp => i = x.target,
                .jmp_if => i = if (c.rlo) x.target else i + 1,
                .jmp_ifn => i = if (!c.rlo) x.target else i + 1,
                .ret_rlo => return .{ .rlo = c.rlo, .steps = steps },
                .ret_clr => {
                    c.rlo = false;
                    return .{ .rlo = c.rlo, .steps = steps };
                },
                .rlo_set => {
                    c.rlo = true;
                    i += 1;
                },
                .rlo_clr => {
                    c.rlo = false;
                    i += 1;
                },
                .rlo_not => {
                    c.rlo = !c.rlo;
                    i += 1;
                },
                .nop => i += 1,
                .tail => return .{ .rlo = c.rlo, .steps = steps },
                .unsupported => return .{ .rlo = c.rlo, .fault = error.Unimplemented, .steps = steps },
            }
        }
    }
};
