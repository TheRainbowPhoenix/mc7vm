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

/// x64_win64: the x64 backend generated for the Microsoft x64 calling convention (what Windows uses).  On Windows it is the same as
/// .x64; on Linux it runs the Win64 code path (Win64 trampolines) so that path is tested without a Windows machine.
pub const Kind = enum { threaded, predecoded, x64, x64_win64 };

/// status of the last rejected `Module.load` (code 0xff = the decoder failed), for hosts that report compile errors (cpu.zig)
pub threadlocal var last_reject: compile.Status = .{};
pub const LoadError = error{ OutOfMemory, DecodeFailed, CompileRejected };

pub const Instr = struct {
    kind: enum { call, jmp, jmp_if, jmp_ifn, jcmp, jin, jout, ret_rlo, ret_clr, rlo_set, rlo_clr, rlo_not, loop, loop_if, loop_ifn, nop, tail, unsupported },
    target: u32 = 0, // instruction index
    handler: vm.Handler = undefined,
    refs: []vm.Ref = &.{},
    xdesc: u32 = 0,
    eno: bool = false,
    ret_hdr: u32 = 0,
    ret_to: usize = 0,
    boff: u32 = 0,
    cls: u8 = 0,
    ret_word: u32 = 0,
    wmap: []const u32 = &.{},
    nwords: u32 = 0,
    tid: u32 = 0,
};

pub const Module = struct {
    a: std.mem.Allocator,
    kind: Kind,
    code_len: u32,
    compiled: compile.Compiled,
    instrs: []Instr = &.{},
    refs_arena: []vm.Ref = &.{},
    wmap: []u32 = &.{},
    x64: ?@import("x64.zig").Native = null,
    x64w: ?@import("x64.zig").NativeFor(.win64) = null,
    status: compile.Status = .{},

    pub fn deinit(self: *Module) void {
        if (self.x64) |*n| n.deinit();
        if (self.x64w) |*n| n.deinit();
        self.a.free(self.instrs);
        self.a.free(self.refs_arena);
        self.a.free(self.wmap);
        self.compiled.deinit(self.a);
    }

    /// Compile MC7+ code (`code`, `consts` = constant pool) to a module.  Mirrors `mc7p_compile_block`:
    /// on rejection `status` carries the DLL-style compile status and `error.CompileRejected` is returned.
    pub fn load(a: std.mem.Allocator, kind: Kind, code: []const u8, consts: []const u8) LoadError!Module {
        last_reject = .{};
        var prog = dec.decodeAll(a, code, consts) catch {
            last_reject.code = 0xff;
            return error.DecodeFailed;
        };
        defer prog.deinit(a);
        var c = compile.compile(a, &prog, code.len) catch return error.OutOfMemory;
        if (c.status.code != 0) {
            last_reject = c.status;
            c.deinit(a);
            return error.CompileRejected;
        }
        var m = Module{ .a = a, .kind = kind, .code_len = @intCast(code.len), .compiled = c };
        errdefer m.deinit();
        if (kind != .threaded) try m.predecode();
        if (kind == .x64 or kind == .x64_win64) {
            if (builtin.cpu.arch == .x86_64 and (builtin.os.tag == .linux or builtin.os.tag == .windows)) {
                const x = @import("x64.zig");
                if (kind == .x64_win64 and x.host_abi != .win64)
                    m.x64w = x.NativeFor(.win64).build(a, m.instrs) catch null
                else
                    m.x64 = x.Native.build(a, m.instrs) catch null; // JMP_OUT goes through a native jump table
            }
            if (m.x64 == null and m.x64w == null) m.kind = .predecoded;
        }
        return m;
    }

    fn predecode(self: *Module) LoadError!void {
        const w = self.compiled.words;
        const b = self.compiled.blobs;
        // pass 1: record word index -> instruction index
        var map = try self.a.alloc(u32, w.len + 1);
        errdefer self.a.free(map);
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
                0x0a => {
                    ins.kind = .call;
                    ins.handler = vm.handlerFor(w[pc + 1]);
                    ins.cls = 0x0a;
                    adv = 2;
                },
                0x05, 0x06, 0x08, 0x09, 0x0b, 0x0c, 0x0d, 0x0e, 0x12 => {
                    const id_at: usize = if (cls == 0x05) pc + 3 else pc + 2;
                    const slot = id_at + 1 + w[id_at - 1] / 4;
                    const boff = w[slot];
                    const id = w[id_at];
                    const jio = (cls == 0x0c or cls == 0x0d or cls == 0x0e) and (id == 987 or id == 988);
                    const lead: usize = if (cls == 0x12) 1 else if (jio and id == 987) 2 else 0;
                    var tmp: [16]vm.Ref = undefined;
                    // 0x0c loop-guard blob is [sac, target]: no operand list (JMP_IN / JMP_OUT share the classes but carry an operand)
                    const loopc = (cls == 0x0c or cls == 0x0d or cls == 0x0e) and !jio;
                    const n = if (loopc) 0 else vm.parseRecord(b[boff..], lead, id, &tmp);
                    nrefs += n;
                    ins.tid = id;
                    ins.xdesc = if (loopc) 0 else b[boff + lead + vm.staticLead(id) + 2];
                    ins.handler = vm.handlerFor(id);
                    ins.kind = if (jio) (if (id == 987) .jin else .jout) else switch (cls) {
                        0x0b => if (id == 817) .ret_rlo else .ret_clr,
                        0x0c => .loop,
                        0x0d => .loop_if,
                        0x0e => .loop_ifn,
                        0x12 => .jcmp,
                        else => .call,
                    };
                    if (cls == 0x12) ins.target = b[boff]; // word index, fixed in pass 2
                    if (cls == 0x0b) {
                        ins.ret_hdr = b[boff + 1];
                        ins.ret_to = vm.retTarget(pc, w[pc + 3]);
                    }
                    adv = switch (cls) {
                        0x05, 0x08, 0x09, 0x0b => 4,
                        else => 3,
                    };
                    ins.refs.len = n;
                    ins.boff = boff;
                    ins.xdesc = if (loopc) 0 else b[boff + lead + vm.staticLead(id) + 2];
                    ins.eno = !loopc and b[boff + lead + vm.staticLead(id) + 1] & 0x80000000 != 0;
                    ins.target = if (cls == 0x12 or (jio and id == 987)) b[boff] else if (loopc) b[boff + 1] else 0;
                    ins.cls = @intCast(cls);
                    if (jio and id == 987) ins.ret_word = b[boff + 1];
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
                .call, .jcmp, .jin, .jout, .loop, .loop_if, .loop_ifn, .ret_clr, .ret_rlo => if (ins.cls != 0x0a) {
                    const boff: usize = ins.boff;
                    const lead: usize = if (ins.kind == .jcmp) 1 else if (ins.kind == .jin) 2 else 0;
                    const n = ins.refs.len;
                    if (ins.kind != .loop and ins.kind != .loop_if and ins.kind != .loop_ifn) _ = vm.parseRecord(b[boff..], lead, ins.tid, self.refs_arena[ai..][0..n]);
                    ins.refs = self.refs_arena[ai..][0..n];
                    ai += n;
                },
                else => {},
            }
            switch (ins.kind) {
                .jmp, .jmp_if, .jmp_ifn, .jcmp, .jin, .loop, .loop_if, .loop_ifn => ins.target = map[ins.target],
                .ret_rlo, .ret_clr => {
                    // follow the interpreter from the landing word: class 0 skips 2, 2/4/0x17 skip 1, 1/3 end the block
                    var t = ins.ret_to;
                    ins.target = std.math.maxInt(u32);
                    while (vm.ret_oracle and t < map.len - 1) {
                        if (map[t] != std.math.maxInt(u32)) {
                            ins.target = map[t];
                            break;
                        }
                        switch (w[t] >> 24) {
                            0x00 => t += 2,
                            0x02, 0x04 => t += 1,
                            else => break,
                        }
                    }
                },
                else => {},
            }
        }
        self.wmap = map;
        self.instrs = try list.toOwnedSlice(self.a);
        for (self.instrs) |*ins| {
            ins.wmap = self.wmap;
            ins.nwords = @intCast(w.len);
        }
    }

    /// RET record: 0 = not taken (conditional RET), 1 = leave the block, 2 = continue at ins.target
    pub fn retStep(x: *const Instr, c: *vm.Ctx) u32 {
        const taken = x.kind == .ret_rlo or x.ret_hdr & 0x8000000 == 0 or c.rlo != ((x.ret_hdr >> 28) & 1 != 0);
        if (!taken) return 0;
        if (x.kind == .ret_clr) vm.retOperand(c, x.refs);
        return if (x.target == std.math.maxInt(u32)) 1 else 2;
    }

    pub fn run(self: *const Module, c: *vm.Ctx, max_steps: u64) vm.Result {
        var r = self.runInner(c, max_steps);
        // a handler that aborts the block (EXP overflow, ...) is an orderly return, not a fault
        if (r.fault != null and r.fault.? == error.Abort) {
            r.fault = null;
            r.aborted = true;
        }
        return r;
    }

    fn runInner(self: *const Module, c: *vm.Ctx, max_steps: u64) vm.Result {
        if (self.kind == .threaded) return vm.run(.{ .words = self.compiled.words, .blobs = self.compiled.blobs }, c, max_steps);
        if (self.x64) |*n| return n.run(c, max_steps);
        if (self.x64w) |*n| return n.run(c, max_steps);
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
                    c.eno = x.eno;
                    vm.invoke(x.handler, c, x.refs) catch |e| return .{ .rlo = c.rlo, .fault = e, .steps = steps };
                    i += 1;
                },
                .jcmp => {
                    c.xdesc = x.xdesc;
                    c.eno = x.eno;
                    const taken = vm.jcmpStep(x.handler, c, x.refs) catch |e| return .{ .rlo = c.rlo, .fault = e, .steps = steps };
                    i = if (taken) x.target else i + 1;
                },
                .jin => {
                    c.xdesc = x.xdesc;
                    const take = vm.jinStep(c, x.cls, x.refs, x.ret_word) catch |e| return .{ .rlo = c.rlo, .fault = e, .steps = steps };
                    i = if (take) x.target else i + 1;
                },
                .jout => {
                    c.xdesc = x.xdesc;
                    const t = vm.joutStep(c, x.cls, x.refs, x.nwords) catch |e| return .{ .rlo = c.rlo, .fault = e, .steps = steps };
                    if (t) |wi| {
                        const ti = x.wmap[wi];
                        if (ti == std.math.maxInt(u32)) return .{ .rlo = c.rlo, .fault = error.Abort, .steps = steps };
                        i = ti;
                    } else i += 1;
                },
                .loop => {
                    c.loops += 1;
                    i = x.target;
                },
                .loop_if => {
                    if (c.rlo) {
                        c.loops += 1;
                        i = x.target;
                    } else i += 1;
                },
                .loop_ifn => {
                    if (!c.rlo) {
                        c.loops += 1;
                        i = x.target;
                    } else i += 1;
                },
                .jmp => i = x.target,
                .jmp_if => i = if (c.rlo) x.target else i + 1,
                .jmp_ifn => i = if (!c.rlo) x.target else i + 1,
                .ret_rlo, .ret_clr => switch (retStep(&x, c)) {
                    0 => i += 1,
                    1 => return .{ .rlo = c.rlo, .steps = steps },
                    else => i = x.target,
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
