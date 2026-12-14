//! Program executor: runs a PLC *program* (organization block + called blocks) the way a PLC scan does, on top of the
//! straight-line MC7+ modules the DLL-faithful compiler produces.
//!
//! The reference compile step does not link conditional jumps, so a block is cut into basic blocks ("nodes").  Each node
//! is one `backend.Module` (code + constants) followed by a terminator that is evaluated HERE from the status the VM
//! left behind (RLO, BR, OV, OS): fall through, jump (always / RLO / !RLO / BR / OV / OS and negations), return, or call
//! another block.  Calls allocate the callee's local frame (%L, zeroed), copy parameters in, set the DI register to the
//! callee's instance DB to pointer slot @PB.4, run, and copy results out.  Block data is reached the way the real VPLC does
//! it: through pointer-slot operands `[@PB.4 + bitoff]` (there are NO direct DB/DI operands in the DLL); %L / @SL hold temporaries.
//!
//! EVIDENCE TIER: the node/jump/copy-list linking is a HOST-LEVEL scheduler, not the DLL's CALL_INDEX / ADDOFF_GRANT / CALL_EXECUTE
//! machinery (not reproduced yet).  Conditional jumps on BR / OV / OS do NOT exist in the VPLC (JMP_STW is absent from its template
//! tables): those terminator conditions are a PYTHON-VM EXTENSION kept only for packages that come from the Python toolchain.  Everything below is host-independent: the package is a JSON
//! file produced by python/pkgbuild.py (or by hand), and `mc7plc` (src/plc_main.zig) runs it cyclically with no Python.
const std = @import("std");
const backend = @import("backend.zig");
const vm = @import("vm.zig");
const mem = @import("mem.zig");

/// br/nbr/ov/nov/os/nos are Python-VM extensions (no VPLC equivalent); always/rlo/nrlo map to JMP / JMP_BOOL.
pub const Cond = enum { always, rlo, nrlo, br, nbr, ov, nov, os, nos };

pub const Addr = struct {
    /// "L" caller/callee local frame, "I" "Q" "M" z7 areas, "DB" explicit DB number, "DI" the block's instance DB
    a: []const u8 = "L",
    db: u32 = 0,
    off: u32 = 0,
};
pub const Copy = struct { src: Addr, dst: Addr, n: u32 };

pub const TermJson = struct {
    k: []const u8 = "next", // next | jmp | ret | call
    cond: []const u8 = "always",
    to: u32 = 0,
    block: []const u8 = "",
    di: i64 = -1, // instance DB for the callee (-1: inherit the caller's)
    en: []const u8 = "always", // call only when RLO (like a conditional CALL) or always
    copy_in: []const Copy = &.{},
    copy_out: []const Copy = &.{},
};
pub const NodeJson = struct { code: []const u8 = "", @"const": []const u8 = "", db: i64 = -1, term: TermJson = .{} };
pub const BlockJson = struct { name: []const u8, frame: u32 = 0x100, nodes: []const NodeJson };
pub const PkgJson = struct {
    name: []const u8 = "",
    main: []const u8 = "OB1",
    main_di: i64 = 0,
    cycle_us: u32 = 1000,
    dsig: u64 = 0,
    blocks: []const BlockJson,
};

const Term = union(enum) {
    next,
    jmp: struct { cond: Cond, to: u32 },
    ret,
    call: struct { callee: u32, di: i64, en_rlo: bool, cin: []const Copy, cout: []const Copy },
};
const Node = struct { mod: ?backend.Module, db: i64, term: Term };
const Block = struct { name: []const u8, frame: u32, nodes: []Node };

pub const Error = error{ BadPackage, VmFault, CallDepth, NoMain, HopLimit, OutOfMemory, BadAddr };

pub const ScanStat = struct { steps: u64 = 0, nodes: u32 = 0, calls: u32 = 0 };

pub const Program = struct {
    a: std.mem.Allocator,
    blocks: []Block,
    main: u32,
    main_di: u16,
    cycle_us: u32,
    mem: mem.Memory = .{}, // persistent: carries the fail-safe signature context between scans
    stack: []u8,
    sp: usize = 0,
    depth: u32 = 0,
    stat: ScanStat = .{},
    last_err: ?anyerror = null,
    parsed: std.json.Parsed(PkgJson),

    pub fn load(a: std.mem.Allocator, kind: backend.Kind, json: []const u8) Error!Program {
        const parsed = std.json.parseFromSlice(PkgJson, a, json, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return error.BadPackage;
        errdefer parsed.deinit();
        const pk = parsed.value;
        var blocks = a.alloc(Block, pk.blocks.len) catch return error.OutOfMemory;
        errdefer a.free(blocks);
        var main: ?u32 = null;
        for (pk.blocks, 0..) |bj, bi| {
            if (std.mem.eql(u8, bj.name, pk.main)) main = @intCast(bi);
            const nodes = a.alloc(Node, bj.nodes.len) catch return error.OutOfMemory;
            for (bj.nodes, 0..) |nj, ni| {
                var mod: ?backend.Module = null;
                if (nj.code.len > 0) {
                    const code = hexDecode(a, nj.code) catch return error.BadPackage;
                    defer a.free(code);
                    const cst = hexDecode(a, nj.@"const") catch return error.BadPackage;
                    defer a.free(cst);
                    mod = backend.Module.load(a, kind, code, cst) catch |e| {
                        std.debug.print("block {s} node {d}: module load: {s}\n", .{ bj.name, ni, @errorName(e) });
                        return error.BadPackage;
                    };
                }
                const t = nj.term;
                var term: Term = .next;
                if (std.mem.eql(u8, t.k, "jmp")) {
                    term = .{ .jmp = .{ .cond = std.meta.stringToEnum(Cond, t.cond) orelse return error.BadPackage, .to = t.to } };
                } else if (std.mem.eql(u8, t.k, "ret")) {
                    term = .ret;
                } else if (std.mem.eql(u8, t.k, "call")) {
                    var callee: ?u32 = null;
                    for (pk.blocks, 0..) |bx, ix| if (std.mem.eql(u8, bx.name, t.block)) {
                        callee = @intCast(ix);
                    };
                    term = .{ .call = .{ .callee = callee orelse return error.BadPackage, .di = t.di, .en_rlo = std.mem.eql(u8, t.en, "rlo"), .cin = t.copy_in, .cout = t.copy_out } };
                }
                nodes[ni] = .{ .mod = mod, .db = nj.db, .term = term };
            }
            blocks[bi] = .{ .name = bj.name, .frame = bj.frame, .nodes = nodes };
        }
        const stack = a.alloc(u8, 1 << 20) catch return error.OutOfMemory;
        var p = Program{ .a = a, .blocks = blocks, .main = main orelse return error.NoMain, .main_di = @intCast(@max(0, pk.main_di)), .cycle_us = pk.cycle_us, .stack = stack, .parsed = parsed };
        if (pk.dsig != 0) vm.fSetDsig(&p.mem, pk.dsig);
        return p;
    }

    pub fn deinit(self: *Program) void {
        for (self.blocks) |b| {
            for (b.nodes) |*n| if (n.mod) |*m| m.deinit();
            self.a.free(b.nodes);
        }
        self.a.free(self.blocks);
        self.a.free(self.stack);
        self.parsed.deinit();
    }

    /// One PLC scan over the z7 flat image.
    pub fn scan(self: *Program, flat: []u8) Error!ScanStat {
        if (flat.len < mem.z7.db_start) return error.BadAddr;
        const keep = self.mem;
        self.mem = mem.Memory.fromZ7(flat, &.{});
        self.mem.f_ctx = keep.f_ctx;
        self.sp = 0;
        self.depth = 0;
        self.stat = .{};
        const frame = try self.allocFrame(self.blocks[self.main].frame);
        _ = try self.exec(self.main, frame, self.main_di, false);
        return self.stat;
    }

    fn allocFrame(self: *Program, n: u32) Error![]u8 {
        if (self.sp + n > self.stack.len) return error.CallDepth;
        const f = self.stack[self.sp..][0..n];
        @memset(f, 0);
        self.sp += n;
        return f;
    }

    const Flags = struct { br: bool = true, ov: bool = false, os: bool = false };

    const Res = struct { rlo: bool, br: bool };

    fn exec(self: *Program, bi: u32, frame: []u8, di: u16, rlo_in: bool) Error!Res {
        if (self.depth >= 16) return error.CallDepth;
        self.depth += 1;
        defer self.depth -= 1;
        const blk = self.blocks[bi];
        const saved_local = self.mem.local;
        const saved_pb4 = self.mem.pslots[4];
        const saved_pb5 = self.mem.pslots[5];
        defer {
            self.mem.local = saved_local;
            self.mem.pslots[4] = saved_pb4;
            self.mem.pslots[5] = saved_pb5;
        }
        self.mem.local = frame;
        // HOST-LEVEL block linking (not the DLL's CALL_INDEX machinery, which is not reproduced yet): the block's instance DB
        // is bound to pointer slot @PB.4 and an optional per-node DB to @PB.5 -- the only way the real VPLC reaches block data.
        self.bindDb(4, di);
        var fl = Flags{};
        var rlo = rlo_in;
        var i: u32 = 0;
        var hops: u32 = 0;
        while (i < blk.nodes.len) {
            hops += 1;
            if (hops > 4_000_000) return error.HopLimit;
            const node = &blk.nodes[i];
            self.stat.nodes += 1;
            if (node.db >= 0) self.bindDb(5, @intCast(node.db));
            if (node.mod) |*m| {
                var ctx = vm.Ctx{ .mem = &self.mem, .rlo = rlo, .br = fl.br, .ov = fl.ov, .os = fl.os };
                const r = m.run(&ctx, 50_000_000);
                self.stat.steps += r.steps;
                if (r.fault != null) {
                    self.last_err = r.fault;
                    return error.VmFault;
                }
                rlo = r.rlo;
                fl = .{ .br = ctx.br, .ov = ctx.ov, .os = ctx.os };
            }
            i += 1;
            switch (node.term) {
                .next => {},
                .ret => break,
                .jmp => |j| {
                    const take = switch (j.cond) {
                        .always => true,
                        .rlo => rlo,
                        .nrlo => !rlo,
                        .br => fl.br,
                        .nbr => !fl.br,
                        .ov => fl.ov,
                        .nov => !fl.ov,
                        .os => fl.os,
                        .nos => !fl.os,
                    };
                    if (take) i = j.to;
                },
                .call => |c| {
                    if (c.en_rlo and !rlo) continue;
                    const callee = self.blocks[c.callee];
                    const mark = self.sp;
                    defer self.sp = mark;
                    const cf = try self.allocFrame(callee.frame);
                    const cdi: u16 = if (c.di < 0) di else @intCast(c.di);
                    for (c.cin) |cp| try self.copy(cp, frame, di, cf, cdi);
                    self.stat.calls += 1;
                    const r = try self.exec(c.callee, cf, cdi, rlo);
                    for (c.cout) |cp| try self.copy(cp, cf, cdi, frame, di);
                    // after a call: BR = the callee's ENO; OV/OS of the caller are kept (the callee ran with fresh flags)
                    fl.br = r.br;
                    self.mem.local = frame;
                    self.bindDb(4, di);
                },
            }
        }
        return .{ .rlo = rlo, .br = fl.br };
    }

    fn bindDb(self: *Program, slot: u8, num: u16) void {
        if (self.mem.dbSlice(num)) |d| self.mem.bindSlot(false, slot, d, false) else self.mem.unbindSlot(false, slot);
    }

    fn resolve(self: *Program, ad: Addr, local: []u8, di: u16, n: u32) Error![]u8 {
        const s: []u8 = blk: {
            if (std.mem.eql(u8, ad.a, "L")) break :blk local;
            if (std.mem.eql(u8, ad.a, "I")) break :blk self.mem.input;
            if (std.mem.eql(u8, ad.a, "Q")) break :blk self.mem.output;
            if (std.mem.eql(u8, ad.a, "M")) break :blk self.mem.merker;
            const num: u16 = if (std.mem.eql(u8, ad.a, "DI")) di else @intCast(ad.db);
            break :blk self.mem.dbSlice(num) orelse return error.BadAddr;
        };
        if (@as(usize, ad.off) + n > s.len) return error.BadAddr;
        return s[ad.off..][0..n];
    }

    fn copy(self: *Program, cp: Copy, src_local: []u8, src_di: u16, dst_local: []u8, dst_di: u16) Error!void {
        const s = try self.resolve(cp.src, src_local, src_di, cp.n);
        const d = try self.resolve(cp.dst, dst_local, dst_di, cp.n);
        @memcpy(d, s);
    }
};

fn hexDecode(a: std.mem.Allocator, s: []const u8) ![]u8 {
    if (s.len % 2 != 0) return error.BadPackage;
    const out = try a.alloc(u8, s.len / 2);
    errdefer a.free(out);
    _ = std.fmt.hexToBytes(out, s) catch return error.BadPackage;
    return out;
}
