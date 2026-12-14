//! Block-call host: a table of callee modules for CALL_INDEX / CALL_EXECUTE (see vm.zig `callIndex`).
//!
//! The DLL resolves a CALL_INDEX (index, hash) through the CPU's block table; the oracle has no such table, so this module is the stand-in:
//! `Entry` = {hash, kind, module}.  The calling convention follows the compiler's own conventions (Python VM engine, TIA output):
//!   * the caller fills its call-frame slots @SC.SlotNN.n (ctx 0x2276..) and pointer slots @PC.n (ADDOFF_GRANT dst / src);
//!   * the callee sees the very same storage as its block slots: @SB.SlotNN.n (ctx 0x856..) and @PB.n;
//!   * the callee gets a fresh local frame (%L) and fresh @SL / @PL slots;
//!   * after the callee returns, its @SB bytes are copied back to the caller's @SC bytes (outputs), and the callee's RLO becomes the caller's RLO.
//! EVIDENCE TIER: compile output of the call sequence is checked against the DLL (tests/data/calls_corpus.jsonl); the run-time behaviour here is a model
//! built from the handlers' disassembly and is NOT oracle-verified.
const std = @import("std");
const mem_mod = @import("mem.zig");
const vm = @import("vm.zig");
const backend = @import("backend.zig");

pub const Entry = struct { hash: u32, kind: u8, module: *const backend.Module };

pub const CallTable = struct {
    entries: []const Entry,
    /// per-call step budget
    steps: u64 = 20_000_000,
    /// bytes of local frame (%L) given to each callee
    local_bytes: usize = 0x400,
    depth: u32 = 0,
    max_depth: u32 = 16,

    pub fn host(self: *CallTable) mem_mod.CallHost {
        return .{ .ctx = self, .resolve = resolve, .run = run };
    }

    fn tidOf(kind: u8) u32 {
        return switch (kind) {
            2, 18 => 1135,
            3, 19 => 1134,
            4 => 1137,
            5 => 1136,
            else => 0,
        };
    }

    fn resolve(ctx: ?*anyopaque, index: u32, hash: u32, tid: u32) bool {
        const self: *CallTable = @ptrCast(@alignCast(ctx.?));
        if (index >= self.entries.len) return false;
        const e = self.entries[index];
        return e.hash == hash and tidOf(e.kind) == tid;
    }

    fn run(ctx: ?*anyopaque, caller: *mem_mod.Memory, rlo: bool, index: u32) mem_mod.CallError!bool {
        const self: *CallTable = @ptrCast(@alignCast(ctx.?));
        if (index >= self.entries.len or self.depth >= self.max_depth) return error.Abort;
        const e = self.entries[index];
        var local: [0x1000]u8 = @splat(0);
        var m = caller.*; // shares the data areas (slices); native slots / pointer slots are copies
        m.local = local[0..@min(self.local_bytes, local.len)];
        @memset(&m.native, 0);
        @memcpy(m.native[mem_mod.sb_base..][0..mem_mod.sc_len], caller.native[mem_mod.sc_base..][0..mem_mod.sc_len]);
        for (0..128) |i| {
            m.pslots[128 + i] = .{}; // @PL/@PG fresh
            m.pslots[i] = caller.pslots[256 + i]; // callee @PB.n = caller @PC.n
            m.pslots[256 + i] = .{};
        }
        m.call = .{};
        var cc = vm.Ctx{ .mem = &m, .rlo = rlo };
        self.depth += 1;
        defer self.depth -= 1;
        const r = e.module.run(&cc, self.steps);
        if (r.fault) |f| return f;
        @memcpy(caller.native[mem_mod.sc_base..][0..mem_mod.sc_len], m.native[mem_mod.sb_base..][0..mem_mod.sc_len]);
        caller.sg = m.sg;
        caller.f_ctx = m.f_ctx;
        return r.rlo;
    }
};
