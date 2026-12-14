//! C ABI (stable surface for a frontend: the zymatik vPLC, z7, or any host).  Memory model = z7's flat image.
//!   mc7vm_load      compile MC7+ code (+ constant pool) -> opaque module (NULL on rejection; status via mc7vm_last_status)
//!   mc7vm_run       run on a z7 flat image (inputs/outputs/merkers areas) + a local (%L) frame
//!   mc7vm_free      release a module
//!   mc7vm_override  install a host handler for a template id (stub / forward what runs behind the VM)
const std = @import("std");
const backend = @import("backend.zig");
const vm = @import("vm.zig");
const mem = @import("mem.zig");
const prog = @import("prog.zig");

const a = std.heap.c_allocator;

var last_status: u32 = 0;

pub const Cfg = extern struct { rlo: u8, fault: u8, steps: u64, err: u32 };

export fn mc7vm_load(kind: u32, code: [*]const u8, code_len: usize, consts: [*]const u8, consts_len: usize) ?*backend.Module {
    const k: backend.Kind = switch (kind) {
        0 => .threaded,
        1 => .predecoded,
        else => .x64,
    };
    const m = a.create(backend.Module) catch return null;
    m.* = backend.Module.load(a, k, code[0..code_len], consts[0..consts_len]) catch |e| {
        last_status = switch (e) {
            error.CompileRejected => 5,
            error.DecodeFailed => 3,
            error.OutOfMemory => 1,
        };
        a.destroy(m);
        return null;
    };
    last_status = 0;
    return m;
}

export fn mc7vm_last_status() u32 {
    return last_status;
}

export fn mc7vm_free(m: *backend.Module) void {
    m.deinit();
    a.destroy(m);
}

/// `flat` = z7 shared-memory image (>= 327680 bytes), `local` = %L frame.  `io` in/out: rlo, fault, steps.
export fn mc7vm_run(m: *backend.Module, flat: [*]u8, flat_len: usize, local: [*]u8, local_len: usize, max_steps: u64, io: *Cfg) void {
    if (flat_len < mem.z7.db_start) {
        io.fault = 1;
        return;
    }
    var memory = mem.Memory.fromZ7(flat[0..flat_len], local[0..local_len]);
    var ctx = vm.Ctx{ .mem = &memory, .rlo = io.rlo != 0 };
    const r = m.run(&ctx, max_steps);
    io.rlo = @intFromBool(r.rlo);
    io.fault = if (r.fault != null) 1 else 0;
    io.steps = r.steps;
    io.err = ctx.err;
}

/// Host handler signature: returns 0 on success, nonzero to fault.  `refs` are the decoded operand references.
pub const HostFn = *const fn (ctx: *anyopaque, id: u32) callconv(.c) u32;

export fn mc7vm_template_implemented(id: u32) u32 {
    return @intFromBool(id < vm.max_templates and vm.table[id] != vm.unimplHandler);
}

/// Persistent per-PLC state that is not part of the z7 image: the fail-safe signature context (F_SET_DSIG & friends).
/// Create one per virtual PLC (the DLL keeps it per execution thread) and pass it to `mc7vm_run_ex`.
export fn mc7vm_state_new() ?*[0x80]u8 {
    const st = a.create([0x80]u8) catch return null;
    @memset(st, 0);
    return st;
}

export fn mc7vm_state_free(st: *[0x80]u8) void {
    a.destroy(st);
}

export fn mc7vm_state_set_dsig(st: *[0x80]u8, sig: u64) void {
    var m = mem.Memory{};
    m.f_ctx = st.*;
    vm.fSetDsig(&m, sig);
    st.* = m.f_ctx;
}

/// Like `mc7vm_run` but with persistent state `st` (may be NULL = fresh zero state).
export fn mc7vm_run_ex(m: *backend.Module, st: ?*[0x80]u8, flat: [*]u8, flat_len: usize, local: [*]u8, local_len: usize, max_steps: u64, io: *Cfg) void {
    if (flat_len < mem.z7.db_start) {
        io.fault = 1;
        return;
    }
    var memory = mem.Memory.fromZ7(flat[0..flat_len], local[0..local_len]);
    if (st) |p| memory.f_ctx = p.*;
    var ctx = vm.Ctx{ .mem = &memory, .rlo = io.rlo != 0 };
    const r = m.run(&ctx, max_steps);
    if (st) |p| p.* = memory.f_ctx;
    io.rlo = @intFromBool(r.rlo);
    io.fault = if (r.fault != null) 1 else 0;
    io.steps = r.steps;
    io.err = ctx.err;
}

// ---- program executor (organization block + calls, DB/DI registers, BR/OV/OS jumps) -----------------------------
pub const ProgOut = extern struct { steps: u64, nodes: u32, calls: u32 };

export fn mc7vm_prog_load(kind: u32, json: [*]const u8, len: usize) ?*prog.Program {
    const k: backend.Kind = switch (kind) {
        0 => .threaded,
        1 => .predecoded,
        else => .x64,
    };
    const p = a.create(prog.Program) catch return null;
    p.* = prog.Program.load(a, k, json[0..len]) catch {
        a.destroy(p);
        return null;
    };
    return p;
}

export fn mc7vm_prog_free(p: *prog.Program) void {
    p.deinit();
    a.destroy(p);
}

export fn mc7vm_prog_cycle_us(p: *prog.Program) u32 {
    return p.cycle_us;
}

/// One scan over the z7 flat image (>= 327680 bytes + the DBs the program uses). Returns 0 on success.
export fn mc7vm_prog_scan(p: *prog.Program, flat: [*]u8, flat_len: usize, out: *ProgOut) u32 {
    const st = p.scan(flat[0..flat_len]) catch |e| return switch (e) {
        error.VmFault => 2,
        error.BadAddr => 3,
        error.CallDepth => 4,
        else => 1,
    };
    out.* = .{ .steps = st.steps, .nodes = st.nodes, .calls = st.calls };
    return 0;
}
