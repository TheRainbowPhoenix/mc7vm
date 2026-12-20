const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const use_libc = false; // the VM needs no libc: transcendentals are computed in src/xmath.zig
    const mod = b.addModule("mc7vm", .{ .root_source_file = b.path("src/root.zig"), .target = target, .optimize = optimize, .link_libc = use_libc });

    if (target.result.os.tag == .windows) mod.linkSystemLibrary("kernel32", .{});

    // runner CLI
    const exe = b.addExecutable(.{
        .name = "mc7run",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = use_libc,
            .imports = &.{.{ .name = "mc7vm", .module = mod }},
        }),
    });
    b.installArtifact(exe);
    const run_cmd = b.addRunArtifact(exe);
    b.step("run", "Run the mc7run CLI").dependOn(&run_cmd.step);

    // standalone cyclic PLC runtime
    const plc = b.addExecutable(.{
        .name = "mc7plc",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/plc_main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "mc7vm", .module = mod }},
        }),
    });
    b.installArtifact(plc);

    // vPLC CPU: flash (PLCSIM store layout) -> block table -> compile -> cycles on the z7 shm
    const cpu = b.addExecutable(.{
        .name = "mc7cpu",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/cpu_main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "mc7vm", .module = mod }},
        }),
    });
    b.installArtifact(cpu);

    // C ABI library (libmc7vm.so / .a) for hosts written in C/C++/Python (ctypes) -- z7-style proxy surface
    const lib = b.addLibrary(.{
        .name = "mc7vm",
        .linkage = .dynamic,
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/capi.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        }),
    });
    if (target.result.os.tag == .windows) lib.root_module.linkSystemLibrary("kernel32", .{});
    b.installArtifact(lib);

    const tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("tests/all.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = use_libc,
        .imports = &.{.{ .name = "mc7vm", .module = mod }},
    }) });
    const run = b.addRunArtifact(tests);
    b.step("test", "Run all tests").dependOn(&run.step);
}
