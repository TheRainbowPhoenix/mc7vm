//! vPLC load memory ("flash") and retentive memory, in the PLCSIM persisted-store layout (docs/PLCSIM_STORE_FORMAT.md):
//!
//!   <root>/SIMATIC.S7S/OMSSTORE/VersionInfo                 store version + MLFB (PLCSIM bytes, MLFB configurable)
//!   <root>/SIMATIC.S7S/OMSSTORE/<CLASS8>/0/<RID8>           one object per file, exact OMS bytes as downloaded
//!   <root>/SIMATIC.S7S/OMSSTORE/CONSISTENCY_0               written last by every commit (vPLC: "u32 BE object count")
//!   <root>/RData/retain.o                                   u32 head, records [type][ver][u16 LE len][data][0xFF pad]; record 2 = retain area
//!
//! PLCSIM names object files by a running number; the vPLC uses the object's RID so a re-download replaces the same file.
//! Commit = the firmware's passive-tree step: every object is written as `<RID8>.new` first and only then renamed into place; a boot
//! ignores `.new` leftovers of an interrupted download.  `tools/omsstore.py` reads a vPLC flash like a PLCSIM one.
const std = @import("std");
const oms = @import("oms.zig");
const cpu_mod = @import("cpu.zig");
const Io = std.Io;

pub const retain_head: u32 = 0x9163dc34; // first u32 of both PLCSIM retain.o samples [P] (meaning unknown)
pub const retain_record: u8 = 0x02;
pub const default_retain_area: usize = 10240; // S7-1211C retentive memory [P]

pub const Flash = struct {
    a: std.mem.Allocator,
    io: Io,
    root: []const u8,
    mlfb: []const u8 = "1;6ES7 211-1AE40-0XB0;V4.0",
    retain_area: usize = default_retain_area,

    fn path(f: *const Flash, comptime fmt: []const u8, args: anytype) ![]u8 {
        return std.fmt.allocPrint(f.a, "{s}/" ++ fmt, .{f.root} ++ args);
    }

    pub fn format(f: *const Flash) !void {
        const cwd = Io.Dir.cwd();
        const d = try f.path("SIMATIC.S7S/OMSSTORE", .{});
        defer f.a.free(d);
        try cwd.createDirPath(f.io, d);
        const r = try f.path("RData", .{});
        defer f.a.free(r);
        try cwd.createDirPath(f.io, r);
        var v: std.ArrayList(u8) = .empty;
        defer v.deinit(f.a);
        try v.appendSlice(f.a, &.{ 0, 0, 1, 0x80, 0, 0x80, 0x20, 0x80, 0x10, 0, 0, 3, 0, 0, 0, @intCast(f.mlfb.len) });
        try v.appendSlice(f.a, f.mlfb);
        try v.append(f.a, 0);
        const vp = try f.path("SIMATIC.S7S/OMSSTORE/VersionInfo", .{});
        defer f.a.free(vp);
        try cwd.writeFile(f.io, .{ .sub_path = vp, .data = v.items });
    }

    /// remove every stored object (before a download that replaces the whole program); the retentive image stays
    pub fn erase(f: *const Flash) !void {
        const d = try f.path("SIMATIC.S7S/OMSSTORE", .{});
        defer f.a.free(d);
        try Io.Dir.cwd().deleteTree(f.io, d);
        try f.format();
    }

    /// Persist one download (concatenated OMS objects).  Returns the number of objects written.
    pub fn commit(f: *const Flash, payload: []const u8) !usize {
        const cwd = Io.Dir.cwd();
        const objs = try oms.decodeAll(f.a, payload);
        defer oms.freeAll(f.a, objs);
        for (objs) |o| {
            const dir = try f.path("SIMATIC.S7S/OMSSTORE/{X:0>8}/0", .{o.class()});
            defer f.a.free(dir);
            try cwd.createDirPath(f.io, dir);
            const tmp = try f.path("SIMATIC.S7S/OMSSTORE/{X:0>8}/0/{X:0>8}.new", .{ o.class(), o.rid });
            defer f.a.free(tmp);
            try cwd.writeFile(f.io, .{ .sub_path = tmp, .data = o.raw });
        }
        for (objs) |o| { // passive -> active: only now replace the live files
            const tmp = try f.path("SIMATIC.S7S/OMSSTORE/{X:0>8}/0/{X:0>8}.new", .{ o.class(), o.rid });
            defer f.a.free(tmp);
            const fin = tmp[0 .. tmp.len - 4];
            Io.Dir.rename(cwd, tmp, cwd, fin, f.io) catch |e| switch (e) {
                error.FileNotFound => {}, // same RID twice in one download: the later object already took the file
                else => return e,
            };
        }
        var cnt: [4]u8 = undefined;
        std.mem.writeInt(u32, &cnt, @intCast(objs.len), .big);
        const cp = try f.path("SIMATIC.S7S/OMSSTORE/CONSISTENCY_0", .{});
        defer f.a.free(cp);
        try cwd.writeFile(f.io, .{ .sub_path = cp, .data = &cnt });
        return objs.len;
    }

    /// Boot: install every stored object into the CPU (block table + DB objects + type descriptions).  Works on a PLCSIM `fatInt` too.
    pub fn load(f: *const Flash, cpu: *cpu_mod.Cpu) !usize {
        const cwd = Io.Dir.cwd();
        const sp = try f.path("SIMATIC.S7S/OMSSTORE", .{});
        defer f.a.free(sp);
        var dir = cwd.openDir(f.io, sp, .{ .iterate = true }) catch return 0;
        defer dir.close(f.io);
        var w = try dir.walk(f.a);
        defer w.deinit();
        var n: usize = 0;
        while (try w.next(f.io)) |e| {
            if (e.kind != .file) continue;
            if (std.mem.endsWith(u8, e.path, ".new")) continue; // interrupted download
            if (std.mem.indexOf(u8, e.path, "/0/") == null and std.mem.indexOf(u8, e.path, "\\0\\") == null) continue; // core objects only (1/ = design-time companions)
            const bytes = try e.dir.readFileAlloc(f.io, e.basename, f.a, .limited(16 << 20));
            defer f.a.free(bytes);
            cpu.install(bytes) catch continue; // a file the codec does not understand (HW objects) is skipped, like the vPLC ignores it
            n += 1;
        }
        return n;
    }

    /// Power-off image of the retentive area.  An existing retain.o (e.g. PLCSIM's, 10 records) is rewritten record by record:
    /// every record keeps its type, version, bytes and order, only record 2's payload is replaced - records the vPLC does not model
    /// (diagnostic buffer, the 80-byte 0x0a block, counters ...) survive a vPLC power cycle.
    pub fn writeRetain(f: *const Flash, cpu: *cpu_mod.Cpu) !void {
        const area = try f.a.alloc(u8, f.retain_area + 8);
        defer f.a.free(area);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(f.a);
        const p = try f.path("RData/retain.o", .{});
        defer f.a.free(p);
        const old = Io.Dir.cwd().readFileAlloc(f.io, p, f.a, .limited(1 << 20)) catch null;
        defer if (old) |o| f.a.free(o);
        // keep PLCSIM's record-2 layout (and its block-list CRC) when the file came from PLCSIM and the same DBs are installed
        const old_rec2 = if (old) |d| recordPayload(d, retain_record) else null;
        if (old_rec2 != null and cpu.isPlcsimRetain(old_rec2.?)) {
            _ = cpu.retainImagePlcsim(area, old_rec2.?[0..4].*);
        } else if (!cpu.hasRetentive()) { // nothing retentive: PLCSIM's empty form, fully determined by the DLL code
            var e: [4]u8 = undefined;
            std.mem.writeInt(u32, &e, cpu_mod.Cpu.plcsim_empty_crc, .little);
            _ = cpu.retainImagePlcsim(area, e);
        } else _ = cpu.retainImage(area);
        var placed = false;
        if (old) |d| if (d.len >= 8) {
            try out.appendSlice(f.a, d[0..4]);
            var o: usize = 4;
            while (o + 4 <= d.len) {
                const l = std.mem.readInt(u16, d[o + 2 ..][0..2], .little);
                if (o + 4 + l > d.len) break;
                const next = @min(d.len, o + 4 + ((@as(usize, l) + 3) & ~@as(usize, 3)));
                if (d[o] == retain_record and !placed) {
                    var rh: [4]u8 = .{ retain_record, d[o + 1], 0, 0 };
                    std.mem.writeInt(u16, rh[2..4], @intCast(area.len), .little);
                    try out.appendSlice(f.a, &rh);
                    try out.appendSlice(f.a, area);
                    while (out.items.len % 4 != 0) try out.append(f.a, 0xff);
                    placed = true;
                } else try out.appendSlice(f.a, d[o..next]);
                o = next;
            }
            if (o < d.len) try out.appendSlice(f.a, d[o..]);
        };
        if (!placed) {
            out.clearRetainingCapacity();
            var h: [4]u8 = undefined;
            std.mem.writeInt(u32, &h, retain_head, .big);
            try out.appendSlice(f.a, &h);
            var rh: [4]u8 = .{ retain_record, 2, 0, 0 };
            std.mem.writeInt(u16, rh[2..4], @intCast(area.len), .little);
            try out.appendSlice(f.a, &rh);
            try out.appendSlice(f.a, area);
            while (out.items.len % 4 != 0) try out.append(f.a, 0xff);
        }
        const tmp = try f.path("RData/retain.o.new", .{});
        defer f.a.free(tmp);
        try Io.Dir.cwd().writeFile(f.io, .{ .sub_path = tmp, .data = out.items });
        try Io.Dir.rename(Io.Dir.cwd(), tmp, Io.Dir.cwd(), p, f.io);
    }

    fn recordPayload(d: []const u8, t: u8) ?[]const u8 {
        var o: usize = 4;
        while (o + 4 <= d.len) {
            const l = std.mem.readInt(u16, d[o + 2 ..][0..2], .little);
            if (o + 4 + l > d.len) return null;
            if (d[o] == t) return d[o + 4 ..][0..l];
            o += 4 + ((@as(usize, l) + 3) & ~@as(usize, 3));
        }
        return null;
    }

    /// Retain area (record 2 payload) or empty when there is no retain.o (-> cold restart).
    pub fn readRetain(f: *const Flash) ![]u8 {
        const p = try f.path("RData/retain.o", .{});
        defer f.a.free(p);
        const d = Io.Dir.cwd().readFileAlloc(f.io, p, f.a, .limited(1 << 20)) catch return f.a.alloc(u8, 0);
        defer f.a.free(d);
        var o: usize = 4;
        while (o + 4 <= d.len) {
            const t = d[o];
            const l = std.mem.readInt(u16, d[o + 2 ..][0..2], .little);
            if (o + 4 + l > d.len) break;
            if (t == retain_record) return f.a.dupe(u8, d[o + 4 ..][0..l]);
            o += 4 + ((@as(usize, l) + 3) & ~@as(usize, 3));
        }
        return f.a.alloc(u8, 0);
    }
};
