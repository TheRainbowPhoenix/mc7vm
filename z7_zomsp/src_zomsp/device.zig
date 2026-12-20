//! Device model: the CPU's object tree (identity, hardware objects, program objects, ...) that a PLC answers Explore,
//! GetVariable, GetMultiVariables and GetLink from, and that TIA writes and downloads into (CreateObject / DeleteObject with fixed
//! RIDs). Loaded from a compiled `ZDEV` image (tools/zdevice.py); every object keeps its wire-encoded fields (attributes 0xa3,
//! relations 0xa4, raw sections 0xab/0xac) so values come back byte for byte. Live attributes stay with host providers, which
//! wire.zig asks first. Changes are reported through a hook so the host can persist them and load downloaded program objects.
//!
//! ZDEV v1: "ZDEV" | u32 version (1) | u32 count | count x (u32 rid, parent, class, flags, aid, index, u32 fields_len, fields)
//!          | u32 nbases | nbases x (u32 class, u32 base)            (all little-endian, parents before children)
const std = @import("std");

pub const Obj = struct { rid: u32, parent: u32, class: u32, flags: u32, aid: u32, index: u32, fields: []u8 };
pub const ChangeFn = *const fn (user: ?*anyopaque, kind: u8, rid: u32, parent: u32, class: u32, aid: u32, data: [*]const u8, len: usize) callconv(.c) void;
pub const change_set: u8 = 1;
pub const change_create: u8 = 2;
pub const change_delete: u8 = 3;
pub const max_objects = 16384;
pub const max_fields = 4 << 20;

pub const Device = struct {
    allocator: std.mem.Allocator,
    mutex: std.Thread.Mutex = .{},
    objects: std.ArrayListUnmanaged(Obj) = .empty,
    bases: std.AutoHashMapUnmanaged(u32, u32) = .empty,
    hook: ?ChangeFn = null,
    hook_user: ?*anyopaque = null,

    pub fn create(allocator: std.mem.Allocator) !*Device {
        const d = try allocator.create(Device);
        d.* = .{ .allocator = allocator };
        return d;
    }
    pub fn destroy(self: *Device) void {
        self.clear();
        self.objects.deinit(self.allocator);
        self.bases.deinit(self.allocator);
        self.allocator.destroy(self);
    }
    fn clear(self: *Device) void {
        for (self.objects.items) |o| self.allocator.free(o.fields);
        self.objects.clearRetainingCapacity();
        self.bases.clearRetainingCapacity();
    }

    pub fn load(self: *Device, image: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        self.clear();
        if (image.len < 12 or !std.mem.eql(u8, image[0..4], "ZDEV") or le(image[4..8]) != 1) return error.InvalidDevice;
        const count = le(image[8..12]);
        if (count > max_objects) return error.ObjectLimit;
        var p: usize = 12;
        for (0..count) |_| {
            if (p + 28 > image.len) return error.InvalidDevice;
            const n = le(image[p + 24 ..][0..4]);
            if (n > max_fields or p + 28 + n > image.len) return error.InvalidDevice;
            const fields = image[p + 28 ..][0..n];
            try checkFields(fields);
            const parent = le(image[p + 4 ..][0..4]);
            const rid = le(image[p..][0..4]);
            if (rid == 0 or self.findLocked(rid) != null) return error.InvalidDevice;
            try self.objects.append(self.allocator, .{ .rid = rid, .parent = parent, .class = le(image[p + 8 ..][0..4]), .flags = le(image[p + 12 ..][0..4]), .aid = le(image[p + 16 ..][0..4]), .index = le(image[p + 20 ..][0..4]), .fields = try self.allocator.dupe(u8, fields) });
            p += 28 + n;
        }
        if (p + 4 <= image.len) {
            const nb = le(image[p..][0..4]);
            p += 4;
            for (0..nb) |_| {
                if (p + 8 > image.len) return error.InvalidDevice;
                try self.bases.put(self.allocator, le(image[p..][0..4]), le(image[p + 4 ..][0..4]));
                p += 8;
            }
        }
    }

    /// serialize the current tree (same format as load); caller frees
    pub fn exportImage(self: *Device, allocator: std.mem.Allocator) ![]u8 {
        self.mutex.lock();
        defer self.mutex.unlock();
        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "ZDEV");
        try putLe(&out, allocator, 1);
        try putLe(&out, allocator, @intCast(self.objects.items.len));
        for (self.objects.items) |o| {
            for ([_]u32{ o.rid, o.parent, o.class, o.flags, o.aid, o.index, @intCast(o.fields.len) }) |v| try putLe(&out, allocator, v);
            try out.appendSlice(allocator, o.fields);
        }
        try putLe(&out, allocator, @intCast(self.bases.count()));
        var it = self.bases.iterator();
        while (it.next()) |e| {
            try putLe(&out, allocator, e.key_ptr.*);
            try putLe(&out, allocator, e.value_ptr.*);
        }
        return out.toOwnedSlice(allocator);
    }

    pub fn findLocked(self: *const Device, rid: u32) ?usize {
        for (self.objects.items, 0..) |o, i| if (o.rid == rid) return i;
        return null;
    }
    pub fn has(self: *Device, rid: u32) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.findLocked(rid) != null;
    }
    pub fn classOf(self: *Device, rid: u32) ?u32 {
        self.mutex.lock();
        defer self.mutex.unlock();
        const i = self.findLocked(rid) orelse return null;
        return self.objects.items[i].class;
    }
    /// class or one of its bases equals `wanted`
    pub fn instanceOf(self: *const Device, class: u32, wanted: u32) bool {
        var c = class;
        for (0..16) |_| {
            if (c == wanted) return true;
            c = self.bases.get(c) orelse return false;
        }
        return false;
    }

    /// copy attribute `aid` of `rid` (encoded PValue) into out; null when the object or attribute is not in the model
    pub fn read(self: *Device, rid: u32, aid: u32, out: []u8) ?ReadResult {
        self.mutex.lock();
        defer self.mutex.unlock();
        const i = self.findLocked(rid) orelse return .{ .status = .object_missing, .len = 0 };
        const v = attributeIn(self.objects.items[i].fields, aid) orelse return .{ .status = .attribute_missing, .len = 0 };
        if (v.len > out.len) return .{ .status = .too_large, .len = v.len };
        @memcpy(out[0..v.len], v);
        return .{ .status = .ok, .len = v.len };
    }

    /// relation targets of `rid` under `aid`
    pub fn links(self: *Device, rid: u32, aid: u32, out: []u32) ?usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        const i = self.findLocked(rid) orelse return null;
        var n: usize = 0;
        var it = FieldIterator{ .data = self.objects.items[i].fields };
        while (it.next() catch null) |f| if (f.tag == 0xa4 and f.aid == aid) {
            if (n < out.len) out[n] = f.target;
            n += 1;
        };
        return n;
    }

    /// replace (or add) attribute `aid` of `rid` with `raw` (an encoded PValue)
    pub fn set(self: *Device, rid: u32, aid: u32, raw: []const u8) !void {
        var class: u32 = 0;
        var parent: u32 = 0;
        {
            self.mutex.lock();
            defer self.mutex.unlock();
            const i = self.findLocked(rid) orelse return error.ObjectNotFound;
            var pos: usize = 0;
            _ = try skipValue(raw, &pos, 0);
            if (pos != raw.len) return error.InvalidValue;
            const o = &self.objects.items[i];
            var out: std.ArrayListUnmanaged(u8) = .empty;
            errdefer out.deinit(self.allocator);
            var replaced = false;
            var it = FieldIterator{ .data = o.fields };
            while (try it.next()) |f| {
                if ((f.tag == 0xa3 or f.tag == 0xa9) and f.aid == aid and !replaced) {
                    try out.append(self.allocator, f.tag);
                    try appendVlq(&out, self.allocator, aid);
                    try out.appendSlice(self.allocator, raw);
                    replaced = true;
                } else try out.appendSlice(self.allocator, f.bytes);
            }
            if (!replaced) {
                try out.append(self.allocator, 0xa3);
                try appendVlq(&out, self.allocator, aid);
                try out.appendSlice(self.allocator, raw);
            }
            self.allocator.free(o.fields);
            o.fields = try out.toOwnedSlice(self.allocator);
            class = o.class;
            parent = o.parent;
        }
        self.notify(change_set, rid, parent, class, aid, raw);
    }

    /// insert a wire PObject (0xa1 ... 0xa2, children included) below `parent`; an existing object with the same RID is replaced
    /// together with its subtree. Returns the RID of the top object.
    pub fn insert(self: *Device, parent: u32, pobject: []const u8) !Inserted {
        var staged: std.ArrayListUnmanaged(Obj) = .empty;
        defer {
            for (staged.items) |o| self.allocator.free(o.fields);
            staged.deinit(self.allocator);
        }
        var pos: usize = 0;
        try parseObject(self.allocator, pobject, &pos, parent, &staged, 0);
        if (pos != pobject.len or staged.items.len == 0) return error.InvalidObject;
        const top = staged.items[0];
        {
            self.mutex.lock();
            defer self.mutex.unlock();
            if (self.objects.items.len + staged.items.len > max_objects) return error.ObjectLimit;
            // System objects (rid < 0x10000: CPU, hardware configuration, runtime units) downloaded again keep their runtime
            // attributes the download does not carry (e.g. 3753 on 0xfe7d, 8133 on 0x22) and their children the download does
            // not name: the firmware owns those [P: PLCSIM answers them after a TIA hardware download]. Program objects are
            // replaced with their subtree.
            const placed = try self.allocator.alloc(bool, staged.items.len);
            defer self.allocator.free(placed);
            @memset(placed, false);
            for (staged.items, 0..) |*o, n| {
                if (o.rid < 0x10000) if (self.findLocked(o.rid)) |i| {
                    const old = self.objects.items[i];
                    // old attribute order (PLCSIM keeps it [P]), new values; then the download's new attributes and its links
                    var merged: std.ArrayListUnmanaged(u8) = .empty;
                    errdefer merged.deinit(self.allocator);
                    var it = FieldIterator{ .data = old.fields };
                    while (try it.next()) |f| {
                        if (f.tag != 0xa3 and f.tag != 0xa9) continue;
                        var mine = FieldIterator{ .data = o.fields };
                        var replacement: ?[]const u8 = null;
                        while (try mine.next()) |g| if ((g.tag == 0xa3 or g.tag == 0xa9) and g.aid == f.aid) {
                            replacement = g.bytes;
                            break;
                        };
                        try merged.appendSlice(self.allocator, replacement orelse f.bytes);
                    }
                    var mine = FieldIterator{ .data = o.fields };
                    while (try mine.next()) |g| {
                        var known = false;
                        if (g.tag == 0xa3 or g.tag == 0xa9) {
                            var again = FieldIterator{ .data = old.fields };
                            while (try again.next()) |f| if ((f.tag == 0xa3 or f.tag == 0xa9) and f.aid == g.aid) {
                                known = true;
                                break;
                            };
                        }
                        if (!known) try merged.appendSlice(self.allocator, g.bytes);
                    }
                    self.allocator.free(o.fields);
                    o.fields = try merged.toOwnedSlice(self.allocator);
                    self.allocator.free(old.fields);
                    self.objects.items[i] = o.*;
                    placed[n] = true;
                    continue;
                };
                self.removeSubtreeLocked(o.rid);
            }
            for (staged.items, 0..) |o, n| if (!placed[n]) try self.objects.append(self.allocator, o);
            staged.clearRetainingCapacity(); // ownership moved
        }
        self.notify(change_create, top.rid, parent, top.class, 0, pobject);
        return .{ .rid = top.rid, .class = top.class };
    }

    pub fn delete(self: *Device, rid: u32) bool {
        var class: u32 = 0;
        var parent: u32 = 0;
        {
            self.mutex.lock();
            defer self.mutex.unlock();
            const i = self.findLocked(rid) orelse return false;
            class = self.objects.items[i].class;
            parent = self.objects.items[i].parent;
            self.removeSubtreeLocked(rid);
        }
        self.notify(change_delete, rid, parent, class, 0, &.{});
        return true;
    }

    fn removeSubtreeLocked(self: *Device, rid: u32) void {
        const i = self.findLocked(rid) orelse return;
        var k: usize = 0;
        while (k < self.objects.items.len) {
            if (self.objects.items[k].parent == rid and self.objects.items[k].rid != rid) {
                self.removeSubtreeLocked(self.objects.items[k].rid);
                k = 0;
                continue;
            }
            k += 1;
        }
        const j = self.findLocked(rid) orelse return;
        _ = i;
        self.allocator.free(self.objects.items[j].fields);
        _ = self.objects.orderedRemove(j);
    }

    fn notify(self: *Device, kind: u8, rid: u32, parent: u32, class: u32, aid: u32, data: []const u8) void {
        if (self.hook) |h| h(self.hook_user, kind, rid, parent, class, aid, data.ptr, data.len);
    }
};

pub const ReadStatus = enum { ok, object_missing, attribute_missing, too_large };
pub const ReadResult = struct { status: ReadStatus, len: usize };
pub const Inserted = struct { rid: u32, class: u32 };

fn le(b: []const u8) u32 {
    return std.mem.readInt(u32, b[0..4], .little);
}
fn putLe(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, v: u32) !void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .little);
    try out.appendSlice(allocator, &b);
}
fn appendVlq(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator, value: u64) !void {
    var tmp: [10]u8 = undefined;
    var n: usize = 0;
    var v = value;
    tmp[0] = @intCast(v & 0x7f);
    n = 1;
    v >>= 7;
    while (v != 0) : (v >>= 7) {
        tmp[n] = @intCast(0x80 | (v & 0x7f));
        n += 1;
    }
    var k = n;
    while (k > 0) {
        k -= 1;
        try out.append(allocator, tmp[k]);
    }
}

pub fn vlq(data: []const u8, pos: *usize) !u64 {
    var v: u64 = 0;
    for (0..9) |k| {
        if (pos.* >= data.len) return error.Truncated;
        const x = data[pos.*];
        pos.* += 1;
        if (k == 8) return (v << 8) | x;
        v = (v << 7) | (x & 0x7f);
        if (x & 0x80 == 0) return v;
    }
    return v;
}
fn take(data: []const u8, pos: *usize, n: usize) ![]const u8 {
    if (n > data.len or pos.* > data.len - n) return error.Truncated;
    const s = data[pos.*..][0..n];
    pos.* += n;
    return s;
}
fn skipSigned(data: []const u8, pos: *usize, bits: u8) !void {
    const maximum: usize = if (bits == 32) 5 else 9;
    var count: usize = 1;
    var o = (try take(data, pos, 1))[0];
    while (o & 0x80 != 0) {
        if (count == maximum) return error.Overflow;
        o = (try take(data, pos, 1))[0];
        count += 1;
        if (bits == 64 and count == 9) break;
    }
}
fn skipScalar(data: []const u8, pos: *usize, kind: u8) !void {
    switch (kind) {
        0 => {},
        1, 2, 6, 0x0a => _ = try take(data, pos, 1),
        3, 7, 0x0b => _ = try take(data, pos, 2),
        4, 5, 0x13 => _ = try vlq(data, pos),
        8 => try skipSigned(data, pos, 32),
        9, 0x11 => try skipSigned(data, pos, 64),
        0x0c, 0x0e, 0x12 => _ = try take(data, pos, 4),
        0x0d, 0x0f, 0x10 => _ = try take(data, pos, 8),
        else => return error.UnsupportedValue,
    }
}
fn skipElement(data: []const u8, pos: *usize, kind: u8, depth: usize) !void {
    switch (kind) {
        0x14 => {
            _ = try vlq(data, pos);
            _ = try take(data, pos, @intCast(try vlq(data, pos)));
        },
        0x15 => _ = try take(data, pos, @intCast(try vlq(data, pos))),
        0x16, 0x17 => _ = try skipValue(data, pos, depth + 1),
        else => try skipScalar(data, pos, kind),
    }
}
/// skip one encoded PValue (all forms seen from PLCSIM: arrays, sparse arrays, structs, packed structs, blob containers)
pub fn skipValue(data: []const u8, pos: *usize, depth: usize) anyerror!u8 {
    if (depth > 16) return error.DepthLimit;
    const flags = (try take(data, pos, 1))[0];
    const kind = (try take(data, pos, 1))[0];
    if (flags == 0x40) {
        while (true) {
            const index = try vlq(data, pos);
            if (index == 0) break;
            try skipElement(data, pos, kind, depth);
        }
        return kind;
    }
    if (flags == 0x10 or flags == 0x20) {
        const n = try vlq(data, pos);
        if (n > (1 << 24)) return error.ValueLimit;
        for (0..@intCast(n)) |_| try skipElement(data, pos, kind, depth);
        return kind;
    }
    if (flags != 0) return error.UnsupportedValue;
    switch (kind) {
        0x14 => {
            const k = try vlq(data, pos);
            if (k > 1) {
                _ = try take(data, pos, 9);
                while (try vlq(data, pos) != 0) _ = try skipValue(data, pos, depth + 1);
            } else _ = try take(data, pos, @intCast(try vlq(data, pos)));
        },
        0x15 => _ = try take(data, pos, @intCast(try vlq(data, pos))),
        0x16 => _ = try skipValue(data, pos, depth + 1),
        0x17 => {
            const sid = std.mem.readInt(u32, (try take(data, pos, 4))[0..4], .big);
            if ((sid > 0x90000000 and sid < 0x9fffffff) or (sid > 0x02000000 and sid < 0x02ffffff)) {
                _ = try take(data, pos, 8);
                const tf = try vlq(data, pos);
                var length = try vlq(data, pos);
                if (tf & 0x400 != 0) length = try vlq(data, pos);
                _ = try take(data, pos, @intCast(length));
            } else while (try vlq(data, pos) != 0) _ = try skipValue(data, pos, depth + 1);
        },
        else => try skipScalar(data, pos, kind),
    }
    return kind;
}

pub const Field = struct { tag: u8, aid: u32 = 0, value: []const u8 = &.{}, target: u32 = 0, bytes: []const u8 };
pub const FieldIterator = struct {
    data: []const u8,
    pos: usize = 0,
    pub fn next(self: *FieldIterator) !?Field {
        if (self.pos >= self.data.len) return null;
        const start = self.pos;
        const tag = self.data[self.pos];
        self.pos += 1;
        switch (tag) {
            0xa3, 0xa9 => { // 0xa9: attribute that a full Explore does not list (only read / explored by AID)
                const aid = try vlq(self.data, &self.pos);
                const vs = self.pos;
                _ = try skipValue(self.data, &self.pos, 0);
                return .{ .tag = tag, .aid = @intCast(aid & 0xffffffff), .value = self.data[vs..self.pos], .bytes = self.data[start..self.pos] };
            },
            0xa4 => {
                const aid = try vlq(self.data, &self.pos);
                const t = std.mem.readInt(u32, (try take(self.data, &self.pos, 4))[0..4], .big);
                return .{ .tag = tag, .aid = @intCast(aid & 0xffffffff), .target = t, .bytes = self.data[start..self.pos] };
            },
            0xab, 0xac => {
                while (true) {
                    const n = std.mem.readInt(u16, (try take(self.data, &self.pos, 2))[0..2], .big);
                    if (n == 0) break;
                    _ = try take(self.data, &self.pos, n);
                }
                return .{ .tag = tag, .bytes = self.data[start..self.pos] };
            },
            else => return error.UnsupportedObjectField,
        }
    }
};
fn checkFields(fields: []const u8) !void {
    var it = FieldIterator{ .data = fields };
    while (try it.next()) |_| {}
}
pub fn attributeIn(fields: []const u8, aid: u32) ?[]const u8 {
    var it = FieldIterator{ .data = fields };
    while (it.next() catch return null) |f| if ((f.tag == 0xa3 or f.tag == 0xa9) and f.aid == aid) return f.value;
    return null;
}

/// walk one wire PObject (children included) without storing it; error.Truncated when the data ends inside it
pub fn skipObject(data: []const u8, pos: *usize, depth: usize) anyerror!void {
    if (depth > 16) return error.DepthLimit;
    if ((try take(data, pos, 1))[0] != 0xa1) return error.InvalidObject;
    _ = try take(data, pos, 4);
    _ = try vlq(data, pos);
    _ = try vlq(data, pos);
    if (try vlq(data, pos) != 0) _ = try vlq(data, pos);
    while (true) {
        if (pos.* >= data.len) return error.Truncated;
        if (data[pos.*] == 0xa2) {
            pos.* += 1;
            return;
        }
        if (data[pos.*] == 0xa1) {
            try skipObject(data, pos, depth + 1);
            continue;
        }
        var it = FieldIterator{ .data = data, .pos = pos.* };
        _ = (try it.next()) orelse return error.Truncated;
        pos.* = it.pos;
    }
}
/// true unless the PObjects starting at the first 0xa1 after `from` run past the end of `data`
/// objects complete and followed by the request trailer (u32 0)
pub fn requestComplete(data: []const u8, from: usize) bool {
    var pos = std.mem.indexOfScalarPos(u8, data, from, 0xa1) orelse return true;
    while (pos < data.len and data[pos] == 0xa1) {
        skipObject(data, &pos, 0) catch |err| return err != error.Truncated;
    }
    return data.len - pos >= 4;
}

pub fn objectsComplete(data: []const u8, from: usize) bool {
    var pos = std.mem.indexOfScalarPos(u8, data, from, 0xa1) orelse return true;
    while (pos < data.len and data[pos] == 0xa1) {
        skipObject(data, &pos, 0) catch |err| return err != error.Truncated;
    }
    return true;
}

/// wire PObject -> staged objects (parent first); fields keep their original encodings
fn parseObject(allocator: std.mem.Allocator, data: []const u8, pos: *usize, parent: u32, out: *std.ArrayListUnmanaged(Obj), depth: usize) !void {
    if (depth > 16) return error.DepthLimit;
    if ((try take(data, pos, 1))[0] != 0xa1) return error.InvalidObject;
    const rid = std.mem.readInt(u32, (try take(data, pos, 4))[0..4], .big);
    const class = try vlq(data, pos);
    const flags = try vlq(data, pos);
    const aid = try vlq(data, pos);
    const index = if (aid != 0) try vlq(data, pos) else 0;
    if (rid == 0) return error.InvalidObject;
    var fields: std.ArrayListUnmanaged(u8) = .empty;
    errdefer fields.deinit(allocator);
    const slot = out.items.len;
    try out.append(allocator, .{ .rid = rid, .parent = parent, .class = @intCast(class & 0xffffffff), .flags = @intCast(flags & 0xffffffff), .aid = @intCast(aid & 0xffffffff), .index = @intCast(index & 0xffffffff), .fields = &.{} });
    while (true) {
        if (pos.* >= data.len) return error.Truncated;
        const tag = data[pos.*];
        if (tag == 0xa2) {
            pos.* += 1;
            break;
        }
        if (tag == 0xa1) {
            try parseObject(allocator, data, pos, rid, out, depth + 1);
            continue;
        }
        var it = FieldIterator{ .data = data, .pos = pos.* };
        const f = (try it.next()) orelse return error.Truncated;
        try fields.appendSlice(allocator, f.bytes);
        pos.* = it.pos;
    }
    out.items[slot].fields = try fields.toOwnedSlice(allocator);
}

test "device load, read, set, insert, delete, export" {
    const a = std.testing.allocator;
    const d = try Device.create(a);
    defer d.destroy();
    // ASRoot (1) with name, and a child program object (3) with a relation
    const root_fields = [_]u8{ 0xa3, 0x81, 0x69, 0x00, 0x15, 0x02, 'A', 'S' };
    const prog_fields = [_]u8{ 0xa3, 0x81, 0x69, 0x00, 0x15, 0x01, 'P', 0xa4, 0x91, 0x16, 0, 0, 0, 1 };
    var img: std.ArrayListUnmanaged(u8) = .empty;
    defer img.deinit(a);
    try img.appendSlice(a, "ZDEV");
    for ([_]u32{ 1, 2, 1, 201, 2478, 0x30, 0, 0, root_fields.len }) |v| try putLe(&img, a, v);
    try img.appendSlice(a, &root_fields);
    for ([_]u32{ 3, 1, 2520, 0x30, 0, 0, prog_fields.len }) |v| try putLe(&img, a, v);
    try img.appendSlice(a, &prog_fields);
    try putLe(&img, a, 0);
    try d.load(img.items);
    var buf: [64]u8 = undefined;
    const r = d.read(1, 233, &buf).?;
    try std.testing.expectEqual(ReadStatus.ok, r.status);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0x15, 2, 'A', 'S' }, buf[0..r.len]);
    var targets: [4]u32 = undefined;
    try std.testing.expectEqual(@as(usize, 1), d.links(3, 2198, &targets).?);
    try d.set(3, 233, &.{ 0, 0x15, 1, 'Q' });
    try std.testing.expectEqualSlices(u8, &.{ 0, 0x15, 1, 'Q' }, buf[0..d.read(3, 233, &buf).?.len]);
    // download a DB below the program: a1 rid class flags aid | a3 233 'D' | a2
    const db = [_]u8{ 0xa1, 0x8a, 0x0e, 0, 1, 0x94, 0x0e, 0x20, 0x00, 0xa3, 0x81, 0x69, 0, 0x15, 1, 'D', 0xa2 };
    const ins = try d.insert(3, &db);
    try std.testing.expectEqual(@as(u32, 0x8a0e0001), ins.rid);
    try std.testing.expectEqual(@as(u32, 2574), ins.class);
    try std.testing.expect(d.has(0x8a0e0001));
    const exported = try d.exportImage(a);
    defer a.free(exported);
    const d2 = try Device.create(a);
    defer d2.destroy();
    try d2.load(exported);
    try std.testing.expect(d2.has(0x8a0e0001));
    try std.testing.expect(d.delete(3));
    try std.testing.expect(!d.has(0x8a0e0001));
    try std.testing.expect(d.has(1));
}
