//! OMS / S7CommPlus object + value codec, exactly the encoding found in the PLCSIM persisted store (OMSSTORE object files) and spoken by
//! zOMSp (`wire.zig`).  The vPLC's load memory ("flash") stores downloaded objects in this form, byte for byte.
//!
//!   object := a6 <u32 RID> <u8 flags> { a3 <vlq aid> <value> | a4 <vlq aid> <u32 target RID> }* [af <u8>]
//!   value  := <u8 flags> <u8 kind> payload           flags 0 scalar, 0x10/0x20 array (vlq count), 0x40 sparse ({vlq index value}* 0)
//!   kinds  := 1/2/6/0x0a u8 | 3/7/0x0b u16 BE | 4/5/0x13 vlq | 8 s32 zigzag-vlq | 9/0x11 s64 | 0x0c/0x0e/0x12 u32 BE | 0x0d/0x0f/0x10 u64 BE
//!             | 0x14 blob <vlq flags><vlq len><bytes> | 0x15 string <vlq len><bytes> | 0x17 struct <u32 id> {vlq member value}* 0
//! RID of an instance object = 0x8000_0000 | class << 16 | instance (OB Main = 0x8a32_0001: class 0xA32, instance 1).  [P] decoded from the store.
const std = @import("std");

pub const Error = error{ Truncated, Unsupported, Overflow, BadObject, OutOfMemory };

/// Attribute ids used by the vPLC (names from the DLL attribute tables, ids as stored by PLCSIM).
pub const aid = struct {
    pub const name: u32 = 0xe9;
    pub const block_number: u32 = 0x9d9;
    pub const block_language: u32 = 0x9db;
    pub const code: u32 = 0xa14; // FunctionalObject +0x40 -> compile args 1,2 (MC7+ bytes; plaintext in the vPLC)
    pub const callee_list: u32 = 0xa1a; // +0x20 -> compile arg 7 (the DLL callee table, see cpu.zig)
    pub const interface_signature: u32 = 0xa1b; // +0x60 -> compile arg 6
    pub const long_constants: u32 = 0xa1f; // +0x80 -> compile args 3,4
    pub const pip: u32 = 0x11d0; // OB process-image partition (0xffff = main image)
    pub const instance_db: u32 = 0x10c6;
    pub const value_initial: u32 = 0x9f4; // DB: OMS_TypeSafeBLOB struct 1533
    pub const work_memory_size: u32 = 0x993;
    pub const load_memory_size: u32 = 0x996;
};
/// OMS_TypeSafeBLOB (struct 1533) member ids [D] = [P]
pub const tsb = struct {
    pub const id: u32 = 1533;
    pub const description_rid: u32 = 1;
    pub const classic: u32 = 3;
    pub const retain: u32 = 4;
    pub const volatile_: u32 = 5;
    pub const mod_time: u32 = 6;
};
/// DLL block kinds (vtable +0x1F8: OB 0, DB 1, FC 2, FB 3) and their object classes.
pub const Kind = enum(u2) { ob = 0, db = 1, fc = 2, fb = 3 };
pub fn kindOfClass(class: u32) ?Kind {
    return switch (class) {
        0xa32, 0xa50, 0xa51, 0xa57 => .ob,
        0xa0e => .db,
        0xa13 => .fc,
        0xa12 => .fb,
        else => null,
    };
}
pub fn classOfRid(rid: u32) u32 {
    return if (rid & 0x8000_0000 != 0) (rid >> 16) & 0x7fff else rid;
}

pub const Reader = struct {
    d: []const u8,
    o: usize = 0,
    pub fn byte(r: *Reader) Error!u8 {
        if (r.o >= r.d.len) return error.Truncated;
        r.o += 1;
        return r.d[r.o - 1];
    }
    pub fn take(r: *Reader, n: usize) Error![]const u8 {
        if (n > r.d.len - r.o) return error.Truncated;
        r.o += n;
        return r.d[r.o - n .. r.o];
    }
    pub fn u32be(r: *Reader) Error!u32 {
        return std.mem.readInt(u32, (try r.take(4))[0..4], .big);
    }
    pub fn vlq(r: *Reader) Error!u64 {
        var v: u64 = 0;
        for (0..8) |_| {
            const b = try r.byte();
            v = (v << 7) | (b & 0x7f);
            if (b & 0x80 == 0) return v;
        }
        return (v << 8) | try r.byte();
    }
    fn signed(r: *Reader, bits: u8) Error!i64 {
        var b = try r.byte();
        var v: i128 = @as(i128, b & 0x3f) - (if (b & 0x40 != 0) @as(i128, 64) else 0);
        var count: usize = 1;
        const max: usize = if (bits == 32) 5 else 9;
        while (b & 0x80 != 0) {
            if (count == max) return error.Overflow;
            b = try r.byte();
            const w: u4 = if (bits == 64 and count == 8) 8 else 7;
            v = v * (@as(i128, 1) << w) + (b & (if (w == 8) @as(u8, 0xff) else 0x7f));
            count += 1;
            if (w == 8) break;
        }
        return @intCast(v);
    }
    fn scalar(r: *Reader, kind: u8, depth: u8) Error!void {
        switch (kind) {
            0 => {},
            1, 2, 6, 0x0a => _ = try r.byte(),
            3, 7, 0x0b => _ = try r.take(2),
            4, 5, 0x13 => _ = try r.vlq(),
            8 => _ = try r.signed(32),
            9, 0x11 => _ = try r.signed(64),
            0x0c, 0x0e, 0x12 => _ = try r.take(4),
            0x0d, 0x0f, 0x10 => _ = try r.take(8),
            0x14 => {
                _ = try r.vlq();
                _ = try r.take(@intCast(try r.vlq()));
            },
            0x15 => _ = try r.take(@intCast(try r.vlq())),
            0x16 => try r.skipValue(depth + 1),
            0x17 => {
                _ = try r.u32be();
                while (try r.vlq() != 0) try r.skipValue(depth + 1);
            },
            else => return error.Unsupported,
        }
    }
    /// Skip one value; returns nothing, `o` advances past it.
    pub fn skipValue(r: *Reader, depth: u8) Error!void {
        if (depth > 8) return error.Overflow;
        const fl = try r.byte();
        const kind = try r.byte();
        if (fl == 0x40) {
            while (try r.vlq() != 0) try r.scalar(kind, depth);
        } else if (fl != 0) {
            const n = try r.vlq();
            switch (kind) {
                1, 2, 6, 0x0a => _ = try r.take(@intCast(n)),
                3, 7, 0x0b => _ = try r.take(@intCast(n * 2)),
                else => for (0..@intCast(n)) |_| try r.scalar(kind, depth),
            }
        } else try r.scalar(kind, depth);
    }
};

/// A decoded value (view into the source bytes).
pub const Value = struct {
    raw: []const u8,
    pub fn kind(v: Value) u8 {
        return if (v.raw.len >= 2) v.raw[1] else 0;
    }
    /// unsigned scalar of any integer kind
    pub fn uint(v: Value) ?u64 {
        if (v.raw.len < 2 or v.raw[0] != 0) return null;
        var r = Reader{ .d = v.raw, .o = 2 };
        return switch (v.raw[1]) {
            1, 2, 6, 0x0a => r.byte() catch null,
            3, 7, 0x0b => std.mem.readInt(u16, (r.take(2) catch return null)[0..2], .big),
            4, 5, 0x13 => r.vlq() catch null,
            8 => @bitCast(r.signed(32) catch return null),
            0x0c, 0x0e, 0x12 => r.u32be() catch null,
            0x0d, 0x0f, 0x10 => std.mem.readInt(u64, (r.take(8) catch return null)[0..8], .big),
            else => null,
        };
    }
    pub fn blob(v: Value) ?[]const u8 {
        if (v.raw.len < 2 or v.raw[0] != 0 or v.raw[1] != 0x14) return null;
        var r = Reader{ .d = v.raw, .o = 2 };
        _ = r.vlq() catch return null;
        const n = r.vlq() catch return null;
        return r.take(@intCast(n)) catch null;
    }
    pub fn string(v: Value) ?[]const u8 {
        if (v.raw.len < 2 or v.raw[0] != 0 or v.raw[1] != 0x15) return null;
        var r = Reader{ .d = v.raw, .o = 2 };
        const n = r.vlq() catch return null;
        return r.take(@intCast(n)) catch null;
    }
    /// struct member `m` (scalar struct only)
    pub fn member(v: Value, m: u32) ?Value {
        if (v.raw.len < 6 or v.raw[0] != 0 or v.raw[1] != 0x17) return null;
        var r = Reader{ .d = v.raw, .o = 6 };
        while (true) {
            const id = r.vlq() catch return null;
            if (id == 0) return null;
            const s = r.o;
            r.skipValue(0) catch return null;
            if (id == m) return .{ .raw = v.raw[s..r.o] };
        }
    }
    pub fn structId(v: Value) ?u32 {
        if (v.raw.len < 6 or v.raw[0] != 0 or v.raw[1] != 0x17) return null;
        return std.mem.readInt(u32, v.raw[2..6], .big);
    }
};

pub const Attr = struct { aid: u32, value: Value };
pub const Ref = struct { aid: u32, target: u32 };
pub const Object = struct {
    rid: u32,
    flags: u8,
    attrs: []Attr,
    refs: []Ref,
    /// the object's exact encoded bytes (what the flash store persists)
    raw: []const u8,
    pub fn get(o: Object, a: u32) ?Value {
        for (o.attrs) |x| if (x.aid == a) return x.value;
        return null;
    }
    pub fn class(o: Object) u32 {
        return classOfRid(o.rid);
    }
};

/// Decode a stream of objects (one OMSSTORE file, or a download payload = concatenation of objects).
/// Nested objects (a1 ... a2, seen in HW objects) are skipped as opaque bytes of their parent.
pub fn decodeAll(a: std.mem.Allocator, d: []const u8) Error![]Object {
    var out: std.ArrayList(Object) = .empty;
    errdefer {
        for (out.items) |o| freeObject(a, o);
        out.deinit(a);
    }
    var r = Reader{ .d = d };
    while (r.o < d.len) {
        if (d[r.o] == 0) { // padding between objects / end of file
            r.o += 1;
            continue;
        }
        const start = r.o;
        if (try r.byte() != 0xa6) return error.BadObject;
        const rid = try r.u32be();
        const fl = try r.byte();
        var attrs: std.ArrayList(Attr) = .empty;
        errdefer attrs.deinit(a);
        var refs: std.ArrayList(Ref) = .empty;
        errdefer refs.deinit(a);
        var depth: u32 = 0;
        while (r.o < d.len) {
            const t = d[r.o];
            if (t == 0xa6 and depth == 0) break;
            r.o += 1;
            switch (t) {
                0xa3 => {
                    const id: u32 = @intCast(try r.vlq());
                    const s = r.o;
                    try r.skipValue(0);
                    if (depth == 0) try attrs.append(a, .{ .aid = id, .value = .{ .raw = d[s..r.o] } });
                },
                0xa4 => {
                    const id: u32 = @intCast(try r.vlq());
                    const tg = try r.u32be();
                    if (depth == 0) try refs.append(a, .{ .aid = id, .target = tg });
                },
                0xa1 => { // nested object header: <vlq class> <u32 id> <u8 flags>
                    _ = try r.vlq();
                    _ = try r.u32be();
                    _ = try r.byte();
                    depth += 1;
                },
                0xa2 => depth -|= 1,
                0xaf => {
                    // end-of-object marker: <u8 n> <n bytes>. The vPLC always writes n=0, but the field is a
                    // real length-prefixed trailing block: apax hwld fills it with a per-object digest (seen:
                    // n=0x20, a 32-byte hash) [P]. Same field in both writers; skip exactly n bytes, not n==0.
                    const n = try r.byte();
                    if (r.o + n > d.len) return error.Truncated;
                    r.o += n;
                    if (depth == 0) break;
                    depth -= 1;
                },
                0xab => { // packed member table of a type description (cpu.parseMembers decodes it); skip it structurally
                    r.o = memberTableEnd(d, r.o - 1) orelse r.o;
                    while (r.o < d.len and d[r.o] == 0) r.o += 1;
                    if (r.o < d.len and d[r.o] != 0xa6) r.o = resync(d, r.o); // entry forms not modelled (TO types): skip to the next object
                    break;
                },
                else => { // raw section the codec does not model (0xac ...): opaque up to the next object header
                    r.o = resync(d, r.o);
                    break;
                },
            }
        }
        try out.append(a, .{ .rid = rid, .flags = fl, .attrs = try attrs.toOwnedSlice(a), .refs = try refs.toOwnedSlice(a), .raw = d[start..r.o] });
    }
    return out.toOwnedSlice(a);
}
/// Packed member table of a type description [P] (PLCSIM TestDebug_new_udt: arrays, structs, UDTs, retain and not):
///   'ab 00 <u16> 00 00 80' entry*, a 2-byte filler '00 xx' may sit between entries;
///   entry := u32 lid | u32 name hash | u8 softdatatype | u8 flags | u8 b10 | u8 b11 | tail       (little-endian)
///   flags: low nibble 0xa (0xe in some tables), high nibble = base + ext; base 8 in a DB's own table, 1 in a struct / UDT table
///   ext 0 (16 B) u16 offset | u16 t_com (struct table: t_com | offset); ext 1 (24 B, String) u16, u16 (maxlen, byte size; order
///   differs) | u32 offset | u32 t_com; ext 2 (32 B, Array) u32 0 | u32 offset | u32 t_com | i32 lower bound | u32 count;
///   (array of String: the first u32 is u16 maxlen | u16 element size); ext 3 (80 B, multi-dim Array) as ext 2 with the total count,
///   then i32 lower[6] | u32 count[6], innermost first; ext 4 (44 B, Struct / UDT) u32 0 | u32 offset | u32 t_com | u32 type RID |
///   u64 | u64; ext 5 (60 B, Array of Struct / UDT) u32 0 | offset | t_com | i32 lower | count | classic size | optimized size | RID | 16 x 0;
///   ext 6 (108 B, multi-dim Array of Struct / UDT) ext 3 fields, then classic size | optimized size | RID | 16 x 0.
///   bit byte: b11 in a DB table (bit 7 = retain blob), b10 in a struct table; bits 4-6 classic bit, bits 0-2 optimized bit.
pub const TableEntry = struct {
    lid: u32,
    dtype: u8,
    top: bool,
    ext: u8,
    x: u8,
    offset: u32 = 0,
    t_com: u32 = 0,
    maxlen: u16 = 0,
    lower: i32 = 0,
    count: u32 = 0,
    rid: u32 = 0,
    /// array of String: element size (maxlen + 2); array of Struct: optimized element size
    stride: u32 = 0,
    /// array of Struct: classic element size
    cstride: u32 = 0,
    /// multi-dim array: dimensions in declaration order (outermost first), ndims = 0 for one dimension
    dims: [6]struct { lower: i32, count: u32 } = undefined,
    ndims: u8 = 0,
};
pub const MemberTable = struct {
    d: []const u8,
    p: usize,
    prev: u32 = 0,
    /// `at` = the 0xab byte
    pub fn init(d: []const u8, at: usize) ?MemberTable {
        if (at + 7 > d.len or d[at] != 0xab or d[at + 6] != 0x80) return null;
        return .{ .d = d, .p = at + 7 };
    }
    fn plausible(t: *const MemberTable, p: usize) bool {
        if (p + 16 > t.d.len) return false;
        const lid = std.mem.readInt(u32, t.d[p..][0..4], .little);
        const f = t.d[p + 9];
        const hi = f >> 4;
        return lid > t.prev and lid < 0x10000 and (f & 0x0f == 0x0a or f & 0x0f == 0x0e) and
            ((hi >= 1 and hi <= 7) or (hi >= 8 and hi <= 0xe));
    }
    pub fn next(t: *MemberTable) ?TableEntry {
        const d = t.d;
        if (!t.plausible(t.p)) {
            if (t.prev == 0 or t.p + 2 > d.len or d[t.p] != 0) return null;
            if (t.p + 6 > d.len) return null;
            const l2 = std.mem.readInt(u32, d[t.p + 2 ..][0..4], .little);
            if (!(l2 > t.prev and l2 < t.prev + 0x40) or !t.plausible(t.p + 2)) return null;
            t.p += 2; // filler
        }
        const p = t.p;
        const f = d[p + 9];
        const top = f >> 4 >= 8;
        const ext: u8 = (f >> 4) - @as(u8, if (top) 8 else 1);
        const n: usize = switch (ext) {
            0 => 16,
            1 => 24,
            2 => 32,
            3 => 80,
            4 => 44,
            5 => 60,
            6 => 108,
            else => return null,
        };
        if (p + n > d.len) return null;
        var e = TableEntry{ .lid = std.mem.readInt(u32, d[p..][0..4], .little), .dtype = d[p + 8], .top = top, .ext = ext, .x = if (top) d[p + 11] else d[p + 10] };
        const r16 = struct {
            fn g(b: []const u8, o: usize) u16 {
                return std.mem.readInt(u16, b[o..][0..2], .little);
            }
        }.g;
        const r32 = struct {
            fn g(b: []const u8, o: usize) u32 {
                return std.mem.readInt(u32, b[o..][0..4], .little);
            }
        }.g;
        switch (ext) {
            0 => {
                const a0 = r16(d, p + 12);
                const b0 = r16(d, p + 14);
                e.offset = if (top) a0 else b0;
                e.t_com = if (top) b0 else a0;
            },
            1 => {
                e.maxlen = @min(r16(d, p + 12), r16(d, p + 14));
                e.offset = r32(d, p + 16);
                e.t_com = r32(d, p + 20);
            },
            2, 3, 6 => {
                e.maxlen = @min(r16(d, p + 12), r16(d, p + 14));
                e.stride = @max(r16(d, p + 12), r16(d, p + 14));
                e.offset = r32(d, p + 16);
                e.t_com = r32(d, p + 20);
                e.lower = @bitCast(r32(d, p + 24));
                e.count = r32(d, p + 28);
                if (ext == 6) {
                    e.maxlen = 0;
                    e.stride = 0;
                    e.cstride = r32(d, p + 80);
                    e.stride = r32(d, p + 84);
                    e.rid = r32(d, p + 88);
                }
                if (ext == 3 or ext == 6) {
                    var k: usize = 6;
                    while (k > 0) {
                        k -= 1; // stored innermost first
                        const c = r32(d, p + 56 + 4 * k);
                        if (c == 0) continue;
                        e.dims[e.ndims] = .{ .lower = @bitCast(r32(d, p + 32 + 4 * k)), .count = c };
                        e.ndims += 1;
                    }
                }
            },
            5 => {
                e.offset = r32(d, p + 16);
                e.t_com = r32(d, p + 20);
                e.lower = @bitCast(r32(d, p + 24));
                e.count = r32(d, p + 28);
                e.cstride = r32(d, p + 32);
                e.stride = r32(d, p + 36);
                e.rid = r32(d, p + 40);
            },
            4 => {
                e.offset = r32(d, p + 16);
                e.t_com = r32(d, p + 20);
                e.rid = r32(d, p + 24);
            },
            else => unreachable,
        }
        t.prev = e.lid;
        t.p = p + n;
        return e;
    }
};
pub fn memberTableEnd(d: []const u8, at: usize) ?usize {
    var t = MemberTable.init(d, at) orelse return null;
    while (t.next()) |_| {}
    return t.p;
}
/// next plausible object header 'a6 <u32 RID> <flags 00|20|22|30> a3 81 69' (every stored object starts with its Name, aid 0xe9) [P]
fn resync(d: []const u8, from: usize) usize {
    var j = from;
    while (j + 9 <= d.len) : (j += 1) {
        const f = d[j + 5];
        if (d[j] == 0xa6 and (f == 0x00 or f == 0x20 or f == 0x22 or f == 0x30) and d[j + 6] == 0xa3 and d[j + 7] == 0x81 and d[j + 8] == 0x69) return j;
    }
    return d.len;
}
pub fn freeObject(a: std.mem.Allocator, o: Object) void {
    a.free(o.attrs);
    a.free(o.refs);
}
pub fn freeAll(a: std.mem.Allocator, os: []Object) void {
    for (os) |o| freeObject(a, o);
    a.free(os);
}

/// Encoder (used to persist work-memory state and by tests / tools to build download payloads).
pub const Writer = struct {
    buf: std.ArrayList(u8) = .empty,
    a: std.mem.Allocator,
    pub fn deinit(w: *Writer) void {
        w.buf.deinit(w.a);
    }
    pub fn put(w: *Writer, b: []const u8) Error!void {
        try w.buf.appendSlice(w.a, b);
    }
    pub fn byte(w: *Writer, b: u8) Error!void {
        try w.buf.append(w.a, b);
    }
    pub fn be32(w: *Writer, v: u32) Error!void {
        var t: [4]u8 = undefined;
        std.mem.writeInt(u32, &t, v, .big);
        try w.put(&t);
    }
    pub fn vlq(w: *Writer, v: u64) Error!void {
        var t: [10]u8 = undefined;
        var n: usize = 0;
        var x = v;
        t[0] = @intCast(x & 0x7f);
        n = 1;
        x >>= 7;
        while (x != 0) : (x >>= 7) {
            t[n] = @intCast((x & 0x7f) | 0x80);
            n += 1;
        }
        std.mem.reverse(u8, t[0..n]);
        try w.put(t[0..n]);
    }
    pub fn begin(w: *Writer, rid: u32, flags: u8) Error!void {
        try w.byte(0xa6);
        try w.be32(rid);
        try w.byte(flags);
    }
    pub fn end(w: *Writer) Error!void {
        try w.put(&.{ 0xaf, 0x00 });
    }
    fn attr(w: *Writer, a_: u32) Error!void {
        try w.byte(0xa3);
        try w.vlq(a_);
    }
    pub fn attrU16(w: *Writer, a_: u32, v: u16) Error!void {
        try w.attr(a_);
        try w.put(&.{ 0, 3, @intCast(v >> 8), @truncate(v) });
    }
    pub fn attrU32(w: *Writer, a_: u32, v: u32) Error!void {
        try w.attr(a_);
        try w.put(&.{ 0, 4 });
        try w.vlq(v);
    }
    pub fn attrString(w: *Writer, a_: u32, s: []const u8) Error!void {
        try w.attr(a_);
        try w.put(&.{ 0, 0x15 });
        try w.vlq(s.len);
        try w.put(s);
    }
    pub fn attrBlob(w: *Writer, a_: u32, b: []const u8) Error!void {
        try w.attr(a_);
        try w.put(&.{ 0, 0x14, 0 });
        try w.vlq(b.len);
        try w.put(b);
    }
    /// OMS_TypeSafeBLOB (ValueInitial) with the three section blobs
    pub fn attrTypeSafeBlob(w: *Writer, a_: u32, desc_rid: u32, classic: []const u8, retain: []const u8, volatile_: []const u8) Error!void {
        try w.attr(a_);
        try w.put(&.{ 0, 0x17 });
        try w.be32(tsb.id);
        try w.vlq(tsb.description_rid);
        try w.put(&.{ 0, 0x12 });
        try w.be32(desc_rid);
        try w.vlq(tsb.mod_time);
        try w.put(&.{ 0, 5, 0 });
        for ([_][]const u8{ classic, retain, volatile_ }, [_]u32{ tsb.classic, tsb.retain, tsb.volatile_ }) |b, m| {
            try w.vlq(m);
            try w.put(&.{ 0, 0x14, 0 });
            try w.vlq(b.len);
            try w.put(b);
        }
        try w.byte(0);
    }
    pub fn ref(w: *Writer, a_: u32, target: u32) Error!void {
        try w.byte(0xa4);
        try w.vlq(a_);
        try w.be32(target);
    }
};

test "oms: round trip of a block and a DB object" {
    const a = std.testing.allocator;
    var w = Writer{ .a = a };
    defer w.deinit();
    try w.begin(0x8a13_0001, 0x20);
    try w.attrString(aid.name, "FC_LAD_Block_1");
    try w.attrU16(aid.block_number, 1);
    try w.attrBlob(aid.code, &.{ 0x00, 0x68, 0x01 });
    try w.end();
    try w.begin(0x8a0e_0003, 0x20);
    try w.attrString(aid.name, "DB3");
    try w.attrU16(aid.block_number, 3);
    try w.attrTypeSafeBlob(aid.value_initial, 0x9200_0003, &.{}, &.{ 1, 2, 3, 4 }, &.{ 5, 6 });
    try w.end();
    const os = try decodeAll(a, w.buf.items);
    defer freeAll(a, os);
    try std.testing.expectEqual(@as(usize, 2), os.len);
    try std.testing.expectEqual(@as(u32, 0xa13), os[0].class());
    try std.testing.expectEqualStrings("FC_LAD_Block_1", os[0].get(aid.name).?.string().?);
    try std.testing.expectEqual(@as(u64, 1), os[0].get(aid.block_number).?.uint().?);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x68, 0x01 }, os[0].get(aid.code).?.blob().?);
    const vi = os[1].get(aid.value_initial).?;
    try std.testing.expectEqual(@as(u32, tsb.id), vi.structId().?);
    try std.testing.expectEqual(@as(u64, 0x9200_0003), vi.member(tsb.description_rid).?.uint().?);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, vi.member(tsb.retain).?.blob().?);
    try std.testing.expectEqualSlices(u8, &.{ 5, 6 }, vi.member(tsb.volatile_).?.blob().?);
}
