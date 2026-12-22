//! vPLC CPU: the downloaded program as the vPLC 1200 DLL holds and runs it (the DLL is the architectural reference; tiers below).
//!
//!   download (OMS objects)  -> Cpu.install: block / DB objects into the CPU block table          [D] sub_101EA2F0 (register on activate)
//!   activate                -> compile FC, then FB, then OB, every block without a handle          [D] sub_101E8C20 (kinds 2,3,0; handle at +980)
//!   run OB                  -> no handle: diag 8206 + block number; else PII, code, PIQ             [D] OB__virt_20C / FunctionalObject__virt_20C
//!   CALL_INDEX idx hash     -> CalleeList[idx] -> table[kind][number] -> compiled callee            [D] sub_10224E30, CalleeList = compile arg 7
//!   NADDR_INDEX_GRANT idx   -> CalleeList[idx] is a DB (instance) -> its data window                [P] OB123 + loadable.dat (DLL 1200 rejects it)
//!   DB data                 -> work memory: classic / retain / volatile blobs (DB +0x308/+0x328/+0x348) [D] sub_104A9270, [P] ValueInitial
//!
//! Block kinds are the DLL's (vtable +0x1F8): OB 0, DB 1, FC 2, FB 3.  The per-call execution context the DLL keeps per call level (6688 B,
//! callee @SB = caller @SC) is what calls.zig / mem.zig already model; this file only adds the CPU-level tables around it.
//! z7 exposure: z7's shm is the I/O and bit-memory image and the *classic view* of every DB (DB n @ 327680 + n*65536):
//!   standard DB  -> the classic blob IS the z7 DB n bytes (zero copy; absolute S7 addresses 1:1)
//!   optimized DB -> retain / volatile blobs live in the CPU; members are projected to z7 DB n at their classic address (t_com_offset)
//!                   after every scan, and z7-side writes are taken back before the next one (diff against the published shadow).
const std = @import("std");
const oms = @import("oms.zig");
const backend = @import("backend.zig");
const compile = @import("compile.zig");
const mem = @import("mem.zig");
const vm = @import("vm.zig");

/// GF(2)-linear identity hash of the DLL (sub_101F3110): XOR of the column of every set bit of the 8-byte identity.
/// Columns sampled from the real DLL under emulation; CALL_INDEX / NADDR_INDEX_GRANT hash operands of OB123 = hash(reverse(loadable id)) [T].
pub const hash_cols = [64]u32{ 0x4eae216a, 0x9d5c42d4, 0xce147ebb, 0x68840665, 0xd1080cca, 0x56bce287, 0xad79c50e, 0xae5f710f, 0x0475443b, 0x08ea8876, 0x11d510ec, 0x23aa21d8, 0x475443b0, 0x8ea88760, 0xe9fdf5d3, 0x275710b5, 0xeb490c5f, 0x223ee3ad, 0x447dc75a, 0x88fb8eb4, 0xe55be67b, 0x3e1b37e5, 0x7c366fca, 0xf86cdf94, 0x06cd561b, 0x0d9aac36, 0x1b35586c, 0x366ab0d8, 0x6cd561b0, 0xd9aac360, 0x47f97dd3, 0x8ff2fba6, 0x52a36862, 0xa546d0c4, 0xbe215a9b, 0x88ee4e25, 0xe5706759, 0x3e4c35a1, 0x7c986b42, 0xf930d684, 0x573840bd, 0xae70817a, 0xa84df9e7, 0xa43708dd, 0xbcc2eaa9, 0x8d292e41, 0xeefea791, 0x2951b431, 0xab4db90b, 0xa2378905, 0xb0c3e919, 0x952b2921, 0xdefaa951, 0x4959a9b1, 0x92b35362, 0xd1ca5dd7, 0xf4acfb13, 0x1df50d35, 0x3bea1a6a, 0x77d434d4, 0xefa869a8, 0x2bfc2843, 0x57f85086, 0xaff0a10c };
extern "c" fn fopen(path: [*:0]const u8, mode: [*:0]const u8) ?*anyopaque;
extern "c" fn fread(ptr: [*]u8, size: usize, n: usize, f: *anyopaque) usize;
extern "c" fn fclose(f: *anyopaque) c_int;

/// Decrypt a class-0x712 EncryptionData envelope into its plaintext payload.
///
/// Cipher model [P: byte-verified on six live sld download envelopes (mc7vm lab capture
/// 2026-12-22) and on the oracle payload-length series 30/32/48/64/96; supersedes the
/// earlier AES-256-CTR reading, which decrypted the section-0 body -- that body is the
/// session anchor s0 (60 B PLC / 96 B VPLC profile), never the code]:
///
///   The "cipher" is a per-byte XOR with a session mask schedule, position-preserving.
///   The code is NOT the section-0 body: it rides in the trailing sections,
///     id0 = S32(32 B, per-encoder-instance constant) | ct[0:X]
///     id1 = ct[X:ctlen] | MAC(16)        with  X = (ctlen / 16) * 16   (16-byte floor)
///     ctlen = (id0.len - 32) + (id1.len - 16) == plaintext length (payload self-padded);
///   a second at-rest framing (the PLCSIM store writer) is
///     id0 = ct padded to a 16-byte multiple,  id1 = ct[ptlen:] | MAC(16)
///   and is distinguished by record style "B". The schedule is positional and stable
///   within one encoder instance; each block/Finalize pair gets its own instance, so the
///   lookup key below is unique per observed envelope shape.
///
/// Schedule supply: the masks cannot be recomputed from the envelope alone (s0 is a
/// one-way wrap of the session material), so the vPLC consumes exact schedule records
/// captured on the encoder boundary. They live in the same ZOMSP_KEY_STORE JSON under a
/// top-level "masks" object, keyed
///     "<s0 hex>:<first 16 bytes of id0, hex>:<id0 len>,<id1 len>"
/// with records { "m": <masks hex> , "p": <plaintext len>, "s": "A"|"B" } ("p"/"s"
/// optional for style A, whose payload length is self-describing). A missing record
/// rejects the block, exactly like an unknown key on a real PLC -- there is deliberately
/// no cleartext fallback for encrypted objects. tools/mask_store_build.py produces the
/// records from a wire + encoder-boundary capture.
fn decryptEnvelope(a: std.mem.Allocator, env: []const u8, store_override: ?[]const u8) ![]u8 {
    if (env.len < 4 + 24 + 16) return error.BadEnvelope;
    const total = std.mem.readInt(u32, env[4..8], .little);
    const ver = std.mem.readInt(u32, env[8..12], .little);
    const nsub = std.mem.readInt(u32, env[12..16], .little);
    const security_level = std.mem.readInt(u32, env[16..20], .little);
    if (ver != 1 or nsub == 0 or nsub > 8 or total > env.len) return error.BadEnvelope;
    if (security_level != 0x32) return error.BadAlgorithm; // 0x32 = 50, EncKey.SecurityLevel's own default
    const kt = 4 + 24; // key table (CsiKeyId entries) follows the 28-byte header
    const q = kt + 16 * nsub;
    if (q + 4 > env.len) return error.BadEnvelope;
    const s0len = std.mem.readInt(u32, env[q..][0..4], .little);
    if (q + 4 + s0len > env.len or s0len == 0 or s0len > 256) return error.BadEnvelope;
    const s0 = env[q + 4 ..][0..s0len]; // session anchor, not the code (see doc above)

    // Trailing sections: the first two non-empty bodies are id0/id1; walk down to the
    // zero-length terminator, validating the framing byte-exactly as before.
    var so: usize = total;
    var id0: []const u8 = &.{};
    var id1: []const u8 = &.{};
    while (so < env.len) {
        if (so + 12 > env.len or !std.mem.eql(u8, env[so..][0..4], &.{ 0xef, 0xbe, 0xad, 0xde })) return error.BadEnvelope;
        const len = std.mem.readInt(u32, env[so + 8 ..][0..4], .little);
        const data = env[so + 12 ..][0..len];
        if (len == 0) break; // terminator
        if (so + 12 + len > env.len) return error.BadEnvelope;
        if (id0.len == 0) id0 = data else if (id1.len == 0) id1 = data;
        so += 12 + len;
    }
    if (id0.len == 0) return error.BadEnvelope;

    const store_text = store_override orelse (maskStoreText(a) catch return error.NoKeyStore);
    return decryptEnvelopeWithStore(a, s0, id0, id1, store_text);
}

/// Pure core of `decryptEnvelope`: schedule lookup + XOR, no environment access.
/// `s0` = the envelope's session anchor; `id0`/`id1` = the first two section bodies.
fn decryptEnvelopeWithStore(a: std.mem.Allocator, s0: []const u8, id0: []const u8, id1: []const u8, store_text: []const u8) ![]u8 {
    const parsed = try std.json.parseFromSlice(std.json.Value, a, store_text, .{});
    defer parsed.deinit();
    const obj = switch (parsed.value) {
        .object => |o| o,
        else => return error.NoKeyStore,
    };
    const masks_obj = switch (obj.get("masks") orelse return error.KeyNotFound) {
        .object => |o| o,
        else => return error.NoKeyStore,
    };
    var kbuf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&kbuf);
    for (s0) |c| printHexByte(&w, c) catch return error.BadMaskRecord;
    w.writeByte(':') catch return error.BadMaskRecord;
    for (id0[0..@min(16, id0.len)]) |c| printHexByte(&w, c) catch return error.BadMaskRecord;
    w.print(":{d},{d}", .{ id0.len, id1.len }) catch return error.BadMaskRecord;
    const rec = switch (masks_obj.get(w.buffered()) orelse return error.KeyNotFound) {
        .object => |o| o,
        else => return error.BadMaskRecord,
    };
    const m_hex = switch (rec.get("m") orelse return error.BadMaskRecord) {
        .string => |s| s,
        else => return error.BadMaskRecord,
    };
    const style = switch (rec.get("s") orelse std.json.Value{ .string = "A" }) {
        .string => |s| s,
        else => return error.BadMaskRecord,
    };
    const masks = blk: {
        const out = a.alloc(u8, m_hex.len / 2) catch return error.OutOfMemory;
        _ = std.fmt.hexToBytes(out, m_hex) catch return error.BadMaskRecord;
        break :blk out;
    };
    defer a.free(masks);

    // Decrypt in one pass -- no intermediate buffer, nothing can dangle.
    const is_b = style.len > 0 and style[0] == 'B';
    const head: usize = if (is_b) id0.len else id0.len - 32; // style A: id0 = S32(32) | ct[0:head]
    if (masks.len > head + (if (is_b) 0 else (id1.len -| 16))) return error.BadMaskRecord;
    var n = masks.len;
    if (rec.get("p")) |pv| {
        switch (pv) {
            .integer => |p| {
                if (p > 0 and p <= n) {
                    n = @intCast(p);
                }
            },
            else => {},
        }
    }
    const out = try a.alloc(u8, n);
    for (0..n) |i| {
        const c: u8 = if (i < head)
            id0[if (is_b) i else 32 + i]
        else
            id1[i - head]; // style A: the ct tail sits in id1 before its MAC
        out[i] = c ^ masks[i];
    }
    return out;
}

fn printHexByte(w: anytype, c: u8) !void {
    const digits = "0123456789abcdef";
    try w.writeByte(digits[c >> 4]);
    try w.writeByte(digits[c & 0xf]);
}

/// Read the mask/key store JSON the decryptor consumes (ZOMSP_KEY_STORE env var).
fn maskStoreText(a: std.mem.Allocator) ![]u8 {
    const path = std.c.getenv("ZOMSP_KEY_STORE") orelse return error.NoKeyStore;
    const p = std.mem.sliceTo(path, 0);
    if (p.len == 0) return error.NoKeyStore;
    const f = fopen(p.ptr, "rb") orelse return error.NoKeyStore;
    defer _ = fclose(f);
    const cap = 1 << 20;
    const buf = try a.alloc(u8, cap);
    errdefer a.free(buf);
    const got = fread(buf.ptr, 1, cap, f);
    if (got == 0 or got > cap) return error.NoKeyStore;
    const out = try a.alloc(u8, got);
    @memcpy(out, buf[0..got]);
    a.free(buf);
    return out;
}

/// The envelope's first key id (0 when the blob is not an envelope); used for the install log.
fn envKeyID(env: []const u8) u64 {
    if (env.len < 4 + 24 + 8 or !std.mem.eql(u8, env[0..4], &.{ 0xef, 0xbe, 0xad, 0xde })) return 0;
    return std.mem.readInt(u64, env[28..36], .little);
}

pub fn identityHash(id: [8]u8) u32 {
    var h: u32 = 0;
    for (0..64) |i| {
        if ((id[i / 8] >> @intCast(i % 8)) & 1 != 0) h ^= hash_cols[i];
    }
    return h;
}

pub const Kind = oms.Kind;
/// vPLC attribute (not a Siemens id): retentive byte ranges of a standard/instance DB, blob of BE u32 (offset, length) pairs.
pub const aid_retain_ranges: u32 = 0x7f00;

/// One CalleeList record (the DLL compile's callee table, arg 7): BE32 total size, then 12-byte records
/// {+4 kind u8, +6 BE u16 number, +8 8-byte identity}.  Kind byte = the DLL's own switch in NADDR_GRANT_BLOCK_INDEX / NADDR_INDEX_GRANT
/// (0x10229C20 / 0x10229E..): 1|0x11 OB, 2|0x12 FC, 3|0x13 FB, 6 DB (NADDR_INSTANCE_INDEX also requires 6) [D].  The identity is compared
/// byte-swapped with the target's InterfaceSignature+4 (OB/FC/FB) or StructureModified (DB +728) [D]; its hash is the operand [T].
/// (AX loadable.dat uses its own kinds 1 FC, 2 DB, 4 FB; tools/app2oms.py maps them.)
pub const Callee = struct { tkind: u8, number: u16, hash: u32 };
pub fn kindOfTable(tkind: u8) ?Kind {
    return switch (tkind) {
        1, 0x11 => .ob,
        2, 0x12 => .fc,
        3, 0x13 => .fb,
        6 => .db,
        else => null,
    };
}
pub fn parseCalleeList(a: std.mem.Allocator, b: []const u8) ![]Callee {
    if (b.len < 4) return a.alloc(Callee, 0);
    const total = std.mem.readInt(u32, b[0..4], .big);
    if (total > b.len - 4) return error.BadCalleeList;
    // Two forms exist: ours and the DLL's end in an all-zero record, AX SwLoader's (S7-1500V target) has the entries only [T: 3.9.2]
    var n: usize = total / 12;
    if (n > 0 and b[12 * (n - 1) + 4] == 0) n -= 1;
    const out = try a.alloc(Callee, n);
    for (out, 0..) |*c, i| {
        const r = 12 * i + 4;
        if (r + 12 > b.len) return error.BadCalleeList;
        c.* = .{ .tkind = b[r], .number = std.mem.readInt(u16, b[r + 2 ..][0..2], .big), .hash = identityHash(b[r + 4 ..][0..8].*) };
    }
    return out;
}

/// Member of an optimized DB, from the type description object (OffsetInfo table) [P]: the softdatatype id is the S7CommPlus one
/// (1 Bool, 8 Real, 0x13 String, ...), `section` the blob, `offset`/`bit` the optimized position, `t_com_*` the classic address.
pub const Section = enum { classic, retain, volatile_ };
pub const Member = struct { lid: u32, dtype: u8, section: Section, offset: u32, bit: u3, t_com: u32, t_com_bit: u3, maxlen: u16 = 0 };
pub fn typeSize(m: Member) ?u32 {
    return switch (m.dtype) {
        1 => 0, // bit
        2, 3, 0x34, 0x37 => 1, // Byte, Char, USInt, SInt
        4, 5, 9, 0x0c, 0x35, 0x3d => 2, // Word, Int, Date, S5Time, UInt, WChar
        6, 7, 8, 0x0a, 0x0b, 0x36 => 4, // DWord, DInt, Real, TOD, Time, UDInt
        0x0e, 0x30, 0x31, 0x32, 0x33 => 8, // DT, LReal, ULInt, LInt, LWord
        0x13 => @as(u32, m.maxlen) + 2, // String [max][len][chars]
        else => null,
    };
}
/// Leaf members of type description `rid` (searched in every source), arrays and structs / UDTs flattened [P]: array element k at
/// offset + k * size (Bool arrays bit-packed from the entry's bit in both layouts), struct members relative to the struct's
/// offset / t_com, in the struct's blob; arrays of String step by maxlen + 2, arrays of Struct / UDT by the stored optimized / classic
/// element size, multi-dim arrays row-major (multi-dim Bool: each innermost row starts on a byte).
pub fn parseMembers(a: std.mem.Allocator, srcs: []const []const u8, rid: u32) !?[]Member {
    var out: std.ArrayList(Member) = .empty;
    errdefer out.deinit(a);
    if (!try flattenType(a, &out, srcs, rid, 0, 0, null, 0)) {
        out.deinit(a);
        return null;
    }
    return try out.toOwnedSlice(a);
}
fn findTable(src: []const u8, rid: u32) ?oms.MemberTable {
    var hdr: [5]u8 = .{ 0xa6, 0, 0, 0, 0 };
    std.mem.writeInt(u32, hdr[1..5], rid, .big);
    const at = std.mem.indexOf(u8, src, &hdr) orelse return null;
    const ab = std.mem.indexOfPos(u8, src, at, &.{ 0xab, 0x00 }) orelse return null;
    return oms.MemberTable.init(src, ab);
}
fn flattenType(a: std.mem.Allocator, out: *std.ArrayList(Member), srcs: []const []const u8, rid: u32, off: u32, tcom: u32, sec: ?Section, depth: u8) !bool {
    var t: oms.MemberTable = for (srcs) |src| {
        if (findTable(src, rid)) |x| break x;
    } else return false;
    while (t.next()) |e| {
        const s: Section = sec orelse if (e.x & 0x80 != 0) .retain else .volatile_;
        const bit: u32 = e.x & 7;
        const tbit: u32 = (e.x >> 4) & 7;
        const base = off + e.offset;
        const tb = tcom + e.t_com;
        switch (e.ext) {
            4 => if (depth < 8) {
                _ = try flattenType(a, out, srcs, e.rid, base, tb, s, depth + 1);
            },
            5, 6 => if (depth < 8 and e.count <= 0x10000) {
                var k: u32 = 0;
                while (k < e.count) : (k += 1) _ = try flattenType(a, out, srcs, e.rid, base + k * e.stride, tb + k * e.cstride, s, depth + 1);
            },
            2, 3 => {
                const proto = Member{ .lid = e.lid, .dtype = e.dtype, .section = s, .offset = 0, .bit = 0, .t_com = 0, .t_com_bit = 0, .maxlen = e.maxlen };
                if (e.count > 0x10000) continue;
                // multi-dim Bool: every innermost row bit-packed from a byte boundary (optimized: Project4 matric_bool; classic: assumed)
                const inner: u32 = if (e.dtype == 1 and e.ndims > 1) e.dims[e.ndims - 1].count else e.count;
                const rowb: u32 = if (e.dtype == 1 and e.ndims > 1) (inner + 7) / 8 else 0;
                if (inner == 0) continue;
                const es: u32 = if (e.dtype == 0x13) e.stride else typeSize(proto) orelse continue;
                if (e.dtype == 0x13 and es == 0) continue;
                var k: u32 = 0;
                while (k < e.count) : (k += 1) { // multi-dim: row-major, the total count is stored, elements are contiguous
                    var m = proto;
                    if (es == 0) {
                        const row = k / inner;
                        const col = k % inner;
                        m.offset = base + row * rowb + (bit + col) / 8;
                        m.bit = @intCast((bit + col) % 8);
                        m.t_com = tb + row * rowb + (tbit + col) / 8;
                        m.t_com_bit = @intCast((tbit + col) % 8);
                    } else {
                        m.offset = base + k * es;
                        m.t_com = tb + k * es;
                    }
                    try out.append(a, m);
                }
            },
            else => try out.append(a, .{ .lid = e.lid, .dtype = e.dtype, .section = s, .offset = base, .bit = @intCast(bit), .t_com = tb, .t_com_bit = @intCast(tbit), .maxlen = e.maxlen }),
        }
    }
    return true;
}

pub const Block = struct {
    kind: Kind,
    number: u16,
    rid: u32,
    name: []u8,
    code: []u8,
    consts: []u8,
    callees: []Callee,
    pip: u16 = 0xffff,
    /// compiled handle (DLL block +980); null = not compiled -> diag 8206 when started
    module: ?backend.Module = null,
};

pub const Db = struct {
    number: u16,
    rid: u32,
    name: []u8,
    desc_rid: u32 = 0,
    classic_retain: bool = false,
    init_classic: []u8,
    init_retain: []u8,
    init_volatile: []u8,
    /// work memory.  Standard DB: `classic` is a view of the z7 DB n bytes.  Optimized DB: one CPU-owned buffer `work` =
    /// [volatile | pad to 4 | retain]; `volatile_` and `retain` are slices of it, so one granted window reaches both sections.
    /// (The DLL's pointer slot is one contiguous window [D sub_10290FA0/sub_10291480]; the vPLC chooses this order [I].)
    classic: []u8 = &.{},
    retain: []u8 = &.{},
    volatile_: []u8 = &.{},
    work: []u8 = &.{},
    /// standard / instance DB: retentive byte ranges (off, len) inside the classic blob, from the vPLC attribute `aid_retain_ranges`
    /// (zymatik VAR RETAIN incl. nested multi-instances).  Empty + ClassicRetain = whole DB retentive.
    retain_ranges: []u32 = &.{},
    members: []Member = &.{},
    /// optimized DB: bytes of the classic view last published to z7 (to see z7-side writes)
    shadow: []u8 = &.{},
    view_len: u32 = 0,
    /// work memory laid out
    laid_out: bool = false,
    /// structure identity: StructureModified (ASOM DB 7733 = 0x1e35) or else ValueInitial member 6
    structure: u64 = 0,
    pub fn optimized(d: *const Db) bool {
        return d.init_classic.len == 0 and (d.init_retain.len != 0 or d.init_volatile.len != 0);
    }
    /// window granted to code (NADDR_INDEX_GRANT): the classic blob for a standard DB, [volatile | retain] for an optimized one.
    pub fn window(d: *Db) []u8 {
        return if (d.classic.len != 0) d.classic else d.work;
    }
    pub fn retainLen(d: *const Db) usize {
        var n: usize = 0;
        var i: usize = 0;
        while (i + 1 < d.retain_ranges.len) : (i += 2) n += d.retain_ranges[i + 1];
        return n;
    }
};

pub const Diag = struct { code: u16, kind: Kind, number: u16 };
pub const ScanStat = struct { obs: u32 = 0, calls: u32 = 0, faults: u32 = 0, steps: u64 = 0 };

pub const Error = error{ OutOfMemory, BadObject, BadCalleeList, NoProgram, BadImage };

/// Program_Alarm edge: `key` identifies the instance (its byte offset in the z7 image, or the low address bits outside it) [I: TIA assigns
/// alarm numbers per instance at compile time; the vPLC host maps keys to alarm ids].  `state` true = coming.  SD_1..SD_10 not carried.
pub const AlarmEvent = struct { key: u32, state: bool, ms: u32 };

/// Layout of a struct / UDT type (type RID 0x91.. UDT, 0x92.. anonymous struct) in both layouts [P: PLCSIM type descriptions]:
/// optimized (offset / bit; size rounded to the widest member, max 8 - "User_data_type_1" = 12 as the stored Array-of-UDT element
/// size) and classic (t_com; size rounded to a word - 10, also stored).
pub const TypeInfo = struct { size: u32, csize: u32, leaves: []mem.Leaf, cleaves: []mem.Leaf };

pub const Cpu = struct {
    a: std.mem.Allocator,
    backend_kind: backend.Kind,
    blocks: std.ArrayList(*Block) = .empty,
    dbs: std.ArrayList(*Db) = .empty,
    /// raw bytes of downloaded / loaded objects kept for type-description lookups
    type_src: std.ArrayList([]u8) = .empty,
    /// CPU block table (DLL CPU +1031.. : kind -> number -> object)
    table: [4]std.AutoHashMapUnmanaged(u16, usize) = .{ .{}, .{}, .{}, .{} },
    /// process images (main image, PIP 0xffff) and their size in bytes (S7-1200: 1024)
    pii: [65536]u8 = @splat(0),
    piq: [65536]u8 = @splat(0),
    pi_bytes: usize = 1024,
    diag: std.ArrayList(Diag) = .empty,
    /// Mask-schedule store override for `install` (the ZOMSP_KEY_STORE JSON "masks" format).
    /// When set it is used instead of the ZOMSP_KEY_STORE file, so hosts/tests can supply
    /// captured schedules programmatically; key-id -> key entries in it are ignored here.
    mask_store: ?[]const u8 = null,
    /// diagnostics noted so far (the list keeps the last 256)
    diag_total: u64 = 0,
    steps_per_block: u64 = 50_000_000,
    frame_bytes: usize = 0x4000,
    max_depth: u32 = 16,
    stat: ScanStat = .{},
    /// struct / UDT type layouts by type RID, computed on first use from the type descriptions (type_src)
    types: std.AutoHashMapUnmanaged(u32, ?TypeInfo) = .empty,
    /// Program_Alarm (SFB 108) state changes since the host last drained them (cpu_main publishes them to the control block's event ring)
    alarm_events: std.ArrayList(AlarmEvent) = .empty,

    pub fn init(a: std.mem.Allocator, kind: backend.Kind) Cpu {
        return .{ .a = a, .backend_kind = kind };
    }
    pub fn deinit(c: *Cpu) void {
        for (c.blocks.items) |b| c.freeBlock(b);
        for (c.dbs.items) |d| c.freeDb(d);
        for (c.type_src.items) |t| c.a.free(t);
        c.blocks.deinit(c.a);
        c.alarm_events.deinit(c.a);
        c.clearTypes();
        c.types.deinit(c.a);
        c.dbs.deinit(c.a);
        c.type_src.deinit(c.a);
        for (&c.table) |*t| t.deinit(c.a);
        c.diag.deinit(c.a);
    }
    /// drop the whole program (blocks, DBs, type descriptions); process images, diagnostics and limits stay
    pub fn clear(c: *Cpu) void {
        for (c.blocks.items) |b| c.freeBlock(b);
        for (c.dbs.items) |d| c.freeDb(d);
        for (c.type_src.items) |t| c.a.free(t);
        c.blocks.clearRetainingCapacity();
        c.dbs.clearRetainingCapacity();
        c.type_src.clearRetainingCapacity();
        c.clearTypes();
        for (&c.table) |*t| t.clearRetainingCapacity();
    }
    fn freeBlock(c: *Cpu, b: *Block) void {
        if (b.module) |*m| m.deinit();
        c.a.free(b.name);
        c.a.free(b.code);
        c.a.free(b.consts);
        c.a.free(b.callees);
        c.a.destroy(b);
    }
    fn sameStructure(a: *const Db, b: *const Db) bool {
        return a.structure != 0 and a.structure == b.structure and a.desc_rid == b.desc_rid and a.init_classic.len == b.init_classic.len and
            a.init_retain.len == b.init_retain.len and a.init_volatile.len == b.init_volatile.len and
            std.mem.eql(u32, a.retain_ranges, b.retain_ranges);
    }
    fn freeDb(c: *Cpu, d: *Db) void {
        c.a.free(d.name);
        c.a.free(d.init_classic);
        c.a.free(d.init_retain);
        c.a.free(d.init_volatile);
        c.a.free(d.work);
        c.a.free(d.retain_ranges);
        c.a.free(d.members);
        c.a.free(d.shadow);
        c.a.destroy(d);
    }

    pub fn findBlock(c: *Cpu, k: Kind, n: u16) ?*Block {
        if (k == .db) return null;
        const i = c.table[@intFromEnum(k)].get(n) orelse return null;
        return c.blocks.items[i];
    }
    fn clearTypes(c: *Cpu) void {
        var ti = c.types.valueIterator();
        while (ti.next()) |v| if (v.*) |t| {
            c.a.free(t.leaves);
            c.a.free(t.cleaves);
        };
        c.types.clearRetainingCapacity();
    }
    /// struct / UDT layout of type RID `rid` (null: no type description loaded)
    pub fn typeInfo(c: *Cpu, rid: u32) ?TypeInfo {
        if (c.types.get(rid)) |v| return v;
        const v = c.computeType(rid) catch null;
        c.types.put(c.a, rid, v) catch {};
        return v;
    }
    fn computeType(c: *Cpu, rid: u32) !?TypeInfo {
        const ms = (try parseMembers(c.a, c.type_src.items, rid)) orelse return null;
        defer c.a.free(ms);
        if (ms.len == 0) return null;
        const lv = try c.a.alloc(mem.Leaf, ms.len);
        errdefer c.a.free(lv);
        const cl = try c.a.alloc(mem.Leaf, ms.len);
        errdefer c.a.free(cl);
        var end: u32 = 0;
        var cend: u32 = 0;
        var al: u32 = 1;
        for (ms, 0..) |m, i| {
            const sz = typeSize(m) orelse 1;
            lv[i] = .{ .off = m.offset, .bit = m.bit, .size = sz };
            cl[i] = .{ .off = m.t_com, .bit = m.t_com_bit, .size = sz };
            end = @max(end, m.offset + @max(sz, 1));
            cend = @max(cend, m.t_com + @max(sz, 1));
            if (m.dtype != 0x13) al = @max(al, @min(sz, 8)) else al = @max(al, 1);
        }
        return .{ .size = std.mem.alignForward(u32, end, al), .csize = std.mem.alignForward(u32, cend, 2), .leaves = lv, .cleaves = cl };
    }

    pub fn findDb(c: *Cpu, n: u16) ?*Db {
        const i = c.table[@intFromEnum(Kind.db)].get(n) orelse return null;
        return c.dbs.items[i];
    }

    /// Install downloaded objects (one transaction).  A block/DB with the same kind+number replaces the old one (its handle is dropped,
    /// so activation recompiles it, like the DLL's state 3 -> 4).  Objects of other classes are ignored; their bytes are kept for
    /// type-description lookups (OffsetInfo tables live in their own objects, class 0x219).
    pub fn install(c: *Cpu, payload: []const u8) Error!void {
        const keep = try c.a.dupe(u8, payload);
        c.type_src.append(c.a, keep) catch return error.OutOfMemory;
        c.clearTypes();
        const objs = oms.decodeAll(c.a, keep) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.BadObject,
        };
        defer oms.freeAll(c.a, objs);
        for (objs) |o| {
            if (o.rid & 0x8000_0000 == 0) continue; // only instance objects are registered (DLL: RID & 0xC0000000 == 0x80000000)
            const k = oms.kindOfClass(o.class()) orelse continue;
            const num: u16 = @intCast((o.get(oms.aid.block_number) orelse continue).uint() orelse continue);
            const name = if (o.get(oms.aid.name)) |v| v.string() orelse "" else "";
            if (k == .db) {
                const vi = o.get(oms.aid.value_initial) orelse continue;
                const d = try c.a.create(Db);
                d.* = .{ .number = num, .rid = o.rid, .name = try c.a.dupe(u8, name), .init_classic = try c.a.dupe(u8, blobOf(vi, oms.tsb.classic)), .init_retain = try c.a.dupe(u8, blobOf(vi, oms.tsb.retain)), .init_volatile = try c.a.dupe(u8, blobOf(vi, oms.tsb.volatile_)) };
                d.desc_rid = @intCast((vi.member(oms.tsb.description_rid) orelse oms.Value{ .raw = &.{} }).uint() orelse 0);
                d.classic_retain = if (o.get(0xe16)) |v| (v.uint() orelse 0) != 0 else false;
                d.structure = if (o.get(0x1e35)) |v| v.uint() orelse 0 else 0;
                if (d.structure == 0) d.structure = (vi.member(6) orelse oms.Value{ .raw = &.{} }).uint() orelse 0;
                if (o.get(aid_retain_ranges)) |v| if (v.blob()) |rb| {
                    d.retain_ranges = try c.a.alloc(u32, rb.len / 4);
                    for (d.retain_ranges, 0..) |*x, i| x.* = std.mem.readInt(u32, rb[4 * i ..][0..4], .big);
                };
                try c.putDb(d);
            } else {
                const raw_code = (o.get(oms.aid.code) orelse continue).blob() orelse continue;
                // class-0x712 EncryptionData envelope (what SwLoader delivers for hardware-CPU identities and what PLCSIM
                // stores at rest): 'ef be ad de' | u32 total | u32 ver=1 | u32 n_sub | u32 algo | u32 flags | u32 0
                //                   | n_sub * { u64 key_id | u32 kind | u32 0 } | u32 s0_len | s0 | sections...
                // The vPLC decrypts the trailing id0/id1 sections with the session's mask schedule from the key
                // store (ZOMSP_KEY_STORE JSON, "masks" records keyed by s0+shape -- see decryptEnvelope). An
                // envelope without a schedule record stays in place: the compile rejects it, like an unknown key
                // on a real PLC. There is deliberately no cleartext fallback for encrypted objects.
                var plain_owned: ?[]u8 = null;
                defer if (plain_owned) |p| c.a.free(p);
                const code = blk: {
                    if (raw_code.len > 28 and std.mem.eql(u8, raw_code[0..4], &.{ 0xef, 0xbe, 0xad, 0xde })) {
                        const kid = envKeyID(raw_code);
                        if (decryptEnvelope(c.a, raw_code, c.mask_store)) |plain| {
                            plain_owned = plain;
                            std.debug.print("mc7cpu: 0x712 envelope {x:0>16}: decrypted {d} -> {d} bytes\n", .{ kid, raw_code.len, plain.len });
                            break :blk plain;
                        } else |e| {
                            std.debug.print("mc7cpu: 0x712 envelope {x:0>16}: NOT decrypted ({s}); block rejected\n", .{ kid, @errorName(e) });
                            break :blk raw_code;
                        }
                    } else break :blk raw_code;
                };
                const b = try c.a.create(Block);
                defer mem.normalizeConstStrings(b.consts); // assembler pools [n][chars][0] -> S7 [max][len][chars]; AX pools unchanged
                b.* = .{ .kind = k, .number = num, .rid = o.rid, .name = try c.a.dupe(u8, name), .code = try c.a.dupe(u8, code), .consts = try c.a.dupe(u8, if (o.get(oms.aid.long_constants)) |v| v.blob() orelse "" else ""), .callees = parseCalleeList(c.a, if (o.get(oms.aid.callee_list)) |v| v.blob() orelse "" else "") catch return error.BadCalleeList };
                if (o.get(oms.aid.pip)) |v| b.pip = @intCast(v.uint() orelse 0xffff);
                try c.putBlock(b);
            }
        }
    }
    fn blobOf(v: oms.Value, m: u32) []const u8 {
        return (v.member(m) orelse return "").blob() orelse "";
    }
    fn putBlock(c: *Cpu, b: *Block) Error!void {
        const t = &c.table[@intFromEnum(b.kind)];
        if (t.get(b.number)) |i| {
            c.freeBlock(c.blocks.items[i]);
            c.blocks.items[i] = b;
            return;
        }
        c.blocks.append(c.a, b) catch return error.OutOfMemory;
        t.put(c.a, b.number, c.blocks.items.len - 1) catch return error.OutOfMemory;
    }
    /// A re-downloaded DB with an unchanged structure keeps its actual values (TIA download without re-initialization; ASOM
    /// DB.KeepActualValues 4687 [D]); a changed one is laid out again from its new start values at the next startup.
    fn putDb(c: *Cpu, d: *Db) Error!void {
        const t = &c.table[@intFromEnum(Kind.db)];
        if (t.get(d.number)) |i| {
            const old = c.dbs.items[i];
            if (old.laid_out and sameStructure(old, d)) {
                d.work = old.work;
                d.retain = old.retain;
                d.volatile_ = old.volatile_;
                d.classic = old.classic;
                d.shadow = old.shadow;
                d.view_len = old.view_len;
                d.laid_out = true;
                std.mem.swap([]Member, &d.members, &old.members);
                old.work = &.{};
                old.shadow = &.{};
            }
            c.freeDb(old);
            c.dbs.items[i] = d;
            return;
        }
        c.dbs.append(c.a, d) catch return error.OutOfMemory;
        t.put(c.a, d.number, c.dbs.items.len - 1) catch return error.OutOfMemory;
    }

    /// Activation = the DLL's compile pass: FCs, then FBs, then OBs (callees before callers), each block without a handle.
    /// Returns the number of blocks the compiler rejected (they stay without a handle; starting one gives diag 8206).
    pub fn activate(c: *Cpu) Error!u32 {
        var rejected: u32 = 0;
        for ([_]Kind{ .fc, .fb, .ob }) |k| {
            for (c.blocks.items) |b| {
                if (b.kind != k or b.module != null) continue;
                const tab = c.a.alloc(compile.Callee, b.callees.len) catch return error.OutOfMemory;
                defer c.a.free(tab);
                for (b.callees, tab) |e, *t| t.* = .{ .hash = e.hash, .kind = e.tkind, .id = e.number };
                compile.callees = tab;
                defer compile.callees = null;
                b.module = backend.Module.load(c.a, c.backend_kind, b.code, b.consts) catch blk: {
                    rejected += 1;
                    std.debug.print("mc7cpu: compile reject {s}#{d}: status code={d} detail={d}, code_len={d}\n", .{ @tagName(b.kind), b.number, backend.last_reject.code, backend.last_reject.detail, b.code.len });
                    c.note(0x8000 | @as(u16, backend.last_reject.code), b.kind, b.number); // MC7+ compile error (status in the low byte)
                    break :blk null;
                };
            }
        }
        return rejected;
    }

    /// Lay out DB work memory over the z7 image.  `retain_img` (retain.o area, may be empty) restores retentive data (warm restart);
    /// everything else starts from the initial values (cold restart for an empty image).
    pub fn startup(c: *Cpu, flat: []u8, retain_img: []const u8, all: bool) Error!void {
        for (c.dbs.items) |d| {
            if (d.laid_out and !all) continue;
            d.laid_out = true;
            const base = mem.z7.db_start + @as(usize, d.number) * mem.z7.db_size;
            if (base + mem.z7.db_size > flat.len) return error.BadImage;
            const z = flat[base..][0..mem.z7.db_size];
            c.a.free(d.work);
            const vpad = (d.init_volatile.len + 3) & ~@as(usize, 3);
            d.work = c.a.alloc(u8, vpad + d.init_retain.len) catch return error.OutOfMemory;
            @memset(d.work, 0);
            d.volatile_ = d.work[0..d.init_volatile.len];
            d.retain = d.work[vpad..];
            @memcpy(d.volatile_, d.init_volatile);
            @memcpy(d.retain, d.init_retain);
            if (d.init_classic.len != 0) {
                d.classic = z[0..@min(d.init_classic.len, z.len)];
                @memcpy(d.classic, d.init_classic[0..d.classic.len]);
            } else d.classic = &.{};
            if (findRetain(retain_img, d.rid) orelse plcsimRetain(c, retain_img, d)) |r| {
                if (d.classic.len != 0 and d.retain_ranges.len != 0 and r.len == d.retainLen()) {
                    var p: usize = 0;
                    var i: usize = 0;
                    while (i + 1 < d.retain_ranges.len) : (i += 2) {
                        const off = d.retain_ranges[i];
                        const len = d.retain_ranges[i + 1];
                        if (off + len <= d.classic.len) @memcpy(d.classic[off..][0..len], r[p..][0..len]);
                        p += len;
                    }
                } else if (d.classic.len != 0 and d.classic_retain and r.len == d.classic.len) @memcpy(d.classic, r);
                if (d.retain.len != 0 and d.retain.len == r.len) @memcpy(d.retain, r);
            }
            if (d.optimized()) {
                c.a.free(d.members);
                d.members = &.{};
                if (parseMembers(c.a, c.type_src.items, d.desc_rid) catch null) |ms| d.members = ms;
                var vl: u32 = 0;
                for (d.members) |m| if (typeSize(m)) |s| {
                    vl = @max(vl, m.t_com + @max(s, 1));
                };
                d.view_len = @min(vl, mem.z7.db_size);
                c.a.free(d.shadow);
                d.shadow = c.a.alloc(u8, d.view_len) catch return error.OutOfMemory;
                @memset(z[0..d.view_len], 0);
                @memset(d.shadow, 0);
                c.publish(d, z);
            }
        }
        if (all) {
            @memset(&c.pii, 0);
            @memset(&c.piq, 0);
        }
    }

    fn sectionOf(d: *Db, s: Section) []u8 {
        return switch (s) {
            .classic => d.classic,
            .retain => d.retain,
            .volatile_ => d.volatile_,
        };
    }
    /// optimized DB -> z7 classic view (+ shadow).  A member whose z7 bytes differ from the shadow was written by a client after this
    /// cycle's absorb (another process can write the shm at any time): it is left as the client wrote it, shadow unchanged, so the next
    /// cycle's absorb takes it instead of this publish overwriting it.  (Byte-granular, no lock: a write racing this very member copy
    /// can still be lost; a z7 write lock or a host write queue would close that window.)
    fn publish(c: *Cpu, d: *Db, z: []u8) void {
        _ = c;
        for (d.members) |m| {
            const s = typeSize(m) orelse continue;
            const src = sectionOf(d, m.section);
            if (s == 0) {
                if (m.offset >= src.len or m.t_com >= d.view_len) continue;
                const mask = @as(u8, 1) << m.t_com_bit;
                if ((z[m.t_com] ^ d.shadow[m.t_com]) & mask != 0) continue; // pending client write
                const bit = (src[m.offset] >> m.bit) & 1;
                z[m.t_com] = if (bit != 0) z[m.t_com] | mask else z[m.t_com] & ~mask;
                d.shadow[m.t_com] = (d.shadow[m.t_com] & ~mask) | (z[m.t_com] & mask);
            } else {
                if (m.offset + s > src.len or m.t_com + s > d.view_len) continue;
                if (!std.mem.eql(u8, z[m.t_com..][0..s], d.shadow[m.t_com..][0..s])) continue; // pending client write
                @memcpy(z[m.t_com..][0..s], src[m.offset..][0..s]);
                @memcpy(d.shadow[m.t_com..][0..s], src[m.offset..][0..s]);
            }
        }
    }
    /// z7 classic view -> optimized DB, for every member whose published bytes were changed from the z7 side
    fn absorb(c: *Cpu, d: *Db, z: []u8) void {
        _ = c;
        for (d.members) |m| {
            const s = typeSize(m) orelse continue;
            const dst = sectionOf(d, m.section);
            if (s == 0) {
                if (m.offset >= dst.len or m.t_com >= d.view_len) continue;
                const mask = @as(u8, 1) << m.t_com_bit;
                if ((z[m.t_com] ^ d.shadow[m.t_com]) & mask == 0) continue;
                const b = @as(u8, 1) << m.bit;
                dst[m.offset] = if (z[m.t_com] & mask != 0) dst[m.offset] | b else dst[m.offset] & ~b;
                d.shadow[m.t_com] = (d.shadow[m.t_com] & ~mask) | (z[m.t_com] & mask);
            } else {
                if (m.offset + s > dst.len or m.t_com + s > d.view_len) continue;
                if (std.mem.eql(u8, z[m.t_com..][0..s], d.shadow[m.t_com..][0..s])) continue;
                @memcpy(dst[m.offset..][0..s], z[m.t_com..][0..s]);
                @memcpy(d.shadow[m.t_com..][0..s], z[m.t_com..][0..s]);
            }
        }
    }

    /// One program cycle on the z7 image: take z7-side DB writes, PII <- I, run every program-cycle OB (OB1 and OB >= 123, in number
    /// order - the S7-1200/1500 rule), Q <- PIQ, publish optimized DBs.
    pub fn scan(c: *Cpu, flat: []u8) Error!ScanStat {
        if (flat.len < mem.z7.db_start) return error.BadImage;
        c.stat = .{};
        for (c.dbs.items) |d| if (d.optimized()) c.absorb(d, c.z7db(flat, d.number));
        @memcpy(c.pii[0..c.pi_bytes], flat[mem.z7.inputs..][0..c.pi_bytes]);
        var nums: std.ArrayList(u16) = .empty;
        defer nums.deinit(c.a);
        var it = c.table[@intFromEnum(Kind.ob)].keyIterator();
        while (it.next()) |n| if (n.* == 1 or n.* >= 123) nums.append(c.a, n.*) catch return error.OutOfMemory;
        std.mem.sort(u16, nums.items, {}, std.sort.asc(u16));
        for (nums.items) |n| c.runOb(flat, c.findBlock(.ob, n).?);
        @memcpy(flat[mem.z7.outputs..][0..c.pi_bytes], c.piq[0..c.pi_bytes]);
        for (c.dbs.items) |d| if (d.optimized()) c.publish(d, c.z7db(flat, d.number));
        return c.stat;
    }
    fn z7db(_: *Cpu, flat: []u8, n: u16) []u8 {
        return flat[mem.z7.db_start + @as(usize, n) * mem.z7.db_size ..][0..mem.z7.db_size];
    }
    fn note(c: *Cpu, code: u16, k: Kind, n: u16) void {
        c.diag_total += 1;
        if (c.diag.items.len >= 256) _ = c.diag.orderedRemove(0);
        c.diag.append(c.a, .{ .code = code, .kind = k, .number = n }) catch {};
    }

    /// Run an extra code module with this CPU's DBs, process image and type objects (tests and tools): a frame of `frame_bytes`.
    pub fn runModule(c: *Cpu, flat: []u8, module: *backend.Module) vm.Result {
        const frame = c.a.alloc(u8, c.frame_bytes) catch return .{ .rlo = false, .fault = error.OutOfRange, .steps = 0 };
        defer c.a.free(frame);
        @memset(frame, 0);
        var m = mem.Memory.fromZ7(flat, frame);
        m.input = c.pii[0..];
        m.output = c.piq[0..];
        var blk = Block{ .kind = .fc, .number = 0, .rid = 0, .name = &.{}, .code = &.{}, .consts = &.{}, .callees = &.{} };
        var f = Frame{ .cpu = c, .block = &blk, .flat = flat };
        f.host = .{ .ctx = &f, .resolve = Frame.resolve, .run = Frame.run, .grant = Frame.grant, .sys = Frame.sys, .type_size = Frame.typeSizeHook, .type_layout = Frame.typeLayoutHook, .db_window = Frame.dbWindowHook, .start_values = Frame.startValuesHook };
        m.call_host = &f.host;
        var ctx = vm.Ctx{ .mem = &m };
        return module.run(&ctx, c.steps_per_block);
    }

    fn runOb(c: *Cpu, flat: []u8, b: *Block) void {
        const module = if (b.module) |*m| m else {
            c.note(8206, b.kind, b.number); // DLL: sub_1022E6B0(.., 8206) "block not loadable"
            return;
        };
        const frame = c.a.alloc(u8, c.frame_bytes) catch return;
        defer c.a.free(frame);
        @memset(frame, 0);
        var m = mem.Memory.fromZ7(flat, frame);
        m.consts = b.consts; // area 0x08: the block's LongConstants (unbound -> a string-constant read aborts the block, DLL-like)
        m.input = c.pii[0..];
        m.output = c.piq[0..];
        var f = Frame{ .cpu = c, .block = b, .flat = flat };
        f.host = .{ .ctx = &f, .resolve = Frame.resolve, .run = Frame.run, .grant = Frame.grant, .sys = Frame.sys, .type_size = Frame.typeSizeHook, .type_layout = Frame.typeLayoutHook, .db_window = Frame.dbWindowHook, .start_values = Frame.startValuesHook };
        m.call_host = &f.host;
        var ctx = vm.Ctx{ .mem = &m };
        const r = module.run(&ctx, c.steps_per_block);
        c.stat.obs += 1;
        c.stat.steps += r.steps;
        if (r.aborted) c.note(9516, b.kind, b.number); // block ended by a program error (DLL err 9516 class)
        if (r.fault != null) {
            c.stat.faults += 1;
            c.note(0x2521, b.kind, b.number); // run-time error in the block
        }
    }

    /// Retentive data as a retain.o area: [u32 BE DB RID][u32 LE len][blob] per DB with retentive data, 0xFF-filled (erased flash)
    /// to `area` bytes.  One-DB layout = PLCSIM's [P]; the id field and the multi-DB concatenation are the vPLC's choice [I].
    pub fn retainImage(c: *Cpu, out: []u8) usize {
        @memset(out, 0xff);
        var p: usize = 0;
        for (c.dbs.items) |d| {
            const n: usize = if (d.retain.len != 0) d.retain.len else if (d.retain_ranges.len != 0) d.retainLen() else if (d.classic_retain) d.classic.len else continue;
            if (p + 8 + n > out.len) break;
            std.mem.writeInt(u32, out[p..][0..4], d.rid, .big);
            std.mem.writeInt(u32, out[p + 4 ..][0..4], @intCast(n), .little);
            const dst = out[p + 8 ..][0..n];
            if (d.retain.len != 0) @memcpy(dst, d.retain) else if (d.retain_ranges.len != 0) {
                var q: usize = 0;
                var i: usize = 0;
                while (i + 1 < d.retain_ranges.len) : (i += 2) {
                    const off = d.retain_ranges[i];
                    const len = d.retain_ranges[i + 1];
                    if (off + len <= d.classic.len) @memcpy(dst[q..][0..len], d.classic[off..][0..len]);
                    q += len;
                }
            } else @memcpy(dst, d.classic);
            p += 8 + ((n + 3) & ~@as(usize, 3));
        }
        return p;
    }
    fn plcsimLen(x: *const Db) usize {
        if (x.retain_ranges.len != 0) return x.retainLen();
        if (x.classic_retain) return x.init_classic.len;
        return x.init_retain.len;
    }
    /// true when `rec` (a record-2 payload) is in PLCSIM's layout for the DBs installed now (see plcsimRetain)
    pub fn isPlcsimRetain(c: *Cpu, rec: []const u8) bool {
        if (rec.len < 8) return false;
        const first = std.mem.readInt(u32, rec[0..4], .big);
        var sum: usize = 0;
        for (c.dbs.items) |x| {
            if (x.rid == first) return false;
            sum += plcsimLen(x);
        }
        if (sum == 0) return std.mem.readInt(u32, rec[0..4], .little) == plcsim_empty_crc and std.mem.readInt(u32, rec[4..8], .little) == 0;
        return std.mem.readInt(u32, rec[4..8], .little) == sum;
    }
    /// no retentive block: the DLL's CRC keeps its initial value 0x04C11DB7 (stored little-endian: b7 1d c1 04) [D]
    pub const plcsim_empty_crc: u32 = 0x04C11DB7;
    pub fn hasRetentive(c: *Cpu) bool {
        for (c.dbs.items) |x| if (plcsimLen(x) != 0) return true;
        return false;
    }
    /// Record 2 in PLCSIM's layout: the 4 header bytes `crc` (taken over from PLCSIM's file: the DLL's CRC covers the retentive
    /// blocks' owner objects, not the data, so it stays valid while the same DBs are installed) | u32 LE total | data in DB order.
    pub fn retainImagePlcsim(c: *Cpu, out: []u8, crc: [4]u8) usize {
        @memset(out, 0xff);
        var order: std.ArrayList(*Db) = .empty;
        defer order.deinit(c.a);
        for (c.dbs.items) |d| if (plcsimLen(d) != 0) order.append(c.a, d) catch return 0;
        std.mem.sort(*Db, order.items, {}, struct {
            fn lt(_: void, x: *Db, y: *Db) bool {
                return x.number < y.number;
            }
        }.lt);
        var p: usize = 8;
        for (order.items) |d| {
            const n = plcsimLen(d);
            if (p + n > out.len) break;
            const dst = out[p..][0..n];
            if (d.retain.len != 0) @memcpy(dst, d.retain) else if (d.retain_ranges.len != 0) {
                var q: usize = 0;
                var i: usize = 0;
                while (i + 1 < d.retain_ranges.len) : (i += 2) {
                    const off = d.retain_ranges[i];
                    const len = d.retain_ranges[i + 1];
                    if (off + len <= d.classic.len) @memcpy(dst[q..][0..len], d.classic[off..][0..len]);
                    q += len;
                }
            } else @memcpy(dst, d.classic);
            p += n;
        }
        @memcpy(out[0..4], &crc);
        std.mem.writeInt(u32, out[4..8], @intCast(p - 8), .little);
        return p;
    }
};
/// PLCSIM's record 2 [D] (vPLC DLL RetentiveBlockList, sub_1018C890 / serializer above it): u32 CRC (MSB-first CRC-32, poly
/// 0x04C11DB7, init 0x04C11DB7, no final xor, over a 9-byte field at +336 of every retentive block's owner object - field not
/// identified) | u32 LE total length | the blocks' retain data concatenated in list order.  The list is sorted by its u16 keys; the
/// split below assumes DB-number order [I].  Only used when no vPLC [RID][len][blob] entry matches and the total length equals the sum
/// of the installed DBs' retain lengths.  The CRC is not checked (its input is unknown).
fn plcsimRetain(c: *Cpu, img: []const u8, d: *Db) ?[]const u8 {
    if (img.len < 8) return null;
    const total = std.mem.readInt(u32, img[4..8], .little);
    if (8 + @as(usize, total) > img.len) return null;
    const len = Cpu.plcsimLen;
    var sum: usize = 0;
    var before: usize = 0;
    for (c.dbs.items) |x| {
        sum += len(x);
        if (x.number < d.number) before += len(x);
    }
    if (sum != total or len(d) == 0) return null;
    return img[8 + before ..][0..len(d)];
}

fn findRetain(img: []const u8, rid: u32) ?[]const u8 {
    var p: usize = 0;
    while (p + 8 <= img.len) {
        const id = std.mem.readInt(u32, img[p..][0..4], .big);
        if (id == 0xffff_ffff) return null;
        const n = std.mem.readInt(u32, img[p + 4 ..][0..4], .little);
        if (p + 8 + n > img.len) return null;
        if (id == rid) return img[p + 8 ..][0..n];
        p += 8 + ((n + 3) & ~@as(usize, 3));
    }
    return null;
}

/// Per-call-level host context: which block is running (its CalleeList resolves CALL_INDEX / NADDR_INDEX_GRANT).
const Frame = struct {
    cpu: *Cpu,
    block: *Block,
    flat: []u8,
    depth: u32 = 0,
    host: mem.CallHost = undefined,

    fn entry(f: *Frame, idx: u32, hash: u32) ?Callee {
        if (idx >= f.block.callees.len) return null;
        const e = f.block.callees[idx];
        return if (e.hash == hash) e else null;
    }
    fn resolve(ctx: ?*anyopaque, idx: u32, hash: u32, tid: u32) bool {
        _ = tid;
        const f: *Frame = @ptrCast(@alignCast(ctx.?));
        const e = f.entry(idx, hash) orelse return false;
        const k = kindOfTable(e.tkind) orelse return false;
        return f.cpu.findBlock(k, e.number) != null; // DLL: unknown callee -> error 0x253e
    }
    fn run(ctx: ?*anyopaque, caller: *mem.Memory, rlo: bool, idx: u32) mem.CallError!bool {
        const f: *Frame = @ptrCast(@alignCast(ctx.?));
        if (f.depth >= f.cpu.max_depth or idx >= f.block.callees.len) return error.Abort;
        const e = f.block.callees[idx];
        const tb = f.cpu.findBlock(kindOfTable(e.tkind) orelse return error.Abort, e.number) orelse return error.Abort;
        const module = if (tb.module) |*m| m else {
            f.cpu.note(8206, tb.kind, tb.number);
            return error.Abort;
        };
        const local = f.cpu.a.alloc(u8, f.cpu.frame_bytes) catch return error.Abort;
        defer f.cpu.a.free(local);
        @memset(local, 0);
        var m = caller.*; // same data areas; fresh frame + slots, callee @SB = caller @SC, callee @PB = caller @PC (calls.zig model)
        m.local = local;
        m.consts = tb.consts;
        @memset(&m.native, 0);
        @memcpy(m.native[mem.sb_base..][0..mem.sc_len], caller.native[mem.sc_base..][0..mem.sc_len]);
        for (0..128) |i| {
            m.pslots[128 + i] = .{};
            m.pslots[i] = caller.pslots[256 + i];
            m.pslots[256 + i] = .{};
        }
        m.call = .{};
        var child = Frame{ .cpu = f.cpu, .block = tb, .flat = f.flat, .depth = f.depth + 1 };
        child.host = .{ .ctx = &child, .resolve = resolve, .run = run, .grant = grant, .sys = sys, .type_size = typeSizeHook, .type_layout = typeLayoutHook, .db_window = dbWindowHook, .start_values = startValuesHook };
        m.call_host = &child.host;
        var cc = vm.Ctx{ .mem = &m, .rlo = rlo };
        const r = module.run(&cc, f.cpu.steps_per_block);
        f.cpu.stat.calls += 1;
        f.cpu.stat.steps += r.steps;
        if (r.aborted) f.cpu.note(9516, tb.kind, tb.number);
        if (r.fault) |flt| return flt;
        @memcpy(caller.native[mem.sc_base..][0..mem.sc_len], m.native[mem.sb_base..][0..mem.sc_len]);
        caller.sg = m.sg;
        caller.f_ctx = m.f_ctx;
        return r.rlo;
    }
    fn typeSizeHook(ctx: ?*anyopaque, id: u32) ?usize {
        const f: *Frame = @ptrCast(@alignCast(ctx.?));
        const t = f.cpu.typeInfo(id) orelse return null;
        return t.size;
    }
    fn typeLayoutHook(ctx: ?*anyopaque, id: u32, classic: bool) ?mem.TypeLayout {
        const f: *Frame = @ptrCast(@alignCast(ctx.?));
        const t = f.cpu.typeInfo(id) orelse return null;
        return if (classic) .{ .size = t.csize, .leaves = t.cleaves } else .{ .size = t.size, .leaves = t.leaves };
    }
    /// the DB whose memory holds `dest`, and its initial value (ValueInitial) at the same offset
    fn startValuesHook(ctx: ?*anyopaque, dest: []const u8) ?[]const u8 {
        const f: *Frame = @ptrCast(@alignCast(ctx.?));
        const p = @intFromPtr(dest.ptr);
        for (f.cpu.dbs.items) |d| {
            const parts = [_]struct { mem: []u8, init: []const u8 }{
                .{ .mem = d.classic, .init = d.init_classic },
                .{ .mem = d.volatile_, .init = d.init_volatile },
                .{ .mem = d.retain, .init = d.init_retain },
            };
            for (parts) |pt| {
                const b = @intFromPtr(pt.mem.ptr);
                if (pt.mem.len == 0 or p < b or p + dest.len > b + pt.mem.len) continue;
                const off = p - b;
                if (off + dest.len > pt.init.len) return null;
                return pt.init[off..][0..dest.len];
            }
        }
        return null;
    }
    fn dbWindowHook(ctx: ?*anyopaque, n: u16) ?[]u8 {
        const f: *Frame = @ptrCast(@alignCast(ctx.?));
        const d = f.cpu.findDb(n) orelse return null;
        return d.window();
    }
    /// System blocks implemented by the CPU (not the VM core): Program_Alarm SFB 108 [I: parameter subset SIG / Error / Status; instance
    /// byte 0 bit 0 keeps the last SIG].  Calls.py slot ABI: SIG = SlotBit.0, Error = SlotBit.1, Status = Slot16.0, instance @PC.4.
    fn sys(ctx: ?*anyopaque, m: *mem.Memory, sfb: bool, number: u16) mem.CallError!bool {
        const f: *Frame = @ptrCast(@alignCast(ctx.?));
        if (sfb and number == 108) {
            const inst = m.pc(4) orelse return error.BadOperand;
            if (inst.len < 1) return error.OutOfRange;
            const sig = m.scGetBit(0);
            const prev = inst[0] & 1 != 0;
            if (sig != prev) {
                inst[0] = (inst[0] & 0xfe) | @intFromBool(sig);
                const base = @intFromPtr(f.flat.ptr);
                const p = @intFromPtr(inst.ptr);
                const key: u32 = if (p >= base and p < base + f.flat.len) @intCast(p - base) else @truncate(p);
                f.cpu.alarm_events.append(f.cpu.a, .{ .key = key, .state = sig, .ms = vm.nowMsPub() }) catch {};
            }
            m.scSetBit(1, false);
            m.scSet(u16, 0, 0);
            return true;
        }
        f.cpu.note(0x253f, if (sfb) .fb else .fc, number); // DLL: system block not found
        return false;
    }
    /// NADDR_INDEX_GRANT: CalleeList[idx] names an (instance) DB; grant its work-memory window.
    fn grant(ctx: ?*anyopaque, idx: u32, hash: u32) ?[]u8 {
        const f: *Frame = @ptrCast(@alignCast(ctx.?));
        const e = f.entry(idx, hash) orelse {
            f.cpu.note(0x253e, f.block.kind, f.block.number); // callee table entry / hash mismatch
            return null;
        };
        if (kindOfTable(e.tkind) != .db) return null;
        const d = f.cpu.findDb(e.number) orelse {
            f.cpu.note(0x253e, .db, e.number); // instance DB not loaded
            return null;
        };
        return d.window();
    }
};

test "cpu: identity hash matches OB123's CALL_INDEX / NADDR_INDEX_GRANT operands" {
    // loadable.dat identities (stored order) -> reversed -> DLL hash == operand in the code
    const cases = [_]struct { id: [8]u8, h: u32 }{
        .{ .id = .{ 0x10, 0xf1, 0xd7, 0xfa, 0x3b, 0x42, 0x08, 0x75 }, .h = 0x96fc5f08 },
        .{ .id = .{ 0x88, 0x84, 0xf2, 0x31, 0x68, 0x4e, 0x06, 0xe8 }, .h = 0x76104e25 },
        .{ .id = .{ 0x9c, 0x1b, 0x07, 0xe7, 0xb3, 0xdb, 0x76, 0x9d }, .h = 0x52e81dce },
    };
    for (cases) |cs| {
        var r = cs.id;
        std.mem.reverse(u8, &r);
        try std.testing.expectEqual(cs.h, identityHash(r));
    }
}

test "callee list with and without the zero terminator" {
    const a = std.testing.allocator;
    const rec = [_]u8{ 2, 0, 0, 1, 0x57, 0xa6, 0x7c, 0x65, 0x31, 0x39, 0x02, 0x3d };
    const bare = [_]u8{ 0, 0, 0, 12 } ++ rec;
    const ended = [_]u8{ 0, 0, 0, 24 } ++ rec ++ @as([12]u8, @splat(0));
    for ([_][]const u8{ &bare, &ended }) |b| {
        const l = try parseCalleeList(a, b);
        defer a.free(l);
        try std.testing.expectEqual(@as(usize, 1), l.len);
        try std.testing.expectEqual(@as(u16, 1), l[0].number);
    }
    const none = try parseCalleeList(a, &.{ 0, 0, 0, 0 });
    defer a.free(none);
    try std.testing.expectEqual(@as(usize, 0), none.len);
    try std.testing.expectError(error.BadCalleeList, parseCalleeList(a, &.{ 0, 0, 0, 24, 2 }));
}
