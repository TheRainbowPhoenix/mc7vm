//! Template selection (port of zymatik.mc7plus.templates.select_template, verified against the real compiler).
const std = @import("std");
const tmpl = @import("gen/tmpl.zig");

pub fn typeCode(t: u8) ?u8 {
    for (tmpl.dll_type_code) |e| if (e.t == t) return e.code;
    // compare-only selector codes, recovered from the DLL's compile of LD_CMP :<type> (template 408 / 438 / 468 / 398) [T]
    return switch (t) {
        80, 38 => 18, // Offset (decoded type 38)
        60 => 19, // ARef
        20 => 20, // Pointer
        22 => 21, // Any (EQ / NE only)
        62 => 30, // WString (the String / WString codings of the STR_* rows)
        else => null,
    };
}

/// The IEC counter/convert family (CD_IEC, CU_IEC, CV, PV) keys its selector with a second code space.
pub fn altTypeCode(t: u8) ?u8 {
    const T = @import("decode.zig").OT;
    return switch (t) {
        T.SInt => 38,
        T.USInt => 39,
        T.Int => 40,
        T.UInt => 41,
        T.DInt => 42,
        T.UDInt => 43,
        else => null,
    };
}

/// an operand type whose selector code is `code` (inverse of typeCode; used for ops where the DLL ignores the real type)
pub fn codeToType(code: u8) ?u8 {
    for (tmpl.dll_type_code) |e| if (e.code == code) return e.t;
    return null;
}

fn lookup(row: *const tmpl.Row, code: ?u8, cond_class: ?u8) ?i32 {
    for (row.sel) |s| {
        if (code != null and s.code == code.? and (s.id != 0 or s.sub.len > 0)) {
            if (s.sub.len > 0) {
                for (s.sub) |kv| {
                    if (cond_class == null or kv[0] == cond_class.?) return kv[1];
                }
                return -1;
            }
            return @intCast(s.id);
        }
    }
    return null;
}

/// Template id the real emitter would pick.  null = operator has no selector (other mechanism);
/// -1 = no template for that type (the real compiler rejects the program).
pub fn selectTemplate(row: *const tmpl.Row, optype: ?u8, optype2: ?u8, cond_class: ?u8) ?i32 {
    if (row.imm >= 0) return row.imm;
    const code: ?u8 = if (optype) |t| typeCode(t) else null;
    if (row.sel.len > 0) {
        if (lookup(row, code, cond_class)) |v| return v;
        if (optype) |t| if (altTypeCode(t)) |c2| if (lookup(row, c2, cond_class)) |v| return v;
        return -1;
    }
    if (row.sel3.len > 0) {
        const code2: ?u8 = if (optype2) |t| typeCode(t) else null;
        for (row.sel3) |tr| {
            if (code != null and tr[0] == code.? and (code2 == null or tr[1] == code2.?)) return tr[2];
        }
        return -1;
    }
    return null;
}
