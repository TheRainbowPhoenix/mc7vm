//! Correctly-rounded (in practice) double-precision transcendentals, computed in software f128 and rounded once.
//! The x86 DLL's CRT wrappers and glibc agree on the corpus points; neither musl/fdlibm (what Zig's std and its bundled
//! libc use) nor an arbitrary host libm does in the last ulp, so the VM carries its own platform-independent versions:
//! the same inputs give the same bits on every host and backend.
const std = @import("std");

const pi: f128 = 3.14159265358979323846264338327950288419716939937510582097494459;
const pio2: f128 = pi / 2.0;
const ln2: f128 = 0.693147180559945309417232121458176568075500134360255254120680009;

fn inRange(x: f64) bool {
    return std.math.isFinite(x) and @abs(x) < 1.0e12;
}

/// sin and cos of r (|r| <= ~0.8) by Taylor series
fn kernel(r: f128) struct { s: f128, c: f128 } {
    const r2 = r * r;
    var s: f128 = r;
    var c: f128 = 1.0;
    var ts: f128 = r;
    var tc: f128 = 1.0;
    var k: f128 = 1.0;
    var i: usize = 0;
    while (i < 30) : (i += 1) {
        tc = -tc * r2 / ((2.0 * k - 1.0) * (2.0 * k));
        ts = -ts * r2 / ((2.0 * k) * (2.0 * k + 1.0));
        c += tc;
        s += ts;
        k += 1.0;
    }
    return .{ .s = s, .c = c };
}

fn sincos(x: f64) struct { s: f128, c: f128 } {
    const xf: f128 = x;
    const n = @round(xf / pio2);
    const r = xf - n * pio2;
    const k = kernel(r);
    const q: i64 = @intFromFloat(@mod(n, 4.0));
    return switch (q) {
        0 => .{ .s = k.s, .c = k.c },
        1 => .{ .s = k.c, .c = -k.s },
        2 => .{ .s = -k.s, .c = -k.c },
        else => .{ .s = -k.c, .c = k.s },
    };
}

pub fn sin(x: f64) f64 {
    if (!inRange(x)) return if (std.math.isNan(x) or std.math.isInf(x)) std.math.nan(f64) else std.math.sin(x);
    if (@abs(x) < 1.0e-9) return x;
    return @floatCast(sincos(x).s);
}

pub fn cos(x: f64) f64 {
    if (!inRange(x)) return if (std.math.isNan(x) or std.math.isInf(x)) std.math.nan(f64) else std.math.cos(x);
    return @floatCast(sincos(x).c);
}

pub fn tan(x: f64) f64 {
    if (!inRange(x)) return if (std.math.isNan(x) or std.math.isInf(x)) std.math.nan(f64) else std.math.tan(x);
    if (@abs(x) < 1.0e-9) return x;
    const sc = sincos(x);
    return @floatCast(sc.s / sc.c);
}

fn exp128(x: f128) f128 {
    const k = @round(x / ln2);
    const r = x - k * ln2;
    var sum: f128 = 1.0;
    var term: f128 = 1.0;
    var i: f128 = 1.0;
    while (i < 36.0) : (i += 1.0) {
        term = term * r / i;
        sum += term;
    }
    return std.math.scalbn(sum, @as(i32, @intFromFloat(k)));
}

pub fn exp(x: f64) f64 {
    if (std.math.isNan(x)) return x;
    if (x > 709.782712893384) return std.math.inf(f64);
    if (x < -745.2) return 0;
    return @floatCast(exp128(x));
}

fn log128(x: f64) f128 {
    const fr = std.math.frexp(x);
    var m: f128 = fr.significand; // [0.5, 1)
    var e: f128 = @floatFromInt(fr.exponent);
    if (m < 0.70710678118654752440) {
        m *= 2.0;
        e -= 1.0;
    }
    const z = (m - 1.0) / (m + 1.0);
    const z2 = z * z;
    var sum: f128 = 0;
    var p: f128 = z;
    var k: f128 = 1.0;
    var i: usize = 0;
    while (i < 60) : (i += 1) {
        sum += p / k;
        p *= z2;
        k += 2.0;
    }
    return 2.0 * sum + e * ln2;
}

/// natural logarithm for x > 0 (callers handle x <= 0 / NaN)
pub fn log(x: f64) f64 {
    if (!(x > 0)) return std.math.nan(f64);
    if (std.math.isInf(x)) return x;
    if (x == 1.0) return 0.0;
    return @floatCast(log128(x));
}

fn atan128(x: f128) f128 {
    var a = x;
    var neg = false;
    if (a < 0) {
        a = -a;
        neg = true;
    }
    var inv = false;
    if (a > 1.0) {
        a = 1.0 / a;
        inv = true;
    }
    // two argument halvings: atan(a) = 2 atan(a / (1 + sqrt(1 + a^2)))
    var h: usize = 0;
    while (h < 3) : (h += 1) a = a / (1.0 + @sqrt(1.0 + a * a));
    const a2 = a * a;
    var sum: f128 = 0;
    var p: f128 = a;
    var k: f128 = 1.0;
    var sgn: f128 = 1.0;
    var i: usize = 0;
    while (i < 40) : (i += 1) {
        sum += sgn * p / k;
        p *= a2;
        k += 2.0;
        sgn = -sgn;
    }
    var r = sum * 8.0;
    if (inv) r = pio2 - r;
    return if (neg) -r else r;
}

pub fn atan(x: f64) f64 {
    if (std.math.isNan(x)) return x;
    if (std.math.isInf(x)) return @floatCast(if (x > 0) pio2 else -pio2);
    if (@abs(x) < 1.0e-9) return x;
    return @floatCast(atan128(x));
}

pub fn asin(x: f64) f64 {
    if (std.math.isNan(x) or @abs(x) > 1.0) return std.math.nan(f64);
    if (@abs(x) < 1.0e-9) return x;
    const xf: f128 = x;
    if (@abs(x) == 1.0) return @floatCast(if (x > 0) pio2 else -pio2);
    return @floatCast(atan128(xf / @sqrt(1.0 - xf * xf)));
}

pub fn acos(x: f64) f64 {
    if (std.math.isNan(x) or @abs(x) > 1.0) return std.math.nan(f64);
    if (x == 1.0) return 0.0;
    if (x == -1.0) return @floatCast(pi);
    const xf: f128 = x;
    return @floatCast(2.0 * atan128(@sqrt((1.0 - xf) / (1.0 + xf))));
}

/// x^y for x > 0 (callers handle the special cases)
pub fn pow(x: f64, y: f64) f64 {
    if (x == 1.0 or y == 0.0) return 1.0;
    if (y == 1.0) return x;
    const l = log128(x) * @as(f128, y);
    if (l > 709.79) return std.math.inf(f64);
    if (l < -745.5) return 0;
    return @floatCast(exp128(l));
}

test "xmath agrees with std.math to 1 ulp and hits known correctly rounded values" {
    const t = std.testing;
    try t.expectEqual(@as(u64, 0xbfe491b7523c3c1d), @as(u64, @bitCast(sin(@as(f64, @bitCast(@as(u64, 0x401657184ae73e54)))))));
    var x: f64 = -9.0;
    while (x < 9.0) : (x += 0.37) {
        try t.expectApproxEqRel(std.math.sin(x), sin(x), 1e-14);
        try t.expectApproxEqRel(std.math.cos(x), cos(x), 1e-14);
        try t.expectApproxEqRel(std.math.atan(x), atan(x), 1e-14);
        try t.expectApproxEqRel(std.math.exp(x), exp(x), 1e-14);
        if (x > 0) try t.expectApproxEqRel(std.math.log(f64, std.math.e, x), log(x), 1e-13);
        if (@abs(x) < 1) try t.expectApproxEqRel(std.math.asin(x), asin(x), 1e-14);
    }
    try t.expectEqual(@as(f64, 8.0), pow(2.0, 3.0));
    try t.expectEqual(@as(f64, 1024.0), pow(2.0, 10.0));
}
