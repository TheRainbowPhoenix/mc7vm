//! TIS (test and installation) jobs: the watch-table monitor and modify jobs an engineering client creates under its session.
//!
//! Object model [P: decrypted TIA <-> PLCSIM 1517 captures; D: PlcSim VariableService/Tis, AX.Simatic.Monitor/TIS]:
//!   - TisMonitorJob_N / TisModifyJob_N, class 2709, created under the session. 2693 request (TIS token string), 2694 trigger.
//!   - the client creates a Subscription (1001) with a TisSubscriptionRef child (class 2712, link 2697 -> job, 2711 credit) and
//!     subscribes the job attributes 2688 (enabled actual), 2692 (notification credit) and 2695 (result) through 1048.
//!   - SetMultiVariables (2687 := true on the job, 2711 := 1 on the reference) arms the job; it runs once (single shot trigger)
//!     and the subscription sends one notification carrying every subscribed job attribute plus the reference section.
//!   - GetLink(TIS subsystem 0x0b, 2699) lists the jobs.
//! The job itself (reading or writing the addressed operands and building the result buffer) is executed by the host through
//! `ExecFn` because only the host knows the CPU memory.
const std = @import("std");

pub const class_job: u32 = 2709;
pub const class_reference: u32 = 2712;
pub const max_jobs = 4;
pub const max_request = 4096;
pub const max_result = 8192;

/// Execute one TIS job: request = the 2693 token string, trigger = 2694. Writes the result buffer (header, values, validity
/// flags, sequence number) and returns its length, or a negative value when the job cannot run.
pub const ExecFn = *const fn (user: ?*anyopaque, request: [*]const u8, request_len: usize, trigger: [*]const u8, trigger_len: usize, result: [*]u8, result_cap: usize) callconv(.c) isize;

pub const Job = struct {
    rid: u32 = 0,
    name: [96]u8 = undefined,
    name_len: u8 = 0,
    request: [max_request]u8 = undefined,
    request_len: u16 = 0,
    trigger: [64]u8 = undefined,
    trigger_len: u8 = 0,
    /// 2687 enabled (configured) / 2688 enabled (actual)
    enabled: bool = false,
    active: bool = false,
    /// 2695 result buffer, sized by the request's TisRequest token
    result: [max_result]u8 = undefined,
    result_len: u16 = 0,
    /// 3626 change counter
    changes: u32 = 0,
    /// TisSubscriptionRef: its rid, the subscription it belongs to and its credit (2711)
    reference: u32 = 0,
    subscription: u32 = 0,
    credit: u8 = 0,
    fired: bool = false,

    /// result buffer size from the request's leading TisRequest token (0x40 | length coding, big-endian value) [D]
    pub fn resultSize(self: *const Job) usize {
        const request = self.request[0..self.request_len];
        if (request.len == 0 or request[0] & 0xfc != 0x40) return 0;
        const n = @as(usize, request[0] & 3) + 1;
        if (request.len < 1 + n) return 0;
        var size: usize = 0;
        for (request[1 .. 1 + n]) |b| size = size << 8 | b;
        return @min(size, max_result);
    }
    /// job type from the trigger (0x11 single shot, job type, 0, job number, session, event) or the request's JobType token
    pub fn jobType(self: *const Job) u8 {
        if (self.trigger_len >= 2) return self.trigger[1];
        return 1;
    }
    pub fn singleShot(self: *const Job) bool {
        return self.trigger_len == 0 or self.trigger[0] == 0x11;
    }
};

pub fn find(jobs: []Job, rid: u32) ?*Job {
    if (rid == 0) return null;
    for (jobs) |*job| if (job.rid == rid) return job;
    return null;
}
pub fn findReference(jobs: []Job, rid: u32) ?*Job {
    if (rid == 0) return null;
    for (jobs) |*job| if (job.rid != 0 and job.reference == rid) return job;
    return null;
}
pub fn forSubscription(jobs: []Job, subscription: u32) ?*Job {
    if (subscription == 0) return null;
    for (jobs) |*job| if (job.rid != 0 and job.subscription == subscription) return job;
    return null;
}

/// Run the job once when it is enabled and its reference has credit. Returns true when a notification is due.
pub fn run(job: *Job, exec: ?ExecFn, user: ?*anyopaque) bool {
    if (!job.enabled or job.credit == 0 or job.subscription == 0) return false;
    job.active = true;
    const size = job.resultSize();
    var produced: usize = size;
    if (exec) |f| {
        const n = f(user, &job.request, job.request_len, &job.trigger, job.trigger_len, &job.result, size);
        if (n >= 0) produced = @intCast(@min(@as(usize, @intCast(n)), size)) else produced = 0;
    } else {
        // no host: header only (job type, abort 0, job number, session) and invalid values
        @memset(job.result[0..size], 0);
        if (size >= 8 and job.trigger_len >= 9) {
            job.result[0] = job.trigger[1];
            @memcpy(job.result[2..8], job.trigger[3..9]);
        }
    }
    job.result_len = @intCast(produced);
    job.changes +%= 1;
    job.credit -= 1;
    job.fired = true;
    if (job.singleShot()) {
        job.enabled = false;
        job.active = false;
    }
    return true;
}

/// Encode a job attribute as an OMS value (flags, type, payload). Returns false for attributes a job does not have.
pub fn value(job: *const Job, aid: u64, writer: anytype) !bool {
    switch (aid) {
        233 => {
            try writer.put(&.{ 0, 0x15 });
            try writer.vlq(job.name_len);
            try writer.put(job.name[0..job.name_len]);
        },
        2687 => try writer.put(&.{ 0, 1, @intFromBool(job.enabled) }),
        2688 => try writer.put(&.{ 0, 1, @intFromBool(job.active) }),
        2689, 2691 => try writer.put(&.{ 0, 1, 0 }), // PLCSIM: false [P]
        2692 => try writer.put(&.{ 0, 2, job.credit }),
        2693 => try blob(writer, job.request[0..job.request_len]),
        2694 => try blob(writer, job.trigger[0..job.trigger_len]),
        2695 => try blob(writer, job.result[0..job.result_len]),
        // 3626: PLCSIM reports 0 after many runs [P]: it counts changes of the job definition, which a job never gets here
        3626 => try writer.put(&.{ 0, 4, 0 }),
        else => return false,
    }
    return true;
}
fn blob(writer: anytype, bytes: []const u8) !void {
    try writer.put(&.{ 0, 0x14, 0 });
    try writer.vlq(bytes.len);
    try writer.put(bytes);
}

test "TIS job result size and single shot run" {
    var job: Job = .{ .rid = 0x70001048 };
    const request = [_]u8{ 0x41, 0x01, 0x28, 0x32, 0x01 };
    @memcpy(job.request[0..request.len], &request);
    job.request_len = request.len;
    const trigger = [_]u8{ 0x11, 0x01, 0x00, 0x00, 0x05, 0x50, 0xf1, 0x5c, 0xd3, 0x31, 0x04 };
    @memcpy(job.trigger[0..trigger.len], &trigger);
    job.trigger_len = trigger.len;
    try std.testing.expectEqual(@as(usize, 296), job.resultSize());
    try std.testing.expect(!run(&job, null, null));
    job.enabled = true;
    job.credit = 1;
    job.subscription = 0x70001049;
    try std.testing.expect(run(&job, null, null));
    try std.testing.expectEqual(@as(u16, 296), job.result_len);
    try std.testing.expectEqual(@as(u8, 1), job.result[0]);
    try std.testing.expectEqual(@as(u8, 5), job.result[3]);
    try std.testing.expect(!job.enabled and job.fired and job.credit == 0);
}
