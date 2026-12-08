// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const wire = @import("management_plan.zig");
const Id = wire.Id;
const zero: Id = @splat(0);

fn eql(a: Id, b: Id) bool {
    return std.mem.eql(u8, &a, &b);
}

test "V0 stage writes are ordered, evidence-gated and never retried after uncertainty" {
    const testing = std.testing;
    const Baseline = struct { id: Id, expires: i64 };
    const Tx = Transaction(Baseline);
    const Fixture = struct {
        writes: usize = 0,
        releases: usize = 0,
        ready: bool = false,
        uncertain: bool = false,

        fn get(context: *anyopaque) *@This() {
            return @ptrCast(@alignCast(context));
        }
        fn prepare(_: *anyopaque, _: Baseline, _: wire.Plan, _: i64) Reason {
            return .none;
        }
        fn apply(context: *anyopaque, stage: Stage, _: i64) Result {
            const self = get(context);
            self.writes += 1;
            if (stage == .final and self.uncertain) return .{ .effect = .uncertain };
            return .{ .effect = .committed };
        }
        fn observe(context: *anyopaque, stage: Stage, dest: []Observation, _: i64) ![]const Observation {
            dest[0] = .{ .id = uplink_id, .check = .management_ready, .outcome = if (get(context).ready) .match else .pending };
            if (stage == .network) return dest[0..1];
            dest[1] = .{ .id = wlan_set_id, .check = .wlan_set_match, .outcome = .match };
            if (order(dest[0].id, dest[0].check, dest[1].id, dest[1].check) == .gt) std.mem.swap(Observation, &dest[0], &dest[1]);
            return dest[0..2];
        }
        fn verify(context: *anyopaque, _: Stage, _: i64) !void {
            if (!get(context).ready) return error.Conflict;
        }
        fn release(context: *anyopaque) void {
            get(context).releases += 1;
        }
    };
    const cases = [_]enum { confirmed, uncertain, timed_out }{ .confirmed, .uncertain, .timed_out };
    for (cases) |case| {
        var fixture: Fixture = .{ .uncertain = case == .uncertain };
        var transaction: Tx = .{ .backend = .{ .context = &fixture, .prepare = Fixture.prepare, .apply = Fixture.apply, .observe = Fixture.observe, .verify = Fixture.verify, .release = Fixture.release } };
        const id: Id = @splat(3);
        const snap_id: Id = @splat(4);
        const first: Id = @splat(5);
        const second: Id = @splat(6);
        var baseline: ?Baseline = .{ .id = snap_id, .expires = 1800 };
        var out: [9]u8 = undefined;
        const doc = "\x84\x00\x00\x80\x80";
        var begin: [100]u8 = @splat(0);
        begin[0..16].* = id;
        begin[16..32].* = snap_id;
        std.mem.writeInt(u32, begin[64..68], doc.len, .big);
        std.crypto.hash.sha2.Sha256.hash(doc, begin[68..100], .{});
        try transaction.handle(.begin, &begin, &baseline, 1, &out);
        try testing.expect(baseline == null);
        try testing.expectEqual(@backingInt(State.receiving), out[0]);
        try testing.expectError(error.BadState, transaction.handle(.prepare, &id, &baseline, 1, &out));
        const put = id ++ [_]u8{ 0, 0, 0, 0 } ++ doc.*;
        try transaction.handle(.put, &put, &baseline, 2, &out);
        try transaction.handle(.prepare, &id, &baseline, 3, &out);
        transaction.tick(3);
        try testing.expectEqual(@as(usize, 0), fixture.writes);
        const network = id ++ [_]u8{1} ++ zero;
        const final = id ++ [_]u8{2} ++ first;
        try transaction.handle(.advance, &network, &baseline, 4, &out);
        transaction.tick(5);
        try transaction.handle(.advance, &network, &baseline, 5, &out);
        try testing.expectEqual(@as(usize, 1), fixture.writes);
        var storage: [2]Observation = undefined;
        try transaction.remember(first, try transaction.capture(id, 5, &storage), 5);
        try testing.expectError(error.Conflict, transaction.handle(.advance, &final, &baseline, 6, &out));
        fixture.ready = true;
        try transaction.remember(first, try transaction.capture(id, 6, &storage), 6);
        try testing.expectError(error.Conflict, transaction.handle(.advance, &final, &baseline, 66, &out));
        if (case == .timed_out) {
            transaction.tick(4 + apply_s);
            try transaction.handle(.status, &id, &baseline, 4 + apply_s, &out);
            try testing.expectEqualSlices(u8, &.{ 10, 1, 1 }, out[0..3]);
            try testing.expectEqual(@as(usize, 1), fixture.writes);
        } else {
            try transaction.remember(first, try transaction.capture(id, 67, &storage), 67);
            try transaction.handle(.advance, &final, &baseline, 67, &out);
            transaction.tick(68);
            if (case == .uncertain) {
                try transaction.handle(.abort, &id, &baseline, 68, &out);
                try testing.expectEqualSlices(u8, &.{ 10, 6, 2 }, out[0..3]);
            } else {
                try testing.expectError(error.Conflict, transaction.handle(.confirm, &(id ++ first), &baseline, 69, &out));
                try transaction.remember(second, try transaction.capture(id, 69, &storage), 69);
                try transaction.handle(.confirm, &(id ++ second), &baseline, 69, &out);
                try transaction.handle(.confirm, &(id ++ second), &baseline, 70, &out);
                try testing.expectEqualSlices(u8, &.{ 8, 0, 1 }, out[0..3]);
            }
            try transaction.handle(.advance, &final, &baseline, 70, &out);
            transaction.tick(71);
            try testing.expectEqual(@as(usize, 2), fixture.writes);
        }
        try testing.expectEqual(@as(usize, 1), fixture.releases);
        try testing.expectEqual(@as(u32, 0), transaction.upload.len);
    }
}

pub const Operation = enum(u8) { begin = 0x34, put, prepare, advance, status, confirm, abort };

pub const upload_idle_s = 300;
const upload_total_s = 1800;
pub const evidence_s = 60;
pub const apply_s = 300;
pub const max_checks = 8192;

pub const Stage = enum(u8) { network = 1, final };
pub const Outcome = enum(u8) { match, mismatch, pending, unavailable };
pub const Observation = struct { id: Id, check: wire.Check, outcome: Outcome };
pub const State = enum(u8) {
    receiving = 1,
    preparing,
    prepared,
    applying_network,
    network_observe,
    applying_final,
    final_observe,
    confirmed,
    stopping,
    stopped,

    fn observation(self: State) ?Stage {
        return switch (self) {
            .network_observe => .network,
            .final_observe => .final,
            else => null,
        };
    }
};
pub const Reason = enum(u8) {
    none,
    timeout,
    cancelled,
    config_conflict,
    capability_or_topology,
    invalid_plan,
    commit_failed,
    reload_failed,
    verify_failed,
    epoch_changed,
    disabled,
    limit,
};
pub const Effect = enum(u8) { none, committed, uncertain };
pub const Result = struct { effect: Effect = .none, reason: Reason = .none };
const uplink_id = id: {
    @setEvalBranchQuota(5000);
    break :id wire.locatorId(.topology, "port", .virtual, "uplink");
};
const wlan_set_id = id: {
    @setEvalBranchQuota(5000);
    break :id wire.locatorId(.topology, "wlan-set", .virtual, "wlan");
};

fn order(a: Id, a_check: wire.Check, b: Id, b_check: wire.Check) std.math.Order {
    const by_id = std.mem.order(u8, &a, &b);
    return if (by_id != .eq) by_id else std.math.order(@backingInt(a_check), @backingInt(b_check));
}

pub fn validateObservations(stage: Stage, document: wire.Plan, observations: []const Observation) !void {
    if (observations.len == 0 or observations.len > max_checks) return error.BadState;
    var management = false;
    var wlan_set = false;
    for (observations) |item| {
        management = management or (eql(item.id, uplink_id) and item.check == .management_ready);
        wlan_set = wlan_set or (eql(item.id, wlan_set_id) and item.check == .wlan_set_match);
    }
    if (!management or (stage == .final and !wlan_set)) return error.BadState;
    for (observations[1..], observations[0 .. observations.len - 1]) |current, previous| {
        if (order(previous.id, previous.check, current.id, current.check) != .lt) return error.BadState;
    }
    var plan = document;
    var index: usize = 0;
    while (try plan.nextCheck()) |check| {
        if (check.stage != @backingInt(stage)) continue;
        while (index < observations.len and order(observations[index].id, observations[index].check, check.id, check.check) == .lt) : (index += 1) {}
        if (index == observations.len or order(observations[index].id, observations[index].check, check.id, check.check) != .eq) return error.BadState;
    }
}

/// Backend work runs on the agent's single mailbox executor. It must not
/// start a write after `deadline`. Apply reports what was committed even if
/// a subsequent write, reload, or readback fails. Release wipes RAM only.
pub fn Transaction(comptime Baseline: type) type {
    return struct {
        const Self = @This();
        pub const Backend = struct {
            context: *anyopaque,
            prepare: *const fn (*anyopaque, Baseline, wire.Plan, i64) Reason,
            apply: *const fn (*anyopaque, Stage, i64) Result,
            observe: *const fn (*anyopaque, Stage, []Observation, i64) anyerror![]const Observation,
            verify: *const fn (*anyopaque, Stage, i64) anyerror!void,
            release: *const fn (*anyopaque) void,
        };
        const Record = struct {
            begin: wire.Begin,
            state: State = .receiving,
            reason: Reason = .none,
            effect: Effect = .none,
            received: u32 = 0,
            deadline: i64 = 0,
            prepare_requested: bool = false,
            started: bool = false,
            advanced: ?Id = null,
            confirmed: ?Id = null,

            fn encode(self: Record, now: i64, out: *[9]u8) void {
                out[0] = @backingInt(self.state);
                out[1] = @backingInt(self.reason);
                out[2] = @backingInt(self.effect);
                std.mem.writeInt(u32, out[3..7], self.received, .big);
                std.mem.writeInt(u16, out[7..9], @intCast(@max(0, self.deadline - now)), .big);
            }
        };
        const Evidence = struct { id: Id, stage: Stage, expires: i64, matched: bool };
        pub const Capture = struct {
            subject: Id,
            base: Id,
            stage: Stage,
            observations: []const Observation,
        };

        backend: ?Backend = null,
        active: ?Record = null,
        recent: ?Record = null,
        baseline: ?Baseline = null,
        upload: wire.Upload = .{},
        opened_at: i64 = 0,
        touched_at: i64 = 0,
        evidence: ?Evidence = null,

        pub fn stop(self: *Self, reason: Reason) void {
            const active = self.active orelse return;
            self.finish(active, .stopped, reason);
        }

        fn finish(self: *Self, active: Record, state: State, reason: Reason) void {
            self.recent = active;
            self.recent.?.state = state;
            self.recent.?.reason = reason;
            self.recent.?.deadline = 0;
            self.active = null;
            self.baseline = null;
            self.evidence = null;
            self.upload.reset();
            if (self.backend) |backend| backend.release(backend.context);
        }

        fn expire(self: *Self, now: i64) void {
            const active = self.active orelse return;
            if (self.backend == null) return self.stop(.disabled);
            const expired = switch (active.state) {
                .receiving => now - self.touched_at >= upload_idle_s or now - self.opened_at >= upload_total_s,
                .preparing, .prepared => now - self.touched_at >= upload_idle_s,
                else => now >= active.deadline,
            };
            if (expired) self.stop(.timeout);
        }

        pub fn tick(self: *Self, now: i64) void {
            self.expire(now);
            const active = if (self.active) |*tx| tx else return;
            const backend = self.backend orelse return;
            switch (active.state) {
                .preparing => {
                    const plan = self.upload.plan() catch return self.stop(.invalid_plan);
                    const reason = backend.prepare(backend.context, self.baseline.?, plan, self.touched_at + upload_idle_s);
                    if (reason != .none) return self.stop(reason);
                    active.state = .prepared;
                    self.touched_at = now;
                },
                .applying_network, .applying_final => {
                    const stage: Stage = if (active.state == .applying_network) .network else .final;
                    const result = backend.apply(backend.context, stage, active.deadline);
                    if (@backingInt(result.effect) > @backingInt(active.effect)) active.effect = result.effect;
                    if (result.effect == .uncertain) return self.stop(.commit_failed);
                    if (result.reason != .none) return self.stop(result.reason);
                    active.state = if (stage == .network) .network_observe else .final_observe;
                },
                else => {},
            }
        }

        pub fn capture(self: *Self, subject: Id, now: i64, storage: []Observation) !Capture {
            self.expire(now);
            const active = self.active orelse return error.UnknownId;
            if (!eql(active.begin.id, subject)) return error.UnknownId;
            const stage = active.state.observation() orelse return error.BadState;
            const backend = self.backend orelse return error.Disabled;
            const observations = try backend.observe(backend.context, stage, storage, active.deadline);
            if (observations.len > storage.len) return error.BadState;
            try validateObservations(stage, try self.upload.plan(), observations);
            return .{ .subject = subject, .base = active.begin.baseline, .stage = stage, .observations = observations };
        }

        pub fn observing(self: *const Self, subject: Id, stage: Stage) bool {
            const active = self.active orelse return false;
            return eql(active.begin.id, subject) and active.state.observation() == stage;
        }

        pub fn remember(self: *Self, id: Id, capture_data: Capture, now: i64) !void {
            self.expire(now);
            const active = self.active orelse return error.BadState;
            if (!eql(active.begin.id, capture_data.subject) or active.state.observation() != capture_data.stage) return error.BadState;
            var matched = true;
            for (capture_data.observations) |observation| matched = matched and observation.outcome == .match;
            self.evidence = .{ .id = id, .stage = capture_data.stage, .expires = @min(now + evidence_s, active.deadline), .matched = matched };
        }

        fn verify(self: *Self, id: Id, stage: Stage, now: i64, deadline: i64) !void {
            const evidence = self.evidence orelse return error.Conflict;
            if (!eql(evidence.id, id) or evidence.stage != stage or !evidence.matched or now >= evidence.expires) return error.Conflict;
            const backend = self.backend orelse return error.Disabled;
            backend.verify(backend.context, stage, @min(evidence.expires, deadline)) catch |err| {
                if (err == error.ConfigConflict or err == error.PendingDelta) self.stop(.config_conflict);
                return err;
            };
        }

        fn replay(active: Record, op: Operation, body: []const u8) !void {
            switch (op) {
                .prepare => if (!active.prepare_requested) return error.BadState,
                .advance => switch (body[16]) {
                    1 => if (!active.started or !eql(body[17..33].*, zero)) return error.Conflict,
                    2 => if (active.advanced == null or !eql(active.advanced.?, body[17..33].*)) return error.Conflict,
                    else => unreachable,
                },
                .confirm => if (active.confirmed == null or !eql(active.confirmed.?, body[16..32].*)) return error.Conflict,
                .status, .abort => {},
                else => return error.BadState,
            }
        }

        pub fn handle(self: *Self, op: Operation, body: []const u8, baseline: *?Baseline, now: i64, out: *[9]u8) !void {
            self.expire(now);
            if (op == .begin) {
                const begin = try wire.Begin.decode(body);
                if (self.active) |active| {
                    if (!eql(active.begin.id, begin.id)) return error.Busy;
                    if (!std.meta.eql(active.begin, begin)) return error.Conflict;
                    if (active.state == .receiving) self.touched_at = now;
                    return active.encode(now, out);
                }
                if (self.recent) |recent| if (eql(recent.begin.id, begin.id)) {
                    if (!std.meta.eql(recent.begin, begin)) return error.Conflict;
                    return recent.encode(now, out);
                };
                if (self.backend == null) return error.Disabled;
                const base = baseline.* orelse return error.UnknownId;
                if (!eql(base.id, begin.baseline) or now >= base.expires) return error.UnknownId;
                try self.upload.begin(begin);
                self.baseline = base;
                baseline.* = null;
                self.opened_at = now;
                self.touched_at = now;
                self.active = .{ .begin = begin };
                return self.active.?.encode(now, out);
            }
            switch (op) {
                .put => if (body.len <= 20 or body.len > 20 + wire.put_page) return error.BadFormat,
                .prepare, .status, .abort => if (body.len != 16) return error.BadFormat,
                .advance => if (body.len != 33 or (body[16] != 1 and body[16] != 2)) return error.BadFormat,
                .confirm => if (body.len != 32) return error.BadFormat,
                .begin => unreachable,
            }
            const id = body[0..16].*;
            if (eql(id, zero)) return error.BadFormat;
            if (self.recent) |recent| if (eql(recent.begin.id, id)) {
                try replay(recent, op, body);
                return recent.encode(now, out);
            };
            const active = if (self.active) |*tx| tx else return error.UnknownId;
            if (!eql(active.begin.id, id)) return error.UnknownId;
            switch (op) {
                .put => {
                    try self.upload.put(body);
                    active.received = self.upload.len;
                    if (active.state == .receiving) self.touched_at = now;
                },
                .prepare => if (active.state == .receiving) {
                    if (active.received != active.begin.size) return error.BadState;
                    active.prepare_requested = true;
                    active.state = .preparing;
                    self.touched_at = now;
                } else try replay(active.*, op, body),
                .advance => if (body[16] == 1 and active.state == .prepared) {
                    if (!eql(body[17..33].*, zero)) return error.Conflict;
                    active.started = true;
                    active.deadline = now + apply_s;
                    active.state = .applying_network;
                } else if (body[16] == 2 and active.state == .network_observe) {
                    const evidence = body[17..33].*;
                    try self.verify(evidence, .network, now, active.deadline);
                    active.advanced = evidence;
                    active.state = .applying_final;
                    self.evidence = null;
                } else try replay(active.*, op, body),
                .status => {},
                .confirm => {
                    if (active.state != .final_observe) return error.BadState;
                    const evidence = body[16..32].*;
                    try self.verify(evidence, .final, now, active.deadline);
                    active.confirmed = evidence;
                    self.finish(active.*, .confirmed, .none);
                    return self.recent.?.encode(now, out);
                },
                .abort => {
                    self.stop(.cancelled);
                    return self.recent.?.encode(now, out);
                },
                .begin => unreachable,
            }
            active.encode(now, out);
        }
    };
}
