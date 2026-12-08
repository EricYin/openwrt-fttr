// SPDX-License-Identifier: Apache-2.0
// Bounded mailbox service for private OMCI diagnostics and V0 management.
const protocol = @import("protocol.zig");
const uci_protocol = @import("uci_protocol.zig");
const uci_stage = @import("uci_stage.zig");
const std = @import("std");
const management_snapshot = @import("management_snapshot.zig");
const management_topology = @import("management_topology.zig");

extern "c" fn open(path: [*:0]const u8, flags: c_int, ...) c_int;
extern "c" fn read(fd: c_int, buf: [*]u8, count: usize) isize;
extern "c" fn write(fd: c_int, buf: [*]const u8, count: usize) isize;
extern "c" fn close(fd: c_int) c_int;
extern "c" fn __errno_location() *c_int;
extern "c" fn signal(sig: c_int, handler: *const fn (c_int) callconv(.c) void) ?*const fn (c_int) callconv(.c) void;
extern "c" fn nanosleep(req: *const Timespec, rem: ?*Timespec) c_int;
const Timespec = extern struct { sec: c_long, nsec: c_long };
const sysfs_prefix = "/sys/class/xpon/pon0/omci/fttr_";
const o_wronly = 1;
const o_cloexec = 0x80000;
const eacces = 13;
const sigint = 2;
const sigterm = 15;
var stop: bool = false;
var staging: uci_stage.Session = .{};
var last_epoch: ?[16]u8 = null;
var management: management_snapshot.Service = .{};

fn observeEpoch(input: []const u8) void {
    if (input.len < 28) return;
    const epoch = input[0..16];
    if (last_epoch) |previous| {
        if (!std.mem.eql(u8, &previous, epoch)) {
            staging.reset();
            management.reset();
        }
    }
    last_epoch = epoch[0..16].*;
}

fn dispatchRequest(data: []const u8, out: *[protocol.max_data]u8) protocol.Result {
    if (data.len != 0 and data[0] >= 0x30 and data[0] <= 0x3a) return management.handle(data, out);
    if (data.len != 0 and uci_stage.handlesOpcode(data[0])) return staging.handle(data, out);
    return uci_protocol.handle(data, out);
}

fn stopSignal(_: c_int) callconv(.c) void {
    const p: *volatile bool = &stop;
    p.* = true;
}

fn writeSysfs(path: [*:0]const u8, data: []const u8) bool {
    const fd = open(path, o_wronly | o_cloexec);
    if (fd < 0) return false;
    defer _ = close(fd);
    return write(fd, data.ptr, data.len) == @as(isize, @intCast(data.len));
}

fn pollMailbox() bool {
    var input: [protocol.max_request_text + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &input);
    const fd = open(sysfs_prefix ++ "request", o_cloexec);
    if (fd < 0) return true;
    const count = read(fd, &input, input.len);
    const read_errno = if (count < 0) __errno_location().* else 0;
    _ = close(fd);
    // A disabled/expired kernel lease requires a fresh process and staging state.
    if (read_errno == eacces) return false;
    if (count <= 0 or count > protocol.max_request_text) return true;
    observeEpoch(input[0..@intCast(count)]);
    var output: [protocol.max_response_text]u8 = undefined;
    defer std.crypto.secureZero(u8, &output);
    const response = protocol.respondWith(input[0..@intCast(count)], &output, dispatchRequest) orelse return true;
    _ = writeSysfs(sysfs_prefix ++ "response", response);
    return true;
}

pub fn main(init: std.process.Init.Minimal) u8 {
    if (init.args.vector.len > 1) return 2;
    management.profile = management_topology.Profile.discover();
    _ = signal(sigterm, stopSignal);
    _ = signal(sigint, stopSignal);
    if (!writeSysfs(sysfs_prefix ++ "enable", "1\n")) return 1;
    const delay = Timespec{ .sec = 0, .nsec = 100_000_000 };
    const p: *volatile bool = &stop;
    while (!p.*) {
        if (!pollMailbox()) {
            management.reset();
            staging.reset();
            return 1; // procd will restart and acquire a new lease
        }
        if (p.*) break;
        management.tick();
        staging.tick();
        _ = nanosleep(&delay, null);
    }
    _ = writeSysfs(sysfs_prefix ++ "enable", "0\n");
    management.reset();
    staging.reset();
    return 0;
}
