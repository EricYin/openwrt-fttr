// SPDX-License-Identifier: Apache-2.0
// Read one bounded configuration without importing libuci's shared deltas.
const std = @import("std");
const builtin = @import("builtin");
const protocol = @import("protocol.zig");

extern "c" fn open([*:0]const u8, c_int, ...) c_int;
extern "c" fn openat(c_int, [*:0]const u8, c_int, ...) c_int;
extern "c" fn read(c_int, [*]u8, usize) isize;
extern "c" fn close(c_int) c_int;
extern "c" fn __errno_location() *c_int;

const directory = if (builtin.cpu.arch == .arm or builtin.cpu.arch == .armeb) 0x4000 else 0x10000;
const nofollow = if (builtin.cpu.arch == .arm or builtin.cpu.arch == .armeb) 0x8000 else 0x20000;
const cloexec = 0x80000;
const nonblock = 0x800;
const enoent = 2;

pub fn checkDelta(path: [:0]const u8, package: [:0]const u8) !void {
    const dir = open(path.ptr, directory | nofollow | cloexec);
    if (dir < 0) {
        if (__errno_location().* == enoent) return;
        return error.Io;
    }
    defer _ = close(dir);
    const fd = openat(dir, package.ptr, nofollow | cloexec | nonblock);
    if (fd >= 0) {
        defer _ = close(fd);
        var byte: [1]u8 = undefined;
        const n = read(fd, &byte, 1);
        if (n < 0) return error.Io;
        if (n > 0) return error.PendingDelta;
        return;
    }
    if (__errno_location().* != enoent) return error.Io;
}

/// Rejects a non-empty default delta file; OpenWrt `uci commit` truncates `/tmp/.uci/<pkg>`
/// to 0 bytes instead of unlinking it, so 0-byte delta files are treated as clean.
pub fn load(confdir: [:0]const u8, deltadir: [:0]const u8, package: [:0]const u8, out: []u8) ![]u8 {
    if (!protocol.isValidUciName(package)) return error.InvalidName;
    const config = open(confdir.ptr, directory | nofollow | cloexec);
    if (config < 0) return error.Io;
    defer _ = close(config);
    try checkDelta(deltadir, package);
    const fd = openat(config, package.ptr, nofollow | cloexec | nonblock);
    if (fd < 0) return error.Io;
    defer _ = close(fd);
    var pos: usize = 0;
    while (pos < out.len) {
        const n = read(fd, out.ptr + pos, out.len - pos);
        if (n < 0) return error.Io;
        if (n == 0) break;
        pos += @intCast(n);
    }
    if (pos == out.len) {
        var extra: [1]u8 = undefined;
        const n = read(fd, &extra, 1);
        if (n < 0) return error.Io;
        if (n != 0) return error.TooLarge;
    }
    try checkDelta(deltadir, package);
    return out[0..pos];
}

test "checkDelta accepts empty committed files and rejects non-empty deltas" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(t.io, .{ .sub_path = "network", .data = "" });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "wireless", .data = "wireless.default_radio0.ssid='dirty'\n" });

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(t.io, &path_buf);
    path_buf[dir_len] = 0;
    const dir_z: [:0]const u8 = path_buf[0..dir_len :0];

    try checkDelta(dir_z, "absent");
    try checkDelta(dir_z, "network");
    try t.expectError(error.PendingDelta, checkDelta(dir_z, "wireless"));
}
