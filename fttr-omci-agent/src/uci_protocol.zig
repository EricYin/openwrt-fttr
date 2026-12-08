// SPDX-License-Identifier: Apache-2.0
// Read-only UCI get (0x10), section enumeration (0x11) and option
// enumeration (0x12), and non-persistent mutation preview (0x13).
const std = @import("std");
const protocol = @import("protocol.zig");
const abi = @import("uci_library.zig");
const uci = @import("uci.zig");

const GetRequest = struct { package: []const u8, section: []const u8, option: []const u8, index: u16 };
const EnumerateRequest = struct { package: []const u8, section: ?[]const u8, index: u16 };
pub const PreviewRequest = struct { op: uci.Mutation, package: []const u8, section: []const u8, option: ?[]const u8, value: ?[]const u8 };

// 13 operation package_len section_len option_len value_len names value.
// Operation: 0 set, 1 delete, 2 add_list, 3 del_list, 4 rename.
// This validates a single in-memory libuci operation and does not save it.
pub fn parsePreview(data: []const u8) !PreviewRequest {
    if (data.len < 6 or data[0] != 0x13) return error.InvalidRequest;
    const op: uci.Mutation = switch (data[1]) {
        0 => .set,
        1 => .delete,
        2 => .add_list,
        3 => .del_list,
        4 => .rename,
        else => return error.InvalidRequest,
    };
    const p: usize = data[2];
    const s: usize = data[3];
    const o: usize = data[4];
    const v: usize = data[5];
    if (p == 0 or s == 0 or data.len != 6 + p + s + o + v or (op == .delete and v != 0)) return error.InvalidRequest;
    const package = data[6 .. 6 + p];
    const section = data[6 + p .. 6 + p + s];
    const option = if (o == 0) null else data[6 + p + s .. 6 + p + s + o];
    if (!protocol.isValidUciName(package) or !protocol.isValidUciName(section)) return error.InvalidRequest;
    if (option) |opt| if (!protocol.isValidUciName(opt)) return error.InvalidRequest;
    const value = data[6 + p + s + o ..];
    if (std.mem.indexOfScalar(u8, value, 0) != null) return error.InvalidRequest;
    return .{
        .op = op,
        .package = package,
        .section = section,
        .option = option,
        .value = if (op == .delete) null else value,
    };
}

pub fn applyPreview(ctx: *uci.Context, request: PreviewRequest) protocol.Result {
    ctx.mutate(request.op, request.package, request.section, request.option, request.value) catch |err| return resultFromError(err);
    return .{ .code = 0, .len = 0 };
}

pub fn encodeSection(info: uci.SectionInfo, out: *[protocol.max_data]u8) protocol.Result {
    if (info.name.len > 255 or info.section_type.len > 255 or info.name.len + info.section_type.len > 253) return .{ .code = 5, .len = 0 };
    out[0] = @intFromBool(info.anonymous);
    out[1] = @intCast(info.name.len);
    out[2] = @intCast(info.section_type.len);
    @memcpy(out[3..][0..info.name.len], info.name);
    @memcpy(out[3 + info.name.len ..][0..info.section_type.len], info.section_type);
    return .{ .code = 0, .len = 3 + info.name.len + info.section_type.len };
}

fn parseEnumerate(data: []const u8) !EnumerateRequest {
    if (data.len < 5 or (data[0] != 0x11 and data[0] != 0x12)) return error.InvalidRequest;
    const p: usize = data[1];
    const s: usize = data[2];
    if (p == 0 or (data[0] == 0x11 and s != 0) or (data[0] == 0x12 and s == 0) or data.len != 5 + p + s) return error.InvalidRequest;
    const package = data[5 .. 5 + p];
    const section = if (s != 0) data[5 + p ..] else null;
    if (!protocol.isValidUciName(package)) return error.InvalidRequest;
    if (section) |sec| if (!protocol.isValidUciName(sec)) return error.InvalidRequest;
    return .{ .package = package, .section = section, .index = (@as(u16, data[3]) << 8) | data[4] };
}

pub fn resultFromError(err: anyerror) protocol.Result {
    return .{ .code = switch (err) {
        error.InvalidName, error.InvalidValue => 2,
        error.NotFound => 3,
        error.TooLarge => 5,
        error.PendingDelta => 6,
        error.Conflict => 7,
        else => 4,
    }, .len = 0 };
}

fn parseGet(data: []const u8) !GetRequest {
    if (data.len < 6 or data[0] != 0x10) return error.InvalidRequest;
    const p: usize = data[1];
    const s: usize = data[2];
    const o: usize = data[3];
    if (p == 0 or s == 0 or o == 0 or data.len != 6 + p + s + o) return error.InvalidRequest;
    const package = data[6 .. 6 + p];
    const section = data[6 + p .. 6 + p + s];
    const option = data[6 + p + s ..];
    if (!protocol.isValidUciName(package) or !protocol.isValidUciName(section) or !protocol.isValidUciName(option)) return error.InvalidRequest;
    return .{ .package = package, .section = section, .option = option, .index = (@as(u16, data[4]) << 8) | data[5] };
}

pub fn handle(data: []const u8, out: *[protocol.max_data]u8) protocol.Result {
    if (data.len == 0) return .{ .code = 2, .len = 0 };
    const Session = struct {
        lib: abi.Library,
        ctx: uci.Context,

        fn open(self: *@This()) bool {
            self.lib = abi.Library.open() catch return false;
            self.ctx = uci.Context.init(&self.lib) catch {
                self.lib.close();
                return false;
            };
            return true;
        }

        fn close(self: *@This()) void {
            self.ctx.deinit();
            self.lib.close();
        }
    };
    if (data[0] == 0x13) {
        const request = parsePreview(data) catch return .{ .code = 2, .len = 0 };
        var session: Session = undefined;
        if (!session.open()) return .{ .code = 4, .len = 0 };
        defer session.close();
        return applyPreview(&session.ctx, request);
    }
    if (data[0] == 0x11 or data[0] == 0x12) {
        const request = parseEnumerate(data) catch return .{ .code = 2, .len = 0 };
        var session: Session = undefined;
        if (!session.open()) return .{ .code = 4, .len = 0 };
        defer session.close();
        if (request.section) |section| {
            const info = session.ctx.optionAt(request.package, section, request.index) catch |err| return resultFromError(err);
            if (info.name.len > 254) return .{ .code = 5, .len = 0 };
            out[0] = @intFromBool(info.is_list);
            out[1] = @intCast(info.name.len);
            @memcpy(out[2..][0..info.name.len], info.name);
            return .{ .code = 0, .len = 2 + info.name.len };
        }
        const info = session.ctx.sectionAt(request.package, request.index) catch |err| return resultFromError(err);
        return encodeSection(info, out);
    }
    const request = parseGet(data) catch return .{ .code = 2, .len = 0 };
    var session: Session = undefined;
    if (!session.open()) return .{ .code = 4, .len = 0 };
    defer session.close();
    const value = session.ctx.get(request.package, request.section, request.option, request.index, out[1..]) catch |err| return resultFromError(err);
    out[0] = @intFromBool(value.is_list);
    return .{ .code = 0, .len = value.data.len + 1 };
}

test "preview parser rejects malformed requests" {
    const request = try parsePreview("\x13\x00\x04\x03\x04\x03demosecnameval");
    try std.testing.expectEqual(uci.Mutation.set, request.op);
    try std.testing.expectEqualStrings("val", request.value.?);
    try std.testing.expectError(error.InvalidRequest, parsePreview("\x13\x00\x04\x03\x04\x03demoa.bnameval"));
    try std.testing.expectError(error.InvalidRequest, parsePreview("\x13\x01\x04\x03\x04\x03demosecnameval"));
    try std.testing.expectError(error.InvalidRequest, parsePreview("\x13\x00\x04\x03\x04\x03demosecnamev\x00l"));
}

test "get request rejects malformed and injected names" {
    const request = try parseGet("\x10\x04\x03\x04\x00\x02demosecname");
    try std.testing.expectEqualStrings("demo", request.package);
    try std.testing.expectEqual(@as(u16, 2), request.index);
    try std.testing.expectError(error.InvalidRequest, parseGet("\x10\x04\x03\x04\x00\x00demoa.bname"));
    try std.testing.expectError(error.InvalidRequest, parseGet("\x10\x04\x03\x04\x00\x00short"));
}

test "enumeration request validates selectors" {
    const section = try parseEnumerate("\x11\x04\x00\x00\x02demo");
    try std.testing.expectEqualStrings("demo", section.package);
    try std.testing.expect(section.section == null);
    try std.testing.expectEqual(@as(u16, 2), section.index);
    const option = try parseEnumerate("\x12\x04\x03\x00\x01demosec");
    try std.testing.expectEqualStrings("sec", option.section.?);
    try std.testing.expectError(error.InvalidRequest, parseEnumerate("\x11\x04\x03\x00\x00demosec"));
    try std.testing.expectError(error.InvalidRequest, parseEnumerate("\x12\x04\x03\x00\x00demoa.b"));
}

test "section encoding is bounded and identifies anonymous sections" {
    var out: [protocol.max_data]u8 = undefined;
    const result = encodeSection(.{ .name = "cfg1", .section_type = "service", .anonymous = true }, &out);
    try std.testing.expectEqual(@as(u8, 0), result.code);
    try std.testing.expectEqualSlices(u8, "\x01\x04\x07cfg1service", out[0..result.len]);
    const too_long: [254]u8 = @splat('a');
    try std.testing.expectEqual(@as(u8, 5), encodeSection(.{ .name = &too_long, .section_type = "service", .anonymous = false }, &out).code);
}
