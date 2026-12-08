// SPDX-License-Identifier: Apache-2.0
// A bounded, volatile UCI staging session. No save, commit, or apply exists.
const std = @import("std");
const protocol = @import("protocol.zig");
const uci_protocol = @import("uci_protocol.zig");
const abi = @import("uci_library.zig");
const uci = @import("uci.zig");
const snapshot = @import("uci_snapshot.zig");
extern "c" fn getenv([*:0]const u8) ?[*:0]const u8;

pub fn handlesOpcode(opcode: u8) bool {
    return opcode >= 0x20 and opcode <= 0x27;
}

pub const Session = struct {
    lib: ?abi.Library = null,
    ctx: ?uci.Context = null,
    id: [4]u8 = .{ 0, 0, 0, 0 },
    package: [255]u8 = undefined,
    package_len: usize = 0,
    baseline: [32]u8 = @splat(0),
    next_seq: u32 = 0,
    last_request: [protocol.max_data]u8 = undefined,
    last_len: usize = 0,
    last_code: u8 = 0,
    last_result: [protocol.max_data]u8 = undefined,
    last_result_len: usize = 0,
    remaining_ticks: u16 = 0,

    pub fn reset(self: *Session) void {
        if (self.ctx) |*ctx| ctx.deinit();
        self.ctx = null;
        if (self.lib) |*lib| lib.close();
        self.lib = null;
        @memset(&self.last_request, 0);
        @memset(&self.last_result, 0);
        @memset(&self.package, 0);
        @memset(&self.baseline, 0);
        self.id = .{ 0, 0, 0, 0 };
        self.package_len = 0;
        self.next_seq = 0;
        self.last_len = 0;
        self.last_result_len = 0;
        self.remaining_ticks = 0;
    }

    /// Called by the service on each poll. Approximately 60 seconds of idle
    /// polls, not a real-time deadline. Restart also discards the session.
    pub fn tick(self: *Session) void {
        if (self.ctx == null) return;
        if (self.remaining_ticks > 0) self.remaining_ticks -= 1;
        if (self.remaining_ticks == 0) self.reset();
    }

    fn idMatches(self: *const Session, data: []const u8) bool {
        return data.len >= 5 and self.ctx != null and std.mem.eql(u8, data[1..5], &self.id);
    }

    fn checkBaseline(self: *Session, confdir: [:0]const u8, deltadir: [:0]const u8) !void {
        var package_name: [256]u8 = undefined;
        @memcpy(package_name[0..self.package_len], self.package[0..self.package_len]);
        package_name[self.package_len] = 0;
        var data: [64 * 1024]u8 = undefined;
        defer @memset(&data, 0);
        const config = try snapshot.load(confdir, deltadir, package_name[0..self.package_len :0], &data);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(config, &digest, .{});
        if (!std.mem.eql(u8, &self.baseline, &digest)) return error.Conflict;
    }

    /// Wire requests:
    /// 20 id:u32 package_len:u8 package
    /// 21 id:u32 sequence:u16 preview_request (starts with 13)
    /// 22 id:u32 section_len:u8 option_len:u8 index:u16 section option
    /// 23 id:u32 (abort)
    /// 24 id:u32 sequence:u16 type_len:u8 type (add anonymous section)
    /// 25 id:u32 sequence:u16 name_len:u8 position:u16 name (reorder)
    /// 26 id:u32 (check baseline; does not commit)
    /// 27 id:u32 index:u16 (enumerate sections in the staged package)
    /// Codes 6=busy, 7=session/sequence conflict.
    pub fn handle(self: *Session, data: []const u8, out: *[protocol.max_data]u8) protocol.Result {
        if (data.len < 5) return .{ .code = 2, .len = 0 };
        if (data[0] == 0x20) {
            if (data.len < 7 or data[5] == 0 or data.len != 6 + @as(usize, data[5]) or std.mem.allEqual(u8, data[1..5], 0)) return .{ .code = 2, .len = 0 };
            const package = data[6..];
            if (!protocol.isValidUciName(package)) return .{ .code = 2, .len = 0 };
            if (self.ctx != null) {
                if (self.idMatches(data) and std.mem.eql(u8, package, self.package[0..self.package_len])) {
                    self.remaining_ticks = 600;
                    return .{ .code = 0, .len = 0 };
                }
                return .{ .code = 6, .len = 0 };
            }
            var package_name: [256]u8 = undefined;
            @memcpy(package_name[0..package.len], package);
            package_name[package.len] = 0;
            var scratch: [64 * 1024]u8 = undefined;
            defer @memset(&scratch, 0);
            const config = snapshot.load("/etc/config", "/tmp/.uci", package_name[0..package.len :0], &scratch) catch |err| return uci_protocol.resultFromError(err);
            std.crypto.hash.sha2.Sha256.hash(config, &self.baseline, .{});
            self.lib = abi.Library.open() catch return .{ .code = 4, .len = 0 };
            self.ctx = uci.Context.init(&self.lib.?) catch {
                self.reset();
                return .{ .code = 4, .len = 0 };
            };
            self.ctx.?.importMemory(package_name[0..package.len :0], config) catch |err| {
                self.reset();
                return uci_protocol.resultFromError(err);
            };
            @memcpy(&self.id, data[1..5]);
            @memcpy(self.package[0..package.len], package);
            self.package_len = package.len;
            self.remaining_ticks = 600;
            return .{ .code = 0, .len = 0 };
        }
        if (!self.idMatches(data)) return .{ .code = 7, .len = 0 };
        self.remaining_ticks = 600;
        if (data[0] == 0x23) {
            if (data.len != 5) return .{ .code = 2, .len = 0 };
            self.reset();
            return .{ .code = 0, .len = 0 };
        }
        if (data[0] == 0x26) {
            if (data.len != 5) return .{ .code = 2, .len = 0 };
            self.checkBaseline("/etc/config", "/tmp/.uci") catch |err| return uci_protocol.resultFromError(err);
            return .{ .code = 0, .len = 0 };
        }
        if (data[0] == 0x27) {
            if (data.len != 7) return .{ .code = 2, .len = 0 };
            const index = std.mem.readInt(u16, data[5..7], .big);
            const info = self.ctx.?.sectionAt(self.package[0..self.package_len], index) catch |err| return uci_protocol.resultFromError(err);
            return uci_protocol.encodeSection(info, out);
        }
        if (data[0] == 0x21 or data[0] == 0x24 or data[0] == 0x25) {
            if (data.len < 8 or data.len > protocol.max_data) return .{ .code = 2, .len = 0 };
            const seq: u32 = std.mem.readInt(u16, data[5..7], .big);
            if (self.next_seq != 0 and seq + 1 == self.next_seq) {
                if (std.mem.eql(u8, data, self.last_request[0..self.last_len])) {
                    @memcpy(out[0..self.last_result_len], self.last_result[0..self.last_result_len]);
                    return .{ .code = self.last_code, .len = self.last_result_len };
                }
                return .{ .code = 7, .len = 0 };
            }
            if (seq != self.next_seq) return .{ .code = 7, .len = 0 };
            const result: protocol.Result = if (data[0] == 0x21) blk: {
                const req = uci_protocol.parsePreview(data[7..]) catch return .{ .code = 2, .len = 0 };
                if (!std.mem.eql(u8, req.package, self.package[0..self.package_len])) return .{ .code = 7, .len = 0 };
                break :blk uci_protocol.applyPreview(&self.ctx.?, req);
            } else if (data[0] == 0x24) blk: {
                if (data[7] == 0 or data.len != 8 + @as(usize, data[7])) return .{ .code = 2, .len = 0 };
                const name = self.ctx.?.addSection(self.package[0..self.package_len], data[8..], out) catch |err| break :blk uci_protocol.resultFromError(err);
                break :blk .{ .code = 0, .len = name.len };
            } else blk: {
                if (data.len < 11 or data[7] == 0 or data.len != 10 + @as(usize, data[7])) return .{ .code = 2, .len = 0 };
                const position = std.mem.readInt(u16, data[8..10], .big);
                self.ctx.?.reorderSection(self.package[0..self.package_len], data[10..], position) catch |err| break :blk uci_protocol.resultFromError(err);
                break :blk .{ .code = 0, .len = 0 };
            };
            @memcpy(self.last_request[0..data.len], data);
            self.last_len = data.len;
            self.last_code = result.code;
            @memcpy(self.last_result[0..result.len], out[0..result.len]);
            self.last_result_len = result.len;
            self.next_seq += 1;
            return result;
        }
        if (data[0] == 0x22) {
            if (data.len < 9) return .{ .code = 2, .len = 0 };
            const s: usize = data[5];
            const o: usize = data[6];
            if (s == 0 or o == 0 or data.len != 9 + s + o) return .{ .code = 2, .len = 0 };
            const index = std.mem.readInt(u16, data[7..9], .big);
            const value = self.ctx.?.get(self.package[0..self.package_len], data[9 .. 9 + s], data[9 + s ..], index, out[1..]) catch |err| return uci_protocol.resultFromError(err);
            out[0] = @intFromBool(value.is_list);
            return .{ .code = 0, .len = value.data.len + 1 };
        }
        return .{ .code = 2, .len = 0 };
    }
};

test "staged section enumeration uses the imported context" {
    const path = getenv("FTTR_TEST_LIBUCI") orelse return error.SkipZigTest;
    var session: Session = .{};
    defer session.reset();
    session.lib = try abi.Library.openPath(std.mem.span(path));
    session.ctx = try uci.Context.init(&session.lib.?);
    var config = "config interface 'testwan'\n\toption proto 'dhcp'\n".*;
    try session.ctx.?.importMemory("network", &config);
    @memcpy(session.package[0..7], "network");
    session.package_len = 7;
    session.id = .{ 1, 2, 3, 4 };
    var out: [protocol.max_data]u8 = undefined;
    const result = session.handle("\x27\x01\x02\x03\x04\x00\x00", &out);
    try std.testing.expectEqual(@as(u8, 0), result.code);
    try std.testing.expectEqualSlices(u8, "\x00\x07\x09testwaninterface", out[0..result.len]);
    try std.testing.expectEqual(@as(u8, 3), session.handle("\x27\x01\x02\x03\x04\x00\x01", &out).code);
    try std.testing.expectEqual(@as(u8, 2), session.handle("\x27\x01\x02\x03\x04\x00", &out).code);
    try std.testing.expectEqual(@as(u8, 7), session.handle("\x27\x01\x02\x03\x05\x00\x00", &out).code);
}
