// SPDX-License-Identifier: Apache-2.0
// Local sysfs transport codec. This is not an authenticated UCI protocol.
const std = @import("std");

pub const max_data = 256;
pub const max_request_text = 2 * (14 + max_data) + 1;
pub const max_response_text = 2 * (15 + max_data) + 1;
pub const Handler = *const fn ([]const u8, *[max_data]u8) Result;
pub const Result = struct { code: u8, len: usize };

fn nibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

pub fn isValidUciName(name: []const u8) bool {
    if (name.len == 0 or name.len > 255) return false;
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '_') return false;
    return true;
}

/// Encodes an epoch/id-preserving response to a claimed sysfs request.
pub fn respondWith(input: []const u8, output: *[max_response_text]u8, handler: ?Handler) ?[]const u8 {
    const text = if (input.len != 0 and input[input.len - 1] == '\n') input[0 .. input.len - 1] else input;
    if (text.len < 28 or text.len > 2 * (14 + max_data) or text.len % 2 != 0) return null;
    var request: [14 + max_data]u8 = undefined;
    defer std.crypto.secureZero(u8, &request);
    for (0..text.len / 2) |i| {
        const hi = nibble(text[2 * i]) orelse return null;
        const lo = nibble(text[2 * i + 1]) orelse return null;
        request[i] = (hi << 4) | lo;
    }
    const len = (@as(usize, request[12]) << 8) | request[13];
    if (len != text.len / 2 - 14) return null;
    var code: u8 = 0;
    var pong = [_]u8{ 'P', 'O', 'N', 'G' };
    var handled: [max_data]u8 = undefined;
    defer std.crypto.secureZero(u8, &handled);
    const result: []const u8 = if (len == 1 and request[14] == 1)
        &pong
    else if (len != 0 and request[14] == 2)
        request[15 .. 14 + len]
    else blk: {
        if (handler) |h| {
            const response = h(request[14 .. 14 + len], &handled);
            if (response.len > handled.len) return null;
            code = response.code;
            break :blk handled[0..response.len];
        }
        code = 1;
        break :blk &.{};
    };
    // First 12 bytes are epoch and ID; preserve their original hex spelling.
    @memcpy(output[0..24], text[0..24]);
    const hex = "0123456789abcdef";
    const header = [_]u8{ code, @intCast(result.len >> 8), @truncate(result.len) };
    var pos: usize = 24;
    for (header) |b| {
        output[pos] = hex[b >> 4];
        output[pos + 1] = hex[b & 15];
        pos += 2;
    }
    for (result) |b| {
        output[pos] = hex[b >> 4];
        output[pos + 1] = hex[b & 15];
        pos += 2;
    }
    output[pos] = '\n';
    return output[0 .. pos + 1];
}

test "ping echo empty and malformed frames" {
    var out: [max_response_text]u8 = undefined;
    try std.testing.expectEqualStrings("000000000000000100000002000004504f4e47\n", respondWith("000000000000000100000002000101\n", &out, null).?);
    try std.testing.expectEqualStrings("00000000000000010000000200000200ff\n", respondWith("00000000000000010000000200030200ff", &out, null).?);
    try std.testing.expectEqualStrings("000000000000000100000002010000\n", respondWith("0000000000000001000000020000", &out, null).?);
    try std.testing.expect(respondWith("000000000000000100000002000201", &out, null) == null);
    try std.testing.expect(respondWith("00000000000000010000000200010g", &out, null) == null);
    try std.testing.expect(respondWith("000", &out, null) == null);
}

test "maximum length echo" {
    var input: [max_request_text]u8 = undefined;
    @memcpy(input[0..30], "000000000000000100000002010002");
    @memset(input[30 .. input.len - 1], 'a');
    input[input.len - 1] = '\n';
    var out: [max_response_text]u8 = undefined;
    const result = respondWith(&input, &out, null).?;
    try std.testing.expectEqual(@as(usize, 30 + 2 * 255 + 1), result.len);
    try std.testing.expectEqualStrings("0000000000000001000000020000ff", result[0..30]);
    for (result[30 .. result.len - 1]) |c| try std.testing.expectEqual(@as(u8, 'a'), c);
}
