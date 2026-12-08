// SPDX-License-Identifier: Apache-2.0
// Deterministic CBOR plan validation. Views borrow the bounded upload buffer.
const std = @import("std");
const protocol = @import("protocol.zig");
pub const Id = [16]u8;
const Digest = [32]u8;
pub const max_size = 65_536;
const max_objects = 512;
pub const put_page = protocol.max_data - 22;

pub const Begin = struct {
    id: Id,
    baseline: Id,
    revision: Digest,
    size: u32,
    digest: Digest,

    pub fn decode(body: []const u8) !Begin {
        if (body.len != 100 or std.mem.allEqual(u8, body[0..16], 0) or std.mem.allEqual(u8, body[16..32], 0)) return error.BadFormat;
        const size = std.mem.readInt(u32, body[64..68], .big);
        if (size == 0) return error.BadFormat;
        if (size > max_size) return error.TooLarge;
        return .{ .id = body[0..16].*, .baseline = body[16..32].*, .revision = body[32..64].*, .size = size, .digest = body[68..100].* };
    }
};

/// One bounded upload. A request replay can acknowledge already received
/// bytes, but cannot append using a partly overlapping range.
pub const Upload = struct {
    request: ?Begin = null,
    len: u32 = 0,
    bytes: [max_size]u8 = undefined,

    pub fn begin(self: *Upload, req: Begin) !void {
        if (self.request) |current| {
            if (!std.mem.eql(u8, &current.id, &req.id)) return error.Busy;
            if (!std.meta.eql(current, req)) return error.Conflict;
            return;
        }
        self.request = req;
    }

    pub fn put(self: *Upload, body: []const u8) !void {
        if (body.len <= 20 or body.len > 20 + put_page) return error.BadFormat;
        const req = self.request orelse return error.UnknownId;
        if (!std.mem.eql(u8, body[0..16], &req.id)) return error.UnknownId;
        const offset = std.mem.readInt(u32, body[16..20], .big);
        const chunk = body[20..];
        if (offset > req.size or chunk.len > req.size - offset) return error.BadFormat;
        const end = offset + @as(u32, @intCast(chunk.len));
        if (offset < self.len) {
            if (end > self.len or !std.mem.eql(u8, self.bytes[offset..end], chunk)) return error.Conflict;
            return;
        }
        if (offset != self.len) return error.Conflict;
        @memcpy(self.bytes[offset..end], chunk);
        self.len = end;
    }

    pub fn plan(self: *const Upload) !Plan {
        const req = self.request orelse return error.UnknownId;
        if (self.len != req.size) return error.Incomplete;
        const doc = self.bytes[0..self.len];
        var digest: Digest = undefined;
        std.crypto.hash.sha2.Sha256.hash(doc, &digest, .{});
        if (!std.mem.eql(u8, &digest, &req.digest)) return error.Conflict;
        return Plan.decode(doc);
    }

    pub fn reset(self: *Upload) void {
        std.crypto.secureZero(u8, self.bytes[0..self.len]);
        self.len = 0;
        self.request = null;
    }
};

const Reader = struct {
    tail: []const u8,

    fn take(self: *Reader, n: usize) ![]const u8 {
        if (n > self.tail.len) return error.BadFormat;
        const result = self.tail[0..n];
        self.tail = self.tail[n..];
        return result;
    }

    fn head(self: *Reader, major: u8) !usize {
        const first = (try self.take(1))[0];
        if (first >> 5 != major) return error.BadFormat;
        const small = first & 31;
        const value, const minimum = switch (small) {
            0...23 => .{ @as(usize, small), @as(usize, 0) },
            24 => .{ @as(usize, (try self.take(1))[0]), @as(usize, 24) },
            25 => .{ @as(usize, std.mem.readInt(u16, (try self.take(2))[0..2], .big)), @as(usize, 256) },
            26 => .{ @as(usize, std.mem.readInt(u32, (try self.take(4))[0..4], .big)), @as(usize, 65_536) },
            else => return error.BadFormat,
        };
        if (value < minimum or value > max_size) return error.BadFormat;
        return value;
    }

    fn count(self: *Reader, max: usize) !usize {
        const n = try self.head(4);
        if (n > max or n > self.tail.len) return error.BadFormat;
        return n;
    }

    fn array(self: *Reader, len: usize) !void {
        if (try self.count(len) != len) return error.BadFormat;
    }

    fn int(self: *Reader, min: u8, max: u8) !u8 {
        const n = try self.head(0);
        if (n < min or n > max) return error.BadFormat;
        return @intCast(n);
    }

    fn text(self: *Reader) ![]const u8 {
        const s = try self.take(try self.head(3));
        if (s.len > 4096 or !std.unicode.utf8ValidateSlice(s) or std.mem.indexOfScalar(u8, s, 0) != null) return error.BadFormat;
        return s;
    }

    fn id(self: *Reader) !Id {
        if (try self.head(2) != 16) return error.BadFormat;
        const value = (try self.take(16))[0..16].*;
        if (std.mem.allEqual(u8, &value, 0)) return error.BadFormat;
        return value;
    }
};

pub const Action = enum(u8) { ensure = 1, remove };
pub const Source = enum(u8) { named, anonymous, virtual, observation };
pub const Target = enum(u8) { empty, nonempty };
pub const Package = enum(u8) { network = 1, wireless, dhcp, firewall, topology };
pub const FieldKind = enum(u8) { text = 0, list = 1, reference = 3, references = 4, delete = 5, secret = 6, ports = 7, number = 9, boolean = 10 };
pub const Check = enum(u8) { config_match = 1, vlan_ready, bridge_interface_ready, wlan_state, management_ready, absent, port_binding, wlan_set_match };

pub const References = struct {
    reader: Reader,

    pub fn next(self: *References) !?Id {
        if (self.reader.tail.len == 0) return null;
        return try self.reader.id();
    }
};

pub fn locatorId(package: Package, section_type: []const u8, source: Source, name: []const u8) Id {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("fttr-v0-object\x00");
    hash.update(&.{ @backingInt(package), @backingInt(source), @intCast(section_type.len) });
    hash.update(section_type);
    hash.update(&std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(name.len))));
    hash.update(name);
    return hash.finalResult()[0..16].*;
}

pub fn validLocator(name: []const u8) bool {
    if (name.len == 0 or name.len > 255) return false;
    const view = std.unicode.Utf8View.init(name) catch return false;
    var chars = view.iterator();
    while (chars.nextCodepoint()) |c| if (c < 32 or (c >= 127 and c <= 159)) return false;
    return true;
}

pub const Field = struct {
    option: []const u8,
    kind: FieldKind,
    // The encoded array or ID is validated already; string slices are decoded.
    value: []const u8,

    pub fn reference(self: Field) !Id {
        if (self.kind != .reference) return error.BadFormat;
        var reader = Reader{ .tail = self.value };
        return reader.id();
    }

    pub fn boolean(self: Field) !bool {
        if (self.kind != .boolean) return error.BadFormat;
        return self.value[0] == 0xf5;
    }

    pub fn number(self: Field) !u16 {
        if (self.kind != .number) return error.BadFormat;
        var reader = Reader{ .tail = self.value };
        return @intCast(try reader.head(0));
    }

    pub fn references(self: Field) !References {
        if (self.kind != .references) return error.BadFormat;
        var reader = Reader{ .tail = self.value };
        _ = try reader.count(max_objects);
        return .{ .reader = reader };
    }

    fn decode(r: *Reader) !Field {
        try r.array(3);
        const option = try r.text();
        if (option.len > 63 or !protocol.isValidUciName(option)) return error.BadFormat;
        const kind: FieldKind = switch (try r.int(0, 10)) {
            0 => .text,
            1 => .list,
            3 => .reference,
            4 => .references,
            5 => .delete,
            6 => .secret,
            7 => .ports,
            9 => .number,
            10 => .boolean,
            else => return error.BadFormat,
        };
        const start = r.tail;
        switch (kind) {
            .text, .secret => return .{ .option = option, .kind = kind, .value = try r.text() },
            .delete => if ((try r.take(1))[0] != 0xf6) return error.BadFormat,
            .reference => _ = try r.id(),
            .number => if (try r.head(0) > std.math.maxInt(u16)) return error.BadFormat,
            .boolean => if (switch ((try r.take(1))[0]) {
                0xf4, 0xf5 => false,
                else => true,
            }) return error.BadFormat,
            .list => for (0..try r.count(max_objects)) |_| {
                _ = try r.text();
            },
            .references => for (0..try r.count(max_objects)) |_| {
                _ = try r.id();
            },
            .ports => {
                var seen: [max_objects]Id = undefined;
                for (0..try r.count(max_objects)) |i| {
                    try r.array(2);
                    const id = try r.id();
                    for (seen[0..i]) |previous| if (std.mem.eql(u8, &previous, &id)) return error.BadFormat;
                    seen[i] = id;
                    _ = switch (try r.int(1, 7)) {
                        1, 2, 6 => {},
                        else => return error.BadFormat,
                    };
                }
            },
        }
        return .{ .option = option, .kind = kind, .value = start[0 .. start.len - r.tail.len] };
    }
};

pub const Fields = struct {
    reader: Reader,

    pub fn next(self: *Fields) !?Field {
        if (self.reader.tail.len == 0) return null;
        return try Field.decode(&self.reader);
    }
};

pub const Entry = struct {
    id: Id,
    package: Package,
    kind: []const u8,
    source: Source,
    name: ?[]const u8,
    action: Action,
    fields: []const u8,

    pub fn options(self: Entry) Fields {
        return .{ .reader = .{ .tail = self.fields } };
    }

    fn decode(r: *Reader) !Entry {
        try r.array(7);
        const id = try r.id();
        const package: Package = @fromBackingInt(try r.int(1, 2));
        const kind = try r.text();
        if (kind.len == 0 or kind.len > 63) return error.BadFormat;
        for (kind) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return error.BadFormat;
        const source: Source = @fromBackingInt(try r.int(0, 3));
        const name = if (source == .observation) blk: {
            if ((try r.take(1))[0] != 0xf6) return error.BadFormat;
            break :blk null;
        } else try r.text();
        const action: Action = @fromBackingInt(try r.int(1, 2));
        if (source == .virtual) return error.BadFormat;
        if (name) |n| {
            if (!validLocator(n) or (source == .named and !protocol.isValidUciName(n))) return error.BadFormat;
            if (!std.mem.eql(u8, &id, &locatorId(package, kind, source, n))) return error.BadFormat;
        } else if (package != .wireless or !std.mem.eql(u8, kind, "wifi-iface") or action != .remove) return error.BadFormat;
        const count = try r.count(128);
        if (action == .remove and count != 0) return error.BadFormat;
        const start = r.tail;
        var previous: []const u8 = "";
        for (0..count) |_| {
            const field = try Field.decode(r);
            if (std.mem.order(u8, previous, field.option) != .lt) return error.BadFormat;
            previous = field.option;
        }
        return .{ .id = id, .package = package, .kind = kind, .source = source, .name = name, .action = action, .fields = start[0 .. start.len - r.tail.len] };
    }
};

pub const Requirement = struct {
    stage: u8,
    id: Id,
    check: Check,

    fn decode(r: *Reader) !Requirement {
        try r.array(3);
        return .{ .stage = try r.int(1, 2), .id = try r.id(), .check = @fromBackingInt(try r.int(1, 8)) };
    }

    fn before(a: Requirement, b: Requirement) bool {
        if (a.stage != b.stage) return a.stage < b.stage;
        return switch (std.mem.order(u8, &a.id, &b.id)) {
            .lt => true,
            .gt => false,
            .eq => @backingInt(a.check) < @backingInt(b.check),
        };
    }
};

pub const Plan = struct {
    target: Target,
    entries: []const u8,
    checks: []const u8,

    pub fn decode(document: []const u8) !Plan {
        if (document.len > max_size) return error.TooLarge;
        var r: Reader = .{ .tail = document };
        try r.array(4);
        _ = try r.int(0, 0);
        const target: Target = @fromBackingInt(try r.int(0, 1));
        const count = try r.count(max_objects);
        const start = r.tail;
        var prev: Id = @splat(0);
        var has_ensure = false;
        for (0..count) |_| {
            const entry = try Entry.decode(&r);
            if (std.mem.order(u8, &prev, &entry.id) != .lt) return error.BadFormat;
            prev = entry.id;
            has_ensure = has_ensure or entry.action == .ensure;
        }
        if (has_ensure != (target == .nonempty)) return error.BadFormat;
        const entries = start[0 .. start.len - r.tail.len];
        const n = try r.count(2 * 8 * max_objects);
        const checks = r.tail;
        var previous: ?Requirement = null;
        for (0..n) |_| {
            const check = try Requirement.decode(&r);
            if (previous) |p| if (!p.before(check)) return error.BadFormat;
            previous = check;
        }
        if (r.tail.len != 0) return error.BadFormat;
        return .{ .target = target, .entries = entries, .checks = checks };
    }

    pub fn nextEntry(self: *Plan) !?Entry {
        if (self.entries.len == 0) return null;
        var r: Reader = .{ .tail = self.entries };
        const entry = try Entry.decode(&r);
        self.entries = r.tail;
        return entry;
    }

    pub fn nextCheck(self: *Plan) !?Requirement {
        if (self.checks.len == 0) return null;
        var r: Reader = .{ .tail = self.checks };
        const check = try Requirement.decode(&r);
        self.checks = r.tail;
        return check;
    }
};

test "plan validates sorted typed fields, checks and exact encoding" {
    const bytes = locatorId(.wireless, "wifi-iface", .named, "test_ap");
    const id = "\x50" ++ bytes;
    const fields = "\x82\x83\x63key\x06\x68test-key\x83\x64ssid\x00\x67test-ap";
    const entry = "\x87" ++ id ++ "\x02\x6awifi-iface\x00\x67test_ap\x01" ++ fields;
    const check = "\x83\x02" ++ id ++ "\x04";
    const doc = "\x84\x00\x01\x81" ++ entry ++ "\x81" ++ check;
    var plan = try Plan.decode(doc);
    const item = (try plan.nextEntry()).?;
    try std.testing.expectEqual(Action.ensure, item.action);
    try std.testing.expectEqual(Package.wireless, item.package);
    var options = item.options();
    try std.testing.expectEqual(FieldKind.secret, (try options.next()).?.kind);
    try std.testing.expectEqualStrings("test-ap", (try options.next()).?.value);
    try std.testing.expect(try options.next() == null);
    try std.testing.expectEqual(Check.wlan_state, (try plan.nextCheck()).?.check);
    try std.testing.expectError(error.BadFormat, Plan.decode(doc ++ "\x00"));
    try std.testing.expectError(error.BadFormat, Plan.decode("\x84\x18\x00\x00\x80\x80"));
    try std.testing.expectError(error.BadFormat, Plan.decode("\x84\x00\x01\x82" ++ entry ++ entry ++ "\x80"));
    try std.testing.expectError(error.BadFormat, Plan.decode("\x84\x00\x01\x81" ++ entry ++ "\x82" ++ check ++ check));
}

test "plan upload checks offset, identical retransmission and document digest" {
    const doc = "\x84\x00\x00\x80\x80";
    var begin_frame: [100]u8 = @splat(1);
    std.mem.writeInt(u32, begin_frame[64..68], doc.len, .big);
    std.crypto.hash.sha2.Sha256.hash(doc, begin_frame[68..100], .{});
    const start = try Begin.decode(&begin_frame);
    var upload: Upload = .{};
    defer upload.reset();
    try upload.begin(start);
    try upload.begin(start);
    var other = start;
    other.revision[0] ^= 1;
    try std.testing.expectError(error.Conflict, upload.begin(other));
    var frame: [20 + doc.len]u8 = @splat(1);
    std.mem.writeInt(u32, frame[16..20], 2, .big);
    @memcpy(frame[20..23], doc[2..]);
    try std.testing.expectError(error.Conflict, upload.put(frame[0..23]));
    std.mem.writeInt(u32, frame[16..20], 0, .big);
    @memcpy(frame[20..], doc);
    try upload.put(frame[0..22]);
    try upload.put(frame[0..22]);
    try std.testing.expectError(error.Conflict, upload.put(&frame));
    try std.testing.expectError(error.Incomplete, upload.plan());
    std.mem.writeInt(u32, frame[16..20], 2, .big);
    @memcpy(frame[20..23], doc[2..]);
    try upload.put(frame[0..23]);
    _ = try upload.plan();
    upload.bytes[3] ^= 1;
    try std.testing.expectError(error.Conflict, upload.plan());
}

test "Rust template plan interoperates across full upload pages" {
    const hex = @embedFile("testdata/management-v0-plan.hex");
    var document: [hex.len / 2]u8 = undefined;
    var lines = std.mem.tokenizeScalar(u8, hex, '\n');
    var size: usize = 0;
    while (lines.next()) |line| {
        const bytes = try std.fmt.hexToBytes(document[size..], std.mem.trimEnd(u8, line, "\r"));
        size += bytes.len;
    }

    var upload: Upload = .{};
    defer upload.reset();
    var begin_frame: [100]u8 = @splat(1);
    std.mem.writeInt(u32, begin_frame[64..68], @intCast(size), .big);
    std.crypto.hash.sha2.Sha256.hash(document[0..size], begin_frame[68..100], .{});
    try upload.begin(try Begin.decode(&begin_frame));

    var page: [20 + put_page]u8 = @splat(1);
    var offset: usize = 0;
    while (offset < size) {
        std.mem.writeInt(u32, page[16..20], @intCast(offset), .big);
        const len = @min(put_page, size - offset);
        @memcpy(page[20..][0..len], document[offset..][0..len]);
        try upload.put(page[0 .. 20 + len]);
        try upload.put(page[0 .. 20 + len]);
        offset += len;
    }
    var plan = try upload.plan();
    try std.testing.expectEqual(Target.nonempty, plan.target);
    var ensures: usize = 0;
    var removes: usize = 0;
    var unnamed: usize = 0;
    while (try plan.nextEntry()) |entry| switch (entry.action) {
        .ensure => ensures += 1,
        .remove => {
            removes += 1;
            if (entry.source == .observation) {
                try std.testing.expectEqual(Package.wireless, entry.package);
                try std.testing.expect(entry.name == null);
                unnamed += 1;
            }
        },
    };
    try std.testing.expectEqual(@as(usize, 4), ensures);
    try std.testing.expectEqual(@as(usize, 3), removes);
    try std.testing.expectEqual(@as(usize, 1), unnamed);
    var checks: usize = 0;
    var absences: usize = 0;
    while (try plan.nextCheck()) |item| {
        checks += 1;
        if (item.check == .absent) {
            try std.testing.expectEqual(@as(u8, 2), item.stage);
            absences += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 21), checks);
    try std.testing.expectEqual(removes, absences);
}
