// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const protocol = @import("protocol.zig");
const uci = @import("uci.zig");
const plan = @import("management_plan.zig");

pub const max_objects = 512;

pub const Identity = struct { id: plan.Id, name: ?[]const u8, source: plan.Source };

pub const Section = struct {
    info: uci.SectionInfo,
    name: ?[]const u8,

    pub fn identity(self: Section, package: plan.Package, snap_id: plan.Id, sections: []const Section, index: usize) !Identity {
        const section = self.info;
        if (!typeValid(section.section_type) or !protocol.isValidUciName(section.name)) return error.Unreadable;
        const name = if (!section.anonymous) self.name else unique: {
            const candidate = self.name orelse break :unique null;
            if (!plan.validLocator(candidate)) break :unique null;
            for (sections, 0..) |other, i| {
                if (i != index and std.mem.eql(u8, other.info.section_type, section.section_type) and
                    other.name != null and std.mem.eql(u8, other.name.?, candidate)) break :unique null;
            }
            break :unique candidate;
        };
        const source: plan.Source = if (!section.anonymous) .named else if (name != null) .anonymous else .observation;
        const id = if (name) |n| plan.locatorId(package, section.section_type, source, n) else observedId(package, snap_id, index);
        return .{ .id = id, .name = name, .source = source };
    }
};

pub fn collect(ctx: *uci.Context, package: []const u8, out: []Section) ![]const Section {
    var count: usize = 0;
    while (true) : (count += 1) {
        const section = ctx.sectionAt(package, count) catch |err| switch (err) {
            error.NotFound => break,
            else => return err,
        };
        if (count == out.len) return error.TooLarge;
        const name = if (section.anonymous) try ctx.scalar(package, section.name, "name") else section.name;
        out[count] = .{ .info = section, .name = name };
    }
    return out[0..count];
}

fn typeValid(name: []const u8) bool {
    if (name.len == 0 or name.len > 63) return false;
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-') return false;
    return true;
}

pub fn observedId(package: plan.Package, snap_id: plan.Id, index: usize) plan.Id {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("fttr-v0-observe\x00");
    hash.update(&snap_id);
    hash.update(&.{@backingInt(package)});
    hash.update(&std.mem.toBytes(std.mem.nativeToBig(u32, @intCast(index))));
    return hash.finalResult()[0..16].*;
}
