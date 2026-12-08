// SPDX-License-Identifier: Apache-2.0
//! Reference namespaces in the local UCI inventory. A kernel device name,
//! a logical netifd interface, and a UCI radio section are distinct names.
const std = @import("std");
const locate = @import("management_locator.zig");
const plan = @import("management_plan.zig");
const topology = @import("management_topology.zig");
const uci = @import("uci.zig");

const eql = std.mem.eql;
const Domain = enum { device, logical, radio, zone };
const Field = struct { domain: Domain, list: bool = false, wildcard: bool = false };
const Alias = struct {
    bytes: [255]u8 = undefined,
    len: u8,
    id: plan.Id,
    domain: Domain,

    fn name(self: *const Alias) []const u8 {
        return self.bytes[0..self.len];
    }
};

pub const Index = struct {
    aliases: [locate.max_objects + 4]Alias = undefined,
    count: usize = 0,

    fn add(self: *Index, domain: Domain, name: []const u8, id: plan.Id) !void {
        if (!plan.validLocator(name)) return;
        if (self.count == self.aliases.len) return error.TooLarge;
        const alias = &self.aliases[self.count];
        alias.* = .{ .len = @intCast(name.len), .id = id, .domain = domain };
        @memcpy(alias.bytes[0..name.len], name);
        self.count += 1;
    }

    pub fn addPorts(self: *Index, snapshot: *const topology.Snapshot) !void {
        for (&snapshot.ports) |port| if (port.available) {
            try self.add(.device, port.ifname, plan.locatorId(.topology, "port", .virtual, @tagName(port.role)));
        };
    }

    pub fn addSections(self: *Index, ctx: *uci.Context, package: plan.Package, name: []const u8, snap: plan.Id, sections: []const locate.Section) !void {
        for (sections, 0..) |row, i| {
            const section = row.info;
            const domain: Domain = switch (package) {
                .network => if (eql(u8, section.section_type, "interface") and !section.anonymous)
                    .logical
                else if (eql(u8, section.section_type, "device")) .device else continue,
                .wireless => if (eql(u8, section.section_type, "wifi-device") and !section.anonymous) .radio else continue,
                .firewall => if (eql(u8, section.section_type, "zone")) .zone else continue,
                else => continue,
            };
            const alias = switch (domain) {
                .device, .zone => (try ctx.scalar(name, section.name, "name")) orelse continue,
                .logical, .radio => section.name,
            };
            try self.add(domain, alias, (try row.identity(package, snap, sections, i)).id);
        }
    }

    const Lookup = union(enum) { id: plan.Id, dangling, unresolved };

    fn resolveToken(self: *const Index, domain: Domain, text: []const u8) Lookup {
        const use_logical = domain == .device and std.mem.startsWith(u8, text, "@");
        const kind = if (use_logical) .logical else domain;
        const name = if (use_logical) text[1..] else text;
        var found: ?plan.Id = null;
        for (self.aliases[0..self.count]) |*alias| {
            if (alias.domain != kind or !eql(u8, alias.name(), name)) continue;
            if (found != null) return .unresolved;
            found = alias.id;
        }
        if (found) |id| return .{ .id = id };
        if (std.mem.startsWith(u8, name, "fttr_")) return .unresolved;
        if (kind == .device) {
            if (std.mem.indexOfAny(u8, name, "*?[]+:") != null) return .unresolved;
            if (std.mem.indexOfScalar(u8, name, '.') != null) return .unresolved;
        }
        return .dangling;
    }

    fn find(self: *const Index, domain: Domain, text: []const u8) ?plan.Id {
        return switch (self.resolveToken(domain, text)) {
            .id => |id| id,
            .dangling, .unresolved => null,
        };
    }

    pub fn device(self: *const Index, name: []const u8) ?plan.Id {
        return self.find(.device, name);
    }

    pub fn keepRemovals(self: *Index, document: plan.Plan) !void {
        var entries = document;
        var removed: [locate.max_objects]plan.Id = undefined;
        var count: usize = 0;
        while (try entries.nextEntry()) |entry| {
            if (entry.action != .remove or entry.package != .network) continue;
            if (count == removed.len) return error.TooLarge;
            removed[count] = entry.id;
            count += 1;
        }
        var retained: usize = 0;
        for (self.aliases[0..self.count], 0..) |*alias, i| {
            for (removed[0..count]) |id| {
                if (!eql(u8, &alias.id, &id)) continue;
                if (retained != i) self.aliases[retained] = alias.*;
                retained += 1;
                break;
            }
        }
        self.count = retained;
    }

    /// Inspect the retained candidate, not the original field: an explicitly
    /// removed or rewired consumer cannot block retirement of its old target.
    pub fn guardRetained(self: *const Index, ctx: *uci.Context, package: plan.Package, pkg: []const u8) !void {
        if (self.count == 0) return;
        var sections: [locate.max_objects]locate.Section = undefined;
        var scratch: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &scratch);
        for (try locate.collect(ctx, pkg, &sections)) |row| {
            const section = row.info;
            for (0..129) |i| {
                const option = ctx.optionAt(pkg, section.name, i) catch |err| switch (err) {
                    error.NotFound => break,
                    else => return err,
                };
                if (i == 128) return error.TooLarge;
                const field = referenceField(package, section.section_type, option.name) orelse continue;
                for (0..locate.max_objects + 1) |j| {
                    const value = ctx.get(pkg, section.name, option.name, j, &scratch) catch |err| switch (err) {
                        error.NotFound => break,
                        else => return err,
                    };
                    if (j == locate.max_objects) return error.TooLarge;
                    var names = std.mem.tokenizeAny(u8, value.data, " \t");
                    while (names.next()) |name| if (self.couldReference(field.domain, name)) return error.Protected;
                }
            }
        }
    }

    fn couldReference(self: *const Index, domain: Domain, value: []const u8) bool {
        const logical = domain == .device and std.mem.startsWith(u8, value, "@");
        const kind = if (logical) .logical else domain;
        const name = if (logical) value[1..] else value;
        // netifd bridge-vlan member policy suffix and firewall device wildcard.
        const stem = if (kind == .device) name[0 .. std.mem.indexOfScalar(u8, name, ':') orelse name.len] else name;
        for (self.aliases[0..self.count]) |*alias| {
            if (alias.domain != kind) continue;
            const target = alias.name();
            if (eql(u8, target, stem)) return true;
            if (kind != .device) continue;
            if (std.mem.startsWith(u8, stem, target) and stem.len > target.len and stem[target.len] == '.') return true;
            if (std.mem.indexOfAny(u8, stem, "*?[]+")) |wildcard| {
                if (std.mem.startsWith(u8, target, stem[0..wildcard])) return true;
            }
        }
        return false;
    }

    pub fn read(self: *const Index, ctx: *uci.Context, package: plan.Package, pkg: []const u8, section: uci.SectionInfo, option: []const u8, refs: []plan.Id, scratch: []u8) !?Result {
        const field = referenceField(package, section.section_type, option) orelse return null;
        var n: usize = 0;
        var has_dangling = false;
        for (0..locate.max_objects + 1) |i| {
            const value = ctx.get(pkg, section.name, option, i, scratch) catch |err| switch (err) {
                error.NotFound => break,
                else => return err,
            };
            if (!field.list and value.is_list) return .unresolved;
            if (field.wildcard and !value.is_list and eql(u8, value.data, "*")) return .wildcard;
            if (!field.list) {
                return switch (self.resolveToken(field.domain, value.data)) {
                    .id => |id| blk: {
                        refs[0] = id;
                        break :blk .{ .scalar = refs[0] };
                    },
                    .dangling => .dangling,
                    .unresolved => .unresolved,
                };
            }
            var tokens = std.mem.tokenizeAny(u8, value.data, " \t");
            while (tokens.next()) |token| {
                switch (self.resolveToken(field.domain, token)) {
                    .id => |id| {
                        if (n == refs.len) return error.TooLarge;
                        for (refs[0..n]) |existing| if (eql(u8, &existing, &id)) return .unresolved;
                        refs[n] = id;
                        n += 1;
                    },
                    .dangling => has_dangling = true,
                    .unresolved => return .unresolved,
                }
            }
        }
        if (!field.list) return .unresolved;
        if (n == 0 and has_dangling) return .dangling;
        return .{ .list = refs[0..n] };
    }
};

pub const Result = union(enum) { scalar: plan.Id, list: []const plan.Id, dangling, unresolved, wildcard };

fn referenceField(package: plan.Package, kind: []const u8, name: []const u8) ?Field {
    switch (package) {
        .network => {
            if (eql(u8, kind, "interface")) {
                if (eql(u8, name, "device")) return .{ .domain = .device };
                if (eql(u8, name, "ifname")) return .{ .domain = .device, .list = true };
            }
            if (eql(u8, kind, "device")) {
                if (eql(u8, name, "ifname")) return .{ .domain = .device };
                if (eql(u8, name, "ports")) return .{ .domain = .device, .list = true };
            }
            if (eql(u8, kind, "bridge-vlan")) {
                if (eql(u8, name, "device")) return .{ .domain = .device };
                if (eql(u8, name, "ports")) return .{ .domain = .device, .list = true };
            }
            if ((eql(u8, kind, "route") or eql(u8, kind, "route6")) and eql(u8, name, "interface")) return .{ .domain = .logical };
            if ((eql(u8, kind, "rule") or eql(u8, kind, "rule6")) and (eql(u8, name, "in") or eql(u8, name, "out"))) return .{ .domain = .logical };
        },
        .wireless => if (eql(u8, kind, "wifi-iface")) {
            if (eql(u8, name, "device")) return .{ .domain = .radio };
            if (eql(u8, name, "network")) return .{ .domain = .logical, .list = true };
        },
        .dhcp => {
            if (eql(u8, kind, "dhcp") and eql(u8, name, "interface")) return .{ .domain = .logical };
            if (eql(u8, kind, "dnsmasq") and (eql(u8, name, "interface") or eql(u8, name, "notinterface"))) return .{ .domain = .logical, .list = true };
        },
        .firewall => {
            if (eql(u8, kind, "zone")) {
                if (eql(u8, name, "network")) return .{ .domain = .logical, .list = true };
                if (eql(u8, name, "device")) return .{ .domain = .device, .list = true };
            }
            if ((eql(u8, kind, "rule") or eql(u8, kind, "forwarding") or eql(u8, kind, "redirect") or eql(u8, kind, "nat")) and
                (eql(u8, name, "src") or eql(u8, name, "dest"))) return .{ .domain = .zone, .wildcard = true };
        },
        .topology => {},
    }
    return null;
}
