// SPDX-License-Identifier: Apache-2.0
//! Board identity and live port facts for the V0 configuration service.
const std = @import("std");
const network = @import("management_network.zig");
const wireless = @import("management_wireless.zig");
const plan = @import("management_plan.zig");
const runtime = @import("management_runtime.zig");
const uci = @import("uci.zig");
const locate = @import("management_locator.zig");

extern "c" fn open([*:0]const u8, c_int, ...) c_int;
extern "c" fn read(c_int, [*]u8, usize) isize;
extern "c" fn close(c_int) c_int;

const eql = std.mem.eql;
pub const Board = enum { hl202_du_c };
const cloexec = 0x80000;
const management_interface = "lan";
const pkg = "network";

const Mapping = struct { role: network.Port.Role, name: []const u8 };
const hl202_ports = [_]Mapping{
    .{ .role = .uplink, .name = "pon0" },
    .{ .role = .lan1, .name = "lan1" },
    .{ .role = .lan2, .name = "eth1" },
};

pub const Port = struct {
    role: network.Port.Role,
    ifname: []const u8,
    master: ?runtime.Ifname = null,
    available: bool = false,
    tagged: bool = false,
    untagged: bool = false,
};

pub const Snapshot = struct {
    ports: [hl202_ports.len]Port,
    management_bridge: ?runtime.Ifname,

    pub fn invalidateConfig(self: *Snapshot) void {
        self.management_bridge = null;
        for (&self.ports) |*port| {
            port.tagged = false;
            port.untagged = false;
        }
    }

    pub fn requireManagement(self: *const Snapshot) !void {
        if (self.management_bridge == null or !self.ports[0].available or !self.ports[0].tagged)
            return error.Topology;
    }

    pub fn verifyConfig(self: *Snapshot, ctx: *uci.Context) !void {
        if (self.management_bridge) |bridge| {
            const uplink = &self.ports[0];
            if (!try managementConfigured(ctx, bridge.string(), uplink.ifname)) {
                self.management_bridge = null;
                uplink.tagged = false;
            }
        }
        for (self.ports[1..]) |*port| {
            if (!port.available or !try configuredAsExternalMember(ctx, port.ifname)) continue;
            port.tagged = false;
            port.untagged = false;
        }
    }

    pub fn isProtectedNetwork(self: *const Snapshot, ctx: *uci.Context, section: locate.Section) !bool {
        const name = section.name orelse return true;
        if (!std.mem.startsWith(u8, name, "fttr_")) return true;
        if (section.info.anonymous) return true;
        if (eql(u8, section.info.name, management_interface)) return true;
        if (self.management_bridge) |bridge| {
            if (eql(u8, name, bridge.string())) return true;
        }
        if (eql(u8, section.info.section_type, "device")) {
            const dev_type = (try ctx.scalar(pkg, section.info.name, "type")) orelse return true;
            if (!eql(u8, dev_type, "8021q") and !eql(u8, dev_type, "bridge")) return true;
            const inner = (try ctx.scalar(pkg, section.info.name, "name")) orelse return true;
            for (self.ports) |port| if (eql(u8, inner, port.ifname)) return true;
            return false;
        }
        if (eql(u8, section.info.section_type, "interface")) {
            const proto = (try ctx.scalar(pkg, section.info.name, "proto")) orelse return true;
            if (!eql(u8, proto, "none") and !eql(u8, proto, "dhcp")) return true;
            if (try ctx.scalar(pkg, section.info.name, "device")) |dev| {
                if (self.management_bridge) |bridge| if (eql(u8, dev, bridge.string())) return true;
            }
            return false;
        }
        return true;
    }

    pub fn toNetworkPorts(self: *const Snapshot, out: *[hl202_ports.len]network.Port) []const network.Port {
        for (&self.ports, out) |src, *dst| {
            dst.* = .{
                .role = src.role,
                .ifname = src.ifname,
                .tagged = src.tagged,
                .untagged = src.untagged,
            };
        }
        return out[0..self.ports.len];
    }
};

pub const NetworkPolicyContext = struct {
    ports: [hl202_ports.len]network.Port = undefined,
    port_count: usize = 0,
    management_bridge: ?runtime.Ifname = null,

    pub fn update(self: *NetworkPolicyContext, snapshot: *const Snapshot) void {
        self.port_count = snapshot.toNetworkPorts(&self.ports).len;
        self.management_bridge = snapshot.management_bridge;
    }

    pub fn policy(self: *const NetworkPolicyContext) network.Policy {
        return .{
            .context = self,
            .ports = self.ports[0..self.port_count],
            .canRetire = canRetire,
            .canBind = canBind,
            .canTag = canTag,
            .canUnbind = canUnbind,
        };
    }

    fn canRetire(raw: *const anyopaque, id: plan.Id) bool {
        const self: *const NetworkPolicyContext = @ptrCast(@alignCast(raw));
        if (eql(u8, &id, &plan.locatorId(.network, "interface", .named, management_interface))) return false;
        if (self.management_bridge) |bridge| {
            if (eql(u8, &id, &plan.locatorId(.network, "device", .named, bridge.string()))) return false;
            if (eql(u8, &id, &plan.locatorId(.network, "device", .anonymous, bridge.string()))) return false;
        }
        for (self.ports[0..self.port_count]) |port| {
            if (eql(u8, &id, &plan.locatorId(.topology, "port", .virtual, @tagName(port.role)))) return false;
        }
        return true;
    }

    fn canTag(raw: *const anyopaque, parent: []const u8, vid: u16, section_name: []const u8) bool {
        const self: *const NetworkPolicyContext = @ptrCast(@alignCast(raw));
        if (vid == 0 or vid > 4094 or !std.mem.startsWith(u8, section_name, "fttr_")) return false;
        for (self.ports[0..self.port_count]) |port| {
            if (eql(u8, port.ifname, parent)) return port.tagged;
        }
        return false;
    }

    fn canBind(raw: *const anyopaque, bridge_name: []const u8, member_name: []const u8) bool {
        const self: *const NetworkPolicyContext = @ptrCast(@alignCast(raw));
        if (!std.mem.startsWith(u8, bridge_name, "fttr_b_")) return false;
        if (std.mem.startsWith(u8, member_name, "fttr_")) return true;
        for (self.ports[0..self.port_count]) |port| {
            if (port.role != .uplink and eql(u8, port.ifname, member_name)) return port.untagged;
        }
        return false;
    }

    fn canUnbind(_: *const anyopaque, bridge_name: []const u8, _: []const u8) bool {
        return std.mem.startsWith(u8, bridge_name, "fttr_b_");
    }
};

pub const max_radios = 8;

pub const RadioRegistry = struct {
    radios: [max_radios]wireless.Radio = undefined,
    names: [max_radios][64]u8 = undefined,
    len: usize = 0,

    pub fn slice(self: *const RadioRegistry) []const wireless.Radio {
        return self.radios[0..self.len];
    }

    pub fn discoverWith(self: *RadioRegistry, ctx: *uci.Context, hostapd: runtime.Hostapd, deadline: i64, supports_ap: *const fn ([]const u8, runtime.Band, i64) anyerror!bool) !void {
        self.len = 0;
        if (hostapd == .unavailable) return;
        var sections: [locate.max_objects]locate.Section = undefined;
        const all = try locate.collect(ctx, "wireless", &sections);
        for (all) |row| {
            const section = row.info;
            if (section.anonymous or !eql(u8, section.section_type, "wifi-device")) continue;
            if (section.name.len == 0 or section.name.len > 63) continue;
            var buf: [8]u8 = undefined;
            const disabled: ?uci.Value = ctx.get("wireless", section.name, "disabled", 0, &buf) catch |err| switch (err) {
                error.NotFound => null,
                error.TooLarge => continue,
                else => return err,
            };
            if (disabled) |field| if (field.is_list or !eql(u8, field.data, "0")) continue;
            const band = runtime.Band.parse((try ctx.scalar("wireless", section.name, "band")) orelse continue) orelse continue;
            if (!(supports_ap(section.name, band, deadline) catch false)) continue;
            if (self.len == max_radios) return error.TooLarge;
            @memcpy(self.names[self.len][0..section.name.len], section.name);
            var modes: std.EnumSet(wireless.Encryption) = .{};
            modes.insert(.none);
            modes.insert(.psk2);
            if (hostapd == .sae) {
                modes.insert(.sae);
                modes.insert(.sae_mixed);
            }
            self.radios[self.len] = .{
                .name = self.names[self.len][0..section.name.len],
                .modes = modes,
            };
            self.len += 1;
        }
    }

    pub fn discover(self: *RadioRegistry, ctx: *uci.Context, hostapd: runtime.Hostapd, deadline: i64) !void {
        return self.discoverWith(ctx, hostapd, deadline, runtime.supportsAp);
    }
};

fn optionHas(ctx: *uci.Context, section: []const u8, option: []const u8, member: []const u8) !bool {
    var value_buf: [4096]u8 = undefined;
    for (0..locate.max_objects + 1) |i| {
        const value = ctx.get(pkg, section, option, i, &value_buf) catch |err| switch (err) {
            error.NotFound => return false,
            else => return err,
        };
        var tokens = std.mem.tokenizeAny(u8, value.data, " \t");
        while (tokens.next()) |token| if (eql(u8, token, member)) return true;
    }
    return error.TooLarge;
}

fn managementConfigured(ctx: *uci.Context, bridge: []const u8, uplink: []const u8) !bool {
    const iface = ctx.sectionByName(pkg, management_interface) catch |err| switch (err) {
        error.NotFound => return false,
        else => return err,
    };
    if (iface.anonymous or !eql(u8, iface.section_type, "interface")) return false;
    const protocol = (try ctx.scalar(pkg, iface.name, "proto")) orelse return false;
    const device = (try ctx.scalar(pkg, iface.name, "device")) orelse return false;
    if (!eql(u8, device, bridge) or (!eql(u8, protocol, "dhcp") and !eql(u8, protocol, "static"))) return false;
    var storage: [locate.max_objects]locate.Section = undefined;
    const sections = try locate.collect(ctx, pkg, &storage);
    var found = false;
    for (sections) |row| {
        const section = row.info;
        if (!eql(u8, section.section_type, "device")) continue;
        if (!eql(u8, (try ctx.scalar(pkg, section.name, "name")) orelse continue, bridge)) continue;
        if (found or !eql(u8, (try ctx.scalar(pkg, section.name, "type")) orelse return false, "bridge") or
            !try optionHas(ctx, section.name, "ports", uplink)) return false;
        found = true;
    }
    return found;
}

fn configuredAsExternalMember(ctx: *uci.Context, ifname: []const u8) !bool {
    var storage: [locate.max_objects]locate.Section = undefined;
    const sections = try locate.collect(ctx, pkg, &storage);
    for (sections) |row| {
        if (row.name) |name| if (std.mem.startsWith(u8, name, "fttr_")) continue;
        for ([_][]const u8{ "ports", "ifname", "device" }) |option| {
            if (try optionHas(ctx, row.info.name, option, ifname)) return true;
        }
    }
    return false;
}

pub const Probes = struct {
    exists: *const fn ([]const u8) anyerror!bool = runtime.linkExists,
    master: *const fn ([]const u8) anyerror!?runtime.Ifname = runtime.linkMaster,
    taggedLower: *const fn ([]const u8, []const u8) anyerror!runtime.BridgeState = runtime.taggedLower,
};

pub const Profile = struct {
    board: Board,

    fn fromBoard(name: []const u8) ?Profile {
        if (eql(u8, name, "h3c,hl202-du-c") or eql(u8, name, "h3c,hl202-du-c-ubi")) return .{ .board = .hl202_du_c };
        return null;
    }

    pub fn discover() ?Profile {
        var buf: [128]u8 = undefined;
        const fd = open("/tmp/sysinfo/board_name", cloexec);
        if (fd < 0) return null;
        defer _ = close(fd);
        const length = read(fd, &buf, buf.len);
        if (length <= 0 or length >= buf.len) return null;
        return fromBoard(std.mem.trim(u8, buf[0..@intCast(length)], "\r\n"));
    }

    pub fn observeWith(self: Profile, interfaces: runtime.InterfaceStatus, probes: Probes) !Snapshot {
        return self.ports(try interfaces.managementDevice(management_interface), probes);
    }

    pub fn observe(self: Profile, deadline: i64) !Snapshot {
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        var scratch: [runtime.max_status]u8 = undefined;
        const interfaces = try runtime.interfaces(arena.allocator(), deadline, &scratch);
        return self.observeWith(interfaces, .{});
    }

    pub fn requireManagementWith(self: Profile, ctx: *uci.Context, interfaces: runtime.InterfaceStatus, probes: Probes) !void {
        var snapshot = try self.observeWith(interfaces, probes);
        try snapshot.verifyConfig(ctx);
        try snapshot.requireManagement();
    }

    /// Check both the live management path and the caller's pinned UCI view.
    /// Call this again before each write and observation; a previous snapshot
    /// is not evidence that the management bridge is still usable.
    pub fn requireManagement(self: Profile, ctx: *uci.Context, deadline: i64) !void {
        var snapshot = try self.observe(deadline);
        try snapshot.verifyConfig(ctx);
        try snapshot.requireManagement();
    }

    fn ports(self: Profile, management: ?[]const u8, probes: Probes) !Snapshot {
        const mappings = switch (self.board) {
            .hl202_du_c => &hl202_ports,
        };
        var facts: [hl202_ports.len]Port = undefined;
        var bridge: ?runtime.Ifname = null;
        for (mappings, &facts) |mapping, *port| {
            port.* = .{ .role = mapping.role, .ifname = mapping.name };
            if (!try probes.exists(mapping.name)) continue;
            port.available = true;
            port.master = try probes.master(mapping.name);
            switch (mapping.role) {
                .uplink => {
                    const master = if (port.master) |*value| value else continue;
                    if (!eql(u8, master.string(), management orelse continue)) continue;
                    if (try probes.taggedLower(master.string(), mapping.name) != .forwarding_unfiltered) continue;
                    port.tagged = true;
                    bridge = master.*;
                },
                else => if (port.master == null or std.mem.startsWith(u8, port.master.?.string(), "fttr_b_")) {
                    port.untagged = true;
                    port.tagged = true;
                },
            }
        }
        return .{ .ports = facts, .management_bridge = bridge };
    }
};

test "HL202 role mapping keeps the occupied LAN and requires a live management bridge" {
    const Fixture = struct {
        fn exists(name: []const u8) !bool {
            return !eql(u8, name, "eth1");
        }
        fn master(_: []const u8) !?runtime.Ifname {
            return try runtime.Ifname.init("bridge0");
        }
        fn taggedLower(bridge: []const u8, lower: []const u8) !runtime.BridgeState {
            return if (eql(u8, bridge, "bridge0") and eql(u8, lower, "pon0")) .forwarding_unfiltered else .unavailable;
        }
    };
    const probes: Probes = .{ .exists = Fixture.exists, .master = Fixture.master, .taggedLower = Fixture.taggedLower };
    const profile = Profile.fromBoard("h3c,hl202-du-c-ubi").?;
    try std.testing.expect(Profile.fromBoard("generic") == null);
    const present = try profile.ports("bridge0", probes);
    try std.testing.expect(present.management_bridge != null and present.ports[0].tagged and !present.ports[0].untagged);
    try present.requireManagement();
    try std.testing.expect(present.ports[1].available and !present.ports[1].untagged and !present.ports[1].tagged);
    try std.testing.expect(!present.ports[2].available);
    const wrong = try profile.ports("other", probes);
    try std.testing.expect(wrong.management_bridge == null and !wrong.ports[0].tagged);
    try std.testing.expectError(error.Topology, wrong.requireManagement());
    var invalid = present;
    invalid.invalidateConfig();
    try std.testing.expectError(error.Topology, invalid.requireManagement());
}
