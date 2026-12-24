// SPDX-License-Identifier: Apache-2.0
// Private OMCI V0 configuration inventory (0x30–0x33).
const std = @import("std");
const defaults = @import("defaults.zig");
const protocol = @import("protocol.zig");
const files = @import("uci_file_swap.zig");
const delta = @import("uci_snapshot.zig");
const uci = @import("uci.zig");
const abi = @import("uci_library.zig");
const plan = @import("management_plan.zig");
const tx = @import("management_transaction.zig");
const locate = @import("management_locator.zig");
const topology = @import("management_topology.zig");
const references = @import("management_references.zig");
const runtime = @import("management_runtime.zig");
const exec = @import("management_executor.zig");
const Sha = std.crypto.hash.sha2.Sha256;
const max_snapshot = 65_536;
const max_objects = locate.max_objects;
const version = 0;
pub const package_names = [_][:0]const u8{ "network", "wireless", "dhcp", "firewall" };
const Id = [16]u8;
const zero_id: Id = @splat(0);
extern "c" fn getrandom([*]u8, usize, c_uint) isize;

const Code = enum(u8) {
    ok = 0,
    bad_version = 1,
    bad_format = 2,
    unsupported = 3,
    disabled = 4,
    busy = 5,
    unknown_id = 6,
    conflict = 7,
    limit = 8,
    bad_state = 9,
    internal = 10,
};

const Writer = struct {
    out: []u8,
    pos: usize = 0,

    fn put(self: *Writer, data: []const u8) error{TooLarge}!void {
        if (data.len > self.out.len - self.pos) return error.TooLarge;
        @memcpy(self.out[self.pos..][0..data.len], data);
        self.pos += data.len;
    }

    fn head(self: *Writer, major: u8, n: usize) !void {
        if (n < 24) return self.put(&.{major | @as(u8, @intCast(n))});
        if (n <= 0xff) return self.put(&.{ major | 24, @intCast(n) });
        if (n <= 0xffff) {
            var buf: [3]u8 = .{ major | 25, 0, 0 };
            std.mem.writeInt(u16, buf[1..3], @intCast(n), .big);
            return self.put(&buf);
        }
        if (n > max_snapshot) return error.TooLarge;
        var buf: [5]u8 = .{ major | 26, 0, 0, 0, 0 };
        std.mem.writeInt(u32, buf[1..5], @intCast(n), .big);
        return self.put(&buf);
    }

    fn array(self: *Writer, n: usize) !void {
        try self.head(0x80, n);
    }
    fn int(self: *Writer, n: usize) !void {
        try self.head(0, n);
    }
    fn bytes(self: *Writer, raw: []const u8) !void {
        try self.head(0x40, raw.len);
        try self.put(raw);
    }
    fn text(self: *Writer, raw: []const u8) !void {
        if (raw.len > 4096) return error.TooLarge;
        if (!std.unicode.utf8ValidateSlice(raw)) return error.Unreadable;
        try self.head(0x60, raw.len);
        try self.put(raw);
    }

    fn fieldFlag(self: *Writer, name: []const u8, value: bool) !void {
        try self.array(3);
        try self.text(name);
        try self.int(10);
        try self.put(&.{if (value) 0xf5 else 0xf4});
    }

    fn fieldText(self: *Writer, name: []const u8, value: []const u8) !void {
        try self.array(3);
        try self.text(name);
        try self.int(0);
        try self.text(value);
    }
};

pub const Fingerprint = union(enum) {
    absent,
    unreadable,
    present: struct { digest: [32]u8, metadata: files.Metadata },
};
pub const Fingerprints = [package_names.len]Fingerprint;
pub const WritablePackage = enum(usize) { network, wireless };

pub const Baseline = struct {
    id: Id,
    expires: i64,
    fingerprints: Fingerprints,
};

pub const Transaction = tx.Transaction(Baseline);
const Trial = Transaction.Capture;

const Object = struct {
    id: Id,
    start: usize,
    len: usize,

    fn less(_: void, a: Object, b: Object) bool {
        return std.mem.order(u8, &a.id, &b.id) == .lt;
    }
};

const Field = enum { text, secret, unknown };

fn in(value: []const u8, words: []const u8) bool {
    var items = std.mem.tokenizeScalar(u8, words, ' ');
    while (items.next()) |item| if (std.mem.eql(u8, item, value)) return true;
    return false;
}

fn sameId(a: Id, b: Id) bool {
    return std.mem.eql(u8, &a, &b);
}

// Unknown option names may be reported, never their values.
fn classify(pkg: usize, name: []const u8) Field {
    if (in(name, "password username user secret token auth_secret acct_secret key key1 key2 key3 key4 sae_password wpa_psk auth_server_secret acct_server_secret private_key private_key_passwd pin pincode psk passphrase dhcp_option dhcp_option_force dhcp_default_duid")) return .secret;
    const known = switch (pkg) {
        0 => "name type ifname device ports vlan vid proto ipaddr ip6addr ip6prefix netmask gateway ip6gw broadcast dns dns_search metric disabled auto enabled delegate defaultroute peerdns ipv6 mtu macaddr ip6assign ip6hint ip6class ula_prefix packet_steering igmp_snooping vlan_filtering bridge_empty stp multicast_querier ipv6_mtu force_link reqopts reqprefix clientid hostname",
        1 => "device network mode ssid disabled hidden encryption isolate wmm ieee80211w ieee80211r ieee80211k hwmode band htmode channel channels country txpower path macaddr type cell_density noscan legacy_rates disassoc_low_ack dtim_period beacon_int maxassoc multicast_to_unicast ocv sae_pwe mobility_domain auth_server auth_port acct_server acct_port bssid",
        2 => "interface start limit leasetime dhcpv4 dhcpv6 ra ra_flags ra_slaac ndp ignore force authoritative domain local localise_queries rebind_protection rebind_localhost domainneeded boguspriv expandhosts nonegcache cachesize localservice ednspacket_max leasefile resolvfile nonwildcard readethers logqueries port filterwin2k localuse notinterface server address name mac ip duid tag network instance maindhcp legacy dynamicdhcp filter_a filter_aaaa hostsdir leasetrigger loglevel piodir",
        3 => "name network device input output forward src dest family proto icmp_type src_ip src_port dest_ip dest_port src_mac target enabled masq masq_src masq_dest mtu_fix synflood_protect syn_flood drop_invalid flow_offloading flow_offloading_hw loopback limit limit_burst reload path type fw4_compatible ipset helper reflection mark set_mark log log_limit weekdays monthdays start_time stop_time",
        else => unreachable,
    };
    return if (in(name, known)) .text else .unknown;
}

fn knownType(pkg: usize, name: []const u8) bool {
    return in(name, switch (pkg) {
        0 => "globals interface device bridge-vlan route route6 rule rule6 switch switch_vlan",
        1 => "wifi-device wifi-iface",
        2 => "dnsmasq dhcp host odhcpd domain cname ipset boot relay srvhost txtrecord hostrecord",
        3 => "defaults zone forwarding rule redirect include ipset nat helper",
        else => unreachable,
    });
}

fn fieldLess(_: void, a: uci.OptionInfo, b: uci.OptionInfo) bool {
    return std.mem.order(u8, a.name, b.name) == .lt;
}

const Flags = struct {
    const protected: u8 = 1;
    const hidden: u8 = 2;
    const unresolved: u8 = 4;
    const ambiguous_owned: u8 = 8;
};

const RadioProbe = struct {
    deadline: i64,
    hostapd: runtime.Hostapd,
    supportsAp: *const fn ([]const u8, runtime.Band, i64) anyerror!bool = runtime.supportsAp,

    fn support(self: RadioProbe, ctx: *uci.Context, name: []const u8) !runtime.Hostapd {
        if (self.hostapd == .unavailable) return .unavailable;
        var buf: [8]u8 = undefined;
        const disabled: ?uci.Value = ctx.get("wireless", name, "disabled", 0, &buf) catch |err| switch (err) {
            error.NotFound => null,
            error.TooLarge => return .unavailable,
            else => return err,
        };
        // A disabled radio can still be managed: the wireless transaction
        // enables it when an enabled AP targets it.
        if (disabled) |field| if (field.is_list) return .unavailable;
        const band = runtime.Band.parse((try ctx.scalar("wireless", name, "band")) orelse return .unavailable) orelse return .unavailable;
        return if (self.supportsAp(name, band, self.deadline) catch false) self.hostapd else .unavailable;
    }
};

fn encodeFields(ctx: *uci.Context, pkg: usize, section: uci.SectionInfo, index: ?*const references.Index, radio: ?runtime.Hostapd, w: *Writer, scratch: []u8) !u8 {
    const package = package_names[pkg];
    var options: [128]uci.OptionInfo = undefined;
    var count: usize = 0;
    for (0..options.len + 1) |ordinal| {
        const opt = ctx.optionAt(package, section.name, ordinal) catch |err| switch (err) {
            error.NotFound => break,
            else => return err,
        };
        if (ordinal == options.len) return error.TooLarge;
        if (radio != null and in(opt.name, "available encryption")) continue;
        if (count == options.len) return error.TooLarge;
        if (opt.name.len > 63 or !protocol.isValidUciName(opt.name)) return error.Unreadable;
        options[count] = opt;
        count += 1;
    }
    if (radio != null) {
        if (count > options.len - 2) return error.TooLarge;
        options[count..][0..2].* = .{ .{ .name = "available", .is_list = false }, .{ .name = "encryption", .is_list = true } };
        count += 2;
    }
    std.sort.heap(uci.OptionInfo, options[0..count], {}, fieldLess);
    try w.array(count);
    var flags: u8 = 0;
    var ids: [max_objects]Id = undefined;
    const package_id: plan.Package = @fromBackingInt(@as(u8, @intCast(pkg + 1)));
    for (options[0..count]) |opt| {
        if (radio) |support| {
            if (std.mem.eql(u8, opt.name, "available")) {
                try w.fieldFlag(opt.name, support != .unavailable);
                continue;
            }
            if (std.mem.eql(u8, opt.name, "encryption")) {
                try w.array(3);
                try w.text(opt.name);
                try w.int(1);
                const modes = runtime.hostapdModes(support);
                try w.array(modes.len);
                for (modes) |mode| try w.text(mode);
                continue;
            }
        }
        try w.array(3);
        try w.text(opt.name);
        if (index) |idx| if (try idx.read(ctx, package_id, package, section, opt.name, &ids, scratch)) |ref| {
            switch (ref) {
                .scalar => |id| {
                    try w.int(3);
                    try w.bytes(&id);
                },
                .list => |items| {
                    try w.int(4);
                    try w.array(items.len);
                    for (items) |id| try w.bytes(&id);
                },
                .wildcard => {
                    try w.int(0);
                    try w.text("*");
                },
                .dangling => {
                    try w.int(8);
                    try w.put(&.{0xf6});
                },
                .unresolved => {
                    try w.int(8);
                    try w.put(&.{0xf6});
                    flags |= Flags.unresolved;
                },
            }
            continue;
        };
        if (pkg == 1 and !opt.is_list and in(opt.name, "disabled hidden")) {
            const raw = (try ctx.get(package, section.name, opt.name, 0, scratch)).data;
            try w.int(10);
            try w.put(&.{if (std.mem.eql(u8, raw, "1")) 0xf5 else 0xf4});
            continue;
        }
        switch (classify(pkg, opt.name)) {
            .unknown => {
                try w.int(8);
                try w.put(&.{0xf6});
                flags |= Flags.hidden;
            },
            .secret => {
                try w.int(2);
                try w.put(&.{0xf5}); // option is present; no value is read
            },
            .text => if (!opt.is_list) {
                try w.int(0);
                try w.text((try ctx.get(package, section.name, opt.name, 0, scratch)).data);
            } else {
                var len: usize = 0;
                while (true) : (len += 1) {
                    _ = ctx.get(package, section.name, opt.name, len, scratch) catch |err| switch (err) {
                        error.NotFound => break,
                        else => return err,
                    };
                    if (len == 512) return error.TooLarge;
                }
                try w.int(1);
                try w.array(len);
                for (0..len) |item| try w.text((try ctx.get(package, section.name, opt.name, item, scratch)).data);
            },
        }
    }
    return flags;
}

const Collection = struct {
    objects: [max_objects]Object = undefined,
    count: usize = 0,
    wlans: [max_objects]Id = undefined,
    wlan_count: usize = 0,

    fn addPackage(self: *Collection, lib: *abi.Library, pkg: usize, raw: []u8, snap_id: Id, w: *Writer, value_buf: []u8, trial: ?Trial, port_facts: ?*topology.Snapshot, index: *references.Index, radio_probe: ?RadioProbe) !void {
        if (raw.len == 0) return;
        var ctx = try uci.Context.init(lib);
        defer ctx.deinit();
        try ctx.importMemory(package_names[pkg], raw);
        const package = package_names[pkg];
        if (port_facts) |facts| try facts.verifyConfig(&ctx);
        var section_storage: [max_objects]locate.Section = undefined;
        const sections = try locate.collect(&ctx, package, &section_storage);
        const package_id: plan.Package = @fromBackingInt(@as(u8, @intCast(pkg + 1)));
        if (trial == null) try index.addSections(&ctx, package_id, package, snap_id, sections);
        for (sections, 0..) |record, ordinal| {
            const section = record.info;
            const locator = try record.identity(package_id, snap_id, sections, ordinal);
            const id = locator.id;
            if (package_id == .wireless and std.mem.eql(u8, section.section_type, "wifi-iface")) {
                if (self.wlan_count == self.wlans.len) return error.TooLarge;
                self.wlans[self.wlan_count] = id;
                self.wlan_count += 1;
            }
            if (trial) |t| {
                for (t.observations) |observation| {
                    if (sameId(observation.id, id)) break;
                } else continue;
            }
            if (self.count == self.objects.len) return error.TooLarge;
            const start = w.pos;
            try w.array(7);
            try w.bytes(&id);
            try w.int(@backingInt(package_id));
            try w.text(section.section_type);
            try w.int(@backingInt(locator.source));
            if (locator.name) |n| try w.text(n) else try w.put(&.{0xf6});
            const flag_pos = w.pos;
            const ambiguous_owned = package_id == .network and locator.source == .observation and std.mem.startsWith(u8, record.name orelse "", "fttr_");
            const is_protected = switch (package_id) {
                .dhcp, .firewall, .topology => true,
                .wireless => !std.mem.eql(u8, section.section_type, "wifi-iface"),
                .network => if (port_facts) |facts| try facts.isProtectedNetwork(&ctx, record) else !std.mem.startsWith(u8, record.name orelse "", "fttr_") or section.anonymous or (!std.mem.eql(u8, section.section_type, "device") and !std.mem.eql(u8, section.section_type, "interface")),
            };
            try w.int((if (is_protected) Flags.protected else 0) | if (ambiguous_owned) Flags.ambiguous_owned else 0);
            if (knownType(pkg, section.section_type)) {
                const support = if (radio_probe != null and !section.anonymous and std.mem.eql(u8, section.section_type, "wifi-device")) try radio_probe.?.support(&ctx, section.name) else null;
                w.out[flag_pos] |= try encodeFields(&ctx, pkg, section, if (trial == null) index else null, support, w, value_buf);
            } else {
                try w.array(0);
                w.out[flag_pos] |= Flags.hidden;
            }
            self.objects[self.count] = .{ .id = id, .start = start, .len = w.pos - start };
            self.count += 1;
        }
    }

    fn addWlanSet(self: *Collection, w: *Writer) !void {
        if (self.count == self.objects.len) return error.TooLarge;
        const members = self.wlans[0..self.wlan_count];
        std.sort.heap(Id, members, {}, struct {
            fn less(_: void, a: Id, b: Id) bool {
                return std.mem.order(u8, &a, &b) == .lt;
            }
        }.less);
        const id = plan.locatorId(.topology, "wlan-set", .virtual, "wlan");
        const start = w.pos;
        try w.array(7);
        try w.bytes(&id);
        try w.int(5);
        try w.text("wlan-set");
        try w.int(2);
        try w.text("wlan");
        try w.int(1);
        try w.array(1);
        try w.array(3);
        try w.text("members");
        try w.int(4);
        try w.array(members.len);
        for (members) |member| try w.bytes(&member);
        self.objects[self.count] = .{ .id = id, .start = start, .len = w.pos - start };
        self.count += 1;
    }

    fn addPorts(self: *Collection, w: *Writer, facts: *const topology.Snapshot, index: *const references.Index) !void {
        for (&facts.ports) |port| {
            if (self.count == self.objects.len) return error.TooLarge;
            const role = @tagName(port.role);
            const id = plan.locatorId(.topology, "port", .virtual, role);
            const start = w.pos;
            try w.array(7);
            try w.bytes(&id);
            try w.int(@backingInt(plan.Package.topology));
            try w.text("port");
            try w.int(@backingInt(plan.Source.virtual));
            try w.text(role);
            const master_id = if (port.master) |master| index.device(master.string()) else null;
            const unresolved = (port.role == .uplink and facts.management_bridge == null) or (port.master != null and master_id == null);
            try w.int(Flags.protected | if (unresolved) Flags.unresolved else 0);
            try w.array(@as(usize, 6) + @intFromBool(port.master != null));
            try w.fieldFlag("available", port.available);
            try w.fieldText("ifname", port.ifname);
            if (port.master != null) {
                try w.array(3);
                try w.text("master");
                if (master_id) |id_value| {
                    try w.int(3);
                    try w.bytes(&id_value);
                } else {
                    try w.int(8);
                    try w.put(&.{0xf6});
                }
            }
            try w.fieldFlag("mixed", false);
            try w.fieldText("name", role);
            try w.fieldFlag("tagged", port.tagged);
            try w.fieldFlag("untagged", port.untagged);
            self.objects[self.count] = .{ .id = id, .start = start, .len = w.pos - start };
            self.count += 1;
        }
    }
};

fn writeCapField(w: *Writer, name: []const u8, kind_mask: usize, allowed: ?[]const []const u8) !void {
    try w.array(3);
    try w.text(name);
    try w.int(kind_mask);
    if (allowed) |choices| {
        try w.array(choices.len);
        for (choices) |choice| try w.text(choice);
    } else {
        try w.put(&.{0xf6});
    }
}

fn encodeCapabilities(w: *Writer, hostapd: runtime.Hostapd, write_capable: bool) !void {
    const rw: usize = if (write_capable) 7 else 0;
    try w.array(5);

    // (1, "device")
    try w.array(5);
    try w.int(1);
    try w.text("device");
    try w.int(rw);
    try w.int((1 << 1) | (1 << 2) | (1 << 3) | (1 << 6));
    try w.array(5);
    try writeCapField(w, "ifname", 1 << 3, null);
    try writeCapField(w, "name", 1 << 0, null);
    try writeCapField(w, "ports", 1 << 4, null);
    try writeCapField(w, "type", 1 << 0, &.{ "8021q", "bridge" });
    try writeCapField(w, "vid", 1 << 9, null);

    // (1, "interface")
    try w.array(5);
    try w.int(1);
    try w.text("interface");
    try w.int(rw);
    try w.int((1 << 1) | (1 << 3) | (1 << 6));
    try w.array(2);
    try writeCapField(w, "device", 1 << 3, null);
    try writeCapField(w, "proto", 1 << 0, &.{"none"});

    // (2, "wifi-iface")
    try w.array(5);
    try w.int(2);
    try w.text("wifi-iface");
    try w.int(rw);
    try w.int((1 << 1) | (1 << 4) | (1 << 6));
    try w.array(8);
    try writeCapField(w, "device", 1 << 3, null);
    try writeCapField(w, "disabled", 1 << 10, null);
    try writeCapField(w, "encryption", 1 << 0, runtime.hostapdModes(hostapd));
    try writeCapField(w, "hidden", 1 << 10, null);
    try writeCapField(w, "key", (1 << 5) | (1 << 6), null);
    try writeCapField(w, "mode", 1 << 0, &.{"ap"});
    try writeCapField(w, "network", (1 << 3) | (1 << 5), null);
    try writeCapField(w, "ssid", 1 << 0, null);

    // (5, "port")
    try w.array(5);
    try w.int(5);
    try w.text("port");
    try w.int(0);
    try w.int((1 << 5) | (1 << 7));
    try w.array(0);

    // (5, "wlan-set")
    try w.array(5);
    try w.int(5);
    try w.text("wlan-set");
    try w.int(0);
    try w.int(1 << 8);
    try w.array(0);
}

pub const Service = struct {
    confdir: [:0]const u8 = "/etc/config",
    deltadir: [:0]const u8 = "/tmp/.uci",
    openUci: *const fn () anyerror!abi.Library = abi.Library.open,
    profile: ?topology.Profile = null,
    boot_id: Id = zero_id,
    id: Id = zero_id,
    opened_at: i64 = 0,
    touched_at: i64 = 0,
    size: usize = 0,
    baseline: ?Baseline = null,
    digest: [32]u8 = undefined,
    subject: Id = zero_id,
    stage: ?tx.Stage = null,
    transaction: Transaction = .{},
    network_policy: topology.NetworkPolicyContext = .{},
    radios: topology.RadioRegistry = .{},
    executor: ?exec.Executor = null,
    prod_runtime: ?exec.ProductionRuntime = null,
    hostapdProbe: *const fn (i64) runtime.Hostapd = runtime.hostapdSupport,
    supportsApProbe: *const fn ([]const u8, runtime.Band, i64) anyerror!bool = runtime.supportsAp,
    runtimeHooks: exec.RuntimeHooks = .{},
    allow_write: bool = false,
    observations_buf: [tx.max_checks]tx.Observation = undefined,
    snapshot: [max_snapshot]u8 = undefined,
    records: [max_snapshot]u8 = undefined,
    config: [files.max_config]u8 = undefined,

    fn allowWlanRetire(_: *const anyopaque, _: plan.Id) bool {
        return true;
    }

    fn checkManagedConfig(self: *Service) bool {
        defer std.crypto.secureZero(u8, &self.config);
        const raw = (self.read("fttr_omci") catch return false) orelse return defaults.enabled and defaults.managed;
        var lib = self.openUci() catch return false;
        defer lib.close();
        var ctx = uci.Context.init(&lib) catch return false;
        defer ctx.deinit();
        if (raw.data.len != 0) ctx.importMemory("fttr_omci", raw.data) catch return false;
        var sections: [locate.max_objects]locate.Section = undefined;
        const all = locate.collect(&ctx, "fttr_omci", &sections) catch return false;
        for (all) |row| {
            if (!std.mem.eql(u8, row.info.section_type, "agent")) continue;
            const enabled_value = ctx.scalar("fttr_omci", row.info.name, "enabled") catch return false;
            const managed_value = ctx.scalar("fttr_omci", row.info.name, "managed") catch return false;
            const enabled = if (enabled_value) |value| std.mem.eql(u8, value, "1") else defaults.enabled;
            const managed = if (managed_value) |value| std.mem.eql(u8, value, "1") else defaults.managed;
            return enabled and managed;
        }
        return defaults.enabled and defaults.managed;
    }

    fn refreshExecution(self: *Service) !void {
        try self.initialize();
        const managed = if (self.profile != null) self.checkManagedConfig() else false;
        if (self.transaction.active != null) {
            if (!managed) {
                self.allow_write = false;
                self.transaction.stop(.disabled);
                self.transaction.backend = null;
            }
            return;
        }
        const prof = self.profile orelse {
            self.allow_write = false;
            self.transaction.backend = null;
            return;
        };
        if (!managed) {
            self.allow_write = false;
            self.transaction.backend = null;
            return;
        }
        const deadline = (try monotonic()) + 10;
        const hostapd = self.hostapdProbe(deadline);
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        var iface_scratch: [runtime.max_status]u8 = undefined;
        const ifaces = self.runtimeHooks.fetchInterfaces(arena.allocator(), deadline, &iface_scratch) catch {
            self.allow_write = false;
            self.transaction.backend = null;
            return;
        };
        const facts = prof.observeWith(ifaces, self.runtimeHooks.probes) catch null;
        if (facts == null or facts.?.management_bridge == null or hostapd == .unavailable) {
            self.allow_write = false;
            self.transaction.backend = null;
            return;
        }
        var fact_snapshot = facts.?;
        {
            defer std.crypto.secureZero(u8, &self.config);
            const net_raw = (self.read("network") catch null) orelse {
                self.allow_write = false;
                self.transaction.backend = null;
                return;
            };
            var lib = try self.openUci();
            defer lib.close();
            var net_ctx = try uci.Context.init(&lib);
            defer net_ctx.deinit();
            try net_ctx.importMemory("network", net_raw.data);
            fact_snapshot.verifyConfig(&net_ctx) catch {
                self.allow_write = false;
                self.transaction.backend = null;
                return;
            };
            fact_snapshot.requireManagement() catch {
                self.allow_write = false;
                self.transaction.backend = null;
                return;
            };
        }
        {
            defer std.crypto.secureZero(u8, &self.config);
            const wlan_raw = self.read("wireless") catch null;
            var lib = try self.openUci();
            defer lib.close();
            var wlan_ctx = try uci.Context.init(&lib);
            defer wlan_ctx.deinit();
            if (wlan_raw) |raw| try wlan_ctx.importMemory("wireless", raw.data);
            try self.radios.discoverWith(&wlan_ctx, hostapd, deadline, self.supportsApProbe);
        }
        self.network_policy.update(&fact_snapshot);
        self.executor = .{
            .service = self,
            .runtime = undefined,
            .network = self.network_policy.policy(),
            .radios = self.radios.slice(),
            .retire_wlan = .{ .ctx = self, .allowed = allowWlanRetire },
            .profile = prof,
        };
        self.prod_runtime = exec.ProductionRuntime.fromHooks(&self.executor.?, self.runtimeHooks);
        self.executor.?.runtime = self.prod_runtime.?.runtimeInterface();
        self.transaction.backend = self.executor.?.backend();
        self.allow_write = true;
    }

    fn initialize(self: *Service) !void {
        while (sameId(self.boot_id, zero_id)) {
            if (getrandom(&self.boot_id, self.boot_id.len, 0) != self.boot_id.len) {
                self.boot_id = zero_id;
                return error.Io;
            }
        }
    }

    pub fn close(self: *Service) void {
        self.id = zero_id;
        self.stage = null;
        std.crypto.secureZero(u8, self.snapshot[0..self.size]);
        self.size = 0;
    }

    pub fn reset(self: *Service) void {
        self.close();
        self.baseline = null;
        self.transaction.stop(.epoch_changed);
    }

    fn read(self: *Service, name: [:0]const u8) !?files.Snapshot {
        try delta.checkDelta(self.deltadir, name);
        return files.snapshotNamed(self.confdir, name, &self.config) catch |err| switch (err) {
            error.NotFound => null,
            else => return err,
        };
    }

    pub fn readCandidateSource(self: *Service, package: WritablePackage, expected: Fingerprint, out: []u8) ![]u8 {
        return (try self.readSource(package_names[@backingInt(package)], expected, out)) orelse error.ConfigConflict;
    }

    pub fn readSource(self: *Service, name: [:0]const u8, expected: Fingerprint, out: []u8) !?[]u8 {
        defer std.crypto.secureZero(u8, &self.config);
        const current = (try self.read(name)) orelse return if (expected == .absent) null else error.ConfigConflict;
        if (expected != .present or !std.mem.eql(u8, &current.digest, &expected.present.digest) or
            !std.meta.eql(current.metadata, expected.present.metadata)) return error.ConfigConflict;
        if (current.data.len > out.len) return error.TooLarge;
        @memcpy(out[0..current.data.len], current.data);
        return out[0..current.data.len];
    }

    pub fn verify(self: *Service, stamps: Fingerprints, start: usize) !void {
        defer std.crypto.secureZero(u8, &self.config);
        try self.verifyStamps(stamps, start);
    }

    fn verifyStamps(self: *Service, stamps: Fingerprints, start: usize) !void {
        for (package_names[start..], stamps[start..]) |name, stamp| {
            const current = self.read(name) catch |err| switch (err) {
                error.PendingDelta, error.Conflict, error.TooLarge => return err,
                else => {
                    if (stamp == .unreadable) continue;
                    return error.Conflict;
                },
            };
            if (current) |file| {
                if (stamp != .present or !std.mem.eql(u8, &file.digest, &stamp.present.digest) or !std.meta.eql(file.metadata, stamp.present.metadata)) return error.Conflict;
            } else if (stamp != .absent) return error.Conflict;
        }
    }

    /// Installs one already validated and rendered UCI package. Pin expected
    /// stamps for every package used by the plan, not just the edited one.
    /// On post-rename uncertainty keep the old stamp; callers must stop and
    /// obtain a fresh baseline, not retry against a guessed filesystem state.
    pub fn install(self: *Service, stamps: *Fingerprints, package: WritablePackage, candidate: ?[]const u8, deadline: i64) tx.Result {
        const Guard = struct {
            service: *Service,
            stamps: *const Fingerprints,
            deadline: i64,

            fn check(context: *const anyopaque) !void {
                const guard: *const @This() = @ptrCast(@alignCast(context));
                try guard.service.verify(guard.stamps.*, 0);
                if (try monotonic() >= guard.deadline) return error.TimedOut;
            }
        };
        for (stamps.*) |stamp| if (stamp == .unreadable) return .{ .reason = .config_conflict };
        const guard: Guard = .{ .service = self, .stamps = stamps, .deadline = deadline };
        Guard.check(&guard) catch |err| return .{ .reason = if (err == error.TimedOut) .timeout else .config_conflict };
        const candidate_bytes = candidate orelse return .{};
        const index = @backingInt(package);
        const old = &stamps[index];
        if (old.* != .present) return .{ .reason = .config_conflict };
        var digest: [32]u8 = undefined;
        Sha.hash(candidate_bytes, &digest, .{});
        if (std.mem.eql(u8, &digest, &old.present.digest)) return .{};
        defer std.crypto.secureZero(u8, &self.config);
        files.replace(self.confdir, package_names[index], old.present.digest, old.present.metadata, candidate_bytes, &self.config, .{
            .context = &guard,
            .check = Guard.check,
        }) catch |err| return switch (err) {
            error.Conflict, error.NotFound, error.PendingDelta => .{ .reason = .config_conflict },
            error.TimedOut => .{ .reason = .timeout },
            error.CommitUncertain => .{ .reason = .commit_failed, .effect = .uncertain },
            else => .{ .reason = .commit_failed },
        };
        old.present.digest = digest;
        return .{ .effect = .committed };
    }

    /// A snapshot ID carries no authority on its own. Re-read all participating
    /// packages under the transaction guard before preparing anything from it.
    pub fn verifyBaseline(self: *Service, id: Id) !void {
        defer std.crypto.secureZero(u8, &self.config);
        self.tick();
        const baseline = self.baseline orelse return error.UnknownId;
        if (!sameId(baseline.id, id)) return error.UnknownId;
        try self.verify(baseline.fingerprints, 0);
    }

    fn collect(self: *Service, id: Id, started: i64, trial: ?Trial) !usize {
        defer std.crypto.secureZero(u8, &self.config);
        var objects: Collection = .{};
        var body = Writer{ .out = &self.records };
        defer std.crypto.secureZero(u8, &self.records);
        var storage: [files.max_config]u8 = undefined;
        defer std.crypto.secureZero(u8, &storage);
        var lib = try self.openUci();
        defer lib.close();
        const facts: ?topology.Snapshot = if (trial == null and self.profile != null) blk: {
            var fact_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            defer fact_arena.deinit();
            var iface_scratch: [runtime.max_status]u8 = undefined;
            const ifaces = self.runtimeHooks.fetchInterfaces(fact_arena.allocator(), started + 5, &iface_scratch) catch break :blk null;
            break :blk self.profile.?.observeWith(ifaces, self.runtimeHooks.probes) catch null;
        } else null;
        var facts_mut = facts;
        var aliases: references.Index = .{};
        if (facts_mut) |*ports| try aliases.addPorts(ports);
        var stamps: [package_names.len]Fingerprint = undefined;
        var states: [package_names.len]u8 = undefined;
        for (package_names, 0..) |name, index| {
            const current = (self.read(name) catch |err| switch (err) {
                error.Conflict, error.PendingDelta, error.TooLarge => return err,
                else => {
                    stamps[index] = .unreadable;
                    states[index] = 2;
                    continue;
                },
            }) orelse {
                stamps[index] = .absent;
                states[index] = 0;
                continue;
            };
            stamps[index] = .{ .present = .{ .digest = current.digest, .metadata = current.metadata } };
            const start = body.pos;
            const count = objects.count;
            const wlan_count = objects.wlan_count;
            const alias_count = aliases.count;
            const port_facts = if (index == @backingInt(WritablePackage.network)) (if (facts_mut) |*value| value else null) else null;
            const radio_probe: ?RadioProbe = if (trial == null and self.profile != null and index == @backingInt(WritablePackage.wireless))
                .{ .deadline = started + 8, .hostapd = self.hostapdProbe(started + 8), .supportsAp = self.supportsApProbe }
            else
                null;
            objects.addPackage(&lib, index, current.data, if (trial) |t| t.base else id, &body, &storage, trial, port_facts, &aliases, radio_probe) catch |err| {
                if (err == error.TooLarge) return err;
                body.pos = start;
                objects.count = count;
                objects.wlan_count = wlan_count;
                aliases.count = alias_count;
                states[index] = 2;
                continue;
            };
            states[index] = 1;
        }
        try self.verifyStamps(stamps, 0);
        if (facts_mut) |*ports| {
            if (states[@backingInt(WritablePackage.network)] != 1) ports.invalidateConfig();
            try objects.addPorts(&body, ports, &aliases);
        }
        if (states[1] != 2 and (trial == null or trial.?.stage == .final)) try objects.addWlanSet(&body);
        var out = Writer{ .out = &self.snapshot };
        try out.array(9);
        try out.int(0); // schema
        try out.int(@intFromBool(trial != null));
        try out.bytes(&self.boot_id);
        try out.bytes(if (trial) |t| &t.subject else &zero_id);
        try out.int(if (trial) |t| @backingInt(t.stage) else 0);
        try out.array(package_names.len);
        for (states, 0..) |state, index| {
            try out.array(2);
            try out.int(index + 1);
            try out.int(state);
        }
        const hostapd_for_caps: runtime.Hostapd = if (trial == null and self.profile != null)
            self.hostapdProbe(started + 8)
        else
            .unavailable;
        if (trial == null) {
            try encodeCapabilities(&out, hostapd_for_caps, self.profile != null);
        } else {
            try out.array(0);
        }
        const sorted = objects.objects[0..objects.count];
        std.sort.heap(Object, sorted, {}, Object.less);
        try out.array(sorted.len);
        for (sorted, 0..) |object, i| {
            if (sameId(object.id, zero_id) or (i != 0 and sameId(sorted[i - 1].id, object.id))) return error.Conflict;
            try out.put(body.out[object.start..][0..object.len]);
        }
        if (trial) |t| {
            for (states) |state| if (state == 2) return error.Conflict;
            try out.array(t.observations.len);
            for (t.observations) |observation| {
                try out.array(3);
                try out.bytes(&observation.id);
                try out.int(@backingInt(observation.check));
                try out.int(@backingInt(observation.outcome));
            }
            return out.pos;
        }
        try out.array(0);
        for (states) |state| if (state == 2) return out.pos;
        self.baseline = .{ .id = id, .expires = started + 1800, .fingerprints = stamps };
        return out.pos;
    }

    pub fn monotonic() !i64 {
        const linux = std.os.linux;
        var tp: linux.timespec = undefined;
        if (linux.clock_gettime(.BOOTTIME, &tp) != 0) return error.Clock;
        return tp.sec;
    }

    pub fn tick(self: *Service) void {
        const now = monotonic() catch {
            self.reset();
            return;
        };
        self.transaction.tick(now);
        if (self.stage) |stage| {
            if (now - self.opened_at >= tx.evidence_s or !self.transaction.observing(self.subject, stage)) self.close();
        } else if (now - self.touched_at >= 300 or now - self.opened_at >= 1800) self.close();
        if (self.baseline) |baseline| if (now >= baseline.expires) {
            self.baseline = null;
        };
    }

    fn run(self: *Service, data: []const u8, out: []u8) !usize {
        if (data[0] == 0x30) {
            if (data.len != 2) return error.BadFormat;
            try self.refreshExecution();
            @memset(out[0..35], 0);
            const flags: u16 = (@as(u16, @intFromBool(self.profile != null)) << 1) | @as(u16, @intFromBool(self.allow_write));
            std.mem.writeInt(u16, out[0..2], flags, .big);
            @memcpy(out[2..18], &self.boot_id);
            std.mem.writeInt(u32, out[18..22], max_snapshot, .big);
            if (self.allow_write) {
                std.mem.writeInt(u32, out[22..26], max_snapshot, .big);
                std.mem.writeInt(u16, out[26..28], tx.apply_s, .big);
            }
            out[28] = 0x0f;
            std.mem.writeInt(u16, out[31..33], max_objects, .big);
            if (self.allow_write) {
                std.mem.writeInt(u16, out[33..35], tx.max_checks, .big);
            }
            return 35;
        }
        if (data[0] >= @backingInt(tx.Operation.begin) and data[0] <= @backingInt(tx.Operation.abort)) {
            const operation: tx.Operation = @fromBackingInt(@intCast(data[0]));
            if (self.transaction.backend == null and operation != .status and operation != .abort) return error.Disabled;
            try self.transaction.handle(operation, data[2..], &self.baseline, try monotonic(), out[0..9]);
            return 9;
        }
        if (data[0] < 0x31 or data[0] > 0x33) return error.Unsupported;
        const expected: usize = switch (data[0]) {
            0x31 => 35,
            0x32 => 22,
            0x33 => 18,
            else => unreachable,
        };
        if (data.len != expected or std.mem.allEqual(u8, data[2..18], 0)) return error.BadFormat;
        const id = data[2..18].*;
        self.tick();
        switch (data[0]) {
            0x31 => {
                if (data[18] > 1) return error.BadFormat;
                const subject = data[19..35].*;
                if ((data[18] == 0) != sameId(subject, zero_id)) return error.BadFormat;
                if (!sameId(self.id, zero_id) and !sameId(self.id, id)) return error.Busy;
                if (sameId(self.id, zero_id)) {
                    if (data[18] == 0) try self.refreshExecution() else try self.initialize();
                    errdefer std.crypto.secureZero(u8, &self.snapshot);
                    self.opened_at = try monotonic();
                    const trial = if (data[18] == 1) try self.transaction.capture(subject, self.opened_at, &self.observations_buf) else null;
                    const size = try self.collect(id, self.opened_at, trial);
                    if (trial) |t| try self.transaction.remember(id, t, try monotonic());
                    self.id = id;
                    self.subject = subject;
                    self.stage = if (trial) |t| t.stage else null;
                    self.size = size;
                    Sha.hash(self.snapshot[0..size], &self.digest, .{});
                } else if (!sameId(self.subject, subject)) {
                    return error.Conflict;
                }
                self.touched_at = try monotonic();
                std.mem.writeInt(u32, out[0..4], @intCast(self.size), .big);
                @memcpy(out[4..36], &self.digest);
                return 36;
            },
            0x32 => {
                if (!sameId(self.id, id)) return error.UnknownId;
                const offset = std.mem.readInt(u32, data[18..22], .big);
                if (offset >= self.size) return error.BadFormat;
                self.touched_at = try monotonic();
                const len = @min(250, self.size - offset);
                @memcpy(out[0..4], data[18..22]);
                @memcpy(out[4..][0..len], self.snapshot[offset..][0..len]);
                return 4 + len;
            },
            0x33 => {
                if (sameId(self.id, id)) self.close();
                return 0;
            },
            else => unreachable,
        }
    }

    pub fn handle(self: *Service, data: []const u8, out: *[protocol.max_data]u8) protocol.Result {
        out[0] = version;
        const len = if (data.len < 2 or data.len > protocol.max_data) error.BadFormat else if (data[1] != version) error.BadVersion else self.run(data, out[2..]);
        out[1] = @backingInt(if (len) |_| Code.ok else |err| switch (err) {
            error.BadVersion => Code.bad_version,
            error.BadFormat => Code.bad_format,
            error.Unsupported => Code.unsupported,
            error.Disabled => Code.disabled,
            error.Busy => Code.busy,
            error.UnknownId => Code.unknown_id,
            error.Conflict, error.ConfigConflict, error.PendingDelta => Code.conflict,
            error.TooLarge => Code.limit,
            error.BadState => Code.bad_state,
            else => Code.internal,
        });
        return .{ .code = 0, .len = 2 + (len catch 0) };
    }
};

extern "c" fn getenv([*:0]const u8) ?[*:0]const u8;
extern "c" fn mkdtemp([*:0]u8) ?[*:0]u8;
extern "c" fn rmdir([*:0]const u8) c_int;
extern "c" fn open([*:0]const u8, c_int, ...) c_int;
extern "c" fn openat(c_int, [*:0]const u8, c_int, ...) c_int;
extern "c" fn close(c_int) c_int;
extern "c" fn unlinkat(c_int, [*:0]const u8, c_int) c_int;
extern "c" fn write(c_int, [*]const u8, usize) isize;

fn testLibrary() !abi.Library {
    const path = getenv("FTTR_TEST_LIBUCI") orelse return error.SkipZigTest;
    return abi.Library.openPath(std.mem.span(path));
}

fn testWrite(dir: c_int, name: [:0]const u8, data: []const u8) !void {
    const fd = openat(dir, name, 1 | 0x40 | 0x200, @as(c_int, 0o600));
    if (fd < 0) return error.Io;
    defer _ = close(fd);
    if (write(fd, data.ptr, data.len) != @as(isize, @intCast(data.len))) return error.Io;
}

fn expectWlanLocator(document: []const u8, id: Id, encoded_locator: []const u8) !void {
    var header: [18]u8 = undefined;
    header[0..2].* = .{ 0x87, 0x50 }; // seven-element object, then 16-byte ID
    header[2..].* = id;
    const at = std.mem.indexOf(u8, document, &header) orelse return error.MissingObject;
    const expected_prefix = "\x02\x6awifi-iface";
    const record = document[at + header.len ..];
    try std.testing.expect(std.mem.startsWith(u8, record, expected_prefix));
    try std.testing.expect(std.mem.startsWith(u8, record[expected_prefix.len..], encoded_locator));
}

test "inventory freezes pages, masks secrets and marks unreadable packages" {
    if (getenv("FTTR_TEST_LIBUCI") == null) return error.SkipZigTest;
    const root = std.mem.span(getenv("FTTR_TEST_TMPDIR") orelse return error.SkipZigTest);
    const suffix = "/fttr-inventory-test-XXXXXX";
    if (root.len + suffix.len >= 1024) return error.TooLarge;
    var path: [1024:0]u8 = @splat(0);
    @memcpy(path[0..root.len], root);
    @memcpy(path[root.len..][0..suffix.len], suffix);
    const dir = mkdtemp(&path) orelse return error.Io;
    defer _ = rmdir(dir);
    const d = open(dir, 0);
    if (d < 0) return error.Io;
    defer _ = close(d);
    defer _ = unlinkat(d, "network", 0);
    defer _ = unlinkat(d, "wireless", 0);
    defer _ = unlinkat(d, "firewall", 0);
    try testWrite(d, "network", "config interface 'lan'\n option proto 'static'\nconfig interface 'guest'\n option proto 'none'\n");
    try testWrite(d, "wireless",
        \\config wifi-iface
        \\ option mode 'ap'
        \\ option ssid 'test-ap'
        \\ option key 'test-secret-only'
        \\ list network 'lan'
        \\ list network 'guest'
        \\config wifi-iface
        \\ option name 'duplicate'
        \\config wifi-iface
        \\ option name 'duplicate'
        \\ option disabled '1'
        \\ list network 'unresolved-interface'
        \\config wifi-iface 'default_radio0'
        \\config wifi-iface
        \\ option name 'unique'
        \\config wifi-device 'radio0'
        \\ option band '2g'
        \\
    );
    try testWrite(d, "firewall", "config zone\n option name 'lan'\n list network 'lan'\nconfig rule 'test_rule'\n option src 'lan'\n option custom_opaque 'never-export-this'\n");
    // Use an absent directory under the test root, so the real host delta is never consulted.
    const dir_name = std.mem.span(dir);
    var delta_path: [1100]u8 = @splat(0);
    @memcpy(delta_path[0..dir_name.len], dir_name);
    @memcpy(delta_path[dir_name.len..][0..7], "/absent");
    var s: Service = .{ .confdir = dir_name, .deltadir = delta_path[0 .. dir_name.len + 7 :0], .openUci = testLibrary, .boot_id = @splat(0x11) };
    var req: [35]u8 = @splat(0);
    req[0] = 0x31;
    req[17] = 2;
    const base_id = req[2..18].*;
    var out: [protocol.max_data]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 37), s.handle(&.{ 0x30, 0 }, &out).len);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, out[0..4]);
    try std.testing.expectEqualSlices(u8, &(@as(Id, @splat(0x11))), out[4..20]);
    try std.testing.expectEqual(@as(usize, 2), s.handle(&.{ 0x30, 1 }, &out).len);
    try std.testing.expectEqualSlices(u8, &.{ 0, 1 }, out[0..2]);
    var begin: [102]u8 = @splat(1);
    begin[0..2].* = .{ 0x34, 0 };
    std.mem.writeInt(u32, begin[66..70], 5, .big);
    try std.testing.expectEqual(@as(usize, 2), s.handle(&begin, &out).len);
    try std.testing.expectEqualSlices(u8, &.{ 0, 4 }, out[0..2]);
    try std.testing.expectEqual(@as(usize, 38), s.handle(&req, &out).len);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0 }, out[0..2]);
    const size = std.mem.readInt(u32, out[2..6], .big);
    const document = s.snapshot[0..size];
    try std.testing.expect(std.mem.indexOf(u8, document, "\x84\x82\x01\x01\x82\x02\x01\x82\x03\x00\x82\x04\x01") != null);
    try std.testing.expect(std.mem.indexOf(u8, document, "\x83\x63key\x02\xf5") != null);
    const lan = plan.locatorId(.network, "interface", .named, "lan");
    const guest = plan.locatorId(.network, "interface", .named, "guest");
    const zone = plan.locatorId(.firewall, "zone", .anonymous, "lan");
    try std.testing.expect(std.mem.indexOf(u8, document, "\x83\x67network\x04\x82\x50" ++ lan ++ "\x50" ++ guest) != null);
    try std.testing.expect(std.mem.indexOf(u8, document, "\x83\x63src\x03\x50" ++ zone) != null);
    try std.testing.expect(std.mem.indexOf(u8, document, "\x83\x67network\x08\xf6") != null);
    try std.testing.expect(std.mem.indexOf(u8, document, "unresolved-interface") == null);
    try std.testing.expect(std.mem.indexOf(u8, document, "test-secret-only") == null);
    try std.testing.expect(std.mem.indexOf(u8, document, "never-export-this") == null);
    for (0..3) |ordinal| {
        const observed = locate.observedId(.wireless, base_id, ordinal);
        try expectWlanLocator(document, observed, "\x03\xf6");
    }
    const named = plan.locatorId(.wireless, "wifi-iface", .named, "default_radio0");
    const anonymous = plan.locatorId(.wireless, "wifi-iface", .anonymous, "unique");
    try expectWlanLocator(document, named, "\x00\x6edefault_radio0");
    try expectWlanLocator(document, anonymous, "\x01\x66unique");
    try std.testing.expect(std.mem.indexOf(u8, document, "\x83\x68disabled\x0a\xf5") != null);
    var digest: [32]u8 = undefined;
    Sha.hash(document, &digest, .{});
    try std.testing.expectEqualSlices(u8, &digest, out[6..38]);
    try testWrite(d, "wireless", "config wifi-iface\n option ssid 'changed'\nconfig wifi-iface 'default_radio0'\n");
    try std.testing.expectEqual(@as(usize, 38), s.handle(&req, &out).len);
    try std.testing.expectEqualSlices(u8, &digest, out[6..38]);
    req[0] = 0x32;
    var offset: usize = 0;
    while (offset < size) {
        std.mem.writeInt(u32, req[18..22], @intCast(offset), .big);
        const page_len = @min(250, size - offset);
        const frame_len: usize = 6 + @as(usize, page_len);
        try std.testing.expectEqual(frame_len, s.handle(req[0..22], &out).len);
        try std.testing.expectEqualSlices(u8, req[18..22], out[2..6]);
        try std.testing.expectEqualSlices(u8, document[offset..][0..page_len], out[6..][0..page_len]);
        offset += page_len;
    }
    req[0] = 0x33;
    try std.testing.expectEqual(@as(usize, 2), s.handle(req[0..18], &out).len);
    req[0] = 0x32;
    _ = s.handle(req[0..22], &out);
    try std.testing.expectEqualSlices(u8, &.{ 0, 6 }, out[0..2]);
    try std.testing.expectError(error.Conflict, s.verifyBaseline(req[2..18].*));

    try std.testing.expectEqual(@as(c_int, 0), unlinkat(d, "firewall", 0));
    req[0] = 0x31;
    req[17] = 3;
    @memset(req[18..], 0);
    try std.testing.expectEqual(@as(usize, 38), s.handle(&req, &out).len);
    const id = req[2..18].*;
    const previous = locate.observedId(.wireless, base_id, 0);
    const current = locate.observedId(.wireless, id, 0);
    const reopened = s.snapshot[0..s.size];
    try std.testing.expect(std.mem.indexOf(u8, reopened, &previous) == null);
    try std.testing.expect(std.mem.indexOf(u8, reopened, &current) != null);
    try std.testing.expect(std.mem.indexOf(u8, reopened, &named) != null);
    req[0] = 0x33;
    try std.testing.expectEqual(@as(usize, 2), s.handle(req[0..18], &out).len);
    try s.verifyBaseline(id);
    var stamps = s.baseline.?.fingerprints;
    const now = try Service.monotonic();
    var lib = try testLibrary();
    defer lib.close();
    var candidate_ctx = try uci.Context.init(&lib);
    defer candidate_ctx.deinit();
    const existing = (try s.read("wireless")).?;
    try candidate_ctx.importMemory("wireless", existing.data);
    try candidate_ctx.mutate(.set, "wireless", "default_radio0", "ssid", "candidate");
    var candidate_buf: [1024]u8 = undefined;
    const candidate = try candidate_ctx.exportMemory("wireless", &candidate_buf);
    try std.testing.expectEqual(tx.Reason.timeout, s.install(&stamps, .wireless, candidate, now).reason);
    try s.verify(stamps, 0);
    try std.testing.expectEqual(tx.Result{}, s.install(&stamps, .wireless, null, now + 60));
    try std.testing.expectEqual(tx.Effect.committed, s.install(&stamps, .wireless, candidate, now + 60).effect);
    try s.verify(stamps, 0);
    const installed = (try s.read("wireless")).?;
    try std.testing.expectEqualStrings(candidate, installed.data);
    try std.testing.expectEqual(existing.metadata, installed.metadata);
    try testWrite(d, "firewall", "config rule 'unexpected'\n");
    try std.testing.expectEqual(tx.Reason.config_conflict, s.install(&stamps, .wireless, "config wifi-iface\n", now + 60).reason);
    try std.testing.expectEqualStrings(candidate, (try s.read("wireless")).?.data);
    try std.testing.expectError(error.Conflict, s.verifyBaseline(id));
    s.reset();
    try std.testing.expectError(error.UnknownId, s.verifyBaseline(id));

    try testWrite(d, "firewall", "option enabled '1'\n"); // option outside any section
    req[0] = 0x31;
    req[17] = 4;
    try std.testing.expectEqual(@as(usize, 38), s.handle(&req, &out).len);
    try std.testing.expect(std.mem.indexOf(u8, s.snapshot[0..s.size], "\x84\x82\x01\x01\x82\x02\x01\x82\x03\x00\x82\x04\x02") != null);
    try std.testing.expectError(error.UnknownId, s.verifyBaseline(req[2..18].*));
}
