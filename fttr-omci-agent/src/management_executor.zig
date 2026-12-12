// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const inventory = @import("management_snapshot.zig");
const tx = @import("management_transaction.zig");
const plan = @import("management_plan.zig");
const network = @import("management_network.zig");
const wireless = @import("management_wireless.zig");
const runtime = @import("management_runtime.zig");
const files = @import("uci_file_swap.zig");
const uci = @import("uci.zig");
const locate = @import("management_locator.zig");
const references = @import("management_references.zig");
const topology = @import("management_topology.zig");

pub const Step = enum { prepare, network, ports, wlan, cleanup, observe };

/// A device profile must prove which topology may be changed, how to verify
/// the protected management path, and that removed WLAN references no longer
/// hold the network being cleaned. The executor owns UCI writes and reloads.
pub const Runtime = struct {
    context: *anyopaque,
    guard: *const fn (*anyopaque, Step, plan.Plan, i64) anyerror!void,
    collect: *const fn (*anyopaque, tx.Stage, plan.Plan, []tx.Observation, i64) anyerror![]const tx.Observation,
    reload: *const fn (i64) anyerror!void = runtime.reload,
    vlanReady: *const fn ([]const u8, []const u8, u16) anyerror!bool = runtime.vlanReady,
};

pub const RuntimeHooks = struct {
    links: runtime.Links = .{},
    probes: topology.Probes = .{},
    fetchInterfaces: *const fn (std.mem.Allocator, i64, []u8) anyerror!runtime.InterfaceStatus = runtime.interfaces,
    fetchWireless: *const fn (std.mem.Allocator, i64, []u8) anyerror!runtime.WirelessStatus = runtime.wireless,
    vlanFileExists: *const fn ([]const u8) anyerror!bool = runtime.vlanFileExists,
    reloadFn: *const fn (i64) anyerror!void = runtime.reload,
    vlanReadyFn: *const fn ([]const u8, []const u8, u16) anyerror!bool = runtime.vlanReady,
};

pub const ProductionRuntime = struct {
    executor: *Executor,
    links: runtime.Links = .{},
    probes: topology.Probes = .{},
    fetchInterfaces: *const fn (std.mem.Allocator, i64, []u8) anyerror!runtime.InterfaceStatus = runtime.interfaces,
    fetchWireless: *const fn (std.mem.Allocator, i64, []u8) anyerror!runtime.WirelessStatus = runtime.wireless,
    vlanFileExists: *const fn ([]const u8) anyerror!bool = runtime.vlanFileExists,
    reloadFn: *const fn (i64) anyerror!void = runtime.reload,
    vlanReadyFn: *const fn ([]const u8, []const u8, u16) anyerror!bool = runtime.vlanReady,

    pub fn fromHooks(executor_ptr: *Executor, hooks: RuntimeHooks) ProductionRuntime {
        return .{
            .executor = executor_ptr,
            .links = hooks.links,
            .probes = hooks.probes,
            .fetchInterfaces = hooks.fetchInterfaces,
            .fetchWireless = hooks.fetchWireless,
            .vlanFileExists = hooks.vlanFileExists,
            .reloadFn = hooks.reloadFn,
            .vlanReadyFn = hooks.vlanReadyFn,
        };
    }

    pub fn runtimeInterface(self: *ProductionRuntime) Runtime {
        return .{
            .context = self,
            .guard = guardStep,
            .collect = collectStage,
            .reload = self.reloadFn,
            .vlanReady = self.vlanReadyFn,
        };
    }

    fn guardStep(raw: *anyopaque, step: Step, _: plan.Plan, deadline: i64) !void {
        const self: *ProductionRuntime = @ptrCast(@alignCast(raw));
        if (self.executor.profile) |prof| if (self.executor.stamps) |stamps| {
            var guard_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            defer guard_arena.deinit();
            var iface_scratch: [runtime.max_status]u8 = undefined;
            const ifaces = try self.fetchInterfaces(guard_arena.allocator(), deadline, &iface_scratch);
            var lib = try self.executor.service.openUci();
            defer lib.close();
            var bytes: [files.max_config]u8 = undefined;
            defer std.crypto.secureZero(u8, &bytes);
            const source = try self.executor.service.readCandidateSource(.network, stamps[@backingInt(inventory.WritablePackage.network)], &bytes);
            var ctx = try uci.Context.init(&lib);
            defer ctx.deinit();
            try ctx.importMemory("network", source);
            try prof.requireManagementWith(&ctx, ifaces, self.probes);
        };
        if (step == .cleanup and self.executor.lengths[@backingInt(Executor.Slot.wlan)] != null) {
            var wlan_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            defer wlan_arena.deinit();
            var scratch: [runtime.max_status]u8 = undefined;
            const status = self.fetchWireless(wlan_arena.allocator(), deadline, &scratch) catch null;
            if (status) |w| {
                if (w.anyPending()) {
                    const linux = std.os.linux;
                    var ts = linux.timespec{ .sec = 0, .nsec = 250_000_000 };
                    var attempts: usize = 0;
                    while (attempts < 8 and try inventory.Service.monotonic() < deadline) : (attempts += 1) {
                        _ = linux.nanosleep(&ts, null);
                        var loop_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
                        defer loop_arena.deinit();
                        const next = self.fetchWireless(loop_arena.allocator(), deadline, &scratch) catch break;
                        if (!next.anyPending()) break;
                    }
                }
            }
        }
    }

    fn addObservation(storage: []tx.Observation, count: *usize, id: plan.Id, check: plan.Check, outcome: tx.Outcome) !void {
        for (storage[0..count.*]) |*existing| {
            if (std.mem.eql(u8, &existing.id, &id) and existing.check == check) {
                existing.outcome = outcome;
                return;
            }
        }
        if (count.* >= storage.len) return error.TooLarge;
        storage[count.*] = .{ .id = id, .check = check, .outcome = outcome };
        count.* += 1;
    }

    fn resolvePortIfname(ports: []const network.Port, id: plan.Id) ?[]const u8 {
        for (ports) |port| {
            if (std.mem.eql(u8, &id, &plan.locatorId(.topology, "port", .virtual, @tagName(port.role)))) return port.ifname;
        }
        return null;
    }

    fn findEntryById(document: plan.Plan, id: plan.Id) !?plan.Entry {
        var entries = document;
        while (try entries.nextEntry()) |entry| {
            if (std.mem.eql(u8, &entry.id, &id)) return entry;
        }
        return null;
    }

    fn findBridgeForInterface(document: plan.Plan, iface_entry: plan.Entry) !?plan.Entry {
        var fields = iface_entry.options();
        while (try fields.next()) |field| {
            if (std.mem.eql(u8, field.option, "device")) {
                return try findEntryById(document, try field.reference());
            }
        }
        return null;
    }

    fn findBridgeForNetworkId(document: plan.Plan, net_id: plan.Id) !?[]const u8 {
        const iface = (try findEntryById(document, net_id)) orelse return null;
        const bridge = (try findBridgeForInterface(document, iface)) orelse return null;
        return bridge.name;
    }

    fn bridgeStageMembers(document: plan.Plan, bridge_entry: plan.Entry, stage: tx.Stage, ports: []const network.Port, out: *[locate.max_objects][]const u8) ![]const []const u8 {
        var count: usize = 0;
        var fields = bridge_entry.options();
        while (try fields.next()) |field| {
            if (!std.mem.eql(u8, field.option, "ports")) continue;
            var refs = try field.references();
            while (try refs.next()) |ref_id| {
                if (try findEntryById(document, ref_id)) |member_entry| {
                    if (member_entry.package == .network and std.mem.eql(u8, member_entry.kind, "device")) {
                        if (count == out.len) return error.TooLarge;
                        out[count] = member_entry.name orelse return error.InvalidPlan;
                        count += 1;
                        continue;
                    }
                }
                if (stage == .final) {
                    if (resolvePortIfname(ports, ref_id)) |ifname| {
                        if (count == out.len) return error.TooLarge;
                        out[count] = ifname;
                        count += 1;
                    } else return error.InvalidPlan;
                }
            }
        }
        return out[0..count];
    }

    fn findInterfaceForBridge(document: plan.Plan, bridge_id: plan.Id) !?[]const u8 {
        var entries = document;
        while (try entries.nextEntry()) |entry| {
            if (entry.package != .network or entry.action != .ensure or !std.mem.eql(u8, entry.kind, "interface")) continue;
            var fields = entry.options();
            while (try fields.next()) |field| {
                if (std.mem.eql(u8, field.option, "device") and std.mem.eql(u8, &(try field.reference()), &bridge_id)) {
                    return entry.name;
                }
            }
        }
        return null;
    }

    fn checkNetworkConfig(ctx: *uci.Context, document: plan.Plan, entry: plan.Entry, stage: tx.Stage, ports: []const network.Port) !bool {
        const name = entry.name orelse return false;
        const info = ctx.sectionByName("network", name) catch |err| switch (err) {
            error.NotFound => return false,
            else => return err,
        };
        if (info.anonymous or !std.mem.eql(u8, info.section_type, entry.kind)) return false;
        var fields = entry.options();
        while (try fields.next()) |field| {
            if (std.mem.eql(u8, field.option, "ifname")) {
                const expected = resolvePortIfname(ports, try field.reference()) orelse return false;
                if (!std.mem.eql(u8, (try ctx.scalar("network", name, "ifname")) orelse return false, expected)) return false;
            } else if (std.mem.eql(u8, field.option, "device")) {
                const target = (try findEntryById(document, try field.reference())) orelse return false;
                const expected = target.name orelse return false;
                if (!std.mem.eql(u8, (try ctx.scalar("network", name, "device")) orelse return false, expected)) return false;
            } else if (std.mem.eql(u8, field.option, "vid")) {
                var buf: [8]u8 = undefined;
                const expected = try std.fmt.bufPrint(&buf, "{d}", .{try field.number()});
                if (!std.mem.eql(u8, (try ctx.scalar("network", name, "vid")) orelse return false, expected)) return false;
            } else if (std.mem.eql(u8, field.option, "ports")) {
                var member_buf: [locate.max_objects][]const u8 = undefined;
                const members = try bridgeStageMembers(document, entry, stage, ports, &member_buf);
                if (stage == .network) {
                    var storage: [64]u8 = undefined;
                    for (members) |expected_member| {
                        var idx: usize = 0;
                        var found = false;
                        while (true) : (idx += 1) {
                            const val = ctx.get("network", name, "ports", idx, &storage) catch |err| switch (err) {
                                error.NotFound => break,
                                else => return err,
                            };
                            if (std.mem.eql(u8, val.data, expected_member)) {
                                found = true;
                                break;
                            }
                        }
                        if (!found) return false;
                    }
                } else {
                    var storage: [64]u8 = undefined;
                    for (members, 0..) |expected_member, idx| {
                        const val = ctx.get("network", name, "ports", idx, &storage) catch |err| switch (err) {
                            error.NotFound => return false,
                            else => return err,
                        };
                        if (!std.mem.eql(u8, val.data, expected_member)) return false;
                    }
                    if (ctx.get("network", name, "ports", members.len, &storage)) |_| return false else |err| if (err != error.NotFound) return err;
                }
            } else if (field.kind == .text) {
                if (!std.mem.eql(u8, (try ctx.scalar("network", name, field.option)) orelse return false, field.value)) return false;
            }
        }
        return true;
    }

    fn resolveRadioName(radios: []const wireless.Radio, radio_id: plan.Id) ?[]const u8 {
        for (radios) |r| {
            if (std.mem.eql(u8, &radio_id, &plan.locatorId(.wireless, "wifi-device", .named, r.name))) return r.name;
        }
        return null;
    }

    fn checkWlanConfig(ctx: *uci.Context, document: plan.Plan, entry: plan.Entry, radios: []const wireless.Radio) !bool {
        const name = entry.name orelse return false;
        const info = ctx.sectionByName("wireless", name) catch |err| switch (err) {
            error.NotFound => return false,
            else => return err,
        };
        if (info.anonymous or !std.mem.eql(u8, info.section_type, "wifi-iface")) return false;
        var fields = entry.options();
        while (try fields.next()) |field| {
            if (std.mem.eql(u8, field.option, "device")) {
                const expected = resolveRadioName(radios, try field.reference()) orelse return false;
                if (!std.mem.eql(u8, (try ctx.scalar("wireless", name, "device")) orelse return false, expected)) return false;
            } else if (std.mem.eql(u8, field.option, "network")) {
                if (field.kind == .delete) {
                    if (try ctx.scalar("wireless", name, "network") != null) return false;
                } else {
                    const id = try field.reference();
                    const expected = if (std.mem.eql(u8, &id, &plan.locatorId(.network, "interface", .named, "lan"))) "lan" else blk: {
                        const target = (try findEntryById(document, id)) orelse return false;
                        break :blk target.name orelse return false;
                    };
                    if (!std.mem.eql(u8, (try ctx.scalar("wireless", name, "network")) orelse return false, expected)) return false;
                }
            } else if (field.kind == .boolean) {
                const expected = if (try field.boolean()) "1" else "0";
                if (!std.mem.eql(u8, (try ctx.scalar("wireless", name, field.option)) orelse return false, expected)) return false;
            } else if (field.kind == .secret) {
                if (!std.mem.eql(u8, (try ctx.scalar("wireless", name, "key")) orelse return false, field.value)) return false;
            } else if (field.kind == .delete) {
                var scratch: [1]u8 = undefined;
                defer std.crypto.secureZero(u8, &scratch);
                if (ctx.get("wireless", name, field.option, 0, &scratch)) |_| return false else |err| if (err != error.NotFound and err != error.TooLarge) return err else if (err == error.TooLarge) return false;
            } else if (field.kind == .text) {
                if (!std.mem.eql(u8, (try ctx.scalar("wireless", name, field.option)) orelse return false, field.value)) return false;
            }
        }
        return true;
    }

    fn collectStage(raw: *anyopaque, stage: tx.Stage, document: plan.Plan, storage: []tx.Observation, deadline: i64) ![]const tx.Observation {
        const self: *ProductionRuntime = @ptrCast(@alignCast(raw));
        const exec = self.executor;
        const stamps = exec.stamps orelse return error.BadState;
        const profile = exec.profile orelse return error.Topology;
        var count: usize = 0;

        var lib = try exec.service.openUci();
        defer lib.close();
        var net_buf: [files.max_config]u8 = undefined;
        defer std.crypto.secureZero(u8, &net_buf);
        const net_bytes = try exec.service.readSource("network", stamps[@backingInt(inventory.WritablePackage.network)], &net_buf);
        var net_ctx = try uci.Context.init(&lib);
        defer net_ctx.deinit();
        if (net_bytes) |bytes| try net_ctx.importMemory("network", bytes);

        var wlan_buf: [files.max_config]u8 = undefined;
        defer std.crypto.secureZero(u8, &wlan_buf);
        const wlan_bytes = try exec.service.readSource("wireless", stamps[@backingInt(inventory.WritablePackage.wireless)], &wlan_buf);
        var wlan_ctx = try uci.Context.init(&lib);
        defer wlan_ctx.deinit();
        if (wlan_bytes) |bytes| try wlan_ctx.importMemory("wireless", bytes);

        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer arena.deinit();
        var iface_scratch: [runtime.max_status]u8 = undefined;
        const iface_status: ?runtime.InterfaceStatus = self.fetchInterfaces(arena.allocator(), deadline, &iface_scratch) catch null;
        var wlan_scratch: [runtime.max_status]u8 = undefined;
        const wlan_status: ?runtime.WirelessStatus = if (stage == .final) self.fetchWireless(arena.allocator(), deadline, &wlan_scratch) catch null else null;

        const uplink_id = plan.locatorId(.topology, "port", .virtual, "uplink");
        const mgmt_outcome: tx.Outcome = blk: {
            if (net_bytes == null) break :blk .mismatch;
            const ifaces = iface_status orelse break :blk .unavailable;
            if (try ifaces.isPending("lan")) break :blk .pending;
            const fact = profile.observeWith(ifaces, self.probes) catch break :blk .unavailable;
            const mgmt_bridge = if (fact.management_bridge) |b| b.string() else break :blk .mismatch;
            profile.requireManagementWith(&net_ctx, ifaces, self.probes) catch |err| switch (err) {
                error.Topology => break :blk .mismatch,
                else => break :blk .unavailable,
            };
            const ok = ifaces.managementReady("lan", mgmt_bridge, fact.ports[0].ifname, self.links) catch break :blk .unavailable;
            break :blk if (ok) .match else .mismatch;
        };
        try addObservation(storage, &count, uplink_id, .management_ready, mgmt_outcome);

        var targets: [locate.max_objects]runtime.WirelessStatus.Target = undefined;
        var target_count: usize = 0;
        var net_sections: [locate.max_objects]locate.Section = undefined;
        const net_all = if (net_bytes != null) try locate.collect(&net_ctx, "network", &net_sections) else &[_]locate.Section{};
        var wlan_sections: [locate.max_objects]locate.Section = undefined;
        const wlan_all = if (wlan_bytes != null) try locate.collect(&wlan_ctx, "wireless", &wlan_sections) else &[_]locate.Section{};

        var entries = document;
        while (try entries.nextEntry()) |entry| {
            switch (entry.action) {
                .remove => {
                    if (stage != .final) continue;
                    const absent: tx.Outcome = blk: {
                        if (entry.package == .network) {
                            const name = entry.name orelse break :blk .mismatch;
                            for (net_all, 0..) |row, idx| {
                                const ident = try row.identity(.network, entry.id, net_all, idx);
                                if (ident.source != .observation and std.mem.eql(u8, &ident.id, &entry.id)) break :blk .mismatch;
                            }
                            if (std.mem.eql(u8, entry.kind, "device")) {
                                if (self.links.exists(name) catch break :blk .unavailable) break :blk .mismatch;
                                if (self.vlanFileExists(name) catch break :blk .unavailable) break :blk .mismatch;
                            } else if (std.mem.eql(u8, entry.kind, "interface")) {
                                const ifaces = iface_status orelse break :blk .unavailable;
                                if ((ifaces.lookup(name) catch break :blk .unavailable) != null) break :blk .mismatch;
                            }
                            break :blk .match;
                        } else if (entry.package == .wireless) {
                            if (entry.source == .observation) {
                                // Every remaining wifi-iface in UCI must be in the plan's ensure entries.
                                for (wlan_all) |row| {
                                    if (!std.mem.eql(u8, row.info.section_type, "wifi-iface")) continue;
                                    if (row.info.anonymous) break :blk .mismatch;
                                    const row_id = plan.locatorId(.wireless, "wifi-iface", .named, row.info.name);
                                    const ensured = (try findEntryById(document, row_id)) != null;
                                    if (!ensured) break :blk .mismatch;
                                }
                            } else {
                                for (wlan_all, 0..) |row, idx| {
                                    const ident = try row.identity(.wireless, entry.id, wlan_all, idx);
                                    if (ident.source != .observation and std.mem.eql(u8, &ident.id, &entry.id)) break :blk .mismatch;
                                }
                            }
                            if (entry.name) |name| {
                                const ws = wlan_status orelse break :blk .unavailable;
                                if (ws.sectionActive(name, self.links) catch break :blk .unavailable) break :blk .mismatch;
                            }
                            break :blk .match;
                        }
                        break :blk .mismatch;
                    };
                    try addObservation(storage, &count, entry.id, .absent, absent);
                },
                .ensure => {
                    if (entry.package == .network) {
                        const cfg_ok = try checkNetworkConfig(&net_ctx, document, entry, stage, exec.network.ports);
                        try addObservation(storage, &count, entry.id, .config_match, if (cfg_ok) .match else .mismatch);

                        var is_vlan = false;
                        var is_bridge = false;
                        var fields = entry.options();
                        while (try fields.next()) |field| {
                            if (std.mem.eql(u8, field.option, "type") and field.kind == .text) {
                                is_vlan = std.mem.eql(u8, field.value, "8021q");
                                is_bridge = std.mem.eql(u8, field.value, "bridge");
                            }
                        }
                        if (std.mem.eql(u8, entry.kind, "device") and is_vlan) {
                            const vlan_outcome: tx.Outcome = blk: {
                                const ready = runtime.plannedVlanReady(document, entry.id, exec.network.ports, exec.runtime.vlanReady) catch break :blk .unavailable;
                                if (ready) break :blk .match;
                                if (iface_status) |ifaces| {
                                    var doc_entries = document;
                                    while (try doc_entries.nextEntry()) |other| {
                                        if (other.package == .network and other.action == .ensure and std.mem.eql(u8, other.kind, "interface")) {
                                            if (other.name) |iface_name| if (try ifaces.isPending(iface_name)) break :blk .pending;
                                        }
                                    }
                                }
                                break :blk .mismatch;
                            };
                            try addObservation(storage, &count, entry.id, .vlan_ready, vlan_outcome);
                        } else if (std.mem.eql(u8, entry.kind, "device") and is_bridge) {
                            const br_outcome: tx.Outcome = blk: {
                                const bridge_name = entry.name orelse break :blk .mismatch;
                                if (!(self.links.exists(bridge_name) catch break :blk .unavailable)) {
                                    if (iface_status) |ifaces| if (try findInterfaceForBridge(document, entry.id)) |iface_name| {
                                        if (try ifaces.isPending(iface_name)) break :blk .pending;
                                    };
                                    break :blk .mismatch;
                                }
                                var member_buf: [locate.max_objects][]const u8 = undefined;
                                const members = try bridgeStageMembers(document, entry, stage, exec.network.ports, &member_buf);
                                for (members) |member| {
                                    if (!(self.links.member(bridge_name, member) catch break :blk .unavailable)) {
                                        if (iface_status) |ifaces| if (try findInterfaceForBridge(document, entry.id)) |iface_name| {
                                            if (try ifaces.isPending(iface_name)) break :blk .pending;
                                        };
                                        break :blk .mismatch;
                                    }
                                }
                                break :blk .match;
                            };
                            try addObservation(storage, &count, entry.id, .bridge_interface_ready, br_outcome);
                        } else if (std.mem.eql(u8, entry.kind, "interface")) {
                            const if_outcome: tx.Outcome = blk: {
                                const ifaces = iface_status orelse break :blk .unavailable;
                                const iface_name = entry.name orelse break :blk .mismatch;
                                if (try ifaces.isPending(iface_name)) break :blk .pending;
                                const bridge_entry = (try findBridgeForInterface(document, entry)) orelse break :blk .mismatch;
                                const bridge_name = bridge_entry.name orelse break :blk .mismatch;
                                var member_buf: [locate.max_objects][]const u8 = undefined;
                                const members = try bridgeStageMembers(document, bridge_entry, stage, exec.network.ports, &member_buf);
                                const ok = ifaces.bridgeReady(iface_name, bridge_name, members, self.links) catch break :blk .unavailable;
                                break :blk if (ok) .match else .mismatch;
                            };
                            try addObservation(storage, &count, entry.id, .bridge_interface_ready, if_outcome);
                        }
                    } else if (entry.package == .wireless and stage == .final) {
                        const cfg_ok = try checkWlanConfig(&wlan_ctx, document, entry, exec.radios);
                        try addObservation(storage, &count, entry.id, .config_match, if (cfg_ok) .match else .mismatch);

                        var radio_name: ?[]const u8 = null;
                        var ssid_text: ?[]const u8 = null;
                        var disabled = false;
                        var bridge_name: ?[]const u8 = null;
                        var fields = entry.options();
                        while (try fields.next()) |field| {
                            if (std.mem.eql(u8, field.option, "device")) {
                                radio_name = resolveRadioName(exec.radios, try field.reference());
                            } else if (std.mem.eql(u8, field.option, "ssid") and field.kind == .text) {
                                ssid_text = field.value;
                            } else if (std.mem.eql(u8, field.option, "disabled")) {
                                disabled = try field.boolean();
                            } else if (std.mem.eql(u8, field.option, "network") and field.kind == .reference) {
                                const id = try field.reference();
                                if (std.mem.eql(u8, &id, &plan.locatorId(.network, "interface", .named, "lan"))) {
                                    bridge_name = (try net_ctx.scalar("network", "lan", "device")) orelse (try net_ctx.scalar("network", "lan", "ifname"));
                                } else {
                                    bridge_name = try findBridgeForNetworkId(document, id);
                                }
                            }
                        }
                        const wlan_outcome: tx.Outcome = blk: {
                            const target = runtime.WirelessStatus.Target{
                                .section = entry.name orelse break :blk .mismatch,
                                .radio = radio_name orelse break :blk .mismatch,
                                .ssid = ssid_text orelse break :blk .mismatch,
                                .bridge = bridge_name,
                                .enabled = !disabled,
                            };
                            if (target_count == targets.len) return error.TooLarge;
                            targets[target_count] = target;
                            target_count += 1;
                            const ws = wlan_status orelse break :blk .unavailable;
                            if (ws.anyPending()) break :blk .pending;
                            break :blk switch (ws.matchesSingle(target, self.links) catch break :blk .unavailable) {
                                .match => .match,
                                .pending => .pending,
                                .mismatch => .mismatch,
                            };
                        };
                        try addObservation(storage, &count, entry.id, .wlan_state, wlan_outcome);
                    }
                },
            }
        }

        if (stage == .final) {
            var checks = document;
            while (try checks.nextCheck()) |req| {
                if (req.stage != @backingInt(stage) or req.check != .port_binding) continue;
                const port_ifname = resolvePortIfname(exec.network.ports, req.id) orelse {
                    try addObservation(storage, &count, req.id, .port_binding, .mismatch);
                    continue;
                };
                const port_outcome: tx.Outcome = blk: {
                    var doc_entries = document;
                    while (try doc_entries.nextEntry()) |entry| {
                        if (entry.package != .network or entry.action != .ensure or !std.mem.eql(u8, entry.kind, "device")) continue;
                        var fields = entry.options();
                        var is_bridge = false;
                        var is_vlan = false;
                        var parent_ref: ?plan.Id = null;
                        var vid_val: ?u16 = null;
                        var member_ports: ?plan.Field = null;
                        while (try fields.next()) |field| {
                            if (std.mem.eql(u8, field.option, "type") and field.kind == .text) {
                                is_bridge = std.mem.eql(u8, field.value, "bridge");
                                is_vlan = std.mem.eql(u8, field.value, "8021q");
                            } else if (std.mem.eql(u8, field.option, "ifname")) {
                                parent_ref = try field.reference();
                            } else if (std.mem.eql(u8, field.option, "vid")) {
                                vid_val = try field.number();
                            } else if (std.mem.eql(u8, field.option, "ports")) {
                                member_ports = field;
                            }
                        }
                        if (is_vlan and parent_ref != null and std.mem.eql(u8, &parent_ref.?, &req.id)) {
                            const ready = exec.runtime.vlanReady(entry.name orelse break :blk .mismatch, port_ifname, vid_val orelse break :blk .mismatch) catch break :blk .unavailable;
                            if (!ready) break :blk .mismatch;
                        } else if (is_bridge and member_ports != null) {
                            var refs = try member_ports.?.references();
                            while (try refs.next()) |member_id| {
                                if (std.mem.eql(u8, &member_id, &req.id)) {
                                    if (!(self.links.member(entry.name orelse break :blk .mismatch, port_ifname) catch break :blk .unavailable)) break :blk .mismatch;
                                }
                            }
                        }
                    }
                    break :blk .match;
                };
                try addObservation(storage, &count, req.id, .port_binding, port_outcome);
            }

            const wlan_set_id = plan.locatorId(.topology, "wlan-set", .virtual, "wlan");
            const set_outcome: tx.Outcome = blk: {
                var ensure_wlan_count: usize = 0;
                var doc_entries = document;
                while (try doc_entries.nextEntry()) |entry| {
                    if (entry.package == .wireless and entry.action == .ensure and std.mem.eql(u8, entry.kind, "wifi-iface")) {
                        ensure_wlan_count += 1;
                    }
                }
                var uci_wlan_count: usize = 0;
                for (wlan_all) |row| {
                    if (!std.mem.eql(u8, row.info.section_type, "wifi-iface")) continue;
                    if (row.info.anonymous) break :blk .mismatch;
                    const row_id = plan.locatorId(.wireless, "wifi-iface", .named, row.info.name);
                    const matched = (try findEntryById(document, row_id)) orelse break :blk .mismatch;
                    if (matched.action != .ensure) break :blk .mismatch;
                    uci_wlan_count += 1;
                }
                if (uci_wlan_count != ensure_wlan_count) break :blk .mismatch;
                const ws = wlan_status orelse break :blk .unavailable;
                if (ws.anyPending()) break :blk .pending;
                const ok = ws.matchesTarget(targets[0..target_count], self.links) catch break :blk .unavailable;
                break :blk if (ok) .match else .mismatch;
            };
            try addObservation(storage, &count, wlan_set_id, .wlan_set_match, set_outcome);
        }

        const slice = storage[0..count];
        std.sort.heap(tx.Observation, slice, {}, struct {
            fn less(_: void, a: tx.Observation, b: tx.Observation) bool {
                const by_id = std.mem.order(u8, &a.id, &b.id);
                if (by_id != .eq) return by_id == .lt;
                return @backingInt(a.check) < @backingInt(b.check);
            }
        }.less);
        return slice;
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

test "executor uses real UCI, retains committed WLAN and stops before failed network cleanup" {
    const Env = struct {
        allow_cleanup: bool = false,
        var reload_count: usize = 0;

        fn lib() !@import("uci_library.zig").Library {
            return @import("uci_library.zig").Library.openPath(std.mem.span(getenv("FTTR_TEST_LIBUCI") orelse return error.SkipZigTest));
        }
        fn writeConfig(dir: c_int, path: [:0]const u8, content: []const u8) !void {
            const fd = openat(dir, path, 1 | 0x40 | 0x200, @as(c_int, 0o600));
            if (fd < 0) return error.Io;
            defer _ = close(fd);
            if (write(fd, content.ptr, content.len) != content.len) return error.Io;
        }
        fn guard(raw: *anyopaque, step: Step, _: plan.Plan, _: i64) !void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (step == .cleanup and !self.allow_cleanup) return error.Topology;
        }
        fn collect(_: *anyopaque, _: tx.Stage, _: plan.Plan, _: []tx.Observation, _: i64) ![]const tx.Observation {
            return error.Unavailable;
        }
        fn reload(_: i64) !void {
            reload_count += 1;
        }
        fn retire(_: *const anyopaque, _: plan.Id) bool {
            return true;
        }
        fn bind(_: *const anyopaque, _: []const u8, _: []const u8) bool {
            return false;
        }
        fn tag(_: *const anyopaque, _: []const u8, _: u16, _: []const u8) bool {
            return false;
        }
    };
    if (getenv("FTTR_TEST_LIBUCI") == null) return error.SkipZigTest;
    const root = std.mem.span(getenv("FTTR_TEST_TMPDIR") orelse return error.SkipZigTest);
    const suffix = "/fttr-executor-test-XXXXXX";
    var path: [1024]u8 = @splat(0);
    if (root.len + suffix.len >= path.len) return error.TooLarge;
    @memcpy(path[0..root.len], root);
    @memcpy(path[root.len..][0..suffix.len], suffix);
    const dir = mkdtemp(path[0 .. root.len + suffix.len :0]) orelse return error.Io;
    defer _ = rmdir(dir);
    const fd = open(dir, 0);
    if (fd < 0) return error.Io;
    defer _ = close(fd);
    defer _ = unlinkat(fd, "network", 0);
    defer _ = unlinkat(fd, "wireless", 0);
    defer _ = unlinkat(fd, "firewall", 0);
    const old_network = "config interface 'lan'\n option proto 'static'\nconfig device 'fttr_old'\n option type 'bridge'\n option name 'fttr_old_br'\n";
    const old_wireless = "config wifi-device 'radio0'\nconfig wifi-iface 'default_radio0'\n option mode 'ap'\n";
    try Env.writeConfig(fd, "network", old_network);
    try Env.writeConfig(fd, "wireless", old_wireless);
    try Env.writeConfig(fd, "firewall", "config zone\n option name 'protected'\n list device 'fttr_old_br'\n");
    var service: inventory.Service = .{ .confdir = std.mem.span(dir), .deltadir = std.mem.span(dir), .openUci = Env.lib };
    // With a fixture directory and an absent (isolated) delta path, acquire a
    // real baseline via the mailbox path.
    const delta_suffix = "/absent";
    var delta_path: [1040]u8 = @splat(0);
    const dir_name = std.mem.span(dir);
    @memcpy(delta_path[0..dir_name.len], dir_name);
    @memcpy(delta_path[dir_name.len..][0..delta_suffix.len], delta_suffix);
    service.deltadir = delta_path[0 .. dir_name.len + delta_suffix.len :0];
    var open_request: [35]u8 = @splat(0);
    open_request[0] = 0x31;
    open_request[2] = 1;
    var reply: [256]u8 = undefined;
    _ = service.handle(&open_request, &reply);
    const protected_base = service.baseline orelse return error.MissingBaseline;
    const removal_doc = comptime blk: {
        @setEvalBranchQuota(10000);
        const net = plan.locatorId(.network, "device", .named, "fttr_old");
        const wlan = plan.locatorId(.wireless, "wifi-iface", .named, "default_radio0");
        const net_entry = "\x87\x50" ++ net ++ "\x01\x66device\x00\x68fttr_old\x02\x80";
        const wlan_entry = "\x87\x50" ++ wlan ++ "\x02\x6awifi-iface\x00\x6edefault_radio0\x02\x80";
        break :blk "\x84\x00\x00\x82" ++ (if (std.mem.order(u8, &net, &wlan) == .lt) net_entry ++ wlan_entry else wlan_entry ++ net_entry) ++ "\x80";
    };
    var env: Env = .{};
    var executor: Executor = .{
        .service = &service,
        .runtime = .{ .context = &env, .guard = Env.guard, .collect = Env.collect, .reload = Env.reload },
        .network = .{ .context = &env, .ports = &.{}, .canRetire = Env.retire, .canBind = Env.bind, .canTag = Env.tag, .canUnbind = Env.bind },
        .radios = &.{},
        .retire_wlan = .{ .ctx = &env, .allowed = Env.retire },
    };
    const backend = executor.backend();
    defer backend.release(backend.context);
    const deadline = try inventory.Service.monotonic() + 60;
    const document = try plan.Plan.decode(removal_doc);
    try std.testing.expectEqual(tx.Reason.capability_or_topology, backend.prepare(backend.context, protected_base, document, deadline));
    try std.testing.expectEqual(@as(usize, 0), Env.reload_count);
    backend.release(backend.context);
    try std.testing.expectEqual(@as(c_int, 0), unlinkat(fd, "firewall", 0));
    open_request[0] = 0x33;
    _ = service.handle(open_request[0..18], &reply);
    open_request[0] = 0x31;
    open_request[2] = 2;
    _ = service.handle(&open_request, &reply);
    const base = service.baseline orelse return error.MissingBaseline;
    try std.testing.expectEqual(tx.Reason.none, backend.prepare(backend.context, base, document, deadline));
    try std.testing.expectEqual(tx.Result{}, backend.apply(backend.context, .network, deadline));
    try std.testing.expectEqual(@as(usize, 0), Env.reload_count);
    try std.testing.expectEqual(tx.Result{ .reason = .capability_or_topology, .effect = .committed }, backend.apply(backend.context, .final, deadline));
    try std.testing.expectEqual(@as(usize, 1), Env.reload_count);
    var scratch: [4096]u8 = undefined;
    const wlan = try files.snapshotNamed(service.confdir, "wireless", &scratch);
    try std.testing.expect(std.mem.indexOf(u8, wlan.data, "default_radio0") == null);
    try std.testing.expectEqualStrings(old_network, (try files.snapshotNamed(service.confdir, "network", &scratch)).data);
}

test "V0 production runtime executes full two-stage plan and verifies stage observations and ABSENT" {
    const t = std.testing;
    if (getenv("FTTR_TEST_LIBUCI") == null) return error.SkipZigTest;
    const root = std.mem.span(getenv("FTTR_TEST_TMPDIR") orelse return error.SkipZigTest);
    const suffix = "/fttr-prod-e2e-XXXXXX";
    var path: [1024]u8 = @splat(0);
    if (root.len + suffix.len >= path.len) return error.TooLarge;
    @memcpy(path[0..root.len], root);
    @memcpy(path[root.len..][0..suffix.len], suffix);
    const dir = mkdtemp(path[0 .. root.len + suffix.len :0]) orelse return error.Io;
    defer _ = rmdir(dir);
    const fd = open(dir, 0);
    if (fd < 0) return error.Io;
    defer _ = close(fd);
    defer _ = unlinkat(fd, "network", 0);
    defer _ = unlinkat(fd, "wireless", 0);
    defer _ = unlinkat(fd, "fttr_omci", 0);

    const Env = struct {
        var stage: u8 = 0;
        var reload_count: usize = 0;
        fn hostapd(_: i64) runtime.Hostapd {
            return .sae;
        }
        fn supportsAp(_: []const u8, band: runtime.Band, _: i64) !bool {
            return band == .ghz2;
        }
        fn lib() !@import("uci_library.zig").Library {
            return @import("uci_library.zig").Library.openPath(std.mem.span(getenv("FTTR_TEST_LIBUCI") orelse return error.SkipZigTest));
        }
        fn writeConfig(d: c_int, name: [:0]const u8, content: []const u8) !void {
            const file_fd = openat(d, name, 1 | 0x40 | 0x200, @as(c_int, 0o600));
            if (file_fd < 0) return error.Io;
            defer _ = close(file_fd);
            if (write(file_fd, content.ptr, content.len) != content.len) return error.Io;
        }
        fn linkExists(name: []const u8) !bool {
            if (std.mem.eql(u8, name, "br-lan") or std.mem.eql(u8, name, "pon0") or std.mem.eql(u8, name, "lan1")) return true;
            if (stage >= 1 and (std.mem.eql(u8, name, "fttr_u_x4u5nkql") or std.mem.eql(u8, name, "fttr_b_cs63tb33"))) return true;
            if (stage >= 2 and std.mem.eql(u8, name, "wlan0-1")) return true;
            if (stage < 2 and std.mem.eql(u8, name, "fttr_old")) return true;
            return false;
        }
        fn linkMaster(name: []const u8) !?runtime.Ifname {
            if (std.mem.eql(u8, name, "pon0")) return try runtime.Ifname.init("br-lan");
            if (stage >= 2 and std.mem.eql(u8, name, "lan1")) return try runtime.Ifname.init("fttr_b_cs63tb33");
            return null;
        }
        fn taggedLower(bridge: []const u8, lower: []const u8) !runtime.BridgeState {
            return if (std.mem.eql(u8, bridge, "br-lan") and std.mem.eql(u8, lower, "pon0")) .forwarding_unfiltered else .unavailable;
        }
        fn bridgeMember(bridge: []const u8, member: []const u8) !bool {
            if (std.mem.eql(u8, bridge, "br-lan") and std.mem.eql(u8, member, "pon0")) return true;
            if (std.mem.eql(u8, bridge, "fttr_b_cs63tb33") and stage >= 1 and std.mem.eql(u8, member, "fttr_u_x4u5nkql")) return true;
            if (std.mem.eql(u8, bridge, "fttr_b_cs63tb33") and stage >= 2 and (std.mem.eql(u8, member, "lan1") or std.mem.eql(u8, member, "wlan0-1"))) return true;
            return false;
        }
        fn wirelessLinks(out: *runtime.WirelessLinks) !void {
            if (stage >= 2) try out.add("wlan0-1");
        }
        fn vlanReady(name: []const u8, parent: []const u8, vid: u16) !bool {
            return stage >= 1 and std.mem.eql(u8, name, "fttr_u_x4u5nkql") and std.mem.eql(u8, parent, "pon0") and vid == 123;
        }
        fn vlanFileExists(name: []const u8) !bool {
            return stage >= 1 and std.mem.eql(u8, name, "fttr_u_x4u5nkql");
        }
        fn reload(_: i64) !void {
            reload_count += 1;
            stage += 1;
        }
        fn fetchInterfaces(allocator: std.mem.Allocator, _: i64, scratch: []u8) !runtime.InterfaceStatus {
            const payload = if (stage == 0)
                \\{"interface":[{"interface":"lan","up":true,"pending":false,"proto":"dhcp","device":"br-lan","l3_device":"br-lan","ipv4-address":[{"address":"192.0.2.2","mask":24}]}]}
            else
                \\{"interface":[{"interface":"lan","up":true,"pending":false,"proto":"dhcp","device":"br-lan","l3_device":"br-lan","ipv4-address":[{"address":"192.0.2.2","mask":24}]},{"interface":"fttr_i_cs63tb33","up":true,"pending":false,"proto":"none","device":"fttr_b_cs63tb33","l3_device":"fttr_b_cs63tb33"}]}
            ;
            @memcpy(scratch[0..payload.len], payload);
            const parsed = try std.json.parseFromSlice(runtime.InterfaceStatus, allocator, scratch[0..payload.len], .{ .ignore_unknown_fields = true });
            return parsed.value;
        }
        fn fetchWireless(allocator: std.mem.Allocator, _: i64, scratch: []u8) !runtime.WirelessStatus {
            const payload =
                \\{"radio0":{"up":true,"pending":false,"interfaces":[{"section":"fttr_w_cs63tb33","ifname":"wlan0-1","config":{"mode":"ap","ssid":"Lab24"}}]}}
            ;
            @memcpy(scratch[0..payload.len], payload);
            const parsed = try std.json.parseFromSlice(std.json.ArrayHashMap(runtime.WirelessStatus.Radio), allocator, scratch[0..payload.len], .{ .ignore_unknown_fields = true });
            return .{ .radios = parsed.value };
        }
    };

    try Env.writeConfig(fd, "fttr_omci",
        \\config agent 'config'
        \\ option enabled '1'
        \\ option managed '1'
        \\
    );
    try Env.writeConfig(fd, "network",
        \\config device 'br_lan'
        \\ option type 'bridge'
        \\ option name 'br-lan'
        \\ list ports 'pon0'
        \\config interface 'lan'
        \\ option device 'br-lan'
        \\ option proto 'dhcp'
        \\config device 'fttr_old'
        \\ option type 'bridge'
        \\ option name 'fttr_old'
        \\
    );
    try Env.writeConfig(fd, "wireless",
        \\config wifi-device 'radio0'
        \\ option band '2g'
        \\ option disabled '1'
        \\config wifi-iface
        \\ option mode 'ap'
        \\ option ssid 'AnonLeftover'
        \\config wifi-iface 'default_radio0'
        \\ option mode 'ap'
        \\ option device 'radio0'
        \\ option network 'lan'
        \\ option ssid 'OldDefault'
        \\
    );

    const dir_name = std.mem.span(dir);
    var delta_path: [1040]u8 = @splat(0);
    @memcpy(delta_path[0..dir_name.len], dir_name);
    @memcpy(delta_path[dir_name.len..][0..7], "/absent");
    const prof = topology.Profile{ .board = .hl202_du_c };
    var service: inventory.Service = .{
        .confdir = dir_name,
        .deltadir = delta_path[0 .. dir_name.len + 7 :0],
        .openUci = Env.lib,
        .profile = prof,
        .boot_id = @splat(0x22),
        .hostapdProbe = Env.hostapd,
        .supportsApProbe = Env.supportsAp,
        .runtimeHooks = .{
            .links = .{ .exists = Env.linkExists, .member = Env.bridgeMember, .wireless = Env.wirelessLinks },
            .probes = .{ .exists = Env.linkExists, .master = Env.linkMaster, .taggedLower = Env.taggedLower },
            .fetchInterfaces = Env.fetchInterfaces,
            .fetchWireless = Env.fetchWireless,
            .vlanFileExists = Env.vlanFileExists,
            .reloadFn = Env.reload,
            .vlanReadyFn = Env.vlanReady,
        },
    };

    var out: [256]u8 = undefined;
    try t.expectEqual(@as(usize, 37), service.handle(&.{ 0x30, 0 }, &out).len);
    try t.expectEqualSlices(u8, &.{ 0, 0, 0, 3 }, out[0..4]); // flags=3 (write+observe)
    const snap_id: plan.Id = @splat(0x31);
    var snap_open: [35]u8 = @splat(0);
    snap_open[0] = 0x31;
    snap_open[2..18].* = snap_id;
    try t.expectEqual(@as(usize, 38), service.handle(&snap_open, &out).len);
    try t.expectEqualSlices(u8, &.{ 0, 0 }, out[0..2]);
    var snap_close: [18]u8 = .{ 0x33, 0 } ++ snap_id;
    try t.expectEqual(@as(usize, 2), service.handle(&snap_close, &out).len);
    try t.expectEqualSlices(u8, &.{ 0, 0 }, out[0..2]);

    const Cbor = struct {
        buf: [4096]u8 = undefined,
        pos: usize = 0,
        fn put(self: *@This(), raw: []const u8) void {
            @memcpy(self.buf[self.pos..][0..raw.len], raw);
            self.pos += raw.len;
        }
        fn head(self: *@This(), major: u8, n: usize) void {
            if (n < 24) {
                self.put(&.{major | @as(u8, @intCast(n))});
            } else {
                self.put(&.{ major | 24, @intCast(n) });
            }
        }
        fn text(self: *@This(), s: []const u8) void {
            self.head(0x60, s.len);
            self.put(s);
        }
        fn id(self: *@This(), v: plan.Id) void {
            self.put(&.{0x50});
            self.put(&v);
        }
        fn fieldText(self: *@This(), k: []const u8, v: []const u8) void {
            self.head(0x80, 3);
            self.text(k);
            self.head(0, 0);
            self.text(v);
        }
        fn fieldRef(self: *@This(), k: []const u8, v: plan.Id) void {
            self.head(0x80, 3);
            self.text(k);
            self.head(0, 3);
            self.id(v);
        }
        fn fieldBool(self: *@This(), k: []const u8, v: bool) void {
            self.head(0x80, 3);
            self.text(k);
            self.head(0, 10);
            self.put(&.{if (v) 0xf5 else 0xf4});
        }
    };

    const uplink_id = plan.locatorId(.topology, "port", .virtual, "uplink");
    const lan1_id = plan.locatorId(.topology, "port", .virtual, "lan1");
    const radio0_id = plan.locatorId(.wireless, "wifi-device", .named, "radio0");
    const wlan_set_id = plan.locatorId(.topology, "wlan-set", .virtual, "wlan");
    const u_id = plan.locatorId(.network, "device", .named, "fttr_u_x4u5nkql");
    const b_id = plan.locatorId(.network, "device", .named, "fttr_b_cs63tb33");
    const i_id = plan.locatorId(.network, "interface", .named, "fttr_i_cs63tb33");
    const w_id = plan.locatorId(.wireless, "wifi-iface", .named, "fttr_w_cs63tb33");
    const old_net_id = plan.locatorId(.network, "device", .named, "fttr_old");
    const old_wlan_id = plan.locatorId(.wireless, "wifi-iface", .named, "default_radio0");
    const obs_wlan_id = locate.observedId(.wireless, snap_id, 1);

    const RawEntry = struct {
        id: plan.Id,
        bytes: [512]u8 = undefined,
        len: usize = 0,
        fn less(_: void, a: @This(), b: @This()) bool {
            return std.mem.order(u8, &a.id, &b.id) == .lt;
        }
    };
    var entries: [7]RawEntry = undefined;
    {
        var c: Cbor = .{};
        c.head(0x80, 7);
        c.id(u_id);
        c.head(0, 1);
        c.text("device");
        c.head(0, 0);
        c.text("fttr_u_x4u5nkql");
        c.head(0, 1);
        c.head(0x80, 4);
        c.fieldRef("ifname", uplink_id);
        c.fieldText("name", "fttr_u_x4u5nkql");
        c.fieldText("type", "8021q");
        c.head(0x80, 3);
        c.text("vid");
        c.head(0, 9);
        c.head(0, 123);
        entries[0] = .{ .id = u_id, .len = c.pos };
        @memcpy(entries[0].bytes[0..c.pos], c.buf[0..c.pos]);
    }
    {
        var c: Cbor = .{};
        c.head(0x80, 7);
        c.id(b_id);
        c.head(0, 1);
        c.text("device");
        c.head(0, 0);
        c.text("fttr_b_cs63tb33");
        c.head(0, 1);
        c.head(0x80, 3);
        c.fieldText("name", "fttr_b_cs63tb33");
        c.head(0x80, 3);
        c.text("ports");
        c.head(0, 4);
        c.head(0x80, 2);
        c.id(u_id);
        c.id(lan1_id);
        c.fieldText("type", "bridge");
        entries[1] = .{ .id = b_id, .len = c.pos };
        @memcpy(entries[1].bytes[0..c.pos], c.buf[0..c.pos]);
    }
    {
        var c: Cbor = .{};
        c.head(0x80, 7);
        c.id(i_id);
        c.head(0, 1);
        c.text("interface");
        c.head(0, 0);
        c.text("fttr_i_cs63tb33");
        c.head(0, 1);
        c.head(0x80, 2);
        c.fieldRef("device", b_id);
        c.fieldText("proto", "none");
        entries[2] = .{ .id = i_id, .len = c.pos };
        @memcpy(entries[2].bytes[0..c.pos], c.buf[0..c.pos]);
    }
    {
        var c: Cbor = .{};
        c.head(0x80, 7);
        c.id(w_id);
        c.head(0, 2);
        c.text("wifi-iface");
        c.head(0, 0);
        c.text("fttr_w_cs63tb33");
        c.head(0, 1);
        c.head(0x80, 8);
        c.fieldRef("device", radio0_id);
        c.fieldBool("disabled", false);
        c.fieldText("encryption", "psk2");
        c.fieldBool("hidden", false);
        c.head(0x80, 3);
        c.text("key");
        c.head(0, 6);
        c.text("unit-test-key");
        c.fieldText("mode", "ap");
        c.fieldRef("network", i_id);
        c.fieldText("ssid", "Lab24");
        entries[3] = .{ .id = w_id, .len = c.pos };
        @memcpy(entries[3].bytes[0..c.pos], c.buf[0..c.pos]);
    }
    {
        var c: Cbor = .{};
        c.head(0x80, 7);
        c.id(old_net_id);
        c.head(0, 1);
        c.text("device");
        c.head(0, 0);
        c.text("fttr_old");
        c.head(0, 2);
        c.head(0x80, 0);
        entries[4] = .{ .id = old_net_id, .len = c.pos };
        @memcpy(entries[4].bytes[0..c.pos], c.buf[0..c.pos]);
    }
    {
        var c: Cbor = .{};
        c.head(0x80, 7);
        c.id(old_wlan_id);
        c.head(0, 2);
        c.text("wifi-iface");
        c.head(0, 0);
        c.text("default_radio0");
        c.head(0, 2);
        c.head(0x80, 0);
        entries[5] = .{ .id = old_wlan_id, .len = c.pos };
        @memcpy(entries[5].bytes[0..c.pos], c.buf[0..c.pos]);
    }
    {
        var c: Cbor = .{};
        c.head(0x80, 7);
        c.id(obs_wlan_id);
        c.head(0, 2);
        c.text("wifi-iface");
        c.head(0, 3);
        c.put(&.{0xf6});
        c.head(0, 2);
        c.head(0x80, 0);
        entries[6] = .{ .id = obs_wlan_id, .len = c.pos };
        @memcpy(entries[6].bytes[0..c.pos], c.buf[0..c.pos]);
    }
    std.sort.heap(RawEntry, &entries, {}, RawEntry.less);

    const CheckItem = struct {
        stage: u8,
        id: plan.Id,
        check: plan.Check,
        fn less(_: void, a: @This(), b: @This()) bool {
            if (a.stage != b.stage) return a.stage < b.stage;
            const o = std.mem.order(u8, &a.id, &b.id);
            if (o != .eq) return o == .lt;
            return @backingInt(a.check) < @backingInt(b.check);
        }
    };
    var checks = [_]CheckItem{
        .{ .stage = 1, .id = uplink_id, .check = .management_ready },
        .{ .stage = 1, .id = u_id, .check = .config_match },
        .{ .stage = 1, .id = u_id, .check = .vlan_ready },
        .{ .stage = 1, .id = b_id, .check = .config_match },
        .{ .stage = 1, .id = b_id, .check = .bridge_interface_ready },
        .{ .stage = 1, .id = i_id, .check = .config_match },
        .{ .stage = 1, .id = i_id, .check = .bridge_interface_ready },
        .{ .stage = 2, .id = uplink_id, .check = .management_ready },
        .{ .stage = 2, .id = u_id, .check = .config_match },
        .{ .stage = 2, .id = u_id, .check = .vlan_ready },
        .{ .stage = 2, .id = b_id, .check = .config_match },
        .{ .stage = 2, .id = b_id, .check = .bridge_interface_ready },
        .{ .stage = 2, .id = i_id, .check = .config_match },
        .{ .stage = 2, .id = i_id, .check = .bridge_interface_ready },
        .{ .stage = 2, .id = lan1_id, .check = .port_binding },
        .{ .stage = 2, .id = w_id, .check = .config_match },
        .{ .stage = 2, .id = w_id, .check = .wlan_state },
        .{ .stage = 2, .id = wlan_set_id, .check = .wlan_set_match },
        .{ .stage = 2, .id = old_net_id, .check = .absent },
        .{ .stage = 2, .id = old_wlan_id, .check = .absent },
        .{ .stage = 2, .id = obs_wlan_id, .check = .absent },
    };
    std.sort.heap(CheckItem, &checks, {}, CheckItem.less);

    var doc_writer: Cbor = .{};
    doc_writer.head(0x80, 4);
    doc_writer.head(0, 0); // schema
    doc_writer.head(0, 1); // nonempty
    doc_writer.head(0x80, entries.len);
    for (entries) |entry| doc_writer.put(entry.bytes[0..entry.len]);
    doc_writer.head(0x80, checks.len);
    for (checks) |chk| {
        doc_writer.head(0x80, 3);
        doc_writer.head(0, chk.stage);
        doc_writer.id(chk.id);
        doc_writer.head(0, @backingInt(chk.check));
    }
    const plan_bytes = doc_writer.buf[0..doc_writer.pos];
    const plan_len = plan_bytes.len;

    const tx_id: plan.Id = @splat(0x41);
    var begin: [102]u8 = @splat(0);
    begin[0] = 0x34;
    begin[2..18].* = tx_id;
    begin[18..34].* = snap_id;
    std.mem.writeInt(u32, begin[66..70], @intCast(plan_len), .big);
    std.crypto.hash.sha2.Sha256.hash(plan_bytes, begin[70..102], .{});
    try t.expectEqual(@as(usize, 11), service.handle(&begin, &out).len);
    try t.expectEqual(@as(u8, 1), out[2]); // receiving

    var off: usize = 0;
    while (off < plan_len) {
        const page: usize = plan.put_page;
        const chunk: usize = @min(page, plan_len - off);
        var put_req: [22 + plan.put_page]u8 = undefined;
        put_req[0] = 0x35;
        put_req[1] = 0;
        put_req[2..18].* = tx_id;
        std.mem.writeInt(u32, put_req[18..22], @intCast(off), .big);
        @memcpy(put_req[22..][0..chunk], plan_bytes[off..][0..chunk]);
        const end: usize = 22 + chunk;
        try t.expectEqual(@as(usize, 11), service.handle(put_req[0..end], &out).len);
        off += chunk;
    }

    var req18: [18]u8 = .{ 0x36, 0 } ++ tx_id;
    _ = service.handle(&req18, &out);
    service.tick();
    req18[0] = 0x38;
    _ = service.handle(&req18, &out);
    try t.expectEqual(@as(u8, 3), out[2]); // prepared

    var adv: [35]u8 = .{ 0x37, 0 } ++ tx_id ++ .{1} ++ @as(plan.Id, @splat(0));
    _ = service.handle(&adv, &out);
    service.tick();
    _ = service.handle(&req18, &out);
    try t.expectEqual(@as(u8, 5), out[2]); // network_observe

    const ev1: plan.Id = @splat(0x51);
    snap_open[2..18].* = ev1;
    snap_open[18] = 1;
    snap_open[19..35].* = tx_id;
    _ = service.handle(&snap_open, &out);
    try t.expectEqualSlices(u8, &.{ 0, 0 }, out[0..2]);
    snap_close[2..18].* = ev1;
    _ = service.handle(&snap_close, &out);

    adv[18] = 2;
    adv[19..35].* = ev1;
    _ = service.handle(&adv, &out);
    try t.expectEqualSlices(u8, &.{ 0, 0 }, out[0..2]);
    service.tick();
    _ = service.handle(&req18, &out);
    try t.expectEqual(@as(u8, 7), out[2]); // final_observe

    const ev2: plan.Id = @splat(0x52);
    snap_open[2..18].* = ev2;
    _ = service.handle(&snap_open, &out);
    try t.expectEqualSlices(u8, &.{ 0, 0 }, out[0..2]);

    var confirm: [34]u8 = .{ 0x39, 0 } ++ tx_id ++ ev2;
    _ = service.handle(&confirm, &out);
    try t.expectEqualSlices(u8, &.{ 0, 0, 8, 0, 1 }, out[0..5]); // OK, CONFIRMED, NONE, COMMITTED
    var scratch: [4096]u8 = undefined;
    try t.expectEqual(@as(usize, 4), Env.reload_count);
    const final_net = (try files.snapshotNamed(service.confdir, "network", &scratch)).data;
    try t.expect(std.mem.indexOf(u8, final_net, "fttr_old") == null);
    try t.expect(std.mem.indexOf(u8, final_net, "fttr_b_cs63tb33") != null);
    const final_wlan = (try files.snapshotNamed(service.confdir, "wireless", &scratch)).data;
    try t.expect(std.mem.indexOf(u8, final_wlan, "default_radio0") == null);
    try t.expect(std.mem.indexOf(u8, final_wlan, "AnonLeftover") == null);
    try t.expect(std.mem.indexOf(u8, final_wlan, "fttr_w_cs63tb33") != null);
    var final_lib = try Env.lib();
    defer final_lib.close();
    var final_ctx = try @import("uci.zig").Context.init(&final_lib);
    defer final_ctx.deinit();
    try final_ctx.importMemory("wireless", final_wlan);
    try t.expectEqualStrings("0", (try final_ctx.scalar("wireless", "radio0", "disabled")).?);
}

pub const Executor = struct {
    service: *inventory.Service,
    runtime: Runtime,
    network: network.Policy,
    radios: []const wireless.Radio,
    retire_wlan: wireless.Retirement,
    profile: ?topology.Profile = null,
    stamps: ?inventory.Fingerprints = null,
    document: ?plan.Plan = null,
    lengths: [4]?usize = @splat(null),
    candidates: [4][files.max_config]u8 = undefined,

    const Slot = enum(usize) { network, ports, wlan, cleanup };

    /// A production runtime guard can use this at each phase to prove that
    /// the live management bridge still agrees with the pinned UCI network.
    fn requireManagement(self: *Executor, profile: topology.Profile, stamps: inventory.Fingerprints, deadline: i64) !void {
        try self.verifyFiles(stamps);
        var lib = try self.service.openUci();
        defer lib.close();
        var bytes: [files.max_config]u8 = undefined;
        defer std.crypto.secureZero(u8, &bytes);
        const source = try self.service.readCandidateSource(.network, stamps[@backingInt(inventory.WritablePackage.network)], &bytes);
        var ctx = try uci.Context.init(&lib);
        defer ctx.deinit();
        try ctx.importMemory("network", source);
        try profile.requireManagement(&ctx, deadline);
        try self.verifyFiles(stamps);
        if (try inventory.Service.monotonic() >= deadline) return error.TimedOut;
    }

    pub fn backend(self: *Executor) inventory.Transaction.Backend {
        return .{ .context = self, .prepare = prepare, .apply = apply, .observe = observe, .verify = verify, .release = release };
    }

    fn get(raw: *anyopaque) *Executor {
        return @ptrCast(@alignCast(raw));
    }

    fn guard(self: *Executor, step: Step, document: plan.Plan, deadline: i64) !void {
        if (try inventory.Service.monotonic() >= deadline) return error.TimedOut;
        try self.runtime.guard(self.runtime.context, step, document, deadline);
        if (self.runtime.guard == ProductionRuntime.guardStep) {
            try self.verifyFiles(self.stamps orelse return error.BadState);
        } else if (self.profile) |profile| if (self.stamps) |stamps| {
            try self.requireManagement(profile, stamps, deadline);
        };
        if (try inventory.Service.monotonic() >= deadline) return error.TimedOut;
    }

    fn verifyFiles(self: *Executor, stamps: inventory.Fingerprints) !void {
        self.service.verify(stamps, 0) catch |err| switch (err) {
            error.PendingDelta => return err,
            else => return error.ConfigConflict,
        };
    }

    fn prepare(raw: *anyopaque, baseline: inventory.Baseline, document: plan.Plan, deadline: i64) tx.Reason {
        const self = get(raw);
        self.prepareCandidates(baseline, document, deadline) catch |err| return classify(err);
        return .none;
    }

    fn prepareCandidates(self: *Executor, baseline: inventory.Baseline, document: plan.Plan, deadline: i64) !void {
        if (self.document != null) return error.BadState;
        for (baseline.fingerprints) |stamp| if (stamp == .unreadable) return error.ConfigConflict;
        try self.verifyFiles(baseline.fingerprints);
        self.stamps = baseline.fingerprints;
        errdefer self.stamps = null;
        try self.guard(.prepare, document, deadline);
        var lib = try self.service.openUci();
        defer lib.close();
        var original: [files.max_config]u8 = undefined;
        defer std.crypto.secureZero(u8, &original);
        const before = try self.service.readCandidateSource(.network, baseline.fingerprints[@backingInt(inventory.WritablePackage.network)], &original);
        var retiring: references.Index = .{};
        try collectRetirements(&lib, baseline.id, document, before, &retiring);
        const net = try network.render(&lib, baseline.id, document, before, self.network, &self.candidates[@backingInt(Slot.network)], &self.candidates[@backingInt(Slot.ports)], &self.candidates[@backingInt(Slot.cleanup)]);
        var final_network = try uci.Context.init(&lib);
        defer final_network.deinit();
        // Bind new WLAN only to network objects surviving final cleanup.
        try final_network.importMemory("network", net.cleanup orelse net.switch_ports orelse net.prepare orelse before);
        try retiring.guardRetained(&final_network, .network, "network");
        const wlan_before = try self.service.readCandidateSource(.wireless, baseline.fingerprints[@backingInt(inventory.WritablePackage.wireless)], &original);
        const wlan = try wireless.render(&lib, &final_network, baseline.id, document, wlan_before, self.radios, self.retire_wlan, &self.candidates[@backingInt(Slot.wlan)]);
        if (retiring.count != 0) {
            try guardPackage(&lib, &retiring, .wireless, "wireless", wlan orelse wlan_before);
            for ([_]plan.Package{ .dhcp, .firewall }) |package| {
                const i = @backingInt(package) - 1;
                const name = inventory.package_names[i];
                const bytes = (try self.service.readSource(name, baseline.fingerprints[i], &original)) orelse continue;
                try guardPackage(&lib, &retiring, package, name, bytes);
            }
        }
        try self.verifyFiles(baseline.fingerprints);
        if (try inventory.Service.monotonic() >= deadline) return error.TimedOut;
        self.lengths = .{ length(net.prepare), length(net.switch_ports), length(wlan), length(net.cleanup) };
        self.document = document;
        self.stamps = baseline.fingerprints;
    }

    fn collectRetirements(lib: *@import("uci_library.zig").Library, base: plan.Id, document: plan.Plan, network_before: []u8, retiring: *references.Index) !void {
        var entries = document;
        while (try entries.nextEntry()) |entry| {
            if (entry.package == .network and entry.action == .remove) break;
        } else return;
        var before = try uci.Context.init(lib);
        defer before.deinit();
        try before.importMemory("network", network_before);
        var sections: [locate.max_objects]locate.Section = undefined;
        try retiring.addSections(&before, .network, "network", base, try locate.collect(&before, "network", &sections));
        try retiring.keepRemovals(document);
    }

    fn guardPackage(lib: *@import("uci_library.zig").Library, retiring: *const references.Index, package: plan.Package, name: [:0]const u8, bytes: []u8) !void {
        if (bytes.len == 0) return;
        var ctx = try uci.Context.init(lib);
        defer ctx.deinit();
        try ctx.importMemory(name, bytes);
        try retiring.guardRetained(&ctx, package, name);
    }

    fn length(bytes: ?[]u8) ?usize {
        return if (bytes) |b| b.len else null;
    }

    fn apply(raw: *anyopaque, stage: tx.Stage, deadline: i64) tx.Result {
        const self = get(raw);
        const slots: []const Slot = switch (stage) {
            .network => &.{.network},
            .final => &.{ .ports, .wlan, .cleanup },
        };
        var result: tx.Result = .{};
        for (slots) |slot| {
            const next = self.applySlot(slot, deadline);
            if (@backingInt(next.effect) > @backingInt(result.effect)) result.effect = next.effect;
            if (next.reason != .none or next.effect == .uncertain) {
                result.reason = next.reason;
                break;
            }
        }
        return result;
    }

    fn applySlot(self: *Executor, slot: Slot, deadline: i64) tx.Result {
        const document = self.document orelse return .{ .reason = .invalid_plan };
        const stamps = if (self.stamps) |*value| value else return .{ .reason = .invalid_plan };
        const i = @backingInt(slot);
        const candidate = if (self.lengths[i]) |len| self.candidates[i][0..len] else null;
        const step: Step = switch (slot) {
            .network => .network,
            .ports => .ports,
            .wlan => .wlan,
            .cleanup => .cleanup,
        };
        self.verifyFiles(stamps.*) catch |err| return .{ .reason = classify(err) };
        if (candidate != null) self.guard(step, document, deadline) catch |err| return .{ .reason = classify(err) };
        const result = self.service.install(stamps, if (slot == .wlan) .wireless else .network, candidate, deadline);
        if (result.reason != .none or result.effect != .committed) return result;
        self.runtime.reload(deadline) catch return .{ .effect = .committed, .reason = .reload_failed };
        self.verifyFiles(stamps.*) catch |err| return .{ .effect = .committed, .reason = classify(err) };
        return result;
    }

    fn classify(err: anyerror) tx.Reason {
        return switch (err) {
            error.TimedOut => .timeout,
            error.ConfigConflict, error.PendingDelta, error.Conflict => .config_conflict,
            error.Protected, error.UnsupportedPort, error.InvalidRadio, error.UnsupportedEncryption, error.Topology, error.InvalidBinding => .capability_or_topology,
            error.TooLarge => .limit,
            else => .invalid_plan,
        };
    }

    fn observe(raw: *anyopaque, stage: tx.Stage, storage: []tx.Observation, deadline: i64) ![]const tx.Observation {
        const self = get(raw);
        const stamps = self.stamps orelse return error.BadState;
        const document = self.document orelse return error.BadState;
        try self.verifyFiles(stamps);
        try self.guard(.observe, document, deadline);
        const evidence = try self.runtime.collect(self.runtime.context, stage, document, storage, deadline);
        for (evidence) |item| {
            if (item.check == .vlan_ready and item.outcome == .match and
                !try runtime.plannedVlanReady(document, item.id, self.network.ports, self.runtime.vlanReady))
                return error.Conflict;
        }
        try self.verifyFiles(stamps);
        if (try inventory.Service.monotonic() >= deadline) return error.TimedOut;
        return evidence;
    }

    fn verify(raw: *anyopaque, stage: tx.Stage, deadline: i64) !void {
        var storage: [tx.max_checks]tx.Observation = undefined;
        const evidence = try observe(raw, stage, &storage, deadline);
        if (evidence.len > storage.len) return error.BadState;
        try tx.validateObservations(stage, get(raw).document orelse return error.BadState, evidence);
        for (evidence) |item| if (item.outcome != .match) return error.Conflict;
    }

    fn release(raw: *anyopaque) void {
        const self = get(raw);
        for (&self.candidates) |*candidate| std.crypto.secureZero(u8, candidate);
        self.lengths = @splat(null);
        self.document = null;
        self.stamps = null;
    }
};
