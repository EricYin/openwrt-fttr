// SPDX-License-Identifier: Apache-2.0
// Fixed local netifd operations and independent Linux runtime evidence.
const std = @import("std");
const plan = @import("management_plan.zig");
const network = @import("management_network.zig");

const builtin = @import("builtin");
const linux = std.os.linux;
const Arg = [*:0]const u8;
const Poll = extern struct { fd: c_int, events: c_short, revents: c_short };
extern "c" fn fork() c_int;
extern "c" fn pipe2(*[2]c_int, c_int) c_int;
extern "c" fn poll(*Poll, usize, c_int) c_int;
extern "c" fn open(Arg, c_int, ...) c_int;
extern "c" fn close(c_int) c_int;
extern "c" fn fcntl(c_int, c_int, ...) c_int;
extern "c" fn dup2(c_int, c_int) c_int;
extern "c" fn read(c_int, [*]u8, usize) isize;
extern "c" fn readlink(Arg, [*]u8, usize) isize;
extern "c" fn kill(c_int, c_int) c_int;
extern "c" fn waitpid(c_int, *c_int, c_int) c_int;
extern "c" fn execv(Arg, [*:null]const ?Arg) c_int;
extern "c" fn _exit(c_int) noreturn;
extern "c" fn __errno_location() *c_int;
extern "c" fn if_nametoindex(Arg) c_uint;

pub const max_status = 64 * 1024;
const ubus = "/bin/ubus";
const cloexec = 0x80000;
const nonblock = 0x800;
const nofollow = if (builtin.cpu.arch == .arm or builtin.cpu.arch == .armeb) 0x8000 else 0x20000;
const f_setfl = 4;
const sigkill = 9;
const wnohang = 1;
const eintr = 4;
const eagain = 11;
const enoent = 2;
const enotdir = 20;
const pollin = 1;
const poll_slice_ms = 20;
const netifd_call_ms = 4_000;

const Call = enum {
    reload,
    network,
    wireless,

    fn argv(self: Call) [*:null]const ?Arg {
        return switch (self) {
            .reload => &.{ ubus, "-t", "3", "call", "network", "reload", "{}", null },
            .network => &.{ ubus, "-t", "3", "call", "network.interface", "dump", "{}", null },
            .wireless => &.{ ubus, "-t", "3", "call", "network.wireless", "status", "{}", null },
        };
    }
};

pub fn reload(deadline_s: i64) !void {
    var response: [512]u8 = undefined;
    _ = try run(.reload, deadline_s, &response);
}

pub fn wireless(arena: std.mem.Allocator, deadline_s: i64, scratch: []u8) !WirelessStatus {
    defer std.crypto.secureZero(u8, scratch);
    return WirelessStatus.decode(arena, try run(.wireless, deadline_s, scratch));
}

pub fn interfaces(arena: std.mem.Allocator, deadline_s: i64, scratch: []u8) !InterfaceStatus {
    defer std.crypto.secureZero(u8, scratch);
    return InterfaceStatus.decode(arena, try run(.network, deadline_s, scratch));
}

pub const Band = enum {
    ghz2,
    ghz5,

    pub fn parse(value: []const u8) ?Band {
        if (std.mem.eql(u8, value, "2g")) return .ghz2;
        if (std.mem.eql(u8, value, "5g")) return .ghz5;
        return null;
    }

    fn contains(self: Band, mhz: u16) bool {
        return switch (self) {
            .ghz2 => mhz >= 2400 and mhz < 2500,
            .ghz5 => mhz >= 5000 and mhz < 5925,
        };
    }
};

pub const Hostapd = enum { unavailable, standard, sae };

pub fn hostapdModes(support: Hostapd) []const []const u8 {
    return switch (support) {
        .unavailable => &.{},
        .standard => &.{ "none", "psk2" },
        .sae => &.{ "none", "psk2", "sae", "sae-mixed" },
    };
}

pub fn hostapdSupport(deadline_s: i64) Hostapd {
    const command = "/usr/sbin/hostapd";
    var scratch: [1024]u8 = undefined;
    if (runChild(command, &.{ command, "-vsae", null }, deadline_s, &scratch)) |_| return .sae else |_| {}
    // OpenWrt's bare -v always exits 1. A successful build-feature probe
    // confirms that the board's AP implementation is present and runnable.
    _ = runChild(command, &.{ command, "-v11r", null }, deadline_s, &scratch) catch return .unavailable;
    return .standard;
}

pub fn supportsAp(section: []const u8, band: Band, deadline_s: i64) !bool {
    const iwinfo = "/usr/bin/iwinfo";
    const iw = "/usr/sbin/iw";
    if (section.len == 0 or section.len > 63) return false;
    for (section) |c| if (!std.ascii.isAlphanumeric(c) and c != '_') return false;
    var name: [64:0]u8 = @splat(0);
    @memcpy(name[0..section.len], section);
    var answer: [64]u8 = undefined;
    const response = try runChild(iwinfo, &.{ iwinfo, "nl80211", "phyname", &name, null }, deadline_s, &answer);
    const phy = std.mem.trim(u8, response, " \r\n\t");
    if (phy.len < 4 or phy.len > 15 or !std.mem.startsWith(u8, phy, "phy")) return false;
    for (phy[3..]) |c| if (!std.ascii.isDigit(c)) return false;
    var phy_name: [15:0]u8 = @splat(0);
    @memcpy(phy_name[0..phy.len], phy);
    var scratch: [max_status]u8 = undefined;
    return phySupportsAp(try runChild(iw, &.{ iw, "phy", &phy_name, "info", null }, deadline_s, &scratch), band);
}

fn parseFreqMhz(token: []const u8) ?u16 {
    if (std.mem.indexOfScalar(u8, token, '.')) |dot| {
        const frac = token[dot + 1 ..];
        if (frac.len == 0) return null;
        for (frac) |c| if (!std.ascii.isDigit(c)) return null;
        return std.fmt.parseUnsigned(u16, token[0..dot], 10) catch null;
    }
    return std.fmt.parseUnsigned(u16, token, 10) catch null;
}

fn phySupportsAp(info: []const u8, band: Band) bool {
    var ap = false;
    var enabled_channel = false;
    var lines = std.mem.splitScalar(u8, info, '\n');
    while (lines.next()) |line| {
        const row = std.mem.trim(u8, line, " \r\t");
        if (std.mem.eql(u8, row, "* AP")) ap = true;
        if (std.mem.indexOf(u8, row, "(disabled)") != null) continue;
        var tokens = std.mem.tokenizeAny(u8, row, " \t");
        if (!std.mem.eql(u8, tokens.next() orelse continue, "*")) continue;
        const mhz = parseFreqMhz(tokens.next() orelse continue) orelse continue;
        if (std.mem.eql(u8, tokens.next() orelse continue, "MHz") and band.contains(mhz)) enabled_channel = true;
    }
    return ap and enabled_channel;
}

test "radio capability requires AP support and a usable channel in the configured band" {
    const info = "Supported interface modes:\n\t* AP\n\t* AP/VLAN\n\t* 2412 MHz [1]\n\t* 5180.0 MHz [36] (20.0 dBm)\n\t* 5260 MHz [52] (disabled)\n\t* 2437.0 MHz [6] (20.0 dBm)\n";
    try std.testing.expect(phySupportsAp(info, .ghz2));
    try std.testing.expect(phySupportsAp(info, .ghz5));
    try std.testing.expect(!phySupportsAp("\t* AP\n\t* 2412.0 MHz [1]\n\t* 5845.0 MHz [169] (disabled)\n", .ghz5));
    try std.testing.expect(!phySupportsAp("\t* AP/VLAN\n\t* 2412 MHz [1]\n", .ghz2));
}

fn decodeStatus(comptime T: type, arena: std.mem.Allocator, reply: []const u8) !T {
    if (reply.len > max_status) return error.TooLarge;
    return std.json.parseFromSliceLeaky(T, arena, reply, .{ .allocate = .alloc_always, .max_value_len = 4096, .ignore_unknown_fields = true });
}

pub const InterfaceStatus = struct {
    const Address = struct { address: []const u8, mask: u8 };
    const Interface = struct {
        interface: []const u8,
        up: bool,
        pending: bool,
        proto: []const u8,
        device: ?[]const u8 = null,
        l3_device: ?[]const u8 = null,
        @"ipv4-address": []const Address = &.{},
        @"ipv6-address": []const Address = &.{},
    };

    interface: []const Interface,

    fn decode(arena: std.mem.Allocator, body: []const u8) !InterfaceStatus {
        return decodeStatus(InterfaceStatus, arena, body);
    }

    pub fn lookup(self: InterfaceStatus, name: []const u8) !?Interface {
        var result: ?Interface = null;
        for (self.interface) |item| {
            if (!std.mem.eql(u8, item.interface, name)) continue;
            if (result != null) return error.MalformedRuntime;
            result = item;
        }
        return result;
    }

    pub fn isPending(self: InterfaceStatus, name: []const u8) !bool {
        return if (try self.lookup(name)) |item| item.pending else false;
    }

    /// netifd must agree with the kernel bridge; `up` alone is insufficient.
    pub fn bridgeReady(self: InterfaceStatus, logical: []const u8, bridge: []const u8, members: []const []const u8, links: Links) !bool {
        const item = (try self.lookup(logical)) orelse return false;
        if (!item.up or item.pending or !std.mem.eql(u8, item.proto, "none") or
            !std.mem.eql(u8, item.device orelse return false, bridge) or
            !std.mem.eql(u8, item.l3_device orelse return false, bridge) or !try links.exists(bridge)) return false;
        for (members) |member| if (!try links.member(bridge, member)) return false;
        return true;
    }

    /// The profile supplies the pre-existing management logical interface and
    /// its actual device. This evidence deliberately does not use O5 or VID.
    pub fn managementReady(self: InterfaceStatus, logical: []const u8, device: []const u8, required_member: ?[]const u8, links: Links) !bool {
        const item = (try self.lookup(logical)) orelse return false;
        if (!item.up or item.pending or
            !std.mem.eql(u8, item.l3_device orelse return false, device) or !try links.exists(device)) return false;
        if (required_member) |member| return links.member(device, member);
        return true;
    }

    /// A known board management interface must be backed by a configured
    /// device and have an actual management address. Return no addresses.
    pub fn managementDevice(self: InterfaceStatus, logical: []const u8) !?[]const u8 {
        const item = (try self.lookup(logical)) orelse return null;
        if (!item.up or item.pending) return null;
        if (!std.mem.eql(u8, item.proto, "static") and !std.mem.eql(u8, item.proto, "dhcp")) return null;
        const device = item.device orelse return null;
        if (!validIfname(device) or !std.mem.eql(u8, item.l3_device orelse return null, device)) return null;
        for (item.@"ipv4-address") |address| {
            const ip = std.Io.net.Ip4Address.parse(address.address, 0) catch continue;
            if (address.mask <= 32 and ip.bytes[0] != 0 and ip.bytes[0] != 127 and ip.bytes[0] < 224 and
                !(ip.bytes[0] == 169 and ip.bytes[1] == 254)) return device;
        }
        for (item.@"ipv6-address") |address| {
            const ip = std.Io.net.Ip6Address.parse(address.address, 0) catch continue;
            if (address.mask <= 128 and (ip.bytes[0] & 0xe0 == 0x20 or ip.bytes[0] & 0xfe == 0xfc)) return device;
        }
        return null;
    }
};

pub const Links = struct {
    exists: *const fn ([]const u8) anyerror!bool = linkExists,
    member: *const fn ([]const u8, []const u8) anyerror!bool = bridgeMember,
    wireless: *const fn (*WirelessLinks) anyerror!void = enumerateWirelessLinks,
};

/// The upper bound matches the V0 maximum object count. Exceeding it makes
/// the observation unavailable rather than silently truncating a WLAN set.
pub const WirelessLinks = struct {
    names: [512][16]u8 = undefined,
    len: usize = 0,

    pub fn add(self: *WirelessLinks, ifname: []const u8) !void {
        if (!validIfname(ifname)) return error.InvalidLink;
        if (self.len == self.names.len) return error.TooLarge;
        if (self.contains(ifname)) return error.MalformedRuntime;
        self.names[self.len] = @splat(0);
        @memcpy(self.names[self.len][0..ifname.len], ifname);
        self.len += 1;
    }

    fn contains(self: *const WirelessLinks, ifname: []const u8) bool {
        for (self.names[0..self.len]) |*name| if (std.mem.eql(u8, std.mem.sliceTo(name, 0), ifname)) return true;
        return false;
    }
};

fn enumerateWirelessLinks(links: *WirelessLinks) !void {
    return enumerateWirelessLinksIn("/sys/class/net", links);
}

fn enumerateWirelessLinksIn(base: [*:0]const u8, links: *WirelessLinks) !void {
    const dir = std.c.opendir(base) orelse return error.RuntimeUnavailable;
    defer _ = std.c.closedir(dir);
    const prefix = std.mem.span(base);
    while (true) {
        __errno_location().* = 0;
        const entry = std.c.readdir(dir) orelse {
            if (__errno_location().* != 0) return error.RuntimeUnavailable;
            return;
        };
        const name = std.mem.sliceTo(&entry.name, 0);
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or !validIfname(name)) continue;
        var path: [std.fs.max_path_bytes]u8 = undefined;
        const fd = open(try pathZ(&path, "{s}/{s}/phy80211", .{ prefix, name }), cloexec);
        if (fd < 0) {
            const err = __errno_location().*;
            if (err != enoent and err != enotdir) return error.RuntimeUnavailable;
        } else {
            _ = close(fd);
            try links.add(name);
        }
    }
}

pub const WirelessStatus = struct {
    const Bss = struct {
        const Config = struct { mode: ?[]const u8 = null, ssid: ?[]const u8 = null };
        section: []const u8,
        ifname: ?[]const u8 = null,
        config: Config = .{},
    };
    pub const Radio = struct {
        up: bool,
        pending: bool,
        interfaces: []const Bss,
    };
    pub const Target = struct {
        section: []const u8,
        radio: []const u8,
        ssid: []const u8,
        bridge: ?[]const u8,
        enabled: bool,
    };

    radios: std.json.ArrayHashMap(Radio),

    fn decode(arena: std.mem.Allocator, body: []const u8) !WirelessStatus {
        return .{ .radios = try decodeStatus(std.json.ArrayHashMap(Radio), arena, body) };
    }

    pub fn anyPending(self: WirelessStatus) bool {
        for (self.radios.map.values()) |radio| if (radio.pending) return true;
        return false;
    }

    pub fn matchesSingle(self: WirelessStatus, target: Target, links: Links) !enum { match, pending, mismatch } {
        const radio = self.radios.map.get(target.radio) orelse return .mismatch;
        if (radio.pending) return .pending;
        var matched = false;
        for (radio.interfaces) |bss| {
            if (!std.mem.eql(u8, bss.section, target.section)) continue;
            if (matched) return error.MalformedRuntime;
            matched = true;
            const live = if (bss.ifname) |ifname| try links.exists(ifname) else false;
            if (target.enabled) {
                if (!radio.up or !live or !std.mem.eql(u8, bss.config.mode orelse return .mismatch, "ap") or
                    !std.mem.eql(u8, bss.config.ssid orelse return .mismatch, target.ssid) or
                    !try links.member(target.bridge orelse return .mismatch, bss.ifname.?)) return .mismatch;
            } else if (live) return .mismatch;
        }
        if (target.enabled and !matched) return .mismatch;
        return .match;
    }

    pub fn sectionActive(self: WirelessStatus, section: []const u8, links: Links) !bool {
        for (self.radios.map.values()) |radio| {
            for (radio.interfaces) |bss| {
                if (!std.mem.eql(u8, bss.section, section)) continue;
                const ifname = bss.ifname orelse continue;
                if (try links.exists(ifname)) return true;
            }
        }
        return false;
    }

    /// Even when netifd reports everything down, failed/pending transitions or
    /// missing live interfaces are not readiness. Check disabled profiles and
    /// extra runtime BSSs as well as the enabled targets.
    pub fn matchesTarget(self: WirelessStatus, targets: []const Target, links: Links) !bool {
        var kernel: WirelessLinks = .{};
        var expected: WirelessLinks = .{};
        try links.wireless(&kernel);
        for (self.radios.map.values()) |radio| if (radio.pending) return false;
        for (targets) |target| {
            const radio = self.radios.map.get(target.radio) orelse return false;
            var matched = false;
            for (radio.interfaces) |bss| {
                if (!std.mem.eql(u8, bss.section, target.section)) continue;
                if (matched) return error.MalformedRuntime;
                matched = true;
                const live = if (bss.ifname) |ifname| try links.exists(ifname) else false;
                if (target.enabled) {
                    if (!radio.up or !live or !std.mem.eql(u8, bss.config.mode orelse return false, "ap") or
                        !std.mem.eql(u8, bss.config.ssid orelse return false, target.ssid) or
                        !try links.member(target.bridge orelse return false, bss.ifname.?)) return false;
                    try expected.add(bss.ifname.?);
                } else if (live) return false;
            }
            if (target.enabled and !matched) return false;
        }
        for (self.radios.map.keys(), self.radios.map.values()) |name, radio| {
            for (radio.interfaces) |bss| {
                const ifname = bss.ifname orelse continue;
                if (!try links.exists(ifname)) continue;
                for (targets) |target| {
                    if (target.enabled and std.mem.eql(u8, target.radio, name) and std.mem.eql(u8, target.section, bss.section)) break;
                } else return false;
            }
        }
        if (kernel.len != expected.len) return false;
        for (expected.names[0..expected.len]) |*name| if (!kernel.contains(std.mem.sliceTo(name, 0))) return false;
        return true;
    }
};

fn monotonicMs() !i64 {
    var clock: linux.timespec = undefined;
    if (linux.clock_gettime(.BOOTTIME, &clock) != 0) return error.Clock;
    return @as(i64, clock.sec) * 1000 + @divFloor(@as(i64, clock.nsec), 1_000_000);
}

fn run(call: Call, deadline_s: i64, out: []u8) ![]const u8 {
    return runChild(ubus, call.argv(), deadline_s, out);
}

fn runChild(executable: Arg, argv: [*:null]const ?Arg, deadline_s: i64, out: []u8) ![]const u8 {
    const start = try monotonicMs();
    const cutoff = @min(start + netifd_call_ms, deadline_s *| 1000);
    if (start >= cutoff) return error.TimedOut;
    var pipe: [2]c_int = undefined;
    if (pipe2(&pipe, cloexec) != 0) return error.ChildIo;
    defer _ = close(pipe[0]);
    var output_fd = pipe[1];
    defer if (output_fd >= 0) {
        _ = close(output_fd);
    };
    if (pipe[0] <= 2 or output_fd <= 2 or fcntl(pipe[0], f_setfl, @as(c_int, nonblock)) != 0) return error.ChildIo;
    const devnull = open("/dev/null", 2 | cloexec);
    if (devnull < 0) return error.ChildIo;
    defer _ = close(devnull);
    const child = fork();
    if (child < 0) return error.ChildIo;
    if (child == 0) {
        if (dup2(devnull, 0) < 0 or dup2(output_fd, 1) < 0 or dup2(devnull, 2) < 0) _exit(126);
        _ = execv(executable, argv);
        _exit(127);
    }
    _ = close(output_fd);
    output_fd = -1;
    var reaped = false;
    defer if (!reaped) {
        _ = kill(child, sigkill);
        // Do not leave an unreaped writer on timeout. Normally SIGKILL is
        // immediate; no further operation is started if the kernel has the
        // child stuck in an uninterruptible local syscall.
        var ignored: c_int = 0;
        while (waitpid(child, &ignored, 0) < 0 and __errno_location().* == eintr) {}
    };
    var pos: usize = 0;
    var eof = false;
    var status: c_int = 0;
    while (true) {
        const remaining = cutoff - try monotonicMs();
        if (remaining <= 0) return error.TimedOut;
        if (!eof) {
            var overflow: [1]u8 = undefined;
            const buf = if (pos == out.len) &overflow else out[pos..];
            const n = read(pipe[0], buf.ptr, buf.len);
            if (n > 0) {
                if (pos == out.len) return error.TooLarge;
                pos += @intCast(n);
            } else if (n == 0) {
                eof = true;
            } else if (__errno_location().* != eagain and __errno_location().* != eintr) return error.ChildIo;
        }
        if (!reaped) {
            const result = waitpid(child, &status, wnohang);
            if (result == child) {
                reaped = true;
            } else if (result < 0) {
                if (__errno_location().* == eintr) continue;
                if (__errno_location().* == 10) reaped = true; // ECHILD (do not signal an unowned PID)
                return error.ChildIo;
            }
        }
        if (eof and reaped) {
            if (status != 0) return error.ChildFailed;
            return out[0..pos];
        }
        var event: Poll = .{ .fd = if (eof) -1 else pipe[0], .events = pollin, .revents = 0 };
        if (poll(&event, 1, @intCast(@min(remaining, poll_slice_ms))) < 0 and __errno_location().* != eintr) return error.ChildIo;
    }
}

pub fn validIfname(name: []const u8) bool {
    if (name.len == 0 or name.len > 15 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-' and c != '.') return false;
    return true;
}

pub const Ifname = struct {
    bytes: [15]u8 = undefined,
    len: u8,

    pub fn init(name: []const u8) !Ifname {
        if (!validIfname(name)) return error.InvalidLink;
        var result: Ifname = .{ .len = @intCast(name.len) };
        @memcpy(result.bytes[0..name.len], name);
        return result;
    }

    pub fn string(self: *const Ifname) []const u8 {
        return self.bytes[0..self.len];
    }
};

pub fn linkMaster(name: []const u8) !?Ifname {
    if (!validIfname(name)) return error.InvalidLink;
    var path: [64]u8 = undefined;
    var target: [512]u8 = undefined;
    const size = readlink(try pathZ(&path, "/sys/class/net/{s}/master", .{name}), &target, target.len);
    if (size < 0) return if (__errno_location().* == enoent) null else error.RuntimeUnavailable;
    if (size == 0 or size >= target.len) return error.MalformedRuntime;
    return try Ifname.init(std.fs.path.basename(target[0..@intCast(size)]));
}

pub const BridgeState = enum { forwarding_unfiltered, unavailable };

/// Require the actual bridge membership, STP forwarding state and a topology
/// where the unmodified base bridge permits tagged frames on the lower link.
pub fn taggedLower(bridge: []const u8, lower: []const u8) !BridgeState {
    if (!validIfname(bridge) or !validIfname(lower)) return error.InvalidLink;
    if (!try bridgeMember(bridge, lower)) return .unavailable;
    var path: [72]u8 = undefined;
    if (try readAttribute(try pathZ(&path, "/sys/class/net/{s}/bridge/vlan_filtering", .{bridge})) != 0) return .unavailable;
    if (try readAttribute(try pathZ(&path, "/sys/class/net/{s}/brport/state", .{lower})) != 3) return .unavailable;
    return .forwarding_unfiltered;
}

fn readAttribute(path: Arg) !u8 {
    const fd = open(path, cloexec | nofollow | nonblock);
    if (fd < 0) return error.RuntimeUnavailable;
    defer _ = close(fd);
    var bytes: [16]u8 = undefined;
    const size = read(fd, &bytes, bytes.len);
    if (size <= 0 or size >= bytes.len) return error.RuntimeUnavailable;
    return std.fmt.parseUnsigned(u8, std.mem.trim(u8, bytes[0..@intCast(size)], " \r\n\t"), 10) catch error.MalformedRuntime;
}

pub fn linkExists(name: []const u8) !bool {
    if (!validIfname(name)) return error.InvalidLink;
    var sentinel: [16]u8 = @splat(0);
    @memcpy(sentinel[0..name.len], name);
    return if_nametoindex(sentinel[0..name.len :0]) != 0;
}

pub fn bridgeMember(bridge: []const u8, member: []const u8) !bool {
    if (!validIfname(bridge) or !validIfname(member)) return error.InvalidLink;
    var buf: [96]u8 = undefined;
    const path = try pathZ(&buf, "/sys/class/net/{s}/brif/{s}", .{ bridge, member });
    // brif entries are kernel symlinks. Open their target under sysfs.
    const fd = open(path, cloexec);
    if (fd < 0) return if (__errno_location().* == enoent) false else error.RuntimeUnavailable;
    _ = close(fd);
    return true;
}

pub fn vlanFileExists(name: []const u8) !bool {
    if (!validIfname(name)) return error.InvalidLink;
    var path_storage: [48]u8 = undefined;
    const path = try pathZ(&path_storage, "/proc/net/vlan/{s}", .{name});
    const fd = open(path, cloexec | nofollow | nonblock);
    if (fd < 0) return if (__errno_location().* == enoent) false else error.RuntimeUnavailable;
    _ = close(fd);
    return true;
}

pub fn vlanReady(name: []const u8, parent: []const u8, vid: u16) !bool {
    if (!validIfname(name) or !validIfname(parent)) return error.InvalidLink;
    var path_storage: [48]u8 = undefined;
    const path = try pathZ(&path_storage, "/proc/net/vlan/{s}", .{name});
    const fd = open(path, cloexec | nofollow | nonblock);
    if (fd < 0) return if (__errno_location().* == enoent) false else error.RuntimeUnavailable;
    defer _ = close(fd);
    var buf: [4096]u8 = undefined;
    const bytes = read(fd, &buf, buf.len);
    if (bytes < 0 or bytes >= buf.len) return error.RuntimeUnavailable;
    return parseVlan(buf[0..@intCast(bytes)], name, parent, vid);
}

/// Resolve a plan's VLAN parent by its virtual port ID, then check the actual
/// kernel VLAN. Never infer readiness from UCI or from the section name alone.
pub fn plannedVlanReady(document: plan.Plan, id: plan.Id, ports: []const network.Port, probe: *const fn ([]const u8, []const u8, u16) anyerror!bool) !bool {
    var entries = document;
    while (try entries.nextEntry()) |entry| {
        if (!std.mem.eql(u8, &entry.id, &id)) continue;
        if (entry.action != .ensure or entry.package != .network or !std.mem.eql(u8, entry.kind, "device")) return error.InvalidPlan;
        const name = entry.name orelse return error.InvalidPlan;
        var parent: ?plan.Id = null;
        var vid: ?u16 = null;
        var vlan = false;
        var fields = entry.options();
        while (try fields.next()) |field| {
            if (std.mem.eql(u8, field.option, "type")) {
                vlan = field.kind == .text and std.mem.eql(u8, field.value, "8021q");
            } else if (std.mem.eql(u8, field.option, "ifname")) {
                parent = try field.reference();
            } else if (std.mem.eql(u8, field.option, "vid")) {
                vid = try field.number();
            }
        }
        const parent_id = parent orelse return error.InvalidPlan;
        const tag = vid orelse return error.InvalidPlan;
        if (!vlan or tag == 0 or tag > 4094) return error.InvalidPlan;
        var found: ?[]const u8 = null;
        for (ports) |port| {
            const port_id = plan.locatorId(.topology, "port", .virtual, @tagName(port.role));
            if (!std.mem.eql(u8, &parent_id, &port_id)) continue;
            if (found != null or !port.tagged or !validIfname(port.ifname)) return error.Topology;
            found = port.ifname;
        }
        return probe(name, found orelse return error.Topology, tag);
    }
    return error.InvalidPlan;
}

fn pathZ(out: []u8, comptime format: []const u8, args: anytype) ![:0]u8 {
    const bytes = try std.fmt.bufPrint(out[0 .. out.len - 1], format, args);
    out[bytes.len] = 0;
    return out[0..bytes.len :0];
}

fn parseVlan(data: []const u8, name: []const u8, parent: []const u8, vid: u16) !bool {
    var lines = std.mem.splitScalar(u8, data, '\n');
    var header = std.mem.tokenizeAny(u8, lines.next() orelse return error.MalformedRuntime, " \t");
    if (!std.mem.eql(u8, header.next() orelse return error.MalformedRuntime, name) or
        !std.mem.eql(u8, header.next() orelse return error.MalformedRuntime, "VID:")) return error.MalformedRuntime;
    const actual = std.fmt.parseInt(u16, header.next() orelse return error.MalformedRuntime, 10) catch return error.MalformedRuntime;
    while (lines.next()) |line| {
        const trimmed = std.mem.trimStart(u8, line, " \t");
        if (!std.mem.startsWith(u8, trimmed, "Device:")) continue;
        return actual == vid and std.mem.eql(u8, std.mem.trim(u8, trimmed["Device:".len..], " \t\r"), parent);
    }
    return error.MalformedRuntime;
}

test "local status command enforces capacity, deadline and exit status" {
    var buf: [8]u8 = undefined;
    const deadline = @divFloor(try monotonicMs(), 1000) + 10;
    try std.testing.expectEqualStrings("12345678", try runChild("/usr/bin/printf", &.{ "/usr/bin/printf", "12345678", null }, deadline, &buf));
    try std.testing.expectError(error.TooLarge, runChild("/usr/bin/printf", &.{ "/usr/bin/printf", "123456789", null }, deadline, &buf));
    try std.testing.expectError(error.ChildFailed, runChild("/usr/bin/false", &.{ "/usr/bin/false", null }, deadline, &buf));
    try std.testing.expectError(error.TimedOut, runChild("/bin/sleep", &.{ "/bin/sleep", "3", null }, @divFloor(try monotonicMs(), 1000) + 1, &buf));
}

test "kernel VLAN evidence distinguishes matching and missing parent" {
    const sample = "test.123  VID: 123\t REORDER_HDR: 1\nRcvd frames 0\n Device: test\n";
    try std.testing.expect(try parseVlan(sample, "test.123", "test", 123));
    try std.testing.expect(!try parseVlan(sample, "test.123", "other", 123));
    try std.testing.expect(!try parseVlan(sample, "test.123", "test", 124));
    try std.testing.expectError(error.MalformedRuntime, parseVlan("test.123 VID: 123\n", "test.123", "test", 123));
    try std.testing.expectError(error.InvalidLink, linkExists("../outside"));
}

test "planned VLAN evidence resolves the physical parent from the shared plan" {
    const Probe = struct {
        fn ready(name: []const u8, parent: []const u8, vid: u16) !bool {
            return std.mem.startsWith(u8, name, "fttr_u_") and std.mem.eql(u8, parent, "pon0") and vid == 123;
        }
    };
    const hex = @embedFile("testdata/management-v0-plan.hex");
    var encoded: [hex.len / 2]u8 = undefined;
    var lines = std.mem.tokenizeScalar(u8, hex, '\n');
    var size: usize = 0;
    while (lines.next()) |line| size += (try std.fmt.hexToBytes(encoded[size..], std.mem.trimEnd(u8, line, "\r"))).len;
    const document = try plan.Plan.decode(encoded[0..size]);
    var entries = document;
    var id: ?plan.Id = null;
    while (try entries.nextEntry()) |entry| {
        if (std.mem.startsWith(u8, entry.name orelse continue, "fttr_u_")) id = entry.id;
    }
    const vlan = id orelse return error.InvalidPlan;
    const ports = [_]network.Port{.{ .role = .uplink, .ifname = "pon0", .tagged = true }};
    try std.testing.expect(try plannedVlanReady(document, vlan, &ports, Probe.ready));
    const unavailable = [_]network.Port{.{ .role = .uplink, .ifname = "pon0" }};
    try std.testing.expectError(error.Topology, plannedVlanReady(document, vlan, &unavailable, Probe.ready));
    try std.testing.expectError(error.InvalidPlan, plannedVlanReady(document, @splat(1), &ports, Probe.ready));
}

test "netifd evidence requires the actual bridge and rejects leftover BSSs" {
    const Probe = struct {
        fn exists(ifname: []const u8) !bool {
            return !std.mem.eql(u8, ifname, "gone");
        }
        fn member(bridge: []const u8, ifname: []const u8) !bool {
            const expected = if (std.mem.eql(u8, bridge, "mgmt")) "uplink" else "ap0";
            return std.mem.eql(u8, expected, ifname);
        }
        fn wirelessLinks(out: *WirelessLinks) !void {
            try out.add("ap0");
        }
        fn withOrphan(out: *WirelessLinks) !void {
            try wirelessLinks(out);
            try out.add("orphan0");
        }
    };
    const links: Links = .{ .exists = Probe.exists, .member = Probe.member, .wireless = Probe.wirelessLinks };
    var scratch = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer scratch.deinit();
    const allocator = scratch.allocator();
    const net = try InterfaceStatus.decode(allocator,
        \\{"interface":[
        \\ {"interface":"lan","up":true,"pending":false,"proto":"dhcp","l3_device":"mgmt"},
        \\ {"interface":"service","up":true,"pending":false,"proto":"none","device":"bridge","l3_device":"bridge"}
        \\]}
    );
    try std.testing.expect(try net.managementReady("lan", "mgmt", "uplink", links));
    try std.testing.expect(!try net.managementReady("lan", "mgmt", "gone", links));
    try std.testing.expect(try net.bridgeReady("service", "bridge", &.{"ap0"}, links));
    try std.testing.expect(!try net.bridgeReady("service", "bridge", &.{"gone"}, links));

    const wlan = try WirelessStatus.decode(allocator,
        \\{"radio0":{"up":true,"pending":false,"interfaces":[
        \\ {"section":"target","ifname":"ap0","config":{"mode":"ap","ssid":"Test"}},
        \\ {"section":"disabled","ifname":"gone"}
        \\]}}
    );
    const target: WirelessStatus.Target = .{ .section = "target", .radio = "radio0", .ssid = "Test", .bridge = "bridge", .enabled = true };
    const disabled: WirelessStatus.Target = .{ .section = "disabled", .radio = "radio0", .ssid = "Disabled", .bridge = null, .enabled = false };
    try std.testing.expect(try wlan.matchesTarget(&.{ target, disabled }, links));
    try std.testing.expect(!try wlan.matchesTarget(&.{disabled}, links));
    try std.testing.expect(!try wlan.matchesTarget(&.{}, links));
    var stale = links;
    stale.wireless = Probe.withOrphan;
    try std.testing.expect(!try wlan.matchesTarget(&.{ target, disabled }, stale));
    var wrong_bridge = target;
    wrong_bridge.bridge = "mgmt";
    try std.testing.expect(!try wlan.matchesTarget(&.{wrong_bridge}, links));
}

test "sysfs WLAN enumeration uses native dirent" {
    const t = std.testing;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.writeFile(t.io, .{ .sub_path = "bonding_masters", .data = "" });
    try tmp.dir.createDirPath(t.io, "phy0-ap0/phy80211");
    try tmp.dir.createDirPath(t.io, "eth0");

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(t.io, &path_buf);
    path_buf[dir_len] = 0;

    var links: WirelessLinks = .{};
    try enumerateWirelessLinksIn(path_buf[0..dir_len :0], &links);
    try t.expectEqual(@as(usize, 1), links.len);
    try t.expect(links.contains("phy0-ap0"));

    var host_links: WirelessLinks = .{};
    try enumerateWirelessLinks(&host_links);
}
