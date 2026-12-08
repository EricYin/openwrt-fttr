// SPDX-License-Identifier: Apache-2.0
// In-memory libuci context. No commit symbol or persistence is used.
const std = @import("std");
const abi = @import("uci_library.zig");
const protocol = @import("protocol.zig");
extern "c" fn fmemopen(?*anyopaque, usize, [*:0]const u8) ?*abi.File;
extern "c" fn fclose(*abi.File) c_int;
extern "c" fn fflush(*abi.File) c_int;
extern "c" fn ferror(*abi.File) c_int;
extern "c" fn ftell(*abi.File) c_long;
extern "c" fn getenv([*:0]const u8) ?[*:0]const u8;

pub const Mutation = enum { set, delete, add_list, del_list, rename };
pub const Value = struct { is_list: bool, data: []const u8 };
/// Slices reference libuci storage and remain valid only until the context is
/// mutated or destroyed. Anonymous names are generated and not durable IDs.
pub const SectionInfo = struct { name: []const u8, section_type: []const u8, anonymous: bool };
pub const OptionInfo = struct { name: []const u8, is_list: bool };

pub const Context = struct {
    lib: *abi.Library,
    ctx: *abi.Context,

    pub fn init(lib: *abi.Library) !Context {
        return .{ .lib = lib, .ctx = lib.alloc_context() orelse return error.ContextAllocationFailed };
    }

    pub fn deinit(self: *Context) void {
        self.lib.free_context(self.ctx);
        self.* = undefined;
    }

    /// Import a complete configuration into a fresh context without consulting
    /// file backends or shared UCI delta directories. The context must not have
    /// loaded this package already; callers must bound and preserve the input.
    pub fn importMemory(self: *Context, package: [:0]const u8, input: []u8) !void {
        if (!protocol.isValidUciName(package) or input.len == 0) return error.InvalidValue;
        const stream = fmemopen(input.ptr, input.len, "r") orelse return error.BackendFailure;
        defer _ = fclose(stream);
        var pkg: ?*abi.Package = null;
        if (self.lib.import(self.ctx, stream, package.ptr, &pkg, true) != 0 or pkg == null) return error.BackendFailure;
    }

    /// Serialize the staged package into bounded caller-owned storage. This
    /// does not access the file backend or merge saved UCI deltas.
    pub fn exportMemory(self: *Context, package: []const u8, out: []u8) ![]u8 {
        if (out.len == 0) return error.TooLarge;
        var buf: [256]u8 = undefined;
        const ptr = try self.lookup(try tuple(&buf, package, null, null, null));
        const pkg = ptr.package_ptr orelse return error.NotFound;
        const stream = fmemopen(out.ptr, out.len, "w") orelse return error.BackendFailure;
        const rc = self.lib.export_config(self.ctx, stream, pkg, false);
        const flush_rc = fflush(stream);
        const pos = ftell(stream);
        const stream_error = ferror(stream);
        const close_rc = fclose(stream);
        if (rc != 0 or flush_rc != 0 or stream_error != 0 or close_rc != 0 or pos < 0) return error.BackendFailure;
        // fmemopen reserves a byte for a terminating NUL.
        const len: usize = @intCast(pos);
        if (len >= out.len) return error.TooLarge;
        return out[0..len];
    }

    // Names are deliberately restricted to named sections. This avoids tuple
    // syntax injection and ambiguous anonymous indexes in a remote API.
    fn tuple(buf: *[256]u8, package: []const u8, section: ?[]const u8, option: ?[]const u8, value: ?[]const u8) ![:0]u8 {
        if (!protocol.isValidUciName(package)) return error.InvalidName;
        if (section) |s| if (!protocol.isValidUciName(s)) return error.InvalidName;
        if (option) |o| {
            if (section == null or !protocol.isValidUciName(o)) return error.InvalidName;
        }
        if (value) |v| if (std.mem.indexOfScalar(u8, v, 0) != null) return error.InvalidValue;
        var pos: usize = 0;
        for ([_]?[]const u8{ package, section, option }) |part| {
            if (part) |p| {
                if (pos != 0) {
                    if (pos >= buf.len - 1) return error.TooLarge;
                    buf[pos] = '.';
                    pos += 1;
                }
                if (p.len >= buf.len - pos) return error.TooLarge;
                @memcpy(buf[pos..][0..p.len], p);
                pos += p.len;
            }
        }
        if (value) |v| {
            if (v.len + 1 >= buf.len - pos) return error.TooLarge;
            buf[pos] = '=';
            pos += 1;
            @memcpy(buf[pos..][0..v.len], v);
            pos += v.len;
        }
        buf[pos] = 0;
        return buf[0..pos :0];
    }

    fn lookup(self: *Context, str: [:0]u8) !abi.Ptr {
        var ptr: abi.Ptr = .{};
        const rc = self.lib.lookup(self.ctx, &ptr, str.ptr, false);
        if (rc == 3) return error.NotFound;
        if (rc != 0) return error.BackendFailure;
        return ptr;
    }

    /// Returns one string or list element into caller-owned storage. An index
    /// past the last element returns NotFound; empty strings remain distinct.
    pub fn get(self: *Context, package: []const u8, section: []const u8, option: []const u8, index: usize, out: []u8) !Value {
        var buf: [256]u8 = undefined;
        const ptr = try self.lookup(try tuple(&buf, package, section, option, null));
        if (ptr.flags & 2 == 0) return error.NotFound;
        const opt = ptr.option_ptr orelse return error.NotFound;
        var data: []const u8 = undefined;
        if (opt.kind == 0) {
            if (index != 0) return error.NotFound;
            data = std.mem.span(opt.value.string orelse return error.BackendFailure);
        } else if (opt.kind == 1) {
            const element = try listItem(&opt.value.list, index);
            data = std.mem.span(element.name orelse return error.BackendFailure);
        } else return error.BackendFailure;
        if (data.len > out.len) return error.TooLarge;
        @memcpy(out[0..data.len], data);
        return .{ .is_list = opt.kind == 1, .data = out[0..data.len] };
    }

    /// Borrow a scalar from this context; invalidated by mutation or deinit.
    pub fn scalar(self: *Context, package: []const u8, section: []const u8, option: []const u8) !?[]const u8 {
        var buf: [256]u8 = undefined;
        const ptr = self.lookup(try tuple(&buf, package, section, option, null)) catch |err| switch (err) {
            error.NotFound => return null,
            else => return err,
        };
        if (ptr.flags & 2 == 0) return null;
        const opt = ptr.option_ptr orelse return null;
        if (opt.kind != 0) return null;
        return std.mem.span(opt.value.string orelse return error.BackendFailure);
    }

    fn listItem(head: *abi.List, index: usize) !*abi.Element {
        var current = head.next orelse return error.BackendFailure;
        var i: usize = 0;
        while (current != head and i < index) : (i += 1)
            current = current.next orelse return error.BackendFailure;
        if (current == head) return error.NotFound;
        return @ptrCast(@alignCast(current));
    }

    pub fn sectionAt(self: *Context, package: []const u8, index: usize) !SectionInfo {
        var buf: [256]u8 = undefined;
        const ptr = try self.lookup(try tuple(&buf, package, null, null, null));
        const pkg = ptr.package_ptr orelse return error.NotFound;
        const section: *abi.Section = @ptrCast(@alignCast(try listItem(&pkg.sections, index)));
        return .{
            .name = std.mem.span(section.element.name orelse return error.BackendFailure),
            .section_type = std.mem.span(section.section_type orelse return error.BackendFailure),
            .anonymous = section.anonymous,
        };
    }

    pub fn sectionByName(self: *Context, package: []const u8, name: []const u8) !SectionInfo {
        var buf: [256]u8 = undefined;
        const ptr = try self.lookup(try tuple(&buf, package, name, null, null));
        if (ptr.flags & 2 == 0) return error.NotFound;
        const s = ptr.section_ptr orelse return error.NotFound;
        return .{
            .name = std.mem.span(s.element.name orelse return error.BackendFailure),
            .section_type = std.mem.span(s.section_type orelse return error.BackendFailure),
            .anonymous = s.anonymous,
        };
    }

    pub fn optionAt(self: *Context, package: []const u8, section: []const u8, index: usize) !OptionInfo {
        var buf: [256]u8 = undefined;
        const ptr = try self.lookup(try tuple(&buf, package, section, null, null));
        if (ptr.flags & 2 == 0) return error.NotFound;
        const sec = ptr.section_ptr orelse return error.NotFound;
        const option: *abi.Option = @ptrCast(@alignCast(try listItem(&sec.options, index)));
        if (option.kind != 0 and option.kind != 1) return error.BackendFailure;
        return .{ .name = std.mem.span(option.element.name orelse return error.BackendFailure), .is_list = option.kind == 1 };
    }

    /// Changes are private to this context until commit; deinit discards them.
    /// Do not use commit on a live system without an isolated transaction
    /// design: libuci also loads and merges other processes' saved deltas.
    pub fn mutate(self: *Context, op: Mutation, package: []const u8, section: []const u8, option: ?[]const u8, value: ?[]const u8) !void {
        if ((op == .delete) != (value == null)) return error.InvalidValue;
        if ((op == .add_list or op == .del_list) and option == null) return error.InvalidName;
        if (op == .rename) {
            const name = value orelse return error.InvalidValue;
            if (!protocol.isValidUciName(name)) return error.InvalidName;
        }
        var buf: [256]u8 = undefined;
        defer if (value != null) std.crypto.secureZero(u8, &buf);
        var ptr = try self.lookup(try tuple(&buf, package, section, option, value));
        const operation = switch (op) {
            .set => self.lib.set,
            .delete => self.lib.delete,
            .add_list => self.lib.add_list,
            .del_list => self.lib.del_list,
            .rename => self.lib.rename,
        };
        if (operation(self.ctx, &ptr) != 0) return error.BackendFailure;
    }

    /// Creates an anonymous section and returns its generated UCI identifier.
    pub fn addSection(self: *Context, package: []const u8, section_type: []const u8, out: []u8) ![]const u8 {
        if (!protocol.isValidUciName(section_type)) return error.InvalidName;
        // Check before mutating the context, not after creating the section.
        if (out.len < 32) return error.TooLarge;
        var buf: [256]u8 = undefined;
        const ptr = try self.lookup(try tuple(&buf, package, null, null, null));
        const pkg = ptr.package_ptr orelse return error.NotFound;
        var type_buf: [256]u8 = undefined;
        if (section_type.len >= type_buf.len) return error.TooLarge;
        @memcpy(type_buf[0..section_type.len], section_type);
        type_buf[section_type.len] = 0;
        var section: ?*abi.Section = null;
        if (self.lib.add_section(self.ctx, pkg, type_buf[0..section_type.len :0].ptr, &section) != 0) return error.BackendFailure;
        const name = std.mem.span((section orelse return error.BackendFailure).element.name orelse return error.BackendFailure);
        if (name.len > out.len) return error.TooLarge;
        @memcpy(out[0..name.len], name);
        return out[0..name.len];
    }

    pub fn reorderSection(self: *Context, package: []const u8, section: []const u8, position: u31) !void {
        var buf: [256]u8 = undefined;
        const ptr = try self.lookup(try tuple(&buf, package, section, null, null));
        if (ptr.flags & 2 == 0) return error.NotFound;
        const s = ptr.section_ptr orelse return error.NotFound;
        if (self.lib.reorder_section(self.ctx, s, @intCast(position)) != 0) return error.BackendFailure;
    }
};

test "tuple construction validates names and bounds" {
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("wireless.radio0.ssid=hello=world", try Context.tuple(&buf, "wireless", "radio0", "ssid", "hello=world"));
    try std.testing.expectError(error.InvalidName, Context.tuple(&buf, "wireless", "radio.0", null, null));
    try std.testing.expectError(error.InvalidName, Context.tuple(&buf, "wireless", null, "ssid", null));
    try std.testing.expectError(error.InvalidValue, Context.tuple(&buf, "wireless", "radio0", "ssid", "a\x00b"));
    var long: [250]u8 = undefined;
    @memset(&long, 'a');
    try std.testing.expectError(error.TooLarge, Context.tuple(&buf, "x", "y", "z", &long));
}

test "imported UCI changes remain isolated between contexts" {
    const path = getenv("FTTR_TEST_LIBUCI") orelse return error.SkipZigTest;
    var lib = try abi.Library.openPath(std.mem.span(path));
    defer lib.close();
    var first = try Context.init(&lib);
    defer first.deinit();
    var second = try Context.init(&lib);
    defer second.deinit();
    var first_config = "config interface 'testwan'\n\toption proto 'dhcp'\n".*;
    var second_config = first_config;
    try first.importMemory("network", &first_config);
    try second.importMemory("network", &second_config);
    const info = try first.sectionAt("network", 0);
    try std.testing.expectEqualStrings("testwan", info.name);
    try std.testing.expectEqualStrings("interface", info.section_type);
    try first.mutate(.set, "network", "testwan", "proto", "static");
    var buf: [64]u8 = undefined;
    const staged = try first.get("network", "testwan", "proto", 0, &buf);
    try std.testing.expectEqualStrings("static", staged.data);
    const baseline = try second.get("network", "testwan", "proto", 0, &buf);
    try std.testing.expectEqualStrings("dhcp", baseline.data);
    var serialized: [1024]u8 = undefined;
    defer @memset(&serialized, 0);
    const exported = try first.exportMemory("network", &serialized);
    var restored = try Context.init(&lib);
    defer restored.deinit();
    try restored.importMemory("network", exported);
    const restored_value = try restored.get("network", "testwan", "proto", 0, &buf);
    try std.testing.expectEqualStrings("static", restored_value.data);
    var bounded: [1024]u8 = undefined;
    defer @memset(&bounded, 0);
    const exact = try first.exportMemory("network", bounded[0 .. exported.len + 1]);
    try std.testing.expectEqualSlices(u8, exported, exact);
    if (first.exportMemory("network", bounded[0..exported.len])) |_| {
        return error.TestUnexpectedResult;
    } else |_| {}
    if (first.exportMemory("network", bounded[0..1])) |_| {
        return error.TestUnexpectedResult;
    } else |_| {}
}

test "staged export preserves anonymous wireless sections and lists" {
    const path = getenv("FTTR_TEST_LIBUCI") orelse return error.SkipZigTest;
    var lib = try abi.Library.openPath(std.mem.span(path));
    defer lib.close();
    var source = try Context.init(&lib);
    defer source.deinit();
    var config = "config wifi-iface\n\toption ssid 'old'\n\tlist network 'lan'\n\tlist network 'guest'\n".*;
    try source.importMemory("wireless", &config);
    const section = try source.sectionAt("wireless", 0);
    try std.testing.expect(section.anonymous);
    try source.mutate(.set, "wireless", section.name, "ssid", "new");
    var serialized: [1024]u8 = undefined;
    defer @memset(&serialized, 0);
    const exported = try source.exportMemory("wireless", &serialized);
    var restored = try Context.init(&lib);
    defer restored.deinit();
    try restored.importMemory("wireless", exported);
    const restored_section = try restored.sectionAt("wireless", 0);
    try std.testing.expect(restored_section.anonymous);
    try std.testing.expectEqualStrings("wifi-iface", restored_section.section_type);
    var value_buf: [64]u8 = undefined;
    const ssid = try restored.get("wireless", restored_section.name, "ssid", 0, &value_buf);
    try std.testing.expectEqualStrings("new", ssid.data);
    const network = try restored.get("wireless", restored_section.name, "network", 1, &value_buf);
    try std.testing.expect(network.is_list);
    try std.testing.expectEqualStrings("guest", network.data);
}

test "export rejects an overflow during buffered writes" {
    const path = getenv("FTTR_TEST_LIBUCI") orelse return error.SkipZigTest;
    var lib = try abi.Library.openPath(std.mem.span(path));
    defer lib.close();
    var context = try Context.init(&lib);
    defer context.deinit();
    const prefix = "config wifi-iface\n\toption data '";
    const suffix = "'\n";
    var config: [prefix.len + 16000 + suffix.len]u8 = undefined;
    @memcpy(config[0..prefix.len], prefix);
    @memset(config[prefix.len .. prefix.len + 16000], 'a');
    @memcpy(config[prefix.len + 16000 ..], suffix);
    try context.importMemory("wireless", &config);
    var out: [1024]u8 = undefined;
    if (context.exportMemory("wireless", &out)) |_| {
        return error.TestUnexpectedResult;
    } else |_| {}
}
