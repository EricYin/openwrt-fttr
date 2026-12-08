// SPDX-License-Identifier: Apache-2.0
// Dynamically resolved libuci ABI. The handle must outlive every context.
const std = @import("std");

pub const Context = opaque {};
pub const File = opaque {};
pub const List = extern struct { next: ?*List, prev: ?*List };
pub const Element = extern struct { list: List, kind: c_int, name: ?[*:0]const u8 };
pub const Package = extern struct { element: Element, sections: List };
pub const Section = extern struct {
    element: Element,
    options: List,
    package: ?*Package,
    anonymous: bool,
    section_type: ?[*:0]const u8,
};
pub const Option = extern struct {
    element: Element,
    section: ?*Section,
    kind: c_int,
    value: extern union { string: ?[*:0]const u8, list: List },
};
pub const Ptr = extern struct {
    target: c_int = 0,
    flags: c_int = 0,
    package_ptr: ?*Package = null,
    section_ptr: ?*Section = null,
    option_ptr: ?*Option = null,
    last: ?*Element = null,
    package: ?[*:0]const u8 = null,
    section: ?[*:0]const u8 = null,
    option: ?[*:0]const u8 = null,
    value: ?[*:0]const u8 = null,
};
const AllocContext = *const fn () callconv(.c) ?*Context;
const FreeContext = *const fn (*Context) callconv(.c) void;
const Lookup = *const fn (*Context, *Ptr, [*:0]u8, bool) callconv(.c) c_int;
const Operation = *const fn (*Context, *Ptr) callconv(.c) c_int;
const AddSection = *const fn (*Context, *Package, [*:0]const u8, *?*Section) callconv(.c) c_int;
const Reorder = *const fn (*Context, *Section, c_int) callconv(.c) c_int;
const Import = *const fn (*Context, *File, [*:0]const u8, *?*Package, bool) callconv(.c) c_int;
const Export = *const fn (*Context, *File, *Package, bool) callconv(.c) c_int;

pub const Library = struct {
    handle: std.DynLib,
    alloc_context: AllocContext,
    free_context: FreeContext,
    lookup: Lookup,
    set: Operation,
    delete: Operation,
    add_list: Operation,
    del_list: Operation,
    rename: Operation,
    add_section: AddSection,
    reorder_section: Reorder,
    import: Import,
    export_config: Export,

    /// The returned handle must outlive all contexts allocated through it.
    pub fn openPath(path: []const u8) !Library {
        var handle = try std.DynLib.open(path);
        errdefer handle.close();
        return .{
            .handle = handle,
            .alloc_context = handle.lookup(AllocContext, "uci_alloc_context") orelse return error.MissingSymbol,
            .free_context = handle.lookup(FreeContext, "uci_free_context") orelse return error.MissingSymbol,
            .lookup = handle.lookup(Lookup, "uci_lookup_ptr") orelse return error.MissingSymbol,
            .set = handle.lookup(Operation, "uci_set") orelse return error.MissingSymbol,
            .delete = handle.lookup(Operation, "uci_delete") orelse return error.MissingSymbol,
            .add_list = handle.lookup(Operation, "uci_add_list") orelse return error.MissingSymbol,
            .del_list = handle.lookup(Operation, "uci_del_list") orelse return error.MissingSymbol,
            .rename = handle.lookup(Operation, "uci_rename") orelse return error.MissingSymbol,
            .add_section = handle.lookup(AddSection, "uci_add_section") orelse return error.MissingSymbol,
            .reorder_section = handle.lookup(Reorder, "uci_reorder_section") orelse return error.MissingSymbol,
            .import = handle.lookup(Import, "uci_import") orelse return error.MissingSymbol,
            .export_config = handle.lookup(Export, "uci_export") orelse return error.MissingSymbol,
        };
    }

    /// Avoid arbitrary directory scans or the current directory in a root service.
    pub fn open() !Library {
        // 20250120 is the SONAME in the HL202 target's current OpenWrt tree.
        for ([_][]const u8{ "/lib/libuci.so", "/usr/lib/libuci.so", "/lib/libuci.so.20250120", "/usr/lib/libuci.so.20250120" }) |path| {
            return openPath(path) catch continue;
        }
        return error.LibuciUnavailable;
    }

    pub fn close(self: *Library) void {
        self.handle.close();
        self.* = undefined;
    }
};
