//! Pointer-table hooks: import address table, export address table and
//! virtual function tables.
//!
//! `Iat`, `Eat` and `VTable` also have `initContext*` functions taking a
//! handler that receives the hook followed by the function's arguments, and a
//! user `context` (see `Detour.initContext`):
//!
//! ```zig
//! const H = zbone.hook.Iat(@TypeOf(MessageBoxW));
//!
//! fn onBox(h: *H, wnd: ?HWND, text: [*:0]const u16, caption: [*:0]const u16, flags: u32) callconv(.winapi) i32 {
//!     h.contextAs(Counter).hits += 1;
//!     return h.original(wnd, text, caption, flags);
//! }
//!
//! var hook: H = undefined;                       // must not move after init
//! try hook.initContext(zbone.module.main(), "user32", "MessageBoxW", onBox, &counter);
//! ```

const std = @import("std");
const builtin = @import("builtin");
const memory = @import("../memory.zig");
const pe = @import("../pe.zig");
const Module = @import("../module.zig").Module;
const relocate = @import("../x86/relocate.zig");
const context_mod = @import("context.zig");

pub const Error = memory.Error || pe.Error || error{ NotFound, Forwarded, OutOfRange, AlreadyEnabled, NotEnabled };

/// Replaces a pointer-sized slot, remembering the old value.
const SlotPatch = struct {
    slot: usize,
    original: usize,
    replacement: usize,
    enabled: bool = false,

    fn enable(s: *SlotPatch) Error!void {
        if (s.enabled) return error.AlreadyEnabled;
        try memory.patchValue(usize, s.slot, s.replacement);
        s.enabled = true;
    }

    fn disable(s: *SlotPatch) Error!void {
        if (!s.enabled) return error.NotEnabled;
        try memory.patchValue(usize, s.slot, s.original);
        s.enabled = false;
    }
};

/// Import address table hook: redirects calls that `module` makes through
/// its IAT. Calls from other modules are not affected.
pub fn Iat(comptime F: type) type {
    return struct {
        const Self = @This();

        entry: SlotPatch,
        original: *const F,
        /// User data. Set by the `initContext*` functions; free for any use otherwise.
        context: ?*anyopaque = null,
        /// Code stub for `initContext*` hooks.
        stub: ?memory.code.Slot = null,

        /// `dll` is compared case-insensitively, ".dll" optional.
        pub fn init(module: Module, dll: []const u8, name: []const u8, replacement: *const F) Error!Self {
            return fromSlot(try findSlot(module, dll, name), @intFromPtr(replacement));
        }

        /// Like `init` for imports by ordinal.
        pub fn initOrdinal(module: Module, dll: []const u8, ordinal: u16, replacement: *const F) Error!Self {
            return fromSlot(try findSlotOrdinal(module, dll, ordinal), @intFromPtr(replacement));
        }

        /// Finds the IAT slot currently holding `function`. Handy when the
        /// import goes through an API set name.
        pub fn initByAddress(module: Module, function: *const F, replacement: *const F) Error!Self {
            return fromSlot(try findSlotByAddress(module, function), @intFromPtr(replacement));
        }

        /// Like `init`, with a handler that receives this hook followed by
        /// the function's arguments: `fn (hook: *Iat(F), args...) R`.
        /// `context` is stored in `self.context`. `self` is referenced by
        /// generated code, so it must stay at the same address until `deinit`.
        pub fn initContext(self: *Self, module: Module, dll: []const u8, name: []const u8, comptime handler: anytype, context: ?*anyopaque) Error!void {
            return self.bind(try findSlot(module, dll, name), handler, context);
        }

        /// Like `initOrdinal` with a context handler (see `initContext`).
        pub fn initContextOrdinal(self: *Self, module: Module, dll: []const u8, ordinal: u16, comptime handler: anytype, context: ?*anyopaque) Error!void {
            return self.bind(try findSlotOrdinal(module, dll, ordinal), handler, context);
        }

        /// Like `initByAddress` with a context handler (see `initContext`).
        pub fn initContextByAddress(self: *Self, module: Module, function: *const F, comptime handler: anytype, context: ?*anyopaque) Error!void {
            return self.bind(try findSlotByAddress(module, function), handler, context);
        }

        fn findSlot(module: Module, dll: []const u8, name: []const u8) Error!usize {
            const img = try module.image();
            const imp = img.findImport(dll, name) orelse return error.NotFound;
            return module.base + imp.iat_rva;
        }

        fn findSlotOrdinal(module: Module, dll: []const u8, ordinal: u16) Error!usize {
            const img = try module.image();
            const imp = img.findImportOrdinal(dll, ordinal) orelse return error.NotFound;
            return module.base + imp.iat_rva;
        }

        fn findSlotByAddress(module: Module, function: *const F) Error!usize {
            const img = try module.image();
            var mods = img.imports();
            while (mods.next()) |m| {
                var it = m.iterator();
                while (it.next()) |imp| {
                    const slot = module.base + imp.iat_rva;
                    if (@as(*const usize, @ptrFromInt(slot)).* == @intFromPtr(function)) return slot;
                }
            }
            return error.NotFound;
        }

        fn fromSlot(slot: usize, replacement: usize) Self {
            const current = @as(*const usize, @ptrFromInt(slot)).*;
            return .{
                .entry = .{ .slot = slot, .original = current, .replacement = replacement },
                .original = @ptrFromInt(current),
            };
        }

        fn bind(self: *Self, slot: usize, comptime handler: anytype, context: ?*anyopaque) Error!void {
            const stub = try context_mod.allocStub(.any, @intFromPtr(self), @intFromPtr(context_mod.entry(F, Self, handler)));
            self.* = fromSlot(slot, @intFromPtr(stub));
            self.context = context;
            self.stub = stub;
        }

        /// `context` cast to `*T`. Asserts it is set.
        pub fn contextAs(self: *const Self, comptime T: type) *T {
            return context_mod.cast(T, self.context);
        }

        pub fn enable(self: *Self) Error!void {
            return self.entry.enable();
        }

        pub fn disable(self: *Self) Error!void {
            return self.entry.disable();
        }

        /// Restores the slot and frees the context stub. Make sure no thread
        /// is still executing the stub.
        pub fn deinit(self: *Self) void {
            if (self.entry.enabled) self.entry.disable() catch {};
            if (self.stub) |st| memory.code.freeSlot(st);
            self.stub = null;
        }
    };
}

/// Export address table hook: changes what `GetProcAddress` (and imports
/// bound after this point) resolve to. Existing callers are not affected.
pub fn Eat(comptime F: type) type {
    return struct {
        const Self = @This();

        module_base: usize,
        slot: usize,
        old_rva: u32,
        new_rva: u32,
        relay: ?memory.code.Slot,
        original: *const F,
        enabled: bool = false,
        /// User data. Set by `initContext`; free for any use otherwise.
        context: ?*anyopaque = null,

        /// Prepares a hook of `module!name`. On x64 a relay jump is placed within
        /// 4 GiB above the module when `replacement` is out of RVA range.
        pub fn init(module: Module, name: []const u8, replacement: *const F) Error!Self {
            const exp = try findExport(module, name);
            const r = @intFromPtr(replacement);
            if (r > module.base and r - module.base <= std.math.maxInt(u32))
                return fromExport(module, exp, null, r);
            const relay = memory.code.allocSlot(relayRange(module)) catch return error.OutOfRange;
            var e: relocate.Emitter = .{ .buf = relay, .address = @intFromPtr(relay) };
            e.jmpAbs(r) catch unreachable;
            return fromExport(module, exp, relay, @intFromPtr(relay));
        }

        /// Like `init`, with a handler that receives this hook followed by
        /// the function's arguments: `fn (hook: *Eat(F), args...) R`.
        /// `context` is stored in `self.context`. `self` is referenced by
        /// generated code, so it must stay at the same address until `deinit`.
        pub fn initContext(self: *Self, module: Module, name: []const u8, comptime handler: anytype, context: ?*anyopaque) Error!void {
            const exp = try findExport(module, name);
            const stub = context_mod.allocStub(relayRange(module), @intFromPtr(self), @intFromPtr(context_mod.entry(F, Self, handler))) catch
                return error.OutOfRange;
            self.* = fromExport(module, exp, stub, @intFromPtr(stub));
            self.context = context;
        }

        fn findExport(module: Module, name: []const u8) Error!pe.Image.Export {
            const img = try module.image();
            const exports = img.exports() orelse return error.NotFound;
            const exp = exports.find(name) orelse return error.NotFound;
            if (exp.forwarder != null) return error.Forwarded;
            return exp;
        }

        /// Export entries are 32-bit RVAs, so a relay must sit above the
        /// module base within 4 GiB.
        fn relayRange(module: Module) memory.Range {
            return .{ .min = module.base + module.size, .max = module.base +| 0xFFFF_0000 };
        }

        fn fromExport(module: Module, exp: pe.Image.Export, relay: ?memory.code.Slot, address: usize) Self {
            return .{
                .module_base = module.base,
                .slot = module.base + exp.slot_rva,
                .old_rva = exp.rva,
                .new_rva = @intCast(address - module.base),
                .relay = relay,
                .original = @ptrFromInt(module.base + exp.rva),
            };
        }

        /// `context` cast to `*T`. Asserts it is set.
        pub fn contextAs(self: *const Self, comptime T: type) *T {
            return context_mod.cast(T, self.context);
        }

        pub fn enable(self: *Self) Error!void {
            if (self.enabled) return error.AlreadyEnabled;
            try memory.patchValue(u32, self.slot, self.new_rva);
            self.enabled = true;
        }

        pub fn disable(self: *Self) Error!void {
            if (!self.enabled) return error.NotEnabled;
            try memory.patchValue(u32, self.slot, self.old_rva);
            self.enabled = false;
        }

        pub fn deinit(self: *Self) void {
            if (self.enabled) self.disable() catch {};
            if (self.relay) |s| memory.code.freeSlot(s);
            self.relay = null;
        }
    };
}

/// The vtable pointer of a C++/COM style object.
pub fn vtableOf(object: *const anyopaque) [*]usize {
    return @as(*const [*]usize, @ptrCast(@alignCast(object))).*;
}

/// In-place vtable entry hook: affects every object sharing the table.
pub fn VTable(comptime F: type) type {
    return struct {
        const Self = @This();

        entry: SlotPatch,
        original: *const F,
        /// User data. Set by the `initContext*` functions; free for any use otherwise.
        context: ?*anyopaque = null,
        /// Code stub for `initContext*` hooks.
        stub: ?memory.code.Slot = null,

        /// Hooks entry `index` of `vtable`.
        pub fn init(vtable: [*]usize, index: usize, replacement: *const F) Self {
            return fromSlot(&vtable[index], @intFromPtr(replacement));
        }

        /// Hooks entry `index` of `object`'s vtable.
        pub fn initObject(object: *const anyopaque, index: usize, replacement: *const F) Self {
            return init(vtableOf(object), index, replacement);
        }

        /// Like `init`, with a handler that receives this hook followed by
        /// the method's arguments: `fn (hook: *VTable(F), this: *Obj, args...) R`.
        /// `context` is stored in `self.context`. `self` is referenced by
        /// generated code, so it must stay at the same address until `deinit`.
        pub fn initContext(self: *Self, vtable: [*]usize, index: usize, comptime handler: anytype, context: ?*anyopaque) Error!void {
            const stub = try context_mod.allocStub(.any, @intFromPtr(self), @intFromPtr(context_mod.entry(F, Self, handler)));
            self.* = fromSlot(&vtable[index], @intFromPtr(stub));
            self.context = context;
            self.stub = stub;
        }

        /// Like `initObject` with a context handler (see `initContext`).
        pub fn initContextObject(self: *Self, object: *const anyopaque, index: usize, comptime handler: anytype, context: ?*anyopaque) Error!void {
            return self.initContext(vtableOf(object), index, handler, context);
        }

        fn fromSlot(slot: *usize, replacement: usize) Self {
            return .{
                .entry = .{ .slot = @intFromPtr(slot), .original = slot.*, .replacement = replacement },
                .original = @ptrFromInt(slot.*),
            };
        }

        /// `context` cast to `*T`. Asserts it is set.
        pub fn contextAs(self: *const Self, comptime T: type) *T {
            return context_mod.cast(T, self.context);
        }

        pub fn enable(self: *Self) Error!void {
            return self.entry.enable();
        }

        pub fn disable(self: *Self) Error!void {
            return self.entry.disable();
        }

        /// Restores the entry and frees the context stub. Make sure no thread
        /// is still executing the stub.
        pub fn deinit(self: *Self) void {
            if (self.entry.enabled) self.entry.disable() catch {};
            if (self.stub) |st| memory.code.freeSlot(st);
            self.stub = null;
        }
    };
}

/// Per-object vtable hook: points one object at a private copy of its
/// vtable. Other instances keep the original. The slot before the table
/// (MSVC RTTI locator) is copied too.
pub const ShadowVTable = struct {
    vptr: *usize,
    original_table: usize,
    copy: []usize,

    /// Copies the first `method_count` entries of `object`'s vtable. Call
    /// `set` to replace entries and `enable` to switch the object over.
    pub fn init(gpa: std.mem.Allocator, object: *anyopaque, method_count: usize) std.mem.Allocator.Error!ShadowVTable {
        const vptr: *usize = @ptrCast(@alignCast(object));
        const table: [*]const usize = @ptrFromInt(vptr.*);
        const copy = try gpa.alloc(usize, method_count + 1);
        copy[0] = (table - 1)[0];
        @memcpy(copy[1..], table[0..method_count]);
        return .{ .vptr = vptr, .original_table = vptr.*, .copy = copy };
    }

    /// Activates the copy on the object.
    pub fn enable(s: *ShadowVTable) void {
        @atomicStore(usize, s.vptr, @intFromPtr(&s.copy[1]), .release);
    }

    /// Points the object back at its original vtable.
    pub fn disable(s: *ShadowVTable) void {
        @atomicStore(usize, s.vptr, s.original_table, .release);
    }

    /// Replaces method `index` in the copy, returning the original.
    pub fn set(s: *ShadowVTable, index: usize, replacement: *const anyopaque) usize {
        const old = s.copy[index + 1];
        s.copy[index + 1] = @intFromPtr(replacement);
        return old;
    }

    /// Original method `index`, typed as `F`.
    pub fn original(s: *const ShadowVTable, comptime F: type, index: usize) *const F {
        const table: [*]const usize = @ptrFromInt(s.original_table);
        return @ptrFromInt(table[index]);
    }

    /// Restores the original vtable if active and frees the copy.
    pub fn deinit(s: *ShadowVTable, gpa: std.mem.Allocator) void {
        if (s.vptr.* == @intFromPtr(&s.copy[1])) s.disable();
        gpa.free(s.copy);
    }
};
