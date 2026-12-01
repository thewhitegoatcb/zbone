//! Typed inline detour.
//!
//! ```zig
//! var hook: zbone.hook.Detour(@TypeOf(target)) = undefined;
//!
//! fn replacement(a: i32) callconv(.c) i32 {
//!     return hook.original(a) + 1;
//! }
//!
//! hook = try .init(&target, &replacement);
//! try hook.enable();
//! ```
//!
//! With `initContext` the handler receives the hook itself, so it can reach
//! `original` and a user `context` without globals, and one handler can
//! serve many hooks:
//!
//! ```zig
//! const H = zbone.hook.Detour(fn (i32) callconv(.c) i32);
//!
//! fn handler(h: *H, a: i32) i32 {
//!     const name = h.contextAs([]const u8).*;
//!     std.log.info("{s}({d})", .{ name, a });
//!     return h.original(a);
//! }
//!
//! var foo_name: []const u8 = "foo";
//! var hook: H = undefined;                       // must not move after init
//! try hook.initContext(foo_addr, handler, &foo_name);
//! ```

const std = @import("std");
const patch_mod = @import("patch.zig");
const context_mod = @import("context.zig");

/// Options for `Detour.initOptions` / `initAddress`.
pub const Options = struct {
    freeze_threads: bool = true,
};

pub const Error = patch_mod.Error;

/// Inline hook for a function of type `F`. The target's first instructions are
/// replaced with a jump to `detour`; `original` runs the displaced code.
pub fn Detour(comptime F: type) type {
    if (@typeInfo(F) != .@"fn") @compileError("Detour expects a function type, got " ++ @typeName(F));
    return struct {
        const Self = @This();

        patch: patch_mod.Patch,
        /// Calls the unhooked function (the trampoline).
        original: *const F,
        detour: *const F,
        /// User data. Set by `initContext`; free for any use otherwise.
        context: ?*anyopaque = null,

        /// Prepares the hook (not yet enabled).
        pub fn init(target: *const F, detour: *const F) Error!Self {
            return initAddress(@intFromPtr(target), detour, .{});
        }

        /// Like `init` with options.
        pub fn initOptions(target: *const F, detour: *const F, options: Options) Error!Self {
            return initAddress(@intFromPtr(target), detour, options);
        }

        /// Hooks code at a raw address (from a pattern scan, export lookup, ...).
        pub fn initAddress(target: usize, detour: *const F, options: Options) Error!Self {
            var p: patch_mod.Patch = try .init(target, .{ .freeze_threads = options.freeze_threads });
            errdefer p.deinit();
            var e = p.emitter();
            e.jmpAbs(@intFromPtr(detour)) catch unreachable;
            return .{
                .patch = p,
                .original = @ptrFromInt(p.trampoline),
                .detour = detour,
            };
        }

        /// Hooks `target` with a handler that receives this hook followed by
        /// the target's arguments:
        ///
        /// ```zig
        /// fn handler(hook: *Detour(F), a: A, b: B) R
        /// ```
        ///
        /// `context` is stored in `self.context`. The handler may use any
        /// calling convention; the function placed in the target's path has
        /// `F`'s. `self` is referenced by generated code, so it must stay at
        /// the same address until `deinit`.
        pub fn initContext(self: *Self, target: usize, comptime handler: anytype, context: ?*anyopaque) Error!void {
            return self.initContextOptions(target, handler, context, .{});
        }

        /// Like `initContext` with options.
        pub fn initContextOptions(self: *Self, target: usize, comptime handler: anytype, context: ?*anyopaque, options: Options) Error!void {
            const detour = context_mod.entry(F, Self, handler);
            var p: patch_mod.Patch = try .init(target, .{ .freeze_threads = options.freeze_threads });
            errdefer p.deinit();
            var e = p.emitter();
            context_mod.emitStub(&e, @intFromPtr(self), @intFromPtr(detour)) catch unreachable;
            self.* = .{
                .patch = p,
                .original = @ptrFromInt(p.trampoline),
                .detour = detour,
                .context = context,
            };
        }

        /// `context` cast to `*T`. Asserts it is set.
        pub fn contextAs(self: *const Self, comptime T: type) *T {
            return context_mod.cast(T, self.context);
        }

        /// Writes the jump into the target.
        pub fn enable(self: *Self) Error!void {
            return self.patch.enable();
        }

        /// Restores the target's original bytes. `original` stays callable.
        pub fn disable(self: *Self) Error!void {
            return self.patch.disable();
        }

        /// True while the jump is written.
        pub fn isEnabled(self: *const Self) bool {
            return self.patch.enabled;
        }

        /// Disables the hook and releases the trampoline. Make sure no thread
        /// is still executing inside `original`.
        pub fn deinit(self: *Self) void {
            self.patch.deinit();
        }

        /// The hooked function.
        pub fn targetFn(self: *const Self) *const F {
            return @ptrFromInt(self.patch.target);
        }
    };
}
