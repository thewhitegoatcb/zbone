//! Exception-based hooks: software breakpoints (int3) and hardware
//! breakpoints (debug registers DR0-DR3), dispatched by one vectored
//! exception handler.
//!
//! For execute breakpoints the callback runs before the instruction; if it
//! leaves the instruction pointer unchanged, execution resumes through a
//! trampoline holding the relocated original instruction, so the breakpoint
//! stays armed for other threads. Data breakpoints fire after the access.

const std = @import("std");
const windows = std.os.windows;
const ntdll = windows.ntdll;
const nt = @import("../nt.zig");
const thread = @import("../thread.zig");
const patch_mod = @import("patch.zig");

pub const Error = patch_mod.Error || error{NoFreeDebugRegister};

/// How the breakpoint is implemented.
pub const Kind = enum { software, hardware };

/// What triggers a hardware breakpoint.
pub const Condition = enum(u2) {
    execute = 0,
    write = 1,
    read_write = 3,
};

/// Watched length for data breakpoints (the address must be aligned to it).
pub const Size = enum(u2) {
    byte = 0,
    word = 1,
    qword = 2,
    dword = 3,
};

/// Which threads get the debug registers.
pub const Scope = enum {
    /// Only the thread calling `enable`.
    current_thread,
    /// Every thread that exists when `enable` is called.
    all_threads,
};

/// Called from the exception handler with the faulting thread's context.
/// Changing the instruction pointer redirects execution.
pub const Callback = *const fn (bp: *Breakpoint, ctx: *windows.CONTEXT) void;

/// Options for `Breakpoint.initHardware`.
pub const HardwareOptions = struct {
    condition: Condition = .execute,
    size: Size = .byte,
    scope: Scope = .all_threads,
};

/// A breakpoint hook. Create with `initSoftware` or `initHardware`.
pub const Breakpoint =  struct {
    node: std.DoublyLinkedList.Node = .{},
    address: usize,
    kind: Kind,
    callback: Callback,
    context: ?*anyopaque,
    hits: std.atomic.Value(usize) = .init(0),
    /// Trampoline for execute breakpoints.
    patch: ?patch_mod.Patch = null,
    condition: Condition = .execute,
    size: Size = .byte,
    scope: Scope = .all_threads,
    dr_index: ?u2 = null,
    enabled: bool = false,

    /// `self` is registered with the exception handler and must not move
    /// while enabled.
    pub fn initSoftware(self: *Breakpoint, address: usize, callback: Callback, context: ?*anyopaque) Error!void {
        self.* = .{ .address = address, .kind = .software, .callback = callback, .context = context };
        self.patch = try .init(address, .{ .min_len = 1 });
    }

    /// Prepares a debug-register breakpoint. At most four can be enabled at once.
    /// Threads created after `enable` do not inherit it.
    /// `self` must not move while enabled.
    pub fn initHardware(self: *Breakpoint, address: usize, callback: Callback, context: ?*anyopaque, options: HardwareOptions) Error!void {
        self.* = .{
            .address = address,
            .kind = .hardware,
            .callback = callback,
            .context = context,
            .condition = options.condition,
            .size = if (options.condition == .execute) .byte else options.size,
            .scope = options.scope,
        };
        if (options.condition == .execute) self.patch = try .init(address, .{ .min_len = 1 });
    }

    /// `context` cast to `*T`. Asserts it is set.
    pub fn contextAs(self: *const Breakpoint, comptime T: type) *T {
        return @ptrCast(@alignCast(self.context.?));
    }

    /// Arms the breakpoint and registers it with the exception handler.
    pub fn enable(self: *Breakpoint) Error!void {
        if (self.enabled) return error.AlreadyEnabled;
        try registry.add(self);
        errdefer registry.remove(self);
        switch (self.kind) {
            .software => try self.patch.?.writeRaw(&.{0xCC}),
            .hardware => try applyDebugRegister(self, true),
        }
        self.enabled = true;
    }

    /// Disarms the breakpoint.
    pub fn disable(self: *Breakpoint) Error!void {
        if (!self.enabled) return error.NotEnabled;
        switch (self.kind) {
            .software => try self.patch.?.restoreRaw(1),
            .hardware => try applyDebugRegister(self, false),
        }
        registry.remove(self);
        self.enabled = false;
    }

    /// Disables the breakpoint and frees its trampoline.
    pub fn deinit(self: *Breakpoint) void {
        if (self.enabled) self.disable() catch {};
        if (self.patch) |*p| p.deinit();
        self.* = undefined;
    }

    fn handle(self: *Breakpoint, ctx: *windows.CONTEXT) void {
        _ = self.hits.fetchAdd(1, .monotonic);
        const before = thread.ip(ctx);
        self.callback(self, ctx);
        if (self.condition == .execute and thread.ip(ctx) == before)
            thread.setIp(ctx, self.patch.?.trampoline);
    }
};

const registry = struct {
    var lock: nt.Lock = .{};
    var software: std.DoublyLinkedList = .{};
    var hardware: [4]?*Breakpoint = @splat(null);
    var count: usize = 0;
    var veh: ?*anyopaque = null;

    fn add(bp: *Breakpoint) Error!void {
        lock.lock();
        defer lock.unlock();
        if (bp.kind == .hardware) {
            const i = for (hardware, 0..) |h, i| {
                if (h == null) break i;
            } else return error.NoFreeDebugRegister;
            bp.dr_index = @intCast(i);
            @atomicStore(?*Breakpoint, &hardware[i], bp, .release);
        } else {
            software.append(&bp.node);
        }
        if (count == 0 and veh == null) veh = ntdll.RtlAddVectoredExceptionHandler(1, &handler);
        count += 1;
    }

    fn remove(bp: *Breakpoint) void {
        lock.lock();
        defer lock.unlock();
        if (bp.kind == .hardware) {
            if (bp.dr_index) |i| @atomicStore(?*Breakpoint, &hardware[i], null, .release);
            bp.dr_index = null;
        } else {
            software.remove(&bp.node);
        }
        count -= 1;
        if (count == 0) if (veh) |h| {
            _ = ntdll.RtlRemoveVectoredExceptionHandler(h);
            veh = null;
        };
    }

    fn findSoftware(address: usize) ?*Breakpoint {
        lock.lock();
        defer lock.unlock();
        var it = software.first;
        while (it) |n| : (it = n.next) {
            const bp: *Breakpoint = @fieldParentPtr("node", n);
            if (bp.address == address) return bp;
        }
        return null;
    }

    fn handler(info: *windows.EXCEPTION_POINTERS) callconv(.winapi) c_long {
        const rec = info.ExceptionRecord;
        const ctx = info.ContextRecord;
        switch (rec.ExceptionCode) {
            nt.EXCEPTION_BREAKPOINT => {
                const addr = @intFromPtr(rec.ExceptionAddress);
                const bp = findSoftware(addr) orelse return nt.EXCEPTION_CONTINUE_SEARCH;
                if (thread.ip(ctx) == addr + 1) thread.setIp(ctx, addr);
                bp.handle(ctx);
                return nt.EXCEPTION_CONTINUE_EXECUTION;
            },
            nt.EXCEPTION_SINGLE_STEP => {
                const dr6: usize = @intCast(ctx.Dr6);
                for (0..4) |i| {
                    if (dr6 & (@as(usize, 1) << @intCast(i)) == 0) continue;
                    const bp = @atomicLoad(?*Breakpoint, &hardware[i], .acquire) orelse continue;
                    ctx.Dr6 = 0;
                    bp.handle(ctx);
                    return nt.EXCEPTION_CONTINUE_EXECUTION;
                }
                return nt.EXCEPTION_CONTINUE_SEARCH;
            },
            else => return nt.EXCEPTION_CONTINUE_SEARCH,
        }
    }
};

fn setDr(ctx: *windows.CONTEXT, bp: *const Breakpoint, on: bool) void {
    const i: u5 = bp.dr_index.?;
    const addr: @TypeOf(ctx.Dr0) = if (on) @intCast(bp.address) else 0;
    switch (i) {
        0 => ctx.Dr0 = addr,
        1 => ctx.Dr1 = addr,
        2 => ctx.Dr2 = addr,
        3 => ctx.Dr3 = addr,
        else => unreachable,
    }
    var dr7: usize = @intCast(ctx.Dr7);
    const mask: usize = (@as(usize, 1) << (i * 2)) | (@as(usize, 0xF) << (16 + i * 4));
    dr7 &= ~mask;
    if (on) {
        dr7 |= @as(usize, 1) << (i * 2);
        dr7 |= @as(usize, @backingInt(bp.condition)) << (16 + i * 4);
        dr7 |= @as(usize, @backingInt(bp.size)) << (18 + i * 4);
    }
    ctx.Dr7 = @intCast(dr7);
}

fn applyToThread(t: thread.Thread, bp: *const Breakpoint, on: bool, is_self: bool) Error!void {
    if (!is_self) _ = try t.@"suspend"();
    defer if (!is_self) {
        _ = t.@"resume"() catch {};
    };
    var ctx: windows.CONTEXT = undefined;
    try t.getContext(&ctx, nt.CONTEXT_FLAGS.DEBUG_REGISTERS);
    setDr(&ctx, bp, on);
    ctx.ContextFlags = nt.CONTEXT_FLAGS.DEBUG_REGISTERS;
    try t.setContext(&ctx);
}

fn applyDebugRegister(bp: *Breakpoint, on: bool) Error!void {
    switch (bp.scope) {
        .current_thread => try applyToThread(thread.Thread.current(), bp, on, true),
        .all_threads => {
            const snap = try nt.ProcessSnapshot.take();
            defer snap.deinit();
            const p = snap.find(windows.GetCurrentProcessId()) orelse return error.NotFound;
            const self_id = windows.GetCurrentThreadId();
            for (p.threads()) |info| {
                const id: u32 = @intCast(@intFromPtr(info.ClientId.UniqueThread));
                if (id == self_id) {
                    try applyToThread(thread.Thread.current(), bp, on, true);
                    continue;
                }
                const t = thread.Thread.open(id, thread.Access.suspend_resume_context) catch continue;
                defer t.close();
                applyToThread(t, bp, on, false) catch {};
            }
        },
    }
}
