//! Threads: open/suspend/resume, contexts, enumeration and "freeze the rest
//! of the process" for safe code patching.

const std = @import("std");
const windows = std.os.windows;
const ntdll = windows.ntdll;
const nt = @import("nt.zig");

pub const Error = nt.Error;
/// CPU context (`std.os.windows.CONTEXT`).
pub const Context = windows.CONTEXT;
/// `ContextFlags` values for `Thread.getContext`.
pub const context_flags = nt.CONTEXT_FLAGS;

/// Access masks for `Thread.open`.
pub const Access = struct {
    /// Every thread right.
    pub const all = windows.ACCESS_MASK.Specific.Thread.ALL_ACCESS;
    /// Enough to suspend, resume and read/write the context.
    pub const suspend_resume_context: windows.ACCESS_MASK = .{ .SPECIFIC = .{ .THREAD = .{
        .SUSPEND_RESUME = true,
        .GET_CONTEXT = true,
        .SET_CONTEXT = true,
        .QUERY_LIMITED_INFORMATION = true,
    } } };
};

/// A thread handle plus id. `close` releases owned handles.
pub const Thread = struct {
    handle: windows.HANDLE,
    id: u32,
    owned: bool = true,

    /// The calling thread (pseudo handle, nothing to close).
    pub fn current() Thread {
        return .{ .handle = windows.GetCurrentThread(), .id = windows.GetCurrentThreadId(), .owned = false };
    }

    /// Opens a thread by id.
    pub fn open(id: u32, access: windows.ACCESS_MASK) Error!Thread {
        var h: windows.HANDLE = undefined;
        const cid: windows.CLIENT_ID = .{ .UniqueProcess = null, .UniqueThread = @ptrFromInt(id) };
        const oa = nt.objectAttributes();
        try nt.check(ntdll.NtOpenThread(&h, access, &oa, &cid));
        return .{ .handle = h, .id = id };
    }

    /// Closes the handle if it was opened by `open`.
    pub fn close(t: Thread) void {
        if (t.owned) windows.CloseHandle(t.handle);
    }

    /// Returns the previous suspend count.
    pub fn @"suspend"(t: Thread) Error!u32 {
        var prev: u32 = 0;
        try nt.check(nt.NtSuspendThread(t.handle, &prev));
        return prev;
    }

    /// Returns the previous suspend count.
    pub fn @"resume"(t: Thread) Error!u32 {
        var prev: u32 = 0;
        try nt.check(ntdll.NtResumeThread(t.handle, &prev));
        return prev;
    }

    /// Reads the parts of the context selected by `flags` (`context_flags`).
    /// Suspend other threads first; the current thread may read its own context.
    pub fn getContext(t: Thread, ctx: *Context, flags: u32) Error!void {
        ctx.ContextFlags = flags;
        try nt.check(nt.NtGetContextThread(t.handle, ctx));
    }

    /// Writes the parts of the context selected by `ctx.ContextFlags`.
    pub fn setContext(t: Thread, ctx: *const Context) Error!void {
        try nt.check(nt.NtSetContextThread(t.handle, ctx));
    }

    /// Waits for the thread to exit. `timeout_ns == null` waits forever.
    pub fn wait(t: Thread, timeout_ns: ?u64) Error!void {
        var timeout: i64 = undefined;
        const ptr: ?*const i64 = if (timeout_ns) |ns| blk: {
            timeout = -@as(i64, @intCast(ns / 100));
            break :blk &timeout;
        } else null;
        switch (ntdll.NtWaitForSingleObject(t.handle, .FALSE, ptr)) {
            .SUCCESS => {},
            .TIMEOUT => return error.Timeout,
            else => |s| return nt.check(s),
        }
    }

    /// Exit status of a finished thread.
    pub fn exitCode(t: Thread) Error!u32 {
        var info: windows.THREAD.BASIC_INFORMATION = undefined;
        try nt.check(ntdll.NtQueryInformationThread(t.handle, .BasicInformation, &info, @sizeOf(@TypeOf(info)), null));
        return @backingInt(info.ExitStatus);
    }
};

/// Instruction pointer of a context (Rip / Eip).
pub fn ip(ctx: *const Context) usize {
    return if (nt.is_64) ctx.Rip else ctx.Eip;
}

/// Sets the instruction pointer of a context.
pub fn setIp(ctx: *Context, value: usize) void {
    if (nt.is_64) ctx.Rip = value else ctx.Eip = value;
}

/// Stack pointer of a context (Rsp / Esp).
pub fn sp(ctx: *const Context) usize {
    return if (nt.is_64) ctx.Rsp else ctx.Esp;
}

/// Thread ids of a process (`null` means the current process).
pub fn list(gpa: std.mem.Allocator, pid: ?u32) (Error || std.mem.Allocator.Error)![]u32 {
    const snap = try nt.ProcessSnapshot.take();
    defer snap.deinit();
    const p = snap.find(pid orelse windows.GetCurrentProcessId()) orelse return error.NotFound;
    const threads = p.threads();
    const out = try gpa.alloc(u32, threads.len);
    for (threads, out) |t, *o| o.* = @intCast(@intFromPtr(t.ClientId.UniqueThread));
    return out;
}

/// Suspends every other thread of the current process. Uses only the page
/// allocator so it never touches a heap lock a suspended thread might hold.
pub const Freezer = struct {
    threads: []Thread,
    count: usize,

    /// Suspends all threads of the current process except the caller.
    /// Threads created after the snapshot are not suspended.
    pub fn freeze() (Error || std.mem.Allocator.Error)!Freezer {
        const snap = try nt.ProcessSnapshot.take();
        defer snap.deinit();
        const self_id = windows.GetCurrentThreadId();
        const p = snap.find(windows.GetCurrentProcessId()) orelse return error.NotFound;
        const infos = p.threads();
        const threads = try std.heap.page_allocator.alloc(Thread, @max(infos.len, 1));
        var n: usize = 0;
        for (infos) |info| {
            const id: u32 = @intCast(@intFromPtr(info.ClientId.UniqueThread));
            if (id == self_id) continue;
            const t = Thread.open(id, Access.suspend_resume_context) catch continue;
            _ = t.@"suspend"() catch {
                t.close();
                continue;
            };
            threads[n] = t;
            n += 1;
        }
        return .{ .threads = threads, .count = n };
    }

    /// Calls `remap(ctx_ip) -> ?new_ip` for every frozen thread and moves the
    /// ones that need it.
    pub fn moveIps(f: *const Freezer, remap: anytype) void {
        for (f.threads[0..f.count]) |t| {
            var ctx: Context = undefined;
            t.getContext(&ctx, context_flags.CONTROL) catch continue;
            if (remap.map(ip(&ctx))) |new_ip| {
                setIp(&ctx, new_ip);
                t.setContext(&ctx) catch {};
            }
        }
    }

    /// Resumes and releases every frozen thread.
    pub fn thaw(f: *Freezer) void {
        for (f.threads[0..f.count]) |t| {
            _ = t.@"resume"() catch {};
            t.close();
        }
        std.heap.page_allocator.free(f.threads);
        f.count = 0;
    }
};
