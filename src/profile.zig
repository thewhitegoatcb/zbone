//! Function-level profiling on top of `Detour` and `wrap`.
//!
//! ```zig
//! const P = zbone.profile.Probe(@TypeOf(update), "update");
//! try P.install(&update);
//! defer P.uninstall();
//! ...
//! const s = P.stats.summary();
//! ```

const std = @import("std");
const windows = std.os.windows;
const nt = @import("nt.zig");
const Detour = @import("hook/detour.zig").Detour;
const wrap = @import("hook/wrap.zig").wrap;

/// High resolution timestamp (QueryPerformanceCounter ticks).
pub fn ticks() u64 {
    var v: i64 = 0;
    _ = windows.ntdll.RtlQueryPerformanceCounter(&v);
    return @intCast(v);
}

/// Ticks per second.
pub fn frequency() u64 {
    const S = struct {
        var cached: u64 = 0;
    };
    if (S.cached == 0) {
        var v: i64 = 0;
        _ = windows.ntdll.RtlQueryPerformanceFrequency(&v);
        S.cached = @intCast(v); // racing writers store the same value
    }
    return S.cached;
}

/// Converts performance counter ticks to nanoseconds.
pub fn ticksToNs(t: u64) u64 {
    const f = frequency();
    return @intCast(@as(u128, t) * std.time.ns_per_s / f);
}

/// Call statistics. Times are inclusive (callees count). Lock-free on
/// x86-64; 32-bit x86 has no 64-bit atomics in Zig, so it takes a lock.
pub const Stats = struct {
    calls: u64 = 0,
    total: u64 = 0,
    min: u64 = std.math.maxInt(u64),
    max: u64 = 0,
    lock: if (lock_free) void else nt.Lock = if (lock_free) {} else .{},

    const lock_free = @sizeOf(usize) == 8;

    /// Adds one call that took `elapsed_ticks`.
    pub fn record(s: *Stats, elapsed_ticks: u64) void {
        if (lock_free) {
            _ = @atomicRmw(u64, &s.calls, .Add, 1, .monotonic);
            _ = @atomicRmw(u64, &s.total, .Add, elapsed_ticks, .monotonic);
            _ = @atomicRmw(u64, &s.min, .Min, elapsed_ticks, .monotonic);
            _ = @atomicRmw(u64, &s.max, .Max, elapsed_ticks, .monotonic);
        } else {
            s.lock.lock();
            defer s.lock.unlock();
            s.calls += 1;
            s.total += elapsed_ticks;
            s.min = @min(s.min, elapsed_ticks);
            s.max = @max(s.max, elapsed_ticks);
        }
    }

    /// Clears all counters.
    pub fn reset(s: *Stats) void {
        if (!lock_free) s.lock.lock();
        defer if (!lock_free) s.lock.unlock();
        s.* = .{};
    }

    fn load(s: *const Stats) [4]u64 {
        if (lock_free) return .{
            @atomicLoad(u64, &s.calls, .monotonic),
            @atomicLoad(u64, &s.total, .monotonic),
            @atomicLoad(u64, &s.min, .monotonic),
            @atomicLoad(u64, &s.max, .monotonic),
        };
        const m: *Stats = @constCast(s);
        m.lock.lock();
        defer m.lock.unlock();
        return .{ s.calls, s.total, s.min, s.max };
    }

    /// Point-in-time view of `Stats` in nanoseconds. Prints with `{f}`.
    pub const Summary = struct {
        calls: u64,
        total_ns: u64,
        min_ns: u64,
        max_ns: u64,
        avg_ns: u64,

        pub fn format(s: Summary, w: *std.Io.Writer) std.Io.Writer.Error!void {
            try w.print("calls={d} total=", .{s.calls});
            try writeDuration(w, s.total_ns);
            try w.writeAll(" avg=");
            try writeDuration(w, s.avg_ns);
            try w.writeAll(" min=");
            try writeDuration(w, s.min_ns);
            try w.writeAll(" max=");
            try writeDuration(w, s.max_ns);
        }
    };

    fn writeDuration(w: *std.Io.Writer, ns: u64) std.Io.Writer.Error!void {
        const units = [_]struct { div: u64, name: []const u8 }{
            .{ .div = std.time.ns_per_s, .name = "s" },
            .{ .div = std.time.ns_per_ms, .name = "ms" },
            .{ .div = std.time.ns_per_us, .name = "us" },
        };
        for (units) |u| {
            if (ns >= u.div) return w.print("{d}.{d:0>3}{s}", .{ ns / u.div, ns % u.div * 1000 / u.div, u.name });
        }
        try w.print("{d}ns", .{ns});
    }

    /// Snapshot of the counters.
    pub fn summary(s: *const Stats) Summary {
        const v = s.load();
        const calls = v[0];
        const total = ticksToNs(v[1]);
        return .{
            .calls = calls,
            .total_ns = total,
            .min_ns = if (calls == 0) 0 else ticksToNs(v[2]),
            .max_ns = ticksToNs(v[3]),
            .avg_ns = if (calls == 0) 0 else total / calls,
        };
    }
};

/// A timing probe for one function. `id` only makes the type unique, so
/// several functions with the same signature can be probed at once.
pub fn Probe(comptime F: type, comptime id: anytype) type {
    const R = @typeInfo(F).@"fn".return_type.?;
    return struct {
        /// The `id` the probe was created with.
        pub const tag = id;
        /// Statistics for every call made while installed.
        pub var stats: Stats = .{};
        var hook: Detour(F) = undefined;
        var installed = false;

        /// Hooks `target` and starts timing calls.
        pub fn install(target: *const F) !void {
            return installAddress(@intFromPtr(target));
        }

        /// Hooks the function at a raw address.
        pub fn installAddress(target: usize) !void {
            if (installed) return error.AlreadyEnabled;
            hook = try .initAddress(target, wrap(F, handler), .{});
            errdefer hook.deinit();
            try hook.enable();
            installed = true;
        }

        /// Removes the hook. Stats are kept.
        pub fn uninstall() void {
            if (!installed) return;
            hook.deinit();
            installed = false;
        }

        fn handler(args: std.meta.ArgsTuple(F)) R {
            const t0 = ticks();
            defer stats.record(ticks() - t0);
            return @call(.auto, hook.original, args);
        }
    };
}
