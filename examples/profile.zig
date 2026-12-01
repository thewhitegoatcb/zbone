//! Profiling a function in the current process with a timing detour.
//! Mark functions you want to probe `noinline` so every call goes through
//! the hooked entry point.
const std = @import("std");
const zb = @import("zbone");

noinline fn work(n: u32) callconv(.c) u64 {
    var acc: u64 = 0;
    var i: u32 = 0;
    while (i < n) : (i += 1) acc +%= std.hash.Wyhash.hash(i, std.mem.asBytes(&i));
    return acc;
}

const WorkProbe = zb.profile.Probe(@TypeOf(work), "work");

pub fn main() !void {
    try WorkProbe.install(&work);
    defer WorkProbe.uninstall();

    var f: *const @TypeOf(work) = &work;
    std.mem.doNotOptimizeAway(&f);
    var sum: u64 = 0;
    for (0..100) |i| sum +%= f(@intCast(1000 + i * 100));
    std.mem.doNotOptimizeAway(sum);

    std.debug.print("work: {f}\n", .{WorkProbe.stats.summary()});
}
