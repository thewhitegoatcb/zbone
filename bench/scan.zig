//! Pattern scanner benchmark.
//!
//!   zig build bench -Doptimize=ReleaseFast -- [files...]
//!
//! PE files contribute their executable sections; other files are used
//! whole. Without arguments the benchmark scans its own executable.

const std = @import("std");
const zb = @import("zbone");

fn ms(io: std.Io, t0: std.Io.Timestamp) f64 {
    return @as(f64, @floatFromInt(t0.untilNow(io, .awake).toNanoseconds())) / 1e6;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();
    var args = try init.minimal.args.toSlice(arena);
    if (args.len < 2) {
        const self = try std.process.executablePathAlloc(io, arena);
        args = try arena.dupe([:0]const u8, &.{ args[0], self });
    }

    var corpus: std.ArrayList(u8) = .empty;
    defer corpus.deinit(gpa);
    for (args[1..]) |path| {
        const data = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 30));
        defer gpa.free(data);
        if (zb.pe.Image.init(data, false)) |img| {
            for (img.sections()) |*s| if (s.flags.MEM_EXECUTE) try corpus.appendSlice(gpa, img.sectionData(s));
        } else |_| try corpus.appendSlice(gpa, data);
    }
    const hay = corpus.items;
    if (hay.len < 4096) return error.CorpusTooSmall;
    std.debug.print("corpus: {d:.1} MiB, vector width {d}\n", .{
        @as(f64, @floatFromInt(hay.len)) / (1 << 20),
        std.simd.suggestVectorLength(u8) orelse 16,
    });

    // 64 signatures of 16 bytes sampled from the corpus, half with a rel32
    // wildcard run, plus the same signatures broken so they never match.
    var prng: std.Random.DefaultPrng = .init(42);
    const rand = prng.random();
    const n = 64;
    var present: [n]zb.Pattern = undefined;
    var absent: [n]zb.Pattern = undefined;
    defer for (present ++ absent) |p| p.deinit(gpa);
    for (0..n) |k| {
        const at = rand.uintLessThan(usize, hay.len - 16);
        for ([_]*zb.Pattern{ &present[k], &absent[k] }, 0..) |out, broken| {
            var buf: [64]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            for (0..16) |j| {
                const b = if (broken == 1 and j == 15) hay[at + j] ^ 0x5A else hay[at + j];
                if (j != 15 and k % 2 == 0 and j >= 3 and j < 7) try w.writeAll("?? ") else try w.print("{X:0>2} ", .{b});
            }
            out.* = try zb.Pattern.parseAlloc(gpa, w.buffered());
        }
    }

    var sink: usize = 0;
    var t = std.Io.Timestamp.now(io, .awake);
    for (absent) |p| sink +%= p.find(hay) orelse 1;
    const full = ms(io, t);
    std.debug.print("find, signature absent:      {d:8.2} GB/s\n", .{@as(f64, @floatFromInt(hay.len * n)) / (full * 1e6)});
    std.mem.doNotOptimizeAway(sink);

    t = std.Io.Timestamp.now(io, .awake);
    for (present) |p| sink +%= p.findUnique(hay) catch 1;
    std.debug.print("findUnique x{d}:             {d:8.2} ms\n", .{ n, ms(io, t) });

    var matches: [n]zb.pattern.Match = undefined;
    t = std.Io.Timestamp.now(io, .awake);
    zb.pattern.scanMany(&present, hay, &matches, 2);
    std.debug.print("scanMany x{d} (one pass):    {d:8.2} ms\n", .{ n, ms(io, t) });

    t = std.Io.Timestamp.now(io, .awake);
    try zb.pattern.scanManyParallel(gpa, &present, hay, &matches, 2, null);
    std.debug.print("scanManyParallel x{d}:       {d:8.2} ms ({d} cpus)\n", .{ n, ms(io, t), std.Thread.getCpuCount() catch 1 });
}
