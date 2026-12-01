//! IDA-style byte patterns: `"48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?"`.
//!
//! Tokens are separated by whitespace. A token is either two hex digits, `?`
//! or `??` (any byte), or a nibble mask such as `4?` / `?F`.
//!
//! `parse` runs at compile time and errors are compile errors; the returned
//! `Pattern` points at static data. `parseAlloc` is the runtime equivalent.
//!
//! ## Search
//!
//! Each pattern picks up to two anchor bytes, the ones least likely to occur
//! according to byte frequencies measured over x86/x64 code (exact bytes
//! and nibble masks both qualify). The scanner tests both anchors for a
//! whole SIMD vector of positions per iteration and fully verifies only the
//! positions where both hit, 8 bytes at a time.
//!
//! The vector width follows the compile target: 16 bytes for the default
//! x86-64 baseline (SSE2), 32 with AVX2 (`-mcpu=x86_64_v3` or `native`), 64
//! with AVX-512. There is no run-time CPU dispatch, so build for the CPUs
//! you target to get the wider scan.
//!
//! `scanMany` / `findEach` / `findEachUnique` search for many patterns in
//! one pass, block by block, so the data is read from memory once.

const std = @import("std");

pub const ParseError = error{ InvalidToken, EmptyPattern, NoFixedByte };

/// Errors of the `*Unique` scans: the pattern must match exactly once.
pub const UniqueError = error{ NotFound, MultipleMatches };

const vec_len = std.simd.suggestVectorLength(u8) orelse 16;
const Vec = @Vector(vec_len, u8);
const Bits = @Int(.unsigned, vec_len);

/// A byte the scanner filters candidates on.
pub const Anchor = struct {
    offset: u32,
    mask: u8,
    value: u8,
};

/// A byte pattern with per-byte masks. Create with `parse` (comptime),
/// `fromCodeMask` (comptime) or `Pattern.parseAlloc` (runtime).
pub const Pattern = struct {
    /// Expected bytes, masked and bitwise inverted (`~byte & mask`). Storing
    /// them inverted means a pattern compiled into a module never matches its
    /// own data, which would otherwise break `findUnique` on that module.
    /// Use `byte` to read the expected value.
    inverted: []const u8,
    /// Per-byte mask: 0xFF exact, 0x00 wildcard, 0xF0 / 0x0F nibble.
    masks: []const u8,
    /// Candidate filters, rarest first; `anchor_count` of them are valid.
    anchors: [2]Anchor,
    anchor_count: u2,

    /// Pattern length in bytes.
    pub fn len(p: Pattern) usize {
        return p.masks.len;
    }

    /// Expected value of byte `i` (wildcarded bits read as 0).
    pub fn byte(p: Pattern, i: usize) u8 {
        return ~p.inverted[i] & p.masks[i];
    }

    /// True if `data` starts with the pattern.
    pub fn matches(p: Pattern, data: []const u8) bool {
        if (data.len < p.len()) return false;
        return p.matchesAt(data.ptr);
    }

    /// Compares 8 bytes at a time. `data` must have `len()` readable bytes.
    fn matchesAt(p: Pattern, data: [*]const u8) bool {
        const n = p.len();
        var j: usize = 0;
        while (j + 8 <= n) : (j += 8) {
            const d = std.mem.readInt(u64, data[j..][0..8], .little);
            const m = std.mem.readInt(u64, p.masks[j..][0..8], .little);
            const b = std.mem.readInt(u64, p.inverted[j..][0..8], .little);
            if (~d & m != b) return false;
        }
        while (j < n) : (j += 1) {
            if (~data[j] & p.masks[j] != p.inverted[j]) return false;
        }
        return true;
    }

    /// Offset of the first match in `haystack`.
    pub fn find(p: Pattern, haystack: []const u8) ?usize {
        return p.findPos(haystack, 0);
    }

    /// Offset of the first match at or after `start`.
    pub fn findPos(p: Pattern, haystack: []const u8, start: usize) ?usize {
        if (haystack.len < p.len()) return null;
        return p.findRange(haystack, start, haystack.len - p.len() + 1);
    }

    /// First match starting in `[start, stop)`. Requires
    /// `stop <= haystack.len - len() + 1`.
    pub fn findRange(p: Pattern, haystack: []const u8, start: usize, stop: usize) ?usize {
        std.debug.assert(stop + p.len() <= haystack.len + 1);
        return switch (p.anchor_count) {
            0 => if (start < stop) start else null,
            1 => p.search(1, haystack, start, stop),
            2 => p.search(2, haystack, start, stop),
            3 => unreachable,
        };
    }

    fn search(p: Pattern, comptime k: comptime_int, haystack: []const u8, start: usize, stop: usize) ?usize {
        const h = haystack.ptr;
        var i = start;
        // A full vector of start positions fits while i + vec_len <= stop;
        // the farthest load then ends at stop - 1 + len - 1 < haystack.len.
        if (i + vec_len <= stop) {
            const end = stop - vec_len + 1;
            outer: while (true) {
                // Tight filter loop; candidates are verified outside it so
                // the hot path stays small (load, and, compare per anchor).
                var bits = p.anchorBits(k, h + i);
                while (bits == 0) {
                    i += vec_len;
                    if (i >= end) break :outer;
                    bits = p.anchorBits(k, h + i);
                }
                while (bits != 0) : (bits &= bits - 1) {
                    const c = i + @ctz(bits);
                    if (p.matchesAt(h + c)) return c;
                }
                i += vec_len;
                if (i >= end) break;
            }
        }
        while (i < stop) : (i += 1) {
            if (p.matchesAt(h + i)) return i;
        }
        return null;
    }

    /// Bit j is set if the first `k` anchors all hit for the start position
    /// `at + j`.
    inline fn anchorBits(p: Pattern, comptime k: comptime_int, at: [*]const u8) Bits {
        const a0 = p.anchors[0];
        const x0: Vec = at[a0.offset..][0..vec_len].*;
        var hit = (x0 & @as(Vec, @splat(a0.mask))) == @as(Vec, @splat(a0.value));
        if (k == 2) {
            const a1 = p.anchors[1];
            const x1: Vec = at[a1.offset..][0..vec_len].*;
            hit = hit & ((x1 & @as(Vec, @splat(a1.mask))) == @as(Vec, @splat(a1.value)));
        }
        return @bitCast(hit);
    }

    /// Offset of the only match in `haystack`. Fails if there is no match or
    /// more than one (overlapping matches count), so a signature that has
    /// become ambiguous is caught instead of silently picking the first hit.
    pub fn findUnique(p: Pattern, haystack: []const u8) UniqueError!usize {
        const first = p.find(haystack) orelse return error.NotFound;
        if (p.findPos(haystack, first + 1) != null) return error.MultipleMatches;
        return first;
    }

    /// Iterates every match (overlapping matches included).
    pub fn iterator(p: Pattern, haystack: []const u8) Iterator {
        return .{ .pattern = p, .haystack = haystack };
    }

    /// Yields successive match offsets.
    pub const Iterator = struct {
        pattern: Pattern,
        haystack: []const u8,
        pos: usize = 0,

        pub fn next(it: *Iterator) ?usize {
            const off = it.pattern.findPos(it.haystack, it.pos) orelse return null;
            it.pos = off + 1;
            return off;
        }
    };

    /// Like `find` but returns the address of the match inside a memory range.
    pub fn findIn(p: Pattern, base: usize, size: usize) ?usize {
        const mem: [*]const u8 = @ptrFromInt(base);
        return if (p.find(mem[0..size])) |off| base + off else null;
    }

    /// Like `findUnique` but returns the address inside a memory range.
    pub fn findUniqueIn(p: Pattern, base: usize, size: usize) UniqueError!usize {
        const mem: [*]const u8 = @ptrFromInt(base);
        return base + try p.findUnique(mem[0..size]);
    }

    /// Parses a pattern at runtime. Free with `deinit`.
    pub fn parseAlloc(gpa: std.mem.Allocator, str: []const u8) (ParseError || std.mem.Allocator.Error)!Pattern {
        const n = try count(str);
        const bytes = try gpa.alloc(u8, n);
        errdefer gpa.free(bytes);
        const masks = try gpa.alloc(u8, n);
        errdefer gpa.free(masks);
        try parseInto(str, bytes, masks);
        return build(bytes, masks);
    }

    /// Frees a pattern created by `parseAlloc`.
    pub fn deinit(p: Pattern, gpa: std.mem.Allocator) void {
        gpa.free(p.inverted);
        gpa.free(p.masks);
    }

    /// Prints in IDA syntax (`48 8B ?? 4?`).
    pub fn format(p: Pattern, w: *std.Io.Writer) std.Io.Writer.Error!void {
        for (p.masks, 0..) |m, i| {
            const b = p.byte(i);
            if (i != 0) try w.writeByte(' ');
            const hex = "0123456789ABCDEF";
            try w.writeByte(if (m & 0xF0 != 0) hex[b >> 4] else '?');
            try w.writeByte(if (m & 0x0F != 0) hex[b & 0xF] else '?');
        }
    }
};

/// Parses an IDA-style pattern at compile time.
pub fn parse(comptime str: []const u8) Pattern {
    return comptime blk: {
        @setEvalBranchQuota(20_000 + str.len * 2000);
        const n = count(str) catch |e| @compileError("invalid pattern \"" ++ str ++ "\": " ++ @errorName(e));
        var bytes: [n]u8 = undefined;
        var masks: [n]u8 = undefined;
        parseInto(str, &bytes, &masks) catch |e| @compileError("invalid pattern \"" ++ str ++ "\": " ++ @errorName(e));
        break :blk finalize(n, bytes, masks);
    };
}

/// Builds a pattern from code-style byte string and mask (`"\x48\x8B\x00", "xx?"`).
pub fn fromCodeMask(comptime bytes: []const u8, comptime mask: []const u8) Pattern {
    if (bytes.len != mask.len) @compileError("pattern bytes and mask differ in length");
    return comptime blk: {
        @setEvalBranchQuota(20_000 + bytes.len * 2000);
        var b: [bytes.len]u8 = undefined;
        var m: [bytes.len]u8 = undefined;
        for (bytes, mask, 0..) |v, c, i| {
            m[i] = switch (c) {
                'x' => 0xFF,
                '?' => 0x00,
                else => @compileError("mask must contain only 'x' and '?'"),
            };
            b[i] = v & m[i];
        }
        break :blk finalize(bytes.len, b, m);
    };
}

fn finalize(comptime n: usize, bytes: [n]u8, masks: [n]u8) Pattern {
    var b = bytes;
    const p = build(&b, &masks);
    const fb = b;
    const fm = masks;
    return .{ .inverted = &fb, .masks = &fm, .anchors = p.anchors, .anchor_count = p.anchor_count };
}

/// Picks anchors and inverts `bytes` in place.
fn build(bytes: []u8, masks: []const u8) Pattern {
    var p: Pattern = .{ .inverted = bytes, .masks = masks, .anchors = undefined, .anchor_count = 0 };
    var cost: [2]u32 = .{ std.math.maxInt(u32), std.math.maxInt(u32) };
    var candidates: usize = 0;
    for (bytes, masks, 0..) |b, m, i| {
        if (m == 0) continue;
        candidates += 1;
        const c = matchProbability(b, m);
        const a: Anchor = .{ .offset = @intCast(i), .mask = m, .value = b };
        if (c < cost[0]) {
            cost[1] = cost[0];
            p.anchors[1] = p.anchors[0];
            cost[0] = c;
            p.anchors[0] = a;
        } else if (c < cost[1]) {
            cost[1] = c;
            p.anchors[1] = a;
        }
    }
    p.anchor_count = @intCast(@min(2, candidates));
    if (p.anchor_count == 1) p.anchors[1] = p.anchors[0];
    for (bytes, masks) |*b, m| b.* = ~b.* & m;
    return p;
}

/// Probability (per 65536) that a random code byte satisfies `b & m == v`.
fn matchProbability(v: u8, m: u8) u32 {
    if (m == 0xFF) return byte_frequency[v];
    var sum: u32 = 0;
    for (0..256) |x| {
        if (@as(u8, @intCast(x)) & m == v) sum += byte_frequency[x];
    }
    return sum;
}

/// Byte frequencies per 65536 bytes, measured over the executable sections of
/// 1431 x86 and x64 PE images (134 MB of code).
const byte_frequency = [256]u16{
    9666, 1092, 515, 449, 1134, 488, 220, 217, 924, 155, 111, 90, 484, 254, 80, 1764, // 00
    1172, 149, 49, 69, 278, 314, 50, 38, 254, 44, 38, 35, 182, 43, 31, 271, // 10
    321, 38, 49, 34, 2559, 87, 187, 24, 260, 96, 31, 41, 86, 37, 171, 31, // 20
    221, 300, 29, 56, 111, 39, 22, 26, 198, 168, 31, 59, 99, 54, 29, 32, // 30
    356, 500, 109, 202, 1444, 632, 98, 79, 1916, 210, 50, 64, 784, 203, 43, 35, // 40
    284, 93, 53, 158, 302, 340, 117, 102, 144, 70, 37, 145, 209, 282, 143, 109, // 50
    119, 33, 28, 42, 64, 59, 510, 24, 123, 30, 23, 28, 71, 24, 38, 82, // 60
    106, 32, 56, 50, 431, 355, 96, 40, 99, 33, 49, 47, 123, 114, 55, 46, // 70
    276, 135, 50, 978, 545, 772, 48, 58, 156, 2702, 23, 1917, 89, 1161, 47, 32, // 80
    2733, 29, 28, 31, 101, 59, 24, 27, 63, 24, 20, 20, 57, 43, 21, 21, // 90
    79, 46, 20, 25, 43, 21, 18, 18, 78, 22, 22, 23, 48, 21, 19, 48, // A0
    67, 22, 20, 22, 160, 34, 227, 118, 245, 132, 123, 42, 62, 42, 44, 44, // B0
    601, 278, 234, 382, 197, 48, 148, 879, 130, 252, 77, 67, 83, 33, 49, 37, // C0
    195, 81, 168, 74, 54, 36, 64, 51, 201, 206, 57, 98, 63, 73, 54, 37, // D0
    189, 56, 58, 39, 89, 124, 32, 28, 756, 435, 55, 192, 424, 44, 47, 58, // E0
    193, 89, 95, 208, 109, 32, 276, 77, 249, 115, 117, 109, 198, 151, 284, 2826, // F0
};

// ---- many patterns in one pass ----

/// Per-pattern result of `scanMany`.
pub const Match = struct {
    /// Position (plus `base`) of the first match.
    first: ?usize = null,
    /// Matches seen, saturating at the scan's `limit`.
    count: usize = 0,
};

/// Bytes scanned for every pattern before moving on, sized to stay in L1/L2.
pub const block_size = 32 * 1024;

/// Scans `haystack` once for all `patterns`, block by block. `results[i]`
/// receives pattern `i`'s first match and match count; a pattern stops being
/// searched once its count reaches `limit` (1: first match only, 2: enough to
/// tell unique from ambiguous, `maxInt(usize)`: count everything).
pub fn scanMany(patterns: []const Pattern, haystack: []const u8, results: []Match, limit: usize) void {
    @memset(results, .{});
    scanManyAt(patterns, haystack, 0, haystack.len, results, limit);
}

/// Accumulating form of `scanMany` for data scanned in pieces (sections,
/// chunks of remote memory). Only matches starting before `max_start` are
/// taken, so overlapping pieces are not counted twice; recorded positions
/// are offset by `base`. `results` is not reset.
pub fn scanManyAt(patterns: []const Pattern, haystack: []const u8, base: usize, max_start: usize, results: []Match, limit: usize) void {
    std.debug.assert(patterns.len == results.len);
    var pending: usize = 0;
    for (patterns, results) |p, r| pending += @intFromBool(r.count < limit and p.len() <= haystack.len);
    var pos: usize = 0;
    while (pos < max_start and pending > 0) : (pos += block_size) {
        for (patterns, results) |p, *r| {
            if (r.count >= limit or p.len() > haystack.len) continue;
            const stop = @min(pos + block_size, max_start, haystack.len - p.len() + 1);
            var i = pos;
            while (i < stop) {
                const hit = p.findRange(haystack, i, stop) orelse break;
                if (r.first == null) r.first = base + hit;
                r.count += 1;
                if (r.count >= limit) {
                    pending -= 1;
                    break;
                }
                i = hit + 1;
            }
        }
    }
}

/// `scanMany` split across threads. Worth it for large inputs or many
/// patterns; small inputs (< 1 MiB per thread) are scanned on the calling
/// thread. `threads == null` uses one thread per CPU.
pub fn scanManyParallel(
    gpa: std.mem.Allocator,
    patterns: []const Pattern,
    haystack: []const u8,
    results: []Match,
    limit: usize,
    threads: ?usize,
) (std.mem.Allocator.Error || std.Thread.SpawnError)!void {
    const min_piece = 1 << 20;
    const wanted = threads orelse (std.Thread.getCpuCount() catch 1);
    const n = @min(wanted, @max(1, haystack.len / min_piece), 64);
    if (n <= 1 or @import("builtin").single_threaded) return scanMany(patterns, haystack, results, limit);

    var max_len: usize = 1;
    for (patterns) |p| max_len = @max(max_len, p.len());
    const per_thread = try gpa.alloc(Match, patterns.len * n);
    defer gpa.free(per_thread);
    @memset(per_thread, .{});

    const Worker = struct {
        fn run(ps: []const Pattern, hay: []const u8, base: usize, max_start: usize, out: []Match, lim: usize) void {
            scanManyAt(ps, hay, base, max_start, out, lim);
        }
    };
    var handles: [64]std.Thread = undefined;
    var spawned: usize = 0;
    defer for (handles[0..spawned]) |t| t.join();
    const piece = haystack.len / n;
    for (0..n) |i| {
        // Thread i owns start positions [lo, hi); it may read max_len - 1 past hi.
        const lo = i * piece;
        const hi = if (i == n - 1) haystack.len else lo + piece;
        const slice = haystack[lo..@min(haystack.len, hi + max_len - 1)];
        const out = per_thread[i * patterns.len ..][0..patterns.len];
        if (i == n - 1) {
            Worker.run(patterns, slice, lo, hi - lo, out, limit);
        } else {
            handles[spawned] = try std.Thread.spawn(.{}, Worker.run, .{ patterns, slice, lo, hi - lo, out, limit });
            spawned += 1;
        }
    }
    for (handles[0..spawned]) |t| t.join();
    spawned = 0;

    // Pieces are in address order, so the first piece with a match has the
    // first match.
    @memset(results, .{});
    for (0..n) |i| {
        for (results, per_thread[i * patterns.len ..][0..patterns.len]) |*r, m| {
            if (r.first == null) r.first = m.first;
            r.count = @min(limit, r.count +| m.count);
        }
    }
}

/// Copies a struct of patterns (`.{ .name = zbone.pat("..."), ... }`) into
/// an array in field order.
pub fn toArray(patterns: anytype) [fieldNames(@TypeOf(patterns)).len]Pattern {
    const names = comptime fieldNames(@TypeOf(patterns));
    var out: [names.len]Pattern = undefined;
    inline for (names, 0..) |name, i| out[i] = @field(patterns, name);
    return out;
}

/// A struct with the same field names as `Patterns`, every field of type `T`.
pub fn Results(comptime Patterns: type, comptime T: type) type {
    const names = fieldNames(Patterns);
    const types: [names.len]type = @splat(T);
    const attrs: [names.len]std.lang.Type.Struct.FieldAttributes = @splat(.{});
    return @Struct(.auto, null, names, &types, &attrs);
}

fn fieldNames(comptime T: type) []const [:0]const u8 {
    return switch (@typeInfo(T)) {
        .@"struct" => |s| s.field_names,
        else => @compileError("expected a struct of patterns, found " ++ @typeName(T)),
    };
}

/// Which pattern made a `*EachUnique` call fail.
pub const Diagnostic = struct {
    name: []const u8 = "",
    err: UniqueError = error.NotFound,
};

/// Builds the result of a first-match multi scan.
pub fn firstResults(comptime Patterns: type, matches: []const Match) Results(Patterns, ?usize) {
    var out: Results(Patterns, ?usize) = undefined;
    inline for (comptime fieldNames(Patterns), 0..) |name, i| @field(out, name) = matches[i].first;
    return out;
}

/// Builds the result of a unique-match multi scan (scanned with `limit >= 2`).
pub fn uniqueResults(comptime Patterns: type, matches: []const Match, diag: ?*Diagnostic) UniqueError!Results(Patterns, usize) {
    var out: Results(Patterns, usize) = undefined;
    inline for (comptime fieldNames(Patterns), 0..) |name, i| {
        const m = matches[i];
        if (m.count != 1) {
            const err: UniqueError = if (m.count == 0) error.NotFound else error.MultipleMatches;
            if (diag) |d| d.* = .{ .name = name, .err = err };
            return err;
        }
        @field(out, name) = m.first.?;
    }
    return out;
}

/// First match of each pattern in a struct of patterns, in one pass:
///
/// ```zig
/// const hits = zbone.pattern.findEach(.{
///     .update = zbone.pat("48 89 5C 24 ?? 57"),
///     .render = zbone.pat("40 53 48 83 EC 20"),
/// }, data);
/// if (hits.update) |off| ...
/// ```
pub fn findEach(patterns: anytype, haystack: []const u8) Results(@TypeOf(patterns), ?usize) {
    const arr = toArray(patterns);
    var matches: [arr.len]Match = undefined;
    scanMany(&arr, haystack, &matches, 1);
    return firstResults(@TypeOf(patterns), &matches);
}

/// Like `findEach` but every pattern must match exactly once. On failure
/// `diag` (if given) names the offending pattern.
pub fn findEachUnique(patterns: anytype, haystack: []const u8, diag: ?*Diagnostic) UniqueError!Results(@TypeOf(patterns), usize) {
    const arr = toArray(patterns);
    var matches: [arr.len]Match = undefined;
    scanMany(&arr, haystack, &matches, 2);
    return uniqueResults(@TypeOf(patterns), &matches, diag);
}

// ---- parsing ----

fn count(str: []const u8) ParseError!usize {
    var it = std.mem.tokenizeAny(u8, str, " \t\r\n");
    var n: usize = 0;
    while (it.next()) |_| n += 1;
    if (n == 0) return error.EmptyPattern;
    return n;
}

fn parseInto(str: []const u8, bytes: []u8, masks: []u8) ParseError!void {
    var it = std.mem.tokenizeAny(u8, str, " \t\r\n");
    var i: usize = 0;
    while (it.next()) |tok| : (i += 1) {
        if (std.mem.eql(u8, tok, "?") or std.mem.eql(u8, tok, "??")) {
            bytes[i] = 0;
            masks[i] = 0;
            continue;
        }
        if (tok.len != 2) return error.InvalidToken;
        const hi = try nibble(tok[0]);
        const lo = try nibble(tok[1]);
        masks[i] = (if (hi != null) @as(u8, 0xF0) else 0) | (if (lo != null) @as(u8, 0x0F) else 0);
        bytes[i] = (@as(u8, hi orelse 0) << 4) | (lo orelse 0);
    }
}

fn nibble(c: u8) ParseError!?u4 {
    return switch (c) {
        '?' => null,
        '0'...'9' => @intCast(c - '0'),
        'a'...'f' => @intCast(c - 'a' + 10),
        'A'...'F' => @intCast(c - 'A' + 10),
        else => error.InvalidToken,
    };
}

const testing = std.testing;

/// Reference implementation for cross-checking the vectorized search.
fn naiveFind(p: Pattern, haystack: []const u8, start: usize) ?usize {
    if (haystack.len < p.len()) return null;
    var i = start;
    while (i + p.len() <= haystack.len) : (i += 1) {
        for (0..p.len()) |j| {
            if (haystack[i + j] & p.masks[j] != p.byte(j)) break;
        } else return i;
    }
    return null;
}

test "comptime parse" {
    const p = comptime parse("48 8B 05 ?? ?? ?? ?? 4? ?5 c0");
    try testing.expectEqual(@as(usize, 10), p.len());
    for ([_]u8{ 0x48, 0x8B, 0x05, 0, 0, 0, 0, 0x40, 0x05, 0xC0 }, 0..) |b, i| try testing.expectEqual(b, p.byte(i));
    try testing.expectEqualSlices(u8, &.{ 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0xF0, 0x0F, 0xFF }, p.masks);
    try testing.expectEqual(@as(u2, 2), p.anchor_count);
    // 0x05 and 0xC0 are the rarest fixed bytes here.
    try testing.expectEqual(@as(u32, 2), p.anchors[0].offset);

    const data = [_]u8{ 0x90, 0x48, 0x8B, 0x05, 1, 2, 3, 4, 0x48, 0x85, 0xC0, 0x48, 0x8B, 0x05, 1, 2, 3, 4, 0x41, 0x15, 0xC0 };
    var it = p.iterator(&data);
    try testing.expectEqual(@as(?usize, 1), it.next());
    try testing.expectEqual(@as(?usize, 11), it.next());
    try testing.expectEqual(@as(?usize, null), it.next());
}

test "runtime parse and edge cases" {
    const p = try Pattern.parseAlloc(testing.allocator, " E8 ? ? ? ?  C3 ");
    defer p.deinit(testing.allocator);
    try testing.expectEqual(@as(?usize, 0), p.find(&.{ 0xE8, 1, 2, 3, 4, 0xC3 }));
    try testing.expectEqual(@as(?usize, null), p.find(&.{ 0xE8, 1, 2, 3, 4 }));
    try testing.expectEqual(@as(?usize, null), p.find(&.{ 0xE8, 1, 2, 3, 4, 0xC2 }));

    try testing.expectError(error.InvalidToken, Pattern.parseAlloc(testing.allocator, "4"));
    try testing.expectError(error.InvalidToken, Pattern.parseAlloc(testing.allocator, "GG"));
    try testing.expectError(error.EmptyPattern, Pattern.parseAlloc(testing.allocator, "   "));

    const wild = parse("? ? 03");
    try testing.expectEqual(@as(?usize, 0), wild.find(&.{ 3, 3, 3, 3 }));
    try testing.expectEqual(@as(?usize, 1), wild.find(&.{ 3, 3, 4, 3 }));
    const all_wild = parse("?? ??");
    try testing.expectEqual(@as(u2, 0), all_wild.anchor_count);
    try testing.expectEqual(@as(?usize, 0), all_wild.find(&.{ 1, 2 }));
    try testing.expectEqual(@as(?usize, null), all_wild.find(&.{1}));
    const nib_only = parse("?? 4? ?? ?F");
    try testing.expectEqual(@as(u2, 2), nib_only.anchor_count);
    try testing.expectEqual(@as(?usize, 1), nib_only.find(&.{ 0, 0, 0x41, 0, 0x3F, 0 }));

    const code = fromCodeMask("\x48\x8B\x00\xC3", "xx?x");
    try testing.expectEqual(@as(?usize, 1), code.find(&.{ 0, 0x48, 0x8B, 0x77, 0xC3 }));

    var buf: [64]u8 = undefined;
    const s = try std.fmt.bufPrint(&buf, "{f}", .{parse("48 ?? 4? ?5")});
    try testing.expectEqualStrings("48 ?? 4? ?5", s);
}

test "unique match" {
    const p = parse("E8 ?? ?? ?? ?? C3");
    try testing.expectEqual(@as(usize, 1), try p.findUnique(&.{ 0x90, 0xE8, 1, 2, 3, 4, 0xC3 }));
    try testing.expectError(error.NotFound, p.findUnique(&.{ 0xE8, 1, 2, 3, 4, 0xC2 }));
    try testing.expectError(error.MultipleMatches, p.findUnique(&.{ 0xE8, 1, 2, 3, 4, 0xC3, 0xE8, 5, 6, 7, 8, 0xC3 }));
    // Overlapping matches are ambiguous too.
    try testing.expectError(error.MultipleMatches, parse("AA AA").findUnique(&.{ 0xAA, 0xAA, 0xAA }));

    const data = [_]u8{ 0, 0xE8, 1, 2, 3, 4, 0xC3 };
    try testing.expectEqual(@intFromPtr(&data) + 1, try p.findUniqueIn(@intFromPtr(&data), data.len));
}

test "a pattern never matches its own storage" {
    const p = parse("5A 42 ?? 4? 00");
    try testing.expect(!p.matches(p.inverted));
    var plain: [5]u8 = undefined;
    for (&plain, 0..) |*b, i| b.* = p.byte(i);
    try testing.expect(p.matches(&plain));
    var both: [10]u8 = undefined;
    @memcpy(both[0..5], &plain);
    @memcpy(both[5..], p.inverted);
    try testing.expectEqual(@as(usize, 0), try p.findUnique(&both));
}

test "anchor near end of haystack" {
    const p = parse("?? ?? AB");
    try testing.expectEqual(@as(?usize, 3), p.find(&.{ 0xAB, 0, 0, 0, 0, 0xAB }));
    try testing.expectEqual(@as(?usize, null), p.find(&.{ 0xAB, 0xAB }));
}

test "vectorized search agrees with naive search" {
    try crossCheck();
}

fn crossCheck() !void {
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const rand = prng.random();
    var hay: [3000]u8 = undefined;
    // Small alphabet so random patterns actually occur.
    for (&hay) |*b| b.* = rand.intRangeAtMost(u8, 0, 3) * 0x41;
    var pbytes: [40]u8 = undefined;
    var pmasks: [40]u8 = undefined;
    for (0..2000) |_| {
        const n = rand.intRangeAtMost(usize, 1, 40);
        const at = rand.uintLessThan(usize, hay.len - n);
        for (0..n) |j| {
            pmasks[j] = switch (rand.uintLessThan(u8, 6)) {
                0 => 0,
                1 => 0xF0,
                2 => 0x0F,
                else => 0xFF,
            };
            pbytes[j] = hay[at + j] & pmasks[j];
        }
        // Sometimes break the pattern so it may not occur at all.
        if (rand.boolean()) {
            const j = rand.uintLessThan(usize, n);
            pbytes[j] = (pbytes[j] ^ 0x41) & pmasks[j];
        }
        const p = build(pbytes[0..n], pmasks[0..n]);
        const lim = rand.intRangeAtMost(usize, n, hay.len);
        const start = rand.uintLessThan(usize, lim);
        try testing.expectEqual(naiveFind(p, hay[0..lim], start), p.findPos(hay[0..lim], start));
    }
}

test "many patterns in one pass" {
    var data: [block_size * 3 + 100]u8 = @splat(0x90);
    // a: once, straddling the first block boundary; b: twice; c: never.
    @memcpy(data[block_size - 2 ..][0..4], &[_]u8{ 0xDE, 0xAD, 0xBE, 0xEF });
    @memcpy(data[10..][0..3], &[_]u8{ 0x13, 0x37, 0x42 });
    @memcpy(data[block_size * 2 + 5 ..][0..3], &[_]u8{ 0x13, 0x37, 0x42 });
    const sigs = .{
        .a = parse("DE AD ?? EF"),
        .b = parse("13 37 4?"),
        .c = parse("CA FE"),
    };

    const first = findEach(sigs, &data);
    try testing.expectEqual(@as(?usize, block_size - 2), first.a);
    try testing.expectEqual(@as(?usize, 10), first.b);
    try testing.expectEqual(@as(?usize, null), first.c);

    var diag: Diagnostic = .{};
    try testing.expectError(error.MultipleMatches, findEachUnique(sigs, &data, &diag));
    try testing.expectEqualStrings("b", diag.name);

    const ok = try findEachUnique(.{ .a = sigs.a }, &data, null);
    try testing.expectEqual(@as(usize, block_size - 2), ok.a);

    var counts: [3]Match = undefined;
    scanMany(&toArray(sigs), &data, &counts, std.math.maxInt(usize));
    try testing.expectEqual(@as(usize, 1), counts[0].count);
    try testing.expectEqual(@as(usize, 2), counts[1].count);
    try testing.expectEqual(@as(usize, 0), counts[2].count);
}

test "parallel scan agrees with single-threaded scan" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const data = try testing.allocator.alloc(u8, 5 << 20);
    defer testing.allocator.free(data);
    var prng: std.Random.DefaultPrng = .init(7);
    prng.random().bytes(data);
    const at = [_]usize{ 0, (1 << 20) - 3, 2 << 20, (5 << 20) - 6 };
    for (at) |a| @memcpy(data[a..][0..6], &[_]u8{ 0xC0, 0xFF, 0xEE, 0x13, 0x37, 0x99 });
    const pats = [_]Pattern{ parse("C0 FF ?? 13 37"), parse("13 37 99"), parse("C0 FF EE 13 37 99 AA BB") };
    var single: [pats.len]Match = undefined;
    var multi: [pats.len]Match = undefined;
    for ([_]usize{ 1, 2, std.math.maxInt(usize) }) |limit| {
        scanMany(&pats, data, &single, limit);
        try scanManyParallel(testing.allocator, &pats, data, &multi, limit, 4);
        try testing.expectEqualSlices(Match, &single, &multi);
    }
    try testing.expectEqual(@as(usize, 4), multi[0].count);
}
