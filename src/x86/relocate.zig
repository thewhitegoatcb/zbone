//! Moves whole instructions from one address to another, rewriting
//! RIP-relative operands and relative branches so the copy behaves like the
//! original. Used to build hook trampolines.

const std = @import("std");
const decoder = @import("decoder.zig");

const Mode = decoder.Mode;
const Instruction = decoder.Instruction;

pub const Error = decoder.Error || error{
    /// A RIP-relative operand cannot be reached from the destination.
    OutOfRange,
    /// The instruction cannot be relocated (e.g. 16-bit branch, EIP-relative
    /// addressing, branch into the middle of a copied instruction).
    UnsupportedInstruction,
    /// The code returns or jumps away before `min_len` bytes and is not
    /// followed by padding.
    FunctionTooShort,
    /// The destination buffer is too small.
    NoSpaceLeft,
};

/// Writes machine code into a buffer that will live at `address`.
pub const Emitter = struct {
    buf: []u8,
    address: u64,
    mode: Mode = .native,
    len: usize = 0,

    /// Address of the next byte to be written.
    pub fn here(e: *const Emitter) u64 {
        return e.address + e.len;
    }

    /// Bytes written so far.
    pub fn written(e: *const Emitter) []u8 {
        return e.buf[0..e.len];
    }

    /// Appends raw bytes.
    pub fn bytes(e: *Emitter, b: []const u8) error{NoSpaceLeft}!void {
        if (e.len + b.len > e.buf.len) return error.NoSpaceLeft;
        @memcpy(e.buf[e.len..][0..b.len], b);
        e.len += b.len;
    }

    /// Appends one byte.
    pub fn byte(e: *Emitter, b: u8) error{NoSpaceLeft}!void {
        return e.bytes(&.{b});
    }

    /// Appends a little-endian integer.
    pub fn int(e: *Emitter, comptime T: type, v: T) error{NoSpaceLeft}!void {
        var tmp: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &tmp, v, .little);
        return e.bytes(&tmp);
    }

    /// rel32 from the end of an instruction of `ins_len` bytes starting at
    /// the current position, or null if `target` is out of reach.
    pub fn rel32(e: *const Emitter, ins_len: usize, target: u64) ?i32 {
        return rel32From(e.mode, e.here() + ins_len, target);
    }

    /// Unconditional jump, rel32 when reachable, otherwise `jmp [rip+0]; dq target`.
    pub fn jmp(e: *Emitter, target: u64) error{NoSpaceLeft}!void {
        if (e.rel32(5, target)) |rel| {
            try e.byte(0xE9);
            return e.int(i32, rel);
        }
        try e.jmpAbs(target);
    }

    /// Position independent 64-bit jump (14 bytes). On x86 a plain rel32 jump.
    pub fn jmpAbs(e: *Emitter, target: u64) error{NoSpaceLeft}!void {
        switch (e.mode) {
            .x86 => {
                const rel = rel32From(.x86, e.here() + 5, target).?;
                try e.byte(0xE9);
                try e.int(i32, rel);
            },
            .x64 => {
                try e.bytes(&.{ 0xFF, 0x25, 0, 0, 0, 0 });
                try e.int(u64, target);
            },
        }
    }

    /// Call, rel32 when reachable, otherwise `call [rip+2]; jmp +8; dq target`.
    pub fn call(e: *Emitter, target: u64) error{NoSpaceLeft}!void {
        if (e.rel32(5, target)) |rel| {
            try e.byte(0xE8);
            return e.int(i32, rel);
        }
        try e.bytes(&.{ 0xFF, 0x15, 0x02, 0, 0, 0, 0xEB, 0x08 });
        try e.int(u64, target);
    }

    /// `jcc target` for condition code `cc` (low nibble of 7x / 0F 8x).
    pub fn jcc(e: *Emitter, cc: u4, target: u64) error{NoSpaceLeft}!void {
        if (e.rel32(6, target)) |rel| {
            try e.bytes(&.{ 0x0F, 0x80 | @as(u8, cc) });
            return e.int(i32, rel);
        }
        // Inverted short jump over an absolute jump.
        try e.bytes(&.{ 0x70 | @as(u8, cc ^ 1), 14 });
        try e.jmpAbs(target);
    }

    /// Appends `n` copies of `b`.
    pub fn fill(e: *Emitter, b: u8, n: usize) error{NoSpaceLeft}!void {
        if (e.len + n > e.buf.len) return error.NoSpaceLeft;
        @memset(e.buf[e.len..][0..n], b);
        e.len += n;
    }
};

/// `target - from` as rel32, or null if it does not fit (x64). On x86 the
/// address space wraps, so every target is reachable.
pub fn rel32From(mode: Mode, from: u64, target: u64) ?i32 {
    return switch (mode) {
        .x86 => @bitCast(@as(u32, @truncate(target -% from))),
        .x64 => blk: {
            const d: i64 = @bitCast(target -% from);
            break :blk std.math.cast(i32, d);
        },
    };
}

/// Maximum instructions relocated in one call.
pub const max_instructions = 16;

/// Result of `relocate`.
pub const Relocated = struct {
    /// Bytes of source code covered (always >= min_len).
    src_len: usize,
    /// Bytes written to the destination.
    dst_len: usize,
    /// True if the copied code never falls through to `src + src_len`, so no
    /// jump back is needed.
    terminated: bool,
    /// Instruction boundaries: `src[i]` was moved to `dst[i]`.
    count: usize,
    src_offsets: [max_instructions]u8,
    dst_offsets: [max_instructions]u8,

    /// Maps an offset inside the source range to the trampoline offset of the
    /// same instruction, if it is an instruction boundary.
    pub fn srcToDst(r: *const Relocated, src_off: usize) ?usize {
        for (r.src_offsets[0..r.count], r.dst_offsets[0..r.count]) |s, d| {
            if (s == src_off) return d;
        }
        return null;
    }

    /// Inverse of `srcToDst`.
    pub fn dstToSrc(r: *const Relocated, dst_off: usize) ?usize {
        for (r.src_offsets[0..r.count], r.dst_offsets[0..r.count]) |s, d| {
            if (d == dst_off) return s;
        }
        return null;
    }
};

const Planned = struct {
    ins: Instruction,
    src_off: usize,
    dst_off: usize,
    dst_size: usize,
    internal: bool = false,
    target: u64 = 0,
};

/// Copies whole instructions from `src` (located at `src_addr`) until at least
/// `min_len` bytes are covered, writing position-adjusted code to `out`.
/// `src` must contain enough bytes to decode; 32 bytes past `min_len` is plenty.
pub fn relocate(src: []const u8, src_addr: u64, min_len: usize, out: *Emitter) Error!Relocated {
    const mode = out.mode;
    var plan: [max_instructions]Planned = undefined;
    var n: usize = 0;
    var off: usize = 0;
    var terminated = false;

    // Pass 1: decide which instructions to take.
    while (off < min_len) {
        if (n == max_instructions) return error.UnsupportedInstruction;
        const ins = try decoder.decode(src[off..], mode);
        plan[n] = .{ .ins = ins, .src_off = off, .dst_off = 0, .dst_size = 0 };
        n += 1;
        off += ins.len;
        if (ins.branch.isTerminator() and off < min_len) {
            // Allow overwriting trailing padding after a return/jump.
            for (src[off..min_len]) |b| if (b != 0xCC and b != 0x90) return error.FunctionTooShort;
            terminated = true;
            break;
        }
        if (ins.branch.isTerminator()) terminated = true;
    }
    const src_len = @max(off, min_len);
    const copied_len = off;

    // Pass 2: compute destination layout. Branches into the copied range get
    // fixed-size rel32 forms so the layout does not depend on later entries.
    var dst_off: usize = 0;
    for (plan[0..n]) |*p| {
        const ins = p.ins;
        const here = out.here() + dst_off;
        p.dst_off = dst_off;
        if (ins.rel_size != 0) {
            if (ins.rel_size == 2) return error.UnsupportedInstruction;
            const target = ins.branchTarget(src[p.src_off..], src_addr + p.src_off).?;
            p.target = target;
            p.internal = target >= src_addr and target < src_addr + copied_len;
            if (p.internal and target != src_addr + p.src_off) {
                // Must land on an instruction boundary we copied.
                for (plan[0..n]) |q| {
                    if (src_addr + q.src_off == target) break;
                } else return error.UnsupportedInstruction;
            }
            const short_len: u64 = switch (ins.branch) {
                .jmp, .call => 5,
                .jcc, .xbegin => 6,
                .loop => 9,
                else => unreachable,
            };
            const reach = p.internal or rel32From(mode, here + short_len, target) != null;
            p.dst_size = switch (ins.branch) {
                .jmp => if (reach) 5 else 14,
                .call => if (reach) 5 else 16,
                .jcc => if (reach) 6 else 16,
                .loop => if (reach) 9 else 18,
                .xbegin => if (reach) 6 else return error.OutOfRange,
                else => unreachable,
            };
        } else {
            if (ins.rip_relative) {
                if (ins.prefixes.addrsize) return error.UnsupportedInstruction;
                const target = ins.ripTarget(src[p.src_off..], src_addr + p.src_off).?;
                if (rel32From(mode, here + ins.len, target) == null) return error.OutOfRange;
                p.target = target;
            }
            p.dst_size = ins.len;
        }
        dst_off += p.dst_size;
    }

    // Pass 3: emit.
    const start_len = out.len;
    for (plan[0..n]) |p| {
        const ins = p.ins;
        const bytes = src[p.src_off..][0..ins.len];
        std.debug.assert(out.len - start_len == p.dst_off);
        const target = if (p.internal) blk: {
            const q = for (plan[0..n]) |q| {
                if (src_addr + q.src_off == p.target) break q;
            } else unreachable;
            break :blk out.address + start_len + q.dst_off;
        } else p.target;

        if (ins.rel_size != 0) {
            const long = p.dst_size;
            switch (ins.branch) {
                .jmp => if (long == 5) {
                    try out.byte(0xE9);
                    try out.int(i32, out.rel32(4, target).?);
                } else try out.jmpAbs(target),
                .call => try out.call(target),
                .jcc => {
                    const cc: u4 = @truncate(ins.opcode);
                    if (long == 6) {
                        try out.bytes(&.{ 0x0F, 0x80 | @as(u8, cc) });
                        try out.int(i32, out.rel32(4, target).?);
                    } else {
                        try out.bytes(&.{ 0x70 | @as(u8, cc ^ 1), 14 });
                        try out.jmpAbs(target);
                    }
                },
                .loop => {
                    // loop +2; jmp short over; jmp target
                    try out.bytes(bytes[0 .. ins.len - 1]);
                    try out.byte(2);
                    try out.bytes(&.{ 0xEB, @intCast(long - 4) });
                    if (long == 9) {
                        try out.byte(0xE9);
                        try out.int(i32, out.rel32(4, target).?);
                    } else try out.jmpAbs(target);
                },
                .xbegin => {
                    try out.bytes(bytes[0 .. ins.len - 4]);
                    try out.int(i32, out.rel32(4, target).?);
                },
                else => unreachable,
            }
            std.debug.assert(out.len - start_len == p.dst_off + p.dst_size);
        } else if (ins.rip_relative) {
            const at = out.len;
            try out.bytes(bytes);
            const disp = rel32From(mode, out.address + at + ins.len, target).?;
            std.mem.writeInt(i32, out.buf[at + ins.disp_offset ..][0..4], disp, .little);
        } else {
            try out.bytes(bytes);
        }
    }

    var r: Relocated = .{
        .src_len = src_len,
        .dst_len = out.len - start_len,
        .terminated = terminated,
        .count = n,
        .src_offsets = undefined,
        .dst_offsets = undefined,
    };
    for (plan[0..n], 0..) |p, i| {
        r.src_offsets[i] = @intCast(p.src_off);
        r.dst_offsets[i] = @intCast(p.dst_off);
    }
    return r;
}

const testing = std.testing;

fn testRelocate(mode: Mode, src: []const u8, src_addr: u64, min_len: usize, dst_addr: u64, expected: []const u8) !Relocated {
    var buf: [128]u8 = undefined;
    var e: Emitter = .{ .buf = &buf, .address = dst_addr, .mode = mode };
    const r = try relocate(src, src_addr, min_len, &e);
    testing.expectEqualSlices(u8, expected, e.written()) catch |err| {
        std.debug.print("got: {x}\n", .{e.written()});
        return err;
    };
    return r;
}

test "copy plain prologue" {
    // push rbp; mov rbp, rsp; sub rsp, 0x20
    const src = [_]u8{ 0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0xCC, 0xCC };
    const r = try testRelocate(.x64, &src, 0x1000, 5, 0x9000, src[0..8]);
    try testing.expectEqual(@as(usize, 8), r.src_len);
    try testing.expectEqual(@as(usize, 3), r.count);
    try testing.expectEqual(@as(?usize, 4), r.srcToDst(4));
}

test "rip relative is rewritten" {
    // mov rax, [rip+0x10]  at 0x1000 -> refers to 0x1017
    const src = [_]u8{ 0x48, 0x8B, 0x05, 0x10, 0, 0, 0, 0x90 };
    // at 0x2000 the disp must be 0x1017 - 0x2007 = -0xFF0
    var exp = [_]u8{ 0x48, 0x8B, 0x05, 0, 0, 0, 0 };
    std.mem.writeInt(i32, exp[3..7], 0x1017 - 0x2007, .little);
    _ = try testRelocate(.x64, &src, 0x1000, 5, 0x2000, &exp);

    var buf: [64]u8 = undefined;
    var e: Emitter = .{ .buf = &buf, .address = 0x1_0000_0000_0000, .mode = .x64 };
    try testing.expectError(error.OutOfRange, relocate(&src, 0x1000, 5, &e));
}

test "branches" {
    // je +0 (to the call) ; call +0x100 ; nop
    const src = [_]u8{ 0x74, 0x00, 0xE8, 0x00, 0x01, 0, 0, 0x90, 0x90 };
    // near destination: jcc rel32 + call rel32
    var exp: [11]u8 = undefined;
    exp[0] = 0x0F;
    exp[1] = 0x84;
    // je target = 0x1002 is the copied call, which lands at dst offset 6
    std.mem.writeInt(i32, exp[2..6], 0, .little);
    exp[6] = 0xE8;
    // call target = 0x1007 + 0x100 = 0x1107, from 0x200B
    std.mem.writeInt(i32, exp[7..11], 0x1107 - (0x2000 + 11), .little);
    _ = try testRelocate(.x64, &src, 0x1000, 5, 0x2000, &exp);

    // far destination: absolute forms
    var far: [64]u8 = undefined;
    var e: Emitter = .{ .buf = &far, .address = 0x7FF0_0000_0000, .mode = .x64 };
    const r = try relocate(&src, 0x1000, 5, &e);
    try testing.expectEqual(@as(usize, 6 + 16), r.dst_len);
    try testing.expectEqualSlices(u8, &.{ 0xFF, 0x15, 0x02, 0, 0, 0, 0xEB, 0x08 }, far[6..14]);
    try testing.expectEqual(@as(u64, 0x1107), std.mem.readInt(u64, far[14..22], .little));
}

test "short function with padding" {
    const src = [_]u8{ 0x31, 0xC0, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC };
    const r = try testRelocate(.x64, &src, 0x1000, 5, 0x2000, src[0..3]);
    try testing.expect(r.terminated);
    try testing.expectEqual(@as(usize, 5), r.src_len);

    const bad = [_]u8{ 0x31, 0xC0, 0xC3, 0x55, 0x48 };
    var buf: [64]u8 = undefined;
    var e: Emitter = .{ .buf = &buf, .address = 0x2000, .mode = .x64 };
    try testing.expectError(error.FunctionTooShort, relocate(&bad, 0x1000, 5, &e));
}

test "x86 relative call" {
    const src = [_]u8{ 0xE8, 0x10, 0, 0, 0, 0x90 };
    var exp = [_]u8{ 0xE8, 0, 0, 0, 0 };
    std.mem.writeInt(i32, exp[1..5], @bitCast(@as(u32, 0x1015) -% 0x8000_0005), .little);
    _ = try testRelocate(.x86, &src, 0x1000, 5, 0x8000_0000, &exp);
}

test "loop relocation" {
    // loop -2 (to itself) is internal; use external target instead: loop +0x10
    const src = [_]u8{ 0xE2, 0x10, 0x90, 0x90, 0x90, 0x90 };
    var exp = [_]u8{ 0xE2, 0x02, 0xEB, 0x05, 0xE9, 0, 0, 0, 0, 0x90, 0x90, 0x90 };
    std.mem.writeInt(i32, exp[5..9], 0x1012 - 0x2009, .little);
    _ = try testRelocate(.x64, &src, 0x1000, 5, 0x2000, &exp);
}

test "emitter jumps" {
    var buf: [32]u8 = undefined;
    var e: Emitter = .{ .buf = &buf, .address = 0x1000, .mode = .x86 };
    try e.jmpAbs(0x2000);
    try testing.expectEqualSlices(u8, &.{ 0xE9, 0xFB, 0x0F, 0, 0 }, e.written());
    try e.jmp(0x2000);
    try e.call(0x2000);
    try e.jcc(4, 0x2000);
    const ins_at = [_]u64{ 0x1000, 0x1005, 0x100A, 0x100F };
    var off: usize = 0;
    for (ins_at) |ip| {
        const ins = try decoder.decode(buf[off..e.len], .x86);
        try testing.expectEqual(@as(?u64, 0x2000), ins.branchTarget(buf[off..e.len], ip));
        off += ins.len;
    }

    var e64: Emitter = .{ .buf = &buf, .address = 0x7FFF_0000_0000, .mode = .x64 };
    try e64.jmp(0x1000);
    try testing.expectEqual(@as(usize, 14), e64.len);
    try testing.expectEqual(@as(u64, 0x1000), std.mem.readInt(u64, buf[6..14], .little));
}
