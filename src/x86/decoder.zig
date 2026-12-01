//! x86 / x86-64 instruction length decoder.
//!
//! This is not a full disassembler: it decodes exactly as much as is needed to
//! know an instruction's length and the location of every field that has to be
//! fixed up when the instruction is moved to another address (RIP-relative
//! displacements and relative branch immediates). Covers legacy, 0F, 0F38,
//! 0F3A, 3DNow!, VEX, EVEX and XOP encodings.

const std = @import("std");
const builtin = @import("builtin");

/// Processor mode the bytes are decoded for.
pub const Mode = enum {
    x86,
    x64,

    /// Mode of the compilation target.
    pub const native: Mode = switch (builtin.cpu.arch) {
        .x86 => .x86,
        .x86_64 => .x64,
        else => .x64,
    };
};

/// Architectural maximum instruction length.
pub const max_len = 15;

pub const Error = error{
    /// The buffer ended before the instruction did.
    Truncated,
    /// The bytes do not form a valid instruction in this mode.
    InvalidInstruction,
};

/// Opcode map the instruction belongs to.
pub const Map = enum(u8) {
    legacy,
    @"0f",
    @"0f38",
    @"0f3a",
    @"3dnow",
    vex1,
    vex2,
    vex3,
    evex1,
    evex2,
    evex3,
    evex5,
    evex6,
    xop8,
    xop9,
    xopa,
};

/// Control-flow classification.
pub const Branch = enum {
    none,
    /// Unconditional relative jump (EB, E9).
    jmp,
    /// Relative call (E8).
    call,
    /// Conditional relative jump (70-7F, 0F 80-8F).
    jcc,
    /// LOOP/LOOPE/LOOPNE/JECXZ/JRCXZ: rel8 only, no long form exists.
    loop,
    /// XBEGIN: relative fallback address.
    xbegin,
    ret,
    jmp_indirect,
    call_indirect,
    jmp_far,
    call_far,
    int3,
    /// UD2, HLT and friends: execution does not fall through.
    trap,

    /// True if execution never continues with the next instruction.
    pub fn isTerminator(b: Branch) bool {
        return switch (b) {
            .jmp, .ret, .jmp_indirect, .jmp_far, .trap => true,
            else => false,
        };
    }

    /// True if the immediate is a displacement from the next instruction.
    pub fn isRelative(b: Branch) bool {
        return switch (b) {
            .jmp, .call, .jcc, .loop, .xbegin => true,
            else => false,
        };
    }
};

/// Legacy prefixes present on the instruction.
pub const Prefixes = packed struct(u16) {
    lock: bool = false,
    rep: bool = false,
    repne: bool = false,
    opsize: bool = false,
    addrsize: bool = false,
    seg_cs: bool = false,
    seg_ss: bool = false,
    seg_ds: bool = false,
    seg_es: bool = false,
    seg_fs: bool = false,
    seg_gs: bool = false,
    _: u5 = 0,
};

/// Length and field layout of one decoded instruction.
pub const Instruction = struct {
    mode: Mode,
    len: u8,
    prefixes: Prefixes = .{},
    /// REX byte, 0 when absent.
    rex: u8 = 0,
    map: Map = .legacy,
    /// Offset of the opcode byte.
    opcode_offset: u8 = 0,
    opcode: u8 = 0,
    modrm_offset: ?u8 = null,
    modrm: u8 = 0,
    sib: ?u8 = null,
    disp_offset: u8 = 0,
    /// 0, 1, 2 or 4 (8 for 64-bit moffs).
    disp_size: u8 = 0,
    imm_offset: u8 = 0,
    imm_size: u8 = 0,
    /// Second immediate (ENTER, EXTRQ/INSERTQ), stored right after the first.
    imm2_size: u8 = 0,
    /// The displacement is relative to the end of the instruction (RIP/EIP-relative).
    rip_relative: bool = false,
    branch: Branch = .none,
    /// For relative branches the immediate is the displacement.
    rel_size: u8 = 0,

    /// ModRM.mod field.
    pub fn modrmMod(i: Instruction) u2 {
        return @truncate(i.modrm >> 6);
    }
    /// ModRM.reg field (opcode extension for group opcodes).
    pub fn modrmReg(i: Instruction) u3 {
        return @truncate(i.modrm >> 3);
    }
    /// ModRM.rm field.
    pub fn modrmRm(i: Instruction) u3 {
        return @truncate(i.modrm);
    }
    /// True if REX.W (or VEX.W via the synthesized REX) is set.
    pub fn rexW(i: Instruction) bool {
        return i.rex & 0x08 != 0;
    }

    /// Reads the displacement (sign-extended) from the instruction bytes.
    pub fn displacement(i: Instruction, code: []const u8) i64 {
        return readSigned(code[i.disp_offset..], i.disp_size);
    }

    /// Reads the first immediate (sign-extended).
    pub fn immediate(i: Instruction, code: []const u8) i64 {
        return readSigned(code[i.imm_offset..], i.imm_size);
    }

    /// Destination of a relative branch located at `ip`.
    pub fn branchTarget(i: Instruction, code: []const u8, ip: u64) ?u64 {
        if (i.rel_size == 0) return null;
        return i.wrap(ip +% i.len +% @as(u64, @bitCast(i.immediate(code))));
    }

    /// Absolute address referenced by a RIP-relative memory operand at `ip`.
    pub fn ripTarget(i: Instruction, code: []const u8, ip: u64) ?u64 {
        if (!i.rip_relative) return null;
        return i.wrap(ip +% i.len +% @as(u64, @bitCast(i.displacement(code))));
    }

    fn wrap(i: Instruction, v: u64) u64 {
        return switch (i.mode) {
            .x86 => v & 0xFFFF_FFFF,
            .x64 => if (i.prefixes.addrsize and i.rip_relative) v & 0xFFFF_FFFF else v,
        };
    }
};

fn readSigned(b: []const u8, size: u8) i64 {
    return switch (size) {
        0 => 0,
        1 => @as(i8, @bitCast(b[0])),
        2 => std.mem.readInt(i16, b[0..2], .little),
        4 => std.mem.readInt(i32, b[0..4], .little),
        8 => std.mem.readInt(i64, b[0..8], .little),
        else => unreachable,
    };
}

/// Immediate operand kinds used by the opcode tables.
const Imm = enum(u4) {
    none,
    /// 8 bit
    b,
    /// 16 bit
    w,
    /// 16 or 32 bit depending on operand size
    z,
    /// 16/32/64 bit, MOV r, imm (B8-BF)
    v,
    /// moffs, address sized (A0-A3)
    moffs,
    /// ENTER: imm16 + imm8
    enter,
    /// far pointer: z + 16 bit selector
    ptr,
    /// F6 group: imm8 only for /0 and /1
    grp3b,
    /// F7 group: immz only for /0 and /1
    grp3z,
};

const Op = packed struct(u8) {
    modrm: bool = false,
    imm: Imm = .none,
    /// Not encodable in 64-bit mode.
    no64: bool = false,
    invalid: bool = false,
    _: u1 = 0,
};

const M: Op = .{ .modrm = true };
const N: Op = .{};
const X: Op = .{ .invalid = true };

fn set(t: *[256]Op, lo: u8, hi: u8, op: Op) void {
    var i: usize = lo;
    while (i <= hi) : (i += 1) t[i] = op;
}

const one_byte: [256]Op = blk: {
    var t: [256]Op = @splat(N);
    // ALU blocks: 00-3F, each 8: r/m,r x4 / AL,imm8 / eAX,immz / misc
    var base: usize = 0;
    while (base < 0x40) : (base += 8) {
        set(&t, base, base + 3, M);
        t[base + 4] = .{ .imm = .b };
        t[base + 5] = .{ .imm = .z };
    }
    // push/pop seg, daa/das/aaa/aas (06,07,0E,16,17,1E,1F,27,2F,37,3F)
    for ([_]u8{ 0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F, 0x37, 0x3F }) |o| t[o] = .{ .no64 = true };
    t[0x60] = .{ .no64 = true };
    t[0x61] = .{ .no64 = true };
    t[0x62] = .{ .modrm = true, .no64 = true }; // BOUND (EVEX handled separately)
    t[0x63] = M; // ARPL / MOVSXD
    t[0x68] = .{ .imm = .z };
    t[0x69] = .{ .modrm = true, .imm = .z };
    t[0x6A] = .{ .imm = .b };
    t[0x6B] = .{ .modrm = true, .imm = .b };
    set(&t, 0x70, 0x7F, .{ .imm = .b });
    t[0x80] = .{ .modrm = true, .imm = .b };
    t[0x81] = .{ .modrm = true, .imm = .z };
    t[0x82] = .{ .modrm = true, .imm = .b, .no64 = true };
    t[0x83] = .{ .modrm = true, .imm = .b };
    set(&t, 0x84, 0x8F, M);
    t[0x9A] = .{ .imm = .ptr, .no64 = true };
    set(&t, 0xA0, 0xA3, .{ .imm = .moffs });
    t[0xA8] = .{ .imm = .b };
    t[0xA9] = .{ .imm = .z };
    set(&t, 0xB0, 0xB7, .{ .imm = .b });
    set(&t, 0xB8, 0xBF, .{ .imm = .v });
    t[0xC0] = .{ .modrm = true, .imm = .b };
    t[0xC1] = .{ .modrm = true, .imm = .b };
    t[0xC2] = .{ .imm = .w };
    t[0xC4] = .{ .modrm = true, .no64 = true }; // LES (VEX handled separately)
    t[0xC5] = .{ .modrm = true, .no64 = true }; // LDS
    t[0xC6] = .{ .modrm = true, .imm = .b };
    t[0xC7] = .{ .modrm = true, .imm = .z };
    t[0xC8] = .{ .imm = .enter };
    t[0xCA] = .{ .imm = .w };
    t[0xCD] = .{ .imm = .b };
    t[0xCE] = .{ .no64 = true };
    set(&t, 0xD0, 0xD3, M);
    t[0xD4] = .{ .imm = .b, .no64 = true };
    t[0xD5] = .{ .imm = .b, .no64 = true };
    t[0xD6] = .{ .no64 = true };
    set(&t, 0xD8, 0xDF, M);
    set(&t, 0xE0, 0xE7, .{ .imm = .b });
    t[0xE8] = .{ .imm = .z };
    t[0xE9] = .{ .imm = .z };
    t[0xEA] = .{ .imm = .ptr, .no64 = true };
    t[0xEB] = .{ .imm = .b };
    t[0xF6] = .{ .modrm = true, .imm = .grp3b };
    t[0xF7] = .{ .modrm = true, .imm = .grp3z };
    t[0xFE] = M;
    t[0xFF] = M;
    break :blk t;
};

const two_byte: [256]Op = blk: {
    var t: [256]Op = @splat(M);
    for ([_]u8{ 0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0E, 0x77, 0xA0, 0xA1, 0xA2, 0xA8, 0xA9, 0xAA }) |o| t[o] = N;
    set(&t, 0x30, 0x37, N);
    set(&t, 0xC8, 0xCF, N);
    set(&t, 0x80, 0x8F, .{ .imm = .z });
    for ([_]u8{ 0x04, 0x0A, 0x0C, 0x24, 0x25, 0x26, 0x27, 0x36, 0x39, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x7A, 0x7B, 0xA6, 0xA7 }) |o| t[o] = X;
    for ([_]u8{ 0x70, 0x71, 0x72, 0x73, 0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6 }) |o| t[o] = .{ .modrm = true, .imm = .b };
    break :blk t;
};

const Reader = struct {
    code: []const u8,
    pos: usize = 0,

    fn peek(r: *Reader) Error!u8 {
        if (r.pos >= r.code.len) return error.Truncated;
        if (r.pos >= max_len) return error.InvalidInstruction;
        return r.code[r.pos];
    }

    fn next(r: *Reader) Error!u8 {
        const b = try r.peek();
        r.pos += 1;
        return b;
    }

    fn skip(r: *Reader, n: usize) Error!void {
        if (r.pos + n > max_len) return error.InvalidInstruction;
        if (r.pos + n > r.code.len) return error.Truncated;
        r.pos += n;
    }
};

/// Decodes the instruction at the start of `code`.
pub fn decode(code: []const u8, mode: Mode) Error!Instruction {
    var r: Reader = .{ .code = code };
    var ins: Instruction = .{ .mode = mode, .len = 0 };

    // Legacy prefixes and REX. A REX prefix only counts when it immediately
    // precedes the opcode.
    var b = try r.next();
    while (true) : (b = try r.next()) {
        switch (b) {
            0xF0 => ins.prefixes.lock = true,
            0xF2 => ins.prefixes.repne = true,
            0xF3 => ins.prefixes.rep = true,
            0x2E => ins.prefixes.seg_cs = true,
            0x36 => ins.prefixes.seg_ss = true,
            0x3E => ins.prefixes.seg_ds = true,
            0x26 => ins.prefixes.seg_es = true,
            0x64 => ins.prefixes.seg_fs = true,
            0x65 => ins.prefixes.seg_gs = true,
            0x66 => ins.prefixes.opsize = true,
            0x67 => ins.prefixes.addrsize = true,
            0x40...0x4F => if (mode == .x64) {
                ins.rex = b;
                b = try r.next();
                switch (b) {
                    // A legacy prefix after REX cancels it.
                    0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67, 0x40...0x4F => {
                        ins.rex = 0;
                        r.pos -= 1;
                        continue;
                    },
                    else => break,
                }
            } else break,
            else => break,
        }
    }

    ins.opcode_offset = @intCast(r.pos - 1);
    ins.opcode = b;

    var op: Op = undefined;
    switch (b) {
        0x0F => {
            const b2 = try r.next();
            ins.opcode_offset = @intCast(r.pos - 1);
            ins.opcode = b2;
            switch (b2) {
                0x38 => {
                    ins.map = .@"0f38";
                    ins.opcode_offset = @intCast(r.pos);
                    ins.opcode = try r.next();
                    op = M;
                },
                0x3A => {
                    ins.map = .@"0f3a";
                    ins.opcode_offset = @intCast(r.pos);
                    ins.opcode = try r.next();
                    op = .{ .modrm = true, .imm = .b };
                },
                0x0F => {
                    // 3DNow!: 0F 0F modrm [sib] [disp] opcode-suffix
                    ins.map = .@"3dnow";
                    op = .{ .modrm = true, .imm = .b };
                },
                else => {
                    ins.map = .@"0f";
                    op = two_byte[b2];
                    // EXTRQ / INSERTQ (SSE4a) carry two imm8.
                    if (b2 == 0x78 and (ins.prefixes.opsize or ins.prefixes.repne)) {
                        op.imm = .b;
                        ins.imm2_size = 1;
                    }
                },
            }
        },
        0xC4, 0xC5, 0x62 => {
            const nb = try r.peek();
            if (mode == .x64 or nb >= 0xC0) {
                if (ins.rex != 0 or ins.prefixes.opsize or ins.prefixes.rep or ins.prefixes.repne or ins.prefixes.lock)
                    return error.InvalidInstruction;
                op = try decodeVexLike(&r, &ins, b);
            } else {
                op = one_byte[b];
            }
        },
        0x8F => {
            const nb = try r.peek();
            if (nb & 0x38 != 0) {
                op = try decodeVexLike(&r, &ins, b);
            } else op = one_byte[b];
        },
        else => op = one_byte[b],
    }

    if (op.invalid) return error.InvalidInstruction;
    if (mode == .x64 and op.no64) return error.InvalidInstruction;

    if (op.modrm) try decodeModrm(&r, &ins, mode);

    // Branch classification (legacy and 0F maps only).
    if (ins.map == .legacy) switch (ins.opcode) {
        0x70...0x7F => ins.branch = .jcc,
        0xE0...0xE3 => ins.branch = .loop,
        0xE8 => ins.branch = .call,
        0xE9, 0xEB => ins.branch = .jmp,
        0xC2, 0xC3, 0xCA, 0xCB, 0xCF => ins.branch = .ret,
        0xCC => ins.branch = .int3,
        0xF4 => ins.branch = .trap,
        0x9A => ins.branch = .call_far,
        0xEA => ins.branch = .jmp_far,
        0xFF => ins.branch = switch (ins.modrmReg()) {
            2, 3 => .call_indirect,
            4, 5 => .jmp_indirect,
            else => .none,
        },
        0xC7 => if (ins.modrm == 0xF8) {
            ins.branch = .xbegin;
        },
        else => {},
    } else if (ins.map == .@"0f") switch (ins.opcode) {
        0x80...0x8F => ins.branch = .jcc,
        0x0B, 0xB9, 0xFF => ins.branch = .trap,
        else => {},
    };

    // Immediates.
    const opsize16 = ins.prefixes.opsize and !ins.rexW();
    const z: u8 = if (opsize16) 2 else 4;
    ins.imm_offset = @intCast(r.pos);
    ins.imm_size = switch (op.imm) {
        .none => 0,
        .b => 1,
        .w => 2,
        .z => z,
        .v => if (ins.rexW()) 8 else z,
        .moffs => switch (mode) {
            .x64 => if (ins.prefixes.addrsize) 4 else 8,
            .x86 => if (ins.prefixes.addrsize) 2 else 4,
        },
        .enter => blk: {
            ins.imm2_size = 1;
            break :blk 2;
        },
        .ptr => z + 2,
        .grp3b => if (ins.modrmReg() < 2) 1 else 0,
        .grp3z => if (ins.modrmReg() < 2) z else 0,
    };
    // Near branches ignore the operand size override in 64-bit mode.
    if (mode == .x64 and ins.map == .@"0f" and ins.branch == .jcc) ins.imm_size = 4;
    if (mode == .x64 and ins.map == .legacy and (ins.opcode == 0xE8 or ins.opcode == 0xE9)) ins.imm_size = 4;
    if (ins.map == .legacy and ins.opcode >= 0xA0 and ins.opcode <= 0xA3) {
        // moffs is an address, not an immediate; expose it as a displacement.
        ins.disp_offset = ins.imm_offset;
        ins.disp_size = ins.imm_size;
        ins.imm_size = 0;
        try r.skip(ins.disp_size);
    } else {
        try r.skip(@as(usize, ins.imm_size) + ins.imm2_size);
    }

    if (ins.branch.isRelative()) ins.rel_size = ins.imm_size;

    ins.len = @intCast(r.pos);
    return ins;
}

/// VEX (C4/C5), EVEX (62) and XOP (8F). On return `r` points at the byte after
/// the opcode.
fn decodeVexLike(r: *Reader, ins: *Instruction, lead: u8) Error!Op {
    var map_select: u8 = undefined;
    switch (lead) {
        0xC5 => {
            _ = try r.next();
            map_select = 1;
            ins.map = .vex1;
        },
        0xC4 => {
            const p0 = try r.next();
            _ = try r.next();
            map_select = p0 & 0x1F;
            ins.map = switch (map_select) {
                1 => .vex1,
                2 => .vex2,
                3 => .vex3,
                else => return error.InvalidInstruction,
            };
            ins.rex = 0x40 | (~p0 >> 5 & 0x7);
        },
        0x8F => {
            const p0 = try r.next();
            const p1 = try r.next();
            map_select = p0 & 0x1F;
            ins.map = switch (map_select) {
                8 => .xop8,
                9 => .xop9,
                0xA => .xopa,
                else => return error.InvalidInstruction,
            };
            ins.rex = 0x40 | (~p0 >> 5 & 0x7) | (p1 & 0x80) >> 4;
        },
        0x62 => {
            const p0 = try r.next();
            _ = try r.next();
            _ = try r.next();
            map_select = p0 & 0x07;
            ins.map = switch (map_select) {
                1 => .evex1,
                2 => .evex2,
                3 => .evex3,
                5 => .evex5,
                6 => .evex6,
                else => return error.InvalidInstruction,
            };
        },
        else => unreachable,
    }
    ins.opcode_offset = @intCast(r.pos);
    ins.opcode = try r.next();
    return switch (ins.map) {
        .vex1, .evex1 => switch (ins.opcode) {
            0x77 => if (ins.map == .vex1) N else M,
            0x70...0x73, 0xC2, 0xC4, 0xC5, 0xC6 => .{ .modrm = true, .imm = .b },
            else => M,
        },
        .vex3, .evex3, .xop8 => .{ .modrm = true, .imm = .b },
        .xopa => .{ .modrm = true, .imm = .z },
        else => M,
    };
}

fn decodeModrm(r: *Reader, ins: *Instruction, mode: Mode) Error!void {
    ins.modrm_offset = @intCast(r.pos);
    ins.modrm = try r.next();
    const mod = ins.modrmMod();
    const rm = ins.modrmRm();
    if (mod == 3) return;

    const addr16 = mode == .x86 and ins.prefixes.addrsize;
    if (addr16) {
        ins.disp_size = switch (mod) {
            0 => if (rm == 6) 2 else 0,
            1 => 1,
            2 => 2,
            3 => unreachable,
        };
    } else {
        if (rm == 4) {
            ins.sib = try r.next();
            if (mod == 0 and ins.sib.? & 7 == 5) ins.disp_size = 4;
        }
        switch (mod) {
            0 => if (rm == 5) {
                ins.disp_size = 4;
                ins.rip_relative = mode == .x64;
            },
            1 => ins.disp_size = 1,
            2 => ins.disp_size = 4,
            3 => unreachable,
        }
    }
    ins.disp_offset = @intCast(r.pos);
    try r.skip(ins.disp_size);
}

/// Iterates instructions in a buffer that is located at address `ip`.
pub const Iterator = struct {
    code: []const u8,
    ip: u64,
    mode: Mode = .native,
    offset: usize = 0,

    /// An instruction together with its location.
    pub const Entry = struct {
        offset: usize,
        address: u64,
        bytes: []const u8,
        ins: Instruction,
    };

    pub fn next(it: *Iterator) Error!?Entry {
        if (it.offset >= it.code.len) return null;
        const bytes = it.code[it.offset..];
        const ins = try decode(bytes, it.mode);
        const entry: Entry = .{
            .offset = it.offset,
            .address = it.ip + it.offset,
            .bytes = bytes[0..ins.len],
            .ins = ins,
        };
        it.offset += ins.len;
        return entry;
    }
};

const testing = std.testing;

fn expectLen(mode: Mode, bytes: []const u8) !void {
    const ins = try decode(bytes, mode);
    testing.expectEqual(bytes.len, ins.len) catch |e| {
        std.debug.print("bytes: {x}\n", .{bytes});
        return e;
    };
}

test "x64 lengths" {
    const cases = [_][]const u8{
        &.{0x90},
        &.{0xC3},
        &.{0x55},
        &.{ 0x48, 0x89, 0xE5 }, // mov rbp, rsp
        &.{ 0x48, 0x83, 0xEC, 0x20 }, // sub rsp, 0x20
        &.{ 0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00 }, // sub rsp, 0x100
        &.{ 0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44 }, // mov rax, [rip+x]
        &.{ 0x48, 0x8B, 0x44, 0x24, 0x08 }, // mov rax, [rsp+8]
        &.{ 0x48, 0x8B, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00 }, // mov rax,[rsp+0x100]
        &.{ 0x8B, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00 }, // mov eax, [abs32] (SIB no base)
        &.{ 0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8 }, // movabs rax, imm64
        &.{ 0xB8, 1, 2, 3, 4 }, // mov eax, imm32
        &.{ 0x66, 0xB8, 1, 2 }, // mov ax, imm16
        &.{ 0x48, 0xA1, 1, 2, 3, 4, 5, 6, 7, 8 }, // movabs rax, [moffs64]
        &.{ 0xE8, 0, 0, 0, 0 },
        &.{ 0xE9, 0, 0, 0, 0 },
        &.{ 0x66, 0xE9, 0, 0, 0, 0 },
        &.{ 0xEB, 0xFE },
        &.{ 0x74, 0x05 },
        &.{ 0x0F, 0x84, 0, 0, 0, 0 },
        &.{ 0xFF, 0x25, 0, 0, 0, 0 }, // jmp [rip]
        &.{ 0xFF, 0x15, 0, 0, 0, 0 }, // call [rip]
        &.{ 0x41, 0xFF, 0xE3 }, // jmp r11
        &.{ 0xF3, 0x0F, 0x1E, 0xFA }, // endbr64
        &.{ 0x0F, 0x1F, 0x44, 0x00, 0x00 }, // nop dword [rax+rax]
        &.{ 0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 }, // nopw
        &.{ 0x66, 0x2E, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 }, // nopw cs:
        &.{ 0xF6, 0x05, 1, 2, 3, 4, 0x80 }, // test byte [rip+x], 0x80
        &.{ 0xF7, 0xD8 }, // neg eax
        &.{ 0x48, 0xF7, 0x05, 1, 2, 3, 4, 5, 6, 7, 8 }, // test qword [rip], imm32
        &.{ 0xC8, 0x10, 0x00, 0x00 }, // enter
        &.{ 0xC2, 0x08, 0x00 }, // ret 8
        &.{ 0x0F, 0x05 }, // syscall
        &.{ 0x0F, 0xA2 }, // cpuid
        &.{ 0x0F, 0x31 }, // rdtsc
        &.{ 0x66, 0x0F, 0x3A, 0x0F, 0xC1, 0x08 }, // palignr xmm0, xmm1, 8
        &.{ 0x66, 0x0F, 0x38, 0x00, 0xC1 }, // pshufb
        &.{ 0x0F, 0x28, 0x05, 0, 0, 0, 0 }, // movaps xmm0, [rip]
        &.{ 0xC5, 0xF8, 0x77 }, // vzeroupper
        &.{ 0xC5, 0xFC, 0x28, 0x05, 0, 0, 0, 0 }, // vmovaps ymm0, [rip]
        &.{ 0xC4, 0xE3, 0x7D, 0x18, 0xC1, 0x01 }, // vinsertf128
        &.{ 0x62, 0xF1, 0x7C, 0x48, 0x28, 0x05, 0, 0, 0, 0 }, // vmovaps zmm0, [rip]
        &.{ 0x62, 0xF1, 0x7C, 0x48, 0x10, 0x40, 0x01 }, // vmovups zmm0, [rax+64]
        &.{ 0xF0, 0x48, 0x0F, 0xB1, 0x0D, 0, 0, 0, 0 }, // lock cmpxchg [rip], rcx
        &.{ 0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0 }, // mov rax, gs:[0x30]
        &.{ 0xC7, 0xF8, 0, 0, 0, 0 }, // xbegin
        &.{ 0x48, 0x63, 0xC1 }, // movsxd rax, ecx
        &.{0xCC},
        &.{ 0x0F, 0x0B },
        &.{ 0x67, 0x8B, 0x05, 0, 0, 0, 0 }, // mov eax, [eip+x]
        &.{ 0x48, 0x8D, 0x0D, 0, 0, 0, 0 }, // lea rcx, [rip]
        &.{ 0x0F, 0x0F, 0xC1, 0xB4 }, // pfmul mm0, mm1
        &.{ 0x8F, 0xE9, 0x78, 0xE1, 0xC1 }, // XOP vphsubbw
        &.{ 0x8F, 0xC0 }, // pop rax via 8F /0
    };
    for (cases) |c| try expectLen(.x64, c);
}

test "x86 lengths" {
    const cases = [_][]const u8{
        &.{ 0x8B, 0xFF }, // mov edi, edi
        &.{0x55},
        &.{ 0x8B, 0xEC },
        &.{ 0x83, 0xEC, 0x10 },
        &.{ 0xA1, 1, 2, 3, 4 },
        &.{ 0x67, 0xA1, 1, 2 },
        &.{ 0x67, 0x8B, 0x46, 0x02 }, // mov eax, [bp+2]
        &.{ 0x67, 0x8B, 0x06, 0x01, 0x02 }, // mov eax, [disp16]
        &.{ 0x9A, 1, 2, 3, 4, 5, 6 }, // call far
        &.{ 0x66, 0xE8, 1, 2 }, // call rel16
        &.{0x40}, // inc eax
        &.{ 0xC4, 0x06 }, // les eax, [esi]
        &.{ 0xC5, 0xF8, 0x77 }, // vzeroupper (mod=11 => VEX)
        &.{0x60},
        &.{ 0xD4, 0x0A },
    };
    for (cases) |c| try expectLen(.x86, c);
}

test "relative targets" {
    const call = [_]u8{ 0xE8, 0x10, 0x00, 0x00, 0x00 };
    const ins = try decode(&call, .x64);
    try testing.expectEqual(Branch.call, ins.branch);
    try testing.expectEqual(@as(?u64, 0x1000 + 5 + 0x10), ins.branchTarget(&call, 0x1000));

    const jb = [_]u8{ 0x72, 0xFE };
    const j = try decode(&jb, .x64);
    try testing.expectEqual(Branch.jcc, j.branch);
    try testing.expectEqual(@as(?u64, 0x2000), j.branchTarget(&jb, 0x2000));

    const lea = [_]u8{ 0x48, 0x8D, 0x0D, 0xF9, 0xFF, 0xFF, 0xFF };
    const l = try decode(&lea, .x64);
    try testing.expect(l.rip_relative);
    try testing.expectEqual(@as(?u64, 0x3000), l.ripTarget(&lea, 0x3000));

    const imm_after_disp = [_]u8{ 0xC7, 0x05, 0x10, 0, 0, 0, 0x78, 0x56, 0x34, 0x12 }; // mov dword [rip+0x10], imm32
    const m = try decode(&imm_after_disp, .x64);
    try testing.expectEqual(@as(u8, 10), m.len);
    try testing.expectEqual(@as(?u64, 0x100 + 10 + 0x10), m.ripTarget(&imm_after_disp, 0x100));
    try testing.expectEqual(@as(i64, 0x12345678), m.immediate(&imm_after_disp));
}

test "invalid and truncated" {
    try testing.expectError(error.InvalidInstruction, decode(&.{0x06}, .x64));
    try testing.expectError(error.InvalidInstruction, decode(&.{ 0x0F, 0x04 }, .x64));
    try testing.expectError(error.Truncated, decode(&.{ 0xE8, 0, 0 }, .x64));
    try testing.expectError(error.Truncated, decode(&.{0x48}, .x64));
    try testing.expectError(error.InvalidInstruction, decode(&@as([16]u8, @splat(0x66)), .x64));
}
