//! Untyped inline patch: the building block of `Detour` and `MidHook`.
//!
//! Slot layout (one code slot allocated near the target):
//!
//!   [0 .. entry_size)    entry stub: what the patched jump lands on
//!                        (a relay jump for detours, a register-saving
//!                        thunk for mid-function hooks)
//!   [entry_size .. )     trampoline: relocated original instructions
//!                        followed by a jump back into the target
//!
//! The target gets a 5-byte `jmp rel32` to the slot entry.

const std = @import("std");
const builtin = @import("builtin");
const memory = @import("../memory.zig");
const thread = @import("../thread.zig");
const decoder = @import("../x86/decoder.zig");
const relocate = @import("../x86/relocate.zig");

/// Bytes at the start of each slot reserved for the entry stub.
pub const entry_size = 64;
/// Length of the `jmp rel32` written into the target.
pub const jmp_len = 5;
/// Maximum number of target bytes that can be displaced.
pub const max_stolen = 32;

/// Options for `Patch.init`.
pub const Options = struct {
    /// Suspend other threads while writing and move any that are executing
    /// the bytes being replaced. Disable only when no other thread can run
    /// the target (e.g. during start-up).
    freeze_threads: bool = true,
    /// Minimum bytes to steal; at least `jmp_len`. Breakpoint hooks use 1.
    min_len: usize = jmp_len,
};

pub const Error = relocate.Error || memory.Error || std.mem.Allocator.Error || error{
    OutOfRange,
    AlreadyEnabled,
    NotEnabled,
};

/// An inline patch: a code slot near the target holding an entry stub and
/// the relocated original instructions.
pub const Patch = struct {
    target: usize,
    slot: memory.code.Slot,
    /// Address of the relocated original code.
    trampoline: usize,
    reloc: relocate.Relocated,
    original: [max_stolen]u8,
    enabled: bool = false,
    freeze_threads: bool,

    /// Relocates the start of `target` into a fresh slot. The caller fills
    /// `entry()` before enabling.
    pub fn init(target: usize, options: Options) Error!Patch {
        const slot = try memory.code.allocSlot(.near(target));
        errdefer memory.code.freeSlot(slot);

        // Read enough bytes to decode instructions that straddle min_len.
        var src: [max_stolen + decoder.max_len]u8 = undefined;
        memory.safeRead(target, &src) catch {
            // The tail may be unreadable (end of section); fall back to what we can get.
            @memset(&src, 0xCC);
            try memory.safeRead(target, src[0..max_stolen]);
        };

        var e: relocate.Emitter = .{
            .buf = slot[entry_size..],
            .address = @intFromPtr(slot) + entry_size,
        };
        const r = try relocate.relocate(&src, target, options.min_len, &e);
        if (r.src_len > max_stolen) return error.UnsupportedInstruction;
        if (!r.terminated) try e.jmp(target + r.src_len);

        var p: Patch = .{
            .target = target,
            .slot = slot,
            .trampoline = @intFromPtr(slot) + entry_size,
            .reloc = r,
            .original = undefined,
            .freeze_threads = options.freeze_threads,
        };
        @memcpy(p.original[0..r.src_len], src[0..r.src_len]);
        return p;
    }

    /// Disables the patch and frees the slot.
    pub fn deinit(p: *Patch) void {
        if (p.enabled) p.disable() catch {};
        memory.code.freeSlot(p.slot);
        p.* = undefined;
    }

    /// The entry stub area, filled by the owner before `enable`.
    pub fn entry(p: *const Patch) []u8 {
        return p.slot[0..entry_size];
    }

    /// Address the patched jump lands on.
    pub fn entryAddress(p: *const Patch) usize {
        return @intFromPtr(p.slot);
    }

    /// An emitter positioned at the start of the entry stub.
    pub fn emitter(p: *const Patch) relocate.Emitter {
        return .{ .buf = p.entry(), .address = p.entryAddress() };
    }

    /// Bytes of the target that are overwritten when enabled.
    pub fn patchLen(p: *const Patch) usize {
        return @min(p.reloc.src_len, jmp_len);
    }

    /// Writes `jmp entry` over the start of the target.
    pub fn enable(p: *Patch) Error!void {
        if (p.enabled) return error.AlreadyEnabled;
        var code: [jmp_len]u8 = undefined;
        code[0] = 0xE9;
        const rel = relocate.rel32From(.native, p.target + jmp_len, p.entryAddress()) orelse return error.OutOfRange;
        std.mem.writeInt(i32, code[1..5], rel, .little);
        try p.write(&code, .to_trampoline);
        p.enabled = true;
    }

    /// Restores the original bytes.
    pub fn disable(p: *Patch) Error!void {
        if (!p.enabled) return error.NotEnabled;
        try p.write(p.original[0..jmp_len], .to_original);
        p.enabled = false;
    }

    /// Patch bytes for the minimum-length (1 byte) breakpoint variant.
    pub fn writeRaw(p: *Patch, bytes: []const u8) Error!void {
        try p.write(bytes, .to_trampoline);
    }

    /// Restores the first `len` original bytes.
    pub fn restoreRaw(p: *Patch, len: usize) Error!void {
        try p.write(p.original[0..len], .to_original);
    }

    const Direction = enum { to_trampoline, to_original };

    fn write(p: *Patch, bytes: []const u8, dir: Direction) Error!void {
        var frozen: ?thread.Freezer = if (p.freeze_threads) try thread.Freezer.freeze() else null;
        defer if (frozen) |*f| f.thaw();
        if (frozen) |*f| f.moveIps(IpMap{ .patch = p, .dir = dir });
        try memory.patch(p.target, bytes);
    }

    const IpMap = struct {
        patch: *const Patch,
        dir: Direction,

        pub fn map(m: IpMap, ip: usize) ?usize {
            const p = m.patch;
            switch (m.dir) {
                .to_trampoline => {
                    if (ip < p.target or ip >= p.target + p.reloc.src_len) return null;
                    const d = p.reloc.srcToDst(ip - p.target) orelse return null;
                    return p.trampoline + d;
                },
                .to_original => {
                    if (ip < p.trampoline or ip >= p.trampoline + p.reloc.dst_len) return null;
                    const s = p.reloc.dstToSrc(ip - p.trampoline) orelse return null;
                    return p.target + s;
                },
            }
        }
    };
};

/// Follows `jmp rel`, `jmp [rip+x]` and `jmp [abs]` chains (import thunks,
/// incremental-linking stubs) to the real function.
pub fn followJumps(address: usize) usize {
    var addr = address;
    var hops: usize = 0;
    while (hops < 8) : (hops += 1) {
        var buf: [decoder.max_len]u8 = undefined;
        memory.safeRead(addr, &buf) catch break;
        const ins = decoder.decode(&buf, .native) catch break;
        switch (ins.branch) {
            .jmp => addr = @intCast(ins.branchTarget(&buf, addr).?),
            .jmp_indirect => {
                if (ins.modrm & 0xC7 != 0x05) break; // only [rip+disp32] / [disp32]
                const slot: usize = if (ins.rip_relative)
                    @intCast(ins.ripTarget(&buf, addr).?)
                else
                    @bitCast(@as(isize, @intCast(ins.displacement(&buf))));
                var v: usize = undefined;
                memory.safeRead(slot, std.mem.asBytes(&v)) catch break;
                addr = v;
            },
            else => break,
        }
    }
    return addr;
}
