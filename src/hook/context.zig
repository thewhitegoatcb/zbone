//! Context passing for hooks whose handler receives the hook object.
//!
//! A per-hook stub stores the hook pointer in the TEB's
//! `NtTib.ArbitraryUserPointer` (`gs:[0x28]` on x64, `fs:[0x14]` on x86) and
//! jumps to an entry function with the hooked function's exact signature.
//! The entry reads the pointer before anything else runs on the thread, then
//! calls `handler(hook, args...)`. Nested and recursive hooked calls each see
//! their own hook, and no registers are clobbered.

const std = @import("std");
const builtin = @import("builtin");
const windows = std.os.windows;
const memory = @import("../memory.zig");
const relocate = @import("../x86/relocate.zig");
const wrap = @import("wrap.zig").wrap;

const is_64 = builtin.cpu.arch == .x86_64;

/// TEB offset of `NtTib.ArbitraryUserPointer`.
const user_pointer_off: u32 = @offsetOf(windows.NT_TIB, "ArbitraryUserPointer");

comptime {
    if (builtin.os.tag == .windows) std.debug.assert(user_pointer_off == if (is_64) 0x28 else 0x14);
}

/// Emits `this -> ArbitraryUserPointer; jmp target`.
pub fn emitStub(e: *relocate.Emitter, this: usize, target: usize) error{NoSpaceLeft}!void {
    if (is_64) {
        try e.byte(0x50); // push rax
        try e.bytes(&.{ 0x48, 0xB8 }); // mov rax, imm64
        try e.int(u64, this);
        try e.bytes(&.{ 0x65, 0x48, 0x89, 0x04, 0x25 }); // mov gs:[0x28], rax
        try e.int(u32, user_pointer_off);
        try e.byte(0x58); // pop rax
    } else {
        try e.byte(0x50); // push eax
        try e.byte(0xB8); // mov eax, imm32
        try e.int(u32, this);
        try e.bytes(&.{ 0x64, 0xA3 }); // mov fs:[0x14], eax
        try e.int(u32, user_pointer_off);
        try e.byte(0x58); // pop eax
    }
    try e.jmpAbs(target);
}

/// A code slot inside `range` holding a stub for `this` and `target`. Free
/// it with `memory.code.freeSlot`.
pub fn allocStub(range: memory.Range, this: usize, target: usize) (memory.Error || error{OutOfRange})!memory.code.Slot {
    const slot = try memory.code.allocSlot(range);
    var e: relocate.Emitter = .{ .buf = slot, .address = @intFromPtr(slot) };
    emitStub(&e, this, target) catch unreachable;
    return slot;
}

/// A function of type `F` that fetches the `*Hook` stored by the stub and
/// calls `handler(hook, args...)`. Checks the handler's signature.
pub fn entry(comptime F: type, comptime Hook: type, comptime handler: anytype) *const F {
    const info = @typeInfo(F).@"fn";
    const H = @TypeOf(handler);
    const hi = switch (@typeInfo(H)) {
        .@"fn" => |f| f,
        else => @compileError("handler must be a function, got " ++ @typeName(H)),
    };
    if (hi.param_types.len != info.param_types.len + 1 or (hi.param_types[0] orelse void) != *Hook)
        @compileError("handler must be fn (*" ++ @typeName(Hook) ++ ", <parameters of " ++ @typeName(F) ++ ">), got " ++ @typeName(H));
    const R = info.return_type.?;
    return wrap(F, struct {
        fn call(args: std.meta.ArgsTuple(F)) R {
            const hook: *Hook = @ptrCast(@alignCast(windows.teb().NtTib.ArbitraryUserPointer));
            return @call(.auto, handler, .{hook} ++ args);
        }
    }.call);
}

/// `context` cast to `*T`. Asserts it is set.
pub fn cast(comptime T: type, context: ?*anyopaque) *T {
    return @ptrCast(@alignCast(context.?));
}
