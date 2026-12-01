//! Mid-function hooks: run a callback at any instruction with full access to
//! the general purpose registers, flags and XMM registers, then continue with
//! the original code. Register changes made by the callback (except the
//! stack pointer) are written back.
//!
//! ```zig
//! var h: zbone.hook.MidHook = undefined;
//! try h.init(address, onHit, null);   // `h` must not move afterwards
//! try h.enable();
//!
//! fn onHit(hook: *zbone.hook.MidHook, regs: *zbone.hook.Registers) void {
//!     regs.rax = 0;
//! }
//! ```

const std = @import("std");
const builtin = @import("builtin");
const patch_mod = @import("patch.zig");

pub const Error = patch_mod.Error;
const is_64 = builtin.cpu.arch == .x86_64;

/// One XMM register. Byte-backed so the frame has no alignment needs.
pub const Xmm = extern struct {
    bytes: [16]u8,

    /// Reads the low `@sizeOf(T)` bytes as `T` (e.g. `f64`, `f32`, `u64`).
    pub fn get(x: Xmm, comptime T: type) T {
        return std.mem.bytesToValue(T, x.bytes[0..@sizeOf(T)]);
    }

    /// Writes the low `@sizeOf(T)` bytes.
    pub fn set(x: *Xmm, comptime T: type, v: T) void {
        @memcpy(x.bytes[0..@sizeOf(T)], std.mem.asBytes(&v));
    }
};

/// Register frame built on the stack by the common stub. Field order is the
/// memory order produced by the pushes; do not reorder.
pub const Registers = if (is_64) extern struct {
    xmm: [16]Xmm,
    rflags: u64,
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rdi: u64,
    rsi: u64,
    rbp: u64,
    /// Stack pointer at the hooked instruction. Read only.
    rsp: u64,
    rbx: u64,
    rdx: u64,
    rcx: u64,
    _ret: u64,
    rax: u64,

    /// Integer argument `i` at function entry (Windows x64 convention).
    pub fn arg(r: *const @This(), i: usize) u64 {
        return switch (i) {
            0 => r.rcx,
            1 => r.rdx,
            2 => r.r8,
            3 => r.r9,
            else => @as(*const u64, @ptrFromInt(r.rsp + 8 * (i + 1))).*,
        };
    }

    /// Return address, valid when hooking the first instruction of a function.
    pub fn returnAddress(r: *const @This()) u64 {
        return @as(*const u64, @ptrFromInt(r.rsp)).*;
    }
} else extern struct {
    xmm: [8]Xmm,
    edi: u32,
    esi: u32,
    ebp: u32,
    /// Stack pointer at the hooked instruction. Read only.
    esp: u32,
    ebx: u32,
    edx: u32,
    ecx: u32,
    eax: u32,
    eflags: u32,
    _ret: u32,
    _hook: u32,

    /// Stack argument `i` at function entry (cdecl / stdcall).
    pub fn arg(r: *const @This(), i: usize) u32 {
        return @as(*const u32, @ptrFromInt(r.esp + 4 * (i + 1))).*;
    }

    /// Return address, valid when hooking the first instruction of a function.
    pub fn returnAddress(r: *const @This()) u32 {
        return @as(*const u32, @ptrFromInt(r.esp)).*;
    }
};

comptime {
    std.debug.assert(@sizeOf(Registers) == if (is_64) 400 else 172);
}

/// Called on every hit. Register changes are applied when it returns.
pub const Callback = *const fn (hook: *MidHook, regs: *Registers) void;

/// Mid-function hook. Must stay at a fixed address between `init` and `deinit`.
pub const MidHook = struct {
    /// Called by the common stub; located through `@offsetOf`.
    dispatch_fn: *const fn (*MidHook, *Registers) callconv(.c) void = &dispatch,
    callback: Callback,
    context: ?*anyopaque,
    address: usize,
    patch: patch_mod.Patch,

    /// Prepares the hook. `self` is referenced by generated code, so it
    /// must stay at the same address until `deinit`.
    pub fn init(self: *MidHook, address: usize, callback: Callback, context: ?*anyopaque) Error!void {
        return self.initOptions(address, callback, context, .{});
    }

    /// Like `init` with patch options.
    pub fn initOptions(self: *MidHook, address: usize, callback: Callback, context: ?*anyopaque, options: patch_mod.Options) Error!void {
        var p: patch_mod.Patch = try .init(address, options);
        errdefer p.deinit();
        self.* = .{ .callback = callback, .context = context, .address = address, .patch = p };
        var e = p.emitter();
        if (is_64) {
            e.byte(0x50) catch unreachable; // push rax
            e.bytes(&.{ 0x48, 0xB8 }) catch unreachable; // mov rax, imm64
            e.int(u64, @intFromPtr(self)) catch unreachable;
            e.bytes(&.{ 0xFF, 0x15, 0x02, 0, 0, 0, 0xEB, 0x08 }) catch unreachable; // call [rip+2]; jmp +8
            e.int(u64, @intFromPtr(&commonStub)) catch unreachable;
            e.byte(0x58) catch unreachable; // pop rax
            e.jmp(p.trampoline) catch unreachable;
        } else {
            e.byte(0x68) catch unreachable; // push imm32
            e.int(u32, @intFromPtr(self)) catch unreachable;
            e.call(@intFromPtr(&commonStub)) catch unreachable;
            e.jmp(p.trampoline) catch unreachable;
        }
    }

    /// `context` cast to `*T`. Asserts it is set.
    pub fn contextAs(self: *const MidHook, comptime T: type) *T {
        return @ptrCast(@alignCast(self.context.?));
    }

    /// Writes the jump into the target.
    pub fn enable(self: *MidHook) Error!void {
        return self.patch.enable();
    }

    /// Restores the original bytes.
    pub fn disable(self: *MidHook) Error!void {
        return self.patch.disable();
    }

    /// Disables the hook and frees its code slot.
    pub fn deinit(self: *MidHook) void {
        self.patch.deinit();
    }

    fn dispatch(self: *MidHook, regs: *Registers) callconv(.c) void {
        if (!is_64) regs.esp += 12; // eflags, return address, hook pointer
        self.callback(self, regs);
    }
};

const dispatch_off = @offsetOf(MidHook, "dispatch_fn");

fn xmmSaves(comptime n: usize, comptime sp: []const u8, comptime save: bool) []const u8 {
    var s: []const u8 = "";
    for (0..n) |i| {
        s = s ++ if (save)
            std.fmt.comptimePrint("movdqu %%xmm{d}, {d}(%%{s})\n", .{ i, i * 16, sp })
        else
            std.fmt.comptimePrint("movdqu {d}(%%{s}), %%xmm{d}\n", .{ i * 16, sp, i });
    }
    return s;
}

/// Shared register save/restore stub. Entered with a `call` from the
/// per-hook thunk; returns to it with `ret` so shadow stacks stay balanced.
fn commonStub() callconv(.naked) void {
    if (is_64) {
        // in: [rsp] = return into thunk, [rsp+8] = saved rax, rax = *MidHook
        asm volatile ("pushq %%rcx\n" ++
                "pushq %%rdx\n" ++
                "pushq %%rbx\n" ++
                "leaq 40(%%rsp), %%rcx\n" ++
                "pushq %%rcx\n" ++
                "pushq %%rbp\n" ++
                "pushq %%rsi\n" ++
                "pushq %%rdi\n" ++
                "pushq %%r8\n" ++
                "pushq %%r9\n" ++
                "pushq %%r10\n" ++
                "pushq %%r11\n" ++
                "pushq %%r12\n" ++
                "pushq %%r13\n" ++
                "pushq %%r14\n" ++
                "pushq %%r15\n" ++
                "pushfq\n" ++
                "cld\n" ++
                "subq $256, %%rsp\n" ++
                xmmSaves(16, "rsp", true) ++
                "movq %%rax, %%rcx\n" ++
                "movq %%rsp, %%rdx\n" ++
                "movq %%rsp, %%rbx\n" ++
                "andq $-16, %%rsp\n" ++
                "subq $32, %%rsp\n" ++
                std.fmt.comptimePrint("callq *{d}(%%rcx)\n", .{dispatch_off}) ++
                "movq %%rbx, %%rsp\n" ++
                xmmSaves(16, "rsp", false) ++
                "addq $256, %%rsp\n" ++
                "popfq\n" ++
                "popq %%r15\n" ++
                "popq %%r14\n" ++
                "popq %%r13\n" ++
                "popq %%r12\n" ++
                "popq %%r11\n" ++
                "popq %%r10\n" ++
                "popq %%r9\n" ++
                "popq %%r8\n" ++
                "popq %%rdi\n" ++
                "popq %%rsi\n" ++
                "popq %%rbp\n" ++
                "leaq 8(%%rsp), %%rsp\n" ++
                "popq %%rbx\n" ++
                "popq %%rdx\n" ++
                "popq %%rcx\n" ++
                "retq\n");
    } else {
        // in: [esp] = return into thunk, [esp+4] = *MidHook
        asm volatile ("pushfl\n" ++
                "pushal\n" ++
                "cld\n" ++
                "subl $128, %%esp\n" ++
                xmmSaves(8, "esp", true) ++
                "movl %%esp, %%eax\n" ++
                "movl 168(%%esp), %%ecx\n" ++
                "movl %%esp, %%ebx\n" ++
                "andl $-16, %%esp\n" ++
                "subl $8, %%esp\n" ++
                "pushl %%eax\n" ++
                "pushl %%ecx\n" ++
                std.fmt.comptimePrint("calll *{d}(%%ecx)\n", .{dispatch_off}) ++
                "movl %%ebx, %%esp\n" ++
                xmmSaves(8, "esp", false) ++
                "addl $128, %%esp\n" ++
                "popal\n" ++
                "popfl\n" ++
                "retl $4\n");
    }
}
