//! zbone: user-mode memory, module, process and hooking toolkit for Windows
//! (x86 and x86-64), in the spirit of Blackbone.
//!
//! The OS-independent parts (`pattern`, `x86`, `pe`) work on any target.
//!
//! ## Map
//!
//! * `pattern` / `pat`: IDA-style byte patterns, parsed at compile time;
//!   SIMD scanning, many patterns per pass (`findEach`, `scanMany`,
//!   `scanManyParallel`).
//! * `x86`: instruction length decoder, relocator and code emitter.
//! * `pe`: PE image parsing (sections, exports, imports) on top of `std.coff`.
//! * `memory`: protection, queries, allocation, code patching, near code slots.
//! * `module`: modules of the current process, exports, pattern scans.
//! * `thread`: open/suspend/resume, contexts, `Freezer`.
//! * `process`: other processes: memory, modules, exports, remote calls, DLL injection.
//! * `hook`: `Detour`, `MidHook`, `Breakpoint`, `Iat`, `Eat`, `VTable`, `ShadowVTable`, `wrap`.
//! * `profile`: per-function timing probes.
//!
//! ## Example
//!
//! ```zig
//! const zb = @import("zbone");
//!
//! const Fn = fn (i32, i32) callconv(.c) i32;
//! var hook: zb.hook.Detour(Fn) = undefined;
//!
//! fn replacement(a: i32, b: i32) callconv(.c) i32 {
//!     return hook.original(a, b) * 10;
//! }
//!
//! pub fn install() !void {
//!     const addr = zb.module.main().scanSection(".text", zb.pat("48 89 5C 24 ?? 57 48 83 EC 20")) orelse
//!         return error.NotFound;
//!     hook = try .initAddress(addr, &replacement, .{});
//!     try hook.enable();
//! }
//! ```
//!
//! ## Hooking notes
//!
//! * Trampolines live in code slots within ±2 GiB of the target, so every
//!   inline hook patches exactly 5 bytes.
//! * Enabling or disabling an inline hook suspends the other threads and
//!   moves any that are executing the replaced bytes.
//! * Mark functions you hook in your own program `noinline`; inlined call
//!   sites never reach the patched entry point.
//! * `Detour.initContext`, and the `initContext*` functions of `Iat`, `Eat`
//!   and `VTable`, hand the handler its hook (and a user context) instead of
//!   relying on a global, so one handler can serve many hooks.
//! * In Zig, `&some_extern_fn` is the executable's import thunk. Use
//!   `Module.getExport` or `hook.followJumps` to get the real address.

const std = @import("std");
const builtin = @import("builtin");

pub const pattern = @import("pattern.zig");
/// Byte pattern with per-byte masks. See `pattern`.
pub const Pattern = pattern.Pattern;
/// Parses an IDA-style pattern at compile time: `zbone.pat("48 8B ?? ?? C3")`.
pub const pat = pattern.parse;

/// x86 / x86-64 machine code: length decoding, relocation and emission.
pub const x86 = struct {
    pub const decoder = @import("x86/decoder.zig");
    pub const relocate = @import("x86/relocate.zig");
    /// Decodes one instruction. See `decoder.decode`.
    pub const decode = decoder.decode;
    /// A decoded instruction with field offsets and branch info.
    pub const Instruction = decoder.Instruction;
    /// Writes jumps and calls into a buffer that will live at a known address.
    pub const Emitter = relocate.Emitter;
};

pub const pe = @import("pe.zig");

pub const nt = @import("nt.zig");
pub const memory = @import("memory.zig");
pub const thread = @import("thread.zig");
pub const module = @import("module.zig");
/// A module loaded in the current process.
pub const Module = module.Module;
pub const process = @import("process.zig");
/// A handle to another (or the current) process.
pub const Process = process.Process;
pub const profile = @import("profile.zig");

/// Hooking: inline detours, mid-function hooks, breakpoints and pointer-table hooks.
pub const hook = struct {
    const patch = @import("hook/patch.zig");
    const table = @import("hook/table.zig");
    const bp = @import("hook/breakpoint.zig");
    const mid = @import("hook/mid.zig");

    /// Untyped inline patch engine used by `Detour` and `MidHook`.
    pub const Patch = patch.Patch;
    /// Follows import thunks and jump stubs to the real function.
    pub const followJumps = patch.followJumps;
    pub const Detour = @import("hook/detour.zig").Detour;
    /// Runs a callback with full register access at any instruction.
    pub const MidHook = mid.MidHook;
    /// Register frame passed to `MidHook` callbacks.
    pub const Registers = mid.Registers;
    /// int3 or debug-register breakpoint with a callback.
    pub const Breakpoint = bp.Breakpoint;
    /// Breakpoint options and callback types.
    pub const breakpoint = bp;
    /// Import address table hook for one module's imports.
    pub const Iat = table.Iat;
    /// Export address table hook (affects later `GetProcAddress` lookups).
    pub const Eat = table.Eat;
    /// In-place vtable entry hook (all instances).
    pub const VTable = table.VTable;
    /// Per-object vtable copy hook (one instance).
    pub const ShadowVTable = table.ShadowVTable;
    /// Reads the vtable pointer of an object.
    pub const vtableOf = table.vtableOf;
    pub const wrap = @import("hook/wrap.zig").wrap;
};

test {
    _ = pattern;
    _ = x86.decoder;
    _ = x86.relocate;
    _ = pe;
    _ = @import("hook/wrap.zig");
}
