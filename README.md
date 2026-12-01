# zbone

User-mode Windows memory, module, process and hooking library for Zig 0.17,
modeled on [Blackbone](https://github.com/DarthTon/Blackbone). Supports x86 and
x86-64. Uses `std.os.windows` / `std.os.windows.ntdll` and `std.coff` wherever
they have what's needed. No kernel components.

```zig
// build.zig.zon: .zbone = .{ .path = "../zbone" }   (or a URL + hash)
const zbone = b.dependency("zbone", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("zbone", zbone.module("zbone"));
```

## What's in it

| Area | Module | Blackbone counterpart |
|---|---|---|
| IDA patterns, parsed at comptime | `zb.pat`, `zb.Pattern` | `PatternSearch` |
| x86/x64 length decoder + instruction relocator | `zb.x86` | (AsmJit / internal LDasm) |
| PE parsing (sections, exports, imports, forwarders) on top of `std.coff` | `zb.pe` | `PEImage` |
| Local memory: protect, query, alloc, patch, near code slots | `zb.memory` | `ProcessMemory` (local) |
| Loaded modules, exports, pattern scans | `zb.module` | `ProcessModules` |
| Threads: suspend/resume, contexts, freeze-the-world | `zb.thread` | `ProcessThreads` |
| Other processes: memory, modules, exports, remote threads, DLL injection, scanning | `zb.process` | `Process` / `RemoteExec` (thread based) |
| Inline detours (typed) | `zb.hook.Detour` | `Detour<>` (inline) |
| Mid-function hooks with full register access | `zb.hook.MidHook` | — |
| int3 and hardware (DR0-3) breakpoints, incl. data watchpoints | `zb.hook.Breakpoint` | `Detour<>` (Int3 / HWBP) |
| IAT / EAT / vtable / per-object shadow vtable | `zb.hook.Iat`, `Eat`, `VTable`, `ShadowVTable` | `VTableDetour`, IAT/EAT helpers |
| Function timing probes | `zb.profile` | — |

## Patterns

```zig
const zb = @import("zbone");

// Parsed and validated at compile time; a typo is a compile error.
const p = zb.pat("48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?");
const nibbles = zb.pat("4? 8B ?5");                         // nibble wildcards
const code = zb.pattern.fromCodeMask("\x48\x8B\x00", "xx?"); // code-style

const game = zb.module.main();

// Exactly one match, or error.NotFound / error.MultipleMatches. Use this for
// signatures so an update that makes one ambiguous fails loudly.
const fn_addr = try game.scanCodeUnique(p);          // executable sections
_ = try game.scanSectionUnique(".rdata", nibbles);   // one section
_ = try game.scanUnique(p);                          // whole image
_ = try p.findUnique(bytes);                         // any slice

if (game.scanSection(".text", p)) |addr| {
    // Resolve the RIP-relative operand of the matched instruction.
    const ins = try zb.x86.decode(@as([*]const u8, @ptrFromInt(addr))[0..15], .native);
    const global = ins.ripTarget(@as([*]const u8, @ptrFromInt(addr))[0..15], addr).?;
    _ = global;
}

// Runtime strings (from a config file, ...):
const rp = try zb.Pattern.parseAlloc(gpa, user_string);
defer rp.deinit(gpa);
```

Many signatures at once, reading the data only once:

```zig
const fns = try game.scanCodeEachUnique(.{
    .update = zb.pat("48 89 5C 24 ?? 57 48 83 EC 20"),
    .render = zb.pat("40 53 48 83 EC 20 48 8B D9"),
}, &diag);                                  // diag.name says which one failed
fns.update; fns.render;                     // usize each

const any = zb.pattern.findEach(.{ .a = p, .b = nibbles }, bytes);   // ?usize each
try zb.pattern.scanManyParallel(gpa, &patterns, big_buffer, &results, 2, null);
```

How the scanner works:

* Each pattern picks two anchor bytes, the least likely ones according to
  byte frequencies measured over 134 MB of x86/x64 code. Nibble bytes like
  `4?` can be anchors too.
* Each loop iteration tests both anchors for a full SIMD vector of positions.
  Only positions where both hit are verified, 8 bytes at a time.
* The vector width follows the compile target: 16 positions per iteration
  for the default x86-64 baseline (SSE2), 32 with AVX2, 64 with AVX-512.
  There is no run-time CPU dispatch, so build with `-Dcpu=x86_64_v3` (or
  `native`) to get the AVX2 scan.
* Multi-pattern scans go block by block (32 KiB), so each block stays in
  cache while every pattern searches it.
* `scanManyParallel` splits the input across threads.
* Patterns store their bytes inverted, so a pattern compiled into a module
  never matches its own storage when that module is scanned.

Benchmarks on a Ryzen 7 3700X (AVX2, no AVX-512). The previous
single-anchor scanner, on 59 MiB of x64 code:

| | old | new |
|---|---|---|
| full scan, signature absent | 9.4 GB/s | 20.7 GB/s |
| 64 signatures, uniqueness check | 225 ms | 76 ms (`scanMany`), 16 ms (`scanManyParallel`) |

Vector width by build target, on 177 MiB of x64 code with signatures absent:

| build target | find |
|---|---|
| x86_64 baseline (SSE2, 16-byte vectors) | 18.6 GB/s |
| `-mcpu=x86_64_v3` / `native` (AVX2, 32-byte vectors) | 25.0 GB/s |

Run `zig build bench -Doptimize=ReleaseFast -- <files>` to measure your own
binaries.

## Hooks

```zig
const Fn = fn (i32, i32) callconv(.c) i32;
var hook: zb.hook.Detour(Fn) = undefined;

fn myAdd(a: i32, b: i32) callconv(.c) i32 {
    return hook.original(a, b) * 10;      // original = trampoline
}

hook = try .init(&add, &myAdd);           // or .initAddress(addr, &myAdd, .{})
try hook.enable();
defer hook.deinit();
```

Hooks with a context: the handler gets the hook as its first argument, so
it can call `original` and read `context` without a global. One handler can
then serve any number of hooks:

```zig
const H = zb.hook.Detour(Fn);

fn handler(h: *H, a: i32, b: i32) i32 {           // any calling convention
    const stats = h.contextAs(Stats);
    stats.calls += 1;
    return h.original(a, b);
}

var hooks: [2]H = undefined;                       // must not move after init
try hooks[0].initContext(addr_a, handler, &stats_a);
try hooks[1].initContext(addr_b, handler, &stats_b);
```

The entry stub stores the hook pointer in the TEB's `ArbitraryUserPointer`
(`mov gs:[0x28], rax` on x64, `mov fs:[0x14], eax` on x86, with rax/eax saved
around it) and jumps to a generated function with `Fn`'s signature. That
function reads it before anything else runs, so nested and recursive hooked
calls each see their own hook. No registers are clobbered. `MidHook` and `Breakpoint` already take a
`context`. Every hook type with a context has `contextAs(T)`.

* Trampolines go in 256-byte code slots allocated within ±2 GiB of the target,
  so the patch is always a 5-byte `jmp rel32`. RIP-relative operands,
  `jcc`/`jmp`/`call` (rel8/rel32), `loop`/`jrcxz` and `xbegin` are rewritten.
  Branches that land inside the stolen bytes are remapped.
* `enable`/`disable` suspend the other threads and move any instruction pointer
  that sits inside the bytes being replaced into the trampoline, or back out
  of it. (Pass `.freeze_threads = false` to skip this.)
* `zb.hook.followJumps(addr)` skips import thunks and `jmp` stubs.

Mid-function hook (any instruction, registers readable and writable):

```zig
var mh: zb.hook.MidHook = undefined;          // must not move after init
try mh.init(addr, struct {
    fn cb(_: *zb.hook.MidHook, r: *zb.hook.Registers) void {
        std.log.info("rcx={x} 5th arg={x}", .{ r.rcx, r.arg(4) });
        r.rax = 0;
    }
}.cb, null);
try mh.enable();
```

The shared save/restore stub is a naked Zig function. It is entered with
`call` and left with `ret`, so CET shadow stacks stay balanced.

Breakpoints (one vectored exception handler serves all of them):

```zig
var bp: zb.hook.Breakpoint = undefined;
try bp.initSoftware(addr, onHit, null);                                  // int3
try bp.initHardware(addr, onHit, null, .{ .scope = .all_threads });      // DRx execute
try bp.initHardware(@intFromPtr(&global), onWrite, null, .{ .condition = .write, .size = .dword });
try bp.enable();

fn onHit(b: *zb.hook.Breakpoint, ctx: *std.os.windows.CONTEXT) void {
    // Leave the IP alone to continue normally, or zb.thread.setIp(ctx, other) to redirect.
}
```

Execute breakpoints continue through a trampoline holding the relocated
original instruction, so the int3 stays in place for other threads and the
resume flag isn't needed.

Table hooks:

```zig
var iat: zb.hook.Iat(@TypeOf(MessageBoxW)) = try .init(zb.module.main(), "user32", "MessageBoxW", &myBox);
var eat: zb.hook.Eat(F) = try .init(ntdll, "RtlGetVersion", &fake);   // affects later GetProcAddress
var vt:  zb.hook.VTable(Method) = .initObject(obj, 3, &myMethod);       // all instances
var sh:  zb.hook.ShadowVTable = try .init(gpa, obj, 12);                 // this instance only
```

`Iat`, `Eat` and `VTable` take a context handler the same way as `Detour`.
The handler gets the hook first, then the function's arguments. For these
hooks the stub lives in a small code slot that `deinit` frees. Each one has an
`initContext*` variant, and the hook must not move after it:

```zig
var ih: zb.hook.Iat(@TypeOf(MessageBoxW)) = undefined;
try ih.initContext(zb.module.main(), "user32", "MessageBoxW", onBox, &counter);
//  also: initContextOrdinal, initContextByAddress

var eh: zb.hook.Eat(F) = undefined;
try eh.initContext(ntdll, "RtlGetVersion", onVersion, &state);

var vh: zb.hook.VTable(Method) = undefined;
try vh.initContextObject(obj, 3, onMethod, &state);   // or initContext(vtable, 3, ...)

fn onMethod(h: *zb.hook.VTable(Method), this: *Obj) i32 {
    return h.original(this) * h.contextAs(i32).*;
}
```

`zb.hook.wrap(F, handler)` builds a function with exactly the signature `F`
that passes its arguments as a tuple to `handler(args: std.meta.ArgsTuple(F))`.
With it, one generic detour can serve functions of any signature.

## Profiling

```zig
noinline fn update(dt: f32) callconv(.c) void { ... }   // noinline: calls must hit the entry

const P = zb.profile.Probe(@TypeOf(update), "update");
try P.install(&update);
defer P.uninstall();
// ...
std.debug.print("{f}\n", .{P.stats.summary()});
// calls=100 total=889.600us avg=8.896us min=1.700us max=16.100us
```

Stats are lock-free on x86-64. Zig has no 64-bit atomics on 32-bit x86, so
there they use an SRW lock.

## Other processes

```zig
const pid = (try zb.process.findByName("app.exe")).?;
const p = try zb.Process.open(pid, zb.process.Access.all);
defer p.close();

const v = try p.readValue(u32, addr);
try p.patch(code_addr, &.{ 0x90, 0x90 });
const mods = try p.modules(gpa);                   // remote PEB walk
defer zb.Process.freeModules(gpa, mods);
const k32 = (try p.findModule(gpa, "kernel32")).?;
const fn_addr = try p.getExport(gpa, k32, "Sleep");
const hit = try p.scan(gpa, zb.pat("DE AD BE EF"), start, end);          // first match or null
const one = try p.scanUnique(gpa, zb.pat("DE AD BE EF"), start, end);    // exactly one
const sigs = try p.scanEachUnique(gpa, .{ .a = pa, .b = pb }, start, end, null); // many, one read
var all: [64]usize = undefined;
const n = try p.scanInto(gpa, zb.pat("DE AD BE EF"), start, end, &all);  // up to 64
_ = try p.call(remote_fn, arg, null);              // NtCreateThreadEx + wait, returns exit code
try p.loadLibrary(gpa, "C:\\path\\profiler.dll"); // LoadLibraryW injection
```

Remote module and export lookup require the target to have the same bitness
as the caller.

## Building and testing

```sh
zig build test                    # portable tests: patterns, decoder, relocator, PE helpers
zig build test-windows -fwine     # x86_64 + x86 Windows integration tests (needs wine off Windows)
zig build examples -Dtarget=x86_64-windows
zig build bench -Doptimize=ReleaseFast -- app.exe game.dll   # scanner benchmark
zig build docs                    # API docs -> zig-out/docs
python -m http.server -d zig-out/docs 8000   # autodocs needs http://, not file://
```

The decoder has been checked against `objdump` over about 3.4M instructions
from wine's x86 and x64 PE DLLs. The x64 lengths match except for `D6`
(SALC), which is correctly rejected because it doesn't exist in 64-bit mode;
the x86 lengths match except where objdump fuses `fwait` with the following
x87 instruction.

## Not included

Kernel driver features, manual mapping, debugger-based remote hooks,
WOW64 cross-bitness tricks, syscall stubs and PDB symbol loading.
