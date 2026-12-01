const std = @import("std");
const builtin = @import("builtin");
const zb = @import("zbone");
const windows = std.os.windows;
const testing = std.testing;

const is_64 = builtin.cpu.arch == .x86_64;

// ---- functions under test -------------------------------------------------

noinline fn add(a: i32, b: i32) callconv(.c) i32 {
    // Enough work that the prologue is longer than a jump.
    var x: i32 = a;
    x +%= b;
    std.mem.doNotOptimizeAway(&x);
    return x;
}

noinline fn sub(a: i32, b: i32) callconv(.c) i32 {
    var x: i32 = a;
    x -%= b;
    std.mem.doNotOptimizeAway(&x);
    return x;
}

/// Calls through a runtime pointer so the call cannot be inlined or folded.
fn callAdd(a: i32, b: i32) i32 {
    var f: *const fn (i32, i32) callconv(.c) i32 = &add;
    std.mem.doNotOptimizeAway(&f);
    return f(a, b);
}

// Hand-written x64 functions whose prologues exercise the relocator.
export var zb_test_value: i32 = 40;
comptime {
    if (is_64) asm (
        \\.text
        \\.globl zb_test_rip
        \\.p2align 4
        \\zb_test_rip:
        \\  movl zb_test_value(%rip), %eax
        \\  addl %ecx, %eax
        \\  ret
        \\  int3
        \\  int3
        \\.globl zb_test_jcc
        \\.p2align 4
        \\zb_test_jcc:
        \\  testl %ecx, %ecx
        \\  je 1f
        \\  movl $1, %eax
        \\  ret
        \\1:
        \\  movl $2, %eax
        \\  ret
        \\  int3
        \\  int3
        \\  int3
        \\  int3
        \\  int3
        \\  int3
    );
}
extern fn zb_test_rip(x: i32) callconv(.c) i32;
extern fn zb_test_jcc(x: i32) callconv(.c) i32;

fn callPtr(comptime F: type, f: *const F, args: anytype) @typeInfo(F).@"fn".return_type.? {
    var p = f;
    std.mem.doNotOptimizeAway(&p);
    return @call(.auto, p, args);
}

// ---- pattern / module / pe ------------------------------------------------

test "modules and exports" {
    const ntdll = zb.module.findUtf8("ntdll.dll") orelse return error.NoNtdll;
    const nt_close = ntdll.getExport("NtClose") orelse return error.NoExport;
    try testing.expectEqual(ntdll.procAddress("NtClose"), nt_close);
    try testing.expect(ntdll.contains(nt_close));

    // Same module found case-insensitively and without extension.
    try testing.expectEqual(ntdll.base, zb.module.findUtf8("NTDLL").?.base);
    try testing.expectEqual(ntdll.base, zb.module.fromAddress(nt_close).?.base);

    const k32 = zb.module.findUtf8("kernel32.dll") orelse return error.NoKernel32;
    // HeapAlloc is commonly a forwarder to ntdll; both resolution paths agree.
    try testing.expectEqual(k32.procAddress("HeapAlloc"), k32.getExport("HeapAlloc"));

    const main = zb.module.main();
    try testing.expect(main.contains(@intFromPtr(&add)));

    var count: usize = 0;
    var it = zb.module.iterator();
    defer it.deinit();
    while (it.next()) |_| count += 1;
    try testing.expect(count >= 3);
}

test "pe imports and sections" {
    const main = zb.module.main();
    const img = try main.image();
    try testing.expect(img.is64() == is_64);
    try testing.expect(img.section(".text") != null);
    const imp = img.findImport("ntdll.dll", "NtClose") orelse return error.NoImport;
    const slot: *const usize = @ptrFromInt(main.base + imp.iat_rva);
    // `&ntdll.NtClose` is the executable's import thunk; the slot holds the export.
    try testing.expectEqual(zb.module.findUtf8("ntdll").?.getExport("NtClose").?, slot.*);
}

const marker: [9]u8 linksection(".rdata") = "ZBONEMARK".*;

test "pattern scan in a module" {
    const main = zb.module.main();
    const code: [*]const u8 = @ptrCast(&add);
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    for (code[0..12], 0..) |b, i| {
        if (i == 4) try w.writeAll("?? ") else try w.print("{X:0>2} ", .{b});
    }
    const p = try zb.Pattern.parseAlloc(testing.allocator, w.buffered());
    defer p.deinit(testing.allocator);
    // Debug-mode prologues repeat a lot, so collect every hit.
    const hits = try testing.allocator.alloc(usize, 1 << 16);
    defer testing.allocator.free(hits);
    const n = main.scanCode(p, hits);
    try testing.expect(n >= 1);
    try testing.expect(std.mem.findScalar(usize, hits[0..n], @intFromPtr(&add)) != null);
    try testing.expect(main.scanSection(".text", p).? <= @intFromPtr(&add));

    // A marker in read-only data. The pattern itself is also stored in
    // .rdata (inverted), and must not count as a hit.
    const img = try main.image();
    const rdata = img.section(".rdata").?;
    var it = zb.pat("5A 42 4F 4E ?? 4D 41 52 4B").iterator(img.sectionData(rdata));
    var found = false;
    while (it.next()) |off| found = found or main.base + rdata.virtual_address + off == @intFromPtr(&marker);
    try testing.expect(found);

    // Comptime patterns too.
    const ret_pat = zb.pat("C3");
    try testing.expect(main.scan(ret_pat) != null);

    // Exactly-one-match scans.
    try testing.expectError(error.MultipleMatches, main.scanCodeUnique(ret_pat));
    try testing.expectError(error.NotFound, main.scanCodeUnique(zb.pat("0F 0B 0F 0B 0F 0B 0F 0B CC 0F 0B 0F 0B")));
    try testing.expectError(error.SectionNotFound, main.scanSectionUnique(".nope", ret_pat));
    const zbmark = zb.pat("5A 42 4F 4E 45 4D 41 52 4B");
    const mark_addr = try main.scanSectionUnique(".rdata", zbmark);
    try testing.expectEqual(@intFromPtr(&marker), mark_addr);

    // Many patterns over the code sections in one pass.
    const sigs = .{ .ret = ret_pat, .add = p, .missing = zb.pat("0F 0B 0F 0B 0F 0B 0F 0B CC 0F 0B") };
    const each = main.scanCodeEach(sigs);
    try testing.expect(each.ret != null);
    try testing.expectEqual(main.scanCode(p, hits[0..1]) == 1, each.add != null);
    try testing.expectEqual(hits[0], each.add.?);
    try testing.expectEqual(@as(?usize, null), each.missing);
    var diag: zb.pattern.Diagnostic = .{};
    try testing.expectError(error.MultipleMatches, main.scanCodeEachUnique(sigs, &diag));
    try testing.expectEqualStrings("ret", diag.name);
}

test "decode live code" {
    const code: [*]const u8 = @ptrCast(&add);
    var it: zb.x86.decoder.Iterator = .{ .code = code[0..512], .ip = @intFromPtr(&add) };
    var n: usize = 0;
    while (try it.next()) |e| {
        n += 1;
        if (e.ins.branch == .ret) break;
    }
    try testing.expect(n > 1);
}

// ---- memory ---------------------------------------------------------------

test "memory protect, query, near slots" {
    const mem = try zb.memory.alloc(0x1000, zb.memory.Protection.rw);
    defer zb.memory.free(@intFromPtr(mem.ptr));
    const r = try zb.memory.query(@intFromPtr(mem.ptr));
    try testing.expect(r.isReadable() and !r.isExecutable());
    const old = try zb.memory.protect(@intFromPtr(mem.ptr), 0x1000, zb.memory.Protection.rx);
    try testing.expect(old.READWRITE);
    try testing.expect((try zb.memory.query(@intFromPtr(mem.ptr))).isExecutable());

    const target = @intFromPtr(&add);
    const slot = try zb.memory.code.allocSlot(.near(target));
    defer zb.memory.code.freeSlot(slot);
    try testing.expect(zb.memory.Range.near(target).contains(@intFromPtr(slot), slot.len));
    // Slots are recycled.
    const slot2 = try zb.memory.code.allocSlot(.near(target));
    zb.memory.code.freeSlot(slot2);
}

// ---- hooks ----------------------------------------------------------------

const AddFn = fn (i32, i32) callconv(.c) i32;
var add_hook: zb.hook.Detour(AddFn) = undefined;

fn addDetour(a: i32, b: i32) callconv(.c) i32 {
    return add_hook.original(a, b) * 10;
}

test "detour" {
    add_hook = try .init(&add, &addDetour);
    defer add_hook.deinit();
    try testing.expectEqual(@as(i32, 5), callAdd(2, 3));
    try add_hook.enable();
    try testing.expectEqual(@as(i32, 50), callAdd(2, 3));
    try testing.expectError(error.AlreadyEnabled, add_hook.enable());
    try add_hook.disable();
    try testing.expectEqual(@as(i32, 5), callAdd(2, 3));
    try add_hook.enable();
    try testing.expectEqual(@as(i32, 70), callAdd(3, 4));
}

const CtxHook = zb.hook.Detour(AddFn);
const Tag = struct { mul: i32, hits: u32 = 0 };

/// One handler for both `add` and `sub`; the hook tells them apart.
fn ctxHandler(h: *CtxHook, a: i32, b: i32) i32 {
    const tag = h.contextAs(Tag);
    tag.hits += 1;
    // A nested hooked call must not disturb `h`.
    const inner = if (tag.mul == 10) callPtr(AddFn, &sub, .{ a, b }) else 0;
    return h.original(a, b) * h.contextAs(Tag).mul + inner;
}

test "detour with context" {
    var add_tag: Tag = .{ .mul = 10 };
    var sub_tag: Tag = .{ .mul = 100 };
    var add_h: CtxHook = undefined;
    var sub_h: CtxHook = undefined;
    try add_h.initContext(@intFromPtr(&add), ctxHandler, &add_tag);
    defer add_h.deinit();
    try sub_h.initContext(@intFromPtr(&sub), ctxHandler, &sub_tag);
    defer sub_h.deinit();
    try add_h.enable();
    try sub_h.enable();

    // add: (2+3)*10 + nested sub (2-3)*100
    try testing.expectEqual(@as(i32, 50 - 100), callAdd(2, 3));
    try testing.expectEqual(@as(i32, 300), callPtr(AddFn, &sub, .{ 7, 4 }));
    try testing.expectEqual(@as(u32, 1), add_tag.hits);
    try testing.expectEqual(@as(u32, 2), sub_tag.hits);

    // Calls from other threads find their hook too.
    if (!builtin.single_threaded) {
        var r: i32 = 0;
        const t = try std.Thread.spawn(.{}, struct {
            fn run(out: *i32) void {
                out.* = callPtr(AddFn, &sub, .{ 1, 1 });
            }
        }.run, .{&r});
        t.join();
        try testing.expectEqual(@as(i32, 0), r);
        try testing.expectEqual(@as(u32, 3), sub_tag.hits);
    }

    try sub_h.disable();
    try testing.expectEqual(@as(i32, 3), callPtr(AddFn, &sub, .{ 7, 4 }));
}

const RipFn = fn (i32) callconv(.c) i32;
var rip_hook: zb.hook.Detour(RipFn) = undefined;
var jcc_hook: zb.hook.Detour(RipFn) = undefined;

fn ripDetour(x: i32) callconv(.c) i32 {
    return rip_hook.original(x) + 1000;
}
fn jccDetour(x: i32) callconv(.c) i32 {
    return jcc_hook.original(x) + 1000;
}

test "detour relocates rip-relative and conditional prologues" {
    if (!is_64) return error.SkipZigTest;
    rip_hook = try .init(&zb_test_rip, &ripDetour);
    defer rip_hook.deinit();
    try rip_hook.enable();
    try testing.expectEqual(@as(i32, 1042), callPtr(RipFn, &zb_test_rip, .{2}));
    zb_test_value = 1;
    try testing.expectEqual(@as(i32, 1003), callPtr(RipFn, &zb_test_rip, .{2}));

    jcc_hook = try .init(&zb_test_jcc, &jccDetour);
    defer jcc_hook.deinit();
    try jcc_hook.enable();
    try testing.expectEqual(@as(i32, 1001), callPtr(RipFn, &zb_test_jcc, .{5}));
    try testing.expectEqual(@as(i32, 1002), callPtr(RipFn, &zb_test_jcc, .{0}));
}

var stress_stop: std.atomic.Value(bool) = .init(false);
var stress_calls: std.atomic.Value(usize) = .init(0);

fn stressWorker() void {
    while (!stress_stop.load(.acquire)) {
        const r = callAdd(1, 2);
        if (r != 3 and r != 30) @panic("hooked function returned garbage");
        _ = stress_calls.fetchAdd(1, .monotonic);
    }
}

test "detour toggling under concurrent calls" {
    if (builtin.single_threaded) return error.SkipZigTest;
    add_hook = try .init(&add, &addDetour);
    defer add_hook.deinit();
    stress_stop.store(false, .release);
    var threads: [3]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, stressWorker, .{});
    for (0..200) |_| {
        try add_hook.enable();
        try add_hook.disable();
    }
    stress_stop.store(true, .release);
    for (threads) |t| t.join();
    try testing.expect(stress_calls.load(.monotonic) > 0);
}

var mid_hits: u32 = 0;
var mid_seen_arg: i64 = 0;

fn midCallback(h: *zb.hook.MidHook, regs: *zb.hook.Registers) void {
    _ = h;
    mid_hits += 1;
    mid_seen_arg = @as(i32, @truncate(@as(i64, @bitCast(@as(u64, regs.arg(0))))));
    if (is_64) regs.rcx = 100; // change the first argument
}

test "mid-function hook" {
    var h: zb.hook.MidHook = undefined;
    try h.init(@intFromPtr(&add), midCallback, null);
    defer h.deinit();
    try h.enable();
    const r = callAdd(7, 1);
    try testing.expectEqual(@as(u32, 1), mid_hits);
    try testing.expectEqual(@as(i64, 7), mid_seen_arg);
    try testing.expectEqual(@as(i32, if (is_64) 101 else 8), r);
    try h.disable();
    try testing.expectEqual(@as(i32, 8), callAdd(7, 1));
    try testing.expectEqual(@as(u32, 1), mid_hits);
}

fn bpCount(bp: *zb.hook.Breakpoint, ctx: *windows.CONTEXT) void {
    _ = bp;
    _ = ctx;
}

fn bpRedirect(bp: *zb.hook.Breakpoint, ctx: *windows.CONTEXT) void {
    _ = bp;
    zb.thread.setIp(ctx, @intFromPtr(&sub));
}

test "software breakpoint" {
    var bp: zb.hook.Breakpoint = undefined;
    try bp.initSoftware(@intFromPtr(&add), bpCount, null);
    defer bp.deinit();
    try bp.enable();
    try testing.expectEqual(@as(i32, 5), callAdd(2, 3));
    try testing.expectEqual(@as(i32, 9), callAdd(4, 5));
    try testing.expectEqual(@as(usize, 2), bp.hits.load(.monotonic));
    bp.callback = bpRedirect;
    try testing.expectEqual(@as(i32, -1), callAdd(2, 3));
    try bp.disable();
    try testing.expectEqual(@as(i32, 5), callAdd(2, 3));
}

test "hardware execute breakpoint" {
    var bp: zb.hook.Breakpoint = undefined;
    try bp.initHardware(@intFromPtr(&add), bpCount, null, .{ .scope = .current_thread });
    defer bp.deinit();
    try bp.enable();
    try testing.expectEqual(@as(i32, 5), callAdd(2, 3));
    try testing.expectEqual(@as(usize, 1), bp.hits.load(.monotonic));
    bp.callback = bpRedirect;
    try testing.expectEqual(@as(i32, -1), callAdd(2, 3));
    try bp.disable();
    try testing.expectEqual(@as(i32, 5), callAdd(2, 3));
    try testing.expectEqual(@as(usize, 2), bp.hits.load(.monotonic));
}

var watched: u32 = 0;

test "hardware data breakpoint" {
    var bp: zb.hook.Breakpoint = undefined;
    try bp.initHardware(@intFromPtr(&watched), bpCount, null, .{ .condition = .write, .size = .dword, .scope = .all_threads });
    defer bp.deinit();
    try bp.enable();
    const p: *volatile u32 = &watched;
    p.* = 1;
    p.* = 2;
    _ = p.*;
    try bp.disable();
    p.* = 3;
    try testing.expectEqual(@as(usize, 2), bp.hits.load(.monotonic));
}

const NtCloseFn = @TypeOf(windows.ntdll.NtClose);
var iat_hook: zb.hook.Iat(NtCloseFn) = undefined;
var iat_hits: u32 = 0;

fn ntCloseDetour(h: windows.HANDLE) callconv(.winapi) windows.NTSTATUS {
    iat_hits += 1;
    return iat_hook.original(h);
}

test "iat hook" {
    iat_hook = try .init(zb.module.main(), "ntdll", "NtClose", &ntCloseDetour);
    defer iat_hook.deinit();
    try iat_hook.enable();
    const t = try zb.thread.Thread.open(windows.GetCurrentThreadId(), zb.thread.Access.all);
    t.close();
    try testing.expectEqual(@as(u32, 1), iat_hits);
    try iat_hook.disable();

    // Same slot found by address.
    const real: *const NtCloseFn = @ptrFromInt(zb.module.findUtf8("ntdll").?.getExport("NtClose").?);
    var by_addr: zb.hook.Iat(NtCloseFn) = try .initByAddress(zb.module.main(), real, &ntCloseDetour);
    defer by_addr.deinit();
    try testing.expectEqual(iat_hook.entry.slot, by_addr.entry.slot);
}

const IatCtx = zb.hook.Iat(NtCloseFn);
fn ntCloseCtx(h: *IatCtx, handle: windows.HANDLE) callconv(.winapi) windows.NTSTATUS {
    h.contextAs(u32).* += 1;
    return h.original(handle);
}

test "iat hook with context" {
    var hits: u32 = 0;
    var h: IatCtx = undefined;
    try h.initContext(zb.module.main(), "ntdll", "NtClose", ntCloseCtx, &hits);
    defer h.deinit();
    try h.enable();
    const t = try zb.thread.Thread.open(windows.GetCurrentThreadId(), zb.thread.Access.all);
    t.close();
    try testing.expectEqual(@as(u32, 1), hits);
    try h.disable();
}

const VersionFn = fn (*windows.RTL_OSVERSIONINFOW) callconv(.winapi) windows.NTSTATUS;
fn fakeVersion(info: *windows.RTL_OSVERSIONINFOW) callconv(.winapi) windows.NTSTATUS {
    info.dwMajorVersion = 99;
    return .SUCCESS;
}

test "eat hook" {
    const ntdll = zb.module.findUtf8("ntdll.dll").?;
    const before = ntdll.getExport("RtlGetVersion").?;
    var h: zb.hook.Eat(VersionFn) = try .init(ntdll, "RtlGetVersion", &fakeVersion);
    defer h.deinit();
    try testing.expectEqual(before, @intFromPtr(h.original));
    try h.enable();
    const now = ntdll.getExport("RtlGetVersion").?;
    try testing.expect(now != before);
    var info: windows.RTL_OSVERSIONINFOW = undefined;
    _ = callPtr(VersionFn, @ptrFromInt(now), .{&info});
    try testing.expectEqual(@as(u32, 99), info.dwMajorVersion);
    try h.disable();
    try testing.expectEqual(before, ntdll.getExport("RtlGetVersion").?);
}

const EatCtx = zb.hook.Eat(VersionFn);
fn versionCtx(h: *EatCtx, info: *windows.RTL_OSVERSIONINFOW) windows.NTSTATUS {
    const r = h.original(info);
    info.dwMajorVersion = h.contextAs(u32).*;
    return r;
}

test "eat hook with context" {
    const ntdll = zb.module.findUtf8("ntdll.dll").?;
    const before = ntdll.getExport("RtlGetVersion").?;
    var major: u32 = 77;
    var h: EatCtx = undefined;
    try h.initContext(ntdll, "RtlGetVersion", versionCtx, &major);
    defer h.deinit();
    try h.enable();
    const now = ntdll.getExport("RtlGetVersion").?;
    try testing.expect(now != before);
    var info: windows.RTL_OSVERSIONINFOW = undefined;
    info.dwOSVersionInfoSize = @sizeOf(windows.RTL_OSVERSIONINFOW);
    try testing.expectEqual(windows.NTSTATUS.SUCCESS, callPtr(VersionFn, @ptrFromInt(now), .{&info}));
    try testing.expectEqual(@as(u32, 77), info.dwMajorVersion);
    try h.disable();
    try testing.expectEqual(before, ntdll.getExport("RtlGetVersion").?);
}

const Obj = extern struct {
    vtable: [*]const usize,
    value: i32,
};
const Method = fn (*Obj) callconv(.c) i32;
fn methodA(o: *Obj) callconv(.c) i32 {
    return o.value;
}
fn methodB(o: *Obj) callconv(.c) i32 {
    return o.value * 2;
}
fn methodHooked(o: *Obj) callconv(.c) i32 {
    return -o.value;
}

test "vtable hooks" {
    var table = [_]usize{ 0xDEAD, @intFromPtr(&methodA), @intFromPtr(&methodB) };
    var o1: Obj = .{ .vtable = table[1..].ptr, .value = 5 };
    var o2: Obj = .{ .vtable = table[1..].ptr, .value = 7 };
    const call = struct {
        fn f(o: *Obj, i: usize) i32 {
            const m: *const Method = @ptrFromInt(o.vtable[i]);
            return callPtr(Method, m, .{o});
        }
    }.f;

    var h: zb.hook.VTable(Method) = .initObject(&o1, 1, &methodHooked);
    try h.enable();
    try testing.expectEqual(@as(i32, -5), call(&o1, 1));
    try testing.expectEqual(@as(i32, -7), call(&o2, 1));
    try h.disable();
    try testing.expectEqual(@as(i32, 10), call(&o1, 1));

    var shadow: zb.hook.ShadowVTable = try .init(testing.allocator, &o1, 2);
    defer shadow.deinit(testing.allocator);
    _ = shadow.set(0, &methodHooked);
    shadow.enable();
    try testing.expectEqual(@as(i32, -5), call(&o1, 0));
    try testing.expectEqual(@as(i32, 7), call(&o2, 0));
    try testing.expectEqual(@as(usize, 0xDEAD), (o1.vtable - 1)[0]);
    shadow.disable();
    try testing.expectEqual(@as(i32, 5), call(&o1, 0));
}

const VtCtx = zb.hook.VTable(Method);
/// Serves both methods; the context holds the multiplier.
fn methodCtx(h: *VtCtx, o: *Obj) i32 {
    return h.original(o) * h.contextAs(i32).*;
}

test "vtable hooks with context" {
    var table = [_]usize{ 0xDEAD, @intFromPtr(&methodA), @intFromPtr(&methodB) };
    var o: Obj = .{ .vtable = table[1..].ptr, .value = 5 };
    var m0: i32 = 100;
    var m1: i32 = -1;
    var h: [2]VtCtx = undefined;
    try h[0].initContextObject(&o, 0, methodCtx, &m0);
    defer h[0].deinit();
    try h[1].initContextObject(&o, 1, methodCtx, &m1);
    defer h[1].deinit();
    for (&h) |*x| try x.enable();
    try testing.expectEqual(@as(i32, 500), callPtr(Method, @ptrFromInt(o.vtable[0]), .{&o}));
    try testing.expectEqual(@as(i32, -10), callPtr(Method, @ptrFromInt(o.vtable[1]), .{&o}));
    for (&h) |*x| try x.disable();
    try testing.expectEqual(@as(i32, 5), callPtr(Method, @ptrFromInt(o.vtable[0]), .{&o}));
}

test "profile probe" {
    const P = zb.profile.Probe(AddFn, "add");
    try P.install(&add);
    defer P.uninstall();
    for (0..10) |i| try testing.expectEqual(@as(i32, @intCast(i + 1)), callAdd(@intCast(i), 1));
    const s = P.stats.summary();
    try testing.expectEqual(@as(u64, 10), s.calls);
    var buf: [128]u8 = undefined;
    _ = try std.fmt.bufPrint(&buf, "{f}", .{s});
}

test "follow jumps through import thunk" {
    // `&ntdll.NtClose` is a `jmp [__imp_NtClose]` thunk in the executable.
    const thunk = @intFromPtr(&windows.ntdll.NtClose);
    const real = zb.module.findUtf8("ntdll").?.getExport("NtClose").?;
    try testing.expect(thunk != real);
    try testing.expectEqual(real, zb.hook.followJumps(thunk));
}

// ---- threads / processes --------------------------------------------------

test "thread list and freezer" {
    const ids = try zb.thread.list(testing.allocator, null);
    defer testing.allocator.free(ids);
    try testing.expect(std.mem.findScalar(u32, ids, windows.GetCurrentThreadId()) != null);
    var f = try zb.thread.Freezer.freeze();
    f.thaw();
}

fn remoteDouble(arg: ?*anyopaque) callconv(.winapi) u32 {
    return @intCast(@intFromPtr(arg) * 2);
}

var remote_value: u64 = 0x1122334455667788;

test "process (self through a real handle)" {
    var list = try zb.process.list(testing.allocator);
    defer list.deinit();
    const me = windows.GetCurrentProcessId();
    var found = false;
    for (list.entries) |e| found = found or e.pid == me;
    try testing.expect(found);

    const p = try zb.Process.open(me, zb.process.Access.all);
    defer p.close();

    try testing.expectEqual(remote_value, try p.readValue(u64, @intFromPtr(&remote_value)));
    try p.writeValue(u64, @intFromPtr(&remote_value), 42);
    try testing.expectEqual(@as(u64, 42), remote_value);

    const mods = try p.modules(testing.allocator);
    defer zb.Process.freeModules(testing.allocator, mods);
    try testing.expect(mods.len >= 3);
    try testing.expectEqual(zb.module.main().base, mods[0].base);

    const nt_mod = (try p.findModule(testing.allocator, "ntdll.dll")).?;
    defer {
        testing.allocator.free(nt_mod.name);
        testing.allocator.free(nt_mod.path);
    }
    const local = zb.module.findUtf8("ntdll.dll").?;
    try testing.expectEqual(local.getExport("NtClose"), try p.getExport(testing.allocator, nt_mod, "NtClose"));

    const k32 = (try p.findModule(testing.allocator, "kernel32")).?;
    defer {
        testing.allocator.free(k32.name);
        testing.allocator.free(k32.path);
    }
    try testing.expectEqual(zb.module.findUtf8("kernel32").?.procAddress("HeapAlloc"), try p.getExport(testing.allocator, k32, "HeapAlloc"));

    try testing.expectEqual(@as(u32, 42), try p.call(@intFromPtr(&remoteDouble), 21, std.time.ns_per_s * 10));

    const pat = zb.pat("88 77 66 55 44 33 22 11");
    remote_value = 0x1122334455667788;
    const lo = @intFromPtr(&remote_value) & ~@as(usize, 0xFFFF);
    const hi = @intFromPtr(&remote_value) + 0x10000;
    const hit = try p.scan(testing.allocator, pat, lo, hi);
    try testing.expectEqual(@as(?usize, @intFromPtr(&remote_value)), hit);
    try testing.expectEqual(@intFromPtr(&remote_value), try p.scanUnique(testing.allocator, pat, @intFromPtr(&remote_value), hi));
    try testing.expectError(error.NotFound, p.scanUnique(testing.allocator, zb.pat("DE C0 AD 0B DE C0 AD 0B 13 37"), lo, hi));
    const remote_sigs = .{ .value = pat, .short = zb.pat("88 77 66 55"), .none = zb.pat("DE C0 AD 0B DE C0 AD 0B 13 37") };
    const found_each = try p.scanEach(testing.allocator, remote_sigs, lo, hi);
    try testing.expectEqual(@as(?usize, @intFromPtr(&remote_value)), found_each.value);
    try testing.expectEqual(@as(?usize, null), found_each.none);
    const uniq = try p.scanEachUnique(testing.allocator, .{ .value = pat }, @intFromPtr(&remote_value), hi, null);
    try testing.expectEqual(@intFromPtr(&remote_value), uniq.value);

    const remote = try p.alloc(0x1000, zb.memory.Protection.rw);
    try p.write(remote, "hello");
    var back: [5]u8 = undefined;
    try p.read(remote, &back);
    try testing.expectEqualStrings("hello", &back);
    p.free(remote);

    try p.loadLibrary(testing.allocator, "version.dll");
    try testing.expect(zb.module.findUtf8("version.dll") != null);
}
