//! Memory of the current process: protection, queries, allocation, code
//! patching and the "near" code allocator used for hook trampolines.

const std = @import("std");
const windows = std.os.windows;
const ntdll = windows.ntdll;
const nt = @import("nt.zig");

/// Page protection flags (`std.os.windows.PAGE`).
pub const PAGE = windows.PAGE;
pub const Error = nt.Error;

/// Common page protections.
pub const Protection = struct {
    pub const none: PAGE = .{ .NOACCESS = true };
    pub const r: PAGE = .{ .READONLY = true };
    pub const rw: PAGE = .{ .READWRITE = true };
    pub const rx: PAGE = .{ .EXECUTE_READ = true };
    pub const rwx: PAGE = .{ .EXECUTE_READWRITE = true };
};

/// A region of virtual memory with uniform state and protection.
pub const Region = struct {
    base: usize,
    size: usize,
    allocation_base: usize,
    protect: PAGE,
    state: nt.MemState,
    type: nt.MemType,

    /// One past the last byte of the region.
    pub fn end(r: Region) usize {
        return r.base + r.size;
    }

    /// True if the pages are backed by memory.
    pub fn isCommitted(r: Region) bool {
        return r.state == .commit;
    }

    /// True if the region can be read without faulting (committed, no guard).
    pub fn isReadable(r: Region) bool {
        const p = r.protect;
        if (r.state != .commit or p.GUARD or p.NOACCESS) return false;
        return p.READONLY or p.READWRITE or p.WRITECOPY or p.EXECUTE_READ or p.EXECUTE_READWRITE or p.EXECUTE_WRITECOPY;
    }

    /// True if the region is committed with an executable protection.
    pub fn isExecutable(r: Region) bool {
        const p = r.protect;
        return r.state == .commit and (p.EXECUTE or p.EXECUTE_READ or p.EXECUTE_READWRITE or p.EXECUTE_WRITECOPY);
    }

    /// Converts a raw `MEMORY_BASIC_INFORMATION`.
    pub fn fromBasic(mbi: nt.MEMORY_BASIC_INFORMATION) Region {
        return .{
            .base = @intFromPtr(mbi.BaseAddress),
            .size = mbi.RegionSize,
            .allocation_base = @intFromPtr(mbi.AllocationBase),
            .protect = mbi.Protect,
            .state = mbi.State,
            .type = mbi.Type,
        };
    }
};

/// Region containing `address` in another process.
pub fn queryIn(process: windows.HANDLE, address: usize) Error!Region {
    var mbi: nt.MEMORY_BASIC_INFORMATION = undefined;
    try nt.check(nt.NtQueryVirtualMemory(process, @ptrFromInt(address), .BasicInformation, &mbi, @sizeOf(nt.MEMORY_BASIC_INFORMATION), null));
    return .fromBasic(mbi);
}

/// Region containing `address` in the current process.
pub fn query(address: usize) Error!Region {
    return queryIn(nt.currentProcess(), address);
}

/// Walks the address space region by region.
pub const RegionIterator = struct {
    process: windows.HANDLE,
    address: usize,
    end: usize,

    /// Next region, or null at the end of the range or on error.
    pub fn next(it: *RegionIterator) ?Region {
        while (it.address < it.end) {
            const r = queryIn(it.process, it.address) catch return null;
            if (r.size == 0 or r.end() <= it.address) return null;
            it.address = r.end();
            return r;
        }
        return null;
    }
};

/// Iterates every region of the current process' user address space.
pub fn regions() RegionIterator {
    const info = nt.SystemInfo.get();
    return .{ .process = nt.currentProcess(), .address = info.min_address, .end = info.max_address };
}

/// Changes protection in another process; returns the previous protection.
pub fn protectIn(process: windows.HANDLE, address: usize, len: usize, new: PAGE) Error!PAGE {
    var base: ?*anyopaque = @ptrFromInt(address);
    var size: usize = len;
    var old: PAGE = undefined;
    try nt.check(ntdll.NtProtectVirtualMemory(process, &base, &size, new, &old));
    return old;
}

/// Changes protection in the current process; returns the previous protection.
pub fn protect(address: usize, len: usize, new: PAGE) Error!PAGE {
    return protectIn(nt.currentProcess(), address, len, new);
}

/// Changes protection and remembers the old one: `defer guard.restore();`.
pub const ProtectGuard = struct {
    address: usize,
    len: usize,
    old: PAGE,

    /// Applies `new` protection and records the old one.
    pub fn init(address: usize, len: usize, new: PAGE) Error!ProtectGuard {
        return .{ .address = address, .len = len, .old = try protect(address, len, new) };
    }

    /// Restores the original protection (errors are ignored).
    pub fn restore(g: ProtectGuard) void {
        _ = protect(g.address, g.len, g.old) catch {};
    }
};

/// Reserves and commits pages in a process, optionally at a fixed address.
/// The returned slice is only dereferenceable for the current process.
pub fn allocIn(process: windows.HANDLE, address: ?usize, size: usize, prot: PAGE) Error![]u8 {
    var base: ?*anyopaque = if (address) |a| @ptrFromInt(a) else null;
    var region: usize = size;
    try nt.check(ntdll.NtAllocateVirtualMemory(process, @ptrCast(&base), 0, &region, .{ .COMMIT = true, .RESERVE = true }, prot));
    const p: [*]u8 = @ptrCast(base.?);
    return p[0..size];
}

/// Allocates committed pages, optionally at a fixed address.
pub fn alloc(size: usize, prot: PAGE) Error![]u8 {
    return allocIn(nt.currentProcess(), null, size, prot);
}

/// Like `alloc` but at a fixed address (fails if it is taken).
pub fn allocAt(address: usize, size: usize, prot: PAGE) Error![]u8 {
    return allocIn(nt.currentProcess(), address, size, prot);
}

/// Releases an allocation made with `allocIn` in another process.
pub fn freeIn(process: windows.HANDLE, address: usize) Error!void {
    var base: ?*anyopaque = @ptrFromInt(address);
    var size: usize = 0;
    try nt.check(ntdll.NtFreeVirtualMemory(process, @ptrCast(&base), &size, .{ .RELEASE = true }));
}

/// Releases an allocation made with `alloc` / `allocAt`.
pub fn free(address: usize) void {
    freeIn(nt.currentProcess(), address) catch {};
}

/// Flushes the instruction cache after modifying code.
pub fn flushInstructionCache(address: usize, len: usize) void {
    _ = nt.NtFlushInstructionCache(nt.currentProcess(), @ptrFromInt(address), len);
}

/// Writes `bytes` to `address` regardless of the page protection, then
/// restores it and flushes the instruction cache.
pub fn patch(address: usize, bytes: []const u8) Error!void {
    const guard: ProtectGuard = try .init(address, bytes.len, Protection.rwx);
    defer guard.restore();
    const dst: [*]u8 = @ptrFromInt(address);
    @memcpy(dst[0..bytes.len], bytes);
    flushInstructionCache(address, bytes.len);
}

/// Writes a value to `address` regardless of the page protection.
pub fn patchValue(comptime T: type, address: usize, value: T) Error!void {
    return patch(address, std.mem.asBytes(&value));
}

/// Reads memory, returning `error.InvalidAddress` instead of faulting.
pub fn safeRead(address: usize, buf: []u8) Error!void {
    var n: usize = 0;
    try nt.check(ntdll.NtReadVirtualMemory(nt.currentProcess(), @ptrFromInt(address), buf.ptr, buf.len, &n));
    if (n != buf.len) return error.PartialCopy;
}

/// Inclusive-exclusive address window for code allocations.
pub const Range = struct {
    min: usize,
    max: usize,

    /// No placement constraint.
    pub const any: Range = .{ .min = 0, .max = std.math.maxInt(usize) };

    /// Addresses from which a rel32 can reach `address` (and vice versa).
    pub fn near(address: usize) Range {
        if (!nt.is_64) return any;
        const span: usize = 0x7FF0_0000;
        return .{
            .min = if (address > span) address - span else 0,
            .max = std.math.add(usize, address, span) catch std.math.maxInt(usize),
        };
    }

    /// True if `[address, address + len)` lies inside the range.
    pub fn contains(r: Range, address: usize, len: usize) bool {
        return address >= r.min and address + len <= r.max;
    }
};

/// Allocator of small executable slots placed close to a given address.
/// Blocks of one allocation granule are carved into `slot_size` slots; the
/// first slot of each block holds the block header.
pub const code = struct {
    /// Size of each code slot in bytes.
    pub const slot_size = 256;

    const Block = struct {
        next: ?*Block,
        free: ?*FreeSlot,
        used: usize,
        size: usize,
    };

    const FreeSlot = struct {
        next: ?*FreeSlot,
    };

    var blocks: ?*Block = null;
    var lock: nt.Lock = .{};

    /// An executable, writable code slot.
    pub const Slot = *align(16) [slot_size]u8;

    /// Returns a zeroed, executable, writable slot inside `range`.
    pub fn allocSlot(range: Range) (Error || error{OutOfRange})!Slot {
        lock.lock();
        defer lock.unlock();

        var it = blocks;
        while (it) |b| : (it = b.next) {
            const base = @intFromPtr(b);
            if (b.free != null and range.contains(base, b.size)) return takeSlot(b);
        }
        const b = try allocBlock(range);
        return takeSlot(b);
    }

    /// Returns a slot. The block is released once all its slots are free.
    pub fn freeSlot(slot: Slot) void {
        lock.lock();
        defer lock.unlock();

        const info = nt.SystemInfo.get();
        const addr = @intFromPtr(slot);
        const b: *Block = @ptrFromInt(std.mem.alignBackward(usize, addr, info.granularity));
        const f: *FreeSlot = @ptrCast(slot);
        f.next = b.free;
        b.free = f;
        b.used -= 1;
        if (b.used == 0) {
            var link = &blocks;
            while (link.*) |cur| : (link = &cur.next) {
                if (cur == b) {
                    link.* = cur.next;
                    break;
                }
            }
            free(@intFromPtr(b));
        }
    }

    fn takeSlot(b: *Block) Slot {
        const f = b.free.?;
        b.free = f.next;
        b.used += 1;
        const s: Slot = @ptrCast(@alignCast(f));
        @memset(s, 0xCC);
        return s;
    }

    fn allocBlock(range: Range) (Error || error{OutOfRange})!*Block {
        const info = nt.SystemInfo.get();
        const g = info.granularity;
        const mem = (try findAndAlloc(range, g)) orelse return error.OutOfRange;
        const b: *Block = @ptrCast(@alignCast(mem.ptr));
        b.* = .{ .next = blocks, .free = null, .used = 0, .size = g };
        var off: usize = g - slot_size;
        while (off >= slot_size) : (off -= slot_size) {
            const f: *FreeSlot = @ptrCast(@alignCast(mem.ptr + off));
            f.next = b.free;
            b.free = f;
        }
        blocks = b;
        return b;
    }

    /// Searches free regions outward from the middle of `range`.
    fn findAndAlloc(range: Range, g: usize) Error!?[]u8 {
        const info = nt.SystemInfo.get();
        const lo = std.mem.alignForward(usize, @max(range.min, info.min_address), g);
        const hi_lim = @min(range.max, info.max_address);
        if (hi_lim < g or lo > hi_lim - g) return null;
        const hi = std.mem.alignBackward(usize, hi_lim - g, g);

        if (range.min == 0 and range.max == std.math.maxInt(usize)) {
            return alloc(g, Protection.rwx) catch |e| switch (e) {
                error.NoMemory => null,
                else => e,
            };
        }

        const mid = std.mem.alignBackward(usize, lo / 2 + hi / 2, g);
        // Downward from mid, then upward.
        var addr = mid;
        while (addr >= lo) {
            const r = query(addr) catch break;
            if (r.state == .free) {
                const top = std.mem.alignBackward(usize, @min(r.end(), hi + g) - g, g);
                if (top >= r.base and top >= lo) {
                    if (allocAt(top, g, Protection.rwx)) |m| return m else |_| {}
                }
            }
            const below = if (r.state == .free) r.base else @min(r.base, r.allocation_base);
            if (below <= lo) break;
            addr = std.mem.alignBackward(usize, below - 1, g);
        }
        addr = mid + g;
        while (addr <= hi) {
            const r = query(addr) catch break;
            if (r.state == .free) {
                const start = std.mem.alignForward(usize, r.base, g);
                if (start + g <= r.end() and start <= hi) {
                    if (allocAt(start, g, Protection.rwx)) |m| return m else |_| {}
                }
            }
            addr = std.mem.alignForward(usize, r.end(), g);
        }
        return null;
    }
};
