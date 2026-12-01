//! Other processes: enumeration, memory, modules, exports, threads, remote
//! calls and DLL injection. Remote module and export lookups require the
//! target to have the same bitness as the caller.

const std = @import("std");
const windows = std.os.windows;
const ntdll = windows.ntdll;
const nt = @import("nt.zig");
const memory = @import("memory.zig");
const thread = @import("thread.zig");
const pe = @import("pe.zig");
const Pattern = @import("pattern.zig").Pattern;
const pattern_mod = @import("pattern.zig");
const UniqueError = pattern_mod.UniqueError;
const module = @import("module.zig");

pub const Error = nt.Error || std.mem.Allocator.Error || error{ ArchitectureMismatch, InvalidImage, RemoteCallFailed };

/// Access masks for `Process.open`.
pub const Access = struct {
    /// Every process right.
    pub const all = windows.ACCESS_MASK.Specific.Process.ALL_ACCESS;
    /// Enough for memory access, module listing and remote threads.
    pub const standard: windows.ACCESS_MASK = .{
        .STANDARD = .{ .SYNCHRONIZE = true },
        .SPECIFIC = .{ .PROCESS = .{
            .CREATE_THREAD = true,
            .VM_OPERATION = true,
            .VM_READ = true,
            .VM_WRITE = true,
            .QUERY_INFORMATION = true,
            .QUERY_LIMITED_INFORMATION = true,
        } },
    };
    /// Memory reads and queries only.
    pub const read_only: windows.ACCESS_MASK = .{ .SPECIFIC = .{ .PROCESS = .{
        .VM_READ = true,
        .QUERY_INFORMATION = true,
        .QUERY_LIMITED_INFORMATION = true,
    } } };
};

/// One process in a `list` snapshot.
pub const Entry = struct {
    pid: u32,
    parent_pid: u32,
    thread_count: u32,
    /// UTF-8, owned by the list.
    name: []const u8,
};

/// Result of `list`; owns its entries.
pub const List = struct {
    entries: []Entry,
    arena: std.heap.ArenaAllocator,

    /// Frees all entries.
    pub fn deinit(l: *List) void {
        l.arena.deinit();
    }
};

/// Snapshot of running processes.
pub fn list(gpa: std.mem.Allocator) Error!List {
    const snap = try nt.ProcessSnapshot.take();
    defer snap.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    var out: std.ArrayList(Entry) = .empty;
    var it = snap.iterator();
    while (it.next()) |p| {
        var buf: [512]u8 = undefined;
        const image_name = p.ImageName;
        const name = module.utf16ToUtf8(image_name.slice(), &buf);
        try out.append(a, .{
            .pid = @intCast(p.UniqueProcessId),
            .parent_pid = @intCast(p.InheritedFromUniqueProcessId),
            .thread_count = p.NumberOfThreads,
            .name = try a.dupe(u8, name),
        });
    }
    return .{ .entries = out.items, .arena = arena };
}

/// First process whose image name matches (case-insensitive).
pub fn findByName(name: []const u8) Error!?u32 {
    const snap = try nt.ProcessSnapshot.take();
    defer snap.deinit();
    var it = snap.iterator();
    while (it.next()) |p| {
        var buf: [512]u8 = undefined;
        const image_name = p.ImageName;
        if (std.ascii.eqlIgnoreCase(module.utf16ToUtf8(image_name.slice(), &buf), name)) return @intCast(p.UniqueProcessId);
    }
    return null;
}

/// A module loaded in another process.
pub const RemoteModule = struct {
    base: usize,
    size: usize,
    entry: usize,
    /// UTF-8, owned by the caller's allocator (see `Process.modules`).
    name: []const u8,
    path: []const u8,
};

/// A process handle plus id. `close` releases owned handles.
pub const Process = struct {
    handle: windows.HANDLE,
    pid: u32,
    owned: bool = true,

    /// The current process (pseudo handle, nothing to close).
    pub fn current() Process {
        return .{ .handle = windows.GetCurrentProcess(), .pid = windows.GetCurrentProcessId(), .owned = false };
    }

    /// Opens a process by id with the given access.
    pub fn open(pid: u32, access: windows.ACCESS_MASK) Error!Process {
        var h: windows.HANDLE = undefined;
        const cid: windows.CLIENT_ID = .{ .UniqueProcess = @ptrFromInt(pid), .UniqueThread = null };
        const oa = nt.objectAttributes();
        try nt.check(nt.NtOpenProcess(&h, access, &oa, &cid));
        return .{ .handle = h, .pid = pid };
    }

    /// Closes the handle if it was opened by `open`.
    pub fn close(p: Process) void {
        if (p.owned) windows.CloseHandle(p.handle);
    }

    // ---- memory ----

    /// Reads exactly `buf.len` bytes or fails.
    pub fn read(p: Process, address: usize, buf: []u8) Error!void {
        var n: usize = 0;
        try nt.check(ntdll.NtReadVirtualMemory(p.handle, @ptrFromInt(address), buf.ptr, buf.len, &n));
        if (n != buf.len) return error.PartialCopy;
    }

    /// Reads a value of type `T`.
    pub fn readValue(p: Process, comptime T: type, address: usize) Error!T {
        var v: T = undefined;
        try p.read(address, std.mem.asBytes(&v));
        return v;
    }

    /// Writes `bytes`; the pages must be writable (see `patch`).
    pub fn write(p: Process, address: usize, bytes: []const u8) Error!void {
        var n: usize = 0;
        try nt.check(ntdll.NtWriteVirtualMemory(p.handle, @ptrFromInt(address), bytes.ptr, bytes.len, &n));
        if (n != bytes.len) return error.PartialCopy;
    }

    /// Writes a value of type `T`.
    pub fn writeValue(p: Process, comptime T: type, address: usize, value: T) Error!void {
        return p.write(address, std.mem.asBytes(&value));
    }

    /// Writes even to read-only / executable pages.
    pub fn patch(p: Process, address: usize, bytes: []const u8) Error!void {
        const old = try memory.protectIn(p.handle, address, bytes.len, memory.Protection.rwx);
        defer _ = memory.protectIn(p.handle, address, bytes.len, old) catch {};
        try p.write(address, bytes);
        _ = nt.NtFlushInstructionCache(p.handle, @ptrFromInt(address), bytes.len);
    }

    /// Allocates committed pages in the process; returns the remote address.
    pub fn alloc(p: Process, size: usize, prot: windows.PAGE) Error!usize {
        return @intFromPtr((try memory.allocIn(p.handle, null, size, prot)).ptr);
    }

    /// Allocates at a fixed remote address.
    pub fn allocAt(p: Process, address: usize, size: usize, prot: windows.PAGE) Error!usize {
        return @intFromPtr((try memory.allocIn(p.handle, address, size, prot)).ptr);
    }

    /// Releases a remote allocation.
    pub fn free(p: Process, address: usize) void {
        memory.freeIn(p.handle, address) catch {};
    }

    /// Changes remote page protection; returns the previous protection.
    pub fn protect(p: Process, address: usize, len: usize, prot: windows.PAGE) Error!windows.PAGE {
        return memory.protectIn(p.handle, address, len, prot);
    }

    /// Region containing a remote address.
    pub fn query(p: Process, address: usize) Error!memory.Region {
        return memory.queryIn(p.handle, address);
    }

    /// Iterates the remote user address space.
    pub fn regions(p: Process) memory.RegionIterator {
        const info = nt.SystemInfo.get();
        return .{ .process = p.handle, .address = info.min_address, .end = info.max_address };
    }

    /// Scans readable committed memory in `[start, end)` for a pattern.
    pub fn scan(p: Process, gpa: std.mem.Allocator, pattern: Pattern, start: usize, end: usize) Error!?usize {
        var hits: [1]usize = undefined;
        return if (try p.scanInto(gpa, pattern, start, end, &hits) == 0) null else hits[0];
    }

    /// Address of the only match in `[start, end)`. Fails with
    /// `error.NotFound` or `error.MultipleMatches` otherwise.
    pub fn scanUnique(p: Process, gpa: std.mem.Allocator, pattern: Pattern, start: usize, end: usize) (Error || UniqueError)!usize {
        var hits: [2]usize = undefined;
        return switch (try p.scanInto(gpa, pattern, start, end, &hits)) {
            0 => error.NotFound,
            1 => hits[0],
            else => error.MultipleMatches,
        };
    }

    /// Searches `[start, end)` for many patterns, reading each chunk of remote
    /// memory once. See `pattern.scanMany` for `results` and `limit`;
    /// recorded positions are remote addresses. Matches that straddle two
    /// memory regions are not found.
    pub fn scanMany(p: Process, gpa: std.mem.Allocator, patterns: []const Pattern, start: usize, end: usize, results: []pattern_mod.Match, limit: usize) Error!void {
        @memset(results, .{});
        var max_len: usize = 1;
        for (patterns) |pat| max_len = @max(max_len, pat.len());
        const chunk = 1 << 20;
        const buf = try gpa.alloc(u8, chunk + max_len);
        defer gpa.free(buf);
        var it: memory.RegionIterator = .{ .process = p.handle, .address = start, .end = end };
        while (it.next()) |r| {
            if (!r.isReadable()) continue;
            var addr = @max(r.base, start);
            const stop = @min(r.end(), end);
            while (addr < stop) {
                const n = @min(buf.len, stop - addr);
                p.read(addr, buf[0..n]) catch break;
                const last = addr + n >= stop;
                // Chunks overlap by max_len - 1 bytes; positions in the overlap
                // belong to the next chunk.
                const max_start = if (last) n else n - (max_len - 1);
                pattern_mod.scanManyAt(patterns, buf[0..n], addr, max_start, results, limit);
                if (last) break;
                addr += max_start;
            }
        }
    }

    /// First match of each pattern in a struct of patterns.
    pub fn scanEach(p: Process, gpa: std.mem.Allocator, patterns: anytype, start: usize, end: usize) Error!pattern_mod.Results(@TypeOf(patterns), ?usize) {
        const arr = pattern_mod.toArray(patterns);
        var matches: [arr.len]pattern_mod.Match = undefined;
        try p.scanMany(gpa, &arr, start, end, &matches, 1);
        return pattern_mod.firstResults(@TypeOf(patterns), &matches);
    }

    /// Like `scanEach` but every pattern must match exactly once; `diag`
    /// names the first pattern that did not.
    pub fn scanEachUnique(p: Process, gpa: std.mem.Allocator, patterns: anytype, start: usize, end: usize, diag: ?*pattern_mod.Diagnostic) (Error || UniqueError)!pattern_mod.Results(@TypeOf(patterns), usize) {
        const arr = pattern_mod.toArray(patterns);
        var matches: [arr.len]pattern_mod.Match = undefined;
        try p.scanMany(gpa, &arr, start, end, &matches, 2);
        return pattern_mod.uniqueResults(@TypeOf(patterns), &matches, diag);
    }

    /// Collects up to `out.len` match addresses in `[start, end)`, in address
    /// order, and returns how many were stored. Matches that straddle two
    /// memory regions are not found.
    pub fn scanInto(p: Process, gpa: std.mem.Allocator, pattern: Pattern, start: usize, end: usize, out: []usize) Error!usize {
        if (out.len == 0) return 0;
        const chunk = 1 << 20;
        const buf = try gpa.alloc(u8, chunk + pattern.len());
        defer gpa.free(buf);
        var found: usize = 0;
        var it: memory.RegionIterator = .{ .process = p.handle, .address = start, .end = end };
        while (it.next()) |r| {
            if (!r.isReadable()) continue;
            var addr = @max(r.base, start);
            const stop = @min(r.end(), end);
            while (addr < stop) {
                const n = @min(buf.len, stop - addr);
                p.read(addr, buf[0..n]) catch break;
                // Consecutive chunks overlap by len - 1 bytes; a match can
                // only start in one of them, so nothing is counted twice.
                var hits = pattern.iterator(buf[0..n]);
                while (hits.next()) |off| {
                    out[found] = addr + off;
                    found += 1;
                    if (found == out.len) return found;
                }
                if (addr + n >= stop) break;
                addr += n - (pattern.len() - 1);
            }
        }
        return found;
    }

    // ---- process info ----

    /// Address of the remote PEB.
    pub fn pebAddress(p: Process) Error!usize {
        var info: windows.PROCESS.BASIC_INFORMATION = undefined;
        try nt.check(ntdll.NtQueryInformationProcess(p.handle, .BasicInformation, &info, @sizeOf(@TypeOf(info)), null));
        return @intFromPtr(info.PebBaseAddress);
    }

    /// True if the process runs under WOW64 (32-bit on 64-bit Windows).
    pub fn isWow64(p: Process) Error!bool {
        var v: usize = 0;
        try nt.check(ntdll.NtQueryInformationProcess(p.handle, .Wow64Information, &v, @sizeOf(usize), null));
        return v != 0;
    }

    fn checkArch(p: Process) Error!void {
        if (!nt.is_64) return; // a 32-bit caller only sees 32-bit targets through WOW64 views
        if (try p.isWow64()) return error.ArchitectureMismatch;
    }

    // ---- modules ----

    /// Loaded modules, read from the remote PEB loader list. Free with
    /// `freeModules`.
    pub fn modules(p: Process, gpa: std.mem.Allocator) Error![]RemoteModule {
        try p.checkArch();
        var out: std.ArrayList(RemoteModule) = .empty;
        errdefer freeModules(gpa, out.items);
        defer out.deinit(gpa);

        const peb = try p.pebAddress();
        const ldr = try p.readValue(usize, peb + @offsetOf(windows.PEB, "Ldr"));
        const head = ldr + @offsetOf(windows.PEB_LDR_DATA, "InLoadOrderModuleList");
        var link = (try p.readValue(windows.LIST_ENTRY, head)).Flink;
        var guard: usize = 0;
        while (@intFromPtr(link) != head and guard < 4096) : (guard += 1) {
            const entry_addr = @intFromPtr(link) - @offsetOf(windows.LDR.DATA_TABLE_ENTRY, "InLoadOrderLinks");
            if (try p.readValue(usize, entry_addr + @offsetOf(windows.LDR.DATA_TABLE_ENTRY, "DllBase")) == 0) {
                link = (try p.readValue(windows.LIST_ENTRY, entry_addr)).Flink;
                continue;
            }
            const e = try p.readValue(windows.LDR.DATA_TABLE_ENTRY, entry_addr);
            link = e.InLoadOrderLinks.Flink;
            const name = try p.readUnicode(gpa, e.BaseDllName);
            errdefer gpa.free(name);
            const path = try p.readUnicode(gpa, e.FullDllName);
            errdefer gpa.free(path);
            try out.append(gpa, .{
                .base = @intFromPtr(e.DllBase),
                .size = e.SizeOfImage,
                .entry = @intFromPtr(e.EntryPoint),
                .name = name,
                .path = path,
            });
        }
        return out.toOwnedSlice(gpa);
    }

    /// Frees the result of `modules`.
    pub fn freeModules(gpa: std.mem.Allocator, mods: []const RemoteModule) void {
        for (mods) |m| {
            gpa.free(m.name);
            gpa.free(m.path);
        }
        gpa.free(mods);
    }

    /// Finds a module by name (".dll" optional). The returned strings are
    /// owned by `gpa`.
    pub fn findModule(p: Process, gpa: std.mem.Allocator, name: []const u8) Error!?RemoteModule {
        const mods = try p.modules(gpa);
        var found: ?RemoteModule = null;
        for (mods) |m| {
            if (found == null and pe.dllNameEql(m.name, name)) {
                found = m;
            } else {
                gpa.free(m.name);
                gpa.free(m.path);
            }
        }
        gpa.free(mods);
        return found;
    }

    fn readUnicode(p: Process, gpa: std.mem.Allocator, s: windows.UNICODE_STRING) Error![]u8 {
        const n = s.Length / 2;
        const wide = try gpa.alloc(u16, n);
        defer gpa.free(wide);
        if (n != 0) try p.read(@intFromPtr(s.Buffer.?), std.mem.sliceAsBytes(wide));
        const out = try gpa.alloc(u8, n * 3);
        const len = std.unicode.wtf16LeToWtf8(out, wide);
        return gpa.realloc(out, len);
    }

    /// Resolves an export of a remote module by reading its headers and
    /// export directory. Forwarders are followed into modules loaded there.
    pub fn getExport(p: Process, gpa: std.mem.Allocator, mod: RemoteModule, name: []const u8) Error!?usize {
        return p.getExportDepth(gpa, mod.base, .{ .name = name }, 0);
    }

    const Symbol = union(enum) { name: []const u8, ordinal: u32 };

    fn getExportDepth(p: Process, gpa: std.mem.Allocator, base: usize, sym: Symbol, depth: u8) Error!?usize {
        if (depth > 8) return null;
        // Headers + export directory are copied into a sparse local image so
        // RVAs can be used directly.
        var hdr: [0x1000]u8 = undefined;
        try p.read(base, &hdr);
        const head = pe.Image.init(&hdr, true) catch return error.InvalidImage;
        const dir = head.directory(.EXPORT) orelse return null;
        const size = @as(usize, dir.virtual_address) + dir.size;
        const buf = try gpa.alloc(u8, size);
        defer gpa.free(buf);
        @memset(buf, 0);
        @memcpy(buf[0..@min(hdr.len, buf.len)], hdr[0..@min(hdr.len, buf.len)]);
        try p.read(base + dir.virtual_address, buf[dir.virtual_address..]);
        const img = pe.Image.init(buf, true) catch return error.InvalidImage;

        // MSVC, LLD and GNU ld all place the address/name/ordinal tables and
        // the name strings inside the export directory range.
        const exports = img.exports() orelse return null;
        const exp = switch (sym) {
            .name => |n| exports.find(n),
            .ordinal => |o| exports.findOrdinal(o),
        } orelse return null;
        if (exp.forwarder) |f| {
            const fwd = pe.Forwarder.parse(f) orelse return null;
            const target = (try p.findModule(gpa, fwd.dll)) orelse return null;
            defer {
                gpa.free(target.name);
                gpa.free(target.path);
            }
            const next: Symbol = if (fwd.name) |n| .{ .name = n } else .{ .ordinal = fwd.ordinal.? };
            return p.getExportDepth(gpa, target.base, next, depth + 1);
        }
        return base + exp.rva;
    }

    // ---- threads ----

    /// Thread ids of the process. Caller frees.
    pub fn threads(p: Process, gpa: std.mem.Allocator) Error![]u32 {
        return thread.list(gpa, p.pid);
    }

    /// Starts `start(argument)` on a new thread in the process.
    pub fn createThread(p: Process, start: usize, argument: usize) Error!thread.Thread {
        var h: windows.HANDLE = undefined;
        const oa = nt.objectAttributes();
        try nt.check(ntdll.NtCreateThreadEx(
            &h,
            thread.Access.all,
            &oa,
            p.handle,
            @ptrFromInt(start),
            @ptrFromInt(argument),
            .NONE,
            0,
            .default,
            .default,
            null,
        ));
        var info: windows.THREAD.BASIC_INFORMATION = undefined;
        const id: u32 = switch (ntdll.NtQueryInformationThread(h, .BasicInformation, &info, @sizeOf(@TypeOf(info)), null)) {
            .SUCCESS => @intCast(@intFromPtr(info.ClientId.UniqueThread)),
            else => 0,
        };
        return .{ .handle = h, .id = id };
    }

    /// Runs `start(argument)` remotely and returns the thread exit code
    /// (the low 32 bits of the function's return value).
    pub fn call(p: Process, start: usize, argument: usize, timeout_ns: ?u64) Error!u32 {
        const t = try p.createThread(start, argument);
        defer t.close();
        try t.wait(timeout_ns);
        return t.exitCode();
    }

    /// Injects a DLL by calling `LoadLibraryW` on a remote thread.
    pub fn loadLibrary(p: Process, gpa: std.mem.Allocator, path: []const u8) Error!void {
        const k32 = (try p.findModule(gpa, "kernel32.dll")) orelse return error.NotFound;
        defer {
            gpa.free(k32.name);
            gpa.free(k32.path);
        }
        const load = (try p.getExport(gpa, k32, "LoadLibraryW")) orelse return error.NotFound;

        const wide = std.unicode.wtf8ToWtf16LeAllocZ(gpa, path) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidWtf8 => return error.InvalidParameter,
        };
        defer gpa.free(wide);
        const bytes = std.mem.sliceAsBytes(wide[0 .. wide.len + 1]);
        const remote = try p.alloc(bytes.len, memory.Protection.rw);
        defer p.free(remote);
        try p.write(remote, bytes);
        if (try p.call(load, remote, 30 * std.time.ns_per_s) == 0) return error.RemoteCallFailed;
    }
};
