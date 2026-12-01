//! Modules loaded in the current process (walks the PEB loader list).

const std = @import("std");
const windows = std.os.windows;
const ntdll = windows.ntdll;
const nt = @import("nt.zig");
const pe = @import("pe.zig");
const Pattern = @import("pattern.zig").Pattern;
const pattern_mod = @import("pattern.zig");
const UniqueError = pattern_mod.UniqueError;

/// A module (EXE or DLL) mapped in the current process.
pub const Module = struct {
    base: usize,
    size: usize,
    entry: usize,
    /// UTF-16 file name, e.g. "KERNEL32.DLL". Points into the loader entry.
    name: []const u16,
    path: []const u16,

    /// Builds a `Module` from a loader table entry.
    pub fn fromEntry(e: *const windows.LDR.DATA_TABLE_ENTRY) Module {
        return .{
            .base = @intFromPtr(e.DllBase),
            .size = e.SizeOfImage,
            .entry = @intFromPtr(e.EntryPoint),
            .name = e.BaseDllName.slice(),
            .path = e.FullDllName.slice(),
        };
    }

    /// The whole mapped image.
    pub fn bytes(m: Module) []const u8 {
        const p: [*]const u8 = @ptrFromInt(m.base);
        return p[0..m.size];
    }

    /// True if `address` lies inside the image.
    pub fn contains(m: Module, address: usize) bool {
        return address >= m.base and address < m.base + m.size;
    }

    /// PE view of the mapped image.
    pub fn image(m: Module) pe.Error!pe.Image {
        return pe.Image.init(m.bytes(), true);
    }

    /// Writes the module name as UTF-8 into `buf`.
    pub fn nameUtf8(m: Module, buf: []u8) []const u8 {
        return utf16ToUtf8(m.name, buf);
    }

    /// Address of an export, parsing the export table directly. Forwarders
    /// are followed into modules that are already loaded; forwarders that
    /// name an API set fall back to the loader.
    pub fn getExport(m: Module, name: []const u8) ?usize {
        const img = m.image() catch return null;
        const exp = img.exports() orelse return null;
        const e = exp.find(name) orelse return null;
        return resolveExport(m, e, 0) orelse if (e.forwarder != null) m.procAddress(name) else null;
    }

    /// Like `getExport` but by ordinal.
    pub fn getExportOrdinal(m: Module, ordinal: u32) ?usize {
        const img = m.image() catch return null;
        const exp = img.exports() orelse return null;
        return resolveExport(m, exp.findOrdinal(ordinal) orelse return null, 0);
    }

    fn resolveExport(m: Module, e: pe.Image.Export, depth: u8) ?usize {
        if (e.forwarder == null) return m.base + e.rva;
        if (depth > 8) return null;
        const f = pe.Forwarder.parse(e.forwarder.?) orelse return null;
        const target = findUtf8(f.dll) orelse return null;
        const img = target.image() catch return null;
        const exp = img.exports() orelse return null;
        const next = if (f.name) |n| exp.find(n) else exp.findOrdinal(f.ordinal.?);
        return resolveExport(target, next orelse return null, depth + 1);
    }

    /// Resolves through the loader (`LdrGetProcedureAddress`), which also
    /// handles API sets and may load forwarder targets.
    pub fn procAddress(m: Module, name: []const u8) ?usize {
        var out: windows.PVOID = undefined;
        const s: windows.ANSI_STRING = .init(name);
        return switch (ntdll.LdrGetProcedureAddress(@ptrFromInt(m.base), &s, 0, &out)) {
            .SUCCESS => @intFromPtr(out),
            else => null,
        };
    }

    /// First match of `pattern` inside the whole image.
    pub fn scan(m: Module, pattern: Pattern) ?usize {
        return pattern.findIn(m.base, m.size);
    }

    /// First match inside a named section (".text", ".rdata", ...).
    pub fn scanSection(m: Module, section: []const u8, pattern: Pattern) ?usize {
        const img = m.image() catch return null;
        const s = img.section(section) orelse return null;
        const data = img.sectionData(s);
        const off = pattern.find(data) orelse return null;
        return m.base + s.virtual_address + off;
    }

    /// Address of the only match inside the whole image. Fails with
    /// `error.NotFound` or `error.MultipleMatches` otherwise.
    pub fn scanUnique(m: Module, pattern: Pattern) UniqueError!usize {
        return pattern.findUniqueIn(m.base, m.size);
    }

    /// Address of the only match inside a named section.
    pub fn scanSectionUnique(m: Module, section: []const u8, pattern: Pattern) (UniqueError || ScanError)!usize {
        const img = m.image() catch return error.InvalidImage;
        const s = img.section(section) orelse return error.SectionNotFound;
        return m.base + s.virtual_address + try pattern.findUnique(img.sectionData(s));
    }

    /// Address of the only match across all executable sections.
    pub fn scanCodeUnique(m: Module, pattern: Pattern) UniqueError!usize {
        var hits: [2]usize = undefined;
        return switch (m.scanCode(pattern, &hits)) {
            0 => error.NotFound,
            1 => hits[0],
            else => error.MultipleMatches,
        };
    }

    pub const ScanError = error{ InvalidImage, SectionNotFound };

    /// Searches all executable sections for many patterns in one pass per
    /// section. See `pattern.scanMany` for `results` and `limit`; recorded
    /// positions are absolute addresses.
    pub fn scanCodeMany(m: Module, patterns: []const Pattern, results: []pattern_mod.Match, limit: usize) void {
        @memset(results, .{});
        const img = m.image() catch return;
        for (img.sections()) |*s| {
            if (!s.flags.MEM_EXECUTE) continue;
            const data = img.sectionData(s);
            pattern_mod.scanManyAt(patterns, data, m.base + s.virtual_address, data.len, results, limit);
        }
    }

    /// First match of each pattern in a struct of patterns, searching
    /// executable sections once:
    ///
    /// ```zig
    /// const fns = zbone.module.main().scanCodeEach(.{
    ///     .update = zbone.pat("48 89 5C 24 ?? 57 48 83 EC 20"),
    ///     .render = zbone.pat("40 53 48 83 EC 20 48 8B D9"),
    /// });
    /// if (fns.update) |addr| ...
    /// ```
    pub fn scanCodeEach(m: Module, patterns: anytype) pattern_mod.Results(@TypeOf(patterns), ?usize) {
        const arr = pattern_mod.toArray(patterns);
        var matches: [arr.len]pattern_mod.Match = undefined;
        m.scanCodeMany(&arr, &matches, 1);
        return pattern_mod.firstResults(@TypeOf(patterns), &matches);
    }

    /// Like `scanCodeEach` but every pattern must match exactly once; `diag`
    /// names the first pattern that did not.
    pub fn scanCodeEachUnique(m: Module, patterns: anytype, diag: ?*pattern_mod.Diagnostic) UniqueError!pattern_mod.Results(@TypeOf(patterns), usize) {
        const arr = pattern_mod.toArray(patterns);
        var matches: [arr.len]pattern_mod.Match = undefined;
        m.scanCodeMany(&arr, &matches, 2);
        return pattern_mod.uniqueResults(@TypeOf(patterns), &matches, diag);
    }

    /// Iterates all matches in executable sections.
    pub fn scanCode(m: Module, pattern: Pattern, out: []usize) usize {
        const img = m.image() catch return 0;
        var n: usize = 0;
        for (img.sections()) |*s| {
            if (!s.flags.MEM_EXECUTE) continue;
            var it = pattern.iterator(img.sectionData(s));
            while (it.next()) |off| {
                if (n == out.len) return n;
                out[n] = m.base + s.virtual_address + off;
                n += 1;
            }
        }
        return n;
    }
};

/// The executable of the current process.
pub fn main() Module {
    const base = @intFromPtr(windows.peb().ImageBaseAddress);
    return fromAddress(base).?;
}

/// Iterates the loader list in load order. Holds the loader lock until
/// `deinit` so modules cannot be unloaded while iterating.
pub const Iterator = struct {
    head: *windows.LIST_ENTRY,
    cur: *windows.LIST_ENTRY,
    cookie: usize,

    pub fn next(it: *Iterator) ?Module {
        const n = it.cur.Flink;
        if (n == it.head) return null;
        it.cur = n;
        const e: *const windows.LDR.DATA_TABLE_ENTRY = @fieldParentPtr("InLoadOrderLinks", n);
        return .fromEntry(e);
    }

    /// Releases the loader lock.
    pub fn deinit(it: *Iterator) void {
        _ = nt.LdrUnlockLoaderLock(0, it.cookie);
    }
};

/// Iterates loaded modules in load order. Call `deinit` when done.
pub fn iterator() Iterator {
    var cookie: usize = 0;
    _ = nt.LdrLockLoaderLock(0, null, &cookie);
    const head = &windows.peb().Ldr.InLoadOrderModuleList;
    return .{ .head = head, .cur = head, .cookie = cookie };
}

/// Finds a loaded module by UTF-16 name ("kernel32.dll", case-insensitive;
/// the ".dll" suffix is optional).
pub fn find(name: []const u16) ?Module {
    var it = iterator();
    defer it.deinit();
    while (it.next()) |m| {
        if (wideDllNameEql(m.name, name)) return m;
    }
    return null;
}

/// Like `find` with a UTF-8 name.
pub fn findUtf8(name: []const u8) ?Module {
    var buf: [260]u16 = undefined;
    if (name.len > buf.len) return null;
    const n = std.unicode.wtf8ToWtf16Le(&buf, name) catch return null;
    return find(buf[0..n]);
}

/// Module that contains `address`.
pub fn fromAddress(address: usize) ?Module {
    var it = iterator();
    defer it.deinit();
    while (it.next()) |m| {
        if (m.contains(address)) return m;
    }
    return null;
}

/// Loads a DLL through the native loader.
pub fn load(path: []const u8) nt.Error!Module {
    var buf: [windows.PATH_MAX_WIDE]u16 = undefined;
    const n = std.unicode.wtf8ToWtf16Le(&buf, path) catch return error.InvalidParameter;
    const name: windows.UNICODE_STRING = .init(buf[0..n]);
    var handle: windows.PVOID = undefined;
    try nt.check(ntdll.LdrLoadDll(null, null, &name, &handle));
    return fromAddress(@intFromPtr(handle)) orelse error.NotFound;
}

fn wideDllNameEql(a: []const u16, b: []const u16) bool {
    const sa = stripWideDll(a);
    const sb = stripWideDll(b);
    return windows.eqlIgnoreCaseWtf16(sa, sb);
}

fn stripWideDll(s: []const u16) []const u16 {
    if (s.len > 4) {
        const ext = s[s.len - 4 ..];
        if (ext[0] == '.' and (ext[1] | 0x20) == 'd' and (ext[2] | 0x20) == 'l' and (ext[3] | 0x20) == 'l') return s[0 .. s.len - 4];
    }
    return s;
}

/// Converts UTF-16 to UTF-8 into `buf`, truncating if it does not fit.
pub fn utf16ToUtf8(s: []const u16, buf: []u8) []const u8 {
    var n: usize = 0;
    var it = std.unicode.Wtf16LeIterator.init(s);
    while (it.nextCodepoint()) |cp| {
        var tmp: [4]u8 = undefined;
        const len = std.unicode.wtf8Encode(cp, &tmp) catch break;
        if (n + len > buf.len) break;
        @memcpy(buf[n..][0..len], tmp[0..len]);
        n += len;
    }
    return buf[0..n];
}
