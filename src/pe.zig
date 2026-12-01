//! PE image views on top of `std.coff`: sections, exports, imports.
//! Works for mapped images (`loaded = true`, offsets are RVAs) and raw files.

const std = @import("std");
const coff = std.coff;

pub const Error = error{ InvalidImage, EndOfStream, MissingPEHeader };

/// A parsed PE image. Wraps `std.coff.Coff`; the bytes must outlive it.
pub const Image = struct {
    coff: coff.Coff,

    /// Parses `bytes`. Set `loaded` when the bytes are a mapped image
    /// (offsets are RVAs) rather than a file read from disk.
    pub fn init(bytes: []const u8, loaded: bool) Error!Image {
        if (bytes.len < 2 or bytes[0] != 'M' or bytes[1] != 'Z') return error.InvalidImage;
        const c = try coff.Coff.init(bytes, loaded);
        if (!c.is_image) return error.InvalidImage;
        switch (c.getOptionalHeader().magic) {
            .PE32, .@"PE32+" => {},
            _ => return error.InvalidImage,
        }
        return .{ .coff = c };
    }

    /// View of an image mapped by the loader at `base`.
    pub fn fromBase(base: usize) Error!Image {
        const head: [*]const u8 = @ptrFromInt(base);
        // Headers are always in the first page.
        const tmp = try coff.Coff.init(head[0..0x1000], true);
        const size = sizeOfImageOf(tmp);
        return init(head[0..size], true);
    }

    /// The underlying bytes.
    pub fn data(img: *const Image) []const u8 {
        return img.coff.data;
    }

    /// True for mapped images, false for raw files.
    pub fn isLoaded(img: *const Image) bool {
        return img.coff.is_loaded;
    }

    /// True for PE32+ (64-bit) images.
    pub fn is64(img: *const Image) bool {
        return img.coff.getOptionalHeader().magic == .@"PE32+";
    }

    /// Target machine from the file header.
    pub fn machine(img: *const Image) coff.IMAGE.FILE.MACHINE {
        return img.coff.getHeader().machine;
    }

    /// Preferred load address from the optional header.
    pub fn imageBase(img: *const Image) u64 {
        return img.coff.getImageBase();
    }

    /// Mapped size of the image.
    pub fn sizeOfImage(img: *const Image) u32 {
        return sizeOfImageOf(img.coff);
    }

    /// RVA of the entry point (0 if none).
    pub fn entryPoint(img: *const Image) u32 {
        return img.coff.getOptionalHeader().address_of_entry_point;
    }

    /// All section headers.
    pub fn sections(img: *const Image) []align(1) const coff.SectionHeader {
        return img.coff.getSectionHeaders();
    }

    /// Section by short name (".text", ".rdata", ...).
    pub fn section(img: *const Image, name: []const u8) ?*align(1) const coff.SectionHeader {
        for (img.sections()) |*s| {
            const n = std.mem.sliceTo(&s.name, 0);
            if (std.mem.eql(u8, n, name)) return s;
        }
        return null;
    }

    /// Section containing an RVA.
    pub fn sectionOf(img: *const Image, rva: u32) ?*align(1) const coff.SectionHeader {
        for (img.sections()) |*s| {
            const size = @max(s.virtual_size, s.size_of_raw_data);
            if (rva >= s.virtual_address and rva < s.virtual_address + size) return s;
        }
        return null;
    }

    /// Bytes of a section as present in `data` (mapped size when loaded).
    pub fn sectionData(img: *const Image, s: *align(1) const coff.SectionHeader) []const u8 {
        const d = img.data();
        if (img.isLoaded()) {
            const end = @min(d.len, @as(usize, s.virtual_address) + s.virtual_size);
            return d[@min(s.virtual_address, end)..end];
        }
        const start = @min(d.len, s.pointer_to_raw_data);
        const end = @min(d.len, @as(usize, s.pointer_to_raw_data) + s.size_of_raw_data);
        return d[start..end];
    }

    /// Offset into `data()` for an RVA, or null if it has no file backing.
    pub fn rvaToOffset(img: *const Image, rva: u32) ?usize {
        if (img.isLoaded()) return if (rva < img.data().len) rva else null;
        const hdr_size = img.sizeOfHeaders();
        if (rva < hdr_size) return rva;
        const s = img.sectionOf(rva) orelse return null;
        if (rva - s.virtual_address >= s.size_of_raw_data) return null;
        const off = @as(usize, s.pointer_to_raw_data) + (rva - s.virtual_address);
        return if (off < img.data().len) off else null;
    }

    /// RVA for an offset into `data()`.
    pub fn offsetToRva(img: *const Image, off: usize) ?u32 {
        if (img.isLoaded()) return @intCast(off);
        if (off < img.sizeOfHeaders()) return @intCast(off);
        for (img.sections()) |s| {
            if (off >= s.pointer_to_raw_data and off < @as(usize, s.pointer_to_raw_data) + s.size_of_raw_data)
                return @intCast(off - s.pointer_to_raw_data + s.virtual_address);
        }
        return null;
    }

    /// `len` bytes at an RVA, or null if out of range.
    pub fn bytesAt(img: *const Image, rva: u32, len: usize) ?[]const u8 {
        const off = img.rvaToOffset(rva) orelse return null;
        if (off + len > img.data().len) return null;
        return img.data()[off..][0..len];
    }

    /// Reads an unaligned value at an RVA.
    pub fn read(img: *const Image, comptime T: type, rva: u32) ?T {
        const b = img.bytesAt(rva, @sizeOf(T)) orelse return null;
        return std.mem.bytesToValue(T, b[0..@sizeOf(T)]);
    }

    /// Zero-terminated string at an RVA (without the terminator).
    pub fn cstr(img: *const Image, rva: u32) ?[]const u8 {
        const off = img.rvaToOffset(rva) orelse return null;
        const rest = img.data()[off..];
        const n = std.mem.findScalar(u8, rest, 0) orelse return null;
        return rest[0..n];
    }

    /// A data directory, or null if absent or empty.
    pub fn directory(img: *const Image, entry: coff.IMAGE.DIRECTORY_ENTRY) ?coff.ImageDataDirectory {
        const dirs = img.coff.getDataDirectories();
        const i = @backingInt(entry);
        if (i >= dirs.len) return null;
        const d = dirs[i];
        if (d.virtual_address == 0 or d.size == 0) return null;
        return d;
    }

    fn sizeOfHeaders(img: *const Image) u32 {
        return if (img.is64()) img.coff.getOptionalHeader64().size_of_headers else img.coff.getOptionalHeader32().size_of_headers;
    }

    // ---- exports ----

    /// One export table entry.
    pub const Export = struct {
        /// Null for exports by ordinal only.
        name: ?[]const u8,
        /// Biased ordinal (as used by GetProcAddress).
        ordinal: u32,
        /// Function RVA; 0 if the export is a forwarder.
        rva: u32,
        /// "DLL.Function" or "DLL.#123".
        forwarder: ?[]const u8,
        /// RVA of the export address table slot holding `rva`.
        slot_rva: u32,
    };

    /// View of the export directory.
    pub const Exports = struct {
        img: *const Image,
        dir: coff.ExportDirectoryTable,
        range: coff.ImageDataDirectory,

        /// DLL name recorded in the export directory.
        pub fn name(e: *const Exports) ?[]const u8 {
            return e.img.cstr(e.dir.name_rva);
        }

        /// Looks up an export by name (binary search over the name table).
        pub fn find(e: *const Exports, wanted: []const u8) ?Export {
            var lo: u32 = 0;
            var hi: u32 = e.dir.number_of_names;
            while (lo < hi) {
                const mid = lo + (hi - lo) / 2;
                const n = e.nameAt(mid) orelse return null;
                switch (std.mem.order(u8, n, wanted)) {
                    .eq => return e.byNameIndex(mid),
                    .lt => lo = mid + 1,
                    .gt => hi = mid,
                }
            }
            // Fall back to a linear scan for images with unsorted name tables.
            var i: u32 = 0;
            while (i < e.dir.number_of_names) : (i += 1) {
                if (std.mem.eql(u8, e.nameAt(i) orelse continue, wanted)) return e.byNameIndex(i);
            }
            return null;
        }

        /// Looks up an export by (biased) ordinal.
        pub fn findOrdinal(e: *const Exports, ordinal: u32) ?Export {
            if (ordinal < e.dir.ordinal_base) return null;
            const index = ordinal - e.dir.ordinal_base;
            if (index >= e.dir.number_of_entries) return null;
            var ex = e.byIndex(index) orelse return null;
            var i: u32 = 0;
            while (i < e.dir.number_of_names) : (i += 1) {
                const o = e.img.read(u16, e.dir.ordinal_table_rva + i * 2) orelse break;
                if (o == index) {
                    ex.name = e.nameAt(i);
                    break;
                }
            }
            return ex;
        }

        fn nameAt(e: *const Exports, i: u32) ?[]const u8 {
            const rva = e.img.read(u32, e.dir.name_pointer_table_rva + i * 4) orelse return null;
            return e.img.cstr(rva);
        }

        fn byNameIndex(e: *const Exports, i: u32) ?Export {
            const index = e.img.read(u16, e.dir.ordinal_table_rva + i * 2) orelse return null;
            var ex = e.byIndex(index) orelse return null;
            ex.name = e.nameAt(i);
            return ex;
        }

        fn byIndex(e: *const Exports, index: u32) ?Export {
            if (index >= e.dir.number_of_entries) return null;
            const slot = e.dir.export_address_table_rva + index * 4;
            const rva = e.img.read(u32, slot) orelse return null;
            const is_fwd = rva >= e.range.virtual_address and rva < e.range.virtual_address + e.range.size;
            return .{
                .name = null,
                .ordinal = e.dir.ordinal_base + index,
                .rva = if (is_fwd) 0 else rva,
                .forwarder = if (is_fwd) e.img.cstr(rva) else null,
                .slot_rva = slot,
            };
        }

        /// Iterates named exports in name order.
        pub fn iterator(e: *const Exports) Iterator {
            return .{ .exports = e };
        }

        /// Iterates named exports.
        pub const Iterator = struct {
            exports: *const Exports,
            i: u32 = 0,

            pub fn next(it: *Iterator) ?Export {
                while (it.i < it.exports.dir.number_of_names) {
                    defer it.i += 1;
                    if (it.exports.byNameIndex(it.i)) |ex| return ex;
                }
                return null;
            }
        };
    };

    /// The export directory, or null if the image exports nothing.
    /// The result points at `img`, so keep the `Image` alive.
    pub fn exports(img: *const Image) ?Exports {
        const d = img.directory(.EXPORT) orelse return null;
        const dir = img.read(coff.ExportDirectoryTable, d.virtual_address) orelse return null;
        return .{ .img = img, .dir = dir, .range = d };
    }

    // ---- imports ----

    /// One imported symbol.
    pub const Import = struct {
        /// Null for imports by ordinal.
        name: ?[]const u8,
        ordinal: ?u16,
        hint: u16,
        /// RVA of the import address table slot.
        iat_rva: u32,
    };

    /// One import descriptor (one DLL).
    pub const ImportModule = struct {
        img: *const Image,
        dll: []const u8,
        desc: coff.ImportDirectoryEntry,

        /// Iterates the symbols imported from this DLL.
        pub fn iterator(m: ImportModule) ImportIterator {
            const lookup = if (m.desc.import_lookup_table_rva != 0) m.desc.import_lookup_table_rva else m.desc.import_address_table_rva;
            return .{ .img = m.img, .lookup_rva = lookup, .iat_rva = m.desc.import_address_table_rva };
        }
    };

    /// Iterates the symbols of one import descriptor.
    pub const ImportIterator = struct {
        img: *const Image,
        lookup_rva: u32,
        iat_rva: u32,
        i: u32 = 0,

        pub fn next(it: *ImportIterator) ?Import {
            const wide = it.img.is64();
            const size: u32 = if (wide) 8 else 4;
            const entry_rva = it.lookup_rva + it.i * size;
            const iat = it.iat_rva + it.i * size;
            it.i += 1;
            if (wide) {
                const raw = it.img.read(u64, entry_rva) orelse return null;
                if (raw == 0) return null;
                const e: coff.ImportLookupTableEntry(.@"PE32+") = @bitCast(raw);
                return it.resolve(e.is_ordinal, e.payload.ordinal.ordinal, e.payload.hint_name_rva, iat);
            } else {
                const raw = it.img.read(u32, entry_rva) orelse return null;
                if (raw == 0) return null;
                const e: coff.ImportLookupTableEntry(.PE32) = @bitCast(raw);
                return it.resolve(e.is_ordinal, e.payload.ordinal.ordinal, e.payload.hint_name_rva, iat);
            }
        }

        fn resolve(it: *ImportIterator, by_ordinal: bool, ordinal: u16, hint_rva: u31, iat: u32) Import {
            if (by_ordinal) return .{ .name = null, .ordinal = ordinal, .hint = 0, .iat_rva = iat };
            return .{
                .name = it.img.cstr(@as(u32, hint_rva) + 2),
                .ordinal = null,
                .hint = it.img.read(u16, hint_rva) orelse 0,
                .iat_rva = iat,
            };
        }
    };

    /// Iterates import descriptors.
    pub const ImportModuleIterator = struct {
        img: *const Image,
        rva: u32,
        end: u32,

        pub fn next(it: *ImportModuleIterator) ?ImportModule {
            while (it.rva + @sizeOf(coff.ImportDirectoryEntry) <= it.end) {
                const desc = it.img.read(coff.ImportDirectoryEntry, it.rva) orelse return null;
                it.rva += @sizeOf(coff.ImportDirectoryEntry);
                if (desc.name_rva == 0 and desc.import_address_table_rva == 0) return null;
                return .{ .img = it.img, .dll = it.img.cstr(desc.name_rva) orelse "", .desc = desc };
            }
            return null;
        }
    };

    /// Iterates imported DLLs (empty if there is no import directory).
    pub fn imports(img: *const Image) ImportModuleIterator {
        const d = img.directory(.IMPORT) orelse return .{ .img = img, .rva = 0, .end = 0 };
        return .{ .img = img, .rva = d.virtual_address, .end = d.virtual_address + d.size };
    }

    /// Finds the IAT slot RVA of `dll!name` (DLL name compared case-insensitively,
    /// with or without extension).
    pub fn findImport(img: *const Image, dll: []const u8, name: []const u8) ?Import {
        var mods = img.imports();
        while (mods.next()) |m| {
            if (!dllNameEql(m.dll, dll)) continue;
            var it = m.iterator();
            while (it.next()) |imp| {
                if (imp.name) |n| if (std.mem.eql(u8, n, name)) return imp;
            }
        }
        return null;
    }

    /// Like `findImport` for imports by ordinal.
    pub fn findImportOrdinal(img: *const Image, dll: []const u8, ordinal: u16) ?Import {
        var mods = img.imports();
        while (mods.next()) |m| {
            if (!dllNameEql(m.dll, dll)) continue;
            var it = m.iterator();
            while (it.next()) |imp| {
                if (imp.ordinal == ordinal) return imp;
            }
        }
        return null;
    }
};

fn sizeOfImageOf(c: coff.Coff) u32 {
    return switch (c.getOptionalHeader().magic) {
        .@"PE32+" => c.getOptionalHeader64().size_of_image,
        else => c.getOptionalHeader32().size_of_image,
    };
}

/// "KERNEL32.dll" == "kernel32" == "kernel32.DLL".
pub fn dllNameEql(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(stripDll(a), stripDll(b));
}

fn stripDll(s: []const u8) []const u8 {
    if (s.len > 4 and std.ascii.eqlIgnoreCase(s[s.len - 4 ..], ".dll")) return s[0 .. s.len - 4];
    return s;
}

/// Splits a forwarder string "DLL.Name" / "DLL.#12".
pub const Forwarder = struct {
    dll: []const u8,
    name: ?[]const u8,
    ordinal: ?u16,

    /// Parses a forwarder string, or null if malformed.
    pub fn parse(s: []const u8) ?Forwarder {
        const dot = std.mem.findScalarLast(u8, s, '.') orelse return null;
        const sym = s[dot + 1 ..];
        if (sym.len > 1 and sym[0] == '#') {
            const ord = std.fmt.parseInt(u16, sym[1..], 10) catch return null;
            return .{ .dll = s[0..dot], .name = null, .ordinal = ord };
        }
        return .{ .dll = s[0..dot], .name = sym, .ordinal = null };
    }
};

test "dll name and forwarder helpers" {
    try std.testing.expect(dllNameEql("KERNEL32.dll", "kernel32"));
    try std.testing.expect(!dllNameEql("kernel32.dll", "kernelbase.dll"));
    const f = Forwarder.parse("NTDLL.RtlAllocateHeap").?;
    try std.testing.expectEqualStrings("NTDLL", f.dll);
    try std.testing.expectEqualStrings("RtlAllocateHeap", f.name.?);
    const o = Forwarder.parse("api-ms-win-core-x-l1-1-0.#5").?;
    try std.testing.expectEqual(@as(?u16, 5), o.ordinal);
}
