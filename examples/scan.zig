//! Pattern scanning, export lookup and instruction decoding on loaded modules.
const std = @import("std");
const zb = @import("zbone");

pub fn main() !void {
    const ntdll = zb.module.findUtf8("ntdll.dll") orelse return error.NoNtdll;
    const nt_close = ntdll.getExport("NtClose") orelse return error.NoExport;
    std.debug.print("ntdll @ 0x{x}, NtClose @ 0x{x}\n", .{ ntdll.base, nt_close });

    // Decode the first instructions of NtClose.
    const code: [*]const u8 = @ptrFromInt(nt_close);
    var it: zb.x86.decoder.Iterator = .{ .code = code[0..32], .ip = nt_close };
    while (try it.next()) |e| {
        std.debug.print("  0x{x}: {x}\n", .{ e.address, e.bytes });
        if (e.ins.branch.isTerminator()) break;
    }

    // Comptime-parsed IDA pattern: syscall stubs on x64 start with `mov r10, rcx; mov eax, imm32`.
    const stub = zb.pat("4C 8B D1 B8 ?? ?? 00 00");
    var hits: [4096]usize = undefined;
    const n = ntdll.scanCode(stub, &hits);
    std.debug.print("{d} syscall-like stubs in ntdll\n", .{n});
}
