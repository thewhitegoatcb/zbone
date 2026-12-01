//! Native API pieces that `std.os.windows` does not declare.

const std = @import("std");
const builtin = @import("builtin");
const windows = std.os.windows;
const ntdll = windows.ntdll;

const HANDLE = windows.HANDLE;
const NTSTATUS = windows.NTSTATUS;
const ULONG = windows.ULONG;
const SIZE_T = windows.SIZE_T;
const PAGE = windows.PAGE;
const CONTEXT = windows.CONTEXT;

pub const is_64 = @sizeOf(usize) == 8;

pub extern "ntdll" fn NtOpenProcess(
    ProcessHandle: *HANDLE,
    DesiredAccess: windows.ACCESS_MASK,
    ObjectAttributes: *const windows.OBJECT.ATTRIBUTES,
    ClientId: *const windows.CLIENT_ID,
) callconv(.winapi) NTSTATUS;

pub extern "ntdll" fn NtSuspendThread(
    ThreadHandle: HANDLE,
    PreviousSuspendCount: ?*ULONG,
) callconv(.winapi) NTSTATUS;

pub extern "ntdll" fn NtGetContextThread(
    ThreadHandle: HANDLE,
    ThreadContext: *CONTEXT,
) callconv(.winapi) NTSTATUS;

pub extern "ntdll" fn NtSetContextThread(
    ThreadHandle: HANDLE,
    ThreadContext: *const CONTEXT,
) callconv(.winapi) NTSTATUS;

pub extern "ntdll" fn NtQueryVirtualMemory(
    ProcessHandle: HANDLE,
    BaseAddress: ?*const anyopaque,
    MemoryInformationClass: MEMORY_INFORMATION_CLASS,
    MemoryInformation: *anyopaque,
    MemoryInformationLength: SIZE_T,
    ReturnLength: ?*SIZE_T,
) callconv(.winapi) NTSTATUS;

pub extern "ntdll" fn NtFlushInstructionCache(
    ProcessHandle: HANDLE,
    BaseAddress: ?*const anyopaque,
    Length: SIZE_T,
) callconv(.winapi) NTSTATUS;

pub extern "ntdll" fn LdrLockLoaderLock(
    Flags: ULONG,
    Disposition: ?*ULONG,
    Cookie: *usize,
) callconv(.winapi) NTSTATUS;

pub extern "ntdll" fn LdrUnlockLoaderLock(
    Flags: ULONG,
    Cookie: usize,
) callconv(.winapi) NTSTATUS;

pub const MEMORY_INFORMATION_CLASS = enum(c_int) {
    BasicInformation = 0,
    _,
};

pub const MEMORY_BASIC_INFORMATION = extern struct {
    BaseAddress: ?*anyopaque,
    AllocationBase: ?*anyopaque,
    AllocationProtect: PAGE,
    PartitionId: if (is_64) u16 else void,
    RegionSize: SIZE_T,
    State: MemState,
    Protect: PAGE,
    Type: MemType,
};

pub const MemState = enum(u32) {
    commit = 0x1000,
    reserve = 0x2000,
    free = 0x10000,
    _,
};

pub const MemType = enum(u32) {
    none = 0,
    private = 0x20000,
    mapped = 0x40000,
    image = 0x1000000,
    _,
};

pub const SYSTEM_PROCESS_INFORMATION = extern struct {
    NextEntryOffset: ULONG,
    NumberOfThreads: ULONG,
    WorkingSetPrivateSize: i64,
    HardFaultCount: ULONG,
    NumberOfThreadsHighWatermark: ULONG,
    CycleTime: u64,
    CreateTime: i64,
    UserTime: i64,
    KernelTime: i64,
    ImageName: windows.UNICODE_STRING,
    BasePriority: i32,
    UniqueProcessId: usize,
    InheritedFromUniqueProcessId: usize,
    HandleCount: ULONG,
    SessionId: ULONG,
    UniqueProcessKey: usize,
    PeakVirtualSize: SIZE_T,
    VirtualSize: SIZE_T,
    PageFaultCount: ULONG,
    PeakWorkingSetSize: SIZE_T,
    WorkingSetSize: SIZE_T,
    QuotaPeakPagedPoolUsage: SIZE_T,
    QuotaPagedPoolUsage: SIZE_T,
    QuotaPeakNonPagedPoolUsage: SIZE_T,
    QuotaNonPagedPoolUsage: SIZE_T,
    PagefileUsage: SIZE_T,
    PeakPagefileUsage: SIZE_T,
    PrivatePageCount: SIZE_T,
    ReadOperationCount: i64,
    WriteOperationCount: i64,
    OtherOperationCount: i64,
    ReadTransferCount: i64,
    WriteTransferCount: i64,
    OtherTransferCount: i64,

    pub fn threads(p: *align(1) const SYSTEM_PROCESS_INFORMATION) []align(1) const SYSTEM_THREAD_INFORMATION {
        const base: [*]const u8 = @ptrCast(p);
        const first: [*]align(1) const SYSTEM_THREAD_INFORMATION = @ptrCast(base + @sizeOf(SYSTEM_PROCESS_INFORMATION));
        return first[0..p.NumberOfThreads];
    }
};

pub const SYSTEM_THREAD_INFORMATION = extern struct {
    KernelTime: i64,
    UserTime: i64,
    CreateTime: i64,
    WaitTime: ULONG,
    StartAddress: ?*anyopaque,
    ClientId: windows.CLIENT_ID,
    Priority: i32,
    BasePriority: i32,
    ContextSwitches: ULONG,
    ThreadState: ULONG,
    WaitReason: ULONG,
};

comptime {
    if (builtin.os.tag == .windows) {
        std.debug.assert(@sizeOf(SYSTEM_PROCESS_INFORMATION) == if (is_64) 0x100 else 0xB8);
        std.debug.assert(@sizeOf(SYSTEM_THREAD_INFORMATION) == if (is_64) 0x50 else 0x40);
        std.debug.assert(@sizeOf(MEMORY_BASIC_INFORMATION) == if (is_64) 48 else 28);
    }
}

pub const CONTEXT_FLAGS = struct {
    const arch: u32 = if (is_64) 0x100000 else 0x10000;
    pub const CONTROL = arch | 0x1;
    pub const INTEGER = arch | 0x2;
    pub const SEGMENTS = arch | 0x4;
    pub const FLOATING_POINT = arch | 0x8;
    pub const DEBUG_REGISTERS = arch | 0x10;
    pub const FULL = CONTROL | INTEGER | FLOATING_POINT;
    pub const ALL = FULL | SEGMENTS | DEBUG_REGISTERS | (if (is_64) 0 else arch | 0x20);
};

pub const EXCEPTION_BREAKPOINT = 0x80000003;
pub const EXCEPTION_SINGLE_STEP = 0x80000004;
pub const EXCEPTION_CONTINUE_EXECUTION: c_long = -1;
pub const EXCEPTION_CONTINUE_SEARCH: c_long = 0;

/// Errors produced from NTSTATUS failures.
pub const Error = error{
    AccessDenied,
    InvalidHandle,
    InvalidParameter,
    InvalidAddress,
    ConflictingAddresses,
    NotFound,
    PartialCopy,
    NoMemory,
    Timeout,
    Unexpected,
};

pub fn check(status: NTSTATUS) Error!void {
    return switch (status) {
        .SUCCESS => {},
        .ACCESS_DENIED => error.AccessDenied,
        .INVALID_HANDLE => error.InvalidHandle,
        .INVALID_PARAMETER,
        .INVALID_PARAMETER_1,
        .INVALID_PARAMETER_2,
        .INVALID_PARAMETER_3,
        .INVALID_PARAMETER_4,
        .INVALID_PAGE_PROTECTION,
        .INFO_LENGTH_MISMATCH,
        => error.InvalidParameter,
        .INVALID_ADDRESS, .ACCESS_VIOLATION, .MEMORY_NOT_ALLOCATED, .NOT_MAPPED_VIEW, .FREE_VM_NOT_AT_BASE, .UNABLE_TO_FREE_VM, .NOT_COMMITTED => error.InvalidAddress,
        .CONFLICTING_ADDRESSES, .ALREADY_COMMITTED => error.ConflictingAddresses,
        .PARTIAL_COPY => error.PartialCopy,
        .NO_MEMORY, .INSUFFICIENT_RESOURCES, .COMMITMENT_LIMIT => error.NoMemory,
        .TIMEOUT => error.Timeout,
        .INVALID_CID, .DLL_NOT_FOUND, .ENTRYPOINT_NOT_FOUND, .PROCEDURE_NOT_FOUND, .OBJECT_NAME_NOT_FOUND => error.NotFound,
        else => windows.unexpectedStatus(status),
    };
}

/// Little SRW lock wrapper around the ntdll primitives (no `std.Io` needed,
/// usable from exception handlers).
pub const Lock = struct {
    srw: windows.SRWLOCK = .{},

    pub fn lock(l: *Lock) void {
        ntdll.RtlAcquireSRWLockExclusive(&l.srw);
    }
    pub fn unlock(l: *Lock) void {
        ntdll.RtlReleaseSRWLockExclusive(&l.srw);
    }
};

/// Snapshot of `SystemProcessInformation`. Allocated with the page allocator
/// so it can be taken safely around suspended threads.
pub const ProcessSnapshot = struct {
    buf: []align(8) u8,

    pub fn take() (Error || std.mem.Allocator.Error)!ProcessSnapshot {
        const gpa = std.heap.page_allocator;
        var size: usize = 256 * 1024;
        while (true) {
            const buf = try gpa.alignedAlloc(u8, .@"8", size);
            var needed: ULONG = 0;
            const status = ntdll.NtQuerySystemInformation(.Process, buf.ptr, @intCast(buf.len), &needed);
            switch (status) {
                .SUCCESS => return .{ .buf = buf },
                .INFO_LENGTH_MISMATCH, .BUFFER_TOO_SMALL, .BUFFER_OVERFLOW => {
                    gpa.free(buf);
                    size = @max(size * 2, @as(usize, needed) + 64 * 1024);
                },
                else => {
                    gpa.free(buf);
                    try check(status);
                    unreachable;
                },
            }
        }
    }

    pub fn deinit(s: ProcessSnapshot) void {
        std.heap.page_allocator.free(s.buf);
    }

    pub fn iterator(s: *const ProcessSnapshot) Iterator {
        return .{ .buf = s.buf, .off = 0, .done = false };
    }

    pub fn find(s: *const ProcessSnapshot, pid: u32) ?*align(1) const SYSTEM_PROCESS_INFORMATION {
        var it = s.iterator();
        while (it.next()) |p| if (p.UniqueProcessId == pid) return p;
        return null;
    }

    pub const Iterator = struct {
        buf: []const u8,
        off: usize,
        done: bool,

        pub fn next(it: *Iterator) ?*align(1) const SYSTEM_PROCESS_INFORMATION {
            if (it.done) return null;
            const p: *align(1) const SYSTEM_PROCESS_INFORMATION = @ptrCast(it.buf[it.off..].ptr);
            if (p.NextEntryOffset == 0) it.done = true else it.off += p.NextEntryOffset;
            return p;
        }
    };
};

/// Allocation granularity / page size / user address range.
pub const SystemInfo = struct {
    page_size: usize,
    granularity: usize,
    min_address: usize,
    max_address: usize,

    var cached: ?SystemInfo = null;

    pub fn get() SystemInfo {
        if (cached) |c| return c;
        var info: windows.SYSTEM.BASIC_INFORMATION = undefined;
        const s: SystemInfo = switch (ntdll.NtQuerySystemInformation(.Basic, &info, @sizeOf(@TypeOf(info)), null)) {
            .SUCCESS => .{
                .page_size = info.PageSize,
                .granularity = info.AllocationGranularity,
                .min_address = info.MinimumUserModeAddress,
                .max_address = info.MaximumUserModeAddress,
            },
            else => .{
                .page_size = 0x1000,
                .granularity = 0x10000,
                .min_address = 0x10000,
                .max_address = if (is_64) 0x7FFF_FFFE_FFFF else 0x7FFE_FFFF,
            },
        };
        cached = s;
        return s;
    }
};

pub fn currentProcess() HANDLE {
    return windows.GetCurrentProcess();
}

pub fn objectAttributes() windows.OBJECT.ATTRIBUTES {
    return .{ .ObjectName = null, .Attributes = .{ .CASE_INSENSITIVE = false } };
}
