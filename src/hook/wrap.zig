//! Generates a function with an exact signature that forwards its arguments,
//! packed in a tuple, to a generic handler. Lets one piece of code (a timer,
//! a logger) serve as the detour for functions of any signature.
//!
//! ```zig
//! fn handler(args: std.meta.ArgsTuple(F)) Ret { ... }
//! const detour: *const F = zbone.hook.wrap(F, handler);
//! ```

const std = @import("std");

/// Largest supported parameter count.
pub const max_params = 16;

/// Returns a pointer to a function of type `F` that calls
/// `handler(args: std.meta.ArgsTuple(F))` and returns its result.
pub fn wrap(comptime F: type, comptime handler: anytype) *const F {
    const info = @typeInfo(F).@"fn";
    if (info.attrs.varargs) @compileError("cannot wrap variadic functions");
    const R = info.return_type orelse @compileError("cannot wrap generic functions");
    const cc = info.attrs.@"callconv";
    const P = comptime blk: {
        var p: [info.param_types.len]type = undefined;
        for (info.param_types, 0..) |t, i| p[i] = t orelse @compileError("cannot wrap generic functions");
        break :blk p;
    };
    const H = handler;
    return switch (P.len) {
        0 => &struct {
            fn f() callconv(cc) R {
                return H(.{});
            }
        }.f,
        1 => &struct {
            fn f(a0: P[0]) callconv(cc) R {
                return H(.{a0});
            }
        }.f,
        2 => &struct {
            fn f(a0: P[0], a1: P[1]) callconv(cc) R {
                return H(.{ a0, a1 });
            }
        }.f,
        3 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2]) callconv(cc) R {
                return H(.{ a0, a1, a2 });
            }
        }.f,
        4 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3 });
            }
        }.f,
        5 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4 });
            }
        }.f,
        6 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5 });
            }
        }.f,
        7 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5], a6: P[6]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5, a6 });
            }
        }.f,
        8 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5], a6: P[6], a7: P[7]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5, a6, a7 });
            }
        }.f,
        9 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5], a6: P[6], a7: P[7], a8: P[8]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5, a6, a7, a8 });
            }
        }.f,
        10 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5], a6: P[6], a7: P[7], a8: P[8], a9: P[9]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5, a6, a7, a8, a9 });
            }
        }.f,
        11 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5], a6: P[6], a7: P[7], a8: P[8], a9: P[9], a10: P[10]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10 });
            }
        }.f,
        12 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5], a6: P[6], a7: P[7], a8: P[8], a9: P[9], a10: P[10], a11: P[11]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11 });
            }
        }.f,
        13 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5], a6: P[6], a7: P[7], a8: P[8], a9: P[9], a10: P[10], a11: P[11], a12: P[12]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12 });
            }
        }.f,
        14 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5], a6: P[6], a7: P[7], a8: P[8], a9: P[9], a10: P[10], a11: P[11], a12: P[12], a13: P[13]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13 });
            }
        }.f,
        15 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5], a6: P[6], a7: P[7], a8: P[8], a9: P[9], a10: P[10], a11: P[11], a12: P[12], a13: P[13], a14: P[14]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14 });
            }
        }.f,
        16 => &struct {
            fn f(a0: P[0], a1: P[1], a2: P[2], a3: P[3], a4: P[4], a5: P[5], a6: P[6], a7: P[7], a8: P[8], a9: P[9], a10: P[10], a11: P[11], a12: P[12], a13: P[13], a14: P[14], a15: P[15]) callconv(cc) R {
                return H(.{ a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15 });
            }
        }.f,
        else => @compileError(std.fmt.comptimePrint("wrap supports up to {d} parameters", .{max_params})),
    };
}

test wrap {
    const F = fn (i32, u8) callconv(.c) i64;
    const S = struct {
        fn handler(args: std.meta.ArgsTuple(F)) i64 {
            return @as(i64, args[0]) * args[1];
        }
    };
    const f = wrap(F, S.handler);
    try std.testing.expectEqual(@as(i64, -42), f(-6, 7));
}
