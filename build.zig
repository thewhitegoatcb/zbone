const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("zbone", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Portable unit tests (pattern parser, x86 decoder/relocator, PE helpers).
    const unit = b.addTest(.{ .root_module = mod });
    const test_step = b.step("test", "Run portable unit tests");
    test_step.dependOn(&b.addRunArtifact(unit).step);

    // Windows integration tests. On non-Windows hosts run with -fwine.
    const win_step = b.step("test-windows", "Run Windows integration tests (x86_64 and x86)");
    for ([_]std.Target.Cpu.Arch{ .x86_64, .x86 }) |arch| {
        const win_target = b.resolveTargetQuery(.{ .cpu_arch = arch, .os_tag = .windows });
        const win_mod = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = win_target,
            .optimize = optimize,
        });
        const t = b.addTest(.{
            .name = b.fmt("zbone-windows-{t}", .{arch}),
            .root_module = b.createModule(.{
                .root_source_file = b.path("tests/windows.zig"),
                .target = win_target,
                .optimize = optimize,
                .imports = &.{.{ .name = "zbone", .module = win_mod }},
            }),
        });
        const run = b.addRunArtifact(t);
        run.skip_foreign_checks = true;
        win_step.dependOn(&run.step);
        b.getInstallStep().dependOn(&b.addInstallArtifact(t, .{}).step);
    }

    // API documentation (Zig autodocs). Built for Windows so every
    // declaration resolves; output goes to zig-out/docs.
    const docs_obj = b.addObject(.{
        .name = "zbone",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .windows }),
            .optimize = .Debug,
        }),
    });
    const install_docs = b.addInstallDirectory(.{
        .source_dir = docs_obj.getEmittedDocs(),
        .install_dir = .prefix,
        .install_subdir = "docs",
    });
    const docs_step = b.step("docs", "Generate API documentation into zig-out/docs");
    docs_step.dependOn(&install_docs.step);

    // Scanner benchmark: zig build bench -Doptimize=ReleaseFast -- files...
    const bench = b.addExecutable(.{
        .name = "bench-scan",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/scan.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zbone", .module = mod }},
        }),
    });
    const run_bench = b.addRunArtifact(bench);
    run_bench.addPassthruArgs();
    b.step("bench", "Benchmark the pattern scanner").dependOn(&run_bench.step);

    // Examples.
    const examples_step = b.step("examples", "Build examples");
    for ([_][]const u8{ "profile", "scan" }) |name| {
        const exe = b.addExecutable(.{
            .name = name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(b.fmt("examples/{s}.zig", .{name})),
                .target = target,
                .optimize = optimize,
                .imports = &.{.{ .name = "zbone", .module = mod }},
            }),
        });
        examples_step.dependOn(&b.addInstallArtifact(exe, .{}).step);
    }
}
