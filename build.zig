const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const stripe = b.addModule("stripe", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const check = b.step("check", "Compile the stripe module for the selected target");
    b.default_step = check;
    const obj = b.addObject(.{
        .name = "stripe",
        .root_module = stripe,
    });
    check.dependOn(&obj.step);

    const tests = b.addTest(.{
        .name = "stripe-tests",
        .root_module = stripe,
    });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);
}
