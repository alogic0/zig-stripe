//! Stripe V1 retry decision and exponential backoff policy.

const std = @import("std");
const transport = @import("transport.zig");

pub const default_max_network_retries: u32 = 2;
pub const min_retry_delay_seconds: f64 = 0.5;
pub const max_retry_after_seconds: u64 = 60;

pub const RetryConfig = struct {
    max_network_retries: u32 = default_max_network_retries,
};

/// Optional hooks allowing deterministic random jitter and non-blocking sleep in tests.
pub const RetryHooks = struct {
    context: *anyopaque,
    /// Returns a uniform random value in `[0.0, 1.0)`. Defaults to `io.random` when `null`.
    uniform: ?*const fn (context: *anyopaque, io: std.Io) anyerror!f64 = null,
    /// Sleeps for `seconds`. Defaults to `std.Io.sleep` when `null`.
    sleep: ?*const fn (context: *anyopaque, io: std.Io, seconds: f64) anyerror!void = null,

    pub fn nextUniform(self: ?RetryHooks, io: std.Io) anyerror!f64 {
        if (self) |hooks| {
            if (hooks.uniform) |func| return func(hooks.context, io);
        }
        return defaultUniform(io);
    }

    pub fn sleepSeconds(self: ?RetryHooks, io: std.Io, seconds: f64) anyerror!void {
        if (self) |hooks| {
            if (hooks.sleep) |func| return func(hooks.context, io, seconds);
        }
        return defaultSleep(io, seconds);
    }
};

/// Evaluates whether `result` should be retried given the number of retries
/// already attempted (`retries_so_far`, starting at `0`) and `config`.
///
/// Honors the `Stripe-Should-Retry` header (`"true"` / `"false"`) first;
/// otherwise retries HTTP `409`, HTTP `>= 500`, and retryable connection failures.
pub fn shouldRetry(
    result: transport.TransportResult,
    retries_so_far: u32,
    config: RetryConfig,
) bool {
    if (retries_so_far >= config.max_network_retries) return false;
    return switch (result) {
        .connection_error => |failure| failure.retryable,
        .response => |response| blk: {
            if (response.should_retry) |header| {
                const trimmed = std.mem.trim(u8, header, " \t");
                if (std.ascii.eqlIgnoreCase(trimmed, "false")) break :blk false;
                if (std.ascii.eqlIgnoreCase(trimmed, "true")) break :blk true;
            }
            break :blk response.status == 409 or response.status >= 500;
        },
    };
}

/// Computes the Stripe V1 backoff delay in seconds for the given 1-based retry
/// attempt (`1` for the first retry, `2` for the second, etc.).
///
/// Uses Stripe's base schedule (`0.5, 1.0, 2.0, 4.0, 5.0` seconds) with jitter
/// `max(0.5, base * 0.5 * (1.0 + random_unit))`. Honors integer `Retry-After`
/// headers within `1..=60` seconds as a lower bound on the returned delay.
pub fn backoffSeconds(retry_number: u32, random_unit: f64, retry_after: ?[]const u8) f64 {
    const base: f64 = switch (retry_number) {
        0, 1 => 0.5,
        2 => 1.0,
        3 => 2.0,
        4 => 4.0,
        else => 5.0,
    };
    const clamped_random = if (std.math.isFinite(random_unit))
        std.math.clamp(random_unit, 0.0, 1.0)
    else
        0.0;

    var seconds = @max(min_retry_delay_seconds, base * 0.5 * (1.0 + clamped_random));
    if (retry_after) |raw| {
        if (parseRetryAfterSeconds(raw)) |header_secs| {
            seconds = @max(seconds, @as(f64, @floatFromInt(header_secs)));
        }
    }
    return seconds;
}

pub fn defaultUniform(io: std.Io) f64 {
    var bits: u64 = undefined;
    io.random(std.mem.asBytes(&bits));
    return @as(f64, @floatFromInt(bits >> 11)) / 9007199254740992.0;
}

pub fn defaultSleep(io: std.Io, seconds: f64) anyerror!void {
    if (!std.math.isFinite(seconds) or seconds <= 0.0) return;
    const clamped = @min(seconds, 3600.0);
    const ns: i96 = @intFromFloat(clamped * @as(f64, std.time.ns_per_s));
    try std.Io.sleep(io, .fromNanoseconds(ns), .awake);
}

fn parseRetryAfterSeconds(raw: []const u8) ?u64 {
    const trimmed = std.mem.trim(u8, raw, " \t");
    if (trimmed.len == 0) return null;
    const parsed = std.fmt.parseInt(i64, trimmed, 10) catch return null;
    if (parsed < 1 or parsed > @as(i64, @intCast(max_retry_after_seconds))) return null;
    return @intCast(parsed);
}
