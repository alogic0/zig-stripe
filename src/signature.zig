//! Stripe webhook signature computation and constant-time verification.

const std = @import("std");

pub const default_tolerance_seconds: i64 = 300;
pub const max_signature_header_bytes: usize = 4096;

/// Policy when multiple `t=` timestamp entries appear in a `Stripe-Signature` header.
pub const DuplicateTimestampPolicy = enum {
    reject,
    first_wins,
};

/// Configurable options for `verifySignatureWithOptions`.
///
/// Defaults match the strict, fail-closed security profile of `verifySignature`.
pub const SignatureOptions = struct {
    tolerance_ns: i128 = @as(i128, default_tolerance_seconds) * std.time.ns_per_s,
    allow_future_timestamps: bool = false,
    duplicate_timestamp_policy: DuplicateTimestampPolicy = .reject,
    max_header_bytes: ?usize = max_signature_header_bytes,
    allow_numeric_underscores: bool = false,
    require_valid_utf8_payload: bool = false,
};

/// Computes the raw 32-byte HMAC-SHA256 digest for Stripe's `{timestamp}.{payload}` signing input.
pub fn computeSignatureDigest(payload: []const u8, timestamp_seconds: i64, secret: []const u8) [32]u8 {
    var ts_buf: [32]u8 = undefined;
    const raw_timestamp = std.fmt.bufPrint(&ts_buf, "{d}", .{timestamp_seconds}) catch unreachable;
    var hmac = std.crypto.auth.hmac.sha2.HmacSha256.init(secret);
    hmac.update(raw_timestamp);
    hmac.update(".");
    hmac.update(payload);
    var digest: [32]u8 = undefined;
    hmac.final(&digest);
    return digest;
}

/// Verifies a `Stripe-Signature` header (`t=...,v1=...`) in constant time.
///
/// Enforces a replay window of `|t - now_seconds| <= tolerance_seconds`
/// (pass `default_tolerance_seconds` for Stripe's standard 300-second window)
/// and supports multiple `v1=` signatures for webhook secret rotation.
pub fn verifySignature(
    payload: []const u8,
    header: []const u8,
    secret: []const u8,
    now_seconds: i64,
    tolerance_seconds: i64,
) bool {
    if (secret.len == 0 or header.len == 0 or header.len > max_signature_header_bytes) return false;
    if (tolerance_seconds < 0) return false;

    var timestamp_raw: ?[]const u8 = null;
    var fields = std.mem.splitScalar(u8, header, ',');
    while (fields.next()) |field| {
        const item = std.mem.trim(u8, field, " \t");
        if (std.mem.startsWith(u8, item, "t=")) {
            if (timestamp_raw != null) return false;
            timestamp_raw = item[2..];
        }
    }

    const raw = timestamp_raw orelse return false;
    if (raw.len == 0) return false;
    for (raw) |byte| {
        if (!std.ascii.isDigit(byte)) return false;
    }
    const timestamp = std.fmt.parseInt(i64, raw, 10) catch return false;

    const delta: i128 = @as(i128, timestamp) - @as(i128, now_seconds);
    const limit: i128 = tolerance_seconds;
    if (delta < -limit or delta > limit) return false;

    var hmac = std.crypto.auth.hmac.sha2.HmacSha256.init(secret);
    hmac.update(raw);
    hmac.update(".");
    hmac.update(payload);
    var expected: [32]u8 = undefined;
    hmac.final(&expected);

    var matched = false;
    fields.reset();
    while (fields.next()) |field| {
        const item = std.mem.trim(u8, field, " \t");
        if (item.len != 67 or !std.mem.startsWith(u8, item, "v1=")) continue;
        var supplied: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&supplied, item[3..]) catch continue;
        if (std.crypto.timing_safe.eql([32]u8, expected, supplied)) {
            matched = true;
        }
    }
    return matched;
}

/// Verifies a `Stripe-Signature` header (`t=...,v1=...`) in constant time with
/// configurable replay-window, nanosecond precision, duplicate timestamp, header
/// length, numeric parsing, and UTF-8 payload policies.
pub fn verifySignatureWithOptions(
    payload: []const u8,
    signature_header: []const u8,
    webhook_secret: []const u8,
    now_ns: i128,
    options: SignatureOptions,
) bool {
    if (webhook_secret.len == 0 or signature_header.len == 0) return false;
    if (options.max_header_bytes) |limit| {
        if (signature_header.len > limit) return false;
    }
    if (options.tolerance_ns < 0) return false;
    if (options.require_valid_utf8_payload and !std.unicode.utf8ValidateSlice(payload)) return false;

    var timestamp_raw: ?[]const u8 = null;
    var fields = std.mem.splitScalar(u8, signature_header, ',');
    while (fields.next()) |field| {
        const item = std.mem.trim(u8, field, " \t");
        if (std.mem.eql(u8, item, "t") or std.mem.eql(u8, item, "v1")) return false;
        if (std.mem.startsWith(u8, item, "t=")) {
            if (timestamp_raw != null) {
                switch (options.duplicate_timestamp_policy) {
                    .reject => return false,
                    .first_wins => continue,
                }
            }
            timestamp_raw = item[2..];
        }
    }

    const raw = timestamp_raw orelse return false;
    const timestamp = if (options.allow_numeric_underscores)
        parsePermissiveTimestamp(raw) orelse return false
    else
        parseStrictTimestamp(raw) orelse return false;

    const ts_ns: i128 = @as(i128, timestamp) * std.time.ns_per_s;

    // Lower bound: reject if ts_ns < now_ns - tolerance_ns (overflow-safe).
    if (std.math.sub(i128, now_ns, options.tolerance_ns)) |min_allowed_ns| {
        if (ts_ns < min_allowed_ns) return false;
    } else |_| {
        // Underflow means now_ns - tolerance_ns < minInt(i128); any ts_ns is within lower bound.
    }

    // Upper bound: unless future timestamps are allowed, reject if ts_ns > now_ns + tolerance_ns.
    if (!options.allow_future_timestamps) {
        if (std.math.add(i128, now_ns, options.tolerance_ns)) |max_allowed_ns| {
            if (ts_ns > max_allowed_ns) return false;
        } else |_| {
            // Overflow means now_ns + tolerance_ns > maxInt(i128); any ts_ns is within upper bound.
        }
    }

    var expected: [32]u8 = undefined;
    if (options.allow_numeric_underscores) {
        expected = computeSignatureDigest(payload, timestamp, webhook_secret);
    } else {
        var hmac = std.crypto.auth.hmac.sha2.HmacSha256.init(webhook_secret);
        hmac.update(raw);
        hmac.update(".");
        hmac.update(payload);
        hmac.final(&expected);
    }

    var matched = false;
    fields.reset();
    while (fields.next()) |field| {
        const item = std.mem.trim(u8, field, " \t");
        if (item.len != 67 or !std.mem.startsWith(u8, item, "v1=")) continue;
        var supplied: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&supplied, item[3..]) catch continue;
        if (std.crypto.timing_safe.eql([32]u8, expected, supplied)) {
            matched = true;
        }
    }
    return matched;
}

fn parseStrictTimestamp(raw: []const u8) ?i64 {
    if (raw.len == 0) return null;
    for (raw) |byte| {
        if (!std.ascii.isDigit(byte)) return null;
    }
    return std.fmt.parseInt(i64, raw, 10) catch null;
}

fn parsePermissiveTimestamp(raw: []const u8) ?i64 {
    const text = std.mem.trim(u8, raw, " \t\n\r\x0b\x0c");
    if (text.len == 0) return null;

    const negative = text[0] == '-';
    const start: usize = if (negative or text[0] == '+') 1 else 0;
    if (start == text.len) return null;

    const max_magnitude: i128 = @as(i128, std.math.maxInt(i64)) + @intFromBool(negative);
    var value: i128 = 0;
    var prev_was_digit = false;
    for (text[start..], start..) |byte, index| {
        if (byte == '_') {
            if (!prev_was_digit or index + 1 == text.len or !std.ascii.isDigit(text[index + 1])) {
                return null;
            }
            prev_was_digit = false;
            continue;
        }
        if (!std.ascii.isDigit(byte)) return null;
        prev_was_digit = true;
        value = value * 10 + @as(i128, byte - '0');
        if (value > max_magnitude) return null;
    }

    return @intCast(if (negative) -value else value);
}
