//! Shared Stripe types, constants, and validation helpers.

const std = @import("std");

pub const default_api_base_url = "https://api.stripe.com";
pub const default_sessions_url = "https://api.stripe.com/v1/checkout/sessions";
pub const default_api_version = "2026-11-18.endive";
pub const default_timeout_ms: u64 = 15_000;
pub const default_max_response_bytes: usize = 64 * 1024;
pub const default_checkout_url_prefix = "https://checkout.stripe.com/";

/// Operating mode matching Stripe's separate test and live environments.
pub const Mode = enum {
    test_mode,
    live_mode,

    pub fn isLive(self: Mode) bool {
        return self == .live_mode;
    }

    pub fn secretKeyPrefix(self: Mode) []const u8 {
        return switch (self) {
            .test_mode => "sk_test_",
            .live_mode => "sk_live_",
        };
    }

    pub fn restrictedKeyPrefix(self: Mode) []const u8 {
        return switch (self) {
            .test_mode => "rk_test_",
            .live_mode => "rk_live_",
        };
    }

    pub fn sessionIdPrefix(self: Mode) []const u8 {
        return switch (self) {
            .test_mode => "cs_test_",
            .live_mode => "cs_live_",
        };
    }
};

/// Returns true if `secret_key` has a valid Stripe secret or restricted key
/// prefix for `mode`, a non-empty suffix, and no header-unsafe bytes.
pub fn isValidSecretKey(secret_key: []const u8, mode: Mode) bool {
    const sk_prefix = mode.secretKeyPrefix();
    const rk_prefix = mode.restrictedKeyPrefix();
    const has_valid_prefix = (std.mem.startsWith(u8, secret_key, sk_prefix) and secret_key.len > sk_prefix.len) or
        (std.mem.startsWith(u8, secret_key, rk_prefix) and secret_key.len > rk_prefix.len);
    if (!has_valid_prefix) return false;
    return isSafeToken(secret_key);
}

/// Returns true if `secret` is a well-formed Stripe webhook signing secret (`whsec_...`).
pub fn isValidWebhookSecret(secret: []const u8) bool {
    const prefix = "whsec_";
    return std.mem.startsWith(u8, secret, prefix) and secret.len > prefix.len and isSafeToken(secret);
}

pub fn isSafeHeaderValue(value: []const u8) bool {
    for (value) |byte| {
        if (byte < 0x20 or byte == 0x7f) return false;
    }
    return true;
}

pub fn isSafeToken(value: []const u8) bool {
    for (value) |byte| {
        if (byte <= 0x20 or byte >= 0x7f) return false;
    }
    return true;
}

pub fn isValidCurrencyCode(currency: []const u8) bool {
    if (currency.len != 3) return false;
    for (currency) |ch| {
        if (!std.ascii.isAlphabetic(ch)) return false;
    }
    return true;
}

pub fn isLoopbackHost(host_component: std.Uri.Component) bool {
    var buf: [256]u8 = undefined;
    const raw = host_component.toRaw(&buf) catch return false;
    return std.mem.eql(u8, raw, "127.0.0.1") or
        std.ascii.eqlIgnoreCase(raw, "localhost") or
        std.mem.eql(u8, raw, "::1") or
        std.mem.eql(u8, raw, "[::1]");
}

/// Validates a Stripe API base URL strictly:
/// - Rejects control characters and CRLF.
/// - Requires `https://`, except plaintext `http://` is allowed for loopback hosts
///   (`127.0.0.1`, `localhost`, `::1`) to support local testing.
/// - Rejects embedded userinfo, query strings, and fragments.
pub fn validateStrictBaseUrl(url: []const u8) !void {
    if (url.len == 0 or !isSafeHeaderValue(url)) return error.InvalidEndpoint;
    const uri = std.Uri.parse(url) catch return error.InvalidEndpoint;
    const host = uri.host orelse return error.InvalidEndpoint;
    if (host.isEmpty()) return error.InvalidEndpoint;
    if (uri.user != null or uri.password != null) return error.InvalidEndpoint;
    if (uri.query != null or uri.fragment != null) return error.InvalidEndpoint;
    if (std.ascii.eqlIgnoreCase(uri.scheme, "https")) return;
    if (std.ascii.eqlIgnoreCase(uri.scheme, "http") and isLoopbackHost(host)) return;
    return error.InvalidEndpoint;
}

/// Validates a Stripe API resource path without a query string (e.g. `"/v1/customers"`).
pub fn validateApiPath(path: []const u8) !void {
    try validateApiPathImpl(path, false);
}

/// Validates a Stripe API resource path with an optional query string
/// (e.g. `"/v1/invoices?subscription=sub_1&status=paid&limit=24"`).
pub fn validateApiPathWithQuery(path: []const u8) !void {
    try validateApiPathImpl(path, true);
}

fn validateApiPathImpl(path: []const u8, allow_query: bool) !void {
    if (path.len < 2 or path[0] != '/') return error.InvalidPath;
    if (!isSafeToken(path)) return error.InvalidPath;
    if (std.mem.indexOfScalar(u8, path, '#') != null) return error.InvalidPath;

    const path_part = if (std.mem.indexOfScalar(u8, path, '?')) |q_idx| blk: {
        if (!allow_query) return error.InvalidPath;
        const query = path[q_idx + 1 ..];
        if (query.len == 0) return error.InvalidPath;
        break :blk path[0..q_idx];
    } else path;

    if (path_part.len < 2 or path_part[0] != '/') return error.InvalidPath;
    if (std.mem.indexOf(u8, path_part, "//") != null) return error.InvalidPath;
    if (std.mem.indexOfScalar(u8, path_part, '\\') != null) return error.InvalidPath;
    if (containsEncodedSlash(path_part)) return error.InvalidPath;

    var segs = std.mem.splitScalar(u8, path_part[1..], '/');
    while (segs.next()) |seg| {
        if (isDotSegment(seg)) return error.InvalidPath;
    }
}

fn isDotSegment(seg: []const u8) bool {
    var dots: usize = 0;
    var i: usize = 0;
    while (i < seg.len) {
        if (seg[i] == '.') {
            dots += 1;
            i += 1;
        } else if (i + 3 <= seg.len and seg[i] == '%' and seg[i + 1] == '2' and (seg[i + 2] == 'e' or seg[i + 2] == 'E')) {
            dots += 1;
            i += 3;
        } else {
            return false;
        }
        if (dots > 2) return false;
    }
    return dots == 1 or dots == 2;
}

fn containsEncodedSlash(path_part: []const u8) bool {
    var i: usize = 0;
    while (i + 2 < path_part.len) : (i += 1) {
        if (path_part[i] == '%') {
            const h1 = path_part[i + 1];
            const h2 = path_part[i + 2];
            if ((h1 == '2' and (h2 == 'f' or h2 == 'F')) or
                (h1 == '5' and (h2 == 'c' or h2 == 'C')))
            {
                return true;
            }
        }
    }
    return false;
}
