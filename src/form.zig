//! Stripe V1 `application/x-www-form-urlencoded` encoding utilities.

const std = @import("std");

const max_form_depth: usize = 64;

/// Encodes an arbitrary `std.json.Value` object into Stripe V1's nested bracket
/// `application/x-www-form-urlencoded` format (`key[subkey]=value`,
/// `items[0][price]=...`, `arr[0][0]=...`).
///
/// - Returns `error.ExpectedJsonObject` for non-object roots.
/// - Returns an empty owned slice `""` for empty objects.
/// - Skips `null` values.
/// - Encodes booleans as `"true"` / `"false"`.
/// - Encodes spaces as `+`, leaves `-_.~[]` unescaped, and percent-encodes all other bytes.
///
/// The caller owns the returned slice and must free it with `allocator`.
pub fn encodeFormValue(allocator: std.mem.Allocator, value: std.json.Value) ![]u8 {
    if (value != .object) return error.ExpectedJsonObject;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    for (value.object.keys(), value.object.values()) |key, child| {
        try encodeField(allocator, &out, key, child, 0);
    }

    return out.toOwnedSlice(allocator);
}

/// Parses `raw_json` as a JSON object and encodes it into Stripe V1's nested
/// bracket `application/x-www-form-urlencoded` format via `encodeFormValue`.
///
/// Returns `error.ExpectedJsonObject` if the parsed JSON root is not an object.
/// The caller owns the returned slice and must free it with `allocator`.
pub fn encodeFormJson(allocator: std.mem.Allocator, raw_json: []const u8) ![]u8 {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw_json, .{});
    defer parsed.deinit();
    return encodeFormValue(allocator, parsed.value);
}

fn encodeField(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    key: []const u8,
    val: std.json.Value,
    depth: usize,
) anyerror!void {
    if (depth >= max_form_depth) return error.FormDepthExceeded;

    switch (val) {
        .null => {},
        .bool => |b| try appendV1Pair(out, allocator, key, if (b) "true" else "false"),
        .integer => |n| {
            var num_buf: [32]u8 = undefined;
            const text = std.fmt.bufPrint(&num_buf, "{d}", .{n}) catch unreachable;
            try appendV1Pair(out, allocator, key, text);
        },
        .float => |f| {
            if (!std.math.isFinite(f)) return error.InvalidFormValue;
            const text = try std.fmt.allocPrint(allocator, "{d}", .{f});
            defer allocator.free(text);
            try appendV1Pair(out, allocator, key, text);
        },
        .number_string => |s| try appendV1Pair(out, allocator, key, s),
        .string => |s| try appendV1Pair(out, allocator, key, s),
        .object => |map| {
            for (map.keys(), map.values()) |child_key, child_val| {
                const nested = try std.fmt.allocPrint(allocator, "{s}[{s}]", .{ key, child_key });
                defer allocator.free(nested);
                try encodeField(allocator, out, nested, child_val, depth + 1);
            }
        },
        .array => |arr| {
            for (arr.items, 0..) |item, index| {
                const nested = try std.fmt.allocPrint(allocator, "{s}[{d}]", .{ key, index });
                defer allocator.free(nested);
                try encodeField(allocator, out, nested, item, depth + 1);
            }
        },
    }
}

fn appendV1Pair(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    key: []const u8,
    value: []const u8,
) !void {
    try appendSeparator(out, allocator);
    try appendV1Encoded(out, allocator, key);
    try out.append(allocator, '=');
    try appendV1Encoded(out, allocator, value);
}

fn appendV1Encoded(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    raw: []const u8,
) !void {
    const hex = "0123456789ABCDEF";
    for (raw) |byte| {
        if (std.ascii.isAlphanumeric(byte) or std.mem.indexOfScalar(u8, "-_.~[]", byte) != null) {
            try out.append(allocator, byte);
        } else if (byte == ' ') {
            try out.append(allocator, '+');
        } else {
            try out.appendSlice(allocator, &.{ '%', hex[byte >> 4], hex[byte & 0x0f] });
        }
    }
}

pub fn appendSeparator(buf: *std.ArrayList(u8), allocator: std.mem.Allocator) !void {
    if (buf.items.len > 0) try buf.append(allocator, '&');
}

pub fn appendFormField(
    buf: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    key: []const u8,
    value: []const u8,
) !void {
    try appendSeparator(buf, allocator);
    try buf.appendSlice(allocator, key);
    try buf.append(allocator, '=');
    try appendPercentEncoded(buf, allocator, value);
}

pub fn appendPercentEncoded(
    buf: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    raw: []const u8,
) !void {
    const hex = "0123456789ABCDEF";
    for (raw) |byte| {
        if (std.ascii.isAlphanumeric(byte) or byte == '-' or byte == '.' or byte == '_' or byte == '~') {
            try buf.append(allocator, byte);
        } else {
            try buf.appendSlice(allocator, &.{ '%', hex[byte >> 4], hex[byte & 0x0f] });
        }
    }
}
