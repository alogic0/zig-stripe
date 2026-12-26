//! Stripe webhook event envelope and Checkout event parsing.

const std = @import("std");
const common = @import("common.zig");
const checkout = @import("checkout.zig");

pub const RawEventEnvelope = struct {
    id: []const u8,
    type: []const u8,
    livemode: bool,
    created: ?i64 = null,
    api_version: ?[]const u8 = null,
    data: struct {
        object: std.json.Value,
    },
};

/// Generic parsed Stripe webhook event envelope.
///
/// All slices and `data_object` remain valid until `deinit()` is called.
pub const EventEnvelope = struct {
    id: []const u8,
    event_type: []const u8,
    livemode: bool,
    created: ?i64,
    api_version: ?[]const u8,
    data_object: std.json.Value,
    parsed: std.json.Parsed(RawEventEnvelope),

    pub fn deinit(self: EventEnvelope) void {
        self.parsed.deinit();
    }
};

/// Parses and validates a generic Stripe webhook event JSON envelope.
///
/// The caller owns the returned `EventEnvelope` and must call `deinit()`.
pub fn parseEventEnvelope(allocator: std.mem.Allocator, raw_json: []const u8) !EventEnvelope {
    const parsed = try std.json.parseFromSlice(
        RawEventEnvelope,
        allocator,
        raw_json,
        .{ .ignore_unknown_fields = true },
    );
    errdefer parsed.deinit();

    const value = parsed.value;
    if (!std.mem.startsWith(u8, value.id, "evt_") or value.id.len <= 4) {
        return error.InvalidEventEnvelope;
    }
    if (value.type.len == 0) return error.InvalidEventEnvelope;
    if (value.data.object != .object) return error.InvalidEventEnvelope;

    return .{
        .id = value.id,
        .event_type = value.type,
        .livemode = value.livemode,
        .created = value.created,
        .api_version = value.api_version,
        .data_object = value.data.object,
        .parsed = parsed,
    };
}

pub const CheckoutEventKind = enum {
    completed,
    async_payment_succeeded,
    async_payment_failed,
    expired,

    pub fn fromEventType(event_type: []const u8) ?CheckoutEventKind {
        if (std.mem.eql(u8, event_type, "checkout.session.completed")) return .completed;
        if (std.mem.eql(u8, event_type, "checkout.session.async_payment_succeeded")) return .async_payment_succeeded;
        if (std.mem.eql(u8, event_type, "checkout.session.async_payment_failed")) return .async_payment_failed;
        if (std.mem.eql(u8, event_type, "checkout.session.expired")) return .expired;
        return null;
    }

    pub fn apiValue(self: CheckoutEventKind) []const u8 {
        return switch (self) {
            .completed => "checkout.session.completed",
            .async_payment_succeeded => "checkout.session.async_payment_succeeded",
            .async_payment_failed => "checkout.session.async_payment_failed",
            .expired => "checkout.session.expired",
        };
    }

    pub fn isPaymentSuccess(self: CheckoutEventKind) bool {
        return self == .completed or self == .async_payment_succeeded;
    }
};

pub const ParseEventOptions = struct {
    /// When set, rejects events whose `livemode` does not match `expected_mode` with `error.ModeMismatch`.
    expected_mode: ?common.Mode = null,
    /// When non-empty, requires every entry to match a string field in `data.object.metadata`.
    /// Evaluated before strict Checkout Session field validation so unrelated or minimal
    /// events from other integrations cleanly return `null` instead of an error.
    filter_metadata: []const checkout.MetadataEntry = &.{},
};

pub const CheckoutEvent = struct {
    event_id: []const u8,
    kind: CheckoutEventKind,
    livemode: bool,
    created: ?i64 = null,
    session_id: []const u8,
    mode: []const u8,
    status: ?[]const u8 = null,
    payment_status: ?[]const u8 = null,
    payment_intent: ?[]const u8 = null,
    client_reference_id: ?[]const u8 = null,
    customer: ?[]const u8 = null,
    customer_email: ?[]const u8 = null,
    currency: ?[]const u8 = null,
    amount_total: ?i64 = null,
    metadata: []const checkout.MetadataEntry = &.{},

    pub fn getMetadata(self: CheckoutEvent, key: []const u8) ?[]const u8 {
        for (self.metadata) |entry| {
            if (std.mem.eql(u8, entry.key, key)) return entry.value;
        }
        return null;
    }

    pub fn isPaid(self: CheckoutEvent) bool {
        const value = self.payment_status orelse return false;
        return std.mem.eql(u8, value, "paid");
    }

    pub fn deinit(self: CheckoutEvent, allocator: std.mem.Allocator) void {
        allocator.free(self.event_id);
        allocator.free(self.session_id);
        allocator.free(self.mode);
        if (self.status) |value| allocator.free(value);
        if (self.payment_status) |value| allocator.free(value);
        if (self.payment_intent) |value| allocator.free(value);
        if (self.client_reference_id) |value| allocator.free(value);
        if (self.customer) |value| allocator.free(value);
        if (self.customer_email) |value| allocator.free(value);
        if (self.currency) |value| allocator.free(value);
        for (self.metadata) |entry| {
            allocator.free(entry.key);
            allocator.free(entry.value);
        }
        allocator.free(self.metadata);
    }
};

/// Parses a Stripe Checkout Session webhook event from `raw_json`.
///
/// Returns `null` for valid non-checkout Stripe events (such as `payment_intent.succeeded`).
/// Returns `error.ModeMismatch` if `options.expected_mode` does not match `livemode`.
/// The caller owns the returned `CheckoutEvent` and should call `deinit(allocator)`.
pub fn parseCheckoutEvent(
    allocator: std.mem.Allocator,
    raw_json: []const u8,
    options: ParseEventOptions,
) !?CheckoutEvent {
    const envelope = try parseEventEnvelope(allocator, raw_json);
    defer envelope.deinit();

    if (options.expected_mode) |expected| {
        if (envelope.livemode != expected.isLive()) return error.ModeMismatch;
    }

    const kind = CheckoutEventKind.fromEventType(envelope.event_type) orelse return null;
    const obj = envelope.data_object.object;

    if (options.filter_metadata.len > 0 and !matchesMetadataFilter(obj, options.filter_metadata)) {
        return null;
    }

    const object_type = try requireStringField(obj, "object");
    if (!std.mem.eql(u8, object_type, "checkout.session")) return error.InvalidCheckoutEvent;

    const session_id = try requireStringField(obj, "id");
    const expected_prefix = if (envelope.livemode) common.Mode.live_mode.sessionIdPrefix() else common.Mode.test_mode.sessionIdPrefix();
    if (!std.mem.startsWith(u8, session_id, expected_prefix) or session_id.len <= expected_prefix.len) {
        return error.InvalidCheckoutEvent;
    }

    const object_livemode_val = obj.get("livemode") orelse return error.InvalidCheckoutEvent;
    if (object_livemode_val != .bool or object_livemode_val.bool != envelope.livemode) {
        return error.InvalidCheckoutEvent;
    }

    const mode = try requireStringField(obj, "mode");
    if (!isValidCheckoutModeString(mode)) return error.InvalidCheckoutEvent;

    const status = try optionalStringField(obj, "status");
    const payment_status = try optionalStringField(obj, "payment_status");
    const payment_intent = try optionalStringField(obj, "payment_intent");
    const client_reference_id = try optionalStringField(obj, "client_reference_id");
    const customer = try optionalStringField(obj, "customer");
    const customer_email = try optionalStringField(obj, "customer_email");
    const currency = try optionalStringField(obj, "currency");
    const amount_total = try optionalIntField(obj, "amount_total");

    var raw_metadata_map: ?std.json.ObjectMap = null;
    if (obj.get("metadata")) |meta_val| {
        switch (meta_val) {
            .null => {},
            .object => |map| {
                var iter = map.iterator();
                while (iter.next()) |entry| {
                    if (entry.value_ptr.* != .string) return error.InvalidCheckoutEvent;
                }
                raw_metadata_map = map;
            },
            else => return error.InvalidCheckoutEvent,
        }
    }

    const owned_event_id = try allocator.dupe(u8, envelope.id);
    errdefer allocator.free(owned_event_id);
    const owned_session_id = try allocator.dupe(u8, session_id);
    errdefer allocator.free(owned_session_id);
    const owned_mode = try allocator.dupe(u8, mode);
    errdefer allocator.free(owned_mode);
    const owned_status = if (status) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_status) |s| allocator.free(s);
    const owned_payment_status = if (payment_status) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_payment_status) |s| allocator.free(s);
    const owned_payment_intent = if (payment_intent) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_payment_intent) |s| allocator.free(s);
    const owned_ref = if (client_reference_id) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_ref) |s| allocator.free(s);
    const owned_customer = if (customer) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_customer) |s| allocator.free(s);
    const owned_email = if (customer_email) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_email) |s| allocator.free(s);
    const owned_currency = if (currency) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_currency) |s| allocator.free(s);

    var metadata_list: std.ArrayList(checkout.MetadataEntry) = .empty;
    errdefer {
        for (metadata_list.items) |entry| {
            allocator.free(entry.key);
            allocator.free(entry.value);
        }
        metadata_list.deinit(allocator);
    }
    if (raw_metadata_map) |map| {
        try metadata_list.ensureTotalCapacity(allocator, map.count());
        var iter = map.iterator();
        while (iter.next()) |entry| {
            const k = try allocator.dupe(u8, entry.key_ptr.*);
            errdefer allocator.free(k);
            const v = try allocator.dupe(u8, entry.value_ptr.*.string);
            errdefer allocator.free(v);
            metadata_list.appendAssumeCapacity(.{ .key = k, .value = v });
        }
    }
    const owned_metadata = try metadata_list.toOwnedSlice(allocator);

    return .{
        .event_id = owned_event_id,
        .kind = kind,
        .livemode = envelope.livemode,
        .created = envelope.created,
        .session_id = owned_session_id,
        .mode = owned_mode,
        .status = owned_status,
        .payment_status = owned_payment_status,
        .payment_intent = owned_payment_intent,
        .client_reference_id = owned_ref,
        .customer = owned_customer,
        .customer_email = owned_email,
        .currency = owned_currency,
        .amount_total = amount_total,
        .metadata = owned_metadata,
    };
}

fn matchesMetadataFilter(obj: std.json.ObjectMap, filters: []const checkout.MetadataEntry) bool {
    const meta_val = obj.get("metadata") orelse return false;
    if (meta_val != .object) return false;
    const meta_map = meta_val.object;
    for (filters) |required| {
        const actual = meta_map.get(required.key) orelse return false;
        if (actual != .string) return false;
        if (!std.mem.eql(u8, actual.string, required.value)) return false;
    }
    return true;
}

fn requireStringField(obj: std.json.ObjectMap, key: []const u8) ![]const u8 {
    const val = obj.get(key) orelse return error.InvalidCheckoutEvent;
    if (val != .string or val.string.len == 0) return error.InvalidCheckoutEvent;
    return val.string;
}

fn optionalStringField(obj: std.json.ObjectMap, key: []const u8) !?[]const u8 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .null => null,
        .string => |s| s,
        else => error.InvalidCheckoutEvent,
    };
}

fn optionalIntField(obj: std.json.ObjectMap, key: []const u8) !?i64 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .null => null,
        .integer => |n| n,
        else => error.InvalidCheckoutEvent,
    };
}

fn isValidCheckoutModeString(mode: []const u8) bool {
    return std.mem.eql(u8, mode, "payment") or
        std.mem.eql(u8, mode, "subscription") or
        std.mem.eql(u8, mode, "setup");
}
