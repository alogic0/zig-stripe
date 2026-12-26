//! General-purpose Stripe Checkout Session client and Webhook verification library.

const std = @import("std");

pub const default_sessions_url = "https://api.stripe.com/v1/checkout/sessions";
pub const default_api_version = "2026-11-18.endive";
pub const default_tolerance_seconds: i64 = 300;
pub const default_timeout_ms: u64 = 15_000;
pub const default_max_response_bytes: usize = 64 * 1024;
pub const default_checkout_url_prefix = "https://checkout.stripe.com/";
pub const max_signature_header_bytes: usize = 4096;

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

pub const ClientConfig = struct {
    secret_key: []const u8,
    mode: Mode = .test_mode,
    sessions_url: []const u8 = default_sessions_url,
    api_version: ?[]const u8 = default_api_version,
    timeout_ms: u64 = default_timeout_ms,
    max_response_bytes: usize = default_max_response_bytes,
    expected_checkout_url_prefix: ?[]const u8 = default_checkout_url_prefix,

    pub fn validate(self: ClientConfig) !void {
        if (!isValidSecretKey(self.secret_key, self.mode)) return error.InvalidSecretKey;
        if (self.timeout_ms == 0 or self.timeout_ms > std.math.maxInt(i64)) return error.InvalidTimeout;
        if (self.max_response_bytes == 0) return error.InvalidConfig;
        if (self.api_version) |version| {
            if (version.len == 0 or !isSafeHeaderValue(version)) return error.InvalidApiVersion;
        }
        const uri = std.Uri.parse(self.sessions_url) catch return error.InvalidEndpoint;
        if (uri.host == null) return error.InvalidEndpoint;
        if (!std.mem.eql(u8, uri.scheme, "https") and !std.mem.eql(u8, uri.scheme, "http")) {
            return error.InvalidEndpoint;
        }
    }
};

pub const CheckoutMode = enum {
    payment,
    subscription,
    setup,

    pub fn apiValue(self: CheckoutMode) []const u8 {
        return switch (self) {
            .payment => "payment",
            .subscription => "subscription",
            .setup => "setup",
        };
    }
};

pub const MetadataEntry = struct {
    key: []const u8,
    value: []const u8,
};

pub const Recurring = struct {
    interval: []const u8,
    interval_count: ?u32 = null,
};

pub const PriceData = struct {
    currency: []const u8,
    unit_amount: i64,
    product_name: []const u8,
    product_description: ?[]const u8 = null,
    recurring: ?Recurring = null,
};

pub const LineItem = struct {
    quantity: u64 = 1,
    /// Existing Stripe Price ID (e.g. `price_...`). Mutually exclusive with `price_data`.
    price: ?[]const u8 = null,
    /// Inline price definition. Mutually exclusive with `price`.
    price_data: ?PriceData = null,
};

pub const CheckoutSessionRequest = struct {
    mode: CheckoutMode = .payment,
    success_url: []const u8,
    cancel_url: []const u8,
    line_items: []const LineItem = &.{},
    payment_method_types: []const []const u8 = &.{},
    client_reference_id: ?[]const u8 = null,
    customer: ?[]const u8 = null,
    customer_email: ?[]const u8 = null,
    idempotency_key: ?[]const u8 = null,
    metadata: []const MetadataEntry = &.{},
    /// When set, `createCheckoutSession` verifies that the returned `amount_total` matches.
    expected_amount_total: ?i64 = null,
    /// When set, `createCheckoutSession` verifies that the returned `currency` matches (case-insensitive).
    expected_currency: ?[]const u8 = null,
};

pub const CheckoutSession = struct {
    id: []const u8,
    url: []const u8,
    livemode: bool,
    mode: []const u8,
    status: ?[]const u8 = null,
    payment_status: ?[]const u8 = null,
    client_reference_id: ?[]const u8 = null,
    amount_total: ?i64 = null,
    currency: ?[]const u8 = null,

    pub fn deinit(self: CheckoutSession, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.url);
        allocator.free(self.mode);
        if (self.status) |value| allocator.free(value);
        if (self.payment_status) |value| allocator.free(value);
        if (self.client_reference_id) |value| allocator.free(value);
        if (self.currency) |value| allocator.free(value);
    }
};

/// Encodes a `CheckoutSessionRequest` as an `application/x-www-form-urlencoded` body.
///
/// The caller owns the returned slice and must free it with `allocator`.
pub fn encodeCheckoutSessionForm(
    allocator: std.mem.Allocator,
    request: CheckoutSessionRequest,
) ![]u8 {
    if (request.success_url.len == 0 or !isSafeHeaderValue(request.success_url)) return error.InvalidUrl;
    if (request.cancel_url.len == 0 or !isSafeHeaderValue(request.cancel_url)) return error.InvalidUrl;
    if (request.mode != .setup and request.line_items.len == 0) return error.EmptyLineItems;
    if (request.idempotency_key) |key| {
        if (key.len == 0 or !isSafeHeaderValue(key)) return error.InvalidIdempotencyKey;
    }

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    try appendFormField(&buf, allocator, "mode", request.mode.apiValue());
    try appendFormField(&buf, allocator, "success_url", request.success_url);
    try appendFormField(&buf, allocator, "cancel_url", request.cancel_url);

    for (request.payment_method_types, 0..) |method_type, idx| {
        if (method_type.len == 0) return error.InvalidPaymentMethodType;
        var key_buf: [64]u8 = undefined;
        const key = std.fmt.bufPrint(&key_buf, "payment_method_types[{d}]", .{idx}) catch unreachable;
        try appendFormField(&buf, allocator, key, method_type);
    }

    if (request.client_reference_id) |ref| {
        try appendFormField(&buf, allocator, "client_reference_id", ref);
    }
    if (request.customer) |customer| {
        try appendFormField(&buf, allocator, "customer", customer);
    }
    if (request.customer_email) |email| {
        try appendFormField(&buf, allocator, "customer_email", email);
    }

    for (request.metadata) |entry| {
        if (entry.key.len == 0 or !isSafeHeaderValue(entry.key)) return error.InvalidMetadata;
        try appendSeparator(&buf, allocator);
        try buf.appendSlice(allocator, "metadata[");
        try appendPercentEncoded(&buf, allocator, entry.key);
        try buf.appendSlice(allocator, "]=");
        try appendPercentEncoded(&buf, allocator, entry.value);
    }

    for (request.line_items, 0..) |item, idx| {
        if (item.quantity == 0) return error.InvalidLineItem;
        if ((item.price == null) == (item.price_data == null)) return error.InvalidLineItem;

        var key_buf: [96]u8 = undefined;
        var num_buf: [32]u8 = undefined;

        const qty_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][quantity]", .{idx}) catch unreachable;
        const qty_val = std.fmt.bufPrint(&num_buf, "{d}", .{item.quantity}) catch unreachable;
        try appendFormField(&buf, allocator, qty_key, qty_val);

        if (item.price) |price_id| {
            if (price_id.len == 0) return error.InvalidLineItem;
            const price_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price]", .{idx}) catch unreachable;
            try appendFormField(&buf, allocator, price_key, price_id);
        } else if (item.price_data) |pd| {
            if (!isValidCurrencyCode(pd.currency)) return error.InvalidLineItem;
            if (pd.unit_amount < 0) return error.InvalidLineItem;
            if (pd.product_name.len == 0) return error.InvalidLineItem;

            const currency_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][currency]", .{idx}) catch unreachable;
            var lower_currency: [3]u8 = undefined;
            for (pd.currency, 0..) |ch, i| lower_currency[i] = std.ascii.toLower(ch);
            try appendFormField(&buf, allocator, currency_key, &lower_currency);

            const amount_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][unit_amount]", .{idx}) catch unreachable;
            const amount_val = std.fmt.bufPrint(&num_buf, "{d}", .{pd.unit_amount}) catch unreachable;
            try appendFormField(&buf, allocator, amount_key, amount_val);

            const name_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][product_data][name]", .{idx}) catch unreachable;
            try appendFormField(&buf, allocator, name_key, pd.product_name);

            if (pd.product_description) |desc| {
                const desc_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][product_data][description]", .{idx}) catch unreachable;
                try appendFormField(&buf, allocator, desc_key, desc);
            }

            if (pd.recurring) |rec| {
                if (rec.interval.len == 0) return error.InvalidLineItem;
                const interval_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][recurring][interval]", .{idx}) catch unreachable;
                try appendFormField(&buf, allocator, interval_key, rec.interval);

                if (rec.interval_count) |count| {
                    if (count == 0) return error.InvalidLineItem;
                    const count_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][recurring][interval_count]", .{idx}) catch unreachable;
                    const count_val = std.fmt.bufPrint(&num_buf, "{d}", .{count}) catch unreachable;
                    try appendFormField(&buf, allocator, count_key, count_val);
                }
            }
        }
    }

    return buf.toOwnedSlice(allocator);
}

/// Creates a Stripe Checkout Session with a bounded `std.Io.Select` timeout and
/// validates the returned session against `client_config` and `request`.
///
/// The caller owns the returned `CheckoutSession` and should call `deinit(allocator)`.
pub fn createCheckoutSession(
    allocator: std.mem.Allocator,
    io: std.Io,
    client_config: ClientConfig,
    request: CheckoutSessionRequest,
) !CheckoutSession {
    try client_config.validate();
    const uri = try std.Uri.parse(client_config.sessions_url);
    const body = try encodeCheckoutSessionForm(allocator, request);
    defer allocator.free(body);
    const auth_header = try std.fmt.allocPrint(allocator, "Bearer {s}", .{client_config.secret_key});
    defer allocator.free(auth_header);

    const Result = union(enum) {
        session: anyerror!CheckoutSession,
        timeout: void,
    };
    var results: [2]Result = undefined;
    var select = std.Io.Select(Result).init(io, &results);
    defer while (select.cancel()) |pending| switch (pending) {
        .session => |maybe_session| if (maybe_session) |session| session.deinit(allocator) else |_| {},
        .timeout => {},
    };

    try select.concurrent(.session, postCheckoutSession, .{
        allocator,
        io,
        client_config,
        request,
        uri,
        auth_header,
        body,
    });
    try select.concurrent(.timeout, sleepTimeout, .{ io, client_config.timeout_ms });

    return switch (try select.await()) {
        .session => |result| result,
        .timeout => error.StripeTimeout,
    };
}

fn sleepTimeout(io: std.Io, timeout_ms: u64) void {
    std.Io.sleep(io, .fromMilliseconds(@intCast(timeout_ms)), .awake) catch {};
}

fn postCheckoutSession(
    allocator: std.mem.Allocator,
    io: std.Io,
    client_config: ClientConfig,
    request: CheckoutSessionRequest,
    uri: std.Uri,
    auth_header: []const u8,
    body: []u8,
) !CheckoutSession {
    var headers_buf: [3]std.http.Header = undefined;
    var header_count: usize = 0;
    headers_buf[header_count] = .{ .name = "Authorization", .value = auth_header };
    header_count += 1;
    if (request.idempotency_key) |key| {
        headers_buf[header_count] = .{ .name = "Idempotency-Key", .value = key };
        header_count += 1;
    }
    if (client_config.api_version) |version| {
        headers_buf[header_count] = .{ .name = "Stripe-Version", .value = version };
        header_count += 1;
    }

    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();
    var req = try client.request(.POST, uri, .{
        .redirect_behavior = .not_allowed,
        .keep_alive = false,
        .extra_headers = headers_buf[0..header_count],
        .headers = .{
            .content_type = .{ .override = "application/x-www-form-urlencoded" },
            .accept_encoding = .omit,
        },
    });
    defer req.deinit();
    try req.sendBodyComplete(body);

    var res = try req.receiveHead(&.{});
    if (res.head.status != .ok or res.head.content_encoding != .identity) {
        return error.StripeSessionUnavailable;
    }

    var read_buf: [4096]u8 = undefined;
    const response_bytes = try res.reader(&read_buf).allocRemaining(
        allocator,
        .limited(client_config.max_response_bytes),
    );
    defer allocator.free(response_bytes);

    return parseAndValidateCheckoutSession(allocator, response_bytes, client_config, request);
}

const RawCheckoutSession = struct {
    id: []const u8,
    url: ?[]const u8 = null,
    livemode: bool,
    mode: []const u8,
    status: ?[]const u8 = null,
    payment_status: ?[]const u8 = null,
    client_reference_id: ?[]const u8 = null,
    amount_total: ?i64 = null,
    currency: ?[]const u8 = null,
};

fn parseAndValidateCheckoutSession(
    allocator: std.mem.Allocator,
    raw_json: []const u8,
    client_config: ClientConfig,
    request: CheckoutSessionRequest,
) !CheckoutSession {
    const parsed = try std.json.parseFromSlice(
        RawCheckoutSession,
        allocator,
        raw_json,
        .{ .ignore_unknown_fields = true },
    );
    defer parsed.deinit();
    const raw = parsed.value;

    const id_prefix = client_config.mode.sessionIdPrefix();
    const url = raw.url orelse return error.StripeSessionMismatch;
    if (raw.livemode != client_config.mode.isLive()) return error.StripeSessionMismatch;
    if (!std.mem.startsWith(u8, raw.id, id_prefix) or raw.id.len <= id_prefix.len) {
        return error.StripeSessionMismatch;
    }
    if (!std.mem.eql(u8, raw.mode, request.mode.apiValue())) return error.StripeSessionMismatch;
    if (url.len == 0) return error.StripeSessionMismatch;
    if (client_config.expected_checkout_url_prefix) |prefix| {
        if (!std.mem.startsWith(u8, url, prefix) or url.len <= prefix.len) {
            return error.StripeSessionMismatch;
        }
    }
    if (request.client_reference_id) |expected_ref| {
        const actual_ref = raw.client_reference_id orelse return error.StripeSessionMismatch;
        if (!std.mem.eql(u8, actual_ref, expected_ref)) return error.StripeSessionMismatch;
    }
    if (request.expected_amount_total) |expected_amount| {
        const actual_amount = raw.amount_total orelse return error.StripeSessionMismatch;
        if (actual_amount != expected_amount) return error.StripeSessionMismatch;
    }
    if (request.expected_currency) |expected_currency| {
        const actual_currency = raw.currency orelse return error.StripeSessionMismatch;
        if (!std.ascii.eqlIgnoreCase(actual_currency, expected_currency)) {
            return error.StripeSessionMismatch;
        }
    }

    const id = try allocator.dupe(u8, raw.id);
    errdefer allocator.free(id);
    const owned_url = try allocator.dupe(u8, url);
    errdefer allocator.free(owned_url);
    const mode = try allocator.dupe(u8, raw.mode);
    errdefer allocator.free(mode);
    const status = if (raw.status) |s| try allocator.dupe(u8, s) else null;
    errdefer if (status) |s| allocator.free(s);
    const payment_status = if (raw.payment_status) |s| try allocator.dupe(u8, s) else null;
    errdefer if (payment_status) |s| allocator.free(s);
    const client_reference_id = if (raw.client_reference_id) |s| try allocator.dupe(u8, s) else null;
    errdefer if (client_reference_id) |s| allocator.free(s);
    const currency = if (raw.currency) |s| try allocator.dupe(u8, s) else null;
    errdefer if (currency) |s| allocator.free(s);

    return .{
        .id = id,
        .url = owned_url,
        .livemode = raw.livemode,
        .mode = mode,
        .status = status,
        .payment_status = payment_status,
        .client_reference_id = client_reference_id,
        .amount_total = raw.amount_total,
        .currency = currency,
    };
}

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
    expected_mode: ?Mode = null,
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
    client_reference_id: ?[]const u8 = null,
    customer: ?[]const u8 = null,
    customer_email: ?[]const u8 = null,
    currency: ?[]const u8 = null,
    amount_total: ?i64 = null,
    metadata: []const MetadataEntry = &.{},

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

    const object_type = try requireStringField(obj, "object");
    if (!std.mem.eql(u8, object_type, "checkout.session")) return error.InvalidCheckoutEvent;

    const session_id = try requireStringField(obj, "id");
    const expected_prefix = if (envelope.livemode) Mode.live_mode.sessionIdPrefix() else Mode.test_mode.sessionIdPrefix();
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
    const owned_ref = if (client_reference_id) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_ref) |s| allocator.free(s);
    const owned_customer = if (customer) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_customer) |s| allocator.free(s);
    const owned_email = if (customer_email) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_email) |s| allocator.free(s);
    const owned_currency = if (currency) |s| try allocator.dupe(u8, s) else null;
    errdefer if (owned_currency) |s| allocator.free(s);

    var metadata_list: std.ArrayList(MetadataEntry) = .empty;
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
        .client_reference_id = owned_ref,
        .customer = owned_customer,
        .customer_email = owned_email,
        .currency = owned_currency,
        .amount_total = amount_total,
        .metadata = owned_metadata,
    };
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

fn isValidCurrencyCode(currency: []const u8) bool {
    if (currency.len != 3) return false;
    for (currency) |ch| {
        if (!std.ascii.isAlphabetic(ch)) return false;
    }
    return true;
}

fn isSafeHeaderValue(value: []const u8) bool {
    for (value) |byte| {
        if (byte == '\r' or byte == '\n' or byte == 0) return false;
    }
    return true;
}

fn isSafeToken(value: []const u8) bool {
    for (value) |byte| {
        if (byte <= 0x20 or byte >= 0x7f) return false;
    }
    return true;
}

fn appendSeparator(buf: *std.ArrayList(u8), allocator: std.mem.Allocator) !void {
    if (buf.items.len > 0) try buf.append(allocator, '&');
}

fn appendFormField(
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

fn appendPercentEncoded(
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

// ============================================================================
// Unit Tests
// ============================================================================

fn testSignHeader(
    allocator: std.mem.Allocator,
    payload: []const u8,
    timestamp: i64,
    secret: []const u8,
) ![]u8 {
    const digest = computeSignatureDigest(payload, timestamp, secret);
    const hex = std.fmt.bytesToHex(digest, .lower);
    return std.fmt.allocPrint(allocator, "t={d},v1={s}", .{ timestamp, hex });
}

fn testFormField(form: []const u8, name: []const u8) ?[]const u8 {
    var pairs = std.mem.splitScalar(u8, form, '&');
    while (pairs.next()) |pair| {
        const sep = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..sep], name)) return pair[sep + 1 ..];
    }
    return null;
}

test "verifySignature accepts valid signatures and rotated v1 secrets" {
    const payload = "{\"test\":true}";
    const known_digest = computeSignatureDigest(payload, 1800000000, "whsec_fixture");
    try std.testing.expectEqualStrings(
        "fa13123f96dd1e71353c52336998bb146ac04104527f6c0ea62373c9b5b3e4a4",
        &std.fmt.bytesToHex(known_digest, .lower),
    );

    const header =
        "t=1800000000," ++
        "v0=deadbeef," ++
        "v1=0000000000000000000000000000000000000000000000000000000000000000," ++
        "v1=fa13123f96dd1e71353c52336998bb146ac04104527f6c0ea62373c9b5b3e4a4";

    try std.testing.expect(verifySignature(payload, header, "whsec_fixture", 1800000000, default_tolerance_seconds));
    // Exact replay window boundaries pass.
    try std.testing.expect(verifySignature(payload, header, "whsec_fixture", 1800000300, default_tolerance_seconds));
    try std.testing.expect(verifySignature(payload, header, "whsec_fixture", 1799999700, default_tolerance_seconds));
    // Uppercase hex also decodes cleanly.
    const upper_header = "t=1800000000, v1=FA13123F96DD1E71353C52336998BB146AC04104527F6C0EA62373C9B5B3E4A4";
    try std.testing.expect(verifySignature(payload, upper_header, "whsec_fixture", 1800000000, 0));
}

test "verifySignature rejects expired, future, tampered, bad hex, oversized, and duplicate t headers" {
    const payload = "{\"test\":true}";
    const valid_sig = "fa13123f96dd1e71353c52336998bb146ac04104527f6c0ea62373c9b5b3e4a4";
    const header = "t=1800000000,v1=" ++ valid_sig;

    // Tampered payload
    try std.testing.expect(!verifySignature(payload ++ " ", header, "whsec_fixture", 1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature("{\"test\":false}", header, "whsec_fixture", 1800000000, default_tolerance_seconds));

    // Wrong or empty secret
    try std.testing.expect(!verifySignature(payload, header, "whsec_other", 1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, header, "", 1800000000, default_tolerance_seconds));

    // Expired (too old) and future timestamps beyond replay window
    try std.testing.expect(!verifySignature(payload, header, "whsec_fixture", 1800000301, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, header, "whsec_fixture", 1799999699, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, header, "whsec_fixture", 1800000001, 0));
    try std.testing.expect(!verifySignature(payload, header, "whsec_fixture", 1800000000, -1));

    // Extreme i64 values must not overflow
    try std.testing.expect(!verifySignature(payload, header, "whsec_fixture", std.math.maxInt(i64), default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, header, "whsec_fixture", std.math.minInt(i64), default_tolerance_seconds));
    try std.testing.expect(verifySignature(payload, header, "whsec_fixture", 1800000000, std.math.maxInt(i64)));

    // Duplicate t=
    try std.testing.expect(!verifySignature(payload, header ++ ",t=1800000000", "whsec_fixture", 1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, "t=1799999999," ++ header, "whsec_fixture", 1800000000, default_tolerance_seconds));

    // Missing or malformed t=
    try std.testing.expect(!verifySignature(payload, "v1=" ++ valid_sig, "whsec_fixture", 1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, "t=,v1=" ++ valid_sig, "whsec_fixture", 1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, "t=abc,v1=" ++ valid_sig, "whsec_fixture", 1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, "t=+1800000000,v1=" ++ valid_sig, "whsec_fixture", 1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, "t=-1800000000,v1=" ++ valid_sig, "whsec_fixture", -1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, "", "whsec_fixture", 1800000000, default_tolerance_seconds));

    // Bad hex and wrong-length v1=
    try std.testing.expect(!verifySignature(payload, "t=1800000000,v1=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "whsec_fixture", 1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, "t=1800000000,v1=" ++ valid_sig[0..62], "whsec_fixture", 1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, "t=1800000000,v1=" ++ valid_sig ++ "00", "whsec_fixture", 1800000000, default_tolerance_seconds));
    try std.testing.expect(!verifySignature(payload, "t=1800000000", "whsec_fixture", 1800000000, default_tolerance_seconds));

    // Bad hex entry followed by valid rotated entry still succeeds
    const mixed = "t=1800000000,v1=not-hex,v1=" ++ valid_sig;
    try std.testing.expect(verifySignature(payload, mixed, "whsec_fixture", 1800000000, default_tolerance_seconds));

    // Oversized header (> 4096 bytes) rejected even with valid signature inside
    const oversized_len = max_signature_header_bytes + 1;
    const oversized = try std.testing.allocator.alloc(u8, oversized_len);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, ' ');
    @memcpy(oversized[0..header.len], header);
    try std.testing.expect(!verifySignature(payload, oversized, "whsec_fixture", 1800000000, default_tolerance_seconds));

    // Exactly max_signature_header_bytes passes
    try std.testing.expect(verifySignature(payload, oversized[0..max_signature_header_bytes], "whsec_fixture", 1800000000, default_tolerance_seconds));
}

test "secret key and client config validation enforce mode prefixes" {
    try std.testing.expect(isValidSecretKey("sk_test_12345", .test_mode));
    try std.testing.expect(isValidSecretKey("rk_test_12345", .test_mode));
    try std.testing.expect(!isValidSecretKey("sk_live_12345", .test_mode));
    try std.testing.expect(!isValidSecretKey("sk_test_", .test_mode));
    try std.testing.expect(!isValidSecretKey("sk_test_bad\r\n", .test_mode));

    try std.testing.expect(isValidSecretKey("sk_live_12345", .live_mode));
    try std.testing.expect(isValidSecretKey("rk_live_12345", .live_mode));
    try std.testing.expect(!isValidSecretKey("sk_test_12345", .live_mode));

    try std.testing.expect(isValidWebhookSecret("whsec_abc123"));
    try std.testing.expect(!isValidWebhookSecret("whsec_"));
    try std.testing.expect(!isValidWebhookSecret("secret_abc"));

    const good_cfg: ClientConfig = .{ .secret_key = "sk_test_fixture", .mode = .test_mode };
    try good_cfg.validate();

    const wrong_mode: ClientConfig = .{ .secret_key = "sk_live_fixture", .mode = .test_mode };
    try std.testing.expectError(error.InvalidSecretKey, wrong_mode.validate());

    const zero_timeout: ClientConfig = .{ .secret_key = "sk_test_fixture", .timeout_ms = 0 };
    try std.testing.expectError(error.InvalidTimeout, zero_timeout.validate());

    const bad_version: ClientConfig = .{ .secret_key = "sk_test_fixture", .api_version = "2026\r\nX-Inject: 1" };
    try std.testing.expectError(error.InvalidApiVersion, bad_version.validate());

    const bad_endpoint: ClientConfig = .{ .secret_key = "sk_test_fixture", .sessions_url = "ftp://api.stripe.com/v1/checkout/sessions" };
    try std.testing.expectError(error.InvalidEndpoint, bad_endpoint.validate());
}

test "encodeCheckoutSessionForm encodes line items, recurring prices, metadata, and special chars" {
    const body = try encodeCheckoutSessionForm(std.testing.allocator, .{
        .mode = .subscription,
        .success_url = "https://app.example.test/return?order=a&ok=1",
        .cancel_url = "https://app.example.test/cancel",
        .payment_method_types = &.{ "card", "us_bank_account" },
        .client_reference_id = "ord/123+45",
        .customer_email = "buyer+tag@example.test",
        .metadata = &.{
            .{ .key = "tenant_id", .value = "acct 42 & co" },
            .{ .key = "a[b]", .value = "100%=ok" },
        },
        .line_items = &.{
            .{
                .quantity = 2,
                .price_data = .{
                    .currency = "USD",
                    .unit_amount = 1500,
                    .product_name = "Pro Seat & Support",
                    .product_description = "Monthly access",
                    .recurring = .{ .interval = "month", .interval_count = 1 },
                },
            },
            .{
                .quantity = 1,
                .price = "price_addon_123",
            },
        },
    });
    defer std.testing.allocator.free(body);

    try std.testing.expectEqualStrings("subscription", testFormField(body, "mode").?);
    try std.testing.expectEqualStrings(
        "https%3A%2F%2Fapp.example.test%2Freturn%3Forder%3Da%26ok%3D1",
        testFormField(body, "success_url").?,
    );
    try std.testing.expectEqualStrings("card", testFormField(body, "payment_method_types[0]").?);
    try std.testing.expectEqualStrings("us_bank_account", testFormField(body, "payment_method_types[1]").?);
    try std.testing.expectEqualStrings("ord%2F123%2B45", testFormField(body, "client_reference_id").?);
    try std.testing.expectEqualStrings("buyer%2Btag%40example.test", testFormField(body, "customer_email").?);
    try std.testing.expectEqualStrings("acct%2042%20%26%20co", testFormField(body, "metadata[tenant_id]").?);
    try std.testing.expectEqualStrings("100%25%3Dok", testFormField(body, "metadata[a%5Bb%5D]").?);
    try std.testing.expectEqualStrings("2", testFormField(body, "line_items[0][quantity]").?);
    try std.testing.expectEqualStrings("usd", testFormField(body, "line_items[0][price_data][currency]").?);
    try std.testing.expectEqualStrings("1500", testFormField(body, "line_items[0][price_data][unit_amount]").?);
    try std.testing.expectEqualStrings("Pro%20Seat%20%26%20Support", testFormField(body, "line_items[0][price_data][product_data][name]").?);
    try std.testing.expectEqualStrings("Monthly%20access", testFormField(body, "line_items[0][price_data][product_data][description]").?);
    try std.testing.expectEqualStrings("month", testFormField(body, "line_items[0][price_data][recurring][interval]").?);
    try std.testing.expectEqualStrings("1", testFormField(body, "line_items[0][price_data][recurring][interval_count]").?);
    try std.testing.expectEqualStrings("1", testFormField(body, "line_items[1][quantity]").?);
    try std.testing.expectEqualStrings("price_addon_123", testFormField(body, "line_items[1][price]").?);
}

test "encodeCheckoutSessionForm rejects invalid requests and allows setup without line items" {
    // Setup mode without line items is valid.
    const setup_body = try encodeCheckoutSessionForm(std.testing.allocator, .{
        .mode = .setup,
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
    });
    defer std.testing.allocator.free(setup_body);
    try std.testing.expectEqualStrings("setup", testFormField(setup_body, "mode").?);

    // Payment mode without line items fails.
    try std.testing.expectError(error.EmptyLineItems, encodeCheckoutSessionForm(std.testing.allocator, .{
        .mode = .payment,
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
    }));

    // Line item with both price and price_data fails.
    try std.testing.expectError(error.InvalidLineItem, encodeCheckoutSessionForm(std.testing.allocator, .{
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
        .line_items = &.{.{
            .quantity = 1,
            .price = "price_123",
            .price_data = .{ .currency = "usd", .unit_amount = 100, .product_name = "Item" },
        }},
    }));

    // Zero quantity or negative unit_amount fails.
    try std.testing.expectError(error.InvalidLineItem, encodeCheckoutSessionForm(std.testing.allocator, .{
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
        .line_items = &.{.{ .quantity = 0, .price = "price_123" }},
    }));
    try std.testing.expectError(error.InvalidLineItem, encodeCheckoutSessionForm(std.testing.allocator, .{
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
        .line_items = &.{.{
            .quantity = 1,
            .price_data = .{ .currency = "usd", .unit_amount = -1, .product_name = "Item" },
        }},
    }));

    // Bad idempotency key (CRLF injection) fails.
    try std.testing.expectError(error.InvalidIdempotencyKey, encodeCheckoutSessionForm(std.testing.allocator, .{
        .mode = .setup,
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
        .idempotency_key = "key\r\nEvil: 1",
    }));

    // Empty metadata key fails.
    try std.testing.expectError(error.InvalidMetadata, encodeCheckoutSessionForm(std.testing.allocator, .{
        .mode = .setup,
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
        .metadata = &.{.{ .key = "", .value = "val" }},
    }));
}

test "parseEventEnvelope and parseCheckoutEvent handle checkout and generic events" {
    const completed_json =
        \\{
        \\  "id": "evt_12345",
        \\  "type": "checkout.session.completed",
        \\  "livemode": false,
        \\  "created": 1800000000,
        \\  "api_version": "2026-11-18.endive",
        \\  "data": {
        \\    "object": {
        \\      "id": "cs_test_a1b2c3",
        \\      "object": "checkout.session",
        \\      "livemode": false,
        \\      "mode": "payment",
        \\      "status": "complete",
        \\      "payment_status": "paid",
        \\      "client_reference_id": "order_99",
        \\      "customer": "cus_123",
        \\      "customer_email": "alice@example.test",
        \\      "currency": "usd",
        \\      "amount_total": 2500,
        \\      "metadata": {
        \\        "tenant": "acme",
        \\        "plan": "starter"
        \\      }
        \\    }
        \\  }
        \\}
    ;

    // Generic envelope parsing
    {
        const env = try parseEventEnvelope(std.testing.allocator, completed_json);
        defer env.deinit();
        try std.testing.expectEqualStrings("evt_12345", env.id);
        try std.testing.expectEqualStrings("checkout.session.completed", env.event_type);
        try std.testing.expect(!env.livemode);
        try std.testing.expectEqual(@as(?i64, 1800000000), env.created);
        try std.testing.expectEqualStrings("2026-11-18.endive", env.api_version.?);
        try std.testing.expect(env.data_object == .object);
    }

    // Typed checkout event parsing in test_mode
    {
        const event = (try parseCheckoutEvent(std.testing.allocator, completed_json, .{ .expected_mode = .test_mode })).?;
        defer event.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("evt_12345", event.event_id);
        try std.testing.expectEqual(CheckoutEventKind.completed, event.kind);
        try std.testing.expect(event.kind.isPaymentSuccess());
        try std.testing.expect(event.isPaid());
        try std.testing.expect(!event.livemode);
        try std.testing.expectEqualStrings("cs_test_a1b2c3", event.session_id);
        try std.testing.expectEqualStrings("payment", event.mode);
        try std.testing.expectEqualStrings("complete", event.status.?);
        try std.testing.expectEqualStrings("order_99", event.client_reference_id.?);
        try std.testing.expectEqualStrings("cus_123", event.customer.?);
        try std.testing.expectEqualStrings("alice@example.test", event.customer_email.?);
        try std.testing.expectEqualStrings("usd", event.currency.?);
        try std.testing.expectEqual(@as(?i64, 2500), event.amount_total);
        try std.testing.expectEqualStrings("acme", event.getMetadata("tenant").?);
        try std.testing.expectEqualStrings("starter", event.getMetadata("plan").?);
        try std.testing.expect(event.getMetadata("missing") == null);
    }

    // Mode mismatch rejected
    try std.testing.expectError(
        error.ModeMismatch,
        parseCheckoutEvent(std.testing.allocator, completed_json, .{ .expected_mode = .live_mode }),
    );

    // Live mode event accepted when expected_mode is live_mode or null
    const live_expired_json =
        \\{
        \\  "id": "evt_live_1",
        \\  "type": "checkout.session.expired",
        \\  "livemode": true,
        \\  "data": {
        \\    "object": {
        \\      "id": "cs_live_xyz",
        \\      "object": "checkout.session",
        \\      "livemode": true,
        \\      "mode": "setup",
        \\      "status": "expired",
        \\      "payment_status": "no_payment_required",
        \\      "amount_total": null,
        \\      "currency": null,
        \\      "metadata": {}
        \\    }
        \\  }
        \\}
    ;
    {
        const event = (try parseCheckoutEvent(std.testing.allocator, live_expired_json, .{ .expected_mode = .live_mode })).?;
        defer event.deinit(std.testing.allocator);
        try std.testing.expectEqual(CheckoutEventKind.expired, event.kind);
        try std.testing.expect(!event.kind.isPaymentSuccess());
        try std.testing.expect(!event.isPaid());
        try std.testing.expect(event.livemode);
        try std.testing.expectEqual(@as(?i64, null), event.amount_total);
        try std.testing.expectEqual(@as(?[]const u8, null), event.currency);
    }

    // Non-checkout event returns null
    const non_checkout_json =
        \\{"id":"evt_pi_1","type":"payment_intent.succeeded","livemode":false,"data":{"object":{"id":"pi_1"}}}
    ;
    try std.testing.expect((try parseCheckoutEvent(std.testing.allocator, non_checkout_json, .{ .expected_mode = .test_mode })) == null);

    // Async payment succeeded & failed
    const async_failed_json =
        \\{
        \\  "id": "evt_async_1",
        \\  "type": "checkout.session.async_payment_failed",
        \\  "livemode": false,
        \\  "data": {
        \\    "object": {
        \\      "id": "cs_test_async",
        \\      "object": "checkout.session",
        \\      "livemode": false,
        \\      "mode": "payment",
        \\      "payment_status": "unpaid",
        \\      "amount_total": 500,
        \\      "currency": "eur"
        \\    }
        \\  }
        \\}
    ;
    {
        const event = (try parseCheckoutEvent(std.testing.allocator, async_failed_json, .{})).?;
        defer event.deinit(std.testing.allocator);
        try std.testing.expectEqual(CheckoutEventKind.async_payment_failed, event.kind);
        try std.testing.expect(!event.isPaid());
        try std.testing.expectEqualStrings("eur", event.currency.?);
    }
}

test "parseCheckoutEvent rejects inconsistent or malformed event payloads" {
    const bad_cases = [_][]const u8{
        // Bad event ID prefix
        \\{"id":"bad_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"checkout.session","livemode":false,"mode":"payment"}}}
        ,
        // Mismatched session ID prefix for livemode=false
        \\{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_live_1","object":"checkout.session","livemode":false,"mode":"payment"}}}
        ,
        // Mismatched object livemode vs envelope livemode
        \\{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"checkout.session","livemode":true,"mode":"payment"}}}
        ,
        // Wrong object type
        \\{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"payment_intent","livemode":false,"mode":"payment"}}}
        ,
        // Non-string metadata value
        \\{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"checkout.session","livemode":false,"mode":"payment","metadata":{"count":42}}}}
        ,
        // Unknown checkout mode
        \\{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"checkout.session","livemode":false,"mode":"invalid_mode"}}}
        ,
    };

    for (bad_cases) |raw| {
        try std.testing.expectError(
            if (std.mem.indexOf(u8, raw, "\"bad_1\"") != null) error.InvalidEventEnvelope else error.InvalidCheckoutEvent,
            parseCheckoutEvent(std.testing.allocator, raw, .{}),
        );
    }
}

test "createCheckoutSession performs HTTP POST, validates response, and enforces timeout" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const FixtureServer = struct {
        fn serveOnce(
            server_io: std.Io,
            listener: *std.Io.net.Server,
            response_status: std.http.Status,
            response_body: []const u8,
            expect_auth: []const u8,
            expect_idem: []const u8,
            expect_version: []const u8,
        ) !void {
            const stream = try listener.accept(server_io);
            defer stream.close(server_io);
            var rb: [4096]u8 = undefined;
            var wb: [4096]u8 = undefined;
            var reader = stream.reader(server_io, &rb);
            var writer = stream.writer(server_io, &wb);
            var http_server = std.http.Server.init(&reader.interface, &writer.interface);
            var req = try http_server.receiveHead();

            var saw_auth = false;
            var saw_idem = false;
            var saw_version = false;
            var headers = req.iterateHeaders();
            while (headers.next()) |h| {
                if (std.ascii.eqlIgnoreCase(h.name, "Authorization")) {
                    saw_auth = std.mem.eql(u8, h.value, expect_auth);
                } else if (std.ascii.eqlIgnoreCase(h.name, "Idempotency-Key")) {
                    saw_idem = std.mem.eql(u8, h.value, expect_idem);
                } else if (std.ascii.eqlIgnoreCase(h.name, "Stripe-Version")) {
                    saw_version = std.mem.eql(u8, h.value, expect_version);
                }
            }
            const req_body = try (try req.readerExpectContinue(&.{})).allocRemaining(std.testing.allocator, .limited(8192));
            defer std.testing.allocator.free(req_body);

            if (!saw_auth or !saw_idem or !saw_version or
                !std.mem.eql(u8, testFormField(req_body, "client_reference_id") orelse "", "order_42"))
            {
                try req.respond("bad fixture request", .{ .status = .bad_request, .keep_alive = false });
                return;
            }
            try req.respond(response_body, .{ .status = response_status, .keep_alive = false });
        }

        fn serveSlow(server_io: std.Io, listener: *std.Io.net.Server) !void {
            const stream = try listener.accept(server_io);
            defer stream.close(server_io);
            std.Io.sleep(server_io, .fromSeconds(5), .awake) catch {};
        }
    };

    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const endpoint = try std.fmt.allocPrint(
        allocator,
        "http://127.0.0.1:{d}/v1/checkout/sessions",
        .{listener.socket.address.getPort()},
    );
    defer allocator.free(endpoint);

    const req_spec: CheckoutSessionRequest = .{
        .mode = .payment,
        .success_url = "https://merchant.example/ok",
        .cancel_url = "https://merchant.example/cancel",
        .client_reference_id = "order_42",
        .idempotency_key = "idem-order-42",
        .payment_method_types = &.{"card"},
        .line_items = &.{.{
            .quantity = 1,
            .price_data = .{
                .currency = "usd",
                .unit_amount = 1200,
                .product_name = "Widget",
            },
        }},
        .expected_amount_total = 1200,
        .expected_currency = "usd",
    };

    // 1. Successful test_mode checkout creation
    {
        const ok_json =
            \\{"id":"cs_test_999","url":"https://checkout.stripe.com/c/pay/cs_test_999","livemode":false,"mode":"payment","status":"open","payment_status":"unpaid","client_reference_id":"order_42","amount_total":1200,"currency":"usd"}
        ;
        var peer = try io.concurrent(FixtureServer.serveOnce, .{
            io,
            &listener,
            std.http.Status.ok,
            ok_json,
            "Bearer sk_test_fixture",
            "idem-order-42",
            "2026-11-18.endive",
        });
        defer _ = peer.cancel(io) catch {};

        const session = try createCheckoutSession(allocator, io, .{
            .secret_key = "sk_test_fixture",
            .mode = .test_mode,
            .sessions_url = endpoint,
        }, req_spec);
        defer session.deinit(allocator);
        try peer.await(io);

        try std.testing.expectEqualStrings("cs_test_999", session.id);
        try std.testing.expectEqualStrings("https://checkout.stripe.com/c/pay/cs_test_999", session.url);
        try std.testing.expect(!session.livemode);
        try std.testing.expectEqual(@as(?i64, 1200), session.amount_total);
        try std.testing.expectEqualStrings("usd", session.currency.?);
    }

    // 2. Successful live_mode checkout creation with custom Stripe-Version
    {
        const live_json =
            \\{"id":"cs_live_777","url":"https://checkout.stripe.com/c/pay/cs_live_777","livemode":true,"mode":"payment","client_reference_id":"order_42","amount_total":1200,"currency":"usd"}
        ;
        var peer = try io.concurrent(FixtureServer.serveOnce, .{
            io,
            &listener,
            std.http.Status.ok,
            live_json,
            "Bearer sk_live_fixture",
            "idem-order-42",
            "2026-01-01.custom",
        });
        defer _ = peer.cancel(io) catch {};

        const session = try createCheckoutSession(allocator, io, .{
            .secret_key = "sk_live_fixture",
            .mode = .live_mode,
            .sessions_url = endpoint,
            .api_version = "2026-01-01.custom",
        }, req_spec);
        defer session.deinit(allocator);
        try peer.await(io);

        try std.testing.expect(session.livemode);
        try std.testing.expectEqualStrings("cs_live_777", session.id);
    }

    // 3. Mismatched response amount is rejected
    {
        const bad_amount_json =
            \\{"id":"cs_test_999","url":"https://checkout.stripe.com/c/pay/cs_test_999","livemode":false,"mode":"payment","client_reference_id":"order_42","amount_total":9999,"currency":"usd"}
        ;
        var peer = try io.concurrent(FixtureServer.serveOnce, .{
            io,
            &listener,
            std.http.Status.ok,
            bad_amount_json,
            "Bearer sk_test_fixture",
            "idem-order-42",
            default_api_version,
        });
        defer _ = peer.cancel(io) catch {};

        try std.testing.expectError(
            error.StripeSessionMismatch,
            createCheckoutSession(allocator, io, .{
                .secret_key = "sk_test_fixture",
                .mode = .test_mode,
                .sessions_url = endpoint,
            }, req_spec),
        );
        try peer.await(io);
    }

    // 4. Timeout via std.Io.Select
    {
        var peer = try io.concurrent(FixtureServer.serveSlow, .{ io, &listener });
        defer _ = peer.cancel(io) catch {};

        try std.testing.expectError(
            error.StripeTimeout,
            createCheckoutSession(allocator, io, .{
                .secret_key = "sk_test_fixture",
                .mode = .test_mode,
                .sessions_url = endpoint,
                .timeout_ms = 50,
            }, req_spec),
        );
    }
}

test "form encoding and event parsing handle OOM without leaks" {
    const sample_event =
        \\{"id":"evt_oom","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_oom","object":"checkout.session","livemode":false,"mode":"payment","status":"complete","payment_status":"paid","client_reference_id":"ord_1","currency":"usd","amount_total":100,"metadata":{"k1":"v1","k2":"v2"}}}}
    ;

    const Context = struct {
        raw: []const u8,
        fn run(allocator: std.mem.Allocator, ctx: @This()) anyerror!void {
            const form = try encodeCheckoutSessionForm(allocator, .{
                .success_url = "https://example.test/ok",
                .cancel_url = "https://example.test/cancel",
                .client_reference_id = "ord_1",
                .metadata = &.{.{ .key = "k1", .value = "v1" }},
                .line_items = &.{.{
                    .quantity = 1,
                    .price_data = .{ .currency = "usd", .unit_amount = 100, .product_name = "Pack" },
                }},
            });
            allocator.free(form);

            const sig_header = try testSignHeader(allocator, ctx.raw, 1800000000, "whsec_oom");
            defer allocator.free(sig_header);
            try std.testing.expect(verifySignature(ctx.raw, sig_header, "whsec_oom", 1800000000, default_tolerance_seconds));

            const event = (try parseCheckoutEvent(allocator, ctx.raw, .{ .expected_mode = .test_mode })).?;
            defer event.deinit(allocator);
            try std.testing.expectEqualStrings("v2", event.getMetadata("k2").?);
        }
    };

    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        Context.run,
        .{Context{ .raw = sample_event }},
    );
}
