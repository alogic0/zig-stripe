//! Stripe Checkout Session request encoding, creation, and response validation.

const std = @import("std");
const common = @import("common.zig");
const form = @import("form.zig");
const transport = @import("transport.zig");

pub const default_sessions_url = common.default_sessions_url;

pub const ClientConfig = struct {
    secret_key: []const u8,
    mode: common.Mode = .test_mode,
    sessions_url: []const u8 = default_sessions_url,
    api_version: ?[]const u8 = common.default_api_version,
    timeout_ms: u64 = common.default_timeout_ms,
    max_response_bytes: usize = common.default_max_response_bytes,
    expected_checkout_url_prefix: ?[]const u8 = common.default_checkout_url_prefix,
    transport: ?transport.Transport = null,

    pub fn validate(self: ClientConfig) !void {
        if (!common.isValidSecretKey(self.secret_key, self.mode)) return error.InvalidSecretKey;
        if (self.timeout_ms == 0 or self.timeout_ms > std.math.maxInt(i64)) return error.InvalidTimeout;
        if (self.max_response_bytes == 0) return error.InvalidConfig;
        if (self.api_version) |version| {
            if (version.len == 0 or !common.isSafeHeaderValue(version)) return error.InvalidApiVersion;
        }
        if (self.sessions_url.len == 0 or !common.isSafeHeaderValue(self.sessions_url)) {
            return error.InvalidEndpoint;
        }
        const uri = std.Uri.parse(self.sessions_url) catch return error.InvalidEndpoint;
        if (uri.host == null or uri.host.?.isEmpty()) return error.InvalidEndpoint;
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

pub const SubscriptionData = struct {
    metadata: []const MetadataEntry = &.{},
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
    /// Stripe `2026-11-18`+ payment method allow-list (`allowed_payment_method_types[0]=card`).
    /// Mutually exclusive with `payment_method_types`.
    allowed_payment_method_types: []const []const u8 = &.{},
    client_reference_id: ?[]const u8 = null,
    customer: ?[]const u8 = null,
    customer_email: ?[]const u8 = null,
    /// Optional Unix timestamp (seconds, must be positive) when the Checkout Session expires.
    expires_at: ?i64 = null,
    idempotency_key: ?[]const u8 = null,
    metadata: []const MetadataEntry = &.{},
    subscription_data: ?SubscriptionData = null,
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
    if (request.success_url.len == 0 or !common.isSafeHeaderValue(request.success_url)) return error.InvalidUrl;
    if (request.cancel_url.len == 0 or !common.isSafeHeaderValue(request.cancel_url)) return error.InvalidUrl;
    if (request.mode != .setup and request.line_items.len == 0) return error.EmptyLineItems;
    if (request.idempotency_key) |key| {
        if (key.len == 0 or !common.isSafeHeaderValue(key)) return error.InvalidIdempotencyKey;
    }

    if (request.payment_method_types.len > 0 and request.allowed_payment_method_types.len > 0) {
        return error.ConflictingPaymentMethodTypes;
    }
    if (request.expires_at) |expires_at| {
        if (expires_at <= 0) return error.InvalidExpiresAt;
    }

    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);

    try form.appendFormField(&buf, allocator, "mode", request.mode.apiValue());
    try form.appendFormField(&buf, allocator, "success_url", request.success_url);
    try form.appendFormField(&buf, allocator, "cancel_url", request.cancel_url);

    for (request.payment_method_types, 0..) |method_type, idx| {
        if (method_type.len == 0 or !common.isSafeToken(method_type)) return error.InvalidPaymentMethodType;
        var key_buf: [64]u8 = undefined;
        const key = std.fmt.bufPrint(&key_buf, "payment_method_types[{d}]", .{idx}) catch unreachable;
        try form.appendFormField(&buf, allocator, key, method_type);
    }

    for (request.allowed_payment_method_types, 0..) |method_type, idx| {
        if (method_type.len == 0 or !common.isSafeToken(method_type)) return error.InvalidPaymentMethodType;
        var key_buf: [64]u8 = undefined;
        const key = std.fmt.bufPrint(&key_buf, "allowed_payment_method_types[{d}]", .{idx}) catch unreachable;
        try form.appendFormField(&buf, allocator, key, method_type);
    }

    if (request.client_reference_id) |ref| {
        try form.appendFormField(&buf, allocator, "client_reference_id", ref);
    }
    if (request.customer) |customer| {
        try form.appendFormField(&buf, allocator, "customer", customer);
    }
    if (request.customer_email) |email| {
        try form.appendFormField(&buf, allocator, "customer_email", email);
    }
    if (request.expires_at) |expires_at| {
        var num_buf: [32]u8 = undefined;
        const expires_val = std.fmt.bufPrint(&num_buf, "{d}", .{expires_at}) catch unreachable;
        try form.appendFormField(&buf, allocator, "expires_at", expires_val);
    }

    try appendMetadataEntries(&buf, allocator, "metadata", request.metadata);
    if (request.subscription_data) |sub_data| {
        try appendMetadataEntries(&buf, allocator, "subscription_data[metadata]", sub_data.metadata);
    }

    for (request.line_items, 0..) |item, idx| {
        if (item.quantity == 0) return error.InvalidLineItem;
        if ((item.price == null) == (item.price_data == null)) return error.InvalidLineItem;

        var key_buf: [96]u8 = undefined;
        var num_buf: [32]u8 = undefined;

        const qty_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][quantity]", .{idx}) catch unreachable;
        const qty_val = std.fmt.bufPrint(&num_buf, "{d}", .{item.quantity}) catch unreachable;
        try form.appendFormField(&buf, allocator, qty_key, qty_val);

        if (item.price) |price_id| {
            if (price_id.len == 0) return error.InvalidLineItem;
            const price_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price]", .{idx}) catch unreachable;
            try form.appendFormField(&buf, allocator, price_key, price_id);
        } else if (item.price_data) |pd| {
            if (!common.isValidCurrencyCode(pd.currency)) return error.InvalidLineItem;
            if (pd.unit_amount < 0) return error.InvalidLineItem;
            if (pd.product_name.len == 0) return error.InvalidLineItem;

            const currency_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][currency]", .{idx}) catch unreachable;
            var lower_currency: [3]u8 = undefined;
            for (pd.currency, 0..) |ch, i| lower_currency[i] = std.ascii.toLower(ch);
            try form.appendFormField(&buf, allocator, currency_key, &lower_currency);

            const amount_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][unit_amount]", .{idx}) catch unreachable;
            const amount_val = std.fmt.bufPrint(&num_buf, "{d}", .{pd.unit_amount}) catch unreachable;
            try form.appendFormField(&buf, allocator, amount_key, amount_val);

            const name_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][product_data][name]", .{idx}) catch unreachable;
            try form.appendFormField(&buf, allocator, name_key, pd.product_name);

            if (pd.product_description) |desc| {
                const desc_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][product_data][description]", .{idx}) catch unreachable;
                try form.appendFormField(&buf, allocator, desc_key, desc);
            }

            if (pd.recurring) |rec| {
                if (rec.interval.len == 0) return error.InvalidLineItem;
                const interval_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][recurring][interval]", .{idx}) catch unreachable;
                try form.appendFormField(&buf, allocator, interval_key, rec.interval);

                if (rec.interval_count) |count| {
                    if (count == 0) return error.InvalidLineItem;
                    const count_key = std.fmt.bufPrint(&key_buf, "line_items[{d}][price_data][recurring][interval_count]", .{idx}) catch unreachable;
                    const count_val = std.fmt.bufPrint(&num_buf, "{d}", .{count}) catch unreachable;
                    try form.appendFormField(&buf, allocator, count_key, count_val);
                }
            }
        }
    }

    return buf.toOwnedSlice(allocator);
}

/// Creates a Stripe Checkout Session using `client_config.transport` (or the
/// built-in `std.http.Client` + `std.Io.Select` bounded transport when `null`)
/// and validates the returned session against `client_config` and `request`.
///
/// The caller owns the returned `CheckoutSession` and should call `deinit(allocator)`.
pub fn createCheckoutSession(
    allocator: std.mem.Allocator,
    io: std.Io,
    client_config: ClientConfig,
    request: CheckoutSessionRequest,
) !CheckoutSession {
    try client_config.validate();
    const body = try encodeCheckoutSessionForm(allocator, request);
    defer allocator.free(body);
    const auth_header = try std.fmt.allocPrint(allocator, "Bearer {s}", .{client_config.secret_key});
    defer allocator.free(auth_header);

    var headers_buf: [4]std.http.Header = undefined;
    var header_count: usize = 0;
    headers_buf[header_count] = .{ .name = "Authorization", .value = auth_header };
    header_count += 1;
    headers_buf[header_count] = .{ .name = "Content-Type", .value = "application/x-www-form-urlencoded" };
    header_count += 1;
    if (request.idempotency_key) |key| {
        headers_buf[header_count] = .{ .name = "Idempotency-Key", .value = key };
        header_count += 1;
    }
    if (client_config.api_version) |version| {
        headers_buf[header_count] = .{ .name = "Stripe-Version", .value = version };
        header_count += 1;
    }

    const active_transport = client_config.transport orelse transport.defaultTransport();
    var result = try active_transport.execute(allocator, io, .{
        .method = .POST,
        .url = client_config.sessions_url,
        .headers = headers_buf[0..header_count],
        .body = body,
        .timeout_ms = client_config.timeout_ms,
        .max_response_bytes = client_config.max_response_bytes,
    });
    defer result.deinit(allocator);

    return switch (result) {
        .response => |resp| blk: {
            if (resp.status != 200) return error.StripeSessionUnavailable;
            break :blk parseAndValidateCheckoutSession(
                allocator,
                resp.body,
                client_config.mode,
                client_config.expected_checkout_url_prefix,
                request,
            );
        },
        .connection_error => |failure| if (failure.timed_out)
            error.StripeTimeout
        else
            error.StripeSessionUnavailable,
    };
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

pub const CheckoutSessionValidationOptions = struct {
    /// When set, verifies `livemode` matches `expected_mode` and `id` has the
    /// matching prefix (`cs_test_` or `cs_live_`). When `null`, verifies `id`
    /// matches the prefix implied by the session's own `livemode`.
    expected_mode: ?common.Mode = null,
    /// When set, verifies `mode` matches `expected_checkout_mode.apiValue()`.
    expected_checkout_mode: ?CheckoutMode = null,
    /// When set, verifies `client_reference_id` equals this value.
    expected_client_reference_id: ?[]const u8 = null,
    /// When set, verifies `amount_total` equals this value.
    expected_amount_total: ?i64 = null,
    /// When set, verifies `currency` matches case-insensitively.
    expected_currency: ?[]const u8 = null,
    /// When set, verifies `url` starts with this prefix and has a non-empty suffix.
    expected_checkout_url_prefix: ?[]const u8 = common.default_checkout_url_prefix,

    pub fn fromRequest(
        request: CheckoutSessionRequest,
        expected_mode: ?common.Mode,
        expected_checkout_url_prefix: ?[]const u8,
    ) CheckoutSessionValidationOptions {
        return .{
            .expected_mode = expected_mode,
            .expected_checkout_mode = request.mode,
            .expected_client_reference_id = request.client_reference_id,
            .expected_amount_total = request.expected_amount_total,
            .expected_currency = request.expected_currency,
            .expected_checkout_url_prefix = expected_checkout_url_prefix,
        };
    }
};

fn appendMetadataEntries(
    buf: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    prefix: []const u8,
    entries: []const MetadataEntry,
) !void {
    for (entries) |entry| {
        if (entry.key.len == 0 or !common.isSafeHeaderValue(entry.key)) return error.InvalidMetadata;
        try form.appendSeparator(buf, allocator);
        try buf.appendSlice(allocator, prefix);
        try buf.append(allocator, '[');
        try form.appendPercentEncoded(buf, allocator, entry.key);
        try buf.appendSlice(allocator, "]=");
        try form.appendPercentEncoded(buf, allocator, entry.value);
    }
}

/// Parses and validates a Stripe Checkout Session JSON response against `options`.
///
/// The caller owns the returned `CheckoutSession` and should call `deinit(allocator)`.
pub fn parseCheckoutSessionResponse(
    allocator: std.mem.Allocator,
    raw_json: []const u8,
    options: CheckoutSessionValidationOptions,
) !CheckoutSession {
    const parsed = try std.json.parseFromSlice(
        RawCheckoutSession,
        allocator,
        raw_json,
        .{ .ignore_unknown_fields = true },
    );
    defer parsed.deinit();
    const raw = parsed.value;

    const effective_mode: common.Mode = if (options.expected_mode) |m| blk: {
        if (raw.livemode != m.isLive()) return error.StripeSessionMismatch;
        break :blk m;
    } else if (raw.livemode) .live_mode else .test_mode;

    const id_prefix = effective_mode.sessionIdPrefix();
    const url = raw.url orelse return error.StripeSessionMismatch;
    if (!std.mem.startsWith(u8, raw.id, id_prefix) or raw.id.len <= id_prefix.len) {
        return error.StripeSessionMismatch;
    }
    if (raw.mode.len == 0) return error.StripeSessionMismatch;
    if (options.expected_checkout_mode) |expected_checkout_mode| {
        if (!std.mem.eql(u8, raw.mode, expected_checkout_mode.apiValue())) {
            return error.StripeSessionMismatch;
        }
    }
    if (url.len == 0) return error.StripeSessionMismatch;
    if (options.expected_checkout_url_prefix) |prefix| {
        if (!std.mem.startsWith(u8, url, prefix) or url.len <= prefix.len) {
            return error.StripeSessionMismatch;
        }
    }
    if (options.expected_client_reference_id) |expected_ref| {
        const actual_ref = raw.client_reference_id orelse return error.StripeSessionMismatch;
        if (!std.mem.eql(u8, actual_ref, expected_ref)) return error.StripeSessionMismatch;
    }
    if (options.expected_amount_total) |expected_amount| {
        const actual_amount = raw.amount_total orelse return error.StripeSessionMismatch;
        if (actual_amount != expected_amount) return error.StripeSessionMismatch;
    }
    if (options.expected_currency) |expected_currency| {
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

pub fn parseAndValidateCheckoutSession(
    allocator: std.mem.Allocator,
    raw_json: []const u8,
    expected_mode: ?common.Mode,
    expected_checkout_url_prefix: ?[]const u8,
    request: CheckoutSessionRequest,
) !CheckoutSession {
    return parseCheckoutSessionResponse(
        allocator,
        raw_json,
        CheckoutSessionValidationOptions.fromRequest(request, expected_mode, expected_checkout_url_prefix),
    );
}
