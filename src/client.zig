//! General-purpose Stripe V1 resource client with retry/backoff,
//! idempotency key reuse, pluggable transport, and structured response parsing.

const std = @import("std");
const common = @import("common.zig");
const form = @import("form.zig");
const retry = @import("retry.zig");
const transport = @import("transport.zig");
const checkout = @import("checkout.zig");

pub const default_api_base_url = common.default_api_base_url;

pub const V1Config = struct {
    secret_key: []const u8,
    /// Optional mode enforcement. When set, validates `sk_test_`/`rk_test_` or
    /// `sk_live_`/`rk_live_` key prefixes. When `null`, requires a non-empty,
    /// header-safe secret key without CRLF or control characters.
    mode: ?common.Mode = null,
    api_base_url: []const u8 = default_api_base_url,
    api_version: ?[]const u8 = common.default_api_version,
    timeout_ms: u64 = common.default_timeout_ms,
    max_response_bytes: usize = common.default_max_response_bytes,
    max_network_retries: u32 = retry.default_max_network_retries,
    expected_checkout_url_prefix: ?[]const u8 = common.default_checkout_url_prefix,
    transport: ?transport.Transport = null,
    retry_hooks: ?retry.RetryHooks = null,

    pub fn validate(self: V1Config) !void {
        if (self.mode) |mode| {
            if (!common.isValidSecretKey(self.secret_key, mode)) return error.InvalidSecretKey;
        } else {
            if (self.secret_key.len == 0 or !common.isSafeToken(self.secret_key)) {
                return error.InvalidSecretKey;
            }
        }
        if (self.timeout_ms == 0 or self.timeout_ms > std.math.maxInt(i64)) return error.InvalidTimeout;
        if (self.max_response_bytes == 0) return error.InvalidConfig;
        if (self.api_version) |version| {
            if (version.len == 0 or !common.isSafeHeaderValue(version)) return error.InvalidApiVersion;
        }
        try common.validateStrictBaseUrl(self.api_base_url);
    }
};

pub const ApiErrorKind = enum {
    api_error,
    authentication_error,
    card_error,
    idempotency_error,
    invalid_request_error,
    permission_error,
    rate_limit_error,
    invalid_response,
};

pub const ApiError = struct {
    status: u16,
    kind: ApiErrorKind = .api_error,
    request_id: ?[]u8 = null,
    error_type: ?[]u8 = null,
    code: ?[]u8 = null,
    message: ?[]u8 = null,
    decline_code: ?[]u8 = null,
    param: ?[]u8 = null,
    raw_body: []u8,

    pub fn deinit(self: *ApiError, allocator: std.mem.Allocator) void {
        if (self.request_id) |v| allocator.free(v);
        if (self.error_type) |v| allocator.free(v);
        if (self.code) |v| allocator.free(v);
        if (self.message) |v| allocator.free(v);
        if (self.decline_code) |v| allocator.free(v);
        if (self.param) |v| allocator.free(v);
        allocator.free(self.raw_body);
        self.* = undefined;
    }
};

pub const V1Response = struct {
    status: u16,
    request_id: ?[]u8 = null,
    raw_body: []u8,
    parsed: std.json.Parsed(std.json.Value),

    pub fn value(self: V1Response) std.json.Value {
        return self.parsed.value;
    }

    pub fn deinit(self: *V1Response, allocator: std.mem.Allocator) void {
        self.parsed.deinit();
        allocator.free(self.raw_body);
        if (self.request_id) |v| allocator.free(v);
        self.* = undefined;
    }
};

pub const ApiResult = union(enum) {
    ok: V1Response,
    api_error: ApiError,
    connection_error: transport.ConnectionFailure,

    pub fn deinit(self: *ApiResult, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .ok => |*r| r.deinit(allocator),
            .api_error => |*e| e.deinit(allocator),
            .connection_error => |*c| c.deinit(allocator),
        }
    }
};

pub const CheckoutSessionResult = union(enum) {
    ok: checkout.CheckoutSession,
    api_error: ApiError,
    connection_error: transport.ConnectionFailure,

    pub fn deinit(self: *CheckoutSessionResult, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .ok => |s| s.deinit(allocator),
            .api_error => |*e| e.deinit(allocator),
            .connection_error => |*c| c.deinit(allocator),
        }
    }
};

pub const V1Client = struct {
    config: V1Config,

    pub fn init(config: V1Config) !V1Client {
        try config.validate();
        return .{ .config = config };
    }

    /// Sends an HTTP GET request to `path` (e.g. `"/v1/subscriptions/sub_123"` or
    /// `"/v1/invoices?subscription=sub_123&status=paid&limit=24"`) with Stripe V1
    /// retry/backoff semantics and `Authorization` + optional `Stripe-Version` headers.
    ///
    /// Safe query strings in `path` are permitted while fragments (`#`), control
    /// characters, whitespace, empty queries, and `.`/`..` path traversal are rejected.
    /// GET requests do not send `Idempotency-Key` or `Content-Type` headers.
    pub fn get(
        self: V1Client,
        allocator: std.mem.Allocator,
        io: std.Io,
        path: []const u8,
    ) !ApiResult {
        try self.config.validate();
        try common.validateApiPathWithQuery(path);

        const base = std.mem.trimEnd(u8, self.config.api_base_url, "/");
        const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ base, path });
        defer allocator.free(url);

        const auth_header = try std.fmt.allocPrint(allocator, "Bearer {s}", .{self.config.secret_key});
        defer allocator.free(auth_header);

        var headers_buf: [2]std.http.Header = undefined;
        var header_count: usize = 0;
        headers_buf[header_count] = .{ .name = "Authorization", .value = auth_header };
        header_count += 1;
        if (self.config.api_version) |version| {
            headers_buf[header_count] = .{ .name = "Stripe-Version", .value = version };
            header_count += 1;
        }

        return self.sendWithRetry(allocator, io, .{
            .method = .GET,
            .url = url,
            .headers = headers_buf[0..header_count],
            .body = "",
            .timeout_ms = self.config.timeout_ms,
            .max_response_bytes = self.config.max_response_bytes,
        });
    }

    /// Sends an `application/x-www-form-urlencoded` POST request to `path`
    /// (e.g. `"/v1/customers"`) with Stripe V1 retry/backoff semantics and a
    /// single `Idempotency-Key` reused across all attempts.
    ///
    /// POST requests always include an `Idempotency-Key` header: when
    /// `idempotency_key` is `null`, a random UUIDv4 is generated once before
    /// the first attempt and reused across retries.
    pub fn postForm(
        self: V1Client,
        allocator: std.mem.Allocator,
        io: std.Io,
        path: []const u8,
        form_body: []const u8,
        idempotency_key: ?[]const u8,
    ) !ApiResult {
        try self.config.validate();
        try common.validateApiPath(path);
        if (idempotency_key) |key| {
            if (key.len == 0 or !common.isSafeHeaderValue(key)) return error.InvalidIdempotencyKey;
        }

        const base = std.mem.trimEnd(u8, self.config.api_base_url, "/");
        const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ base, path });
        defer allocator.free(url);

        const auth_header = try std.fmt.allocPrint(allocator, "Bearer {s}", .{self.config.secret_key});
        defer allocator.free(auth_header);

        var generated_key_buf: [36]u8 = undefined;
        const effective_idem_key: []const u8 = if (idempotency_key) |key|
            key
        else blk: {
            generated_key_buf = generateUuidV4(io);
            break :blk &generated_key_buf;
        };

        var headers_buf: [4]std.http.Header = undefined;
        var header_count: usize = 0;
        headers_buf[header_count] = .{ .name = "Authorization", .value = auth_header };
        header_count += 1;
        headers_buf[header_count] = .{ .name = "Content-Type", .value = "application/x-www-form-urlencoded" };
        header_count += 1;
        headers_buf[header_count] = .{ .name = "Idempotency-Key", .value = effective_idem_key };
        header_count += 1;
        if (self.config.api_version) |version| {
            headers_buf[header_count] = .{ .name = "Stripe-Version", .value = version };
            header_count += 1;
        }

        return self.sendWithRetry(allocator, io, .{
            .method = .POST,
            .url = url,
            .headers = headers_buf[0..header_count],
            .body = form_body,
            .timeout_ms = self.config.timeout_ms,
            .max_response_bytes = self.config.max_response_bytes,
        });
    }

    fn sendWithRetry(
        self: V1Client,
        allocator: std.mem.Allocator,
        io: std.Io,
        http_req: transport.HttpRequest,
    ) !ApiResult {
        const active_transport = self.config.transport orelse transport.defaultTransport();
        const retry_config: retry.RetryConfig = .{
            .max_network_retries = self.config.max_network_retries,
        };

        var retries: u32 = 0;
        var final_result: transport.TransportResult = while (true) {
            var attempt_result = try active_transport.execute(allocator, io, http_req);
            if (!retry.shouldRetry(attempt_result, retries, retry_config)) {
                break attempt_result;
            }
            retries += 1;
            const random_unit = retry.RetryHooks.nextUniform(self.config.retry_hooks, io) catch |err| {
                attempt_result.deinit(allocator);
                return err;
            };
            const retry_after_raw: ?[]const u8 = switch (attempt_result) {
                .response => |r| r.retry_after,
                .connection_error => null,
            };
            const delay_secs = retry.backoffSeconds(retries, random_unit, retry_after_raw);
            attempt_result.deinit(allocator);
            try retry.RetryHooks.sleepSeconds(self.config.retry_hooks, io, delay_secs);
        };

        return switch (final_result) {
            .response => |*resp| parseV1Response(allocator, resp),
            .connection_error => |failure| .{ .connection_error = failure },
        };
    }

    /// Encodes `json_params` (must be a `std.json.Value.object`) using Stripe V1
    /// form encoding and posts it to `path`.
    pub fn postParams(
        self: V1Client,
        allocator: std.mem.Allocator,
        io: std.Io,
        path: []const u8,
        json_params: std.json.Value,
        idempotency_key: ?[]const u8,
    ) !ApiResult {
        const form_body = try form.encodeFormValue(allocator, json_params);
        defer allocator.free(form_body);
        return self.postForm(allocator, io, path, form_body, idempotency_key);
    }

    pub fn createCustomer(
        self: V1Client,
        allocator: std.mem.Allocator,
        io: std.Io,
        params: std.json.Value,
        idempotency_key: ?[]const u8,
    ) !ApiResult {
        return self.postParams(allocator, io, "/v1/customers", params, idempotency_key);
    }

    pub fn createPaymentIntent(
        self: V1Client,
        allocator: std.mem.Allocator,
        io: std.Io,
        params: std.json.Value,
        idempotency_key: ?[]const u8,
    ) !ApiResult {
        return self.postParams(allocator, io, "/v1/payment_intents", params, idempotency_key);
    }

    pub fn createSetupIntent(
        self: V1Client,
        allocator: std.mem.Allocator,
        io: std.Io,
        params: std.json.Value,
        idempotency_key: ?[]const u8,
    ) !ApiResult {
        return self.postParams(allocator, io, "/v1/setup_intents", params, idempotency_key);
    }

    /// Creates a Stripe Checkout Session via `/v1/checkout/sessions` using this
    /// client's transport, retry policy, and config, returning a structured
    /// `CheckoutSessionResult` that preserves exact `ApiError` status/classification
    /// and `ConnectionFailure` details alongside validated `CheckoutSession` output.
    pub fn createCheckoutSessionResult(
        self: V1Client,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: checkout.CheckoutSessionRequest,
    ) !CheckoutSessionResult {
        try self.config.validate();
        const form_body = try checkout.encodeCheckoutSessionForm(allocator, request);
        defer allocator.free(form_body);

        var result = try self.postForm(allocator, io, "/v1/checkout/sessions", form_body, request.idempotency_key);
        switch (result) {
            .ok => |*resp| {
                defer resp.deinit(allocator);
                const session = try checkout.parseAndValidateCheckoutSession(
                    allocator,
                    resp.raw_body,
                    self.config.mode,
                    self.config.expected_checkout_url_prefix,
                    request,
                );
                return .{ .ok = session };
            },
            .api_error => |api_err| return .{ .api_error = api_err },
            .connection_error => |failure| return .{ .connection_error = failure },
        }
    }

    /// Creates a Stripe Checkout Session via `/v1/checkout/sessions` using this
    /// client's transport, retry policy, and config, and validates the response.
    pub fn createCheckoutSession(
        self: V1Client,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: checkout.CheckoutSessionRequest,
    ) !checkout.CheckoutSession {
        var result = try self.createCheckoutSessionResult(allocator, io, request);
        switch (result) {
            .ok => |session| return session,
            .api_error => |*api_err| {
                api_err.deinit(allocator);
                return error.StripeSessionUnavailable;
            },
            .connection_error => |*failure| {
                const timed_out = failure.timed_out;
                failure.deinit(allocator);
                return if (timed_out) error.StripeTimeout else error.StripeSessionUnavailable;
            },
        }
    }
};

fn generateUuidV4(io: std.Io) [36]u8 {
    var bytes: [16]u8 = undefined;
    io.random(&bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = std.fmt.bytesToHex(bytes, .lower);
    var out: [36]u8 = undefined;
    _ = std.fmt.bufPrint(&out, "{s}-{s}-{s}-{s}-{s}", .{
        hex[0..8],
        hex[8..12],
        hex[12..16],
        hex[16..20],
        hex[20..32],
    }) catch unreachable;
    return out;
}

fn parseV1Response(allocator: std.mem.Allocator, resp: *transport.HttpResponse) !ApiResult {
    if (resp.retry_after) |v| {
        allocator.free(v);
        resp.retry_after = null;
    }
    if (resp.should_retry) |v| {
        allocator.free(v);
        resp.should_retry = null;
    }

    const raw_body = resp.body;
    resp.body = &.{};
    errdefer allocator.free(raw_body);

    const request_id = resp.request_id;
    resp.request_id = null;
    errdefer if (request_id) |id| allocator.free(id);

    const status = resp.status;

    if (!std.unicode.utf8ValidateSlice(raw_body)) {
        const msg = try allocator.dupe(u8, "invalid UTF-8 response from Stripe API");
        return .{
            .api_error = .{
                .status = status,
                .kind = .invalid_response,
                .request_id = request_id,
                .message = msg,
                .raw_body = raw_body,
            },
        };
    }

    const parsed = std.json.parseFromSlice(std.json.Value, allocator, raw_body, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            const msg = try allocator.dupe(u8, "invalid JSON response from Stripe API");
            return .{
                .api_error = .{
                    .status = status,
                    .kind = .invalid_response,
                    .request_id = request_id,
                    .message = msg,
                    .raw_body = raw_body,
                },
            };
        },
    };

    if (status >= 200 and status < 300) {
        if (parsed.value != .object) {
            parsed.deinit();
            const msg = try allocator.dupe(u8, "expected JSON object response from Stripe API");
            return .{
                .api_error = .{
                    .status = status,
                    .kind = .invalid_response,
                    .request_id = request_id,
                    .message = msg,
                    .raw_body = raw_body,
                },
            };
        }
        return .{
            .ok = .{
                .status = status,
                .request_id = request_id,
                .raw_body = raw_body,
                .parsed = parsed,
            },
        };
    }

    defer parsed.deinit();

    if (parsed.value != .object) {
        const msg = try allocator.dupe(u8, "invalid error response from Stripe API");
        return .{
            .api_error = .{
                .status = status,
                .kind = .invalid_response,
                .request_id = request_id,
                .message = msg,
                .raw_body = raw_body,
            },
        };
    }

    const root_obj = parsed.value.object;
    const err_val = root_obj.get("error") orelse {
        const msg = try allocator.dupe(u8, "missing error object in Stripe API error response");
        return .{
            .api_error = .{
                .status = status,
                .kind = .invalid_response,
                .request_id = request_id,
                .message = msg,
                .raw_body = raw_body,
            },
        };
    };

    if (err_val == .string) {
        const err_type = try allocator.dupe(u8, err_val.string);
        errdefer allocator.free(err_type);
        const code = try allocator.dupe(u8, err_val.string);
        errdefer allocator.free(code);
        const desc_raw = optionalJsonString(root_obj, "error_description") orelse err_val.string;
        const message = try allocator.dupe(u8, desc_raw);
        errdefer allocator.free(message);

        return .{
            .api_error = .{
                .status = status,
                .kind = classifyApiErrorKind(status, err_val.string, err_val.string),
                .request_id = request_id,
                .error_type = err_type,
                .code = code,
                .message = message,
                .raw_body = raw_body,
            },
        };
    }

    if (err_val != .object) {
        const msg = try allocator.dupe(u8, "malformed error field in Stripe API error response");
        return .{
            .api_error = .{
                .status = status,
                .kind = .invalid_response,
                .request_id = request_id,
                .message = msg,
                .raw_body = raw_body,
            },
        };
    }

    const err_obj = err_val.object;
    const err_type_raw = optionalJsonString(err_obj, "type");
    const code_raw = optionalJsonString(err_obj, "code");
    const message_raw = optionalJsonString(err_obj, "message");
    const decline_code_raw = optionalJsonString(err_obj, "decline_code");
    const param_raw = optionalJsonString(err_obj, "param");

    const err_type = if (err_type_raw) |s| try allocator.dupe(u8, s) else null;
    errdefer if (err_type) |v| allocator.free(v);
    const code = if (code_raw) |s| try allocator.dupe(u8, s) else null;
    errdefer if (code) |v| allocator.free(v);
    const message = if (message_raw) |s| try allocator.dupe(u8, s) else null;
    errdefer if (message) |v| allocator.free(v);
    const decline_code = if (decline_code_raw) |s| try allocator.dupe(u8, s) else null;
    errdefer if (decline_code) |v| allocator.free(v);
    const param = if (param_raw) |s| try allocator.dupe(u8, s) else null;
    errdefer if (param) |v| allocator.free(v);

    return .{
        .api_error = .{
            .status = status,
            .kind = classifyApiErrorKind(status, err_type_raw, code_raw),
            .request_id = request_id,
            .error_type = err_type,
            .code = code,
            .message = message,
            .decline_code = decline_code,
            .param = param,
            .raw_body = raw_body,
        },
    };
}

fn optionalJsonString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .string => |s| s,
        else => null,
    };
}

fn classifyApiErrorKind(status: u16, error_type: ?[]const u8, code: ?[]const u8) ApiErrorKind {
    return switch (status) {
        429 => .rate_limit_error,
        400, 404 => blk: {
            if (status == 400 and code != null and std.mem.eql(u8, code.?, "rate_limit")) {
                break :blk .rate_limit_error;
            }
            if (error_type != null and std.mem.eql(u8, error_type.?, "idempotency_error")) {
                break :blk .idempotency_error;
            }
            break :blk .invalid_request_error;
        },
        401 => .authentication_error,
        402 => .card_error,
        403 => .permission_error,
        else => .api_error,
    };
}
