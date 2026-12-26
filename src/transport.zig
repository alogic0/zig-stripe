//! Pluggable HTTP transport abstraction and built-in `std.http.Client` transport.

const std = @import("std");

pub const HttpRequest = struct {
    method: std.http.Method,
    url: []const u8,
    headers: []const std.http.Header,
    body: []const u8,
    timeout_ms: u64,
    max_response_bytes: usize,
};

pub const HttpResponse = struct {
    status: u16,
    body: []u8,
    request_id: ?[]u8 = null,
    retry_after: ?[]u8 = null,
    should_retry: ?[]u8 = null,

    pub fn deinit(self: *HttpResponse, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
        if (self.request_id) |v| allocator.free(v);
        if (self.retry_after) |v| allocator.free(v);
        if (self.should_retry) |v| allocator.free(v);
        self.* = undefined;
    }
};

pub const ConnectionFailure = struct {
    retryable: bool = true,
    message: ?[]u8 = null,
    timed_out: bool = false,

    pub fn deinit(self: *ConnectionFailure, allocator: std.mem.Allocator) void {
        if (self.message) |v| allocator.free(v);
        self.* = undefined;
    }
};

pub const TransportResult = union(enum) {
    response: HttpResponse,
    connection_error: ConnectionFailure,

    pub fn deinit(self: *TransportResult, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .response => |*r| r.deinit(allocator),
            .connection_error => |*c| c.deinit(allocator),
        }
    }
};

/// Pluggable HTTP transport vtable.
///
/// Implementations return `TransportResult.response` for completed HTTP exchanges,
/// `TransportResult.connection_error` for classified transport/network/timeout
/// failures, and Zig errors for fatal conditions such as `error.OutOfMemory` or
/// `error.Canceled`.
pub const Transport = struct {
    context: *anyopaque,
    send: *const fn (
        context: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: HttpRequest,
    ) anyerror!TransportResult,

    pub fn execute(
        self: Transport,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: HttpRequest,
    ) anyerror!TransportResult {
        return self.send(self.context, allocator, io, request);
    }
};

var default_transport_sentinel: u8 = 0;

/// Returns a stateless, thread-safe `Transport` backed by `std.http.Client`
/// with a `std.Io.Select`-enforced `timeout_ms` deadline.
pub fn defaultTransport() Transport {
    return .{
        .context = @ptrCast(&default_transport_sentinel),
        .send = defaultTransportSend,
    };
}

fn defaultTransportSend(
    _: *anyopaque,
    allocator: std.mem.Allocator,
    io: std.Io,
    request: HttpRequest,
) anyerror!TransportResult {
    return sendDefault(allocator, io, request);
}

/// Executes a single HTTP request using `std.http.Client` bounded by
/// `request.timeout_ms` via `std.Io.Select`.
pub fn sendDefault(
    allocator: std.mem.Allocator,
    io: std.Io,
    request: HttpRequest,
) anyerror!TransportResult {
    if (request.timeout_ms == 0 or request.timeout_ms > std.math.maxInt(i64)) {
        return error.InvalidTimeout;
    }
    if (request.max_response_bytes == 0) {
        return error.InvalidConfig;
    }
    _ = std.Uri.parse(request.url) catch return error.InvalidEndpoint;

    const SelectResult = union(enum) {
        http: anyerror!TransportResult,
        timeout: void,
    };
    var results: [2]SelectResult = undefined;
    var select = std.Io.Select(SelectResult).init(io, &results);
    defer while (select.cancel()) |pending| switch (pending) {
        .http => |maybe_result| if (maybe_result) |res| {
            var owned = res;
            owned.deinit(allocator);
        } else |_| {},
        .timeout => {},
    };

    try select.concurrent(.http, sendDefaultOnce, .{ allocator, io, request });
    try select.concurrent(.timeout, sleepTimeout, .{ io, request.timeout_ms });

    return switch (try select.await()) {
        .http => |result| result,
        .timeout => .{
            .connection_error = .{
                .retryable = true,
                .timed_out = true,
                .message = try allocator.dupe(u8, "request timed out"),
            },
        },
    };
}

fn sleepTimeout(io: std.Io, timeout_ms: u64) void {
    std.Io.sleep(io, .fromMilliseconds(@intCast(timeout_ms)), .awake) catch {};
}

fn sendDefaultOnce(
    allocator: std.mem.Allocator,
    io: std.Io,
    request: HttpRequest,
) anyerror!TransportResult {
    const uri = std.Uri.parse(request.url) catch return error.InvalidEndpoint;

    var std_headers: std.http.Client.Request.Headers = .{
        .accept_encoding = .omit,
    };
    var extra_headers: std.ArrayList(std.http.Header) = .empty;
    defer extra_headers.deinit(allocator);
    try extra_headers.ensureTotalCapacity(allocator, request.headers.len);

    for (request.headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "content-type")) {
            std_headers.content_type = .{ .override = header.value };
        } else if (std.ascii.eqlIgnoreCase(header.name, "authorization")) {
            std_headers.authorization = .{ .override = header.value };
        } else if (std.ascii.eqlIgnoreCase(header.name, "user-agent")) {
            std_headers.user_agent = .{ .override = header.value };
        } else if (std.ascii.eqlIgnoreCase(header.name, "accept-encoding")) {
            std_headers.accept_encoding = .{ .override = header.value };
        } else if (std.ascii.eqlIgnoreCase(header.name, "host")) {
            std_headers.host = .{ .override = header.value };
        } else if (std.ascii.eqlIgnoreCase(header.name, "connection")) {
            std_headers.connection = .{ .override = header.value };
        } else {
            extra_headers.appendAssumeCapacity(header);
        }
    }

    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();

    var req = client.request(request.method, uri, .{
        .redirect_behavior = .not_allowed,
        .keep_alive = false,
        .extra_headers = extra_headers.items,
        .headers = std_headers,
    }) catch |err| return classifyTransportError(allocator, err);
    defer req.deinit();

    if (request.body.len > 0) {
        const mutable_body = try allocator.dupe(u8, request.body);
        defer allocator.free(mutable_body);
        req.sendBodyComplete(mutable_body) catch |err| return classifyTransportError(allocator, err);
    } else if (request.method.requestHasBody()) {
        var empty: [0]u8 = .{};
        req.sendBodyComplete(&empty) catch |err| return classifyTransportError(allocator, err);
    } else {
        req.sendBodiless() catch |err| return classifyTransportError(allocator, err);
    }

    var res = req.receiveHead(&.{}) catch |err| return classifyTransportError(allocator, err);

    const status: u16 = @backingInt(res.head.status);
    if (res.head.content_encoding != .identity) {
        return .{
            .connection_error = .{
                .retryable = false,
                .message = try allocator.dupe(u8, "unsupported content encoding"),
            },
        };
    }

    var request_id: ?[]u8 = null;
    errdefer if (request_id) |v| allocator.free(v);
    var retry_after: ?[]u8 = null;
    errdefer if (retry_after) |v| allocator.free(v);
    var should_retry: ?[]u8 = null;
    errdefer if (should_retry) |v| allocator.free(v);

    var header_iter = res.head.iterateHeaders();
    while (header_iter.next()) |h| {
        const trimmed = std.mem.trim(u8, h.value, " \t");
        if (trimmed.len == 0) continue;
        if (std.ascii.eqlIgnoreCase(h.name, "request-id")) {
            if (request_id == null) request_id = try allocator.dupe(u8, trimmed);
        } else if (std.ascii.eqlIgnoreCase(h.name, "retry-after")) {
            if (retry_after == null) retry_after = try allocator.dupe(u8, trimmed);
        } else if (std.ascii.eqlIgnoreCase(h.name, "stripe-should-retry")) {
            if (should_retry == null) should_retry = try allocator.dupe(u8, trimmed);
        }
    }

    var read_buf: [4096]u8 = undefined;
    const body = res.reader(&read_buf).allocRemaining(
        allocator,
        .limited(request.max_response_bytes),
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => return error.StreamTooLong,
        else => {
            const underlying: anyerror = if (err == error.ReadFailed)
                (if (res.bodyErr()) |body_err| @as(anyerror, body_err) else err)
            else
                err;
            return classifyTransportError(allocator, underlying);
        },
    };
    errdefer allocator.free(body);

    return .{
        .response = .{
            .status = status,
            .body = body,
            .request_id = request_id,
            .retry_after = retry_after,
            .should_retry = should_retry,
        },
    };
}

fn classifyTransportError(allocator: std.mem.Allocator, err: anyerror) anyerror!TransportResult {
    switch (err) {
        error.OutOfMemory, error.Canceled => return err,
        else => {},
    }
    return .{
        .connection_error = .{
            .retryable = isRetryableTransportError(err),
            .timed_out = (err == error.ConnectionTimedOut),
            .message = try allocator.dupe(u8, @errorName(err)),
        },
    };
}

fn isRetryableTransportError(err: anyerror) bool {
    return switch (err) {
        error.ConnectionRefused,
        error.ConnectionTimedOut,
        error.ConnectionResetByPeer,
        error.ConnectionAborted,
        error.NetworkUnreachable,
        error.HostUnreachable,
        error.UnknownHostName,
        error.TemporaryNameServerFailure,
        error.EndOfStream,
        error.HttpConnectionClosing,
        error.ReadFailed,
        error.WriteFailed,
        error.BrokenPipe,
        error.SocketNotConnected,
        => true,
        else => false,
    };
}
