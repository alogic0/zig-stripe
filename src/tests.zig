//! Unit, mock-transport, OOM, and loopback HTTP tests for zig-stripe.

const std = @import("std");
const stripe = @import("root.zig");

fn testSignHeader(
    allocator: std.mem.Allocator,
    payload: []const u8,
    timestamp: i64,
    secret: []const u8,
) ![]u8 {
    const digest = stripe.computeSignatureDigest(payload, timestamp, secret);
    const hex = std.fmt.bytesToHex(digest, .lower);
    return std.fmt.allocPrint(allocator, "t={d},v1={s}", .{ timestamp, hex });
}

fn testFormField(form_body: []const u8, name: []const u8) ?[]const u8 {
    var pairs = std.mem.splitScalar(u8, form_body, '&');
    while (pairs.next()) |pair| {
        const sep = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..sep], name)) return pair[sep + 1 ..];
    }
    return null;
}

fn findHeader(headers: []const std.http.Header, name: []const u8) ?[]const u8 {
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

// ============================================================================
// v0.1.0 Compatibility Tests (preserved intact)
// ============================================================================

test "verifySignature accepts valid signatures and rotated v1 secrets" {
    const payload = "{\"test\":true}";
    const known_digest = stripe.computeSignatureDigest(payload, 1800000000, "whsec_fixture");
    try std.testing.expectEqualStrings(
        "fa13123f96dd1e71353c52336998bb146ac04104527f6c0ea62373c9b5b3e4a4",
        &std.fmt.bytesToHex(known_digest, .lower),
    );

    const header =
        "t=1800000000," ++
        "v0=deadbeef," ++
        "v1=0000000000000000000000000000000000000000000000000000000000000000," ++
        "v1=fa13123f96dd1e71353c52336998bb146ac04104527f6c0ea62373c9b5b3e4a4";

    try std.testing.expect(stripe.verifySignature(payload, header, "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(stripe.verifySignature(payload, header, "whsec_fixture", 1800000300, stripe.default_tolerance_seconds));
    try std.testing.expect(stripe.verifySignature(payload, header, "whsec_fixture", 1799999700, stripe.default_tolerance_seconds));
    const upper_header = "t=1800000000, v1=FA13123F96DD1E71353C52336998BB146AC04104527F6C0EA62373C9B5B3E4A4";
    try std.testing.expect(stripe.verifySignature(payload, upper_header, "whsec_fixture", 1800000000, 0));
}

test "verifySignature rejects expired, future, tampered, bad hex, oversized, and duplicate t headers" {
    const payload = "{\"test\":true}";
    const valid_sig = "fa13123f96dd1e71353c52336998bb146ac04104527f6c0ea62373c9b5b3e4a4";
    const header = "t=1800000000,v1=" ++ valid_sig;

    try std.testing.expect(!stripe.verifySignature(payload ++ " ", header, "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature("{\"test\":false}", header, "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));

    try std.testing.expect(!stripe.verifySignature(payload, header, "whsec_other", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, header, "", 1800000000, stripe.default_tolerance_seconds));

    try std.testing.expect(!stripe.verifySignature(payload, header, "whsec_fixture", 1800000301, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, header, "whsec_fixture", 1799999699, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, header, "whsec_fixture", 1800000001, 0));
    try std.testing.expect(!stripe.verifySignature(payload, header, "whsec_fixture", 1800000000, -1));

    try std.testing.expect(!stripe.verifySignature(payload, header, "whsec_fixture", std.math.maxInt(i64), stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, header, "whsec_fixture", std.math.minInt(i64), stripe.default_tolerance_seconds));
    try std.testing.expect(stripe.verifySignature(payload, header, "whsec_fixture", 1800000000, std.math.maxInt(i64)));

    try std.testing.expect(!stripe.verifySignature(payload, header ++ ",t=1800000000", "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, "t=1799999999," ++ header, "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));

    try std.testing.expect(!stripe.verifySignature(payload, "v1=" ++ valid_sig, "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, "t=,v1=" ++ valid_sig, "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, "t=abc,v1=" ++ valid_sig, "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, "t=+1800000000,v1=" ++ valid_sig, "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, "t=-1800000000,v1=" ++ valid_sig, "whsec_fixture", -1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, "", "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));

    try std.testing.expect(!stripe.verifySignature(payload, "t=1800000000,v1=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, "t=1800000000,v1=" ++ valid_sig[0..62], "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, "t=1800000000,v1=" ++ valid_sig ++ "00", "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
    try std.testing.expect(!stripe.verifySignature(payload, "t=1800000000", "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));

    const mixed = "t=1800000000,v1=not-hex,v1=" ++ valid_sig;
    try std.testing.expect(stripe.verifySignature(payload, mixed, "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));

    const oversized_len = stripe.max_signature_header_bytes + 1;
    const oversized = try std.testing.allocator.alloc(u8, oversized_len);
    defer std.testing.allocator.free(oversized);
    @memset(oversized, ' ');
    @memcpy(oversized[0..header.len], header);
    try std.testing.expect(!stripe.verifySignature(payload, oversized, "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));

    try std.testing.expect(stripe.verifySignature(payload, oversized[0..stripe.max_signature_header_bytes], "whsec_fixture", 1800000000, stripe.default_tolerance_seconds));
}

test "secret key and client config validation enforce mode prefixes" {
    try std.testing.expect(stripe.isValidSecretKey("sk_test_12345", .test_mode));
    try std.testing.expect(stripe.isValidSecretKey("rk_test_12345", .test_mode));
    try std.testing.expect(!stripe.isValidSecretKey("sk_live_12345", .test_mode));
    try std.testing.expect(!stripe.isValidSecretKey("sk_test_", .test_mode));
    try std.testing.expect(!stripe.isValidSecretKey("sk_test_bad\r\n", .test_mode));

    try std.testing.expect(stripe.isValidSecretKey("sk_live_12345", .live_mode));
    try std.testing.expect(stripe.isValidSecretKey("rk_live_12345", .live_mode));
    try std.testing.expect(!stripe.isValidSecretKey("sk_test_12345", .live_mode));

    try std.testing.expect(stripe.isValidWebhookSecret("whsec_abc123"));
    try std.testing.expect(!stripe.isValidWebhookSecret("whsec_"));
    try std.testing.expect(!stripe.isValidWebhookSecret("secret_abc"));

    const good_cfg: stripe.ClientConfig = .{ .secret_key = "sk_test_fixture", .mode = .test_mode };
    try good_cfg.validate();

    const wrong_mode: stripe.ClientConfig = .{ .secret_key = "sk_live_fixture", .mode = .test_mode };
    try std.testing.expectError(error.InvalidSecretKey, wrong_mode.validate());

    const zero_timeout: stripe.ClientConfig = .{ .secret_key = "sk_test_fixture", .timeout_ms = 0 };
    try std.testing.expectError(error.InvalidTimeout, zero_timeout.validate());

    const bad_version: stripe.ClientConfig = .{ .secret_key = "sk_test_fixture", .api_version = "2026\r\nX-Inject: 1" };
    try std.testing.expectError(error.InvalidApiVersion, bad_version.validate());

    const bad_endpoint: stripe.ClientConfig = .{ .secret_key = "sk_test_fixture", .sessions_url = "ftp://api.stripe.com/v1/checkout/sessions" };
    try std.testing.expectError(error.InvalidEndpoint, bad_endpoint.validate());
}

test "encodeCheckoutSessionForm encodes line items, recurring prices, metadata, and special chars" {
    const body = try stripe.encodeCheckoutSessionForm(std.testing.allocator, .{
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
    const setup_body = try stripe.encodeCheckoutSessionForm(std.testing.allocator, .{
        .mode = .setup,
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
    });
    defer std.testing.allocator.free(setup_body);
    try std.testing.expectEqualStrings("setup", testFormField(setup_body, "mode").?);

    try std.testing.expectError(error.EmptyLineItems, stripe.encodeCheckoutSessionForm(std.testing.allocator, .{
        .mode = .payment,
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
    }));

    try std.testing.expectError(error.InvalidLineItem, stripe.encodeCheckoutSessionForm(std.testing.allocator, .{
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
        .line_items = &.{.{
            .quantity = 1,
            .price = "price_123",
            .price_data = .{ .currency = "usd", .unit_amount = 100, .product_name = "Item" },
        }},
    }));

    try std.testing.expectError(error.InvalidLineItem, stripe.encodeCheckoutSessionForm(std.testing.allocator, .{
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
        .line_items = &.{.{ .quantity = 0, .price = "price_123" }},
    }));
    try std.testing.expectError(error.InvalidLineItem, stripe.encodeCheckoutSessionForm(std.testing.allocator, .{
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
        .line_items = &.{.{
            .quantity = 1,
            .price_data = .{ .currency = "usd", .unit_amount = -1, .product_name = "Item" },
        }},
    }));

    try std.testing.expectError(error.InvalidIdempotencyKey, stripe.encodeCheckoutSessionForm(std.testing.allocator, .{
        .mode = .setup,
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
        .idempotency_key = "key\r\nEvil: 1",
    }));

    try std.testing.expectError(error.InvalidMetadata, stripe.encodeCheckoutSessionForm(std.testing.allocator, .{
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

    {
        const env = try stripe.parseEventEnvelope(std.testing.allocator, completed_json);
        defer env.deinit();
        try std.testing.expectEqualStrings("evt_12345", env.id);
        try std.testing.expectEqualStrings("checkout.session.completed", env.event_type);
        try std.testing.expect(!env.livemode);
        try std.testing.expectEqual(@as(?i64, 1800000000), env.created);
        try std.testing.expectEqualStrings("2026-11-18.endive", env.api_version.?);
        try std.testing.expect(env.data_object == .object);
    }

    {
        const event = (try stripe.parseCheckoutEvent(std.testing.allocator, completed_json, .{ .expected_mode = .test_mode })).?;
        defer event.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("evt_12345", event.event_id);
        try std.testing.expectEqual(stripe.CheckoutEventKind.completed, event.kind);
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

    try std.testing.expectError(
        error.ModeMismatch,
        stripe.parseCheckoutEvent(std.testing.allocator, completed_json, .{ .expected_mode = .live_mode }),
    );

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
        const event = (try stripe.parseCheckoutEvent(std.testing.allocator, live_expired_json, .{ .expected_mode = .live_mode })).?;
        defer event.deinit(std.testing.allocator);
        try std.testing.expectEqual(stripe.CheckoutEventKind.expired, event.kind);
        try std.testing.expect(!event.kind.isPaymentSuccess());
        try std.testing.expect(!event.isPaid());
        try std.testing.expect(event.livemode);
        try std.testing.expectEqual(@as(?i64, null), event.amount_total);
        try std.testing.expectEqual(@as(?[]const u8, null), event.currency);
    }

    const non_checkout_json =
        \\{"id":"evt_pi_1","type":"payment_intent.succeeded","livemode":false,"data":{"object":{"id":"pi_1"}}}
    ;
    try std.testing.expect((try stripe.parseCheckoutEvent(std.testing.allocator, non_checkout_json, .{ .expected_mode = .test_mode })) == null);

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
        const event = (try stripe.parseCheckoutEvent(std.testing.allocator, async_failed_json, .{})).?;
        defer event.deinit(std.testing.allocator);
        try std.testing.expectEqual(stripe.CheckoutEventKind.async_payment_failed, event.kind);
        try std.testing.expect(!event.isPaid());
        try std.testing.expectEqualStrings("eur", event.currency.?);
    }
}

test "parseCheckoutEvent rejects inconsistent or malformed event payloads" {
    const bad_cases = [_][]const u8{
        \\{"id":"bad_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"checkout.session","livemode":false,"mode":"payment"}}}
        ,
        \\{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_live_1","object":"checkout.session","livemode":false,"mode":"payment"}}}
        ,
        \\{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"checkout.session","livemode":true,"mode":"payment"}}}
        ,
        \\{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"payment_intent","livemode":false,"mode":"payment"}}}
        ,
        \\{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"checkout.session","livemode":false,"mode":"payment","metadata":{"count":42}}}}
        ,
        \\{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"checkout.session","livemode":false,"mode":"invalid_mode"}}}
        ,
    };

    for (bad_cases) |raw| {
        try std.testing.expectError(
            if (std.mem.indexOf(u8, raw, "\"bad_1\"") != null) error.InvalidEventEnvelope else error.InvalidCheckoutEvent,
            stripe.parseCheckoutEvent(std.testing.allocator, raw, .{}),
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

    const req_spec: stripe.CheckoutSessionRequest = .{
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

        const session = try stripe.createCheckoutSession(allocator, io, .{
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

        const session = try stripe.createCheckoutSession(allocator, io, .{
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
            stripe.default_api_version,
        });
        defer _ = peer.cancel(io) catch {};

        try std.testing.expectError(
            error.StripeSessionMismatch,
            stripe.createCheckoutSession(allocator, io, .{
                .secret_key = "sk_test_fixture",
                .mode = .test_mode,
                .sessions_url = endpoint,
            }, req_spec),
        );
        try peer.await(io);
    }

    {
        var peer = try io.concurrent(FixtureServer.serveSlow, .{ io, &listener });
        defer _ = peer.cancel(io) catch {};

        try std.testing.expectError(
            error.StripeTimeout,
            stripe.createCheckoutSession(allocator, io, .{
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
            const form_body = try stripe.encodeCheckoutSessionForm(allocator, .{
                .success_url = "https://example.test/ok",
                .cancel_url = "https://example.test/cancel",
                .client_reference_id = "ord_1",
                .metadata = &.{.{ .key = "k1", .value = "v1" }},
                .line_items = &.{.{
                    .quantity = 1,
                    .price_data = .{ .currency = "usd", .unit_amount = 100, .product_name = "Pack" },
                }},
            });
            allocator.free(form_body);

            const sig_header = try testSignHeader(allocator, ctx.raw, 1800000000, "whsec_oom");
            defer allocator.free(sig_header);
            try std.testing.expect(stripe.verifySignature(ctx.raw, sig_header, "whsec_oom", 1800000000, stripe.default_tolerance_seconds));

            const event = (try stripe.parseCheckoutEvent(allocator, ctx.raw, .{ .expected_mode = .test_mode })).?;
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

// ============================================================================
// v0.2.0 Tests: Generic Stripe V1 Form Encoder
// ============================================================================

test "encodeFormJson and encodeFormValue encode nested Stripe V1 syntax and edge cases" {
    const allocator = std.testing.allocator;

    // Empty object -> empty string
    {
        const encoded = try stripe.encodeFormJson(allocator, "{}");
        defer allocator.free(encoded);
        try std.testing.expectEqualStrings("", encoded);
    }

    // Complex nested object: objects, arrays, nested arrays, bools, nulls, numbers, special chars
    {
        const raw_json =
            \\{
            \\  "amount": 2500,
            \\  "currency": "usd",
            \\  "confirm": true,
            \\  "capture_method": "automatic",
            \\  "off_session": false,
            \\  "description": null,
            \\  "tax_rate": 8.25,
            \\  "metadata": {
            \\    "note": "hello world & friends",
            \\    "skip_me": null,
            \\    "safe": "a-b_c.d~e[0]"
            \\  },
            \\  "items": [
            \\    {"price": "price_1", "quantity": 2},
            \\    {"price": "price_2", "quantity": 1}
            \\  ],
            \\  "matrix": [[1, 2], [3]],
            \\  "empty_obj": {},
            \\  "empty_arr": []
            \\}
        ;
        const encoded = try stripe.encodeFormJson(allocator, raw_json);
        defer allocator.free(encoded);

        try std.testing.expectEqualStrings(
            "amount=2500" ++
                "&currency=usd" ++
                "&confirm=true" ++
                "&capture_method=automatic" ++
                "&off_session=false" ++
                "&tax_rate=8.25" ++
                "&metadata[note]=hello+world+%26+friends" ++
                "&metadata[safe]=a-b_c.d~e[0]" ++
                "&items[0][price]=price_1" ++
                "&items[0][quantity]=2" ++
                "&items[1][price]=price_2" ++
                "&items[1][quantity]=1" ++
                "&matrix[0][0]=1" ++
                "&matrix[0][1]=2" ++
                "&matrix[1][0]=3",
            encoded,
        );
    }

    // number_string and negative integer in direct std.json.Value
    {
        var obj: std.json.ObjectMap = .empty;
        defer obj.deinit(allocator);
        try obj.put(allocator, "huge", .{ .number_string = "99999999999999999999999" });
        try obj.put(allocator, "neg", .{ .integer = -42 });
        try obj.put(allocator, "nil", .null);

        const encoded = try stripe.encodeFormValue(allocator, .{ .object = obj });
        defer allocator.free(encoded);
        try std.testing.expectEqualStrings("huge=99999999999999999999999&neg=-42", encoded);
    }

    // Non-object roots return error.ExpectedJsonObject
    for ([_][]const u8{ "[]", "123", "\"hello\"", "true", "null" }) |non_obj| {
        try std.testing.expectError(error.ExpectedJsonObject, stripe.encodeFormJson(allocator, non_obj));
    }

    // Non-finite float rejected
    {
        var obj: std.json.ObjectMap = .empty;
        defer obj.deinit(allocator);
        try obj.put(allocator, "bad", .{ .float = std.math.nan(f64) });
        try std.testing.expectError(error.InvalidFormValue, stripe.encodeFormValue(allocator, .{ .object = obj }));
    }

    // Excessive nesting depth rejected cleanly
    {
        var deep_json: std.ArrayList(u8) = .empty;
        defer deep_json.deinit(allocator);
        for (0..66) |_| try deep_json.appendSlice(allocator, "{\"a\":");
        try deep_json.appendSlice(allocator, "1");
        for (0..66) |_| try deep_json.append(allocator, '}');
        try std.testing.expectError(error.FormDepthExceeded, stripe.encodeFormJson(allocator, deep_json.items));
    }
}

// ============================================================================
// v0.2.0 Tests: Retry & Backoff Policy
// ============================================================================

test "shouldRetry honors Stripe-Should-Retry header, status codes, connection errors, and max retries" {
    const cfg: stripe.RetryConfig = .{ .max_network_retries = 2 };

    // Stripe-Should-Retry: true overrides non-retryable status (e.g. 400 or 200)
    try std.testing.expect(stripe.shouldRetry(.{ .response = .{
        .status = 400,
        .body = &.{},
        .should_retry = @constCast("true"),
    } }, 0, cfg));

    // Stripe-Should-Retry: false overrides retryable 500 or 409
    try std.testing.expect(!stripe.shouldRetry(.{ .response = .{
        .status = 500,
        .body = &.{},
        .should_retry = @constCast("false"),
    } }, 0, cfg));
    try std.testing.expect(!stripe.shouldRetry(.{ .response = .{
        .status = 409,
        .body = &.{},
        .should_retry = @constCast("FALSE"),
    } }, 0, cfg));

    // Without header: 409 and >= 500 retry; 200, 400, 402, 429 do not
    try std.testing.expect(stripe.shouldRetry(.{ .response = .{ .status = 409, .body = &.{} } }, 0, cfg));
    try std.testing.expect(stripe.shouldRetry(.{ .response = .{ .status = 500, .body = &.{} } }, 0, cfg));
    try std.testing.expect(stripe.shouldRetry(.{ .response = .{ .status = 503, .body = &.{} } }, 1, cfg));
    try std.testing.expect(!stripe.shouldRetry(.{ .response = .{ .status = 200, .body = &.{} } }, 0, cfg));
    try std.testing.expect(!stripe.shouldRetry(.{ .response = .{ .status = 400, .body = &.{} } }, 0, cfg));
    try std.testing.expect(!stripe.shouldRetry(.{ .response = .{ .status = 402, .body = &.{} } }, 0, cfg));
    try std.testing.expect(!stripe.shouldRetry(.{ .response = .{ .status = 429, .body = &.{} } }, 0, cfg));

    // Unknown header value falls back to status check
    try std.testing.expect(stripe.shouldRetry(.{ .response = .{
        .status = 502,
        .body = &.{},
        .should_retry = @constCast("maybe"),
    } }, 0, cfg));

    // Connection errors respect retryable flag
    try std.testing.expect(stripe.shouldRetry(.{ .connection_error = .{ .retryable = true } }, 0, cfg));
    try std.testing.expect(!stripe.shouldRetry(.{ .connection_error = .{ .retryable = false } }, 0, cfg));

    // Exhausted retries never retry
    try std.testing.expect(!stripe.shouldRetry(.{ .response = .{
        .status = 500,
        .body = &.{},
        .should_retry = @constCast("true"),
    } }, 2, cfg));
    try std.testing.expect(!stripe.shouldRetry(.{ .connection_error = .{ .retryable = true } }, 2, cfg));
}

test "backoffSeconds follows Stripe schedule, jitter, and Retry-After bounds" {
    // Base schedule with random_unit = 1.0 -> full base delay: 0.5, 1, 2, 4, 5, 5
    try std.testing.expectEqual(@as(f64, 0.5), stripe.backoffSeconds(1, 1.0, null));
    try std.testing.expectEqual(@as(f64, 1.0), stripe.backoffSeconds(2, 1.0, null));
    try std.testing.expectEqual(@as(f64, 2.0), stripe.backoffSeconds(3, 1.0, null));
    try std.testing.expectEqual(@as(f64, 4.0), stripe.backoffSeconds(4, 1.0, null));
    try std.testing.expectEqual(@as(f64, 5.0), stripe.backoffSeconds(5, 1.0, null));
    try std.testing.expectEqual(@as(f64, 5.0), stripe.backoffSeconds(9, 1.0, null));

    // Jitter floor of 0.5 seconds when random_unit = 0.0
    try std.testing.expectEqual(@as(f64, 0.5), stripe.backoffSeconds(1, 0.0, null));
    try std.testing.expectEqual(@as(f64, 0.5), stripe.backoffSeconds(2, 0.0, null));
    try std.testing.expectEqual(@as(f64, 1.0), stripe.backoffSeconds(3, 0.0, null));
    try std.testing.expectEqual(@as(f64, 2.0), stripe.backoffSeconds(4, 0.0, null));
    try std.testing.expectEqual(@as(f64, 2.5), stripe.backoffSeconds(5, 0.0, null));

    // Mid jitter random_unit = 0.5 -> base * 0.75
    try std.testing.expectEqual(@as(f64, 1.5), stripe.backoffSeconds(3, 0.5, null));
    try std.testing.expectEqual(@as(f64, 3.0), stripe.backoffSeconds(4, 0.5, null));

    // Retry-After within 1..=60 overrides smaller backoff
    try std.testing.expectEqual(@as(f64, 1.0), stripe.backoffSeconds(1, 0.0, "1"));
    try std.testing.expectEqual(@as(f64, 12.0), stripe.backoffSeconds(2, 1.0, " 12 "));
    try std.testing.expectEqual(@as(f64, 60.0), stripe.backoffSeconds(1, 0.0, "60"));
    // Does not shrink backoff when computed backoff is already larger
    try std.testing.expectEqual(@as(f64, 4.0), stripe.backoffSeconds(4, 1.0, "2"));

    // Out-of-range or non-integer Retry-After headers are ignored
    try std.testing.expectEqual(@as(f64, 0.5), stripe.backoffSeconds(1, 0.0, "0"));
    try std.testing.expectEqual(@as(f64, 0.5), stripe.backoffSeconds(1, 0.0, "-5"));
    try std.testing.expectEqual(@as(f64, 0.5), stripe.backoffSeconds(1, 0.0, "61"));
    try std.testing.expectEqual(@as(f64, 0.5), stripe.backoffSeconds(1, 0.0, "Wed, 21 Oct 2026 07:28:00 GMT"));
}

// ============================================================================
// v0.2.0 Tests: Pluggable Transport, V1Client, Retries, and Error Parsing
// ============================================================================

const ScriptedAttempt = union(enum) {
    response: struct {
        status: u16,
        body: []const u8,
        request_id: ?[]const u8 = null,
        retry_after: ?[]const u8 = null,
        should_retry: ?[]const u8 = null,
    },
    connection_error: struct {
        retryable: bool = true,
        message: ?[]const u8 = null,
        timed_out: bool = false,
    },
};

const RecordedRequest = struct {
    method: std.http.Method,
    url: []u8,
    body: []u8,
    authorization: ?[]u8 = null,
    idempotency_key: ?[]u8 = null,
    stripe_version: ?[]u8 = null,
    content_type: ?[]u8 = null,

    fn deinit(self: *RecordedRequest, allocator: std.mem.Allocator) void {
        allocator.free(self.url);
        allocator.free(self.body);
        if (self.authorization) |v| allocator.free(v);
        if (self.idempotency_key) |v| allocator.free(v);
        if (self.stripe_version) |v| allocator.free(v);
        if (self.content_type) |v| allocator.free(v);
    }
};

const MockTransport = struct {
    allocator: std.mem.Allocator,
    script: []const ScriptedAttempt,
    cursor: usize = 0,
    recorded: std.ArrayList(RecordedRequest) = .empty,

    fn deinit(self: *MockTransport) void {
        for (self.recorded.items) |*item| item.deinit(self.allocator);
        self.recorded.deinit(self.allocator);
    }

    fn transport(self: *MockTransport) stripe.Transport {
        return .{
            .context = @ptrCast(self),
            .send = send,
        };
    }

    fn send(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        _: std.Io,
        request: stripe.HttpRequest,
    ) anyerror!stripe.TransportResult {
        const self: *MockTransport = @ptrCast(@alignCast(ctx));

        {
            const url = try self.allocator.dupe(u8, request.url);
            errdefer self.allocator.free(url);
            const body_copy = try self.allocator.dupe(u8, request.body);
            errdefer self.allocator.free(body_copy);

            var rec: RecordedRequest = .{
                .method = request.method,
                .url = url,
                .body = body_copy,
            };
            errdefer {
                if (rec.authorization) |v| self.allocator.free(v);
                if (rec.idempotency_key) |v| self.allocator.free(v);
                if (rec.stripe_version) |v| self.allocator.free(v);
                if (rec.content_type) |v| self.allocator.free(v);
            }
            if (findHeader(request.headers, "Authorization")) |v| rec.authorization = try self.allocator.dupe(u8, v);
            if (findHeader(request.headers, "Idempotency-Key")) |v| rec.idempotency_key = try self.allocator.dupe(u8, v);
            if (findHeader(request.headers, "Stripe-Version")) |v| rec.stripe_version = try self.allocator.dupe(u8, v);
            if (findHeader(request.headers, "Content-Type")) |v| rec.content_type = try self.allocator.dupe(u8, v);
            try self.recorded.append(self.allocator, rec);
        }

        if (self.cursor >= self.script.len) return error.UnexpectedExtraAttempt;
        const step = self.script[self.cursor];
        self.cursor += 1;

        return switch (step) {
            .response => |r| blk: {
                const body = try allocator.dupe(u8, r.body);
                errdefer allocator.free(body);
                const req_id = if (r.request_id) |v| try allocator.dupe(u8, v) else null;
                errdefer if (req_id) |v| allocator.free(v);
                const retry_after = if (r.retry_after) |v| try allocator.dupe(u8, v) else null;
                errdefer if (retry_after) |v| allocator.free(v);
                const should_retry = if (r.should_retry) |v| try allocator.dupe(u8, v) else null;
                errdefer if (should_retry) |v| allocator.free(v);
                break :blk .{ .response = .{
                    .status = r.status,
                    .body = body,
                    .request_id = req_id,
                    .retry_after = retry_after,
                    .should_retry = should_retry,
                } };
            },
            .connection_error => |c| .{ .connection_error = .{
                .retryable = c.retryable,
                .timed_out = c.timed_out,
                .message = if (c.message) |v| try allocator.dupe(u8, v) else null,
            } },
        };
    }
};

const DeterministicRetryState = struct {
    random_values: []const f64,
    random_cursor: usize = 0,
    sleeps: std.ArrayList(f64) = .empty,
    allocator: std.mem.Allocator,

    fn deinit(self: *DeterministicRetryState) void {
        self.sleeps.deinit(self.allocator);
    }

    fn hooks(self: *DeterministicRetryState) stripe.RetryHooks {
        return .{
            .context = @ptrCast(self),
            .uniform = uniform,
            .sleep = sleep,
        };
    }

    fn uniform(ctx: *anyopaque, _: std.Io) anyerror!f64 {
        const self: *DeterministicRetryState = @ptrCast(@alignCast(ctx));
        const idx = @min(self.random_cursor, self.random_values.len - 1);
        self.random_cursor += 1;
        return self.random_values[idx];
    }

    fn sleep(ctx: *anyopaque, _: std.Io, seconds: f64) anyerror!void {
        const self: *DeterministicRetryState = @ptrCast(@alignCast(ctx));
        try self.sleeps.append(self.allocator, seconds);
    }
};

test "ClientConfig supports custom Transport in createCheckoutSession" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const script = [_]ScriptedAttempt{
        .{ .response = .{
            .status = 200,
            .body =
            \\{"id":"cs_test_custom","url":"https://checkout.stripe.com/c/pay/cs_test_custom","livemode":false,"mode":"payment","amount_total":1500,"currency":"usd"}
            ,
        } },
    };
    var mock: MockTransport = .{ .allocator = allocator, .script = &script };
    defer mock.deinit();

    const session = try stripe.createCheckoutSession(allocator, io, .{
        .secret_key = "sk_test_custom",
        .mode = .test_mode,
        .transport = mock.transport(),
    }, .{
        .mode = .payment,
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
        .idempotency_key = "checkout-idem-1",
        .line_items = &.{.{ .quantity = 1, .price = "price_abc" }},
        .expected_amount_total = 1500,
        .expected_currency = "usd",
    });
    defer session.deinit(allocator);

    try std.testing.expectEqualStrings("cs_test_custom", session.id);
    try std.testing.expectEqual(@as(usize, 1), mock.recorded.items.len);
    try std.testing.expectEqualStrings("https://api.stripe.com/v1/checkout/sessions", mock.recorded.items[0].url);
    try std.testing.expectEqualStrings("Bearer sk_test_custom", mock.recorded.items[0].authorization.?);
    try std.testing.expectEqualStrings("checkout-idem-1", mock.recorded.items[0].idempotency_key.?);
    try std.testing.expectEqualStrings("application/x-www-form-urlencoded", mock.recorded.items[0].content_type.?);

    // Connection failure mapping for custom transport in createCheckoutSession
    const timeout_script = [_]ScriptedAttempt{
        .{ .connection_error = .{ .retryable = true, .timed_out = true, .message = "deadline" } },
    };
    var timeout_mock: MockTransport = .{ .allocator = allocator, .script = &timeout_script };
    defer timeout_mock.deinit();
    try std.testing.expectError(error.StripeTimeout, stripe.createCheckoutSession(allocator, io, .{
        .secret_key = "sk_test_custom",
        .mode = .test_mode,
        .transport = timeout_mock.transport(),
    }, .{
        .mode = .setup,
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
    }));

    const conn_script = [_]ScriptedAttempt{
        .{ .connection_error = .{ .retryable = false, .timed_out = false, .message = "tls error" } },
    };
    var conn_mock: MockTransport = .{ .allocator = allocator, .script = &conn_script };
    defer conn_mock.deinit();
    try std.testing.expectError(error.StripeSessionUnavailable, stripe.createCheckoutSession(allocator, io, .{
        .secret_key = "sk_test_custom",
        .mode = .test_mode,
        .transport = conn_mock.transport(),
    }, .{
        .mode = .setup,
        .success_url = "https://example.test/ok",
        .cancel_url = "https://example.test/cancel",
    }));
}

test "V1Config validates endpoints, keys, modes, and header safety strictly" {
    // Valid defaults with optional mode = null
    try (stripe.V1Config{ .secret_key = "sk_test_any_key" }).validate();
    // Valid loopback HTTP URLs
    try (stripe.V1Config{ .secret_key = "sk_test_1", .api_base_url = "http://127.0.0.1:12111" }).validate();
    try (stripe.V1Config{ .secret_key = "sk_test_1", .api_base_url = "http://localhost:8080" }).validate();
    try (stripe.V1Config{ .secret_key = "sk_test_1", .api_base_url = "http://[::1]:8080" }).validate();
    // Valid mode enforcement
    try (stripe.V1Config{ .secret_key = "sk_live_1", .mode = .live_mode }).validate();
    try (stripe.V1Config{ .secret_key = "rk_test_1", .mode = .test_mode }).validate();

    // Non-loopback plaintext HTTP rejected
    try std.testing.expectError(
        error.InvalidEndpoint,
        (stripe.V1Config{ .secret_key = "sk_test_1", .api_base_url = "http://api.stripe.com" }).validate(),
    );
    try std.testing.expectError(
        error.InvalidEndpoint,
        (stripe.V1Config{ .secret_key = "sk_test_1", .api_base_url = "http://127.0.0.1.evil.test" }).validate(),
    );
    // Embedded credentials or query/CRLF rejected
    try std.testing.expectError(
        error.InvalidEndpoint,
        (stripe.V1Config{ .secret_key = "sk_test_1", .api_base_url = "https://user:pass@api.stripe.com" }).validate(),
    );
    try std.testing.expectError(
        error.InvalidEndpoint,
        (stripe.V1Config{ .secret_key = "sk_test_1", .api_base_url = "https://api.stripe.com?x=1" }).validate(),
    );
    try std.testing.expectError(
        error.InvalidEndpoint,
        (stripe.V1Config{ .secret_key = "sk_test_1", .api_base_url = "https://api.stripe.com\r\nX: 1" }).validate(),
    );
    // Secret key validation (empty, CRLF, or mode mismatch)
    try std.testing.expectError(error.InvalidSecretKey, (stripe.V1Config{ .secret_key = "" }).validate());
    try std.testing.expectError(error.InvalidSecretKey, (stripe.V1Config{ .secret_key = "sk_test_\r\n" }).validate());
    try std.testing.expectError(error.InvalidSecretKey, (stripe.V1Config{ .secret_key = "sk_live_1", .mode = .test_mode }).validate());
    try std.testing.expectError(error.InvalidApiVersion, (stripe.V1Config{ .secret_key = "sk_test_1", .api_version = "2026\nBad" }).validate());
}

test "V1Client retries transient errors with deterministic backoff and reuses Idempotency-Key" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const script = [_]ScriptedAttempt{
        .{ .connection_error = .{ .retryable = true, .message = "ConnectionResetByPeer" } },
        .{ .response = .{
            .status = 503,
            .body = "{\"error\":{\"type\":\"api_error\",\"message\":\"temporarily unavailable\"}}",
            .request_id = "req_retry_1",
            .retry_after = "3",
        } },
        .{ .response = .{
            .status = 200,
            .body = "{\"id\":\"cus_123\",\"object\":\"customer\",\"email\":\"ada@example.test\"}",
            .request_id = "req_ok_2",
        } },
    };
    var mock: MockTransport = .{ .allocator = allocator, .script = &script };
    defer mock.deinit();

    var retry_state: DeterministicRetryState = .{
        .allocator = allocator,
        .random_values = &.{ 0.0, 1.0 },
    };
    defer retry_state.deinit();

    const client = try stripe.V1Client.init(.{
        .secret_key = "sk_test_v1",
        .mode = .test_mode,
        .api_base_url = "https://api.stripe.com/",
        .api_version = "2026-11-18.endive",
        .max_network_retries = 2,
        .transport = mock.transport(),
        .retry_hooks = retry_state.hooks(),
    });

    const params_parsed = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        "{\"email\":\"ada@example.test\",\"metadata\":{\"tier\":\"pro\"}}",
        .{},
    );
    defer params_parsed.deinit();

    var result = try client.createCustomer(allocator, io, params_parsed.value, null);
    defer result.deinit(allocator);

    try std.testing.expect(result == .ok);
    try std.testing.expectEqual(@as(u16, 200), result.ok.status);
    try std.testing.expectEqualStrings("req_ok_2", result.ok.request_id.?);
    try std.testing.expectEqualStrings("cus_123", result.ok.value().object.get("id").?.string);

    // 3 total attempts, 2 deterministic sleeps: [0.5, 3.0 (from Retry-After)]
    try std.testing.expectEqual(@as(usize, 3), mock.recorded.items.len);
    try std.testing.expectEqual(@as(usize, 2), retry_state.sleeps.items.len);
    try std.testing.expectEqual(@as(f64, 0.5), retry_state.sleeps.items[0]);
    try std.testing.expectEqual(@as(f64, 3.0), retry_state.sleeps.items[1]);

    // Auto-generated UUIDv4 Idempotency-Key MUST be identical across all 3 attempts!
    const key0 = mock.recorded.items[0].idempotency_key.?;
    try std.testing.expectEqual(@as(usize, 36), key0.len);
    try std.testing.expectEqualStrings(key0, mock.recorded.items[1].idempotency_key.?);
    try std.testing.expectEqualStrings(key0, mock.recorded.items[2].idempotency_key.?);

    // URL normalized (trailing slash trimmed) and form body encoded properly
    try std.testing.expectEqualStrings("https://api.stripe.com/v1/customers", mock.recorded.items[0].url);
    try std.testing.expectEqualStrings(
        "email=ada%40example.test&metadata[tier]=pro",
        mock.recorded.items[0].body,
    );
}

test "V1Client parses structured ApiError, handles PaymentIntent, SetupIntent, CheckoutSession, and connection errors" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    // 1. CardError (402) with decline_code and param (not retried)
    {
        const script = [_]ScriptedAttempt{
            .{ .response = .{
                .status = 402,
                .request_id = "req_card_declined",
                .body =
                \\{"error":{"type":"card_error","code":"card_declined","decline_code":"insufficient_funds","message":"Your card has insufficient funds.","param":"payment_method"}}
                ,
            } },
        };
        var mock: MockTransport = .{ .allocator = allocator, .script = &script };
        defer mock.deinit();

        const client = try stripe.V1Client.init(.{
            .secret_key = "sk_test_pi",
            .transport = mock.transport(),
        });

        const params = try std.json.parseFromSlice(std.json.Value, allocator, "{\"amount\":5000,\"currency\":\"usd\"}", .{});
        defer params.deinit();

        var res = try client.createPaymentIntent(allocator, io, params.value, "pi-idem-1");
        defer res.deinit(allocator);

        try std.testing.expect(res == .api_error);
        try std.testing.expectEqual(@as(u16, 402), res.api_error.status);
        try std.testing.expectEqual(stripe.ApiErrorKind.card_error, res.api_error.kind);
        try std.testing.expectEqualStrings("req_card_declined", res.api_error.request_id.?);
        try std.testing.expectEqualStrings("card_error", res.api_error.error_type.?);
        try std.testing.expectEqualStrings("card_declined", res.api_error.code.?);
        try std.testing.expectEqualStrings("insufficient_funds", res.api_error.decline_code.?);
        try std.testing.expectEqualStrings("Your card has insufficient funds.", res.api_error.message.?);
        try std.testing.expectEqualStrings("payment_method", res.api_error.param.?);
        try std.testing.expectEqual(@as(usize, 1), mock.recorded.items.len);
        try std.testing.expectEqualStrings("https://api.stripe.com/v1/payment_intents", mock.recorded.items[0].url);
        try std.testing.expectEqualStrings("pi-idem-1", mock.recorded.items[0].idempotency_key.?);
    }

    // 2. SetupIntent + Stripe-Should-Retry: false stops retries on 500
    {
        const script = [_]ScriptedAttempt{
            .{ .response = .{
                .status = 500,
                .request_id = "req_no_retry",
                .should_retry = "false",
                .body = "{\"error\":{\"type\":\"api_error\",\"message\":\"internal\"}}",
            } },
        };
        var mock: MockTransport = .{ .allocator = allocator, .script = &script };
        defer mock.deinit();

        const client = try stripe.V1Client.init(.{
            .secret_key = "sk_test_si",
            .max_network_retries = 3,
            .transport = mock.transport(),
        });

        const params = try std.json.parseFromSlice(std.json.Value, allocator, "{\"customer\":\"cus_1\"}", .{});
        defer params.deinit();

        var res = try client.createSetupIntent(allocator, io, params.value, "si-idem-1");
        defer res.deinit(allocator);

        try std.testing.expect(res == .api_error);
        try std.testing.expectEqual(stripe.ApiErrorKind.api_error, res.api_error.kind);
        try std.testing.expectEqual(@as(usize, 1), mock.recorded.items.len);
        try std.testing.expectEqualStrings("https://api.stripe.com/v1/setup_intents", mock.recorded.items[0].url);
    }

    // 3. Invalid non-JSON response on 200 -> .api_error with .invalid_response
    {
        const script = [_]ScriptedAttempt{
            .{ .response = .{ .status = 200, .body = "<html>bad gateway</html>" } },
        };
        var mock: MockTransport = .{ .allocator = allocator, .script = &script };
        defer mock.deinit();

        const client = try stripe.V1Client.init(.{ .secret_key = "sk_test_badjson", .transport = mock.transport() });
        var res = try client.postForm(allocator, io, "/v1/customers", "email=a%40b.test", "k1");
        defer res.deinit(allocator);

        try std.testing.expect(res == .api_error);
        try std.testing.expectEqual(stripe.ApiErrorKind.invalid_response, res.api_error.kind);
        try std.testing.expectEqualStrings("<html>bad gateway</html>", res.api_error.raw_body);
    }

    // 4. Exhausted connection errors -> .connection_error
    {
        const script = [_]ScriptedAttempt{
            .{ .connection_error = .{ .retryable = true, .message = "timeout 1", .timed_out = true } },
            .{ .connection_error = .{ .retryable = true, .message = "timeout 2", .timed_out = true } },
        };
        var mock: MockTransport = .{ .allocator = allocator, .script = &script };
        defer mock.deinit();

        var retry_state: DeterministicRetryState = .{
            .allocator = allocator,
            .random_values = &.{0.5},
        };
        defer retry_state.deinit();

        const client = try stripe.V1Client.init(.{
            .secret_key = "sk_test_conn",
            .max_network_retries = 1,
            .transport = mock.transport(),
            .retry_hooks = retry_state.hooks(),
        });

        var res = try client.postForm(allocator, io, "/v1/customers", "", "k-conn");
        defer res.deinit(allocator);

        try std.testing.expect(res == .connection_error);
        try std.testing.expect(res.connection_error.retryable);
        try std.testing.expect(res.connection_error.timed_out);
        try std.testing.expectEqualStrings("timeout 2", res.connection_error.message.?);
        try std.testing.expectEqual(@as(usize, 2), mock.recorded.items.len);
        try std.testing.expectEqual(@as(usize, 1), retry_state.sleeps.items.len);
    }

    // 5. V1Client.createCheckoutSession retries 409 then succeeds
    {
        const script = [_]ScriptedAttempt{
            .{ .response = .{
                .status = 409,
                .body = "{\"error\":{\"type\":\"idempotency_error\",\"message\":\"lock timeout\"}}",
            } },
            .{ .response = .{
                .status = 200,
                .body =
                \\{"id":"cs_test_v1retry","url":"https://checkout.stripe.com/c/pay/cs_test_v1retry","livemode":false,"mode":"setup"}
                ,
            } },
        };
        var mock: MockTransport = .{ .allocator = allocator, .script = &script };
        defer mock.deinit();

        var retry_state: DeterministicRetryState = .{
            .allocator = allocator,
            .random_values = &.{0.2},
        };
        defer retry_state.deinit();

        const client = try stripe.V1Client.init(.{
            .secret_key = "sk_test_cs",
            .mode = .test_mode,
            .max_network_retries = 2,
            .transport = mock.transport(),
            .retry_hooks = retry_state.hooks(),
        });

        const session = try client.createCheckoutSession(allocator, io, .{
            .mode = .setup,
            .success_url = "https://example.test/ok",
            .cancel_url = "https://example.test/cancel",
            .idempotency_key = "cs-retry-key",
        });
        defer session.deinit(allocator);

        try std.testing.expectEqualStrings("cs_test_v1retry", session.id);
        try std.testing.expectEqual(@as(usize, 2), mock.recorded.items.len);
        try std.testing.expectEqualStrings("cs-retry-key", mock.recorded.items[0].idempotency_key.?);
        try std.testing.expectEqualStrings("cs-retry-key", mock.recorded.items[1].idempotency_key.?);
    }

    // 6. Invalid paths / idempotency keys rejected before transport call
    {
        var mock: MockTransport = .{ .allocator = allocator, .script = &.{} };
        defer mock.deinit();
        const client = try stripe.V1Client.init(.{ .secret_key = "sk_test_path", .transport = mock.transport() });

        try std.testing.expectError(error.InvalidPath, client.postForm(allocator, io, "v1/customers", "", null));
        try std.testing.expectError(error.InvalidPath, client.postForm(allocator, io, "//evil.test/v1", "", null));
        try std.testing.expectError(error.InvalidPath, client.postForm(allocator, io, "/v1/customers\r\nX: 1", "", null));
        try std.testing.expectError(error.InvalidIdempotencyKey, client.postForm(allocator, io, "/v1/customers", "", "bad\r\nkey"));
        try std.testing.expectEqual(@as(usize, 0), mock.recorded.items.len);
    }
}

test "V1Client works end-to-end against loopback HTTP server with default transport and retries" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const LoopbackServer = struct {
        fn serveTwo(server_io: std.Io, listener: *std.Io.net.Server) !void {
            // Attempt 1: return 500 with Request-Id and Retry-After
            {
                const stream = try listener.accept(server_io);
                defer stream.close(server_io);
                var rb: [4096]u8 = undefined;
                var wb: [4096]u8 = undefined;
                var reader = stream.reader(server_io, &rb);
                var writer = stream.writer(server_io, &wb);
                var http_server = std.http.Server.init(&reader.interface, &writer.interface);
                var req = try http_server.receiveHead();
                const req_body = try (try req.readerExpectContinue(&.{})).allocRemaining(std.testing.allocator, .limited(4096));
                defer std.testing.allocator.free(req_body);
                try req.respond("{\"error\":{\"type\":\"api_error\",\"message\":\"retry me\"}}", .{
                    .status = .internal_server_error,
                    .keep_alive = false,
                    .extra_headers = &.{
                        .{ .name = "Request-Id", .value = "req_loop_1" },
                        .{ .name = "Retry-After", .value = "1" },
                    },
                });
            }
            // Attempt 2: return 200 OK with Request-Id
            {
                const stream = try listener.accept(server_io);
                defer stream.close(server_io);
                var rb: [4096]u8 = undefined;
                var wb: [4096]u8 = undefined;
                var reader = stream.reader(server_io, &rb);
                var writer = stream.writer(server_io, &wb);
                var http_server = std.http.Server.init(&reader.interface, &writer.interface);
                var req = try http_server.receiveHead();
                const req_body = try (try req.readerExpectContinue(&.{})).allocRemaining(std.testing.allocator, .limited(4096));
                defer std.testing.allocator.free(req_body);
                if (!std.mem.eql(u8, req_body, "email=loop%40example.test")) {
                    try req.respond("{\"error\":{\"message\":\"bad body\"}}", .{ .status = .bad_request, .keep_alive = false });
                    return;
                }
                try req.respond("{\"id\":\"cus_loop_ok\",\"object\":\"customer\"}", .{
                    .status = .ok,
                    .keep_alive = false,
                    .extra_headers = &.{
                        .{ .name = "Request-Id", .value = "req_loop_2" },
                    },
                });
            }
        }
    };

    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const base_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer allocator.free(base_url);

    var retry_state: DeterministicRetryState = .{
        .allocator = allocator,
        .random_values = &.{0.5},
    };
    defer retry_state.deinit();

    var peer = try io.concurrent(LoopbackServer.serveTwo, .{ io, &listener });
    defer _ = peer.cancel(io) catch {};

    const client = try stripe.V1Client.init(.{
        .secret_key = "sk_test_loopback",
        .mode = .test_mode,
        .api_base_url = base_url,
        .max_network_retries = 2,
        .retry_hooks = retry_state.hooks(),
    });

    const params = try std.json.parseFromSlice(std.json.Value, allocator, "{\"email\":\"loop@example.test\"}", .{});
    defer params.deinit();

    var result = try client.createCustomer(allocator, io, params.value, "idem-loop-1");
    defer result.deinit(allocator);
    try peer.await(io);

    try std.testing.expect(result == .ok);
    try std.testing.expectEqual(@as(u16, 200), result.ok.status);
    try std.testing.expectEqualStrings("req_loop_2", result.ok.request_id.?);
    try std.testing.expectEqualStrings("cus_loop_ok", result.ok.value().object.get("id").?.string);
    try std.testing.expectEqual(@as(usize, 1), retry_state.sleeps.items.len);
    try std.testing.expectEqual(@as(f64, 1.0), retry_state.sleeps.items[0]);
}

test "V1Client retries loopback timeout and surfaces timed_out ConnectionFailure when exhausted" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const SlowServer = struct {
        fn serveSlowTwo(server_io: std.Io, listener: *std.Io.net.Server) !void {
            for (0..2) |_| {
                const stream = try listener.accept(server_io);
                defer stream.close(server_io);
                std.Io.sleep(server_io, .fromSeconds(5), .awake) catch return;
            }
        }
    };

    const address = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const base_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    defer allocator.free(base_url);

    var retry_state: DeterministicRetryState = .{
        .allocator = allocator,
        .random_values = &.{0.0},
    };
    defer retry_state.deinit();

    var peer = try io.concurrent(SlowServer.serveSlowTwo, .{ io, &listener });
    defer _ = peer.cancel(io) catch {};

    const client = try stripe.V1Client.init(.{
        .secret_key = "sk_test_timeout",
        .api_base_url = base_url,
        .timeout_ms = 40,
        .max_network_retries = 1,
        .retry_hooks = retry_state.hooks(),
    });

    var result = try client.postForm(allocator, io, "/v1/customers", "email=slow%40example.test", "idem-timeout");
    defer result.deinit(allocator);

    try std.testing.expect(result == .connection_error);
    try std.testing.expect(result.connection_error.retryable);
    try std.testing.expect(result.connection_error.timed_out);
    try std.testing.expectEqual(@as(usize, 1), retry_state.sleeps.items.len);
    try std.testing.expectEqual(@as(f64, 0.5), retry_state.sleeps.items[0]);
}

// ============================================================================
// v0.2.0 Tests: Configurable Webhook Signature Verification
// ============================================================================

test "verifySignatureWithOptions supports strict defaults and Stripe SDK compatibility mode" {
    const payload = "{\"owned\":\"\xe9\x9b\xaa\"}"; // UTF-8 "雪"
    const secret = "whsec_compat_fixture";
    const digest = stripe.computeSignatureDigest(payload, 1000, secret);
    const sig_hex = std.fmt.bytesToHex(digest, .lower);

    var header_buf: [256]u8 = undefined;
    const compat_header = try std.fmt.bufPrint(
        &header_buf,
        "t=+001_000,v0=ignored,v1=bad,v1={s},t=900",
        .{sig_hex},
    );

    const exact_boundary_ns: i128 = 1300 * std.time.ns_per_s;

    // 1. Default strict options reject numeric underscores, duplicate t=, and future timestamps
    try std.testing.expect(!stripe.verifySignatureWithOptions(payload, compat_header, secret, exact_boundary_ns, .{}));

    const strict_header = try std.fmt.bufPrint(&header_buf, "t=1000,v1={s}", .{sig_hex});
    try std.testing.expect(stripe.verifySignatureWithOptions(payload, strict_header, secret, exact_boundary_ns, .{}));
    // Sub-second nanosecond boundary: 1 ns past tolerance fails!
    try std.testing.expect(!stripe.verifySignatureWithOptions(payload, strict_header, secret, exact_boundary_ns + 1, .{}));
    // Future timestamp beyond tolerance fails under default options
    try std.testing.expect(!stripe.verifySignatureWithOptions(payload, strict_header, secret, 1, .{}));

    // 2. Stripe Python SDK compatibility options
    const sdk_compat: stripe.SignatureOptions = .{
        .tolerance_ns = 300 * std.time.ns_per_s,
        .allow_future_timestamps = true,
        .duplicate_timestamp_policy = .first_wins,
        .max_header_bytes = null,
        .allow_numeric_underscores = true,
        .require_valid_utf8_payload = true,
    };

    const compat_header2 = try std.fmt.bufPrint(
        &header_buf,
        "t=+001_000,v0=ignored,v1=bad,v1={s},t=900",
        .{sig_hex},
    );
    try std.testing.expect(stripe.verifySignatureWithOptions(payload, compat_header2, secret, exact_boundary_ns, sdk_compat));
    // 1 ns past tolerance still rejected
    try std.testing.expect(!stripe.verifySignatureWithOptions(payload, compat_header2, secret, exact_boundary_ns + 1, sdk_compat));
    // Future timestamp allowed when allow_future_timestamps = true
    try std.testing.expect(stripe.verifySignatureWithOptions(payload, compat_header2, secret, 1, sdk_compat));

    // Malformed underscore timestamps still rejected even with allow_numeric_underscores = true
    for ([_][]const u8{
        "t=1__000,v1=" ++ sig_hex,
        "t=_1000,v1=" ++ sig_hex,
        "t=1000_,v1=" ++ sig_hex,
        "t=+_1000,v1=" ++ sig_hex,
        "t=9223372036854775808,v1=" ++ sig_hex,
        "t=bad,t=1000,v1=" ++ sig_hex,
        "t,v1=" ++ sig_hex,
        "t=1000,v1",
    }) |bad_hdr| {
        try std.testing.expect(!stripe.verifySignatureWithOptions(payload, bad_hdr, secret, 1000 * std.time.ns_per_s, sdk_compat));
    }

    // Negative i64 minimum timestamp parses safely without overflow when allow_numeric_underscores = true
    const min_ts = std.math.minInt(i64);
    const min_sig = std.fmt.bytesToHex(stripe.computeSignatureDigest(payload, min_ts, secret), .lower);
    const min_hdr = try std.fmt.bufPrint(&header_buf, "t=-9223372036854775808,v1={s}", .{min_sig});
    try std.testing.expect(stripe.verifySignatureWithOptions(
        payload,
        min_hdr,
        secret,
        @as(i128, min_ts) * std.time.ns_per_s,
        sdk_compat,
    ));

    // Invalid UTF-8 payload rejected when require_valid_utf8_payload = true, accepted when false
    const bad_utf8 = "\xff\xfeinvalid";
    const bad_utf8_sig = std.fmt.bytesToHex(stripe.computeSignatureDigest(bad_utf8, 1000, secret), .lower);
    const bad_utf8_header = try std.fmt.bufPrint(&header_buf, "t=1000,v1={s}", .{bad_utf8_sig});
    try std.testing.expect(!stripe.verifySignatureWithOptions(bad_utf8, bad_utf8_header, secret, 1000 * std.time.ns_per_s, sdk_compat));
    try std.testing.expect(stripe.verifySignatureWithOptions(bad_utf8, bad_utf8_header, secret, 1000 * std.time.ns_per_s, .{}));

    // Extreme i128 values must never overflow
    const extreme_hdr = try std.fmt.bufPrint(&header_buf, "t=1000,v1={s}", .{sig_hex});
    try std.testing.expect(!stripe.verifySignatureWithOptions(payload, extreme_hdr, secret, std.math.maxInt(i128), .{}));
    try std.testing.expect(!stripe.verifySignatureWithOptions(payload, extreme_hdr, secret, std.math.minInt(i128), .{}));
    try std.testing.expect(stripe.verifySignatureWithOptions(payload, extreme_hdr, secret, std.math.minInt(i128), .{
        .allow_future_timestamps = true,
    }));
    try std.testing.expect(stripe.verifySignatureWithOptions(payload, extreme_hdr, secret, 1000 * std.time.ns_per_s, .{
        .tolerance_ns = std.math.maxInt(i128),
    }));

    // Unbounded header length allowed when max_header_bytes = null
    const long_len = stripe.max_signature_header_bytes + 64;
    const long_hdr = try std.testing.allocator.alloc(u8, long_len);
    defer std.testing.allocator.free(long_hdr);
    @memset(long_hdr, ' ');
    @memcpy(long_hdr[0..extreme_hdr.len], extreme_hdr);
    try std.testing.expect(!stripe.verifySignatureWithOptions(payload, long_hdr, secret, 1000 * std.time.ns_per_s, .{}));
    try std.testing.expect(stripe.verifySignatureWithOptions(payload, long_hdr, secret, 1000 * std.time.ns_per_s, .{
        .max_header_bytes = null,
    }));
}

test "V1Client classifies all Stripe API error kinds and invalid responses" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const Case = struct {
        status: u16,
        body: []const u8,
        expected_kind: stripe.ApiErrorKind,
    };
    const cases = [_]Case{
        .{ .status = 400, .body = "{\"error\":{\"type\":\"invalid_request_error\",\"message\":\"bad param\"}}", .expected_kind = .invalid_request_error },
        .{ .status = 400, .body = "{\"error\":{\"type\":\"idempotency_error\",\"message\":\"mismatch\"}}", .expected_kind = .idempotency_error },
        .{ .status = 400, .body = "{\"error\":{\"type\":\"invalid_request_error\",\"code\":\"rate_limit\",\"message\":\"slow down\"}}", .expected_kind = .rate_limit_error },
        .{ .status = 401, .body = "{\"error\":{\"type\":\"invalid_request_error\",\"message\":\"no auth\"}}", .expected_kind = .authentication_error },
        .{ .status = 402, .body = "{\"error\":{\"type\":\"card_error\",\"message\":\"declined\"}}", .expected_kind = .card_error },
        .{ .status = 403, .body = "{\"error\":{\"type\":\"invalid_request_error\",\"message\":\"forbidden\"}}", .expected_kind = .permission_error },
        .{ .status = 404, .body = "{\"error\":{\"type\":\"invalid_request_error\",\"message\":\"missing\"}}", .expected_kind = .invalid_request_error },
        .{ .status = 429, .body = "{\"error\":{\"type\":\"rate_limit_error\",\"message\":\"too many\"}}", .expected_kind = .rate_limit_error },
        .{ .status = 400, .body = "{\"error\":\"invalid_grant\",\"error_description\":\"expired code\"}", .expected_kind = .invalid_request_error },
        .{ .status = 200, .body = "[]", .expected_kind = .invalid_response },
        .{ .status = 200, .body = "\xff\xfe", .expected_kind = .invalid_response },
        .{ .status = 500, .body = "{\"unexpected\":true}", .expected_kind = .invalid_response },
    };

    for (cases) |c| {
        const script = [_]ScriptedAttempt{
            .{ .response = .{ .status = c.status, .body = c.body } },
        };
        var mock: MockTransport = .{ .allocator = allocator, .script = &script };
        defer mock.deinit();

        const client = try stripe.V1Client.init(.{
            .secret_key = "sk_test_kinds",
            .max_network_retries = 0,
            .transport = mock.transport(),
        });

        var res = try client.postForm(allocator, io, "/v1/customers", "", "k");
        defer res.deinit(allocator);
        try std.testing.expect(res == .api_error);
        try std.testing.expectEqual(c.expected_kind, res.api_error.kind);
    }
}

test "V1Client and encodeFormJson handle OOM without leaks" {
    const Context = struct {
        io: std.Io,
        fn run(allocator: std.mem.Allocator, ctx: @This()) anyerror!void {
            const encoded = try stripe.encodeFormJson(
                allocator,
                "{\"amount\":1000,\"items\":[{\"price\":\"price_1\"}],\"meta\":{\"a\":\"b c\"}}",
            );
            allocator.free(encoded);

            const script = [_]ScriptedAttempt{
                .{ .response = .{
                    .status = 503,
                    .request_id = "req_oom_retry",
                    .retry_after = "2",
                    .body = "{\"error\":{\"type\":\"api_error\",\"message\":\"try again\"}}",
                } },
                .{ .response = .{
                    .status = 200,
                    .request_id = "req_oom_ok",
                    .body = "{\"id\":\"pi_oom\",\"object\":\"payment_intent\"}",
                } },
                .{ .response = .{
                    .status = 402,
                    .request_id = "req_oom_err",
                    .body = "{\"error\":{\"type\":\"card_error\",\"code\":\"declined\",\"decline_code\":\"lost_card\",\"message\":\"nope\",\"param\":\"card\"}}",
                } },
            };
            var mock: MockTransport = .{ .allocator = allocator, .script = &script };
            defer mock.deinit();

            var retry_state: DeterministicRetryState = .{
                .allocator = allocator,
                .random_values = &.{0.5},
            };
            defer retry_state.deinit();

            const client = try stripe.V1Client.init(.{
                .secret_key = "sk_test_oom",
                .max_network_retries = 2,
                .transport = mock.transport(),
                .retry_hooks = retry_state.hooks(),
            });

            var ok_res = try client.postForm(allocator, ctx.io, "/v1/payment_intents", "amount=100", null);
            defer ok_res.deinit(allocator);
            try std.testing.expect(ok_res == .ok);

            var err_res = try client.postForm(allocator, ctx.io, "/v1/payment_intents", "amount=100", "idem-oom");
            defer err_res.deinit(allocator);
            try std.testing.expect(err_res == .api_error);
        }
    };

    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        Context.run,
        .{Context{ .io = std.testing.io }},
    );
}
