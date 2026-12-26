# zig-stripe

A general-purpose Stripe V1 API client, Checkout Session client, and Webhook verification library for Zig 0.17.1 with zero libc and zero external dependencies.

## Features

- **General Stripe V1 resource client (`V1Client`, `V1Config`, `ApiResult`, `CheckoutSessionResult`, `V1Response`, `ApiError`)**:
  - `get`, `postForm`, and `postParams` for arbitrary Stripe V1 endpoints plus convenience helpers: `createCustomer`, `createPaymentIntent`, `createSetupIntent`, `createCheckoutSession`, and `createCheckoutSessionResult`.
  - `get` supports safe query strings (e.g., `"/v1/invoices?subscription=sub_1&status=paid&limit=24"`) while rejecting `#` fragments, control characters, whitespace, empty queries, and `.`/`..` path traversal, sending `Authorization` and optional `Stripe-Version` without `Idempotency-Key`.
  - Strict endpoint validation (requires `https://` except loopback `127.0.0.1` / `localhost` / `::1`; rejects control characters, CRLF, and embedded credentials).
  - Optional test/live key prefix enforcement (`mode: ?Mode = null`), configurable `Stripe-Version`, automatic single UUIDv4 `Idempotency-Key` generation on POST when `idempotency_key` is `null` (reused across retries), and structured `ApiError` classification (`card_error`, `rate_limit_error`, `authentication_error`, `idempotency_error`, `invalid_request_error`, `permission_error`, `api_error`, `invalid_response`) preserving exact HTTP status codes.
- **Stripe V1 retry & backoff policy (`RetryConfig`, `shouldRetry`, `backoffSeconds`, `RetryHooks`)**:
  - Honors `Stripe-Should-Retry: true` / `false` first; otherwise retries HTTP `409`, `>= 500`, and retryable connection errors up to `max_network_retries` (default `2`).
  - Exponential backoff (`0.5, 1, 2, 4, 5`s base) with jitter `max(0.5, base * 0.5 * (1 + random_unit))` and integer `Retry-After` support within `1..=60` seconds.
  - Reuses a single `Idempotency-Key` across every retry attempt; supports injectable `RetryHooks` (`uniform`, `sleep`) for deterministic tests.
- **Pluggable HTTP transport (`Transport`, `HttpRequest`, `HttpResponse`, `ConnectionFailure`, `TransportResult`, `defaultTransport`)**:
  - Inject custom TLS/HTTP clients or deterministic test doubles via `transport: ?Transport = null` in both `V1Config` and `ClientConfig`.
  - Defaults to a built-in `std.http.Client` + `std.Io.Select` timeout-bounded transport with response size limits and header extraction (`Request-Id`, `Retry-After`, `Stripe-Should-Retry`).
- **Generic Stripe V1 form encoder (`encodeFormValue`, `encodeFormJson`)**:
  - Encodes `std.json.Value` objects (or raw JSON objects) into Stripe V1 nested bracket form syntax (`key[subkey]=value`, `items[0][price]=...`, `arr[0][0]=...`), skipping `null` values, formatting booleans as `true`/`false`, encoding spaces as `+`, and leaving `-_.~[]` unescaped.
- **Webhook signature verification (`verifySignature`, `verifySignatureWithOptions`, `SignatureOptions`)**:
  - Constant-time HMAC-SHA256 verification of `Stripe-Signature` headers (`t=...`, `v1=...`) with multiple rotated `v1=` signatures.
  - Strict default `verifySignature` (300s replay window, rejects future/expired timestamps, duplicate `t=`, oversized headers `> 4096` bytes, and non-digit timestamps).
  - Configurable `verifySignatureWithOptions` with overflow-safe `i128` nanosecond precision, `allow_future_timestamps`, `duplicate_timestamp_policy` (`.reject` / `.first_wins`), `max_header_bytes`, `allow_numeric_underscores`, and `require_valid_utf8_payload`.
- **Checkout Session client (`createCheckoutSession`, `encodeCheckoutSessionForm`, `parseCheckoutSessionResponse`, `CheckoutSessionValidationOptions`, `SubscriptionData`)**:
  - Supports Stripe `2026-11-18`+ `allowed_payment_method_types` (mutually exclusive with `payment_method_types`), `expires_at`, and `subscription_data.metadata`.
  - Standalone `parseCheckoutSessionResponse` validates Checkout Session JSON responses against `expected_mode`, `expected_checkout_mode`, `expected_client_reference_id`, `expected_amount_total`, `expected_currency`, and `expected_checkout_url_prefix`.
- **Webhook event parsing (`parseEventEnvelope`, `parseCheckoutEvent`, `ParseEventOptions`)**:
  - Extracts `CheckoutEvent.payment_intent` alongside session metadata and payment status.
  - Optional `ParseEventOptions.filter_metadata` filters by `data.object.metadata` before strict checkout validation so unrelated checkout events cleanly return `null`.
  - Full v0.1.0 and v0.2.0 APIs preserved with 100% backward compatibility.

## Usage

### General Stripe V1 API client

```zig
const std = @import("std");
const stripe = @import("stripe");

pub fn createCustomer(allocator: std.mem.Allocator, io: std.Io, secret_key: []const u8) !void {
    const client = try stripe.V1Client.init(.{
        .secret_key = secret_key,
        .mode = .test_mode,
        .max_network_retries = 2,
    });

    const params = try std.json.parseFromSlice(
        std.json.Value,
        allocator,
        "{\"email\":\"buyer@example.com\",\"metadata\":{\"plan\":\"starter\"}}",
        .{},
    );
    defer params.deinit();

    var result = try client.createCustomer(allocator, io, params.value, "cust-idem-1");
    defer result.deinit(allocator);

    switch (result) {
        .ok => |resp| {
            const customer_id = resp.value().object.get("id").?.string;
            _ = customer_id;
        },
        .api_error => |api_err| {
            _ = api_err.status;
            _ = api_err.kind;
            _ = api_err.message;
        },
        .connection_error => |conn_err| {
            _ = conn_err.retryable;
            _ = conn_err.timed_out;
        },
    }

    // Read resources with query parameters (no Idempotency-Key sent on GET)
    var invoices = try client.get(allocator, io, "/v1/invoices?status=paid&limit=24");
    defer invoices.deinit(allocator);
}
```

### Verify a Stripe webhook signature

```zig
const std = @import("std");
const stripe = @import("stripe");

pub fn handleWebhook(
    allocator: std.mem.Allocator,
    io: std.Io,
    raw_body: []const u8,
    signature_header: []const u8,
    webhook_secret: []const u8,
) !void {
    const now = std.Io.Clock.real.now(io).toSeconds();
    if (!stripe.verifySignature(
        raw_body,
        signature_header,
        webhook_secret,
        now,
        stripe.default_tolerance_seconds,
    )) {
        return error.InvalidSignature;
    }

    if (try stripe.parseCheckoutEvent(allocator, raw_body, .{
        .expected_mode = .test_mode,
        .filter_metadata = &.{.{ .key = "integration", .value = "my_checkout" }},
    })) |event| {
        defer event.deinit(allocator);
        if (event.kind.isPaymentSuccess() and event.isPaid()) {
            const order_id = event.client_reference_id orelse return;
            const intent_id = event.payment_intent;
            _ = order_id;
            _ = intent_id;
        }
    }
}
```

For nanosecond-precision or Stripe SDK compatibility options (e.g., permitting future timestamps, first-wins duplicate `t=`, numeric underscores, and UTF-8 payload validation):

```zig
const now_ns: i128 = std.Io.Clock.real.now(io).nanoseconds;
const ok = stripe.verifySignatureWithOptions(raw_body, signature_header, webhook_secret, now_ns, .{
    .tolerance_ns = 300 * std.time.ns_per_s,
    .allow_future_timestamps = true,
    .duplicate_timestamp_policy = .first_wins,
    .max_header_bytes = null,
    .allow_numeric_underscores = true,
    .require_valid_utf8_payload = true,
});
```

### Create a Checkout Session

```zig
const stripe = @import("stripe");

const session = try stripe.createCheckoutSession(allocator, io, .{
    .secret_key = secret_key,
    .mode = .test_mode,
}, .{
    .mode = .payment,
    .success_url = "https://example.com/checkout/success",
    .cancel_url = "https://example.com/checkout/cancel",
    .client_reference_id = "order_123",
    .idempotency_key = "checkout-order_123",
    .allowed_payment_method_types = &.{"card"},
    .expires_at = 1800003600,
    .line_items = &.{
        .{
            .quantity = 1,
            .price_data = .{
                .currency = "usd",
                .unit_amount = 1999,
                .product_name = "Starter Pack",
            },
        },
    },
    .metadata = &.{
        .{ .key = "order_id", .value = "order_123" },
    },
    .expected_amount_total = 1999,
    .expected_currency = "usd",
});
defer session.deinit(allocator);
```

For exact HTTP error classification (`400`/`401`/`403`/`429`) alongside validated session parsing, use `V1Client.createCheckoutSessionResult` or combine `V1Client.postForm` with `parseCheckoutSessionResponse`.

## Testing

```sh
zig fmt --check build.zig build.zig.zon src
zig build
zig build test
zig build test -Doptimize=ReleaseSafe
```

## License

MIT — see [LICENSE](LICENSE).
