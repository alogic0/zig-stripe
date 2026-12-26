# zig-stripe

A focused, general-purpose Stripe Checkout & Webhook verification library for Zig 0.17.1 with zero external dependencies.

## Features

- **Webhook signature verification (`verifySignature`)**:
  - Constant-time HMAC-SHA256 verification of Stripe `Stripe-Signature` headers (`t=...`, `v1=...`).
  - Overflow-safe replay-window checks (default tolerance: `default_tolerance_seconds = 300`).
  - Supports multiple `v1=` signatures for seamless webhook secret rotation.
  - Rejects duplicate `t=` fields, oversized headers (`> 4096` bytes), and malformed timestamps/hex.
- **Checkout Session creation (`createCheckoutSession`)**:
  - `std.Io.Select`-bounded request timeout (`timeout_ms`, default 15s).
  - Supports `Idempotency-Key`, configurable `Stripe-Version`, arbitrary line items (`price` or inline `price_data` with optional `recurring`), `payment_method_types`, `metadata`, `client_reference_id`, `customer`, and `customer_email`.
  - Configurable `.test_mode` vs `.live_mode` key and response validation (`livemode`, session ID prefix, checkout URL prefix, optional `expected_amount_total` and `expected_currency`).
- **Webhook event parsing (`parseEventEnvelope`, `parseCheckoutEvent`)**:
  - Generic Stripe event envelope parser (`EventEnvelope`) exposing raw `data.object` for any Stripe event type.
  - Typed `CheckoutEvent` parser for `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed`, and `checkout.session.expired`, with optional test/live mode enforcement and `getMetadata` lookup.

## Usage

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

    if (try stripe.parseCheckoutEvent(allocator, raw_body, .{ .expected_mode = .test_mode })) |event| {
        defer event.deinit(allocator);
        if (event.kind.isPaymentSuccess() and event.isPaid()) {
            const order_id = event.client_reference_id orelse return;
            _ = order_id;
        }
    }
}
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
    .payment_method_types = &.{"card"},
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

## Testing

```sh
zig build test
zig build test -Doptimize=ReleaseSafe
```

## License

MIT — see [LICENSE](LICENSE).
