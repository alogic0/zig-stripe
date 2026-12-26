//! General-purpose Stripe V1 API client, Checkout Session client, and Webhook
//! verification library for Zig with zero libc and zero external dependencies.

const std = @import("std");

const common = @import("common.zig");
const signature = @import("signature.zig");
const form = @import("form.zig");
const transport_mod = @import("transport.zig");
const retry_mod = @import("retry.zig");
const checkout_mod = @import("checkout.zig");
const client_mod = @import("client.zig");
const webhook_mod = @import("webhook.zig");

// Defaults and constants
pub const default_api_base_url = common.default_api_base_url;
pub const default_sessions_url = common.default_sessions_url;
pub const default_api_version = common.default_api_version;
pub const default_tolerance_seconds = signature.default_tolerance_seconds;
pub const default_timeout_ms = common.default_timeout_ms;
pub const default_max_response_bytes = common.default_max_response_bytes;
pub const default_checkout_url_prefix = common.default_checkout_url_prefix;
pub const max_signature_header_bytes = signature.max_signature_header_bytes;
pub const default_max_network_retries = retry_mod.default_max_network_retries;

// Mode and credential helpers
pub const Mode = common.Mode;
pub const isValidSecretKey = common.isValidSecretKey;
pub const isValidWebhookSecret = common.isValidWebhookSecret;

// Webhook signature verification
pub const DuplicateTimestampPolicy = signature.DuplicateTimestampPolicy;
pub const SignatureOptions = signature.SignatureOptions;
pub const computeSignatureDigest = signature.computeSignatureDigest;
pub const verifySignature = signature.verifySignature;
pub const verifySignatureWithOptions = signature.verifySignatureWithOptions;

// Pluggable HTTP transport
pub const HttpRequest = transport_mod.HttpRequest;
pub const HttpResponse = transport_mod.HttpResponse;
pub const ConnectionFailure = transport_mod.ConnectionFailure;
pub const TransportResult = transport_mod.TransportResult;
pub const Transport = transport_mod.Transport;
pub const defaultTransport = transport_mod.defaultTransport;

// Generic Stripe V1 form encoding
pub const encodeFormValue = form.encodeFormValue;
pub const encodeFormJson = form.encodeFormJson;

// Stripe V1 retry and backoff policy
pub const RetryConfig = retry_mod.RetryConfig;
pub const RetryHooks = retry_mod.RetryHooks;
pub const shouldRetry = retry_mod.shouldRetry;
pub const backoffSeconds = retry_mod.backoffSeconds;

// Checkout Session client
pub const ClientConfig = checkout_mod.ClientConfig;
pub const CheckoutMode = checkout_mod.CheckoutMode;
pub const MetadataEntry = checkout_mod.MetadataEntry;
pub const SubscriptionData = checkout_mod.SubscriptionData;
pub const Recurring = checkout_mod.Recurring;
pub const PriceData = checkout_mod.PriceData;
pub const LineItem = checkout_mod.LineItem;
pub const CheckoutSessionRequest = checkout_mod.CheckoutSessionRequest;
pub const CheckoutSession = checkout_mod.CheckoutSession;
pub const CheckoutSessionValidationOptions = checkout_mod.CheckoutSessionValidationOptions;
pub const encodeCheckoutSessionForm = checkout_mod.encodeCheckoutSessionForm;
pub const parseCheckoutSessionResponse = checkout_mod.parseCheckoutSessionResponse;
pub const createCheckoutSession = checkout_mod.createCheckoutSession;

// General Stripe V1 resource client
pub const V1Config = client_mod.V1Config;
pub const ApiErrorKind = client_mod.ApiErrorKind;
pub const ApiError = client_mod.ApiError;
pub const V1Response = client_mod.V1Response;
pub const ApiResult = client_mod.ApiResult;
pub const CheckoutSessionResult = client_mod.CheckoutSessionResult;
pub const V1Client = client_mod.V1Client;

// Webhook event parsing
pub const RawEventEnvelope = webhook_mod.RawEventEnvelope;
pub const EventEnvelope = webhook_mod.EventEnvelope;
pub const parseEventEnvelope = webhook_mod.parseEventEnvelope;
pub const CheckoutEventKind = webhook_mod.CheckoutEventKind;
pub const ParseEventOptions = webhook_mod.ParseEventOptions;
pub const CheckoutEvent = webhook_mod.CheckoutEvent;
pub const parseCheckoutEvent = webhook_mod.parseCheckoutEvent;

test {
    std.testing.refAllDecls(@This());
    _ = @import("tests.zig");
}
