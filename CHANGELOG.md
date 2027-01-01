# Changelog

All notable changes to `pulsar-io-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added

- **Apache Pulsar IO Source (`io.paymos.pulsar.PaymosWebhookSource`)**: Embedded JDK `HttpServer` `PushSource<String>` with strict HTTP framing (`405`/`413`/`415`/`400`/`401`/`404`/`408`/`431`/`503`), constant-time dual-secret `X-Webhook-Signature` verification and replay protection, strict RFC 8259 JSON validation (`depth <= 32`), Paymos domain invariant enforcement (`invoice.paid_late` terminal state + `paid_late_at`, `NEAR`/`SUI` rejection on withdrawal and Payment Channel events, string-only financial fields, Hosted Checkout URL binding), `is_test`-partitioned bounded FIFO + TTL idempotency deduplication with proactive expired-head eviction and separate in-flight conflict handling, and `Key_Shared` `<live|test>:<resource_id>` partition keys.
- **Apache Pulsar IO Sink (`io.paymos.pulsar.PaymosInvoiceSink`)**: `Sink<String>` executing canonical HMAC-SHA256 signed `create_invoice`, `cancel_invoice` (required `reason <= 500` chars), `create_refund` (strict `{action, invoice_id, mode, external_order_id}` allowlist), and `create_payment_channel` (`{project_id, external_id}` with response `networks[]` and `tokens[]` validation rejecting deposit-only `NEAR`/`SUI`) commands against `https://api.paymos.io` with `is_test == isSandbox` guards, Hosted Checkout URL binding, redirect rejection, `AutoCloseable` HTTP client lifecycle, and clean `ack()`/`fail()` retry semantics.
- **Connector descriptor (`META-INF/services/pulsar-io.yaml`)**: Native `name: paymos` discovery for `pulsar-admin sources`/`sinks` and NAR packaging.
- **Single-pass O(N) / O(1)-RAM Optional-CSI Shift-Or redactor (`io.paymos.pulsar.PaymosRedactor`)**: Linear-time redaction across all 15 built-in prefixes, ANSI/C1/escape splices, explicit secrets, and zero-leak `maskKey()`.
- **Full 20/20 conformance test suite**: Pinned byte-identical `contract.json` vectors, Wave 52/53 redactor torture and O(N) benchmarks, and live HTTP E2E tests verified on Temurin JDK 17 and JDK 21 with `-Xlint:all -Werror`.
