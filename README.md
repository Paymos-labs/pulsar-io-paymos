# Paymos Connector for Apache Pulsar IO (`pulsar-io-paymos`)

Official MIT-licensed Java 17 **Apache Pulsar IO Source & Sink Connector** for [Paymos](https://paymos.io/) custodial crypto payments, with **zero third-party runtime dependencies** (`pulsar-io-core` is `<scope>provided</scope>`).

[Paymos](https://paymos.io/) is a custodial crypto payment processor with unified double-entry merchant balances per asset and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. It accepts **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimal places)** and **gold-backed `XAUT` (6 invoice decimal places)** across **13 mainnet deposit networks** and **11 withdrawal / Payment Channel networks** (`NEAR` and `SUI` are deposit-only), with invoicing in **45 ISO 4217 fiat currencies** (`0`/`2`/`3` minor-unit decimal places) or supported crypto assets, a **1.0%** standard incoming processing fee (down to **0.3%** on request for high-volume merchants), and **0%** Paymos withdrawal commission (disclosed subsidised network fee only).

---

## Architecture

- **`PaymosWebhookSource` (`PushSource<String>`):**
  - Embeds a hardened JDK `com.sun.net.httpserver.HttpServer` listener (default `127.0.0.1:8080/webhooks/paymos`).
  - Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`) in constant time across primary (`webhookSecret`) and optional rotated (`secondaryWebhookSecret`) secrets with `±300s` replay protection ([Webhook Verification Docs](https://paymos.io/docs/webhooks/verify)).
  - Enforces strict HTTP framing (`POST`-only `405 Allow: POST` with `Connection: close`, multi-pass decoded method-override rejection, duplicate `Host`/`Content-Length`/`Content-Encoding`, conflicting `Content-Length` + `Transfer-Encoding`, invalid `Transfer-Encoding`, and premature-EOF truncation `400`, non-identity `Content-Encoding` and strict `application/json` UTF-8 `Content-Type` `415`, streaming `<= 1 MiB` body cap `413`, non-blocking read timeout watchdog `408`, bounded concurrency saturation `503`, RFC 9457 `ProblemDetails` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`).
  - Validates strict RFC 8259 JSON (`depth <= 32`, rejecting NaN, Infinity, duplicate keys, and lone surrogates) and Paymos domain invariants (exact 18 webhook events, `invoice.paid_late` preserving terminal `expired`/`underpaid` + `paid_late_at`, rejecting `NEAR`/`SUI` on withdrawal & Payment Channel events across `data.network` and `data.payment.network`, string-only financial fields, and binding `hosted_checkout_url`/`payment_url` to `invoice_id`).
  - Deduplicates deliveries in a bounded FIFO + TTL cache partitioned by `is_test` with proactive expired-head eviction and separate in-flight conflict tracking (`503 Service Unavailable`, `Retry-After: 5` on concurrent in-flight duplicates or publish failure; commits only after Pulsar enqueue succeeds).
  - Publishes sanitized `PaymosWebhookRecord` records with partition key `<live|test>:<resource_id>` for strict per-invoice / per-channel ordering in Pulsar `Key_Shared` subscriptions, plus safe message properties (`paymos.event_type`, `paymos.event_id`, `paymos.is_test`, `paymos.resource_id`, `paymos.status`).

- **`PaymosInvoiceSink` (`Sink<String>`):**
  - Consumes JSON command messages (`action`: `create_invoice`, `cancel_invoice`, `create_refund`, `create_payment_channel`) aligned 1:1 with `Paymos.MerchantApi.Contracts` from a Pulsar topic.
  - Signs requests with canonical `Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp` against `https://api.paymos.io` (Production and Sandbox share the single API origin; environment is selected solely by `pk_live_*` vs `pk_test_*` paired with `sk_live_*` vs `sk_test_*`).
  - Enforces `HttpClient.Redirect.NEVER`, TLS 1.2+, bounded `<= 1 MiB` response streaming, `is_test == isSandbox` response matching, Hosted Checkout allowlisting (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`) bound to `invoice_id`, required `reason` (`<= 500` chars) on invoice cancellation, server-calculated refund allowlist (`{action, invoice_id, mode, external_order_id}` only), and Payment Channel creation (`{project_id, external_id}`) with response `networks[].network` validation (rejecting deposit-only `NEAR`/`SUI`) and `networks[].tokens[].symbol` validation.
  - Calls `record.ack()` on success or permanent 4xx / validation failures (after invoking an optional dead-letter/callback hook with redacted diagnostics) and `record.fail()` on transient 429 / 5xx / network errors so Apache Pulsar retries cleanly.

- **Native Pulsar IO Descriptor (`META-INF/services/pulsar-io.yaml`):**
  - Registers `name: paymos`, `sourceClass: io.paymos.pulsar.PaymosWebhookSource`, and `sinkClass: io.paymos.pulsar.PaymosInvoiceSink` for `pulsar-admin sources`/`sinks` and NAR deployment.

---

## Build

Requires **JDK 17+** and **Apache Maven 3.9+**:

```bash
mvn --batch-mode clean verify
```

---

## Running with Apache Pulsar IO (`pulsar-admin`)

### 1. Paymos Webhook Source (`PaymosWebhookSource`)

See [`etc/paymos-webhook-source.yaml`](etc/paymos-webhook-source.yaml):

```yaml
tenant: "public"
namespace: "default"
name: "paymos-webhooks"
topicName: "persistent://public/default/paymos-events"
className: "io.paymos.pulsar.PaymosWebhookSource"
parallelism: 1
configs:
  bindHost: "127.0.0.1"
  bindPort: 8080
  webhookPath: "/webhooks/paymos"
  toleranceSeconds: 300
  maxBodyBytes: 262144
  dedupMaxEntries: 10000
  dedupTtlSeconds: 600
  expectedEnvironment: "any"
secrets:
  paymosWebhookSecret:
    path: "paymos/webhook"
    key: "primary"
  paymosSecondaryWebhookSecret:
    path: "paymos/webhook"
    key: "secondary"
```

Run locally or submit to a Pulsar Functions cluster:

```bash
pulsar-admin sources localrun \
  --archive target/pulsar-io-paymos-1.0.0.jar \
  --source-config-file etc/paymos-webhook-source.yaml

pulsar-admin sources create \
  --archive target/pulsar-io-paymos-1.0.0.jar \
  --source-config-file etc/paymos-webhook-source.yaml
```

> **Production reverse-proxy & header-phase timeouts:** Always terminate TLS behind a reverse proxy in front of `127.0.0.1:8080/webhooks/paymos` with strict header-read timeouts (e.g., `client_header_timeout 10s` in Nginx). The embedded watchdog enforces `readTimeoutMs` on request bodies without performing blocking I/O on the watchdog thread; for defense-in-depth header-phase timeouts on JDK `HttpServer`, also set JVM flags `-Dsun.net.httpserver.maxReqTime=15 -Dsun.net.httpserver.maxRspTime=15`.

### 2. Paymos Invoice Sink (`PaymosInvoiceSink`)

See [`etc/paymos-invoice-sink.yaml`](etc/paymos-invoice-sink.yaml):

```yaml
tenant: "public"
namespace: "default"
name: "paymos-commands-sink"
inputs:
  - "persistent://public/default/paymos-commands"
className: "io.paymos.pulsar.PaymosInvoiceSink"
parallelism: 1
configs:
  apiBaseUrl: "https://api.paymos.io"
  allowLoopbackHttp: false
  defaultProjectId: "prj_your_project"
  httpTimeoutMs: 10000
  httpMaxRetries: 2
  verifyServerTimeOnStart: true
secrets:
  paymosApiKey:
    path: "paymos/api"
    key: "payment_key"
  paymosApiSecret:
    path: "paymos/api"
    key: "payment_secret"
```

Run locally or submit to a Pulsar Functions cluster:

```bash
pulsar-admin sinks localrun \
  --archive target/pulsar-io-paymos-1.0.0.jar \
  --sink-config-file etc/paymos-invoice-sink.yaml

pulsar-admin sinks create \
  --archive target/pulsar-io-paymos-1.0.0.jar \
  --sink-config-file etc/paymos-invoice-sink.yaml
```

#### Sink JSON Command Payloads

```json
{"action":"create_invoice","project_id":"prj_1","amount":"47.00","currency":"USD","external_order_id":"order-1001"}
```

```json
{"action":"cancel_invoice","invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","reason":"Customer cancelled"}
```

```json
{"action":"create_refund","invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","mode":"full","external_order_id":"refund-1001"}
```

```json
{"action":"create_payment_channel","project_id":"prj_1","external_id":"customer-42"}
```

---

## Documentation Links

- [Paymos Homepage](https://paymos.io/)
- [API Overview](https://paymos.io/docs/overview)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

## License

MIT License — see [LICENSE](LICENSE).
