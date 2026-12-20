# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io**. Do not open public GitHub issues for undisclosed vulnerabilities.

Include as much detail as possible (affected class, reproduction steps, and expected vs. observed behavior). We acknowledge security reports promptly and coordinate disclosure once a fix is verified.

## Security Architecture Notes

- **Pulsar Secrets Provider integration:** Both `PaymosWebhookSource` (`paymosWebhookSecret`, `paymosSecondaryWebhookSecret`) and `PaymosInvoiceSink` (`paymosApiKey`, `paymosApiSecret`) resolve credentials through `BaseContext.getSecret(...)` so secrets never need to live in plaintext YAML files.
- **Single locked API origin:** Production and Sandbox share `https://api.paymos.io`, selected strictly by API key prefix (`pk_live_*` / `pk_test_*` paired with `sk_live_*` / `sk_test_*`). `PaymosApiClient` enforces `HttpClient.Redirect.NEVER`, TLS 1.2+ with HTTPS hostname verification, bounded `<= 1 MiB` response streaming, `is_test == isSandbox` response matching, and explicit boolean `allowLoopbackHttp` opt-in strictly limited to canonical loopback origins (`127.0.0.1`, `localhost`, `[::1]`).
- **Hosted Checkout URL allowlist:** Returned checkout URLs are strictly allowlisted to `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` and bound to the exact `invoice_id`.
- **Constant-time webhook verification & strict HTTP framing:** `PaymosWebhookSource` enforces `POST`-only delivery (`405 Allow: POST`), method-override rejection, conflicting `Content-Length` / `Transfer-Encoding` rejection (`400`), `identity`-only `Content-Encoding` and `application/json` UTF-8 enforcement (`415`), bounded `<= 1 MiB` streaming body reads (`413`), read timeout watchdog (`408`), constant-time `MessageDigest.isEqual` across all `(secret, v1)` pairs with dual-secret rotation and `±300s` replay protection (`401`), strict RFC 8259 JSON parsing (`depth <= 32`, rejecting NaN/Infinity/lone surrogates/duplicate keys), Paymos domain invariant checks (`invoice.paid_late`, `NEAR`/`SUI` withdrawal/channel bans), and partitioned idempotency deduplication with automatic rollback on Pulsar publish failure. Always terminate TLS at a reverse proxy in front of the embedded loopback listener.
- **RFC 9457 Problem Details & O(N) Shift-Or redaction:** All HTTP error responses emit `application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`. `PaymosRedactor` applies a single-pass O(N) / O(1)-RAM Optional-CSI Shift-Or bitmask NFA to scrub secrets across raw, escape-encoded, and ANSI/C1 spliced payloads before logging or forwarding.
