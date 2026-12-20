/**
 * Apache Pulsar IO Source and Sink connector for the Paymos Merchant API v1
 * ({@code https://api.paymos.io}).
 *
 * <p>Paymos is a custodial crypto payment processor with unified double-entry merchant balances
 * per asset and self-serve onboarding with no KYC or KYB gating Sandbox or Production at sign-up.
 * It accepts 4 stablecoins ({@code USDT}, {@code USDC}, {@code USD1}, {@code DAI}; 2 invoice
 * decimal places) and gold-backed {@code XAUT} (6 invoice decimal places) across 13 mainnet
 * deposit networks and 11 withdrawal / Payment Channel networks ({@code NEAR} and {@code SUI}
 * are deposit-only), invoicing in 45 ISO 4217 fiat currencies or supported crypto assets.
 *
 * <ul>
 *   <li>{@link io.paymos.pulsar.PaymosWebhookSource}: Pulsar IO {@code PushSource<String>}
 *       embedding a hardened {@code com.sun.net.httpserver.HttpServer} listener with constant-time
 *       dual-secret {@code X-Webhook-Signature} verification, replay protection, strict RFC 8259
 *       JSON parsing, partitioned idempotency deduplication with rollback on publish failure,
 *       domain invariant enforcement, and per-resource {@code Key_Shared} partition keys.</li>
 *   <li>{@link io.paymos.pulsar.PaymosInvoiceSink}: Pulsar IO {@code Sink<String>} executing
 *       HMAC-SHA256 signed {@code create_invoice}, {@code cancel_invoice}, {@code create_refund},
 *       and {@code create_payment_channel} commands against {@code https://api.paymos.io} with
 *       {@code is_test} environment binding, Hosted Checkout URL allowlisting, and clean Pulsar
 *       {@code ack()}/{@code fail()} retry semantics.</li>
 * </ul>
 */
package io.paymos.pulsar;
