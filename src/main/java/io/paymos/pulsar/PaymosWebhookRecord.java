package io.paymos.pulsar;

import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import org.apache.pulsar.functions.api.Record;

/**
 * Immutable Apache Pulsar {@link Record} emitted by {@link PaymosWebhookSource} for each verified
 * Paymos webhook delivery.
 *
 * <p>Uses partition key {@code "<live|test>:<resource_id>"} so Pulsar {@code Key_Shared}
 * subscriptions preserve strict per-invoice, per-withdrawal, and per-payment-channel ordering
 * while keeping Live and Sandbox partitions strictly isolated.
 */
public final class PaymosWebhookRecord implements Record<String> {

    private final String key;
    private final String value;
    private final Long eventTimeMillis;
    private final Map<String, String> properties;
    private final String destinationTopic;
    private final Runnable onAck;
    private final Runnable onFail;
    private final AtomicBoolean completed = new AtomicBoolean(false);

    public PaymosWebhookRecord(
            String key,
            String value,
            Long eventTimeMillis,
            Map<String, String> properties,
            String destinationTopic,
            Runnable onAck,
            Runnable onFail
    ) {
        this.key = Objects.requireNonNull(key, "key");
        this.value = Objects.requireNonNull(value, "value");
        this.eventTimeMillis = eventTimeMillis;
        this.properties = properties == null ? Map.of() : Map.copyOf(properties);
        this.destinationTopic = (destinationTopic == null || destinationTopic.isBlank()) ? null : destinationTopic;
        this.onAck = onAck;
        this.onFail = onFail;
    }

    @Override
    public Optional<String> getKey() {
        return Optional.of(key);
    }

    @Override
    public String getValue() {
        return value;
    }

    @Override
    public Optional<Long> getEventTime() {
        return Optional.ofNullable(eventTimeMillis);
    }

    @Override
    public Map<String, String> getProperties() {
        return properties;
    }

    @Override
    public Optional<String> getDestinationTopic() {
        return Optional.ofNullable(destinationTopic);
    }

    @Override
    public void ack() {
        if (completed.compareAndSet(false, true) && onAck != null) {
            onAck.run();
        }
    }

    @Override
    public void fail() {
        if (completed.compareAndSet(false, true) && onFail != null) {
            onFail.run();
        }
    }
}
