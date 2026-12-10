package io.mcpgovernor.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Tags;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thin facade over Micrometer so the core modules do not depend on Spring.
 *
 * <p>Call sites use Prometheus-style names; they are mapped to Micrometer names so the exported
 * series keep the same names: {@code inc("governor_requests_total")} is the counter
 * {@code governor.requests} (exported as {@code governor_requests_total}),
 * {@code observeSeconds("governor_check_request")} is the timer {@code governor.check.request}
 * (exported as {@code governor_check_request_seconds_*}).
 *
 * <p>Prometheus needs every series of one metric to have the same label names, so each call site
 * must always pass the same label keys for a given name.
 */
public final class Metrics {

    private final MeterRegistry registry;
    private final Map<String, AtomicLong> gauges = new ConcurrentHashMap<>();

    public Metrics(MeterRegistry registry) {
        this.registry = registry;
    }

    /** In-memory registry, for tests and embedding. */
    public Metrics() {
        this(new SimpleMeterRegistry());
    }

    public MeterRegistry registry() {
        return registry;
    }

    /** @param labels alternating label names and values */
    public void inc(String name, String... labels) {
        Counter.builder(counterName(name)).tags(tags(labels)).register(registry).increment();
    }

    public void gauge(String name, long value, String... labels) {
        Tags tags = tags(labels);
        String meter = dotted(name);
        gauges.computeIfAbsent(meter + tags, k -> registry.gauge(meter, tags, new AtomicLong())).set(value);
    }

    public void observeSeconds(String name, double seconds, String... labels) {
        Timer.builder(dotted(name)).tags(tags(labels)).register(registry)
                .record(Duration.ofNanos((long) (seconds * 1e9)));
    }

    /** Current value of a counter; 0 when it has not been incremented yet. */
    public long counter(String name, String... labels) {
        Counter c = registry.find(counterName(name)).tags(tags(labels)).counter();
        return c == null ? 0 : (long) c.count();
    }

    private static String counterName(String name) {
        return dotted(name.endsWith("_total") ? name.substring(0, name.length() - "_total".length()) : name);
    }

    private static String dotted(String name) {
        return name.replace('_', '.');
    }

    private static Tags tags(String... labels) {
        if (labels.length % 2 != 0) {
            throw new IllegalArgumentException("labels must be name/value pairs");
        }
        Tags t = Tags.empty();
        for (int i = 0; i < labels.length; i += 2) {
            t = t.and(labels[i], labels[i + 1] == null ? "" : labels[i + 1]);
        }
        return t;
    }
}
