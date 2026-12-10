package io.mcpgovernor.metrics;

import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.DoubleAdder;
import java.util.concurrent.atomic.LongAdder;

/** Minimal Prometheus text-format metrics: counters, gauges and latency sum/count. */
public final class Metrics {

    private final Map<String, LongAdder> counters = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> gauges = new ConcurrentHashMap<>();
    private final Map<String, DoubleAdder> sums = new ConcurrentHashMap<>();

    /** @param labels alternating label names and values */
    public void inc(String name, String... labels) {
        counters.computeIfAbsent(series(name, labels), k -> new LongAdder()).increment();
    }

    public void gauge(String name, long value, String... labels) {
        gauges.computeIfAbsent(series(name, labels), k -> new AtomicLong()).set(value);
    }

    /** Records a duration as {@code <name>_seconds_sum} and {@code <name>_seconds_count}. */
    public void observeSeconds(String name, double seconds, String... labels) {
        sums.computeIfAbsent(series(name + "_seconds_sum", labels), k -> new DoubleAdder()).add(seconds);
        counters.computeIfAbsent(series(name + "_seconds_count", labels), k -> new LongAdder()).increment();
    }

    public long counter(String name, String... labels) {
        LongAdder a = counters.get(series(name, labels));
        return a == null ? 0 : a.sum();
    }

    public String render() {
        StringBuilder sb = new StringBuilder();
        new TreeMap<>(counters).forEach((k, v) -> sb.append(k).append(' ').append(v.sum()).append('\n'));
        new TreeMap<>(gauges).forEach((k, v) -> sb.append(k).append(' ').append(v.get()).append('\n'));
        new TreeMap<>(sums).forEach((k, v) -> sb.append(k).append(' ').append(v.sum()).append('\n'));
        return sb.toString();
    }

    private static String series(String name, String... labels) {
        if (labels.length == 0) {
            return name;
        }
        if (labels.length % 2 != 0) {
            throw new IllegalArgumentException("labels must be name/value pairs");
        }
        StringBuilder sb = new StringBuilder(name).append('{');
        for (int i = 0; i < labels.length; i += 2) {
            if (i > 0) {
                sb.append(',');
            }
            String v = labels[i + 1] == null ? "" : labels[i + 1];
            sb.append(labels[i]).append("=\"")
                    .append(v.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n"))
                    .append('"');
        }
        return sb.append('}').toString();
    }
}
