package io.mcpgovernor.catalog;

import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

public final class InMemoryDriftTracker implements DriftTracker {

    private final Map<String, String> observed = new ConcurrentHashMap<>();

    @Override
    public void observe(String target, String upstreamName, String hash) {
        observed.put(DriftTracker.key(target, upstreamName), hash);
    }

    @Override
    public String observed(String target, String upstreamName) {
        return observed.get(DriftTracker.key(target, upstreamName));
    }

    @Override
    public Map<String, String> snapshot() {
        return new TreeMap<>(observed);
    }
}
