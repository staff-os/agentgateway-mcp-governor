package io.mcpgovernor.catalog;

import java.util.Map;

/**
 * Remembers the definition hash last observed in a tools/list response, so that a tools/call to a
 * tool whose definition drifted from the pinned hash can be refused even if the client cached an
 * older list. Multi-replica deployments must share this state (use the Redis implementation).
 */
public interface DriftTracker {

    void observe(String target, String upstreamName, String hash);

    /** Last observed hash, or null if this tool has not been listed yet. */
    String observed(String target, String upstreamName);

    /** All observations, keyed {@code target/upstreamName}. */
    Map<String, String> snapshot();

    static String key(String target, String upstreamName) {
        return target + "/" + upstreamName;
    }
}
