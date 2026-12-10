package io.mcpgovernor.catalog;

import io.mcpgovernor.registry.Registry;

import java.util.List;

/**
 * Maps between client-facing tool names and (target, upstream name).
 *
 * <p>agentgateway behaviour (mcp/guardrails/mod.rs, mcp/handler.rs): single-target methods such as
 * {@code tools/call} carry the native name and exactly one service name. Fan-out lists carry the
 * client-facing names, which are prefixed {@code <target>_<name>} when the gateway multiplexes
 * (or {@code prefixMode: always}). The delimiter is {@code _}; target names cannot contain it.
 */
public final class ToolNames {

    public static final char DELIMITER = '_';

    public record Split(String target, String name, boolean prefixed) {
    }

    private final String mode; // auto | always | never

    public ToolNames(String mode) {
        this.mode = mode;
    }

    /** Splits a name seen in a list response. Returns null if it cannot be attributed to a target. */
    public Split splitListName(String clientName, List<String> serviceNames, Registry registry) {
        if (clientName == null || serviceNames.isEmpty()) {
            return null;
        }
        boolean single = serviceNames.size() == 1;
        switch (mode) {
            case "never":
                return single ? new Split(serviceNames.get(0), clientName, false) : null;
            case "always":
                return splitPrefixed(clientName, serviceNames);
            default:
                if (!single) {
                    return splitPrefixed(clientName, serviceNames);
                }
                // One fanned-out backend: names are prefixed only if the gateway has several targets
                // configured (some excluded by a condition) or prefixMode=always. Prefer the reading
                // that the registry knows about; otherwise use the prefix if it matches the backend.
                String target = serviceNames.get(0);
                Split prefixed = splitPrefixed(clientName, serviceNames);
                if (prefixed != null && registry.byUpstream(target, prefixed.name()).isPresent()) {
                    return prefixed;
                }
                if (registry.byUpstream(target, clientName).isPresent()) {
                    return new Split(target, clientName, false);
                }
                return prefixed != null ? prefixed : new Split(target, clientName, false);
        }
    }

    private static Split splitPrefixed(String clientName, List<String> serviceNames) {
        int i = clientName.indexOf(DELIMITER);
        if (i <= 0 || i == clientName.length() - 1) {
            return null;
        }
        String target = clientName.substring(0, i);
        if (!serviceNames.contains(target)) {
            return null;
        }
        return new Split(target, clientName.substring(i + 1), true);
    }

    public static String join(Split split, String name) {
        return split.prefixed() ? split.target() + DELIMITER + name : name;
    }
}
