package io.mcpgovernor.catalog;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.mcpgovernor.json.CanonicalJson;
import io.mcpgovernor.json.Json;

import java.util.List;

/**
 * Fingerprint of a tool definition as the upstream serves it. Anything a model reads or a client
 * relies on is included, so a silent change of description, schema or hints changes the hash
 * (the "rug pull" defence). The target prefix is stripped so the hash does not depend on how the
 * gateway multiplexes.
 */
public final class ToolHasher {

    static final List<String> FIELDS = List.of("title", "description", "inputSchema", "outputSchema", "annotations");

    private ToolHasher() {
    }

    public static String hash(JsonNode tool, String upstreamName) {
        ObjectNode n = Json.MCP.createObjectNode();
        n.put("name", upstreamName);
        for (String f : FIELDS) {
            JsonNode v = tool.get(f);
            if (v != null && !v.isNull()) {
                n.set(f, v);
            }
        }
        return CanonicalJson.sha256(n);
    }
}
