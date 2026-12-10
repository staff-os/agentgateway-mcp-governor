package io.mcpgovernor.authz;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.mcpgovernor.identity.Identity;
import io.mcpgovernor.json.Json;
import io.mcpgovernor.metrics.Metrics;
import io.mcpgovernor.registry.ToolEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Delegates to an OPA decision endpoint ({@code POST <url>} with {@code {"input": ...}}).
 * Expected result: {@code {"effect": "allow|deny|require_approval", "reason": "...", "constraints": {...}}}.
 * Any failure denies (fail closed).
 */
public final class OpaPdp implements PolicyDecisionPoint {

    private static final Logger log = LoggerFactory.getLogger(OpaPdp.class);

    private final HttpClient http;
    private final URI url;
    private final Duration timeout;
    private final Metrics metrics;

    public OpaPdp(String url, Duration timeout, Metrics metrics) {
        this.url = URI.create(url);
        this.timeout = timeout;
        this.metrics = metrics;
        this.http = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    @Override
    public Decision decide(Identity id, ToolEntry tool, ObjectNode args) {
        long start = System.nanoTime();
        try {
            ObjectNode body = Json.MCP.createObjectNode();
            body.set("input", input(id, tool, args));
            HttpRequest req = HttpRequest.newBuilder(url)
                    .timeout(timeout)
                    .header("content-type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(Json.bytes(body)))
                    .build();
            HttpResponse<byte[]> resp = http.send(req, HttpResponse.BodyHandlers.ofByteArray());
            if (resp.statusCode() / 100 != 2) {
                throw new IllegalStateException("OPA returned HTTP " + resp.statusCode());
            }
            JsonNode result = Json.parseObject(resp.body()).path("result");
            metrics.inc("governor_opa_requests_total", "result", "ok");
            return parse(result);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return unavailable(e);
        } catch (Exception e) {
            return unavailable(e);
        } finally {
            metrics.observeSeconds("governor_opa_request", (System.nanoTime() - start) / 1e9);
        }
    }

    private Decision unavailable(Exception e) {
        metrics.inc("governor_opa_requests_total", "result", "error");
        log.warn("OPA decision failed, denying: {}", e.toString());
        return Decision.deny("授权服务暂时不可用，请稍后重试。");
    }

    static ObjectNode input(Identity id, ToolEntry tool, ObjectNode args) {
        ObjectNode in = Json.MCP.createObjectNode();
        ObjectNode who = in.putObject("identity");
        who.put("user", id.user());
        who.set("groups", Json.MCP.valueToTree(id.groups()));
        who.put("client", id.client());
        who.put("session", id.session());
        who.set("attributes", Json.MCP.valueToTree(id.attributes()));
        ObjectNode t = in.putObject("tool");
        t.put("target", tool.target());
        t.put("name", tool.upstreamName());
        t.put("exposed_name", tool.exposedName());
        t.put("risk", tool.risk());
        t.put("owner", tool.owner());
        t.put("approval_required", tool.approvalRequired());
        in.set("arguments", args);
        return in;
    }

    static Decision parse(JsonNode result) {
        if (result == null || result.isMissingNode() || result.isNull()) {
            return Decision.deny("授权策略没有给出结论，调用被拒绝。");
        }
        if (result.isBoolean()) { // allow-style policies
            return result.booleanValue() ? Decision.allow(Map.of()) : Decision.deny("授权策略拒绝了这次调用。");
        }
        String effect = result.path("effect").asText("deny");
        String reason = result.path("reason").asText(null);
        Map<String, JsonNode> constraints = new LinkedHashMap<>();
        result.path("constraints").fields().forEachRemaining(e -> constraints.put(e.getKey(), e.getValue()));
        return switch (effect) {
            case "allow" -> Decision.allow(constraints);
            case "require_approval" -> new Decision(Decision.Effect.REQUIRE_APPROVAL, reason, constraints, null);
            default -> Decision.deny(reason != null ? reason : "授权策略拒绝了这次调用。");
        };
    }
}
