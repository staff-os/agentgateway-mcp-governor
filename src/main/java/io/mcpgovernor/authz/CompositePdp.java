package io.mcpgovernor.authz;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.mcpgovernor.identity.Identity;
import io.mcpgovernor.registry.ToolEntry;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Runs several PDPs in order. The strictest effect wins, the first deny short-circuits, and
 * constraints are merged; two PDPs forcing different values for one argument is a deny.
 */
public final class CompositePdp implements PolicyDecisionPoint {

    private final List<PolicyDecisionPoint> delegates;

    public CompositePdp(List<PolicyDecisionPoint> delegates) {
        this.delegates = List.copyOf(delegates);
    }

    @Override
    public Decision decide(Identity identity, ToolEntry tool, ObjectNode args) {
        Decision.Effect effect = Decision.Effect.ALLOW;
        String reason = null;
        Map<String, JsonNode> constraints = new LinkedHashMap<>();
        StringBuilder ids = new StringBuilder();
        for (PolicyDecisionPoint p : delegates) {
            Decision d = p.decide(identity, tool, args);
            if (!ids.isEmpty()) {
                ids.append('+');
            }
            ids.append(d.id());
            if (d.denied()) {
                return new Decision(Decision.Effect.DENY, d.reason(), Map.of(), ids.toString());
            }
            for (Map.Entry<String, JsonNode> c : d.constraints().entrySet()) {
                JsonNode prev = constraints.putIfAbsent(c.getKey(), c.getValue());
                if (prev != null && !prev.equals(c.getValue())) {
                    return new Decision(Decision.Effect.DENY,
                            "授权策略对参数 " + c.getKey() + " 给出了相互冲突的限制，调用被拒绝。", Map.of(), ids.toString());
                }
            }
            effect = effect.stricter(d.effect());
            if (d.reason() != null) {
                reason = d.reason();
            }
        }
        return new Decision(effect, reason, constraints, ids.toString());
    }
}
