package io.mcpgovernor.authz;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.Map;
import java.util.UUID;

/**
 * Policy decision for one tools/call.
 *
 * @param constraints arguments the policy forces (argument name -> value), e.g. the caller's org id
 */
public record Decision(Effect effect, String reason, Map<String, JsonNode> constraints, String id) {

    public enum Effect {
        ALLOW, REQUIRE_APPROVAL, DENY;

        public Effect stricter(Effect other) {
            return other.ordinal() > ordinal() ? other : this;
        }
    }

    public Decision {
        constraints = constraints == null ? Map.of() : Map.copyOf(constraints);
        id = id == null ? UUID.randomUUID().toString() : id;
    }

    public static Decision allow(Map<String, JsonNode> constraints) {
        return new Decision(Effect.ALLOW, null, constraints, null);
    }

    public static Decision requireApproval(Map<String, JsonNode> constraints) {
        return new Decision(Effect.REQUIRE_APPROVAL, null, constraints, null);
    }

    public static Decision deny(String reason) {
        return new Decision(Effect.DENY, reason, Map.of(), null);
    }

    public boolean denied() {
        return effect == Effect.DENY;
    }
}
