package io.mcpgovernor.identity;

import io.mcpgovernor.config.GovernorConfig;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * Caller identity, taken from the gateway's CEL-evaluated {@code metadata} (never from client
 * headers). Example gateway config: {@code metadata: {user: 'jwt.sub', groups: 'jwt.groups'}}.
 *
 * @param attributes every metadata key, for constraints and policy input (e.g. {@code org})
 */
public record Identity(String user, List<String> groups, String client, String session, Map<String, Object> attributes) {

    public Identity {
        groups = groups == null ? List.of() : List.copyOf(groups);
        attributes = attributes == null ? Map.of() : attributes;
    }

    public static Identity from(Map<String, Object> metadata, GovernorConfig.Identity cfg) {
        return new Identity(
                str(metadata.get(cfg.userKey())),
                list(metadata.get(cfg.groupsKey())),
                str(metadata.get(cfg.clientKey())),
                str(metadata.get(cfg.sessionKey())),
                metadata);
    }

    public boolean authenticated() {
        return user != null && !user.isBlank();
    }

    public boolean inAnyGroup(Collection<String> wanted) {
        for (String g : wanted) {
            if (groups.contains(g)) {
                return true;
            }
        }
        return false;
    }

    /** String form of an attribute, or null. */
    public String attribute(String key) {
        return str(attributes.get(key));
    }

    private static String str(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o);
        return s.isBlank() ? null : s;
    }

    private static List<String> list(Object o) {
        if (o == null) {
            return List.of();
        }
        if (o instanceof Collection<?> c) {
            List<String> out = new ArrayList<>();
            for (Object e : c) {
                if (e != null) {
                    out.add(String.valueOf(e));
                }
            }
            return out;
        }
        // Comma or space separated string, e.g. a "scope" claim.
        return Arrays.stream(String.valueOf(o).split("[,\\s]+")).filter(s -> !s.isBlank()).toList();
    }
}
