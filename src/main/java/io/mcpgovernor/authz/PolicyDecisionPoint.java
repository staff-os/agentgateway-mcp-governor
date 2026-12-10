package io.mcpgovernor.authz;

import com.fasterxml.jackson.databind.node.ObjectNode;
import io.mcpgovernor.identity.Identity;
import io.mcpgovernor.registry.ToolEntry;

/** Decides whether a caller may run a tool with these arguments. */
public interface PolicyDecisionPoint {

    /**
     * @param args the arguments as the client sent them, without the approval argument.
     *             Implementations must not modify them; forced values go into {@link Decision#constraints()}.
     */
    Decision decide(Identity identity, ToolEntry tool, ObjectNode args);
}
