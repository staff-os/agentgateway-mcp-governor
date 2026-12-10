package io.mcpgovernor.audit;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * One governor decision. Joined with agentgateway access logs by {@code trace_id}
 * (the gateway propagates trace context on the ExtMcp gRPC call).
 *
 * @param decision allow | deny | approval_required | redacted | list_filtered | pass
 */
public record AuditEvent(
        String ts,
        String traceId,
        String phase,
        String method,
        String target,
        String tool,
        String exposedName,
        String user,
        String client,
        String session,
        String decision,
        String reason,
        String decisionId,
        String approvalId,
        String argsSha256,
        JsonNode arguments,
        Integer redactions,
        Integer toolsKept,
        Integer toolsDropped,
        Double latencyMs) {
}
