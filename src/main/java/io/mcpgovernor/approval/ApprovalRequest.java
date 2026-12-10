package io.mcpgovernor.approval;

import java.util.List;

/**
 * One approval request. Stored as snake_case JSON (the Redis Lua scripts read
 * {@code status}, {@code binding_hash} and {@code expires_at_ms}).
 *
 * @param bindingHash hash of (requester, target, tool, canonical arguments); a retry must match it
 * @param argsPreview canonical arguments shown to approvers (truncated)
 */
public record ApprovalRequest(
        String id,
        Status status,
        String requester,
        String target,
        String tool,
        String exposedName,
        String argsHash,
        String bindingHash,
        String argsPreview,
        List<String> approvers,
        boolean allowSelfApproval,
        String traceId,
        long createdAtMs,
        long expiresAtMs,
        String approver,
        String comment,
        Long decidedAtMs,
        Long consumedAtMs) {

    public enum Status { PENDING, APPROVED, REJECTED, CONSUMED }

    public ApprovalRequest {
        approvers = approvers == null ? List.of() : List.copyOf(approvers);
    }

    public boolean expired(long nowMs) {
        return nowMs > expiresAtMs;
    }

    public ApprovalRequest decided(Status s, String by, String why, long nowMs) {
        return new ApprovalRequest(id, s, requester, target, tool, exposedName, argsHash, bindingHash, argsPreview,
                approvers, allowSelfApproval, traceId, createdAtMs, expiresAtMs, by, why, nowMs, consumedAtMs);
    }

    public ApprovalRequest consumed(long nowMs) {
        return new ApprovalRequest(id, Status.CONSUMED, requester, target, tool, exposedName, argsHash, bindingHash,
                argsPreview, approvers, allowSelfApproval, traceId, createdAtMs, expiresAtMs, approver, comment,
                decidedAtMs, nowMs);
    }
}
