package io.mcpgovernor.approval;

import com.fasterxml.jackson.databind.node.ObjectNode;
import io.mcpgovernor.config.GovernorConfig;
import io.mcpgovernor.identity.Identity;
import io.mcpgovernor.json.CanonicalJson;
import io.mcpgovernor.json.Json;
import io.mcpgovernor.metrics.Metrics;
import io.mcpgovernor.registry.ToolEntry;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

/**
 * Asynchronous human approval (design doc 4.2.4): deny with a ticket id -> approver decides ->
 * the agent retries with the ticket id. A ticket is bound to (user, target, tool, arguments) and
 * can be used once.
 */
public final class ApprovalService {

    private static final char[] ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789".toCharArray();
    private static final int PREVIEW_MAX = 2000;

    private final ApprovalStore store;
    private final ApprovalNotifier notifier;
    private final GovernorConfig.Approval cfg;
    private final Metrics metrics;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public ApprovalService(ApprovalStore store, ApprovalNotifier notifier, GovernorConfig.Approval cfg,
                           Metrics metrics, Clock clock) {
        this.store = store;
        this.notifier = notifier;
        this.cfg = cfg;
        this.metrics = metrics;
        this.clock = clock;
    }

    public static String bindingHash(String user, String target, String tool, String argsHash) {
        ObjectNode n = Json.MCP.createObjectNode();
        n.put("user", user);
        n.put("target", target);
        n.put("tool", tool);
        n.put("args", argsHash);
        return CanonicalJson.sha256(n);
    }

    /** Returns the pending request for this exact call, creating (and announcing) one if needed. */
    public ApprovalRequest requestFor(Identity who, ToolEntry tool, ObjectNode args, String argsHash, String traceId) {
        long now = clock.millis();
        String binding = bindingHash(who.user(), tool.target(), tool.upstreamName(), argsHash);
        Optional<ApprovalRequest> existing = store.findPending(binding, now);
        if (existing.isPresent()) {
            metrics.inc("governor_approvals_total", "event", "reused");
            return existing.get();
        }
        Duration ttl = tool.approval().ttlOr(cfg.defaultTtlDuration());
        boolean allowSelf = tool.approval().allowSelfApproval() != null
                ? tool.approval().allowSelfApproval()
                : cfg.allowSelfApproval();
        String preview = CanonicalJson.canonical(args);
        if (preview.length() > PREVIEW_MAX) {
            preview = preview.substring(0, PREVIEW_MAX) + "...(truncated)";
        }
        ApprovalRequest r = new ApprovalRequest(newId(), ApprovalRequest.Status.PENDING, who.user(),
                tool.target(), tool.upstreamName(), tool.exposedName(), argsHash, binding, preview,
                tool.approval().approvers(), allowSelf, traceId, now, now + ttl.toMillis(),
                null, null, null, null);
        store.create(r);
        metrics.inc("governor_approvals_total", "event", "requested", "target", tool.target());
        notifier.requested(r);
        return r;
    }

    public ApprovalStore.ConsumeResult consume(String approvalId, Identity who, ToolEntry tool, String argsHash) {
        String binding = bindingHash(who.user(), tool.target(), tool.upstreamName(), argsHash);
        ApprovalStore.ConsumeResult res = store.consume(approvalId, binding, clock.millis());
        metrics.inc("governor_approvals_total", "event", "consume_" + res.name().toLowerCase());
        return res;
    }

    /**
     * Called by the admin API on behalf of an approver (IM bot / ticketing system).
     *
     * @param approverGroups groups of the approver as asserted by the calling system
     */
    public ApprovalRequest decide(String id, boolean approve, String approver, List<String> approverGroups,
                                  String comment) {
        if (approver == null || approver.isBlank()) {
            throw new ApprovalException(400, "approver is required");
        }
        ApprovalRequest r = store.get(id).orElseThrow(() -> new ApprovalException(404, "approval not found"));
        if (approve && !r.allowSelfApproval() && approver.equals(r.requester())) {
            throw new ApprovalException(403, "requester cannot approve their own request");
        }
        if (!r.approvers().isEmpty() && !allowedApprover(r.approvers(), approver,
                approverGroups == null ? List.of() : approverGroups)) {
            throw new ApprovalException(403, "approver is not in " + r.approvers());
        }
        ApprovalStore.DecideResult res = store.decide(id, approve, approver, comment, clock.millis());
        switch (res) {
            case OK -> {
            }
            case NOT_FOUND -> throw new ApprovalException(404, "approval not found");
            case EXPIRED -> throw new ApprovalException(409, "approval expired");
            case NOT_PENDING -> throw new ApprovalException(409, "approval already decided");
        }
        metrics.inc("governor_approvals_total", "event", approve ? "approved" : "rejected");
        ApprovalRequest decided = store.get(id).orElse(r);
        notifier.decided(decided);
        return decided;
    }

    public Optional<ApprovalRequest> get(String id) {
        return store.get(id);
    }

    public List<ApprovalRequest> pending() {
        return store.listPending(clock.millis());
    }

    static boolean allowedApprover(List<String> approvers, String approver, List<String> groups) {
        for (String a : approvers) {
            if (a.startsWith("user:") && a.substring(5).equals(approver)) {
                return true;
            }
            if (a.startsWith("group:") && groups.contains(a.substring(6))) {
                return true;
            }
        }
        return false;
    }

    private String newId() {
        StringBuilder sb = new StringBuilder("AP-");
        for (int i = 0; i < 10; i++) {
            sb.append(ALPHABET[random.nextInt(ALPHABET.length)]);
        }
        return sb.toString();
    }

    /** Admin API error with an HTTP status. */
    public static final class ApprovalException extends RuntimeException {
        private final int status;

        public ApprovalException(int status, String message) {
            super(message);
            this.status = status;
        }

        public int status() {
            return status;
        }
    }
}
