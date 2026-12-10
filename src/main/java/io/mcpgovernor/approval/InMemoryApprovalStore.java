package io.mcpgovernor.approval;

import java.time.Duration;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Single-replica store for development and tests. */
public final class InMemoryApprovalStore implements ApprovalStore {

    /** Keep decided requests around for this long after they expire (admin API, audit lookups). */
    private static final long RETENTION_MS = Duration.ofDays(1).toMillis();

    private final Map<String, ApprovalRequest> byId = new HashMap<>();

    @Override
    public synchronized void create(ApprovalRequest r) {
        purge(r.createdAtMs());
        if (byId.putIfAbsent(r.id(), r) != null) {
            throw new IllegalStateException("duplicate approval id " + r.id());
        }
    }

    @Override
    public synchronized Optional<ApprovalRequest> get(String id) {
        return Optional.ofNullable(byId.get(id));
    }

    @Override
    public synchronized Optional<ApprovalRequest> findPending(String bindingHash, long nowMs) {
        return byId.values().stream()
                .filter(r -> r.status() == ApprovalRequest.Status.PENDING)
                .filter(r -> !r.expired(nowMs))
                .filter(r -> r.bindingHash().equals(bindingHash))
                .findFirst();
    }

    @Override
    public synchronized DecideResult decide(String id, boolean approve, String approver, String comment, long nowMs) {
        ApprovalRequest r = byId.get(id);
        if (r == null) {
            return DecideResult.NOT_FOUND;
        }
        if (r.expired(nowMs)) {
            return DecideResult.EXPIRED;
        }
        if (r.status() != ApprovalRequest.Status.PENDING) {
            return DecideResult.NOT_PENDING;
        }
        byId.put(id, r.decided(approve ? ApprovalRequest.Status.APPROVED : ApprovalRequest.Status.REJECTED,
                approver, comment, nowMs));
        return DecideResult.OK;
    }

    @Override
    public synchronized ConsumeResult consume(String id, String bindingHash, long nowMs) {
        ApprovalRequest r = byId.get(id);
        if (r == null) {
            return ConsumeResult.NOT_FOUND;
        }
        if (!r.bindingHash().equals(bindingHash)) {
            return ConsumeResult.MISMATCH;
        }
        if (r.expired(nowMs)) {
            return ConsumeResult.EXPIRED;
        }
        return switch (r.status()) {
            case PENDING -> ConsumeResult.PENDING;
            case REJECTED -> ConsumeResult.REJECTED;
            case CONSUMED -> ConsumeResult.ALREADY_USED;
            case APPROVED -> {
                byId.put(id, r.consumed(nowMs));
                yield ConsumeResult.OK;
            }
        };
    }

    @Override
    public synchronized List<ApprovalRequest> listPending(long nowMs) {
        return byId.values().stream()
                .filter(r -> r.status() == ApprovalRequest.Status.PENDING && !r.expired(nowMs))
                .sorted(Comparator.comparingLong(ApprovalRequest::createdAtMs))
                .toList();
    }

    private void purge(long nowMs) {
        byId.values().removeIf(r -> nowMs > r.expiresAtMs() + RETENTION_MS);
    }
}
