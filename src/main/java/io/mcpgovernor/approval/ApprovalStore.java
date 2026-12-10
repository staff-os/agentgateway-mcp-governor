package io.mcpgovernor.approval;

import java.util.List;
import java.util.Optional;

/** Persistence for approval requests. State transitions must be atomic across replicas. */
public interface ApprovalStore {

    enum ConsumeResult { OK, NOT_FOUND, PENDING, REJECTED, EXPIRED, MISMATCH, ALREADY_USED }

    enum DecideResult { OK, NOT_FOUND, NOT_PENDING, EXPIRED }

    void create(ApprovalRequest request);

    Optional<ApprovalRequest> get(String id);

    /** A still-pending, unexpired request with the same binding, so retries do not spam approvers. */
    Optional<ApprovalRequest> findPending(String bindingHash, long nowMs);

    /** PENDING -> APPROVED/REJECTED. */
    DecideResult decide(String id, boolean approve, String approver, String comment, long nowMs);

    /** APPROVED -> CONSUMED, only if the binding matches and the request has not expired. Single use. */
    ConsumeResult consume(String id, String bindingHash, long nowMs);

    List<ApprovalRequest> listPending(long nowMs);
}
