package io.mcpgovernor.approval;

/** Tells approvers that a request is waiting. Must not block the gRPC call. */
public interface ApprovalNotifier {

    void requested(ApprovalRequest request);

    default void decided(ApprovalRequest request) {
    }
}
