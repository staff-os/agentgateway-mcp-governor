package io.mcpgovernor.approval;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Development notifier: approvers read the log and use the admin API. */
public final class LogNotifier implements ApprovalNotifier {

    private static final Logger log = LoggerFactory.getLogger(LogNotifier.class);

    @Override
    public void requested(ApprovalRequest r) {
        log.info("approval {} requested by {} for {}/{} (approvers {}) args {}",
                r.id(), r.requester(), r.target(), r.tool(), r.approvers(), r.argsPreview());
    }

    @Override
    public void decided(ApprovalRequest r) {
        log.info("approval {} {} by {}", r.id(), r.status(), r.approver());
    }
}
