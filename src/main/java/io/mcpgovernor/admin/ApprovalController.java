package io.mcpgovernor.admin;

import io.mcpgovernor.approval.ApprovalRequest;
import io.mcpgovernor.approval.ApprovalService;
import io.mcpgovernor.config.GovernorConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;

/**
 * Approval API, for an IM bot, a ticketing system or an approval UI.
 *
 * <p>Who is approving depends on how the caller authenticated (see {@link AdminSecurityConfiguration}):
 * with an SSO JWT the approver and their groups come from the token and the body's {@code approver}
 * fields are ignored; with the static admin token the caller is a trusted integration that has
 * authenticated the human itself and passes {@code approver} and {@code approver_groups}.
 */
@RestController
class ApprovalController {

    private static final Logger log = LoggerFactory.getLogger(ApprovalController.class);

    private final ApprovalService approvals;
    private final GovernorConfig.Admin cfg;

    ApprovalController(ApprovalService approvals, GovernorConfig cfg) {
        this.approvals = approvals;
        this.cfg = cfg.admin();
    }

    record DecisionRequest(String approver, List<String> approverGroups, String comment) {
    }

    private record Approver(String id, List<String> groups) {
    }

    @GetMapping("/approvals")
    List<ApprovalRequest> pending() {
        return approvals.pending();
    }

    @GetMapping("/approvals/{id}")
    ApprovalRequest get(@PathVariable String id) {
        return approvals.get(id).orElseThrow(() -> new ApprovalService.ApprovalException(404, "approval not found"));
    }

    @PostMapping("/approvals/{id}/{action:approve|reject}")
    ApprovalRequest decide(@PathVariable String id, @PathVariable String action,
                           @RequestBody(required = false) DecisionRequest body, Authentication auth) {
        Approver who = auth instanceof JwtAuthenticationToken jwt ? fromJwt(jwt.getToken()) : fromBody(body);
        ApprovalRequest r = approvals.decide(id, action.equals("approve"), who.id(), who.groups(),
                body == null ? null : body.comment());
        log.info("approval {} {} by {} (via {})", id, r.status(), r.approver(), auth.getName());
        return r;
    }

    private Approver fromJwt(Jwt jwt) {
        String id = jwt.getClaimAsString(cfg.approverClaim());
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("token has no " + cfg.approverClaim() + " claim");
        }
        Object g = jwt.getClaim(cfg.groupsClaim());
        List<String> groups = switch (g) {
            case null -> List.of();
            case Collection<?> c -> c.stream().map(String::valueOf).toList();
            default -> Arrays.stream(String.valueOf(g).split("[,\\s]+")).filter(s -> !s.isEmpty()).toList();
        };
        return new Approver(id, groups);
    }

    private static Approver fromBody(DecisionRequest body) {
        if (body == null || body.approver() == null || body.approver().isBlank()) {
            throw new IllegalArgumentException("approver is required");
        }
        return new Approver(body.approver(), body.approverGroups() == null ? List.of() : body.approverGroups());
    }
}
