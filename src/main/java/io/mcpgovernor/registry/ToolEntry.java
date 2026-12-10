package io.mcpgovernor.registry;

import com.fasterxml.jackson.annotation.JsonProperty;
import io.mcpgovernor.config.Durations;

import java.math.BigDecimal;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * One reviewed tool in the registry (one YAML file, or one item of a {@code tools:} list).
 * Field names are snake_case in YAML, see the design doc section 4.6.
 *
 * @param target       agentgateway MCP target name
 * @param upstreamName tool name as the adapter MCP server exposes it
 * @param alias        optional client-facing name (shown as {@code <target>_<alias>} when prefixed)
 * @param status       draft | approved | deprecated; only approved tools are exposed
 * @param risk         low | medium | high (informational; approval is driven by {@code approval.required})
 * @param pinnedHash   {@code sha256:...} of the upstream's original definition, computed by {@code mcp-governor hash}
 * @param constraints  argument name -> identity attribute; the argument is forced to the caller's attribute value
 * @param outputFields output field name -> sensitivity level (public | internal | confidential | secret)
 */
public record ToolEntry(
        String target,
        String upstreamName,
        String alias,
        String status,
        String owner,
        String risk,
        ApprovalPolicy approval,
        String title,
        String description,
        Map<String, Object> annotations,
        String pinnedHash,
        Access access,
        Map<String, String> constraints,
        Map<String, ArgRule> argRules,
        Map<String, String> outputFields,
        String evals) {

    public ToolEntry {
        status = status == null ? "draft" : status;
        risk = risk == null ? "low" : risk;
        approval = approval == null ? new ApprovalPolicy(false, List.of(), null, null) : approval;
        annotations = annotations == null ? Map.of() : Map.copyOf(annotations);
        access = access == null ? new Access(List.of(), List.of()) : access;
        constraints = constraints == null ? Map.of() : Map.copyOf(constraints);
        argRules = argRules == null ? Map.of() : Map.copyOf(argRules);
        outputFields = outputFields == null ? Map.of() : Map.copyOf(outputFields);
    }

    public boolean approved() {
        return "approved".equals(status);
    }

    public boolean approvalRequired() {
        return Boolean.TRUE.equals(approval.required());
    }

    /** Name shown to clients, without the target prefix. */
    public String exposedName() {
        return alias == null || alias.isBlank() ? upstreamName : alias;
    }

    public String key() {
        return target + "/" + upstreamName;
    }

    /**
     * @param approvers         {@code group:<name>} or {@code user:<id>}; empty means any authenticated approver
     * @param ttl               how long a request stays valid, e.g. {@code 30m}
     * @param allowSelfApproval overrides the global setting for this tool
     */
    public record ApprovalPolicy(Boolean required, List<String> approvers, String ttl, Boolean allowSelfApproval) {
        public ApprovalPolicy {
            required = required != null && required;
            approvers = approvers == null ? List.of() : List.copyOf(approvers);
        }

        public Duration ttlOr(Duration fallback) {
            return Durations.parse(ttl, fallback);
        }
    }

    /** Callers allowed to use the tool: any listed group or user. Both empty means every authenticated user. */
    public record Access(List<String> groups, List<String> users) {
        public Access {
            groups = groups == null ? List.of() : List.copyOf(groups);
            users = users == null ? List.of() : List.copyOf(users);
        }

        public boolean unrestricted() {
            return groups.isEmpty() && users.isEmpty();
        }
    }

    /** Declarative argument checks, evaluated before any external policy engine. */
    public record ArgRule(
            Boolean required,
            String pattern,
            @JsonProperty("enum") List<String> allowed,
            BigDecimal min,
            BigDecimal max,
            Integer maxLength,
            String message) {
        public ArgRule {
            required = required != null && required;
            allowed = allowed == null ? List.of() : List.copyOf(allowed);
        }
    }
}
