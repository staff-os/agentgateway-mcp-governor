package io.mcpgovernor.catalog;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.mcpgovernor.config.GovernorConfig;
import io.mcpgovernor.json.Json;
import io.mcpgovernor.metrics.Metrics;
import io.mcpgovernor.registry.Registry;
import io.mcpgovernor.registry.RegistryHolder;
import io.mcpgovernor.registry.ToolEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Optional;

/**
 * Tool catalog governance (design doc 4.2.2): allowlist, reviewed descriptions, annotations,
 * aliases, definition pinning, and the injected approval argument.
 */
public final class CatalogService {

    private static final Logger log = LoggerFactory.getLogger(CatalogService.class);

    static final String APPROVAL_PARAM_DESCRIPTION =
            "审批单号。只有在此前调用返回“需要审批”、且审批已经通过后才填写；其他情况不要填写。";

    private final RegistryHolder registry;
    private final DriftTracker drift;
    private final GovernorConfig.Catalog cfg;
    private final ToolNames names;
    private final Metrics metrics;

    public CatalogService(RegistryHolder registry, DriftTracker drift, GovernorConfig config, Metrics metrics) {
        this.registry = registry;
        this.drift = drift;
        this.cfg = config.catalog();
        this.names = new ToolNames(config.prefixed());
        this.metrics = metrics;
    }

    public record ListOutcome(byte[] mutated, int kept, int dropped) {
        public boolean changed() {
            return mutated != null;
        }
    }

    /**
     * Rewrites a {@code tools/list} result. Returns {@code mutated == null} when nothing changed.
     * Hashes are computed from the upstream's original definition, before any rewrite.
     */
    public ListOutcome rewriteToolsList(byte[] resultJson, List<String> serviceNames) {
        ObjectNode root = Json.parseObject(resultJson);
        JsonNode toolsNode = root.get("tools");
        if (toolsNode == null || !toolsNode.isArray()) {
            return new ListOutcome(null, 0, 0);
        }
        Registry reg = registry.current();
        ArrayNode out = Json.MCP.createArrayNode();
        boolean changed = false;
        int dropped = 0;
        for (JsonNode t : toolsNode) {
            if (!(t instanceof ObjectNode tool)) {
                changed = true;
                dropped++;
                continue;
            }
            String clientName = tool.path("name").asText(null);
            ToolNames.Split split = names.splitListName(clientName, serviceNames, reg);
            if (split == null) {
                if (cfg.hideUnregistered()) {
                    log.warn("tools/list: cannot attribute tool '{}' to a target {}; hidden", clientName, serviceNames);
                    metrics.inc("governor_catalog_hidden_total", "reason", "unattributed", "target", "");
                    changed = true;
                    dropped++;
                } else {
                    out.add(tool);
                }
                continue;
            }
            String hash = ToolHasher.hash(tool, split.name());
            drift.observe(split.target(), split.name(), hash);

            Optional<ToolEntry> found = reg.byUpstream(split.target(), split.name());
            String hideReason = hideReason(found, split, hash);
            if (hideReason != null) {
                metrics.inc("governor_catalog_hidden_total", "reason", hideReason, "target", split.target());
                changed = true;
                dropped++;
                continue;
            }
            if (found.isEmpty()) { // unregistered but governor.catalog.hide-unregistered=false
                out.add(tool);
                continue;
            }
            if (apply(tool, found.get(), split)) {
                changed = true;
            }
            out.add(tool);
        }
        if (!changed) {
            return new ListOutcome(null, out.size(), 0);
        }
        root.set("tools", out);
        return new ListOutcome(Json.bytes(root), out.size(), dropped);
    }

    /** Null when the tool may be listed; otherwise a short metric reason. */
    private String hideReason(Optional<ToolEntry> found, ToolNames.Split split, String hash) {
        if (found.isEmpty()) {
            if (cfg.hideUnregistered()) {
                log.info("tools/list: unregistered tool {}/{} hidden (hash {})", split.target(), split.name(), hash);
                return "unregistered";
            }
            return null;
        }
        ToolEntry e = found.get();
        if (!e.approved()) {
            return "not_approved";
        }
        if (cfg.pinning().equals("off")) {
            return null;
        }
        if (e.pinnedHash() == null) {
            if (cfg.pinning().equals("enforce")) {
                log.warn("tools/list: {} has no pinned_hash (observed {}); hidden", e.key(), hash);
                return "unpinned";
            }
            return null;
        }
        if (!e.pinnedHash().equals(hash)) {
            log.warn("tools/list: definition drift for {}: pinned {} observed {}", e.key(), e.pinnedHash(), hash);
            metrics.inc("governor_catalog_drift_total", "target", e.target(), "tool", e.upstreamName());
            return cfg.pinning().equals("enforce") ? "drift" : null;
        }
        return null;
    }

    /** Applies registry overrides in place. Returns true if anything changed. */
    private boolean apply(ObjectNode tool, ToolEntry e, ToolNames.Split split) {
        String before = tool.toString();
        tool.put("name", ToolNames.join(split, e.exposedName()));
        if (e.description() != null) {
            tool.put("description", e.description().strip());
        }
        if (e.title() != null) {
            tool.put("title", e.title());
        }
        if (!e.annotations().isEmpty()) {
            ObjectNode ann = tool.get("annotations") instanceof ObjectNode a ? a : tool.putObject("annotations");
            e.annotations().forEach((k, v) -> ann.set(k, Json.MCP.valueToTree(v)));
        }
        if (e.approvalRequired()) {
            ObjectNode schema = tool.get("inputSchema") instanceof ObjectNode s ? s : tool.putObject("inputSchema");
            if (!schema.has("type")) {
                schema.put("type", "object");
            }
            ObjectNode props = schema.get("properties") instanceof ObjectNode p ? p : schema.putObject("properties");
            props.putObject(cfg.approvalParam())
                    .put("type", "string")
                    .put("description", APPROVAL_PARAM_DESCRIPTION);
        }
        return !before.equals(tool.toString());
    }

    /**
     * Whether a tools/call to this registered tool may proceed from the catalog's point of view.
     * Returns a denial message for the agent, or empty.
     */
    public Optional<String> callDenial(ToolEntry e) {
        String shown = e.exposedName();
        if (!e.approved()) {
            return Optional.of("工具 " + shown + " 当前状态为 " + e.status() + "，未开放调用。");
        }
        if (cfg.pinning().equals("off")) {
            return Optional.empty();
        }
        if (e.pinnedHash() == null) {
            return cfg.pinning().equals("enforce")
                    ? Optional.of("工具 " + shown + " 尚未完成定义锁定，暂不开放调用。")
                    : Optional.empty();
        }
        String observed = drift.observed(e.target(), e.upstreamName());
        if (observed != null && !observed.equals(e.pinnedHash())) {
            metrics.inc("governor_catalog_drift_total", "target", e.target(), "tool", e.upstreamName());
            if (cfg.pinning().equals("enforce")) {
                return Optional.of("工具 " + shown + " 的定义在上游发生了变化，正在等待重新评审，暂不能调用。");
            }
        }
        return Optional.empty();
    }

    public String approvalParam() {
        return cfg.approvalParam();
    }

    public boolean hideUnregistered() {
        return cfg.hideUnregistered();
    }
}
