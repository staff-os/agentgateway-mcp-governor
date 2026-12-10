package io.mcpgovernor.grpc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.protobuf.ByteString;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import io.mcpgovernor.approval.ApprovalRequest;
import io.mcpgovernor.approval.ApprovalService;
import io.mcpgovernor.approval.ApprovalStore;
import io.mcpgovernor.audit.AuditEvent;
import io.mcpgovernor.audit.AuditSink;
import io.mcpgovernor.authz.Decision;
import io.mcpgovernor.authz.PolicyDecisionPoint;
import io.mcpgovernor.catalog.CatalogService;
import io.mcpgovernor.config.GovernorConfig;
import io.mcpgovernor.dlp.DlpService;
import io.mcpgovernor.extmcp.AuthorizationError;
import io.mcpgovernor.extmcp.ExtMcpGrpc;
import io.mcpgovernor.extmcp.HeaderMutation;
import io.mcpgovernor.extmcp.McpHeader;
import io.mcpgovernor.extmcp.McpRequest;
import io.mcpgovernor.extmcp.McpRequestResult;
import io.mcpgovernor.extmcp.McpResponse;
import io.mcpgovernor.extmcp.McpResponseResult;
import io.mcpgovernor.extmcp.Pass;
import io.mcpgovernor.identity.AssertionSigner;
import io.mcpgovernor.identity.Identity;
import io.mcpgovernor.identity.StructConverter;
import io.mcpgovernor.json.CanonicalJson;
import io.mcpgovernor.json.Json;
import io.mcpgovernor.metrics.Metrics;
import io.mcpgovernor.registry.RegistryHolder;
import io.mcpgovernor.registry.ToolEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Collection;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * The agentgateway {@code ExtMcp} policy server.
 *
 * <p>Gateway wiring (see examples/agentgateway-config.yaml): one {@code kind: remote} processor with
 * {@code tools/list: response} and {@code tools/call: full}. The optional {@code modules} metadata key
 * ({@code "'catalog,authz,dlp'"}) selects modules when the governor is mounted as several processors.
 *
 * <p>Protocol facts this relies on (agentgateway main@bfcb7f6):
 * <ul>
 *   <li>tools/call carries the native tool name and one service name; lists carry client-facing names.</li>
 *   <li>The request hook runs before mcpAuthorization, so this service authorizes before it asks for approval.</li>
 *   <li>A PERMISSION_DENIED error on tools/call reaches the agent as an {@code isError: true} tool result
 *       with {@code reason} as its text; {@code UNKNOWN} would become a protocol error, so it is never used.</li>
 *   <li>A gRPC error is handled by the processor's failureMode (failClosed by default).</li>
 * </ul>
 */
public final class ExtMcpService extends ExtMcpGrpc.ExtMcpImplBase {

    private static final Logger log = LoggerFactory.getLogger(ExtMcpService.class);
    static final String TOOLS_CALL = "tools/call";
    static final String TOOLS_LIST = "tools/list";
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());

    public enum Module { CATALOG, AUTHZ, DLP }

    private final GovernorConfig cfg;
    private final RegistryHolder registry;
    private final CatalogService catalog;
    private final PolicyDecisionPoint pdp;
    private final ApprovalService approvals;
    private final AssertionSigner signer;
    private final DlpService dlp;
    private final AuditSink audit;
    private final Metrics metrics;
    private final Supplier<String> traceIds;

    public ExtMcpService(GovernorConfig cfg, RegistryHolder registry, CatalogService catalog,
                         PolicyDecisionPoint pdp, ApprovalService approvals, AssertionSigner signer,
                         DlpService dlp, AuditSink audit, Metrics metrics) {
        this(cfg, registry, catalog, pdp, approvals, signer, dlp, audit, metrics, () -> null);
    }

    /**
     * @param traceIds current W3C trace id, or null; read once per RPC on the handler thread. In the
     *                 server it comes from Micrometer Tracing, which continues the gateway's
     *                 {@code traceparent}.
     */
    public ExtMcpService(GovernorConfig cfg, RegistryHolder registry, CatalogService catalog,
                         PolicyDecisionPoint pdp, ApprovalService approvals, AssertionSigner signer,
                         DlpService dlp, AuditSink audit, Metrics metrics, Supplier<String> traceIds) {
        this.traceIds = traceIds;
        this.cfg = cfg;
        this.registry = registry;
        this.catalog = catalog;
        this.pdp = pdp;
        this.approvals = approvals;
        this.signer = signer;
        this.dlp = dlp;
        this.audit = audit;
        this.metrics = metrics;
    }

    // ---------------------------------------------------------------- request phase

    @Override
    public void checkRequest(McpRequest req, StreamObserver<McpRequestResult> obs) {
        long start = System.nanoTime();
        String result = "error";
        try {
            McpRequestResult res = handleRequest(req, start);
            result = res.getResultCase().name().toLowerCase(Locale.ROOT);
            obs.onNext(res);
            obs.onCompleted();
        } catch (RuntimeException e) {
            log.error("checkRequest failed: method={} services={}", req.getMethod(), req.getServiceNamesList(), e);
            obs.onError(Status.INTERNAL.withDescription("governor error").asRuntimeException());
        } finally {
            metrics.inc("governor_requests_total", "rpc", "check_request", "method", req.getMethod(), "result", result);
            metrics.observeSeconds("governor_check_request", (System.nanoTime() - start) / 1e9, "method", req.getMethod());
        }
    }

    McpRequestResult handleRequest(McpRequest req, long start) {
        if (!TOOLS_CALL.equals(req.getMethod())) {
            return pass();
        }
        Map<String, Object> meta = StructConverter.toMap(req.getMetadataContext());
        Set<Module> modules = modules(meta);
        Identity who = Identity.from(meta, cfg.identity());
        Rec rec = new Rec("request", req.getMethod(), who, start);
        if (req.getServiceNamesCount() != 1 || !req.hasMcpRequest()) {
            return deny(rec, AuthorizationError.Code.INVALID, "无法识别的 tools/call 请求。");
        }
        String target = req.getServiceNames(0);
        ObjectNode params = Json.parseObject(req.getMcpRequest().toByteArray());
        String name = params.path("name").asText("");
        ObjectNode args = params.get("arguments") instanceof ObjectNode a ? a.deepCopy() : Json.MCP.createObjectNode();
        rec.target = target;
        rec.tool = name;

        Optional<ToolEntry> found = registry.current().resolve(target, name);
        if (found.isEmpty()) {
            if (modules.contains(Module.CATALOG) && catalog.hideUnregistered()) {
                return deny(rec, AuthorizationError.Code.PERMISSION_DENIED, "工具 " + name + " 未登记，不能调用。");
            }
            rec.emit("pass", "unregistered tool, governor.catalog.hide-unregistered=false");
            return pass();
        }
        ToolEntry tool = found.get();
        rec.tool = tool.upstreamName();
        rec.exposedName = tool.exposedName();

        if (modules.contains(Module.CATALOG)) {
            Optional<String> denial = catalog.callDenial(tool);
            if (denial.isPresent()) {
                return deny(rec, AuthorizationError.Code.PERMISSION_DENIED, denial.get());
            }
        }

        // The approval argument is ours (injected into the schema by the catalog): never forward it.
        boolean changed = !tool.upstreamName().equals(name);
        String approvalId = null;
        JsonNode ap = args.remove(catalog.approvalParam());
        if (ap != null) {
            changed = true;
            if (ap.isTextual() && !ap.asText().isBlank()) {
                approvalId = ap.asText().trim();
            }
        }

        Decision decision = null;
        String usedApproval = null;
        if (modules.contains(Module.AUTHZ)) {
            if (cfg.identity().requireUser() && !who.authenticated()) {
                return deny(rec, AuthorizationError.Code.PERMISSION_DENIED, "无法识别调用者身份，调用被拒绝。");
            }
            decision = pdp.decide(who, tool, args);
            rec.decisionId = decision.id();
            if (decision.denied()) {
                return deny(rec, AuthorizationError.Code.PERMISSION_DENIED, decision.reason());
            }
            for (Map.Entry<String, JsonNode> c : decision.constraints().entrySet()) {
                JsonNode prev = args.get(c.getKey());
                if (prev == null || prev.isNull() || !prev.asText().equals(c.getValue().asText())) {
                    args.set(c.getKey(), c.getValue());
                    changed = true;
                }
            }
            String argsHash = CanonicalJson.sha256(args);
            rec.argsHash = argsHash;
            if (decision.effect() == Decision.Effect.REQUIRE_APPROVAL) {
                if (approvalId == null) {
                    ApprovalRequest r = approvals.requestFor(who, tool, args, argsHash, rec.traceId);
                    rec.approvalId = r.id();
                    rec.args = args;
                    return deny(rec, "approval_required", AuthorizationError.Code.PERMISSION_DENIED, approvalMessage(r));
                }
                rec.approvalId = approvalId;
                ApprovalStore.ConsumeResult c = approvals.consume(approvalId, who, tool, argsHash);
                if (c != ApprovalStore.ConsumeResult.OK) {
                    return deny(rec, AuthorizationError.Code.PERMISSION_DENIED, consumeMessage(c, approvalId));
                }
                usedApproval = approvalId;
            }
        }
        String argsHash = rec.argsHash != null ? rec.argsHash : CanonicalJson.sha256(args);
        rec.argsHash = argsHash;
        rec.args = args;

        McpRequestResult.Builder b = McpRequestResult.newBuilder();
        if (changed) {
            params.put("name", tool.upstreamName());
            params.set("arguments", args);
            b.setMutated(ByteString.copyFrom(Json.bytes(params)));
        } else {
            b.setPass(Pass.getDefaultInstance());
        }
        if (signer != null && who.authenticated()) {
            String jwt = signer.sign(who, target, tool.upstreamName(), argsHash, usedApproval);
            b.setHeaderMutation(HeaderMutation.newBuilder()
                    .addSet(McpHeader.newBuilder().setKey(signer.header()).setValue(ByteString.copyFromUtf8(jwt))));
        }
        Map<String, Object> md = new LinkedHashMap<>();
        md.put("decision_id", decision == null ? null : decision.id());
        md.put("approval_id", usedApproval);
        md.put("risk", tool.risk());
        md.put("tool", tool.upstreamName());
        b.setMetadata(StructConverter.toStruct(md));
        rec.approvalId = usedApproval;
        rec.emit("allow", null);
        return b.build();
    }

    String approvalMessage(ApprovalRequest r) {
        String who = r.approvers().isEmpty() ? "" : "，审批人：" + String.join("、", r.approvers());
        return "工具 " + r.exposedName() + " 属于需要人工审批的操作，已提交审批，审批单号 " + r.id()
                + "（有效期至 " + TIME.format(Instant.ofEpochMilli(r.expiresAtMs())) + who + "）。"
                + "请告诉用户正在等待审批。审批通过后，用完全相同的参数并加上 "
                + catalog.approvalParam() + "=\"" + r.id() + "\" 重新调用；改动任何其他参数都会使审批单失效。";
    }

    String consumeMessage(ApprovalStore.ConsumeResult c, String id) {
        String p = catalog.approvalParam();
        return switch (c) {
            case PENDING -> "审批单 " + id + " 还在等待审批，请稍后再试，不要重复提交。";
            case REJECTED -> "审批单 " + id + " 已被驳回，不能执行这个操作。";
            case EXPIRED -> "审批单 " + id + " 已过期。如仍需执行，请不带 " + p + " 重新调用以提交新的审批。";
            case MISMATCH -> "审批单 " + id + " 与本次调用不匹配（用户、工具或参数与提交审批时不同）。请使用提交审批时的参数，"
                    + "或不带 " + p + " 重新调用以提交新的审批。";
            case ALREADY_USED -> "审批单 " + id + " 已经使用过，每张审批单只能执行一次。如需再次执行，请不带 " + p + " 重新调用。";
            case NOT_FOUND -> "审批单 " + id + " 不存在。请不带 " + p + " 重新调用以提交审批。";
            case OK -> throw new IllegalArgumentException("not an error");
        };
    }

    // ---------------------------------------------------------------- response phase

    @Override
    public void checkResponse(McpResponse resp, StreamObserver<McpResponseResult> obs) {
        long start = System.nanoTime();
        String result = "error";
        try {
            McpResponseResult res = handleResponse(resp, start);
            result = res.getResultCase().name().toLowerCase(Locale.ROOT);
            obs.onNext(res);
            obs.onCompleted();
        } catch (RuntimeException e) {
            log.error("checkResponse failed: method={} services={}", resp.getMethod(), resp.getServiceNamesList(), e);
            obs.onError(Status.INTERNAL.withDescription("governor error").asRuntimeException());
        } finally {
            metrics.inc("governor_requests_total", "rpc", "check_response", "method", resp.getMethod(), "result", result);
            metrics.observeSeconds("governor_check_response", (System.nanoTime() - start) / 1e9, "method", resp.getMethod());
        }
    }

    McpResponseResult handleResponse(McpResponse resp, long start) {
        Map<String, Object> meta = StructConverter.toMap(resp.getMetadataContext());
        Set<Module> modules = modules(meta);
        Identity who = Identity.from(meta, cfg.identity());
        byte[] body = resp.getMcpResponse().toByteArray();
        if (TOOLS_LIST.equals(resp.getMethod()) && modules.contains(Module.CATALOG)) {
            CatalogService.ListOutcome o = catalog.rewriteToolsList(body, resp.getServiceNamesList());
            if (!o.changed()) {
                return passResponse();
            }
            Rec rec = new Rec("response", resp.getMethod(), who, start);
            rec.target = String.join(",", resp.getServiceNamesList());
            rec.toolsKept = o.kept();
            rec.toolsDropped = o.dropped();
            rec.emit("list_filtered", null);
            return McpResponseResult.newBuilder().setMutated(ByteString.copyFrom(o.mutated())).build();
        }
        if (TOOLS_CALL.equals(resp.getMethod()) && modules.contains(Module.DLP) && dlp.enabled()) {
            ToolEntry tool = null;
            String toolName = meta.get(cfg.identity().toolKey()) instanceof String s ? s : null;
            if (resp.getServiceNamesCount() == 1 && toolName != null) {
                tool = registry.current().resolve(resp.getServiceNames(0), toolName).orElse(null);
            }
            DlpService.Outcome o = dlp.redactToolResult(body, tool, who);
            if (!o.changed()) {
                return passResponse();
            }
            Rec rec = new Rec("response", resp.getMethod(), who, start);
            rec.target = resp.getServiceNamesCount() == 1 ? resp.getServiceNames(0) : null;
            rec.tool = tool != null ? tool.upstreamName() : toolName;
            rec.redactions = o.redactions();
            rec.emit("redacted", null);
            metrics.inc("governor_dlp_redactions_total", "target", rec.target == null ? "" : rec.target);
            return McpResponseResult.newBuilder().setMutated(ByteString.copyFrom(o.mutated())).build();
        }
        return passResponse();
    }

    // ---------------------------------------------------------------- helpers

    static Set<Module> modules(Map<String, Object> meta) {
        Object v = meta.get("modules");
        if (v == null) {
            return EnumSet.allOf(Module.class);
        }
        Collection<?> names = v instanceof Collection<?> c ? c : List.of(String.valueOf(v).split("[,\\s]+"));
        Set<Module> out = EnumSet.noneOf(Module.class);
        for (Object n : names) {
            String s = String.valueOf(n).trim();
            if (s.isEmpty()) {
                continue;
            }
            try {
                out.add(Module.valueOf(s.toUpperCase(Locale.ROOT)));
            } catch (IllegalArgumentException e) {
                log.warn("unknown governor module '{}' in metadata; known: catalog, authz, dlp", s);
            }
        }
        return out;
    }

    private static McpRequestResult pass() {
        return McpRequestResult.newBuilder().setPass(Pass.getDefaultInstance()).build();
    }

    private static McpResponseResult passResponse() {
        return McpResponseResult.newBuilder().setPass(Pass.getDefaultInstance()).build();
    }

    private McpRequestResult deny(Rec rec, AuthorizationError.Code code, String reason) {
        return deny(rec, "deny", code, reason);
    }

    private McpRequestResult deny(Rec rec, String decision, AuthorizationError.Code code, String reason) {
        rec.emit(decision, reason);
        metrics.inc("governor_decisions_total", "decision", decision, "target", rec.target == null ? "" : rec.target);
        return McpRequestResult.newBuilder()
                .setError(AuthorizationError.newBuilder().setCode(code).setReason(reason == null ? "调用被拒绝。" : reason))
                .build();
    }

    /** Collects audit fields for one RPC. */
    private final class Rec {
        final String phase;
        final String method;
        final Identity who;
        final long start;
        final String traceId = traceIds.get();
        String target;
        String tool;
        String exposedName;
        String decisionId;
        String approvalId;
        String argsHash;
        JsonNode args;
        Integer redactions;
        Integer toolsKept;
        Integer toolsDropped;

        Rec(String phase, String method, Identity who, long start) {
            this.phase = phase;
            this.method = method;
            this.who = who;
            this.start = start;
        }

        void emit(String decision, String reason) {
            if ("allow".equals(decision)) {
                metrics.inc("governor_decisions_total", "decision", decision, "target", target == null ? "" : target);
            }
            audit.record(new AuditEvent(
                    Instant.now().toString(), traceId, phase, method, target, tool, exposedName,
                    who.user(), who.client(), who.session(), decision, reason, decisionId, approvalId,
                    argsHash, cfg.audit().includeArguments() ? args : null,
                    redactions, toolsKept, toolsDropped, (System.nanoTime() - start) / 1e6));
        }
    }
}
