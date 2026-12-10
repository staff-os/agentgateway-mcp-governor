package io.mcpgovernor.admin;

import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.mcpgovernor.approval.ApprovalRequest;
import io.mcpgovernor.approval.ApprovalService;
import io.mcpgovernor.catalog.DriftTracker;
import io.mcpgovernor.identity.AssertionSigner;
import io.mcpgovernor.json.Json;
import io.mcpgovernor.metrics.Metrics;
import io.mcpgovernor.registry.Registry;
import io.mcpgovernor.registry.RegistryHolder;
import io.mcpgovernor.registry.ToolEntry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * HTTP side channel:
 * <pre>
 * GET  /healthz                         liveness
 * GET  /.well-known/jwks.json           public key for adapters to verify user assertions
 * GET  /metrics                         Prometheus text format
 * POST /admin/reload                    reload the registry now                     (admin token)
 * GET  /admin/drift                     pinned vs observed definition hashes        (admin token)
 * GET  /approvals                       pending approval requests                   (admin token)
 * GET  /approvals/{id}                                                              (admin token)
 * POST /approvals/{id}/approve|reject   {"approver","approver_groups":[...],"comment"} (admin token)
 * </pre>
 * The admin token is meant for the IM bot / ticketing integration, which authenticates the human
 * approver itself and passes their id and groups. Without a token configured, admin routes return 503.
 */
public final class AdminServer implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(AdminServer.class);
    private static final Pattern APPROVAL = Pattern.compile("^/approvals/([A-Za-z0-9-]+)(?:/(approve|reject))?$");

    private final HttpServer server;
    private final String adminToken;
    private final RegistryHolder registry;
    private final DriftTracker drift;
    private final ApprovalService approvals;
    private final AssertionSigner signer;
    private final Metrics metrics;

    public AdminServer(int port, String adminToken, RegistryHolder registry, DriftTracker drift,
                       ApprovalService approvals, AssertionSigner signer, Metrics metrics) throws IOException {
        this.adminToken = adminToken == null || adminToken.isBlank() ? null : adminToken;
        this.registry = registry;
        this.drift = drift;
        this.approvals = approvals;
        this.signer = signer;
        this.metrics = metrics;
        this.server = HttpServer.create(new InetSocketAddress(port), 0);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.createContext("/", this::handle);
    }

    public void start() {
        server.start();
        log.info("admin HTTP listening on :{}{}", server.getAddress().getPort(),
                adminToken == null ? " (admin routes disabled: no token)" : "");
    }

    public int port() {
        return server.getAddress().getPort();
    }

    private void handle(HttpExchange ex) throws IOException {
        try {
            String path = ex.getRequestURI().getPath();
            String method = ex.getRequestMethod();
            switch (path) {
                case "/healthz" -> send(ex, 200, "text/plain", "ok");
                case "/.well-known/jwks.json" -> {
                    if (signer == null) {
                        send(ex, 404, "text/plain", "signer disabled");
                    } else {
                        send(ex, 200, "application/json", signer.jwksJson());
                    }
                }
                case "/metrics" -> send(ex, 200, "text/plain; version=0.0.4", metrics.render());
                default -> {
                    if (!authorized(ex)) {
                        return;
                    }
                    routeAdmin(ex, method, path);
                }
            }
        } catch (ApprovalService.ApprovalException e) {
            json(ex, e.status(), Map.of("error", e.getMessage()));
        } catch (IllegalArgumentException e) {
            json(ex, 400, Map.of("error", String.valueOf(e.getMessage())));
        } catch (IOException e) {
            // almost always the client going away mid-response; nothing useful can be sent back
            log.debug("admin request I/O error: {}", e.toString());
        } catch (Exception e) {
            log.error("admin request failed", e);
            json(ex, 500, Map.of("error", "internal error"));
        } finally {
            ex.close();
        }
    }

    private void routeAdmin(HttpExchange ex, String method, String path) throws IOException {
        if (path.equals("/admin/reload") && method.equals("POST")) {
            boolean ok = registry.reload();
            Registry r = registry.current();
            json(ex, ok ? 200 : 500, Map.of("reloaded", ok, "version", r.version(), "tools", r.size()));
            return;
        }
        if (path.equals("/admin/drift") && method.equals("GET")) {
            json(ex, 200, driftReport());
            return;
        }
        if (path.equals("/approvals") && method.equals("GET")) {
            json(ex, 200, approvals.pending());
            return;
        }
        Matcher m = APPROVAL.matcher(path);
        if (m.matches()) {
            String id = m.group(1);
            String action = m.group(2);
            if (action == null && method.equals("GET")) {
                ApprovalRequest r = approvals.get(id)
                        .orElseThrow(() -> new ApprovalService.ApprovalException(404, "approval not found"));
                json(ex, 200, r);
                return;
            }
            if (action != null && method.equals("POST")) {
                JsonNode body = Json.SNAKE.readTree(ex.getRequestBody());
                if (body == null || !body.isObject()) {
                    throw new IllegalArgumentException("JSON body required");
                }
                List<String> groups = new ArrayList<>();
                body.path("approver_groups").forEach(g -> groups.add(g.asText()));
                ApprovalRequest r = approvals.decide(id, action.equals("approve"),
                        body.path("approver").asText(null), groups, body.path("comment").asText(null));
                log.info("approval {} {} by {}", id, r.status(), r.approver());
                json(ex, 200, r);
                return;
            }
        }
        json(ex, 404, Map.of("error", "not found"));
    }

    private List<Map<String, Object>> driftReport() {
        Map<String, String> observed = drift.snapshot();
        List<Map<String, Object>> out = new ArrayList<>();
        for (ToolEntry e : registry.current().entries()) {
            String seen = observed.get(DriftTracker.key(e.target(), e.upstreamName()));
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("target", e.target());
            row.put("tool", e.upstreamName());
            row.put("status", e.status());
            row.put("pinned_hash", e.pinnedHash());
            row.put("observed_hash", seen);
            row.put("state", seen == null ? "not_seen"
                    : e.pinnedHash() == null ? "unpinned"
                    : e.pinnedHash().equals(seen) ? "ok" : "drift");
            out.add(row);
        }
        return out;
    }

    private boolean authorized(HttpExchange ex) throws IOException {
        if (adminToken == null) {
            json(ex, 503, Map.of("error", "admin API disabled: set the admin token environment variable"));
            return false;
        }
        String h = ex.getRequestHeaders().getFirst("Authorization");
        String given = h != null && h.startsWith("Bearer ") ? h.substring(7) : "";
        if (!MessageDigest.isEqual(given.getBytes(StandardCharsets.UTF_8), adminToken.getBytes(StandardCharsets.UTF_8))) {
            json(ex, 401, Map.of("error", "unauthorized"));
            return false;
        }
        return true;
    }

    private static void json(HttpExchange ex, int status, Object body) throws IOException {
        send(ex, status, "application/json", Json.snake(body));
    }

    private static void send(HttpExchange ex, int status, String type, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", type);
        ex.sendResponseHeaders(status, b.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(b);
        }
    }

    @Override
    public void close() {
        server.stop(1);
    }
}
