package io.mcpgovernor;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.google.protobuf.Struct;
import io.mcpgovernor.approval.ApprovalService;
import io.mcpgovernor.approval.InMemoryApprovalStore;
import io.mcpgovernor.approval.LogNotifier;
import io.mcpgovernor.audit.AuditEvent;
import io.mcpgovernor.audit.AuditSink;
import io.mcpgovernor.authz.CompositePdp;
import io.mcpgovernor.authz.RegistryPdp;
import io.mcpgovernor.catalog.CatalogService;
import io.mcpgovernor.catalog.InMemoryDriftTracker;
import io.mcpgovernor.config.ConfigLoader;
import io.mcpgovernor.config.GovernorConfig;
import io.mcpgovernor.dlp.DlpService;
import io.mcpgovernor.grpc.ExtMcpService;
import io.mcpgovernor.identity.AssertionSigner;
import io.mcpgovernor.identity.StructConverter;
import io.mcpgovernor.json.Json;
import io.mcpgovernor.metrics.Metrics;
import io.mcpgovernor.registry.RegistryHolder;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Builds a governor from the files under examples/ (tests run with the project root as cwd). */
public final class TestFixtures {

    public static final Path EXAMPLES = Path.of("examples");

    public final GovernorConfig cfg;
    public final Metrics metrics = new Metrics();
    public final RegistryHolder registry;
    public final InMemoryDriftTracker drift = new InMemoryDriftTracker();
    public final MutableClock clock = new MutableClock(Instant.parse("2026-12-09T08:00:00Z"));
    public final ApprovalService approvals;
    public final AssertionSigner signer;
    public final CatalogService catalog;
    public final RecordingAudit audit = new RecordingAudit();
    public final ExtMcpService service;
    /** Stands in for the tracer: the trace id the audit lines should carry. */
    public volatile String traceId = "4bf92f3577b34da6a3ce929d0e0e4736";

    public TestFixtures() throws Exception {
        this(ConfigLoader.load(EXAMPLES.resolve("governor.yaml")));
    }

    public TestFixtures(GovernorConfig cfg) throws Exception {
        this.cfg = cfg;
        this.registry = new RegistryHolder(EXAMPLES.resolve("registry"), metrics);
        registry.loadOrThrow();
        this.approvals = new ApprovalService(new InMemoryApprovalStore(), new LogNotifier(), cfg.approval(), metrics, clock);
        this.signer = new AssertionSigner(AssertionSigner.generateKey(), "mcp-governor", Duration.ofSeconds(60),
                "x-agent-user-assertion");
        this.catalog = new CatalogService(registry, drift, cfg, metrics);
        this.service = new ExtMcpService(cfg, registry, catalog, new CompositePdp(List.of(new RegistryPdp())),
                approvals, signer, new DlpService(cfg.dlp()), audit, metrics, () -> traceId);
    }

    public static ObjectNode upstreamList(String target) throws Exception {
        return (ObjectNode) Json.MCP.readTree(Files.readAllBytes(EXAMPLES.resolve("upstream/" + target + "-tools.json")));
    }

    /** What agentgateway sends on tools/list when multiplexing: merged, names prefixed with the target. */
    public static ObjectNode multiplexedList(String... targets) throws Exception {
        ObjectNode root = Json.MCP.createObjectNode();
        ArrayNode tools = root.putArray("tools");
        for (String t : targets) {
            for (JsonNode tool : upstreamList(t).get("tools")) {
                ObjectNode copy = tool.deepCopy();
                copy.put("name", t + "_" + tool.get("name").asText());
                tools.add(copy);
            }
        }
        return root;
    }

    public static Struct metadata(Map<String, Object> m) {
        return StructConverter.toStruct(m);
    }

    public static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        public void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public ZoneId getZone() {
            return ZoneId.of("UTC");
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    public static final class RecordingAudit extends AuditSink {
        public final List<AuditEvent> events = new ArrayList<>();

        @Override
        public synchronized void record(AuditEvent e) {
            events.add(e);
            super.record(e);
        }

        public synchronized AuditEvent last() {
            return events.get(events.size() - 1);
        }
    }
}
