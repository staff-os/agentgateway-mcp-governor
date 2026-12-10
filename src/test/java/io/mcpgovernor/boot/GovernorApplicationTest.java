package io.mcpgovernor.boot;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.stub.MetadataUtils;
import io.mcpgovernor.TestFixtures;
import io.mcpgovernor.extmcp.ExtMcpGrpc;
import io.mcpgovernor.extmcp.McpRequest;
import io.mcpgovernor.extmcp.McpRequestResult;
import io.mcpgovernor.extmcp.McpResponse;
import io.mcpgovernor.json.Json;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;

import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The whole application: gRPC served by Spring (in-process transport), the admin API over real
 * HTTP with the static token, actuator health and Prometheus.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "governor.registry-dir=examples/registry",
        "governor.registry-watch=false",
        "governor.admin.token=test-token",
        "spring.grpc.server.port=0",
        "spring.grpc.server.inprocess.name=governor-app-test"})
class GovernorApplicationTest {

    static final String TRACE = "4bf92f3577b34da6a3ce929d0e0e4736";

    @Value("${local.server.port}")
    int port;

    private GovernorHttp http;
    private ManagedChannel channel;
    private ExtMcpGrpc.ExtMcpBlockingStub stub;
    private final ListAppender<ILoggingEvent> audit = new ListAppender<>();

    @BeforeEach
    void setUp() {
        http = new GovernorHttp(port);
        channel = InProcessChannelBuilder.forName("governor-app-test").directExecutor().build();
        Metadata md = new Metadata();
        md.put(Metadata.Key.of("traceparent", Metadata.ASCII_STRING_MARSHALLER), "00-" + TRACE + "-00f067aa0ba902b7-01");
        stub = ExtMcpGrpc.newBlockingStub(channel).withInterceptors(MetadataUtils.newAttachHeadersInterceptor(md));
        audit.start();
        ((Logger) LoggerFactory.getLogger("mcpgovernor.audit")).addAppender(audit);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger("mcpgovernor.audit")).detachAppender(audit);
        channel.shutdownNow();
    }

    static void listTools(ExtMcpGrpc.ExtMcpBlockingStub stub) throws Exception {
        stub.checkResponse(McpResponse.newBuilder().addServiceNames("erp").addServiceNames("crm")
                .setMethod("tools/list")
                .setMcpResponse(ByteString.copyFrom(Json.bytes(TestFixtures.multiplexedList("erp", "crm")))).build());
    }

    static McpRequestResult voidInvoice(ExtMcpGrpc.ExtMcpBlockingStub stub, String invoice, String approvalId) {
        String extra = approvalId == null ? "" : ",\"approval_id\":\"" + approvalId + "\"";
        String params = "{\"name\":\"void_invoice\",\"arguments\":{\"invoice_no\":\"" + invoice
                + "\",\"reason\":\"金额错误\",\"idempotency_key\":\"k-" + invoice + "\"" + extra + "}}";
        return stub.checkRequest(McpRequest.newBuilder().addServiceNames("erp").setMethod("tools/call")
                .setMetadataContext(TestFixtures.metadata(Map.of("user", "alice", "groups", List.of("finance"),
                        "org", "C001")))
                .setMcpRequest(ByteString.copyFromUtf8(params)).build());
    }

    static String approvalId(McpRequestResult r) {
        Matcher m = Pattern.compile("审批单号 (AP-[A-Z0-9]+)").matcher(r.getError().getReason());
        assertTrue(m.find(), r.toString());
        return m.group(1);
    }

    @Test
    void grpcServiceIsServedWithTraceContext() throws Exception {
        listTools(stub);
        McpRequestResult r = stub.checkRequest(McpRequest.newBuilder().addServiceNames("erp").setMethod("tools/call")
                .setMetadataContext(TestFixtures.metadata(Map.of("user", "alice", "groups", List.of("erp-users"),
                        "org", "C001")))
                .setMcpRequest(ByteString.copyFromUtf8("{\"name\":\"get_order_summary\",\"arguments\":{\"order_no\":\"SO20261201\"}}"))
                .build());
        assertEquals(McpRequestResult.ResultCase.MUTATED, r.getResultCase(), r.toString());
        assertTrue(r.hasHeaderMutation());
        JsonNode line = Json.parseObject(audit.list.get(audit.list.size() - 1).getFormattedMessage().getBytes());
        assertEquals("allow", line.get("decision").asText());
        assertEquals(TRACE, line.get("trace_id").asText());
    }

    @Test
    void approvalOverHttp() throws Exception {
        listTools(stub);
        String id = approvalId(voidInvoice(stub, "INV-000201", null));

        assertEquals(401, http.get("/approvals", null).status());
        assertEquals(401, http.get("/approvals", "wrong").status());

        GovernorHttp.Response pending = http.get("/approvals", "test-token");
        assertEquals(200, pending.status());
        JsonNode first = pending.jsonArray().get(0);
        assertEquals(id, first.get("id").asText());
        assertEquals("void_invoice", first.get("exposed_name").asText());   // snake_case, like the audit log
        assertEquals("PENDING", first.get("status").asText());

        assertEquals(400, http.post("/approvals/" + id + "/approve", "test-token", "{}").status());
        assertEquals(403, http.post("/approvals/" + id + "/approve", "test-token",
                "{\"approver\":\"alice\",\"approver_groups\":[\"finance-leads\"]}").status()); // self-approval

        GovernorHttp.Response ok = http.post("/approvals/" + id + "/approve", "test-token",
                "{\"approver\":\"carol\",\"approver_groups\":[\"finance-leads\"],\"comment\":\"ok\"}");
        assertEquals(200, ok.status(), ok.body());
        assertEquals("APPROVED", ok.json().get("status").asText());
        assertEquals("carol", ok.json().get("approver").asText());

        assertEquals(McpRequestResult.ResultCase.MUTATED, voidInvoice(stub, "INV-000201", id).getResultCase());
        assertEquals(404, http.get("/approvals/AP-NOPE", "test-token").status());
    }

    @Test
    void registryAdmin() throws Exception {
        listTools(stub);
        GovernorHttp.Response reload = http.post("/admin/reload", "test-token", null);
        assertEquals(200, reload.status());
        assertEquals(4, reload.json().get("tools").asInt());

        JsonNode drift = http.get("/admin/drift", "test-token").jsonArray();
        assertEquals(4, drift.size());
        for (JsonNode row : drift) {
            if (row.get("tool").asText().equals("voidInvoice")) {
                assertEquals("ok", row.get("state").asText());
            }
        }
    }

    @Test
    void publicEndpoints() throws Exception {
        GovernorHttp.Response jwks = http.get("/.well-known/jwks.json", null);
        assertEquals(200, jwks.status());
        assertEquals("EC", jwks.json().at("/keys/0/kty").asText());

        GovernorHttp.Response health = http.get("/actuator/health", null);
        assertEquals(200, health.status(), health.body());
        assertEquals("UP", health.json().get("status").asText());
        assertEquals(200, http.get("/actuator/health/readiness", null).status());

        listTools(stub);
        String prom = http.get("/actuator/prometheus", null).body();
        assertTrue(prom.contains("governor_requests_total{"), prom);
        assertTrue(prom.contains("governor_check_response_seconds_count{"), prom);
        assertTrue(prom.contains("governor_registry_tools 4"), prom);

        assertEquals(401, http.get("/somewhere-else", null).status());
    }
}
