package io.mcpgovernor.boot;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.NettyChannelBuilder;
import io.mcpgovernor.extmcp.ExtMcpGrpc;
import io.mcpgovernor.extmcp.McpRequest;
import io.mcpgovernor.extmcp.McpRequestResult;
import io.mcpgovernor.extmcp.McpResponse;
import io.mcpgovernor.extmcp.McpResponseResult;
import io.netty.handler.ssl.SslContextBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.grpc.server.GlobalServerInterceptor;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.InputStream;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The real network transport, configured as in production: mTLS with a required client
 * certificate (as agentgateway's {@code policies.backendTLS} presents), messages above the 4MB gRPC
 * default, and handlers on virtual threads. Certificates are grpc-java's test CA, server and client.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE, properties = {
        "governor.registry-dir=examples/registry",
        "governor.registry-watch=false",
        "spring.ssl.bundle.pem.grpc.keystore.certificate=classpath:certs/server1.pem",
        "spring.ssl.bundle.pem.grpc.keystore.private-key=classpath:certs/server1.key",
        "spring.ssl.bundle.pem.grpc.truststore.certificate=classpath:certs/ca.pem",
        "spring.grpc.server.ssl.bundle=grpc",
        "spring.grpc.server.ssl.client-auth=require"})
@Import(GrpcTransportTest.ThreadProbe.class)
class GrpcTransportTest {

    /** server1.pem is issued for *.test.google.fr, so clients verify against that name. */
    private static final String AUTHORITY = "foo.test.google.fr";
    private static final int PORT = freePort();

    @DynamicPropertySource
    static void grpcPort(DynamicPropertyRegistry r) {
        r.add("spring.grpc.server.port", () -> PORT);
    }

    /** Records whether calls reach the service on virtual threads. */
    @TestConfiguration
    static class ThreadProbe {
        static final List<Boolean> VIRTUAL = new CopyOnWriteArrayList<>();

        @Bean
        @GlobalServerInterceptor
        ServerInterceptor threadProbe() {
            return new ServerInterceptor() {
                @Override
                public <Q, R> ServerCall.Listener<Q> interceptCall(ServerCall<Q, R> call, Metadata headers,
                                                                   ServerCallHandler<Q, R> next) {
                    VIRTUAL.add(Thread.currentThread().isVirtual());
                    return next.startCall(call, headers);
                }
            };
        }
    }

    private final List<ManagedChannel> channels = new ArrayList<>();

    @AfterEach
    void close() throws Exception {
        for (ManagedChannel c : channels) {
            c.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    private static int freePort() {
        try (ServerSocket s = new ServerSocket(0)) {
            return s.getLocalPort();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static InputStream cert(String name) {
        return GrpcTransportTest.class.getClassLoader().getResourceAsStream("certs/" + name);
    }

    private ExtMcpGrpc.ExtMcpBlockingStub stub(boolean clientCert) throws Exception {
        SslContextBuilder ssl = GrpcSslContexts.forClient().trustManager(cert("ca.pem"));
        if (clientCert) {
            ssl.keyManager(cert("client.pem"), cert("client.key"));
        }
        ManagedChannel ch = NettyChannelBuilder.forAddress("localhost", PORT)
                .overrideAuthority(AUTHORITY)
                .sslContext(ssl.build())
                .maxInboundMessageSize(64 * 1024 * 1024)
                .build();
        channels.add(ch);
        return ExtMcpGrpc.newBlockingStub(ch).withDeadlineAfter(10, TimeUnit.SECONDS);
    }

    private static McpRequest promptsGet() {
        return McpRequest.newBuilder().addServiceNames("erp").setMethod("prompts/get")
                .setMcpRequest(ByteString.copyFromUtf8("{\"name\":\"x\"}")).build();
    }

    @Test
    void mutualTlsIsRequired() throws Exception {
        assertEquals(McpRequestResult.ResultCase.PASS, stub(true).checkRequest(promptsGet()).getResultCase());

        assertThrows(StatusRuntimeException.class, () -> stub(false).checkRequest(promptsGet()));

        ManagedChannel plain = NettyChannelBuilder.forAddress("localhost", PORT).usePlaintext().build();
        channels.add(plain);
        assertThrows(StatusRuntimeException.class,
                () -> ExtMcpGrpc.newBlockingStub(plain).withDeadlineAfter(5, TimeUnit.SECONDS).checkRequest(promptsGet()));
    }

    /** A 6MB tool result: above gRPC's 4MB default, which would surface as the gateway's failureMode. */
    @Test
    void largeToolResultsAreAccepted() throws Exception {
        String line = "订单 SO20261201 已发货，金额 12800。\n";
        int repeat = 6 * 1024 * 1024 / line.getBytes(StandardCharsets.UTF_8).length + 1;
        StringBuilder text = new StringBuilder(line.repeat(repeat));
        String result = "{\"content\":[{\"type\":\"text\",\"text\":\"" + text.toString().replace("\n", "\\n")
                + "\"}],\"isError\":false}";
        byte[] bytes = result.getBytes(StandardCharsets.UTF_8);
        assertTrue(bytes.length > 6 * 1024 * 1024, "payload " + bytes.length);

        McpResponseResult r = stub(true).checkResponse(McpResponse.newBuilder().addServiceNames("erp")
                .setMethod("tools/call").setMcpResponse(ByteString.copyFrom(bytes)).build());
        assertEquals(McpResponseResult.ResultCase.PASS, r.getResultCase()); // nothing to redact
    }

    @Test
    void handlersRunOnVirtualThreads() throws Exception {
        ThreadProbe.VIRTUAL.clear();
        stub(true).checkRequest(promptsGet());
        assertFalse(ThreadProbe.VIRTUAL.isEmpty());
        assertTrue(ThreadProbe.VIRTUAL.stream().allMatch(v -> v), ThreadProbe.VIRTUAL.toString());
    }
}
