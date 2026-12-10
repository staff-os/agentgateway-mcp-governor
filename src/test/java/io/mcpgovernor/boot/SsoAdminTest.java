package io.mcpgovernor.boot;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.grpc.ManagedChannel;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.mcpgovernor.extmcp.ExtMcpGrpc;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.time.Instant;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** With an SSO JwtDecoder, the approver comes from the token and the static token is not accepted. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "governor.registry-dir=examples/registry",
        "governor.registry-watch=false",
        "governor.admin.token=test-token",
        "spring.grpc.server.port=0",
        "spring.grpc.server.inprocess.name=governor-sso-test"})
@Import(SsoAdminTest.Sso.class)
class SsoAdminTest {

    static final RSAKey KEY;

    static {
        try {
            KEY = new RSAKeyGenerator(2048).keyID("sso").generate();
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @TestConfiguration
    static class Sso {
        @Bean
        JwtDecoder jwtDecoder() throws Exception {
            return NimbusJwtDecoder.withPublicKey(KEY.toRSAPublicKey()).build();
        }
    }

    @Value("${local.server.port}")
    int port;

    static String token(String sub, List<String> groups) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("sso").build(),
                new JWTClaimsSet.Builder().subject(sub).claim("groups", groups)
                        .issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(300))).build());
        jwt.sign(new RSASSASigner(KEY));
        return jwt.serialize();
    }

    @Test
    void approverComesFromTheToken() throws Exception {
        GovernorHttp http = new GovernorHttp(port);
        ManagedChannel channel = InProcessChannelBuilder.forName("governor-sso-test").directExecutor().build();
        try {
            var stub = ExtMcpGrpc.newBlockingStub(channel);
            GovernorApplicationTest.listTools(stub);
            String id = GovernorApplicationTest.approvalId(GovernorApplicationTest.voidInvoice(stub, "INV-000301", null));

            assertEquals(401, http.get("/approvals", "test-token").status());

            String carol = token("carol", List.of("finance-leads"));
            assertEquals(200, http.get("/approvals", carol).status());

            // the body cannot claim to be someone else
            String eve = token("eve", List.of("sales"));
            assertEquals(403, http.post("/approvals/" + id + "/approve", eve,
                    "{\"approver\":\"carol\",\"approver_groups\":[\"finance-leads\"]}").status());

            GovernorHttp.Response ok = http.post("/approvals/" + id + "/approve", carol, "{\"comment\":\"ok\"}");
            assertEquals(200, ok.status(), ok.body());
            assertEquals("carol", ok.json().get("approver").asText());
        } finally {
            channel.shutdownNow();
        }
    }
}
