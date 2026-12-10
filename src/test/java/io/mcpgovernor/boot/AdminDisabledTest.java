package io.mcpgovernor.boot;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** No token and no SSO: admin routes are closed (503), public routes still work. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "governor.registry-dir=examples/registry",
        "governor.registry-watch=false",
        "governor.signer.enabled=false",
        "spring.grpc.server.port=0",
        "spring.grpc.server.inprocess.name=governor-disabled-test"})
class AdminDisabledTest {

    @Value("${local.server.port}")
    int port;

    @Test
    void adminRoutesAreClosed() throws Exception {
        GovernorHttp http = new GovernorHttp(port);
        assertEquals(503, http.get("/approvals", "anything").status());
        assertEquals(503, http.post("/admin/reload", null, null).status());
        assertEquals(404, http.get("/.well-known/jwks.json", null).status()); // signer disabled
        assertEquals(200, http.get("/actuator/health", null).status());
    }
}
