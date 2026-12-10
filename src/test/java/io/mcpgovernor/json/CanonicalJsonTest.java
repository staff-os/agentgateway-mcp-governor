package io.mcpgovernor.json;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class CanonicalJsonTest {

    @Test
    void sortsKeysAndNormalizesNumbers() throws Exception {
        var a = Json.MCP.readTree("{\"b\": 1.00, \"a\": [1.0, \"x\", {\"z\": true, \"y\": null}]}");
        var b = Json.MCP.readTree("{\"a\":[1,\"x\",{\"y\":null,\"z\":true}],\"b\":1}");
        assertEquals("{\"a\":[1,\"x\",{\"y\":null,\"z\":true}],\"b\":1}", CanonicalJson.canonical(a));
        assertEquals(CanonicalJson.sha256(a), CanonicalJson.sha256(b));
    }

    @Test
    void differentValuesDifferentHash() throws Exception {
        var a = Json.MCP.readTree("{\"amount\": 100}");
        var b = Json.MCP.readTree("{\"amount\": 100.01}");
        assertNotEquals(CanonicalJson.sha256(a), CanonicalJson.sha256(b));
    }

    @Test
    void escapesStringsLikeJson() throws Exception {
        var a = Json.MCP.readTree("{\"k\": \"引号\\\"和\\\\反斜杠\\n\"}");
        assertEquals("{\"k\":\"引号\\\"和\\\\反斜杠\\n\"}", CanonicalJson.canonical(a));
    }

    @Test
    void largeIntegersAreExact() throws Exception {
        var a = Json.MCP.readTree("{\"n\": 12345678901234567890}");
        assertEquals("{\"n\":12345678901234567890}", CanonicalJson.canonical(a));
    }
}
