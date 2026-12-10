package io.mcpgovernor.dlp;

import com.fasterxml.jackson.databind.JsonNode;
import io.mcpgovernor.config.GovernorConfig;
import io.mcpgovernor.identity.Identity;
import io.mcpgovernor.json.Json;
import io.mcpgovernor.registry.ToolEntry;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DlpServiceTest {

    private final DlpService dlp = new DlpService(new GovernorConfig.Dlp(true, null,
            List.of(new GovernorConfig.CustomDetector("employee_id", "\\bE\\d{7}\\b", "[EMPLOYEE_ID]")),
            "internal", Map.of("finance-leads", "confidential"), null));

    private final ToolEntry tool = new ToolEntry("erp", "getOrderSummary", null, "approved", null, null, null, null,
            null, null, null, null, null, null,
            Map.of("customer_tax_id", "confidential", "customer_phone", "internal"), null);

    private static Identity user(String... groups) {
        return new Identity("alice", List.of(groups), null, null, Map.of());
    }

    @Test
    void redactsPatternsInText() {
        String text = "客户电话 13812345678，身份证 11010519491231002X，卡号 4111 1111 1111 1111，"
                + "邮箱 a.b@example.com，工号 E1234567，订单 SO20261201，金额 12800";
        byte[] result = ("{\"content\":[{\"type\":\"text\",\"text\":" + Json.MCP.valueToTree(text) + "}]}")
                .getBytes(StandardCharsets.UTF_8);
        DlpService.Outcome o = dlp.redactToolResult(result, null, user());
        assertTrue(o.changed());
        String out = Json.parseObject(o.mutated()).at("/content/0/text").asText();
        assertEquals("客户电话 [PHONE]，身份证 [ID_CARD]，卡号 [BANK_CARD]，邮箱 [EMAIL]，工号 [EMPLOYEE_ID]，"
                + "订单 SO20261201，金额 12800", out);
        assertEquals(5, o.redactions());
    }

    @Test
    void cardNumbersFailingLuhnAreKept() {
        int[] n = {0};
        assertEquals("流水号 1234567890123456", dlp.redactText("流水号 1234567890123456", n));
        assertEquals(0, n[0]);
    }

    @Test
    void fieldLevelRulesDependOnClearance() {
        String json = "{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"customer_tax_id\\\":\\\"91110000MA01ABCD2X\\\","
                + "\\\"customer_phone\\\":\\\"13800000000\\\"}\"}],"
                + "\"structuredContent\":{\"order\":{\"customer_tax_id\":\"91110000MA01ABCD2X\",\"amount\":12800.50}}}";
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);

        JsonNode plain = Json.parseObject(dlp.redactToolResult(bytes, tool, user("erp-users")).mutated());
        assertEquals("[REDACTED]", plain.at("/structuredContent/order/customer_tax_id").asText());
        assertEquals(0, new java.math.BigDecimal("12800.50")
                .compareTo(plain.at("/structuredContent/order/amount").decimalValue()));
        JsonNode textJson = Json.parseObject(plain.at("/content/0/text").asText().getBytes(StandardCharsets.UTF_8));
        assertEquals("[REDACTED]", textJson.get("customer_tax_id").asText());
        assertEquals("[PHONE]", textJson.get("customer_phone").asText()); // internal: kept, but pattern applies

        DlpService.Outcome lead = dlp.redactToolResult(bytes, tool, user("finance-leads"));
        JsonNode leadJson = Json.parseObject(lead.mutated());
        assertEquals("91110000MA01ABCD2X", leadJson.at("/structuredContent/order/customer_tax_id").asText());
    }

    @Test
    void cleanResultIsNotMutated() {
        byte[] bytes = "{\"content\":[{\"type\":\"text\",\"text\":\"订单 SO20261201 已发货\"}]}".getBytes(StandardCharsets.UTF_8);
        assertFalse(dlp.redactToolResult(bytes, tool, user()).changed());
    }

    @Test
    void secretsAreRedacted() {
        int[] n = {0};
        String out = dlp.redactText("key AKIAABCDEFGHIJKLMNOP and password=hunter2hunter", n);
        assertEquals("key [SECRET] and [SECRET]", out);
    }
}
