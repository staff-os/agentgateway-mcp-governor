package io.mcpgovernor.authz;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import io.mcpgovernor.identity.Identity;
import io.mcpgovernor.registry.ToolEntry;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Built-in policy from the registry entry: who may call ({@code access}), declarative argument
 * checks ({@code arg_rules}), data scope ({@code constraints}) and whether approval is required.
 * Denial messages are written for the agent: they say what to change.
 */
public final class RegistryPdp implements PolicyDecisionPoint {

    private final Map<String, Pattern> patterns = new ConcurrentHashMap<>();

    @Override
    public Decision decide(Identity id, ToolEntry tool, ObjectNode args) {
        String shown = tool.exposedName();
        ToolEntry.Access access = tool.access();
        if (!access.unrestricted()
                && !(id.user() != null && access.users().contains(id.user()))
                && !id.inAnyGroup(access.groups())) {
            return Decision.deny("你没有使用工具 " + shown + " 的权限。如需开通，请联系工具负责人 "
                    + (tool.owner() == null ? "" : tool.owner()) + "。");
        }

        List<String> problems = new ArrayList<>();
        tool.argRules().forEach((name, rule) -> check(name, rule, args.get(name), problems));
        if (!problems.isEmpty()) {
            return Decision.deny("参数不符合要求：" + String.join("；", problems) + "。请修改后重试。");
        }

        Map<String, JsonNode> forced = new LinkedHashMap<>();
        for (Map.Entry<String, String> c : tool.constraints().entrySet()) {
            String arg = c.getKey();
            String value = id.attribute(c.getValue());
            if (value == null) {
                return Decision.deny("无法确定你的 " + c.getValue() + "，因此不能确定数据范围，调用被拒绝。");
            }
            JsonNode given = args.get(arg);
            if (given != null && !given.isNull() && !given.asText().equals(value)) {
                return Decision.deny("参数 " + arg + " 只能是你本人的 " + c.getValue() + "（" + value
                        + "），不能查询或操作其他范围的数据。");
            }
            forced.put(arg, TextNode.valueOf(value));
        }

        return tool.approvalRequired() ? Decision.requireApproval(forced) : Decision.allow(forced);
    }

    private void check(String name, ToolEntry.ArgRule rule, JsonNode v, List<String> problems) {
        String custom = rule.message();
        if (v == null || v.isNull()) {
            if (rule.required()) {
                problems.add(custom != null ? custom : name + " 必须填写");
            }
            return;
        }
        String text = v.isValueNode() ? v.asText() : v.toString();
        if (!rule.allowed().isEmpty() && !rule.allowed().contains(text)) {
            problems.add(custom != null ? custom : name + " 只能是 " + String.join("、", rule.allowed()) + " 之一");
        }
        if (rule.pattern() != null
                && !patterns.computeIfAbsent(rule.pattern(), Pattern::compile).matcher(text).matches()) {
            problems.add(custom != null ? custom : name + " 的格式不正确（应匹配 " + rule.pattern() + "）");
        }
        if (rule.maxLength() != null && text.length() > rule.maxLength()) {
            problems.add(custom != null ? custom : name + " 不能超过 " + rule.maxLength() + " 个字符");
        }
        if (rule.min() != null || rule.max() != null) {
            BigDecimal n;
            try {
                n = v.isNumber() ? v.decimalValue() : new BigDecimal(text);
            } catch (NumberFormatException e) {
                problems.add(custom != null ? custom : name + " 必须是数字");
                return;
            }
            if (rule.min() != null && n.compareTo(rule.min()) < 0) {
                problems.add(custom != null ? custom : name + " 不能小于 " + rule.min().toPlainString());
            }
            if (rule.max() != null && n.compareTo(rule.max()) > 0) {
                problems.add(custom != null ? custom : name + " 不能大于 " + rule.max().toPlainString());
            }
        }
    }
}
