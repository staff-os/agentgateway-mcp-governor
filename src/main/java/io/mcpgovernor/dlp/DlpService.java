package io.mcpgovernor.dlp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import io.mcpgovernor.config.GovernorConfig;
import io.mcpgovernor.identity.Identity;
import io.mcpgovernor.json.Json;
import io.mcpgovernor.registry.ToolEntry;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Response redaction for tools/call (design doc 4.2.5).
 * <ul>
 *   <li>Field level: {@code output_fields} in the registry assign a sensitivity level to field names;
 *       fields above the caller's clearance are replaced. Applies to {@code structuredContent} and to
 *       text blocks that contain JSON.</li>
 *   <li>Pattern level: built-in and custom detectors over every string.</li>
 * </ul>
 * Upstream JSON-RPC errors never reach this hook, so adapters must keep error messages clean.
 */
public final class DlpService {

    static final List<String> LEVELS = List.of("public", "internal", "confidential", "secret");

    record Detector(String name, Pattern pattern, String replacement, Predicate<String> valid) {
    }

    private final List<Detector> detectors;
    private final GovernorConfig.Dlp cfg;

    public DlpService(GovernorConfig.Dlp cfg) {
        this.cfg = cfg;
        List<Detector> d = new ArrayList<>();
        for (String name : cfg.detectors()) {
            d.add(builtin(name));
        }
        for (GovernorConfig.CustomDetector c : cfg.custom()) {
            d.add(new Detector(c.name(), Pattern.compile(c.pattern()),
                    c.replacement() == null ? "[" + c.name().toUpperCase() + "]" : c.replacement(), s -> true));
        }
        this.detectors = List.copyOf(d);
    }

    public boolean enabled() {
        return cfg.enabled();
    }

    public record Outcome(byte[] mutated, int redactions) {
        public boolean changed() {
            return mutated != null;
        }
    }

    /**
     * @param tool registry entry if the tool is known (enables field rules), else null
     */
    public Outcome redactToolResult(byte[] resultJson, ToolEntry tool, Identity who) {
        ObjectNode root = Json.parseObject(resultJson);
        Map<String, String> fields = tool == null ? Map.of() : tool.outputFields();
        int clearance = clearance(who);
        int[] count = {0};

        JsonNode content = root.get("content");
        if (content instanceof ArrayNode items) {
            for (JsonNode item : items) {
                if (!(item instanceof ObjectNode block)) {
                    continue;
                }
                if (block.get("text") instanceof TextNode t) {
                    block.set("text", TextNode.valueOf(redactTextBlock(t.textValue(), fields, clearance, count)));
                }
                if (block.get("resource") instanceof ObjectNode res && res.get("text") instanceof TextNode rt) {
                    res.set("text", TextNode.valueOf(redactTextBlock(rt.textValue(), fields, clearance, count)));
                }
            }
        }
        JsonNode structured = root.get("structuredContent");
        if (structured != null && !structured.isNull()) {
            root.set("structuredContent", walk(structured, fields, clearance, count));
        }
        return count[0] == 0 ? new Outcome(null, 0) : new Outcome(Json.bytes(root), count[0]);
    }

    /** Redacts a plain string with the pattern detectors. */
    public String redactText(String s, int[] count) {
        String out = s;
        for (Detector d : detectors) {
            Matcher m = d.pattern().matcher(out);
            StringBuilder sb = new StringBuilder();
            boolean any = false;
            while (m.find()) {
                if (d.valid().test(m.group())) {
                    m.appendReplacement(sb, Matcher.quoteReplacement(d.replacement()));
                    count[0]++;
                    any = true;
                }
            }
            if (any) {
                m.appendTail(sb);
                out = sb.toString();
            }
        }
        return out;
    }

    private String redactTextBlock(String text, Map<String, String> fields, int clearance, int[] count) {
        String trimmed = text.strip();
        if (!fields.isEmpty() && (trimmed.startsWith("{") || trimmed.startsWith("["))) {
            try {
                JsonNode parsed = Json.MCP.readTree(trimmed);
                int before = count[0];
                JsonNode cleaned = walk(parsed, fields, clearance, count);
                return count[0] == before ? text : Json.MCP.writeValueAsString(cleaned);
            } catch (Exception ignored) {
                // not JSON after all: fall through to plain text redaction
            }
        }
        return redactText(text, count);
    }

    private JsonNode walk(JsonNode n, Map<String, String> fields, int clearance, int[] count) {
        if (n instanceof ObjectNode o) {
            Iterator<Map.Entry<String, JsonNode>> it = o.fields();
            List<Map.Entry<String, JsonNode>> updates = new ArrayList<>();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                String level = fields.get(e.getKey());
                if (level != null && LEVELS.indexOf(level) > clearance) {
                    if (!(e.getValue().isTextual() && e.getValue().textValue().equals(cfg.redactedText()))) {
                        updates.add(Map.entry(e.getKey(), TextNode.valueOf(cfg.redactedText())));
                        count[0]++;
                    }
                } else {
                    updates.add(Map.entry(e.getKey(), walk(e.getValue(), fields, clearance, count)));
                }
            }
            updates.forEach(u -> o.set(u.getKey(), u.getValue()));
            return o;
        }
        if (n instanceof ArrayNode a) {
            for (int i = 0; i < a.size(); i++) {
                a.set(i, walk(a.get(i), fields, clearance, count));
            }
            return a;
        }
        if (n instanceof TextNode t) {
            String r = redactText(t.textValue(), count);
            return r.equals(t.textValue()) ? t : TextNode.valueOf(r);
        }
        return n;
    }

    /** Highest clearance among the caller's groups, or the default. */
    int clearance(Identity who) {
        int best = LEVELS.indexOf(cfg.defaultClearance());
        for (String g : who.groups()) {
            String level = cfg.clearance().get(g);
            if (level != null) {
                best = Math.max(best, LEVELS.indexOf(level));
            }
        }
        return best;
    }

    static Detector builtin(String name) {
        return switch (name) {
            // 18-digit mainland China resident ID with checksum.
            case "id_card_cn" -> new Detector(name,
                    Pattern.compile("(?<![0-9A-Za-z])[1-9]\\d{5}(?:19|20)\\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])\\d{3}[\\dXx](?![0-9A-Za-z])"),
                    "[ID_CARD]", DlpService::validIdCard);
            // 13-19 digit card numbers (optional spaces/dashes) that pass the Luhn check.
            case "bank_card" -> new Detector(name,
                    Pattern.compile("(?<![0-9])(?:\\d[ -]?){12,18}\\d(?![0-9])"),
                    "[BANK_CARD]", DlpService::luhn);
            case "phone_cn" -> new Detector(name,
                    Pattern.compile("(?<![0-9])(?:\\+?86[- ]?)?1[3-9]\\d{9}(?![0-9])"),
                    "[PHONE]", s -> true);
            case "email" -> new Detector(name,
                    Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"),
                    "[EMAIL]", s -> true);
            case "secret" -> new Detector(name,
                    Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----"
                            + "|\\b(?:sk|ak|pk|rk)[-_](?:live|prod|test)?[-_]?[A-Za-z0-9]{16,}\\b"
                            + "|\\bgh[pousr]_[A-Za-z0-9]{30,}\\b"
                            + "|\\bxox[abpr]-[A-Za-z0-9-]{10,}\\b"
                            + "|\\bAKIA[0-9A-Z]{16}\\b"
                            + "|(?i)\\b(?:password|passwd|secret|api[_-]?key|token)\\s*[:=]\\s*[^\\s,;\"']{6,}"),
                    "[SECRET]", s -> true);
            default -> throw new IllegalArgumentException("unknown DLP detector '" + name
                    + "'; built-ins: id_card_cn, bank_card, phone_cn, email, secret");
        };
    }

    static boolean luhn(String s) {
        String digits = s.replaceAll("[ -]", "");
        if (digits.length() < 13 || digits.length() > 19) {
            return false;
        }
        int sum = 0;
        boolean dbl = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (dbl) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            dbl = !dbl;
        }
        return sum % 10 == 0;
    }

    static boolean validIdCard(String s) {
        int[] w = {7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2};
        char[] check = {'1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'};
        int sum = 0;
        for (int i = 0; i < 17; i++) {
            sum += (s.charAt(i) - '0') * w[i];
        }
        return Character.toUpperCase(s.charAt(17)) == check[sum % 11];
    }
}
