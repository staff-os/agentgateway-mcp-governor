package io.mcpgovernor.json;

import com.fasterxml.jackson.core.io.JsonStringEncoder;
import com.fasterxml.jackson.databind.JsonNode;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;

/**
 * Deterministic JSON serialization used for hashing: object keys are sorted, numbers are
 * normalized ({@code 1}, {@code 1.0} and {@code 1.00} are the same), no whitespace.
 * Used for tool definition pinning, approval binding and the user assertion's args hash.
 */
public final class CanonicalJson {

    private CanonicalJson() {
    }

    public static String canonical(JsonNode node) {
        StringBuilder sb = new StringBuilder();
        write(node, sb);
        return sb.toString();
    }

    /** {@code sha256:<hex>} of the canonical form. */
    public static String sha256(JsonNode node) {
        return "sha256:" + sha256Hex(canonical(node));
    }

    public static String sha256Hex(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void write(JsonNode n, StringBuilder sb) {
        if (n == null || n.isNull() || n.isMissingNode()) {
            sb.append("null");
        } else if (n.isObject()) {
            List<String> keys = new ArrayList<>();
            n.fieldNames().forEachRemaining(keys::add);
            Collections.sort(keys);
            sb.append('{');
            boolean first = true;
            for (String k : keys) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                writeString(k, sb);
                sb.append(':');
                write(n.get(k), sb);
            }
            sb.append('}');
        } else if (n.isArray()) {
            sb.append('[');
            for (int i = 0; i < n.size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                write(n.get(i), sb);
            }
            sb.append(']');
        } else if (n.isNumber()) {
            if (n.isFloatingPointNumber() && (Double.isNaN(n.doubleValue()) || Double.isInfinite(n.doubleValue()))) {
                writeString(n.asText(), sb);
            } else {
                sb.append(n.decimalValue().stripTrailingZeros().toPlainString());
            }
        } else if (n.isBoolean()) {
            sb.append(n.booleanValue());
        } else {
            writeString(n.asText(), sb);
        }
    }

    private static void writeString(String s, StringBuilder sb) {
        sb.append('"').append(JsonStringEncoder.getInstance().quoteAsString(s)).append('"');
    }
}
