package io.mcpgovernor.registry;

import com.fasterxml.jackson.databind.JsonNode;
import io.mcpgovernor.json.CanonicalJson;
import io.mcpgovernor.json.Json;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import java.util.stream.Stream;

/**
 * Loads every {@code *.yaml} / {@code *.yml} under the registry directory. A file holds either one
 * tool or a {@code tools:} list. Directories named {@code evals} (and hidden ones) are skipped, so
 * evaluation cases can live next to the tools they test.
 */
public final class RegistryLoader {

    /** agentgateway target names follow Gateway API SectionName (types/agent.rs). */
    private static final Pattern TARGET = Pattern.compile("^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$");
    private static final Pattern HASH = Pattern.compile("^sha256:[0-9a-f]{64}$");
    private static final Set<String> STATUSES = Set.of("draft", "approved", "deprecated");
    private static final Set<String> RISKS = Set.of("low", "medium", "high");
    private static final Set<String> LEVELS = Set.of("public", "internal", "confidential", "secret");

    private RegistryLoader() {
    }

    public static Registry load(Path dir) throws IOException {
        if (!Files.isDirectory(dir)) {
            throw new IOException("registry directory not found: " + dir.toAbsolutePath());
        }
        List<Path> files;
        try (Stream<Path> s = Files.walk(dir)) {
            files = s.filter(Files::isRegularFile)
                    .filter(p -> isYaml(p) && !skipped(dir, p))
                    .sorted()
                    .toList();
        }
        List<ToolEntry> entries = new ArrayList<>();
        StringBuilder digest = new StringBuilder();
        for (Path f : files) {
            String text = Files.readString(f);
            digest.append(dir.relativize(f)).append('\n').append(text).append('\n');
            try {
                entries.addAll(parse(text));
            } catch (IOException | IllegalArgumentException e) {
                throw new IOException(f + ": " + rootMessage(e), e);
            }
        }
        try {
            validate(entries);
        } catch (IllegalArgumentException e) {
            throw new IOException(e.getMessage(), e);
        }
        return new Registry(entries, CanonicalJson.sha256Hex(digest.toString()).substring(0, 12));
    }

    static List<ToolEntry> parse(String yaml) throws IOException {
        JsonNode root = Json.YAML.readTree(yaml);
        if (root == null || root.isMissingNode() || root.isNull()) {
            return List.of();
        }
        List<ToolEntry> out = new ArrayList<>();
        if (root.has("tools")) {
            if (root.size() != 1 || !root.get("tools").isArray()) {
                throw new IllegalArgumentException("a file with 'tools' must contain only a 'tools' list");
            }
            for (JsonNode n : root.get("tools")) {
                out.add(Json.YAML.treeToValue(n, ToolEntry.class));
            }
        } else {
            out.add(Json.YAML.treeToValue(root, ToolEntry.class));
        }
        return out;
    }

    /** Throws IllegalArgumentException describing every problem found. */
    public static void validate(List<ToolEntry> entries) {
        List<String> errors = new ArrayList<>();
        Set<String> upstreamKeys = new HashSet<>();
        Map<String, String> exposedKeys = new HashMap<>();
        for (ToolEntry e : entries) {
            String id = e.target() + "/" + e.upstreamName();
            if (e.target() == null || !TARGET.matcher(e.target()).matches()) {
                errors.add(id + ": target must use lowercase letters, digits, '-' and '.' only (no '_')");
            }
            if (e.upstreamName() == null || e.upstreamName().isBlank()) {
                errors.add(id + ": upstream_name is required");
                continue;
            }
            if (!STATUSES.contains(e.status())) {
                errors.add(id + ": status must be one of " + STATUSES);
            }
            if (!RISKS.contains(e.risk())) {
                errors.add(id + ": risk must be one of " + RISKS);
            }
            if (e.pinnedHash() != null && !HASH.matcher(e.pinnedHash()).matches()) {
                errors.add(id + ": pinned_hash must look like sha256:<64 hex>");
            }
            if (!upstreamKeys.add(id)) {
                errors.add(id + ": duplicate tool");
            }
            String exposed = e.target() + "/" + e.exposedName();
            String prev = exposedKeys.put(exposed, id);
            if (prev != null && !prev.equals(id)) {
                errors.add(id + ": exposed name '" + e.exposedName() + "' already used by " + prev);
            }
            for (String a : e.approval().approvers()) {
                if (!a.startsWith("group:") && !a.startsWith("user:")) {
                    errors.add(id + ": approver '" + a + "' must start with group: or user:");
                }
            }
            e.outputFields().forEach((field, level) -> {
                if (!LEVELS.contains(level)) {
                    errors.add(id + ": output_fields." + field + " must be one of " + LEVELS);
                }
            });
            e.argRules().forEach((arg, rule) -> {
                if (rule.pattern() != null) {
                    try {
                        Pattern.compile(rule.pattern());
                    } catch (PatternSyntaxException ex) {
                        errors.add(id + ": arg_rules." + arg + ".pattern is not a valid regex");
                    }
                }
            });
        }
        // An alias must not shadow another tool's upstream name in the same target.
        for (ToolEntry e : entries) {
            if (e.alias() != null && !e.alias().equals(e.upstreamName())
                    && upstreamKeys.contains(e.target() + "/" + e.alias())) {
                errors.add(e.key() + ": alias '" + e.alias() + "' collides with an upstream tool name");
            }
        }
        if (!errors.isEmpty()) {
            throw new IllegalArgumentException("invalid registry:\n  " + String.join("\n  ", errors));
        }
    }

    private static boolean isYaml(Path p) {
        String n = p.getFileName().toString();
        return n.endsWith(".yaml") || n.endsWith(".yml");
    }

    private static boolean skipped(Path root, Path p) {
        Path parent = root.relativize(p).getParent();
        if (parent == null) {
            return false;
        }
        for (int i = 0; i < parent.getNameCount(); i++) {
            String s = parent.getName(i).toString();
            if (s.equals("evals") || s.startsWith(".")) {
                return true;
            }
        }
        return false;
    }

    private static String rootMessage(Throwable t) {
        Throwable c = t;
        while (c.getCause() != null && c.getCause() != c) {
            c = c.getCause();
        }
        return c.getMessage() == null ? t.toString() : c.getMessage();
    }
}
