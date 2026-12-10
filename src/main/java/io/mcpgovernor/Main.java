package io.mcpgovernor;

import com.fasterxml.jackson.databind.JsonNode;
import io.mcpgovernor.catalog.ToolHasher;
import io.mcpgovernor.config.ConfigLoader;
import io.mcpgovernor.config.GovernorConfig;
import io.mcpgovernor.identity.AssertionSigner;
import io.mcpgovernor.json.Json;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * <pre>
 * mcp-governor serve [governor.yaml]           run the ExtMcp gRPC server (default command)
 * mcp-governor hash &lt;target&gt; &lt;tools.json&gt;     print pinned_hash values for a tools/list result (CI)
 * mcp-governor gen-key                         print a new EC P-256 private JWK for signer.jwk_file
 * </pre>
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        String cmd = args.length > 0 ? args[0] : "serve";
        switch (cmd) {
            case "serve" -> serve(args.length > 1 ? args[1] : envOr("GOVERNOR_CONFIG", "governor.yaml"));
            case "hash" -> {
                if (args.length != 3) {
                    usage();
                }
                hash(args[1], Path.of(args[2]));
            }
            case "gen-key" -> System.out.println(AssertionSigner.generateKey().toJSONString());
            default -> usage();
        }
    }

    private static void serve(String configPath) throws Exception {
        Path file = Path.of(configPath).toAbsolutePath();
        GovernorConfig cfg = ConfigLoader.load(file);
        Governor g = new Governor(cfg, file).start();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                g.close();
            } catch (Exception e) {
                System.err.println("shutdown error: " + e);
            }
        }, "shutdown"));
        g.awaitTermination();
    }

    /**
     * Accepts a tools/list result ({@code {"tools":[...]}}), a JSON-RPC response wrapping one, or a
     * bare array. Names prefixed with {@code <target>_} are stripped, matching the governor.
     */
    static void hash(String target, Path file) throws Exception {
        JsonNode root = Json.MCP.readTree(Files.readAllBytes(file));
        JsonNode tools = root.isArray() ? root
                : root.has("result") ? root.path("result").path("tools")
                : root.path("tools");
        if (!tools.isArray()) {
            throw new IllegalArgumentException("no tools array found in " + file);
        }
        for (JsonNode t : tools) {
            String name = t.path("name").asText();
            if (name.startsWith(target + "_")) {
                name = name.substring(target.length() + 1);
            }
            System.out.println("# " + target + "/" + name);
            System.out.println("upstream_name: " + name);
            System.out.println("pinned_hash: \"" + ToolHasher.hash(t, name) + "\"");
            System.out.println();
        }
    }

    private static String envOr(String name, String fallback) {
        String v = System.getenv(name);
        return v == null || v.isBlank() ? fallback : v;
    }

    private static void usage() {
        System.err.println("""
                usage:
                  mcp-governor serve [governor.yaml]
                  mcp-governor hash <target> <tools-list.json>
                  mcp-governor gen-key""");
        System.exit(2);
    }
}
