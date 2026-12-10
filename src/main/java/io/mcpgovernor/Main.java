package io.mcpgovernor;

import com.fasterxml.jackson.databind.JsonNode;
import io.mcpgovernor.catalog.ToolHasher;
import io.mcpgovernor.identity.AssertionSigner;
import io.mcpgovernor.json.Json;
import org.springframework.boot.SpringApplication;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * <pre>
 * mcp-governor [serve] [governor.yaml] [--spring.property=value ...]   run the server (default)
 * mcp-governor hash &lt;target&gt; &lt;tools.json&gt;     print pinned_hash values for a tools/list result (CI)
 * mcp-governor gen-key                         print a new EC P-256 private JWK for governor.signer.jwk-file
 * </pre>
 * A config file given to {@code serve} is loaded on top of the built-in application.yaml, and
 * relative paths in it resolve against its directory. The CLI subcommands do not start Spring.
 */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        String cmd = args.length > 0 ? args[0] : "serve";
        switch (cmd) {
            case "hash" -> {
                if (args.length != 3) {
                    usage();
                }
                hash(args[1], Path.of(args[2]));
            }
            case "gen-key" -> System.out.println(AssertionSigner.generateKey().toJSONString());
            case "help", "-h", "--help" -> usage();
            default -> serve(cmd.equals("serve") ? Arrays.copyOfRange(args, 1, args.length) : args);
        }
    }

    private static void serve(String[] args) {
        List<String> springArgs = new ArrayList<>();
        String configFile = System.getenv("GOVERNOR_CONFIG");
        for (String a : args) {
            if (a.startsWith("--")) {
                springArgs.add(a);
            } else {
                configFile = a;
            }
        }
        SpringApplication app = new SpringApplication(GovernorApplication.class);
        if (configFile != null && !configFile.isBlank()) {
            Path file = Path.of(configFile).toAbsolutePath().normalize();
            if (!Files.isRegularFile(file)) {
                System.err.println("config file not found: " + file);
                System.exit(2);
            }
            app.setDefaultProperties(Map.of(
                    "spring.config.additional-location", "file:" + file,
                    "governor.base-dir", String.valueOf(file.getParent())));
        }
        app.run(springArgs.toArray(String[]::new));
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

    private static void usage() {
        System.err.println("""
                usage:
                  mcp-governor [serve] [governor.yaml] [--spring.property=value ...]
                  mcp-governor hash <target> <tools-list.json>
                  mcp-governor gen-key""");
        System.exit(2);
    }
}
