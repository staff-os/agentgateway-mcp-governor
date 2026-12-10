package io.mcpgovernor.config;

import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Governor configuration (governor.yaml, snake_case keys). Every section is optional; the
 * compact constructors fill in defaults so the rest of the code never sees nulls.
 */
public record GovernorConfig(
        Integer grpcPort,
        Integer adminPort,
        String adminTokenEnv,
        String registryDir,
        String prefixed,
        Catalog catalog,
        Identity identity,
        Approval approval,
        Signer signer,
        Dlp dlp,
        Opa opa,
        Audit audit,
        Redis redis) {

    public GovernorConfig {
        grpcPort = grpcPort == null ? 9001 : grpcPort;
        adminPort = adminPort == null ? 9090 : adminPort;
        adminTokenEnv = blank(adminTokenEnv) ? "GOVERNOR_ADMIN_TOKEN" : adminTokenEnv;
        registryDir = blank(registryDir) ? "registry" : registryDir;
        prefixed = blank(prefixed) ? "auto" : prefixed;
        if (!List.of("auto", "always", "never").contains(prefixed)) {
            throw new IllegalArgumentException("prefixed must be auto, always or never");
        }
        catalog = catalog == null ? new Catalog(null, null, null) : catalog;
        identity = identity == null ? new Identity(null, null, null, null, null, null) : identity;
        approval = approval == null ? new Approval(null, null, null, null) : approval;
        signer = signer == null ? new Signer(null, null, null, null, null) : signer;
        dlp = dlp == null ? new Dlp(null, null, null, null, null, null) : dlp;
        opa = opa == null ? new Opa(null, null) : opa;
        audit = audit == null ? new Audit(null) : audit;
        redis = redis == null ? new Redis(null) : redis;
    }

    public static GovernorConfig defaults() {
        return new GovernorConfig(null, null, null, null, null, null, null, null, null, null, null, null, null);
    }

    /**
     * @param pinning           {@code enforce}: approved tools must have a matching pinned_hash;
     *                          {@code observe}: mismatches are logged only; {@code off}.
     * @param hideUnregistered  drop tools that are not in the registry from tools/list and refuse to call them
     * @param approvalParam     name of the optional argument injected into tools that need approval
     */
    public record Catalog(String pinning, Boolean hideUnregistered, String approvalParam) {
        public Catalog {
            pinning = blank(pinning) ? "enforce" : pinning;
            if (!List.of("enforce", "observe", "off").contains(pinning)) {
                throw new IllegalArgumentException("catalog.pinning must be enforce, observe or off");
            }
            hideUnregistered = hideUnregistered == null || hideUnregistered;
            approvalParam = blank(approvalParam) ? "approval_id" : approvalParam;
        }
    }

    /**
     * Names of the keys in the gateway's {@code metadata} map (CEL-evaluated) that carry identity.
     *
     * @param toolKey optional key carrying {@code mcp.tool.name}; enables field-level DLP on responses
     */
    public record Identity(String userKey, String groupsKey, String clientKey, String sessionKey,
                           String toolKey, Boolean requireUser) {
        public Identity {
            userKey = blank(userKey) ? "user" : userKey;
            groupsKey = blank(groupsKey) ? "groups" : groupsKey;
            clientKey = blank(clientKey) ? "client" : clientKey;
            sessionKey = blank(sessionKey) ? "session" : sessionKey;
            toolKey = blank(toolKey) ? "tool" : toolKey;
            requireUser = requireUser == null || requireUser;
        }
    }

    public record Approval(String store, String defaultTtl, Boolean allowSelfApproval, Notifier notifier) {
        public Approval {
            store = blank(store) ? "memory" : store;
            if (!List.of("memory", "redis").contains(store)) {
                throw new IllegalArgumentException("approval.store must be memory or redis");
            }
            defaultTtl = blank(defaultTtl) ? "30m" : defaultTtl;
            allowSelfApproval = allowSelfApproval != null && allowSelfApproval;
            notifier = notifier == null ? new Notifier(null, null, null, null) : notifier;
        }

        public Duration defaultTtlDuration() {
            return Durations.parse(defaultTtl, Duration.ofMinutes(30));
        }
    }

    /** @param tokenEnv env var holding a bearer token sent to the webhook */
    public record Notifier(String type, String url, String timeout, String tokenEnv) {
        public Notifier {
            type = blank(type) ? "log" : type;
            if (!List.of("log", "webhook").contains(type)) {
                throw new IllegalArgumentException("approval.notifier.type must be log or webhook");
            }
            if (type.equals("webhook") && blank(url)) {
                throw new IllegalArgumentException("approval.notifier.url is required for webhook");
            }
        }
    }

    /**
     * @param jwkFile EC P-256 private JWK (JSON). Empty: an ephemeral key is generated (development only).
     */
    public record Signer(Boolean enabled, String issuer, String ttl, String jwkFile, String header) {
        public Signer {
            enabled = enabled == null || enabled;
            issuer = blank(issuer) ? "mcp-governor" : issuer;
            ttl = blank(ttl) ? "60s" : ttl;
            header = blank(header) ? "x-agent-user-assertion" : header;
        }

        public Duration ttlDuration() {
            return Durations.parse(ttl, Duration.ofSeconds(60));
        }
    }

    public record Dlp(Boolean enabled, List<String> detectors, List<CustomDetector> custom,
                      String defaultClearance, Map<String, String> clearance, String redactedText) {
        public Dlp {
            enabled = enabled == null || enabled;
            detectors = detectors == null
                    ? List.of("id_card_cn", "bank_card", "phone_cn", "email", "secret")
                    : List.copyOf(detectors);
            custom = custom == null ? List.of() : List.copyOf(custom);
            defaultClearance = blank(defaultClearance) ? "internal" : defaultClearance;
            clearance = clearance == null ? Map.of() : Map.copyOf(clearance);
            redactedText = blank(redactedText) ? "[REDACTED]" : redactedText;
        }
    }

    public record CustomDetector(String name, String pattern, String replacement) {
    }

    /** @param url full OPA decision URL, e.g. {@code http://opa:8181/v1/data/mcp/decision}; empty disables OPA */
    public record Opa(String url, String timeout) {
        public Duration timeoutDuration() {
            return Durations.parse(timeout, Duration.ofMillis(300));
        }

        public boolean enabled() {
            return !blank(url);
        }
    }

    /** @param includeArguments write raw tool arguments to the audit log (default: only their hash) */
    public record Audit(Boolean includeArguments) {
        public Audit {
            includeArguments = includeArguments != null && includeArguments;
        }
    }

    public record Redis(String url) {
        public Redis {
            url = blank(url) ? "redis://localhost:6379" : url;
        }
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}
