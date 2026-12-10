package io.mcpgovernor.registry;

import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Immutable snapshot of the tool registry. Replaced atomically on reload. */
public final class Registry {

    private final Map<String, Map<String, ToolEntry>> byUpstream;
    private final Map<String, Map<String, ToolEntry>> byExposed;
    private final List<ToolEntry> all;
    private final String version;

    Registry(List<ToolEntry> entries, String version) {
        Map<String, Map<String, ToolEntry>> up = new HashMap<>();
        Map<String, Map<String, ToolEntry>> ex = new HashMap<>();
        for (ToolEntry e : entries) {
            up.computeIfAbsent(e.target(), k -> new HashMap<>()).put(e.upstreamName(), e);
            ex.computeIfAbsent(e.target(), k -> new HashMap<>()).put(e.exposedName(), e);
        }
        up.replaceAll((k, v) -> Map.copyOf(v));
        ex.replaceAll((k, v) -> Map.copyOf(v));
        this.byUpstream = Map.copyOf(up);
        this.byExposed = Map.copyOf(ex);
        this.all = List.copyOf(entries);
        this.version = version;
    }

    public static Registry empty() {
        return new Registry(List.of(), "empty");
    }

    public static Registry of(List<ToolEntry> entries) {
        RegistryLoader.validate(entries);
        return new Registry(entries, "inline");
    }

    /** Looks up by the upstream (adapter) tool name. */
    public Optional<ToolEntry> byUpstream(String target, String upstreamName) {
        return Optional.ofNullable(byUpstream.getOrDefault(target, Map.of()).get(upstreamName));
    }

    /**
     * Resolves a name sent by a client in tools/call: the exposed name (alias) first, then the
     * upstream name, so a client that calls the original name still hits the same policy.
     */
    public Optional<ToolEntry> resolve(String target, String name) {
        ToolEntry e = byExposed.getOrDefault(target, Map.of()).get(name);
        if (e != null) {
            return Optional.of(e);
        }
        return byUpstream(target, name);
    }

    public boolean hasTarget(String target) {
        return byUpstream.containsKey(target);
    }

    public Set<String> targets() {
        return byUpstream.keySet();
    }

    public Collection<ToolEntry> entries() {
        return all;
    }

    public int size() {
        return all.size();
    }

    /** Content hash of the registry files, for logs and the admin API. */
    public String version() {
        return version;
    }
}
