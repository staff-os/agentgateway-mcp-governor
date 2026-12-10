package io.mcpgovernor.admin;

import io.mcpgovernor.catalog.DriftTracker;
import io.mcpgovernor.registry.Registry;
import io.mcpgovernor.registry.RegistryHolder;
import io.mcpgovernor.registry.ToolEntry;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Registry operations: reload now, and pinned vs observed definition hashes. */
@RestController
class RegistryController {

    private final RegistryHolder registry;
    private final DriftTracker drift;

    RegistryController(RegistryHolder registry, DriftTracker drift) {
        this.registry = registry;
        this.drift = drift;
    }

    @PostMapping("/admin/reload")
    ResponseEntity<Map<String, Object>> reload() {
        boolean ok = registry.reload();
        Registry r = registry.current();
        return ResponseEntity.status(ok ? 200 : 500)
                .body(Map.of("reloaded", ok, "version", r.version(), "tools", r.size()));
    }

    /** One row per registered tool; {@code state} is ok, drift, unpinned or not_seen. */
    @GetMapping("/admin/drift")
    List<Map<String, Object>> drift() {
        Map<String, String> observed = drift.snapshot();
        List<Map<String, Object>> out = new ArrayList<>();
        for (ToolEntry e : registry.current().entries()) {
            String seen = observed.get(DriftTracker.key(e.target(), e.upstreamName()));
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("target", e.target());
            row.put("tool", e.upstreamName());
            row.put("status", e.status());
            row.put("pinned_hash", e.pinnedHash());
            row.put("observed_hash", seen);
            row.put("state", seen == null ? "not_seen"
                    : e.pinnedHash() == null ? "unpinned"
                    : e.pinnedHash().equals(seen) ? "ok" : "drift");
            out.add(row);
        }
        return out;
    }
}
