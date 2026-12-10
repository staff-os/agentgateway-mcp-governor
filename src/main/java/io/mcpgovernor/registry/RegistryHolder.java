package io.mcpgovernor.registry;

import io.mcpgovernor.metrics.Metrics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicReference;

/** Holds the current registry; a failed reload keeps the previous snapshot (like agentgateway does). */
public final class RegistryHolder {

    private static final Logger log = LoggerFactory.getLogger(RegistryHolder.class);

    private final Path dir;
    private final Metrics metrics;
    private final AtomicReference<Registry> current = new AtomicReference<>(Registry.empty());
    private volatile boolean inSync = true;

    public RegistryHolder(Path dir, Metrics metrics) {
        this.dir = dir;
        this.metrics = metrics;
    }

    /** For tests and embedding. */
    public static RegistryHolder of(Registry registry, Metrics metrics) {
        RegistryHolder h = new RegistryHolder(null, metrics);
        h.current.set(registry);
        return h;
    }

    public Registry current() {
        return current.get();
    }

    public Path dir() {
        return dir;
    }

    /** False after a failed reload, until the next successful one: the files on disk are not what is served. */
    public boolean inSync() {
        return inSync;
    }

    /** Initial load: failures are fatal. */
    public void loadOrThrow() throws Exception {
        Registry r = RegistryLoader.load(dir);
        current.set(r);
        metrics.gauge("governor_registry_tools", r.size());
        metrics.gauge("governor_registry_synchronized", 1);
        log.info("registry loaded: {} tools, version {}", r.size(), r.version());
    }

    /** Hot reload: failures are logged and the previous registry stays active. */
    public boolean reload() {
        if (dir == null) {
            return false;
        }
        try {
            Registry r = RegistryLoader.load(dir);
            Registry prev = current.getAndSet(r);
            metrics.inc("governor_registry_reloads_total", "result", "success");
            metrics.gauge("governor_registry_tools", r.size());
            metrics.gauge("governor_registry_synchronized", 1);
            inSync = true;
            if (!r.version().equals(prev.version())) {
                log.info("registry reloaded: {} tools, version {} -> {}", r.size(), prev.version(), r.version());
            }
            return true;
        } catch (Exception e) {
            metrics.inc("governor_registry_reloads_total", "result", "failure");
            metrics.gauge("governor_registry_synchronized", 0);
            inSync = false;
            log.error("registry reload failed, keeping version {}: {}", current().version(), e.getMessage());
            return false;
        }
    }
}
