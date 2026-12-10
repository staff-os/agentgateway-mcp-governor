package io.mcpgovernor.registry;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/** Watches the registry directory and reloads after changes settle (debounced). */
public final class RegistryWatcher implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(RegistryWatcher.class);
    private static final long DEBOUNCE_MS = 500;

    private final RegistryHolder holder;
    private final WatchService watch;
    private final Thread thread;
    private volatile boolean running = true;

    public RegistryWatcher(RegistryHolder holder) throws IOException {
        this.holder = holder;
        this.watch = FileSystems.getDefault().newWatchService();
        registerAll(holder.dir());
        this.thread = Thread.ofPlatform().daemon().name("registry-watcher").unstarted(this::run);
    }

    public void start() {
        thread.start();
    }

    private void registerAll(Path root) throws IOException {
        try (Stream<Path> s = Files.walk(root)) {
            for (Path d : s.filter(Files::isDirectory).toList()) {
                d.register(watch, StandardWatchEventKinds.ENTRY_CREATE,
                        StandardWatchEventKinds.ENTRY_MODIFY, StandardWatchEventKinds.ENTRY_DELETE);
            }
        }
    }

    private void run() {
        while (running) {
            try {
                WatchKey key = watch.take();
                drain(key);
                // Debounce: editors and git checkouts write several files in a row.
                WatchKey more;
                while ((more = watch.poll(DEBOUNCE_MS, TimeUnit.MILLISECONDS)) != null) {
                    drain(more);
                }
                registerAll(holder.dir()); // pick up new subdirectories
                holder.reload();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (Exception e) {
                if (running) {
                    log.warn("registry watcher error: {}", e.toString());
                }
            }
        }
    }

    private static void drain(WatchKey key) {
        key.pollEvents();
        key.reset();
    }

    @Override
    public void close() throws IOException {
        running = false;
        thread.interrupt();
        watch.close();
    }
}
