package io.mcpgovernor.config;

import io.mcpgovernor.TestFixtures;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The example file binds with the same Spring rules the server uses. */
class ConfigLoaderTest {

    @Test
    void bindsTheExample() throws Exception {
        GovernorConfig cfg = ConfigLoader.load(TestFixtures.EXAMPLES.resolve("governor.yaml"));
        assertEquals("registry", cfg.registryDir());
        assertEquals("enforce", cfg.catalog().pinning());
        assertEquals("approval_id", cfg.catalog().approvalParam());
        assertEquals("tool", cfg.identity().toolKey());
        assertEquals("confidential", cfg.dlp().clearance().get("finance-leads"));
        assertEquals("\\bE\\d{7}\\b", cfg.dlp().custom().get(0).pattern());
        assertEquals(30, cfg.approval().defaultTtlDuration().toMinutes());
        assertNull(cfg.admin().token());
        assertTrue(!cfg.opa().enabled());
    }

    @Test
    void missingSectionsGetDefaults(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("g.yaml");
        Files.writeString(f, "governor:\n  prefixed: always\n");
        GovernorConfig cfg = ConfigLoader.load(f);
        assertEquals("always", cfg.prefixed());
        assertEquals("memory", cfg.approval().store());
        assertEquals("sub", cfg.admin().approverClaim());
    }

    @Test
    void invalidValuesFailBinding(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("g.yaml");
        Files.writeString(f, "governor:\n  catalog:\n    pinning: sometimes\n");
        var e = assertThrows(RuntimeException.class, () -> ConfigLoader.load(f));
        Throwable root = e;
        while (root.getCause() != null) {
            root = root.getCause();
        }
        assertTrue(root.getMessage().contains("catalog.pinning must be"), root.getMessage());
    }

    @Test
    void relativePathsResolveAgainstBaseDir() {
        GovernorConfig cfg = new GovernorConfig("/etc/mcp-governor", null, null, null, null, null, null, null,
                null, null, null, null);
        assertEquals(Path.of("/etc/mcp-governor/registry").normalize(), cfg.path(cfg.registryDir()));
    }
}
