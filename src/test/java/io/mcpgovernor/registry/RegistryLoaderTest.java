package io.mcpgovernor.registry;

import io.mcpgovernor.TestFixtures;
import io.mcpgovernor.catalog.ToolHasher;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RegistryLoaderTest {

    @Test
    void loadsExamplesAndSkipsEvals() throws Exception {
        Registry r = RegistryLoader.load(TestFixtures.EXAMPLES.resolve("registry"));
        assertEquals(4, r.size());
        ToolEntry v = r.resolve("erp", "void_invoice").orElseThrow();
        assertEquals("voidInvoice", v.upstreamName());
        assertTrue(v.approvalRequired());
        assertEquals("^INV-\\d{6}$", v.argRules().get("invoice_no").pattern());
        // upstream name also resolves to the same entry
        assertEquals(v, r.resolve("erp", "voidInvoice").orElseThrow());
        assertFalse(r.resolve("crm", "exportAllCustomers").orElseThrow().approved());
    }

    /** The example pinned hashes were computed outside Java; this keeps both implementations in step. */
    @Test
    void examplePinsMatchUpstreamDefinitions() throws Exception {
        Registry r = RegistryLoader.load(TestFixtures.EXAMPLES.resolve("registry"));
        for (String target : new String[]{"erp", "crm"}) {
            for (var tool : TestFixtures.upstreamList(target).get("tools")) {
                String name = tool.get("name").asText();
                var entry = r.byUpstream(target, name);
                if (entry.isPresent() && entry.get().pinnedHash() != null) {
                    assertEquals(entry.get().pinnedHash(), ToolHasher.hash(tool, name), target + "/" + name);
                }
            }
        }
    }

    @Test
    void rejectsBadEntries(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("a.yaml"), """
                tools:
                  - {target: my_erp, upstream_name: a, status: approved}
                  - {target: erp, upstream_name: b, alias: c, status: approved}
                  - {target: erp, upstream_name: c, status: approved}
                  - {target: erp, upstream_name: d, status: live, approval: {approvers: [finance]}}
                """);
        var e = assertThrows(java.io.IOException.class, () -> RegistryLoader.load(dir));
        String msg = e.getMessage();
        assertTrue(msg.contains("my_erp/a: target must use lowercase"), msg);
        assertTrue(msg.contains("already used by"), msg);
        assertTrue(msg.contains("status must be one of"), msg);
        assertTrue(msg.contains("must start with group: or user:"), msg);
    }

    @Test
    void unknownKeysAreErrors(@TempDir Path dir) throws Exception {
        Files.writeString(dir.resolve("a.yaml"), "target: erp\nupstream_name: a\ndescripton: typo\n");
        var e = assertThrows(java.io.IOException.class, () -> RegistryLoader.load(dir));
        assertTrue(e.getMessage().contains("descripton"), e.getMessage());
    }
}
