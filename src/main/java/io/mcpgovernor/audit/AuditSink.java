package io.mcpgovernor.audit;

import io.mcpgovernor.json.Json;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Writes one JSON line per decision to the {@code mcpgovernor.audit} logger. logback.xml routes it
 * to its own appender; ship that file (or stdout) to the log platform or a SIEM.
 */
public class AuditSink {

    private static final Logger audit = LoggerFactory.getLogger("mcpgovernor.audit");

    public void record(AuditEvent e) {
        audit.info(Json.snake(e));
    }
}
