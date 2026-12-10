package io.mcpgovernor;

import io.mcpgovernor.config.GovernorConfig;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * Spring Boot application. Only the classes in {@code io.mcpgovernor.boot} and
 * {@code io.mcpgovernor.admin} are Spring components; the policy modules (catalog, authz, approval,
 * dlp, registry, identity) are plain Java, created in {@link io.mcpgovernor.boot.GovernorConfiguration}.
 * Start it through {@link Main}.
 */
@SpringBootApplication
@EnableConfigurationProperties(GovernorConfig.class)
public class GovernorApplication {
}
