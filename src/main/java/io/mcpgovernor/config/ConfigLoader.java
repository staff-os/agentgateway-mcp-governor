package io.mcpgovernor.config;

import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.io.FileSystemResource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Binds {@link GovernorConfig} from a YAML file outside a Spring context, with the same rules
 * Spring Boot applies at runtime (tests and tools use this).
 */
public final class ConfigLoader {

    private ConfigLoader() {
    }

    /** Loads the {@code governor.*} section of a YAML file. A missing file yields the defaults. */
    public static GovernorConfig load(Path file) throws IOException {
        if (file == null || !Files.exists(file)) {
            return GovernorConfig.defaults();
        }
        var sources = new YamlPropertySourceLoader().load(file.toString(), new FileSystemResource(file));
        return new Binder(ConfigurationPropertySources.from(sources))
                .bind("governor", GovernorConfig.class)
                .orElseGet(GovernorConfig::defaults);
    }
}
