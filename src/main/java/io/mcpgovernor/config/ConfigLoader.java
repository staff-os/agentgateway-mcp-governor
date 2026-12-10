package io.mcpgovernor.config;

import io.mcpgovernor.json.Json;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

public final class ConfigLoader {

    private ConfigLoader() {
    }

    /** Loads governor.yaml. A missing file yields the defaults. */
    public static GovernorConfig load(Path file) throws IOException {
        if (file == null || !Files.exists(file)) {
            return GovernorConfig.defaults();
        }
        String text = Files.readString(file);
        if (text.isBlank()) {
            return GovernorConfig.defaults();
        }
        return Json.YAML.readValue(text, GovernorConfig.class);
    }

    /** Resolves a path from the config relative to the config file's directory. */
    public static Path resolve(Path configFile, String path) {
        Path p = Path.of(path);
        if (p.isAbsolute() || configFile == null || configFile.getParent() == null) {
            return p;
        }
        return configFile.getParent().resolve(p).normalize();
    }
}
