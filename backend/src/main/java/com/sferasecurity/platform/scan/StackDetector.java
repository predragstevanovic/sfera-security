package com.sferasecurity.platform.scan;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

/** Detects what a component actually contains (App / DB / Data Engineering), from marker files. */
public final class StackDetector {

    private StackDetector() {
    }

    public static String detect(Path source) {
        Set<String> found = new TreeSet<>();
        try (Stream<Path> files = Files.walk(source, 8)) {
            files.filter(Files::isRegularFile)
                    .filter(p -> !p.toString().replace('\\', '/').matches(".*/(node_modules|\\.git|vendor|target)/.*"))
                    .limit(200_000)
                    .forEach(p -> classify(p, found));
        } catch (IOException | RuntimeException ignored) {
            // detection is best effort
        }
        return found.isEmpty() ? "Unknown" : String.join(", ", found);
    }

    private static void classify(Path p, Set<String> found) {
        String name = p.getFileName().toString().toLowerCase(Locale.ROOT);
        String path = p.toString().replace('\\', '/').toLowerCase(Locale.ROOT);
        switch (name) {
            case "pom.xml" -> found.add("Java/Maven");
            case "build.gradle", "build.gradle.kts" -> found.add("Java/Gradle");
            case "package.json" -> found.add("Node.js");
            case "requirements.txt", "pyproject.toml", "pipfile", "setup.py" -> found.add("Python");
            case "go.mod" -> found.add("Go");
            case "dockerfile" -> found.add("Docker");
            case "dbt_project.yml" -> found.add("dbt");
            case "flyway.conf", "liquibase.properties" -> found.add("DB migrations");
            default -> {
                if (name.endsWith(".sql")) {
                    found.add("SQL");
                } else if (name.endsWith(".tf")) {
                    found.add("Terraform");
                } else if (path.contains("/dags/") && name.endsWith(".py")) {
                    found.add("Airflow");
                } else if (name.endsWith(".ipynb")) {
                    found.add("Notebooks");
                }
            }
        }
    }
}
