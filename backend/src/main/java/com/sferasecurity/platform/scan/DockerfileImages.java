package com.sferasecurity.platform.scan;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/** Extracts concrete base images from Dockerfile FROM lines (skips scratch, ARG variables and stage aliases). */
public final class DockerfileImages {

    private static final Pattern FROM = Pattern.compile(
            "(?im)^\\s*FROM\\s+(?:--platform=\\S+\\s+)?(\\S+)(?:\\s+AS\\s+(\\S+))?");
    private static final Pattern SAFE_IMAGE = Pattern.compile("^[a-z0-9][a-z0-9._/:@-]{0,200}$");
    private static final int MAX_IMAGES = 3;

    private DockerfileImages() {
    }

    public static List<String> find(Path source) {
        Set<String> images = new LinkedHashSet<>();
        try (Stream<Path> files = Files.walk(source, 6)) {
            for (Path p : files.filter(Files::isRegularFile).filter(DockerfileImages::isDockerfile).toList()) {
                images.addAll(parse(Files.readString(p)));
                if (images.size() >= MAX_IMAGES) {
                    break;
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // unreadable files are simply skipped
        }
        return images.stream().limit(MAX_IMAGES).toList();
    }

    static List<String> parse(String dockerfile) {
        Set<String> stages = new HashSet<>();
        Set<String> images = new LinkedHashSet<>();
        Matcher m = FROM.matcher(dockerfile);
        while (m.find()) {
            String image = m.group(1).toLowerCase(Locale.ROOT);
            if (m.group(2) != null) {
                stages.add(m.group(2).toLowerCase(Locale.ROOT));
            }
            if (image.equals("scratch") || image.contains("$") || stages.contains(image)
                    || !SAFE_IMAGE.matcher(image).matches()) {
                continue;
            }
            images.add(image);
        }
        return List.copyOf(images);
    }

    private static boolean isDockerfile(Path p) {
        String name = p.getFileName().toString().toLowerCase(Locale.ROOT);
        String path = p.toString().replace('\\', '/');
        return !path.contains("/node_modules/") && (name.equals("dockerfile") || name.endsWith(".dockerfile")
                || name.startsWith("dockerfile."));
    }
}
