package com.sferasecurity.platform.fix;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Rewrites the declared version of one dependency inside a build manifest, touching nothing
 * else (formatting, comments and ordering are preserved so the resulting diff is one line).
 * Pure text in, text out: no I/O, fully unit-testable.
 */
public final class ManifestPatcher {

    private ManifestPatcher() {
    }

    /** The manifest that declares dependencies for a scanner-reported file (lockfiles map to their manifest). */
    public static Optional<String> manifestFor(String reportedPath) {
        if (reportedPath == null || reportedPath.isBlank() || reportedPath.startsWith("image:")) {
            return Optional.empty();
        }
        String path = reportedPath.replace('\\', '/');
        int slash = path.lastIndexOf('/');
        String dir = slash < 0 ? "" : path.substring(0, slash + 1);
        String name = path.substring(slash + 1).toLowerCase(Locale.ROOT);
        return switch (name) {
            case "pom.xml", "package.json", "go.mod", "build.gradle", "build.gradle.kts" -> Optional.of(path);
            case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb" -> Optional.of(dir + "package.json");
            case "go.sum" -> Optional.of(dir + "go.mod");
            case "gradle.lockfile" -> Optional.of(dir + "build.gradle");
            default -> name.startsWith("requirements") && name.endsWith(".txt") ? Optional.of(path) : Optional.empty();
        };
    }

    /** Result of a successful rewrite. */
    public record Patched(String content, String fromVersion, String toVersion) {
    }

    /**
     * Bumps {@code packageName} to {@code toVersion} in the manifest. Returns empty when the
     * dependency is not declared directly in this file (e.g. it is transitive).
     */
    public static Optional<Patched> bump(String manifestPath, String content, String packageName, String toVersion) {
        if (content == null || packageName == null || toVersion == null) {
            return Optional.empty();
        }
        String name = manifestPath.substring(manifestPath.replace('\\', '/').lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
        if (name.equals("pom.xml")) {
            return maven(content, packageName, toVersion);
        }
        if (name.equals("package.json")) {
            return npm(content, packageName, toVersion);
        }
        if (name.equals("go.mod")) {
            return goMod(content, packageName, toVersion);
        }
        if (name.startsWith("build.gradle")) {
            return gradle(content, packageName, toVersion);
        }
        if (name.startsWith("requirements")) {
            return pip(content, packageName, toVersion);
        }
        return Optional.empty();
    }

    // ── Maven ───────────────────────────────────────────────────────────────

    private static final Pattern MAVEN_DEP = Pattern.compile("<(dependency|plugin)>(.*?)</\\1>", Pattern.DOTALL);
    private static final Pattern MAVEN_VERSION = Pattern.compile("(<version>\\s*)([^<\\s]+)(\\s*</version>)");

    private static Optional<Patched> maven(String pom, String pkg, String to) {
        String group = pkg.contains(":") ? pkg.substring(0, pkg.indexOf(':')) : null;
        String artifact = pkg.contains(":") ? pkg.substring(pkg.indexOf(':') + 1) : pkg;
        Matcher dep = MAVEN_DEP.matcher(pom);
        while (dep.find()) {
            String block = dep.group(2);
            if (!tagEquals(block, "artifactId", artifact) || (group != null && block.contains("<groupId>")
                    && !tagEquals(block, "groupId", group))) {
                continue;
            }
            Matcher v = MAVEN_VERSION.matcher(block);
            if (!v.find()) {
                return Optional.empty(); // version managed by a parent/BOM: not ours to rewrite here
            }
            String current = v.group(2);
            if (current.startsWith("${") && current.endsWith("}")) {
                String prop = current.substring(2, current.length() - 1);
                Matcher p = Pattern.compile("(<" + Pattern.quote(prop) + ">\\s*)([^<\\s]+)(\\s*</" + Pattern.quote(prop) + ">)")
                        .matcher(pom);
                if (!p.find()) {
                    return Optional.empty();
                }
                return Optional.of(new Patched(splice(pom, p.start(2), p.end(2), to), p.group(2), to));
            }
            int start = dep.start(2) + v.start(2);
            int end = dep.start(2) + v.end(2);
            return Optional.of(new Patched(splice(pom, start, end, to), current, to));
        }
        return Optional.empty();
    }

    private static boolean tagEquals(String block, String tag, String value) {
        return Pattern.compile("<" + tag + ">\\s*" + Pattern.quote(value) + "\\s*</" + tag + ">").matcher(block).find();
    }

    // ── npm ─────────────────────────────────────────────────────────────────

    private static Optional<Patched> npm(String json, String pkg, String to) {
        Matcher m = Pattern.compile("(\"" + Pattern.quote(pkg) + "\"\\s*:\\s*\")([\\^~>=]*)([0-9][^\"]*)(\")").matcher(json);
        if (!m.find()) {
            return Optional.empty();
        }
        return Optional.of(new Patched(splice(json, m.start(3), m.end(3), to), m.group(3), to));
    }

    // ── Go modules ──────────────────────────────────────────────────────────

    private static Optional<Patched> goMod(String mod, String pkg, String to) {
        Matcher m = Pattern.compile("(?m)^(\\s*(?:require\\s+)?" + Pattern.quote(pkg) + "\\s+)(v[^\\s/]+)").matcher(mod);
        if (!m.find()) {
            return Optional.empty();
        }
        String target = to.startsWith("v") ? to : "v" + to;
        return Optional.of(new Patched(splice(mod, m.start(2), m.end(2), target), m.group(2), target));
    }

    // ── Gradle ──────────────────────────────────────────────────────────────

    private static Optional<Patched> gradle(String build, String pkg, String to) {
        if (!pkg.contains(":")) {
            return Optional.empty();
        }
        Matcher m = Pattern.compile("([\"'])" + Pattern.quote(pkg) + ":([^\"':$]+)\\1").matcher(build);
        if (!m.find()) {
            return Optional.empty();
        }
        return Optional.of(new Patched(splice(build, m.start(2), m.end(2), to), m.group(2), to));
    }

    // ── pip ─────────────────────────────────────────────────────────────────

    private static Optional<Patched> pip(String req, String pkg, String to) {
        // PEP 503: names compare case-insensitively with -, _ and . equivalent
        String name = pkg.toLowerCase(Locale.ROOT).replaceAll("[-_.]+", "[-_.]+");
        Matcher m = Pattern.compile("(?im)^(\\s*" + name + "(?:\\[[^\\]]*\\])?\\s*)(==|>=|~=|<=)\\s*([^\\s;#,]+)").matcher(req);
        if (!m.find()) {
            return Optional.empty();
        }
        String op = m.group(2).equals("<=") ? "==" : m.group(2);
        String replaced = req.substring(0, m.start(2)) + op + to + req.substring(m.end(3));
        return Optional.of(new Patched(replaced, m.group(3), to));
    }

    // ── transitive dependencies: pin instead of bump ────────────────────────

    /**
     * Forces a transitive dependency to {@code toVersion} when it is not declared directly:
     * npm {@code overrides}, Maven {@code <dependencyManagement>}, a pip pin line or a Go
     * {@code require}. Only call this after {@link #bump} found nothing to rewrite.
     */
    public static Optional<Patched> pin(String manifestPath, String content, String packageName, String installed,
                                        String toVersion) {
        if (content == null || packageName == null || toVersion == null) {
            return Optional.empty();
        }
        String name = manifestPath.substring(manifestPath.replace('\\', '/').lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
        String nl = content.contains("\r\n") ? "\r\n" : "\n";
        String from = installed == null ? "transitive" : installed;
        if (name.equals("package.json")) {
            return npmOverride(content, packageName, toVersion, nl).map(c -> new Patched(c, from, toVersion));
        }
        if (name.equals("pom.xml") && packageName.contains(":")) {
            return mavenManaged(content, packageName, toVersion, nl).map(c -> new Patched(c, from, toVersion));
        }
        if (name.startsWith("requirements")) {
            String sep = content.isEmpty() || content.endsWith("\n") ? "" : nl;
            return Optional.of(new Patched(content + sep + "# pinned by Sfera Security (transitive fix)" + nl
                    + packageName + ">=" + toVersion + nl, from, toVersion));
        }
        if (name.equals("go.mod")) {
            String target = toVersion.startsWith("v") ? toVersion : "v" + toVersion;
            String sep = content.endsWith("\n") ? "" : nl;
            return Optional.of(new Patched(content + sep + nl + "require " + packageName + " " + target + " // indirect, pinned by Sfera Security" + nl,
                    from, target));
        }
        return Optional.empty();
    }

    private static Optional<String> npmOverride(String json, String pkg, String to, String nl) {
        String entry = "\"" + pkg + "\": \"" + to + "\"";
        Matcher existing = Pattern.compile("\"overrides\"\\s*:\\s*\\{").matcher(json);
        if (existing.find()) {
            int brace = existing.end();
            boolean empty = json.substring(brace).trim().startsWith("}");
            String indent = indentOf(json, existing.start()) + "  ";
            return Optional.of(json.substring(0, brace) + nl + indent + entry + (empty ? "" : ",") + json.substring(brace));
        }
        int end = json.lastIndexOf('}');
        if (end < 0) {
            return Optional.empty();
        }
        int prev = end - 1;
        while (prev >= 0 && Character.isWhitespace(json.charAt(prev))) {
            prev--;
        }
        if (prev < 0) {
            return Optional.empty();
        }
        String block = "  \"overrides\": {" + nl + "    " + entry + nl + "  }";
        boolean emptyObject = json.charAt(prev) == '{';
        return Optional.of(json.substring(0, prev + 1) + (emptyObject ? "" : ",") + nl + block + nl + json.substring(end));
    }

    private static Optional<String> mavenManaged(String pom, String pkg, String to, String nl) {
        String group = pkg.substring(0, pkg.indexOf(':'));
        String artifact = pkg.substring(pkg.indexOf(':') + 1);
        String dep = "<dependency>" + nl
                + "        <!-- pinned by Sfera Security (transitive fix) -->" + nl
                + "        <groupId>" + group + "</groupId>" + nl
                + "        <artifactId>" + artifact + "</artifactId>" + nl
                + "        <version>" + to + "</version>" + nl
                + "      </dependency>";
        Matcher dm = Pattern.compile("<dependencyManagement>\\s*<dependencies>").matcher(pom);
        if (dm.find()) {
            return Optional.of(pom.substring(0, dm.end()) + nl + "      " + dep + pom.substring(dm.end()));
        }
        int end = pom.lastIndexOf("</project>");
        if (end < 0) {
            return Optional.empty();
        }
        // Maven's model reader accepts top-level elements in any order
        String block = "  <dependencyManagement>" + nl + "    <dependencies>" + nl + "      " + dep + nl
                + "    </dependencies>" + nl + "  </dependencyManagement>" + nl;
        return Optional.of(pom.substring(0, end) + block + pom.substring(end));
    }

    private static String indentOf(String s, int pos) {
        int lineStart = s.lastIndexOf('\n', pos - 1) + 1;
        int i = lineStart;
        while (i < s.length() && (s.charAt(i) == ' ' || s.charAt(i) == '\t')) {
            i++;
        }
        return s.substring(lineStart, i);
    }

    private static String splice(String s, int start, int end, String value) {
        return s.substring(0, start) + value + s.substring(end);
    }

    // ── version selection ───────────────────────────────────────────────────

    /**
     * Scanners report fixes as a list ("2.15.0, 2.12.2"). Picks the smallest fixed version that is
     * newer than the installed one, preferring the installed major line to avoid breaking upgrades.
     */
    public static Optional<String> chooseTarget(String installed, String fixedVersions) {
        if (fixedVersions == null || fixedVersions.isBlank()) {
            return Optional.empty();
        }
        List<String> candidates = new ArrayList<>();
        for (String v : fixedVersions.split("[,\\s|]+")) {
            String t = v.trim();
            if (!t.isEmpty()) {
                candidates.add(t);
            }
        }
        List<String> newer = candidates.stream()
                .filter(c -> installed == null || compare(c, installed) > 0)
                .sorted(ManifestPatcher::compare).toList();
        if (newer.isEmpty()) {
            return candidates.isEmpty() ? Optional.empty() : Optional.of(candidates.getFirst());
        }
        String major = installed == null ? null : major(installed);
        return newer.stream().filter(c -> major != null && major.equals(major(c))).findFirst()
                .or(() -> Optional.of(newer.getFirst()));
    }

    /** Major line of a version; for 0.x the minor is the breaking line (0.34 vs 0.35). */
    public static String majorOf(String v) {
        if (v == null) {
            return "";
        }
        String[] parts = v.replaceFirst("^v", "").split("[.\\-+]");
        return parts.length > 1 && parts[0].equals("0") ? "0." + parts[1] : parts[0];
    }

    private static String major(String v) {
        String[] parts = v.replaceFirst("^v", "").split("[.\\-+]");
        return parts.length == 0 ? null : parts[0];
    }

    /** Numeric-aware version comparison ("1.10.0" &gt; "1.9.3"); qualifiers sort before the release. */
    public static int compare(String a, String b) {
        String[] x = a.replaceFirst("^v", "").split("[.\\-+]");
        String[] y = b.replaceFirst("^v", "").split("[.\\-+]");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            String p = i < x.length ? x[i] : "0";
            String q = i < y.length ? y[i] : "0";
            boolean pn = p.matches("\\d+");
            boolean qn = q.matches("\\d+");
            int c;
            if (pn && qn) {
                c = new java.math.BigInteger(p).compareTo(new java.math.BigInteger(q));
            } else if (pn) {
                c = 1;
            } else if (qn) {
                c = -1;
            } else {
                c = p.compareToIgnoreCase(q);
            }
            if (c != 0) {
                return c;
            }
        }
        return 0;
    }
}
