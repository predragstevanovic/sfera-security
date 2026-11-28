package com.sferasecurity.platform.scan;

import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Normalizes the JSON output of every bundled open-source scanner into {@link RawFinding}s:
 * Trivy (SCA, container, IaC), Grype (SCA, container), Semgrep (SAST incl. Sfera SQL rules),
 * Gitleaks and TruffleHog (secrets).
 */
public final class ScannerParsers {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private ScannerParsers() {
    }

    /** Parses one report. {@code imageRef} is set when the report came from a base-image scan. */
    public static List<RawFinding> parse(ScannerType type, Path report, Path sourceRoot, String imageRef)
            throws IOException {
        if (!Files.exists(report) || Files.size(report) == 0) {
            return List.of();
        }
        String content = Files.readString(report);
        if (type == ScannerType.TRUFFLEHOG) {
            return trufflehog(content, sourceRoot);
        }
        JsonNode root = JSON.readTree(content);
        return switch (type) {
            case TRIVY -> trivy(root, sourceRoot, imageRef);
            case GRYPE -> grype(root, sourceRoot, imageRef);
            case SEMGREP -> semgrep(root, sourceRoot);
            case GITLEAKS -> gitleaks(root, sourceRoot);
            case TRUFFLEHOG -> List.of();
        };
    }

    static List<RawFinding> trivy(JsonNode root, Path sourceRoot, String imageRef) {
        List<RawFinding> out = new ArrayList<>();
        for (JsonNode result : root.path("Results")) {
            String target = imageRef != null ? "image:" + imageRef : relative(text(result, "Target"), sourceRoot);
            boolean osLayer = "os-pkgs".equals(text(result, "Class"));
            Category vulnCategory = imageRef != null || osLayer ? Category.CONTAINER : Category.SCA;
            for (JsonNode v : result.path("Vulnerabilities")) {
                out.add(new RawFinding(ScannerType.TRIVY, vulnCategory,
                        text(v, "VulnerabilityID"),
                        firstNonBlank(text(v, "Title"), text(v, "VulnerabilityID") + " in " + text(v, "PkgName")),
                        text(v, "Description"),
                        Severity.normalize(text(v, "Severity")),
                        target, null,
                        text(v, "PkgName"),
                        text(v, "InstalledVersion"),
                        text(v, "FixedVersion"),
                        text(v, "PrimaryURL")));
            }
            for (JsonNode m : result.path("Misconfigurations")) {
                if ("PASS".equalsIgnoreCase(text(m, "Status"))) {
                    continue;
                }
                // Trivy sets Type on the result ("dockerfile") and on the check ("Dockerfile Security Check").
                String type = text(result, "Type") + " " + text(m, "Type");
                boolean dockerfile = type.toLowerCase(Locale.ROOT).contains("docker");
                out.add(new RawFinding(ScannerType.TRIVY, dockerfile ? Category.CONTAINER : Category.IAC,
                        firstNonBlank(text(m, "AVDID"), text(m, "ID")),
                        text(m, "Title"),
                        joinNonBlank(text(m, "Description"), text(m, "Resolution")),
                        Severity.normalize(text(m, "Severity")),
                        target,
                        integer(m.path("CauseMetadata"), "StartLine"),
                        null, null, null,
                        text(m, "PrimaryURL")));
            }
        }
        return out;
    }

    static List<RawFinding> grype(JsonNode root, Path sourceRoot, String imageRef) {
        List<RawFinding> out = new ArrayList<>();
        for (JsonNode match : root.path("matches")) {
            JsonNode v = match.path("vulnerability");
            JsonNode a = match.path("artifact");
            String location = null;
            for (JsonNode l : a.path("locations")) {
                location = text(l, "path");
                break;
            }
            String fixed = null;
            for (JsonNode f : v.path("fix").path("versions")) {
                fixed = fixed == null ? f.asString() : fixed + ", " + f.asString();
            }
            String url = text(v, "dataSource");
            for (JsonNode u : v.path("urls")) {
                url = url == null ? u.asString() : url;
            }
            String pkgType = text(a, "type");
            boolean osPackage = pkgType != null && List.of("apk", "deb", "rpm").contains(pkgType);
            String file = imageRef != null ? "image:" + imageRef : relative(location, sourceRoot);
            out.add(new RawFinding(ScannerType.GRYPE,
                    imageRef != null || osPackage ? Category.CONTAINER : Category.SCA,
                    text(v, "id"),
                    text(v, "id") + " in " + text(a, "name") + " " + nz(text(a, "version")),
                    text(v, "description"),
                    Severity.normalize(text(v, "severity")),
                    file, null,
                    text(a, "name"),
                    text(a, "version"),
                    fixed,
                    url));
        }
        return out;
    }

    static List<RawFinding> semgrep(JsonNode root, Path sourceRoot) {
        List<RawFinding> out = new ArrayList<>();
        for (JsonNode r : root.path("results")) {
            JsonNode extra = r.path("extra");
            JsonNode meta = extra.path("metadata");
            String checkId = text(r, "check_id");
            Severity severity = Severity.normalize(text(extra, "severity"));
            if (severity == Severity.HIGH && "HIGH".equalsIgnoreCase(text(meta, "impact"))
                    && "HIGH".equalsIgnoreCase(text(meta, "likelihood"))) {
                severity = Severity.CRITICAL;
            }
            String override = text(meta, "sfera-severity");
            if (override != null) {
                severity = Severity.normalize(override);
            }
            String reference = null;
            for (JsonNode ref : meta.path("references")) {
                reference = ref.asString();
                break;
            }
            out.add(new RawFinding(ScannerType.SEMGREP, Category.SAST,
                    checkId,
                    humanize(checkId),
                    text(extra, "message"),
                    severity,
                    relative(text(r, "path"), sourceRoot),
                    integer(r.path("start"), "line"),
                    null, null, null,
                    reference));
        }
        return out;
    }

    static List<RawFinding> gitleaks(JsonNode root, Path sourceRoot) {
        List<RawFinding> out = new ArrayList<>();
        for (JsonNode g : root) {
            String rule = text(g, "RuleID");
            out.add(new RawFinding(ScannerType.GITLEAKS, Category.SECRET,
                    rule,
                    "Hardcoded secret: " + firstNonBlank(text(g, "Description"), rule),
                    "A credential matching rule '" + rule + "' was committed to source code. "
                            + "Rotate the secret immediately, purge it from history and load it from a secrets manager.",
                    secretSeverity(rule),
                    relative(text(g, "File"), sourceRoot),
                    integer(g, "StartLine"),
                    null, null, null,
                    "https://github.com/gitleaks/gitleaks"));
        }
        return out;
    }

    /** TruffleHog writes one JSON object per line (NDJSON). Verified secrets are live credentials. */
    static List<RawFinding> trufflehog(String ndjson, Path sourceRoot) {
        List<RawFinding> out = new ArrayList<>();
        for (String line : ndjson.split("\\R")) {
            if (line.isBlank() || !line.trim().startsWith("{")) {
                continue;
            }
            JsonNode t = JSON.readTree(line);
            String detector = text(t, "DetectorName");
            if (detector == null) {
                continue;
            }
            boolean verified = t.path("Verified").asBoolean(false);
            JsonNode fs = t.path("SourceMetadata").path("Data").path("Filesystem");
            out.add(new RawFinding(ScannerType.TRUFFLEHOG, Category.SECRET,
                    "trufflehog-" + detector.toLowerCase(Locale.ROOT),
                    (verified ? "Verified live secret: " : "Possible secret: ") + detector,
                    verified
                            ? "TruffleHog confirmed this " + detector + " credential is ACTIVE. Revoke it now."
                            : "TruffleHog matched a " + detector + " credential pattern. Verify and rotate if real.",
                    verified ? Severity.CRITICAL : Severity.HIGH,
                    relative(text(fs, "file"), sourceRoot),
                    integer(fs, "line"),
                    null, null, null,
                    "https://github.com/trufflesecurity/trufflehog"));
        }
        return out;
    }

    static Severity secretSeverity(String rule) {
        String r = rule == null ? "" : rule.toLowerCase(Locale.ROOT);
        if (r.contains("private-key") || r.contains("aws") || r.contains("gcp") || r.contains("azure")
                || r.contains("stripe") || r.contains("github-pat") || r.contains("slack")) {
            return Severity.CRITICAL;
        }
        return r.contains("generic") ? Severity.MEDIUM : Severity.HIGH;
    }

    static String relative(String path, Path sourceRoot) {
        if (path == null || sourceRoot == null) {
            return path;
        }
        String p = path.replace('\\', '/');
        String root = sourceRoot.toString().replace('\\', '/');
        if (p.startsWith(root)) {
            p = p.substring(root.length());
        }
        while (p.startsWith("/")) {
            p = p.substring(1);
        }
        return p;
    }

    static String humanize(String checkId) {
        if (checkId == null) {
            return null;
        }
        String last = checkId.contains(".") ? checkId.substring(checkId.lastIndexOf('.') + 1) : checkId;
        String words = last.replace('-', ' ').replace('_', ' ').trim();
        return words.isEmpty() ? checkId : Character.toUpperCase(words.charAt(0)) + words.substring(1);
    }

    private static String text(JsonNode node, String field) {
        JsonNode n = node.path(field);
        if (n.isMissingNode() || n.isNull()) {
            return null;
        }
        String s = n.asString();
        return s == null || s.isBlank() ? null : s;
    }

    private static Integer integer(JsonNode node, String field) {
        JsonNode n = node.path(field);
        return n.isNumber() ? n.asInt() : null;
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    private static String firstNonBlank(String a, String b) {
        return a != null && !a.isBlank() ? a : b;
    }

    private static String joinNonBlank(String a, String b) {
        if (a == null) {
            return b;
        }
        return b == null ? a : a + "\n\nRemediation: " + b;
    }
}
