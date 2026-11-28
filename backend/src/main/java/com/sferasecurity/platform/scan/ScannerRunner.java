package com.sferasecurity.platform.scan;

import com.sferasecurity.platform.domain.Types.ScannerType;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.core.io.ClassPathResource;

/**
 * Builds and runs the CLI invocation of every free scanner bundled into the Sfera worker image.
 *
 * <pre>
 *  SCA        Trivy fs  + Grype dir          (pom.xml, package.json, requirements.txt, go.mod …)
 *  Container  Trivy misconfig on Dockerfiles + Trivy image on FROM base images
 *  SAST       Semgrep OSS (p/default) + Sfera SQL / data-engineering rules
 *  Secrets    Gitleaks + TruffleHog
 * </pre>
 */
public final class ScannerRunner {

    public record Outcome(ScannerType scanner, boolean ran, List<RawFinding> findings, String error) {
    }

    private static final Map<String, String> ENV = Map.of(
            "SEMGREP_SEND_METRICS", "off",
            "GRYPE_CHECK_FOR_APP_UPDATE", "false",
            "TRIVY_NO_PROGRESS", "true");

    private ScannerRunner() {
    }

    public static Outcome run(ScannerType type, Path source, Path workDir, Duration timeout) {
        String binary = type.name().toLowerCase();
        if (!ProcessRunner.available(binary)) {
            return new Outcome(type, false, List.of(), binary + " is not installed on this worker");
        }
        Path report = workDir.resolve(binary + "-report.json");
        try {
            List<String> cmd = switch (type) {
                case TRIVY -> List.of("trivy", "fs", "--quiet", "--scanners", "vuln,misconfig",
                        "--format", "json", "--output", report.toString(), source.toString());
                case GRYPE -> List.of("grype", "dir:" + source, "-o", "json", "--file", report.toString(), "-q");
                case SEMGREP -> List.of("semgrep", "scan", "--config", "p/default",
                        "--config", sferaRules(workDir).toString(), "--json", "--output", report.toString(),
                        "--metrics", "off", "--quiet", "--timeout", "30", "--max-target-bytes", "1000000",
                        source.toString());
                case GITLEAKS -> List.of("gitleaks", "dir", source.toString(), "--report-format", "json",
                        "--report-path", report.toString(), "--no-banner", "--redact", "--exit-code", "0");
                // TruffleHog prints NDJSON to stdout, so stdout is captured into the report file.
                case TRUFFLEHOG -> List.of("trufflehog", "filesystem", source.toString(), "--json",
                        "--no-update");
            };
            ProcessRunner.Result r = type == ScannerType.TRUFFLEHOG
                    ? ProcessRunner.runToFile(cmd, workDir, timeout, ENV, report)
                    : ProcessRunner.run(cmd, workDir, timeout, ENV);
            // semgrep exits 1 when it has findings; anything above signals a real failure.
            if (r.exitCode() > 1) {
                return new Outcome(type, false, List.of(), binary + " exited " + r.exitCode() + ": " + r.tail());
            }
            List<RawFinding> findings = new ArrayList<>(ScannerParsers.parse(type, report, source, null));
            if (type == ScannerType.TRIVY) {
                findings.addAll(scanBaseImages(source, workDir, timeout));
            }
            return new Outcome(type, true, findings, null);
        } catch (IOException | RuntimeException e) {
            return new Outcome(type, false, List.of(), binary + ": " + e.getMessage());
        }
    }

    /** Container &amp; base image scan: OS packages of every concrete image referenced in a Dockerfile FROM. */
    static List<RawFinding> scanBaseImages(Path source, Path workDir, Duration timeout) {
        List<RawFinding> out = new ArrayList<>();
        int i = 0;
        for (String image : DockerfileImages.find(source)) {
            Path report = workDir.resolve("trivy-image-" + (i++) + ".json");
            try {
                ProcessRunner.Result r = ProcessRunner.run(List.of("trivy", "image", "--quiet", "--scanners", "vuln",
                        "--format", "json", "--output", report.toString(), image), workDir, timeout, ENV);
                if (r.exitCode() == 0) {
                    out.addAll(ScannerParsers.parse(ScannerType.TRIVY, report, source, image));
                }
            } catch (IOException | RuntimeException ignored) {
                // an unreachable registry must not fail the whole scan
            }
        }
        return out;
    }

    private static Path sferaRules(Path workDir) throws IOException {
        Path rules = workDir.resolve("sfera-rules.yml");
        if (!Files.exists(rules)) {
            try (InputStream in = new ClassPathResource("semgrep/sfera-rules.yml").getInputStream()) {
                Files.copy(in, rules, StandardCopyOption.REPLACE_EXISTING);
            }
        }
        return rules;
    }
}
