package com.sferasecurity.platform.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ScannerParsersTest {

    @TempDir
    Path dir;

    private List<RawFinding> parse(ScannerType type, String json, String image) throws IOException {
        Path report = dir.resolve(type + ".json");
        Files.writeString(report, json);
        return ScannerParsers.parse(type, report, Path.of("/tmp/scans/t/s/src"), image);
    }

    @Test
    void trivyVulnerabilitiesAndDockerfileMisconfigs() throws IOException {
        String json = """
                {"Results":[
                  {"Target":"/tmp/scans/t/s/src/pom.xml","Class":"lang-pkgs","Vulnerabilities":[
                    {"VulnerabilityID":"CVE-2021-44228","PkgName":"log4j-core","InstalledVersion":"2.14.1",
                     "FixedVersion":"2.15.0","Severity":"CRITICAL","Title":"Log4Shell","PrimaryURL":"https://avd"}]},
                  {"Target":"Dockerfile","Class":"config","Type":"dockerfile","Misconfigurations":[
                    {"AVDID":"AVD-DS-0002","Title":"Root user","Severity":"HIGH","Status":"FAIL","CauseMetadata":{"StartLine":3}},
                    {"AVDID":"AVD-DS-0005","Title":"ok","Severity":"LOW","Status":"PASS"}]}]}
                """;
        List<RawFinding> out = parse(ScannerType.TRIVY, json, null);
        assertThat(out).hasSize(2);
        assertThat(out.get(0).filePath()).isEqualTo("pom.xml");
        assertThat(out.get(0).category()).isEqualTo(Category.SCA);
        assertThat(out.get(0).severity()).isEqualTo(Severity.CRITICAL);
        assertThat(out.get(1).category()).isEqualTo(Category.CONTAINER);
        assertThat(out.get(1).line()).isEqualTo(3);
    }

    @Test
    void trivyBaseImageFindingsAreContainerCategory() throws IOException {
        String json = """
                {"Results":[{"Target":"node:18 (alpine 3.18)","Class":"os-pkgs","Vulnerabilities":[
                  {"VulnerabilityID":"CVE-2023-5363","PkgName":"libcrypto3","InstalledVersion":"3.1.2-r0","Severity":"HIGH"}]}]}
                """;
        RawFinding f = parse(ScannerType.TRIVY, json, "node:18-alpine").getFirst();
        assertThat(f.category()).isEqualTo(Category.CONTAINER);
        assertThat(f.filePath()).isEqualTo("image:node:18-alpine");
    }

    @Test
    void grypeMatches() throws IOException {
        String json = """
                {"matches":[{"vulnerability":{"id":"CVE-2022-24999","severity":"High","description":"qs",
                  "fix":{"versions":["6.7.3"]},"urls":["https://nvd"]},
                  "artifact":{"name":"qs","version":"6.7.0","type":"npm","locations":[{"path":"/package-lock.json"}]}}]}
                """;
        RawFinding f = parse(ScannerType.GRYPE, json, null).getFirst();
        assertThat(f.scanner()).isEqualTo(ScannerType.GRYPE);
        assertThat(f.category()).isEqualTo(Category.SCA);
        assertThat(f.severity()).isEqualTo(Severity.HIGH);
        assertThat(f.fixedVersion()).isEqualTo("6.7.3");
        assertThat(f.filePath()).isEqualTo("package-lock.json");
    }

    @Test
    void semgrepWithSferaSeverityOverride() throws IOException {
        String json = """
                {"results":[{"check_id":"sfera.sql.grant-all-to-public","path":"/tmp/scans/t/s/src/db/V1.sql",
                  "start":{"line":12},"extra":{"message":"GRANT ALL","severity":"ERROR",
                  "metadata":{"sfera-severity":"CRITICAL","references":["https://pg"]}}}]}
                """;
        RawFinding f = parse(ScannerType.SEMGREP, json, null).getFirst();
        assertThat(f.category()).isEqualTo(Category.SAST);
        assertThat(f.severity()).isEqualTo(Severity.CRITICAL);
        assertThat(f.filePath()).isEqualTo("db/V1.sql");
        assertThat(f.line()).isEqualTo(12);
        assertThat(f.title()).isEqualTo("Grant all to public");
    }

    @Test
    void gitleaksAndTrufflehogSecrets() throws IOException {
        RawFinding g = parse(ScannerType.GITLEAKS, """
                [{"RuleID":"aws-access-token","Description":"AWS","File":"/tmp/scans/t/s/src/app.env","StartLine":4}]
                """, null).getFirst();
        assertThat(g.category()).isEqualTo(Category.SECRET);
        assertThat(g.severity()).isEqualTo(Severity.CRITICAL);

        List<RawFinding> t = parse(ScannerType.TRUFFLEHOG, """
                {"DetectorName":"Github","Verified":true,"SourceMetadata":{"Data":{"Filesystem":{"file":"/tmp/scans/t/s/src/a.sh","line":2}}}}
                {"level":"info","msg":"finished"}
                {"DetectorName":"Slack","Verified":false,"SourceMetadata":{"Data":{"Filesystem":{"file":"b.txt"}}}}
                """, null);
        assertThat(t).hasSize(2);
        assertThat(t.get(0).severity()).isEqualTo(Severity.CRITICAL);
        assertThat(t.get(0).filePath()).isEqualTo("a.sh");
        assertThat(t.get(1).severity()).isEqualTo(Severity.HIGH);
    }

    @Test
    void dockerfileBaseImages() {
        List<String> images = DockerfileImages.parse("""
                ARG BASE=alpine
                FROM maven:3.9-eclipse-temurin-21 AS build
                FROM $BASE
                FROM build AS test
                FROM --platform=linux/arm64 eclipse-temurin:21-jre
                FROM scratch
                """);
        assertThat(images).containsExactly("maven:3.9-eclipse-temurin-21", "eclipse-temurin:21-jre");
    }

    @Test
    void repositoryAllowList() {
        assertThat(SourceFetcher.ALLOWED_REPO.matcher("https://github.com/juice-shop/juice-shop").matches()).isTrue();
        assertThat(SourceFetcher.ALLOWED_REPO.matcher("https://github.com/a/b.git").matches()).isTrue();
        assertThat(SourceFetcher.ALLOWED_REPO.matcher("file:///etc/passwd").matches()).isFalse();
        assertThat(SourceFetcher.ALLOWED_REPO.matcher("https://169.254.169.254/a/b").matches()).isFalse();
        assertThat(SourceFetcher.ALLOWED_REPO.matcher("git@github.com:a/b.git").matches()).isFalse();
    }

    @Test
    void zipSlipIsRejected() throws IOException {
        Path zip = dir.resolve("evil.zip");
        try (OutputStream out = Files.newOutputStream(zip); ZipOutputStream z = new ZipOutputStream(out)) {
            z.putNextEntry(new ZipEntry("../../escape.txt"));
            z.write("x".getBytes());
            z.closeEntry();
        }
        assertThatThrownBy(() -> SourceFetcher.unzip(zip, dir.resolve("out")))
                .isInstanceOf(IOException.class).hasMessageContaining("escapes");
    }

    @Test
    void stackDetection() throws IOException {
        Path src = dir.resolve("src");
        Files.createDirectories(src.resolve("dags"));
        Files.writeString(src.resolve("pom.xml"), "<project/>");
        Files.writeString(src.resolve("dags/load.py"), "x=1");
        Files.writeString(src.resolve("schema.sql"), "create table a(id int);");
        assertThat(StackDetector.detect(src)).isEqualTo("Airflow, Java/Maven, SQL");
    }
}
