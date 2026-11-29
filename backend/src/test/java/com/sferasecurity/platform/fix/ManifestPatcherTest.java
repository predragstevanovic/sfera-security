package com.sferasecurity.platform.fix;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class ManifestPatcherTest {

    @Test
    void bumpsMavenDependencyVersionInPlace() {
        String pom = """
                <project>
                  <dependencies>
                    <dependency>
                      <groupId>com.fasterxml.jackson.core</groupId>
                      <artifactId>jackson-databind</artifactId>
                      <version>2.9.0</version>
                    </dependency>
                    <dependency>
                      <groupId>org.apache.logging.log4j</groupId>
                      <artifactId>log4j-core</artifactId>
                      <version>2.14.1</version>
                    </dependency>
                  </dependencies>
                </project>
                """;
        var p = ManifestPatcher.bump("pom.xml", pom, "org.apache.logging.log4j:log4j-core", "2.17.1").orElseThrow();
        assertThat(p.fromVersion()).isEqualTo("2.14.1");
        assertThat(p.content()).contains("<version>2.17.1</version>").contains("<version>2.9.0</version>");
        String diff = UnifiedDiff.of("pom.xml", pom, p.content());
        assertThat(diff).contains("-      <version>2.14.1</version>").contains("+      <version>2.17.1</version>")
                .startsWith("diff --git a/pom.xml b/pom.xml");
    }

    @Test
    void bumpsMavenPropertyWhenVersionIsAPlaceholder() {
        String pom = "<properties><log4j.version>2.14.1</log4j.version></properties>"
                + "<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>"
                + "<version>${log4j.version}</version></dependency>";
        var p = ManifestPatcher.bump("pom.xml", pom, "org.apache.logging.log4j:log4j-core", "2.17.1").orElseThrow();
        assertThat(p.content()).contains("<log4j.version>2.17.1</log4j.version>").contains("${log4j.version}");
    }

    @Test
    void transitiveMavenDependencyIsNotRewritten() {
        assertThat(ManifestPatcher.bump("pom.xml", "<project></project>", "a:b", "1.0")).isEmpty();
    }

    @Test
    void keepsNpmRangePrefix() {
        String json = "{\n  \"dependencies\": {\n    \"lodash\": \"^4.17.15\",\n    \"express\": \"4.17.1\"\n  }\n}\n";
        var p = ManifestPatcher.bump("web/package.json", json, "lodash", "4.17.21").orElseThrow();
        assertThat(p.content()).contains("\"lodash\": \"^4.17.21\"").contains("\"express\": \"4.17.1\"");
    }

    @Test
    void bumpsPipAndGoAndGradle() {
        assertThat(ManifestPatcher.bump("requirements.txt", "Django==3.2.1\nrequests>=2.0\n", "django", "3.2.25")
                .orElseThrow().content()).isEqualTo("Django==3.2.25\nrequests>=2.0\n");
        assertThat(ManifestPatcher.bump("go.mod", "module x\n\nrequire (\n\tgolang.org/x/net v0.7.0\n)\n",
                "golang.org/x/net", "0.17.0").orElseThrow().content()).contains("golang.org/x/net v0.17.0");
        assertThat(ManifestPatcher.bump("build.gradle", "implementation 'org.yaml:snakeyaml:1.33'\n",
                "org.yaml:snakeyaml", "2.0").orElseThrow().content()).contains("'org.yaml:snakeyaml:2.0'");
    }

    @Test
    void lockfilesMapToTheirManifest() {
        assertThat(ManifestPatcher.manifestFor("frontend/package-lock.json")).contains("frontend/package.json");
        assertThat(ManifestPatcher.manifestFor("go.sum")).contains("go.mod");
        assertThat(ManifestPatcher.manifestFor("image:nginx:1.19")).isEmpty();
        assertThat(ManifestPatcher.manifestFor("app/lib/foo.jar")).isEmpty();
    }

    @Test
    void choosesSmallestFixOnTheSameMajorLine() {
        assertThat(ManifestPatcher.chooseTarget("2.14.1", "3.0.0, 2.17.1, 2.15.0")).contains("2.15.0");
        assertThat(ManifestPatcher.chooseTarget("1.2.0", "2.0.0")).contains("2.0.0");
        assertThat(ManifestPatcher.chooseTarget("1.9.0", "1.10.0")).contains("1.10.0");
    }

    @Test
    void pinsTransitiveNpmDependencyWithOverrides() {
        String json = "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"express\": \"4.17.1\"\n  }\n}\n";
        var p = ManifestPatcher.pin("package.json", json, "qs", "6.7.0", "6.7.3").orElseThrow();
        assertThat(p.content()).contains("  },\n  \"overrides\": {\n    \"qs\": \"6.7.3\"\n  }\n}");
        String diff = UnifiedDiff.of("package.json", json, p.content());
        assertThat(diff).contains("+  },\n+  \"overrides\": {\n+    \"qs\": \"6.7.3\"\n");
        String withOverrides = "{\n  \"overrides\": {\n    \"a\": \"1\"\n  }\n}\n";
        assertThat(ManifestPatcher.pin("package.json", withOverrides, "qs", null, "6.7.3").orElseThrow().content())
                .contains("\"overrides\": {\n    \"qs\": \"6.7.3\",\n    \"a\": \"1\"");
    }

    @Test
    void pinsTransitiveMavenDependencyInDependencyManagement() {
        String pom = "<project>\n  <dependencies/>\n</project>\n";
        var p = ManifestPatcher.pin("pom.xml", pom, "org.yaml:snakeyaml", "1.33", "2.0").orElseThrow();
        assertThat(p.content()).contains("<dependencyManagement>").contains("<artifactId>snakeyaml</artifactId>")
                .contains("<version>2.0</version>").endsWith("</dependencyManagement>\n</project>\n");
        String managed = "<project><dependencyManagement>\n    <dependencies>\n    </dependencies></dependencyManagement></project>";
        assertThat(ManifestPatcher.pin("pom.xml", managed, "a:b", "1", "2").orElseThrow().content())
                .containsOnlyOnce("<dependencyManagement>").contains("<artifactId>b</artifactId>");
    }

    @Test
    void rejectsPathsEscapingTheSourceRoot() {
        assertThat(FixService.safeRelative("./a/pom.xml")).isEqualTo("a/pom.xml");
        assertThatThrownBy(() -> FixService.safeRelative("../etc/passwd")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> FixService.safeRelative("/etc/passwd")).isInstanceOf(IllegalArgumentException.class);
    }
}
