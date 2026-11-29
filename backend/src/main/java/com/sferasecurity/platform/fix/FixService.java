package com.sferasecurity.platform.fix;

import com.sferasecurity.platform.config.SferaProperties;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.SourceType;
import com.sferasecurity.platform.scan.ScanService;
import com.sferasecurity.platform.scan.SourceFetcher;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/**
 * Builds a fix plan for a finding and carries it out.
 *
 * <ul>
 *   <li><b>Dependency findings</b> (SCA with a fixed version): reads the manifest from the
 *       component's source, rewrites the version and returns a unified diff. On GitHub, with a
 *       token configured, the same change can be opened as a pull request.</li>
 *   <li><b>Everything else</b> (SAST, secrets, IaC, container): step-by-step guidance from
 *       {@link FixAdvisor}.</li>
 * </ul>
 * The finding itself is only ever closed by a re-scan, never by this service: a fix that has
 * not been merged and verified must not make the risk disappear from the dashboard.
 */
@Service
public class FixService {

    private static final Logger log = LoggerFactory.getLogger(FixService.class);
    private static final long MAX_MANIFEST_BYTES = 2L * 1024 * 1024;

    private final ScanService scans;
    private final SferaProperties.Scans scanConfig;
    private final GitHubClient github;

    public FixService(ScanService scans, SferaProperties props) {
        this.scans = scans;
        this.scanConfig = props.scans();
        this.github = new GitHubClient(props.fix() == null ? null : props.fix().githubToken());
    }

    /** A manifest rewrite ready to be shown, downloaded or committed. */
    record Rewrite(String manifestPath, String before, ManifestPatcher.Patched patched, GitHubClient.RemoteFile remote) {
    }

    public FixPlan plan(Finding f, Component c) {
        Optional<Rewrite> rewrite = Optional.empty();
        String problem = null;
        if (isDependencyFix(f)) {
            try {
                rewrite = rewrite(f, c);
            } catch (IOException | RuntimeException e) {
                log.info("Could not read manifest for finding {}: {}", f.getId(), e.getMessage());
                problem = "Could not read the manifest from the source: " + e.getMessage();
            }
        }
        if (rewrite.isPresent()) {
            Rewrite r = rewrite.get();
            String patch = UnifiedDiff.of(r.manifestPath(), r.before(), r.patched().content());
            boolean onGitHub = c.getSourceType() == SourceType.GITHUB && GitHubClient.parse(c.getRepositoryUrl()).isPresent();
            String hint = !onGitHub ? "Pull requests are available for components cloned from github.com; download the patch instead."
                    : !github.canWrite() ? "Set SFERA_GITHUB_TOKEN on the backend to let Sfera open the pull request."
                    : null;
            List<String> steps = List.of(
                    "Bump " + f.getPackageName() + " from " + r.patched().fromVersion() + " to " + r.patched().toVersion()
                            + " in " + r.manifestPath() + ".",
                    "Regenerate the lockfile (mvn verify / npm install / pip install -r / go mod tidy) and run the tests.",
                    "Merge, then re-scan the component: Sfera resolves the finding automatically.");
            return new FixPlan(f.getId(), FixPlan.Strategy.DEPENDENCY_UPGRADE, true,
                    "Upgrade " + f.getPackageName() + " to " + r.patched().toVersion() + " (fixes " + f.getRuleId() + ").",
                    steps, r.manifestPath(), r.patched().fromVersion(), r.patched().toVersion(), patch,
                    onGitHub && github.canWrite(), hint);
        }
        FixAdvisor.Advice advice = FixAdvisor.advise(f);
        List<String> steps = problem == null ? advice.steps()
                : Stream.concat(Stream.of(problem), advice.steps().stream()).toList();
        return new FixPlan(f.getId(), advice.strategy(), false, advice.summary(), steps, f.getFilePath(),
                f.getInstalledVersion(), f.getFixedVersion(), null, false, null);
    }

    /** Opens a pull request with the dependency bump. Returns the PR URL and branch. */
    public FixPlan.ApplyResult openPullRequest(Finding f, Component c) {
        if (!isDependencyFix(f)) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "This finding has no automatic fix");
        }
        GitHubClient.Repo repo = GitHubClient.parse(c.getRepositoryUrl()).filter(x -> c.getSourceType() == SourceType.GITHUB)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT,
                        "Pull requests are supported for github.com repositories only"));
        if (!github.canWrite()) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "SFERA_GITHUB_TOKEN is not configured");
        }
        try {
            Rewrite r = rewrite(f, c).orElseThrow(() -> new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT,
                    f.getPackageName() + " is not declared directly in the manifest; follow the manual steps"));
            String branch = "sfera/fix-" + slug(f.getPackageName()) + "-" + slug(r.patched().toVersion()) + "-"
                    + f.getId().toString().substring(0, 8);
            String title = "fix(deps): bump " + f.getPackageName() + " to " + r.patched().toVersion() + " (" + f.getRuleId() + ")";
            String body = "Opened by **Sfera Security** to remediate `" + f.getRuleId() + "` (" + f.getSeverity() + ").\n\n"
                    + "- Package: `" + f.getPackageName() + "`\n"
                    + "- Version: `" + r.patched().fromVersion() + "` → `" + r.patched().toVersion() + "`\n"
                    + "- File: `" + r.manifestPath() + "`\n"
                    + (f.getReferenceUrl() == null ? "" : "- Advisory: " + f.getReferenceUrl() + "\n")
                    + "\nRegenerate the lockfile and run the tests before merging. "
                    + "The finding resolves automatically on the next Sfera scan after merge.";
            String url = github.openPullRequest(repo, r.remote().ref(), branch, r.manifestPath(), r.patched().content(),
                    r.remote().sha(), title, body);
            return new FixPlan.ApplyResult(FixPlan.Mode.PULL_REQUEST, url, branch);
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, e.getMessage());
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, e.getMessage());
        }
    }

    static boolean isDependencyFix(Finding f) {
        return f.getStatus() == FindingStatus.OPEN && f.getCategory() == Category.SCA
                && f.getPackageName() != null && f.getFixedVersion() != null && f.getFilePath() != null;
    }

    private Optional<Rewrite> rewrite(Finding f, Component c) throws IOException {
        Optional<String> manifest = ManifestPatcher.manifestFor(f.getFilePath()).map(FixService::safeRelative);
        Optional<String> target = ManifestPatcher.chooseTarget(f.getInstalledVersion(), f.getFixedVersion());
        if (manifest.isEmpty() || target.isEmpty()) {
            return Optional.empty();
        }
        String path = manifest.get();
        GitHubClient.RemoteFile remote = null;
        String content;
        Optional<GitHubClient.Repo> repo = GitHubClient.parse(c.getRepositoryUrl());
        if (c.getSourceType() == SourceType.GITHUB && repo.isPresent()) {
            remote = github.readFile(repo.get(), path, c.getBranch());
            content = remote.content();
        } else if (c.getSourceType() == SourceType.GITHUB) {
            content = readFromClone(c, path);
        } else {
            content = readFromArchive(c, path);
        }
        String before = content;
        GitHubClient.RemoteFile file = remote;
        return ManifestPatcher.bump(path, content, f.getPackageName(), target.get())
                .filter(p -> !p.content().equals(before))
                .map(p -> new Rewrite(path, before, p, file));
    }

    /** GitLab / Bitbucket: shallow-clone with the same hardened fetcher the scans use. */
    private String readFromClone(Component c, String path) throws IOException {
        Path dir = Path.of(scanConfig.workDir(), "fix", UUID.randomUUID().toString());
        try {
            Files.createDirectories(dir);
            Path src = dir.resolve("src");
            SourceFetcher.cloneRepo(c.getRepositoryUrl(), c.getBranch(), src, Duration.ofMinutes(2));
            Path file = src.resolve(path).normalize();
            if (!file.startsWith(src) || !Files.isRegularFile(file) || Files.size(file) > MAX_MANIFEST_BYTES) {
                throw new IOException(path + " not found in the repository");
            }
            return Files.readString(file, StandardCharsets.UTF_8);
        } finally {
            deleteQuietly(dir);
        }
    }

    private String readFromArchive(Component c, String path) throws IOException {
        Path archive = scans.archivePath(c.getTenantId(), c.getId());
        if (!Files.exists(archive)) {
            throw new IOException("the uploaded source archive is no longer available");
        }
        try (ZipFile zip = new ZipFile(archive.toFile())) {
            ZipEntry entry = zip.getEntry(path);
            if (entry == null) {
                entry = zip.getEntry("./" + path);
            }
            if (entry == null || entry.isDirectory()) {
                throw new IOException(path + " not found in the uploaded archive");
            }
            if (entry.getSize() > MAX_MANIFEST_BYTES) {
                throw new IOException(path + " is too large");
            }
            try (InputStream in = zip.getInputStream(entry)) {
                return new String(in.readNBytes((int) MAX_MANIFEST_BYTES), StandardCharsets.UTF_8);
            }
        }
    }

    /** Scanner paths are relative to the source root; refuse anything that could escape it. */
    static String safeRelative(String path) {
        String p = path.replace('\\', '/');
        while (p.startsWith("./")) {
            p = p.substring(2);
        }
        if (p.isBlank() || p.startsWith("/") || p.matches("^[A-Za-z]:.*") || List.of(p.split("/")).contains("..")) {
            throw new IllegalArgumentException("Unsafe manifest path: " + path);
        }
        return p;
    }

    private static String slug(String s) {
        String out = s.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9.]+", "-").replaceAll("(^-|-$)", "");
        return out.length() > 40 ? out.substring(0, 40) : out;
    }

    private static void deleteQuietly(Path dir) {
        if (!Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    p.toFile().setWritable(true);
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // best effort cleanup
                }
            });
        } catch (IOException e) {
            log.warn("Could not clean fix directory {}", dir);
        }
    }
}
