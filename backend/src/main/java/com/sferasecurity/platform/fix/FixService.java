package com.sferasecurity.platform.fix;

import com.sferasecurity.platform.config.SferaProperties;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.SourceType;
import com.sferasecurity.platform.repo.FindingRepository;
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
import java.util.stream.Collectors;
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
    private final GitHubAccess access;
    private final FindingRepository findings;

    public FixService(ScanService scans, SferaProperties props, GitHubAccess access, FindingRepository findings) {
        this.scans = scans;
        this.scanConfig = props.scans();
        this.access = access;
        this.findings = findings;
    }

    /** A manifest rewrite ready to be shown, downloaded or committed. */
    record Rewrite(String manifestPath, String before, ManifestPatcher.Patched patched, boolean pinned) {
    }

    /** All open findings of one package in one manifest, and the single version that fixes every one. */
    record Group(List<Finding> findings, Optional<String> target, boolean mixedMajors) {
    }

    public FixPlan plan(Finding f, Component c) {
        GitHubClient github = access.client(c.getTenantId());
        Optional<Rewrite> rewrite = Optional.empty();
        Group group = null;
        String problem = null;
        if (isDependencyFix(f)) {
            try {
                group = group(f);
                rewrite = rewrite(f, c, group);
            } catch (LockfileStale e) {
                return new FixPlan(f.getId(), FixPlan.Strategy.DEPENDENCY_UPGRADE, false,
                        "The manifest is already fixed; regenerate the lockfile.",
                        List.of(e.getMessage(), "Re-scan the component after committing the lockfile."),
                        f.getFilePath(), f.getInstalledVersion(), group.target().orElse(null), null, false, null);
            } catch (IOException | RuntimeException e) {
                log.info("Could not read manifest for finding {}: {}", f.getId(), e.getMessage());
                problem = "Could not read the manifest from the source: " + e.getMessage();
            }
        }
        if (rewrite.isPresent()) {
            Rewrite r = rewrite.get();
            int covered = group.findings().size();
            String patch = UnifiedDiff.of(r.manifestPath(), r.before(), r.patched().content());
            Optional<GitHubClient.Repo> repo = githubRepo(c);
            String hint = repo.isEmpty() ? "Pull requests are available for components cloned from github.com; download the patch instead."
                    : !github.canWrite() ? (access.configured()
                            ? "Pull requests are limited to organizations of trusted admins; download the patch instead."
                            : "Set SFERA_GITHUB_TOKEN on the backend to let Sfera open the pull request.")
                    : pushHint(github, repo.get());
            String change = r.pinned()
                    ? "Pin the transitive dependency " + f.getPackageName() + " to " + r.patched().toVersion()
                    : "Bump " + f.getPackageName() + " from " + r.patched().fromVersion() + " to " + r.patched().toVersion();
            List<String> steps = List.of(change + " in " + r.manifestPath()
                            + (covered > 1 ? ": one change for all " + covered + " open findings of this package." : "."),
                    "Regenerate the lockfile (npm/bun install, mvn verify, pip install -r, go mod tidy) and run the tests.",
                    "Merge, then re-scan the component: Sfera resolves the findings automatically.");
            return new FixPlan(f.getId(), FixPlan.Strategy.DEPENDENCY_UPGRADE, true,
                    (r.pinned() ? "Pin " : "Upgrade ") + f.getPackageName() + " to " + r.patched().toVersion()
                            + (covered > 1 ? " (fixes all " + covered + " open findings of this package)."
                            : " (fixes " + f.getRuleId() + ")."),
                    steps, r.manifestPath(), r.patched().fromVersion(), r.patched().toVersion(), patch,
                    repo.isPresent() && github.canWrite(), hint);
        }
        FixAdvisor.Advice advice = FixAdvisor.advise(f);
        List<String> steps = problem == null ? advice.steps()
                : Stream.concat(Stream.of(problem), advice.steps().stream()).toList();
        return new FixPlan(f.getId(), advice.strategy(), false, advice.summary(), steps, f.getFilePath(),
                f.getInstalledVersion(), f.getFixedVersion(), null, false, null);
    }

    private static String pushHint(GitHubClient github, GitHubClient.Repo repo) {
        try {
            return github.info(repo).canPush()
                    ? "The pull request is opened directly in " + repo.owner() + "/" + repo.name() + "."
                    : "No write access to " + repo.owner() + "/" + repo.name()
                    + ": Sfera forks it to your GitHub account and opens the pull request in the fork.";
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Opens one pull request that fixes every open finding of the package: directly in the
     * repository when the token can push, otherwise in the token owner's fork.
     */
    public FixPlan.ApplyResult openPullRequest(Finding f, Component c) {
        if (!isDependencyFix(f)) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "This finding has no automatic fix");
        }
        GitHubClient.Repo upstream = githubRepo(c).orElseThrow(() -> new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT,
                "Pull requests are supported for github.com repositories only"));
        GitHubClient github = access.client(c.getTenantId());
        if (!github.canWrite()) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, access.configured()
                    ? "Pull requests are limited to organizations administered by a trusted admin"
                    : "SFERA_GITHUB_TOKEN is not configured");
        }
        try {
            Group group = group(f);
            GitHubClient.Repo target = github.writableTarget(upstream);
            boolean fork = !target.equals(upstream);
            String base = !fork && c.getBranch() != null && !c.getBranch().isBlank() ? c.getBranch()
                    : github.info(target).defaultBranch();
            String path = ManifestPatcher.manifestFor(f.getFilePath()).map(FixService::safeRelative)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT,
                            "No manifest for " + f.getFilePath()));
            GitHubClient.RemoteFile file = github.readFile(target, path, base);
            Rewrite r = patch(f, path, file.content(), group.target(), group.mixedMajors()).orElseThrow(() -> new ResponseStatusException(
                    HttpStatus.UNPROCESSABLE_CONTENT, "Sfera cannot rewrite " + path + " for " + f.getPackageName()
                    + "; follow the manual steps"));
            int covered = group.findings().size();
            String branch = "sfera/fix-" + slug(f.getPackageName()) + "-" + slug(r.patched().toVersion()) + "-"
                    + Long.toString(System.currentTimeMillis() / 1000, 36);
            String title = "fix(deps): " + (r.pinned() ? "pin " : "bump ") + f.getPackageName() + " to " + r.patched().toVersion()
                    + (covered > 1 ? " (" + covered + " vulnerabilities)" : " (" + f.getRuleId() + ")");
            String fixes = group.findings().stream()
                    .map(x -> "- " + x.getSeverity() + " `" + x.getRuleId() + "`"
                            + (x.getReferenceUrl() == null ? "" : " " + x.getReferenceUrl()))
                    .distinct().sorted().collect(Collectors.joining("\n"));
            String body = "Opened by **Sfera Security**.\n\n"
                    + "- Package: `" + f.getPackageName() + "`" + (r.pinned() ? " (transitive dependency, pinned)" : "") + "\n"
                    + "- Version: `" + r.patched().fromVersion() + "` → `" + r.patched().toVersion() + "`\n"
                    + "- File: `" + r.manifestPath() + "`\n"
                    + (fork ? "- Upstream: https://github.com/" + upstream.owner() + "/" + upstream.name() + "\n" : "")
                    + "\n**Fixes " + covered + " finding" + (covered == 1 ? "" : "s") + ":**\n" + fixes + "\n\n"
                    + "Regenerate the lockfile and run the tests before merging. "
                    + "The findings resolve automatically on the next Sfera scan after merge.";
            String url = github.openPullRequest(target, base, branch, path, r.patched().content(), file.sha(), title, body);
            return new FixPlan.ApplyResult(FixPlan.Mode.PULL_REQUEST, url, branch,
                    group.findings().stream().map(Finding::getId).toList());
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, e.getMessage());
        } catch (IllegalArgumentException | LockfileStale e) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, e.getMessage());
        }
    }

    static boolean isDependencyFix(Finding f) {
        return f.getStatus() == FindingStatus.OPEN && f.getCategory() == Category.SCA
                && f.getPackageName() != null && f.getFixedVersion() != null && f.getFilePath() != null;
    }

    Group group(Finding f) {
        String manifest = ManifestPatcher.manifestFor(f.getFilePath()).orElse(f.getFilePath());
        List<Finding> pkg = findings.findByComponentId(f.getComponentId()).stream()
                .filter(FixService::isDependencyFix)
                .filter(x -> f.getPackageName().equals(x.getPackageName())
                        && manifest.equals(ManifestPatcher.manifestFor(x.getFilePath()).orElse(x.getFilePath())))
                .toList();
        // one group per installed version: other copies of the package are separate fixes
        List<Finding> same = pkg.stream()
                .filter(x -> java.util.Objects.equals(x.getInstalledVersion(), f.getInstalledVersion())).toList();
        boolean mixedMajors = pkg.stream().map(x -> ManifestPatcher.majorOf(x.getInstalledVersion()))
                .distinct().count() > 1;
        if (same.isEmpty()) {
            same = List.of(f);
        }
        Optional<String> target = same.stream()
                .map(x -> ManifestPatcher.chooseTarget(x.getInstalledVersion(), x.getFixedVersion()))
                .flatMap(Optional::stream)
                .max(ManifestPatcher::compare);
        return new Group(same, target, mixedMajors);
    }

    private static Optional<GitHubClient.Repo> githubRepo(Component c) {
        return c.getSourceType() == SourceType.GITHUB ? GitHubClient.parse(c.getRepositoryUrl()) : Optional.empty();
    }

    private Optional<Rewrite> rewrite(Finding f, Component c, Group group) throws IOException {
        Optional<String> manifest = ManifestPatcher.manifestFor(f.getFilePath()).map(FixService::safeRelative);
        if (manifest.isEmpty()) {
            return Optional.empty();
        }
        String path = manifest.get();
        Optional<GitHubClient.Repo> repo = githubRepo(c);
        String content = repo.isPresent() ? access.client(c.getTenantId()).readFile(repo.get(), path, c.getBranch()).content()
                : c.getSourceType() == SourceType.GITHUB ? readFromClone(c, path)
                : readFromArchive(c, path);
        return patch(f, path, content, group.target(), group.mixedMajors());
    }

    /** Direct bump when the dependency is declared in the manifest, otherwise a transitive pin. */
    static Optional<Rewrite> patch(Finding f, String path, String content, Optional<String> target, boolean mixedMajors) {
        if (target.isEmpty()) {
            return Optional.empty();
        }
        Optional<ManifestPatcher.Patched> declared = ManifestPatcher.bump(path, content, f.getPackageName(), target.get());
        if (declared.isPresent()) {
            String current = declared.get().fromVersion();
            if (ManifestPatcher.compare(current, target.get()) >= 0) {
                // never downgrade: the manifest already asks for a fixed version, only the lockfile is behind
                throw new LockfileStale(path + " already requires " + f.getPackageName() + " " + current
                        + " (fixed in " + target.get() + "), but " + f.getFilePath() + " still resolves "
                        + f.getInstalledVersion() + ". Regenerate the lockfile (e.g. bun install / npm install) and commit it.");
            }
            return Optional.of(new Rewrite(path, content, declared.get(), false));
        }
        if (mixedMajors) {
            return Optional.empty(); // a global override would force every copy onto one major line
        }
        return ManifestPatcher.pin(path, content, f.getPackageName(), f.getInstalledVersion(), target.get())
                .map(p -> new Rewrite(path, content, p, true));
    }

    /** The manifest is already fixed; only the lockfile is out of date. */
    static final class LockfileStale extends RuntimeException {
        LockfileStale(String message) {
            super(message);
        }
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
