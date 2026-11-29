package com.sferasecurity.platform.scan;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.List;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** Brings component source code onto local disk: shallow git clone or safe zip extraction. */
public final class SourceFetcher {

    /** Only public HTTPS repositories on well-known hosts; blocks file://, ssh and internal URLs. */
    public static final Pattern ALLOWED_REPO = Pattern.compile(
            "^https://(github\\.com|gitlab\\.com|bitbucket\\.org)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?(\\.git)?/?$");
    private static final Pattern SAFE_BRANCH = Pattern.compile("^[A-Za-z0-9._/-]{1,120}$");
    private static final long MAX_UNZIPPED_BYTES = 500L * 1024 * 1024;
    private static final int MAX_ENTRIES = 50_000;

    private SourceFetcher() {
    }

    public static void cloneRepo(String url, String branch, Path target, Duration timeout) throws IOException {
        cloneRepo(url, branch, target, timeout, null);
    }

    /**
     * Clones with an optional GitHub token for private github.com repositories. The token is
     * passed through GIT_CONFIG_* environment variables, never on the command line, so it does
     * not show up in process listings or in git's error output.
     */
    public static void cloneRepo(String url, String branch, Path target, Duration timeout, String githubToken)
            throws IOException {
        if (url == null || !ALLOWED_REPO.matcher(url).matches()) {
            throw new IOException("Repository URL is not an allowed public HTTPS repository");
        }
        List<String> cmd = new java.util.ArrayList<>(List.of("git",
                "-c", "protocol.file.allow=never", "-c", "core.symlinks=false",
                "clone", "--depth", "1", "--single-branch", "--no-tags"));
        if (branch != null && !branch.isBlank()) {
            if (!SAFE_BRANCH.matcher(branch).matches() || branch.startsWith("-")) {
                throw new IOException("Invalid branch name");
            }
            cmd.addAll(List.of("--branch", branch));
        }
        cmd.addAll(List.of("--", url, target.toString()));
        java.util.Map<String, String> env = new java.util.HashMap<>(java.util.Map.of("GIT_TERMINAL_PROMPT", "0", "GIT_LFS_SKIP_SMUDGE", "1"));
        if (githubToken != null && !githubToken.isBlank() && url.startsWith("https://github.com/")) {
            String basic = java.util.Base64.getEncoder().encodeToString(
                    ("x-access-token:" + githubToken.trim()).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            env.put("GIT_CONFIG_COUNT", "1");
            env.put("GIT_CONFIG_KEY_0", "http.https://github.com/.extraheader");
            env.put("GIT_CONFIG_VALUE_0", "AUTHORIZATION: basic " + basic);
        }
        ProcessRunner.Result r = ProcessRunner.run(cmd, target.getParent(), timeout, env);
        if (r.exitCode() != 0) {
            String out = r.output() == null ? "" : r.output();
            if (out.contains("could not read Username") || out.contains("Repository not found")
                    || out.contains("Authentication failed")) {
                throw new IOException("Repository is private or does not exist. Sfera can only clone public "
                        + "repositories: make it public, or upload the source as a folder / .zip instead.");
            }
            if (out.contains("Remote branch") && out.contains("not found")) {
                throw new IOException("Branch '" + branch + "' does not exist in this repository.");
            }
            throw new IOException("git clone failed: " + r.tail());
        }
    }

    /** Extracts a zip archive, rejecting path traversal (zip-slip) and zip bombs. */
    public static void unzip(Path archive, Path target) throws IOException {
        Files.createDirectories(target);
        Path root = target.toRealPath();
        long total = 0;
        int entries = 0;
        try (InputStream in = Files.newInputStream(archive); ZipInputStream zip = new ZipInputStream(in)) {
            ZipEntry e;
            while ((e = zip.getNextEntry()) != null) {
                if (++entries > MAX_ENTRIES) {
                    throw new IOException("Archive has too many entries");
                }
                Path out = root.resolve(e.getName()).normalize();
                if (!out.startsWith(root)) {
                    throw new IOException("Archive entry escapes target directory: " + e.getName());
                }
                if (e.isDirectory()) {
                    Files.createDirectories(out);
                    continue;
                }
                Files.createDirectories(out.getParent());
                long written = Files.copy(new LimitedInputStream(zip, MAX_UNZIPPED_BYTES - total), out,
                        StandardCopyOption.REPLACE_EXISTING);
                total += written;
                if (total >= MAX_UNZIPPED_BYTES) {
                    throw new IOException("Archive expands beyond the 500 MB limit");
                }
            }
        }
    }

    private static final class LimitedInputStream extends java.io.FilterInputStream {
        private long remaining;

        LimitedInputStream(InputStream in, long limit) {
            super(in);
            this.remaining = limit;
        }

        @Override
        public int read() throws IOException {
            if (remaining <= 0) {
                return -1;
            }
            int b = super.read();
            if (b >= 0) {
                remaining--;
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (remaining <= 0) {
                return -1;
            }
            int n = super.read(b, off, (int) Math.min(len, remaining));
            if (n > 0) {
                remaining -= n;
            }
            return n;
        }

        @Override
        public void close() {
            // keep the underlying zip stream open for the next entry
        }
    }
}
