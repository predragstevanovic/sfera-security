package com.sferasecurity.platform.fix;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Thin GitHub REST client: read one file and open a fix pull request (branch, commit, PR).
 * Reading works anonymously for public repos; writing needs {@code SFERA_GITHUB_TOKEN}
 * (a fine-grained token with Contents + Pull requests write on the target repositories).
 */
public class GitHubClient {

    private static final Pattern REPO = Pattern.compile("^https://github\\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\\.git)?/?$");
    private static final String API = "https://api.github.com";
    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    private final String token;

    public GitHubClient(String token) {
        this.token = token == null || token.isBlank() ? null : token.trim();
    }

    public boolean canWrite() {
        return token != null;
    }

    public record Repo(String owner, String name) {
    }

    public static Optional<Repo> parse(String url) {
        if (url == null) {
            return Optional.empty();
        }
        Matcher m = REPO.matcher(url.trim());
        return m.matches() ? Optional.of(new Repo(m.group(1), m.group(2))) : Optional.empty();
    }

    public record RemoteFile(String content, String sha, String ref) {
    }

    /** Reads a file at the given branch (or the default branch when {@code ref} is blank). */
    public RemoteFile readFile(Repo repo, String path, String ref) throws IOException {
        String branch = ref == null || ref.isBlank() ? defaultBranch(repo) : ref;
        JsonNode file = call("GET", "/repos/" + repo.owner() + "/" + repo.name() + "/contents/" + encodePath(path)
                + "?ref=" + URLEncoder.encode(branch, StandardCharsets.UTF_8), null);
        if (!"file".equals(file.path("type").asString())) {
            throw new IOException(path + " is not a file in " + repo.owner() + "/" + repo.name());
        }
        byte[] raw = Base64.getMimeDecoder().decode(file.path("content").asString());
        return new RemoteFile(new String(raw, StandardCharsets.UTF_8), file.path("sha").asString(), branch);
    }

    /** Creates {@code branch} from {@code base}, commits the new file content and opens a PR. Returns its URL. */
    public String openPullRequest(Repo repo, String base, String branch, String path, String newContent, String fileSha,
                                  String title, String body) throws IOException {
        if (!canWrite()) {
            throw new IOException("SFERA_GITHUB_TOKEN is not configured");
        }
        String r = "/repos/" + repo.owner() + "/" + repo.name();
        String baseSha = call("GET", r + "/git/ref/heads/" + encodePath(base), null).path("object").path("sha").asString();
        call("POST", r + "/git/refs", Map.of("ref", "refs/heads/" + branch, "sha", baseSha));
        call("PUT", r + "/contents/" + encodePath(path), Map.of(
                "message", title,
                "content", Base64.getEncoder().encodeToString(newContent.getBytes(StandardCharsets.UTF_8)),
                "sha", fileSha,
                "branch", branch));
        JsonNode pr = call("POST", r + "/pulls", Map.of("title", title, "head", branch, "base", base, "body", body));
        return pr.path("html_url").asString();
    }

    private String defaultBranch(Repo repo) throws IOException {
        return call("GET", "/repos/" + repo.owner() + "/" + repo.name(), null).path("default_branch").asString("main");
    }

    private JsonNode call(String method, String path, Object body) throws IOException {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(API + path))
                .timeout(Duration.ofSeconds(20))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "sfera-security");
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        b.method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(body)));
        if (body != null) {
            b.header("Content-Type", "application/json");
        }
        HttpResponse<String> res;
        try {
            res = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("GitHub request interrupted");
        }
        if (res.statusCode() >= 300) {
            String msg = "";
            try {
                msg = JSON.readTree(res.body()).path("message").asString("");
            } catch (RuntimeException ignored) {
                // non-JSON error page
            }
            throw new IOException("GitHub " + method + " " + path.replaceFirst("\\?.*", "") + " failed (" + res.statusCode()
                    + (msg.isBlank() ? ")" : "): " + msg));
        }
        return res.body() == null || res.body().isBlank() ? JSON.createObjectNode() : JSON.readTree(res.body());
    }

    private static String encodePath(String path) {
        StringBuilder sb = new StringBuilder();
        for (String seg : path.replace('\\', '/').split("/")) {
            if (seg.isEmpty() || seg.equals(".") || seg.equals("..")) {
                if (seg.equals("..")) {
                    throw new IllegalArgumentException("Invalid path");
                }
                continue;
            }
            if (!sb.isEmpty()) {
                sb.append('/');
            }
            sb.append(URLEncoder.encode(seg, StandardCharsets.UTF_8).replace("+", "%20"));
        }
        return sb.toString();
    }
}
