package com.sferasecurity.platform.fix;

import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Types.Category;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Step-by-step remediation guidance for findings that cannot be fixed by a mechanical patch:
 * code (SAST), leaked secrets, IaC/container misconfigurations and transitive dependencies.
 */
public final class FixAdvisor {

    private FixAdvisor() {
    }

    public record Advice(FixPlan.Strategy strategy, String summary, List<String> steps) {
    }

    /** Guidance for Sfera's own Semgrep rules, keyed by rule id. */
    private static final Map<String, Advice> RULES = Map.of(
            "sfera.sql.grant-all-to-public", new Advice(FixPlan.Strategy.CONFIG_CHANGE,
                    "Replace GRANT ALL TO PUBLIC with least-privilege grants to a dedicated role.",
                    List.of("Create a role per consumer (e.g. app_read, app_write).",
                            "GRANT only the needed privileges (SELECT/INSERT/UPDATE) on the needed tables to that role.",
                            "REVOKE ALL ... FROM PUBLIC in a new migration so existing databases are fixed too.")),
            "sfera.sql.password-in-ddl", new Advice(FixPlan.Strategy.SECRET_ROTATION,
                    "Remove the literal password from the DDL and rotate it.",
                    List.of("Create the role without a password in the migration, or read it from a secret at deploy time.",
                            "Rotate the exposed password immediately: it is in version-control history.",
                            "Store credentials in a secret manager (Vault, AWS/GCP Secret Manager, Kubernetes secret).")),
            "sfera.sql.superuser-role", new Advice(FixPlan.Strategy.CONFIG_CHANGE,
                    "Drop SUPERUSER from application roles.",
                    List.of("ALTER ROLE <role> NOSUPERUSER NOCREATEROLE NOCREATEDB;",
                            "Grant the application only the schema/table privileges it uses.")),
            "sfera.sql.row-level-security-disabled", new Advice(FixPlan.Strategy.CONFIG_CHANGE,
                    "Enable row-level security on the table and add explicit policies.",
                    List.of("ALTER TABLE <table> ENABLE ROW LEVEL SECURITY;",
                            "CREATE POLICY ... USING (tenant_id = current_setting('app.tenant_id')::uuid);",
                            "Test that each role only sees its own rows.")),
            "sfera.data.ssl-disabled-connection", new Advice(FixPlan.Strategy.CONFIG_CHANGE,
                    "Require TLS on the database connection.",
                    List.of("Set sslmode=require (or verify-full with the CA certificate) in the connection string.",
                            "Enforce TLS on the server side (e.g. rds.force_ssl=1 / hostssl in pg_hba.conf).")),
            "sfera.data.credentials-in-connection-string", new Advice(FixPlan.Strategy.SECRET_ROTATION,
                    "Move credentials out of the connection string and rotate them.",
                    List.of("Read user/password from environment variables or a secret manager.",
                            "Rotate the exposed credentials.")),
            "sfera.data.dbt-hardcoded-password", new Advice(FixPlan.Strategy.SECRET_ROTATION,
                    "Use env_var() in profiles.yml instead of a literal password.",
                    List.of("password: \"{{ env_var('DBT_PASSWORD') }}\"",
                            "Rotate the exposed password and remove it from git history.")),
            "sfera.python.sql-string-format", new Advice(FixPlan.Strategy.CODE_CHANGE,
                    "Use parameterized queries instead of building SQL with string formatting.",
                    List.of("cursor.execute(\"SELECT ... WHERE id = %s\", (user_id,)) instead of f-strings / % / .format().",
                            "For identifiers (table/column names) validate against an allow-list.")));

    /** Keyword fallbacks for third-party Semgrep / Trivy rules. */
    private static final List<Map.Entry<List<String>, Advice>> KEYWORDS = List.of(
            Map.entry(List.of("sql", "sqli"), new Advice(FixPlan.Strategy.CODE_CHANGE,
                    "Prevent SQL injection with parameterized queries.",
                    List.of("Use prepared statements / bind parameters (JDBC PreparedStatement, JPA :param, ORM query builders).",
                            "Never concatenate user input into SQL; allow-list dynamic identifiers.",
                            "Add a regression test with a malicious input such as ' OR 1=1 --."))),
            Map.entry(List.of("xss", "cross-site", "innerhtml", "dangerouslysetinnerhtml"), new Advice(FixPlan.Strategy.CODE_CHANGE,
                    "Encode output and avoid raw HTML sinks to prevent XSS.",
                    List.of("Render user data as text (React {value}, textContent) instead of innerHTML / dangerouslySetInnerHTML.",
                            "If HTML is required, sanitize it with a vetted library (DOMPurify, OWASP Java HTML Sanitizer).",
                            "Add a Content-Security-Policy header as defense in depth."))),
            Map.entry(List.of("command", "exec", "subprocess", "shell"), new Advice(FixPlan.Strategy.CODE_CHANGE,
                    "Prevent command injection.",
                    List.of("Pass arguments as an array (ProcessBuilder(List), subprocess.run([...], shell=False)).",
                            "Never build shell strings from user input; validate against an allow-list."))),
            Map.entry(List.of("path-traversal", "traversal", "zip-slip"), new Advice(FixPlan.Strategy.CODE_CHANGE,
                    "Prevent path traversal.",
                    List.of("Resolve the path, normalize it and check it still starts with the allowed base directory.",
                            "Reject names containing '..' or absolute paths."))),
            Map.entry(List.of("deserializ", "pickle", "yaml.load"), new Advice(FixPlan.Strategy.CODE_CHANGE,
                    "Avoid unsafe deserialization of untrusted data.",
                    List.of("Use data-only formats (JSON) with explicit schemas.",
                            "Use safe loaders (yaml.safe_load) and type allow-lists for Java/Jackson polymorphism."))),
            Map.entry(List.of("ssrf"), new Advice(FixPlan.Strategy.CODE_CHANGE,
                    "Prevent server-side request forgery.",
                    List.of("Allow-list target hosts and schemes; block private/link-local IP ranges after DNS resolution.",
                            "Disable redirects or re-validate each redirect target."))),
            Map.entry(List.of("md5", "sha1", "weak-crypto", "insecure-hash", "ecb"), new Advice(FixPlan.Strategy.CODE_CHANGE,
                    "Replace weak cryptography.",
                    List.of("Use SHA-256+ for integrity, AES-GCM for encryption, and bcrypt/scrypt/Argon2 for passwords.",
                            "Re-hash or re-encrypt existing data during a migration window."))),
            Map.entry(List.of("csrf"), new Advice(FixPlan.Strategy.CODE_CHANGE,
                    "Enable CSRF protection for cookie-authenticated endpoints.",
                    List.of("Turn on the framework's CSRF protection, or use SameSite=strict cookies plus token auth."))),
            Map.entry(List.of("tls", "ssl", "verify", "certificate"), new Advice(FixPlan.Strategy.CODE_CHANGE,
                    "Do not disable TLS certificate verification.",
                    List.of("Remove verify=False / trust-all TrustManagers; configure the proper CA bundle instead."))));

    public static Advice advise(Finding f) {
        Advice exact = RULES.get(f.getRuleId());
        if (exact != null) {
            return exact;
        }
        Category category = f.getCategory() == null ? Category.SAST : f.getCategory();
        return switch (category) {
            case SECRET -> new Advice(FixPlan.Strategy.SECRET_ROTATION,
                    "Revoke and rotate the leaked secret, then remove it from the code.",
                    List.of("Revoke / rotate the credential at its issuer first: assume it is compromised.",
                            "Replace the literal with an environment variable or secret-manager lookup"
                                    + (f.getFilePath() == null ? "." : " in " + f.getFilePath() + "."),
                            "Purge it from git history (git filter-repo / BFG) and force-push, or treat history as public.",
                            "Check the provider's access logs for use of the leaked secret.",
                            "Add a pre-commit secret scanner (gitleaks) to stop recurrences."));
            case CONTAINER -> new Advice(FixPlan.Strategy.BASE_IMAGE_UPGRADE,
                    f.getPackageName() != null
                            ? "Rebuild the image on a patched base so " + f.getPackageName() + " is upgraded."
                            : "Fix the Dockerfile misconfiguration.",
                    f.getPackageName() != null
                            ? List.of("Bump the FROM image to the latest patch tag (or a slimmer/distroless variant).",
                                    "Or upgrade the OS package explicitly: apt-get install --only-upgrade " + f.getPackageName()
                                            + (f.getFixedVersion() == null ? "" : " (fixed in " + f.getFixedVersion() + ")") + ".",
                                    "Rebuild without cache, push, and re-scan.")
                            : List.of("Apply the change described by the rule (e.g. add a non-root USER, pin image tags, add HEALTHCHECK).",
                                    "Rebuild and re-scan."));
            case IAC -> new Advice(FixPlan.Strategy.CONFIG_CHANGE,
                    "Harden the infrastructure configuration.",
                    List.of("Apply the secure setting described by rule " + f.getRuleId() + " in " + nz(f.getFilePath()) + ".",
                            "Run terraform plan / kubectl diff to confirm only the intended change.",
                            "Re-scan to verify."));
            case SCA -> new Advice(FixPlan.Strategy.DEPENDENCY_UPGRADE,
                    f.getFixedVersion() == null
                            ? "No fixed version is published yet for " + nz(f.getPackageName()) + "."
                            : "Upgrade " + nz(f.getPackageName()) + " to " + f.getFixedVersion() + ".",
                    f.getFixedVersion() == null
                            ? List.of("Check whether the vulnerable code path is reachable in this component.",
                                    "Apply a vendor workaround or replace the library; otherwise accept the risk with an expiry date.")
                            : List.of("The dependency is not declared directly in the manifest (it is transitive).",
                                    "Pin it: Maven <dependencyManagement>, npm \"overrides\", pip constraints file, Go `go get "
                                            + nz(f.getPackageName()) + "@" + f.getFixedVersion() + "`.",
                                    "Or upgrade the direct dependency that pulls it in.",
                                    "Rebuild, run the tests and re-scan."));
            case SAST -> keyword(f);
        };
    }

    private static Advice keyword(Finding f) {
        String hay = (nz(f.getRuleId()) + " " + nz(f.getTitle())).toLowerCase(Locale.ROOT);
        for (var e : KEYWORDS) {
            if (e.getKey().stream().anyMatch(hay::contains)) {
                return e.getValue();
            }
        }
        return new Advice(FixPlan.Strategy.CODE_CHANGE, "Fix the flagged code at " + nz(f.getFilePath())
                + (f.getLineNumber() == null ? "" : ":" + f.getLineNumber()) + ".",
                List.of("Review the rule description and reference for the secure pattern.",
                        "Apply the fix, add a test covering the insecure input, and re-scan."));
    }

    private static String nz(String s) {
        return s == null ? "the affected file" : s;
    }
}
