package com.sferasecurity.platform.seed;

import com.sferasecurity.platform.config.SferaProperties;
import com.sferasecurity.platform.domain.AppUser;
import com.sferasecurity.platform.domain.AuditEvent;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Membership;
import com.sferasecurity.platform.domain.Scan;
import com.sferasecurity.platform.domain.SecuritySystem;
import com.sferasecurity.platform.domain.Tenant;
import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.ComponentType;
import com.sferasecurity.platform.domain.Types.Criticality;
import com.sferasecurity.platform.domain.Types.LanguageStack;
import com.sferasecurity.platform.domain.Types.Role;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;
import com.sferasecurity.platform.domain.Types.SourceType;
import com.sferasecurity.platform.domain.Campaign;
import com.sferasecurity.platform.domain.FindingActivity;
import com.sferasecurity.platform.domain.Team;
import com.sferasecurity.platform.domain.Types.ActivityKind;
import com.sferasecurity.platform.domain.Types.Workflow;
import com.sferasecurity.platform.remediation.RemediationService;
import com.sferasecurity.platform.repo.ActivityRepository;
import com.sferasecurity.platform.repo.AuditRepository;
import com.sferasecurity.platform.repo.CampaignRepository;
import com.sferasecurity.platform.repo.TeamRepository;
import com.sferasecurity.platform.repo.ComponentRepository;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.MembershipRepository;
import com.sferasecurity.platform.repo.ScanRepository;
import com.sferasecurity.platform.repo.SystemRepository;
import com.sferasecurity.platform.repo.TenantRepository;
import com.sferasecurity.platform.repo.UserRepository;
import com.sferasecurity.platform.scan.Fingerprints;
import com.sferasecurity.platform.scan.RawFinding;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;

/**
 * Seeds three demo organizations on an empty database so the console is meaningful on first visit.
 * Components point at well-known, intentionally vulnerable public repositories, so a real scan
 * can be triggered from the UI at any time.
 */
@org.springframework.stereotype.Component
public class DemoDataSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DemoDataSeeder.class);
    public static final String DEMO_PASSWORD = "SferaDemo!2026";

    private record Template(ScannerType scanner, Category category, String rule, String title, Severity severity,
                            String file, String pkg, String installed, String fixed, String url) {
    }

    private record ComponentSpec(String name, ComponentType type, LanguageStack stack, SourceType source, String repo,
                                 String detected, List<Template> pool) {
    }

    private final SferaProperties props;
    private final TenantRepository tenants;
    private final UserRepository users;
    private final MembershipRepository memberships;
    private final SystemRepository systems;
    private final ComponentRepository components;
    private final ScanRepository scans;
    private final FindingRepository findings;
    private final AuditRepository audit;
    private final PasswordEncoder encoder;
    private final TeamRepository teams;
    private final CampaignRepository campaigns;
    private final ActivityRepository activity;
    private final RemediationService remediation;
    private final Random random = new Random(20261128L);
    private final java.util.Map<UUID, List<AppUser>> people = new java.util.HashMap<>();

    /** CVEs in the demo pool that are listed in the CISA KEV catalog, with an indicative EPSS score. */
    private static final java.util.Map<String, Double> KNOWN_EXPLOITED = java.util.Map.of(
            "CVE-2021-44228", 0.944, "CVE-2022-22965", 0.943, "CVE-2023-4911", 0.71,
            "CVE-2022-1471", 0.62, "CVE-2023-39325", 0.38, "CVE-2023-25692", 0.27);

    public DemoDataSeeder(SferaProperties props, TenantRepository tenants, UserRepository users,
                          MembershipRepository memberships, SystemRepository systems, ComponentRepository components,
                          ScanRepository scans, FindingRepository findings, AuditRepository audit,
                          PasswordEncoder encoder, TeamRepository teams, CampaignRepository campaigns,
                          ActivityRepository activity, RemediationService remediation) {
        this.teams = teams;
        this.campaigns = campaigns;
        this.activity = activity;
        this.remediation = remediation;
        this.props = props;
        this.tenants = tenants;
        this.users = users;
        this.memberships = memberships;
        this.systems = systems;
        this.components = components;
        this.scans = scans;
        this.findings = findings;
        this.audit = audit;
        this.encoder = encoder;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (!props.demo().seed() || tenants.count() > 0) {
            return;
        }
        String hash = encoder.encode(DEMO_PASSWORD);
        AppUser ciso = users.save(new AppUser("ciso@sfera.demo", "Mila Petrović", hash));
        AppUser analyst = users.save(new AppUser("analyst@acme.demo", "Luka Jovanović", hash));
        AppUser viewer = users.save(new AppUser("viewer@helios.demo", "Ana Kovač", hash));

        Tenant acme = tenants.save(new Tenant("Acme Fintech", "acme-fintech", "Financial services"));
        Tenant nordwind = tenants.save(new Tenant("Nordwind Logistics", "nordwind-logistics", "Logistics"));
        Tenant helios = tenants.save(new Tenant("Helios Health", "helios-health", "Healthcare"));
        helios.updateSla(15, 45, 90, 120); // stricter regulated-industry policy

        memberships.save(new Membership(ciso, acme, Role.ADMIN));
        memberships.save(new Membership(ciso, nordwind, Role.ADMIN));
        memberships.save(new Membership(ciso, helios, Role.ADMIN));
        memberships.save(new Membership(analyst, acme, Role.ANALYST));
        memberships.save(new Membership(viewer, helios, Role.VIEWER));
        AppUser devops = users.save(new AppUser("devops@acme.demo", "Stefan Ilić", hash));
        memberships.save(new Membership(devops, acme, Role.ANALYST));
        people.put(acme.getId(), List.of(ciso, analyst, devops));
        people.put(nordwind.getId(), List.of(ciso));
        people.put(helios.getId(), List.of(ciso, viewer));

        seedSystem(acme, "Payments Platform", "Card acquiring, checkout and settlement services.", "Payments squad",
                Criticality.CRITICAL, List.of(
                        new ComponentSpec("payments-api", ComponentType.APPLICATION, LanguageStack.JAVA_MAVEN, SourceType.GITHUB,
                                "https://github.com/WebGoat/WebGoat", "Docker, Java/Maven, Node.js", JAVA),
                        new ComponentSpec("web-checkout", ComponentType.APPLICATION, LanguageStack.NODE_NPM, SourceType.GITHUB,
                                "https://github.com/juice-shop/juice-shop", "Docker, Node.js", NODE),
                        new ComponentSpec("ledger-db", ComponentType.DATABASE, LanguageStack.SQL_DDL, SourceType.ARCHIVE,
                                null, "DB migrations, SQL", SQL)));
        seedSystem(acme, "Risk Data Platform", "Fraud scoring pipelines and the analytics warehouse.", "Data engineering",
                Criticality.HIGH, List.of(
                        new ComponentSpec("fraud-etl", ComponentType.DATA_PIPELINE, LanguageStack.DATA_ENGINEERING, SourceType.GITHUB,
                                "https://github.com/we45/Vulnerable-Flask-App", "Airflow, Python, SQL, dbt", DATA)));
        seedSystem(nordwind, "Fleet Tracking", "Real-time telematics ingestion and route planning.", "Platform team",
                Criticality.HIGH, List.of(
                        new ComponentSpec("telemetry-gateway", ComponentType.APPLICATION, LanguageStack.GO, SourceType.GITHUB,
                                "https://github.com/Contrast-Security-OSS/go-test-bench", "Docker, Go", GO),
                        new ComponentSpec("route-planner", ComponentType.APPLICATION, LanguageStack.PYTHON_PIP, SourceType.GITHUB,
                                "https://github.com/we45/Vulnerable-Flask-App", "Docker, Python", PYTHON)));
        seedSystem(nordwind, "Customer Portal", "Shipment tracking portal for B2B customers.", "Web team",
                Criticality.MEDIUM, List.of(
                        new ComponentSpec("portal-frontend", ComponentType.APPLICATION, LanguageStack.NODE_NPM, SourceType.GITHUB,
                                "https://github.com/OWASP/NodeGoat", "Docker, Node.js", NODE)));
        seedSystem(helios, "Patient Portal", "Appointments, records and messaging for patients.", "Digital health",
                Criticality.CRITICAL, List.of(
                        new ComponentSpec("portal-web", ComponentType.APPLICATION, LanguageStack.NODE_NPM, SourceType.GITHUB,
                                "https://github.com/OWASP/NodeGoat", "Docker, Node.js", NODE),
                        new ComponentSpec("records-db", ComponentType.DATABASE, LanguageStack.SQL_DDL, SourceType.ARCHIVE,
                                null, "DB migrations, SQL", SQL),
                        new ComponentSpec("claims-warehouse", ComponentType.DATA_PIPELINE, LanguageStack.DATA_ENGINEERING,
                                SourceType.ARCHIVE, null, "dbt, SQL", DATA)));

        Instant now = Instant.now();
        for (Tenant t : List.of(acme, nordwind, helios)) {
            event(t, "ciso@sfera.demo", "TENANT_CREATED", "TENANT", t.getName(), now.minus(120, ChronoUnit.DAYS));
            event(t, "ciso@sfera.demo", "LOGIN", "USER", "Signed in", now.minus(2, ChronoUnit.HOURS));
        }
        event(helios, "ciso@sfera.demo", "SLA_POLICY_UPDATED", "TENANT", "CRITICAL 15d · HIGH 45d · MEDIUM 90d · LOW 120d",
                now.minus(100, ChronoUnit.DAYS));
        Campaign log4j = campaigns.save(new Campaign(acme.getId(), "Q1 critical dependency clean-up",
                "Upgrade every library with a known-exploited (CISA KEV) CVE across payments.", "Payments squad",
                now.plus(21, ChronoUnit.DAYS)));
        Campaign secrets = campaigns.save(new Campaign(acme.getId(), "Rotate leaked credentials",
                "Revoke and rotate every secret found by Gitleaks / TruffleHog, then purge git history.", "Platform security",
                now.plus(7, ChronoUnit.DAYS)));
        Campaign hipaa = campaigns.save(new Campaign(helios.getId(), "HIPAA audit readiness",
                "Close all HIGH+ findings on patient-data systems before the external audit.", "Digital health",
                now.plus(45, ChronoUnit.DAYS)));
        for (Finding f : findings.findByTenantId(acme.getId())) {
            if (f.getStatus() == com.sferasecurity.platform.domain.Types.FindingStatus.RESOLVED) {
                continue;
            }
            if (f.isKev() || (f.getCategory() == Category.SCA && f.getSeverity() == com.sferasecurity.platform.domain.Types.Severity.CRITICAL)) {
                f.setCampaignId(log4j.getId());
            } else if (f.getCategory() == Category.SECRET) {
                f.setCampaignId(secrets.getId());
            }
        }
        for (Finding f : findings.findByTenantId(helios.getId())) {
            if (f.getStatus() != com.sferasecurity.platform.domain.Types.FindingStatus.RESOLVED
                    && f.getSeverity().ordinal() <= com.sferasecurity.platform.domain.Types.Severity.HIGH.ordinal()) {
                f.setCampaignId(hipaa.getId());
            }
        }
        for (Finding f : findings.findByTenantId(acme.getId())) {
            if ("CVE-2021-44228".equals(f.getRuleId())) {
                activity.save(new FindingActivity(acme.getId(), f.getId(), "analyst@acme.demo", ActivityKind.COMMENT,
                        "Confirmed: log4j-core 2.14.1 is on the runtime classpath of payments-api. Upgrading to 2.17.1 in PR #482."));
                activity.save(new FindingActivity(acme.getId(), f.getId(), "ciso@sfera.demo", ActivityKind.COMMENT,
                        "This is on the CISA KEV list. Treat as P1, ship the fix this sprint."));
            }
        }
        findings.flush();
        for (Tenant t : List.of(acme, nordwind, helios)) {
            remediation.recomputePriorities(t.getId());
        }
        log.info("Seeded demo data: 3 organizations, 4 users (password {})", DEMO_PASSWORD);
    }

    private void seedSystem(Tenant tenant, String name, String description, String owner, Criticality criticality,
                            List<ComponentSpec> specs) {
        SecuritySystem draft = new SecuritySystem(tenant.getId(), name, description, owner, criticality);
        Team team = teams.findByTenantIdOrderByName(tenant.getId()).stream()
                .filter(t -> t.getName().equals(owner)).findFirst()
                .orElseGet(() -> teams.save(new Team(tenant.getId(), owner, "Owns " + name)));
        draft.setTeamId(team.getId());
        SecuritySystem system = systems.save(draft);
        Instant now = Instant.now();
        for (ComponentSpec spec : specs) {
            Component c = new Component(tenant.getId(), system.getId(), spec.name(), spec.type(), spec.stack(),
                    spec.source(), spec.repo(), null);
            if (spec.source() == SourceType.ARCHIVE) {
                c.setArchiveName(spec.name() + "-src/ (seeded)");
            }
            c.setDetectedStack(spec.detected());
            c.setLastScanAt(now.minus(random.nextInt(20) + 1, ChronoUnit.HOURS));
            components.save(c);

            // Three historic scans per component, the latest one owning the open findings.
            Scan latest = null;
            for (int i = 2; i >= 0; i--) {
                Scan s = new Scan(tenant.getId(), c.getId(), i == 0 ? "ciso@sfera.demo" : "scheduler");
                Instant queued = now.minus(i * 14L + 1, ChronoUnit.DAYS).minus(random.nextInt(600), ChronoUnit.MINUTES);
                s.complete(4 + random.nextInt(8), 10 + random.nextInt(20), random.nextInt(6),
                        "TRIVY:" + (3 + random.nextInt(9)) + " · GRYPE:" + (2 + random.nextInt(9)) + " · SEMGREP:"
                                + (1 + random.nextInt(7)) + " · GITLEAKS:" + random.nextInt(3) + " · TRUFFLEHOG:" + random.nextInt(2),
                        null);
                s.backdate(queued, queued.plusSeconds(40 + random.nextInt(200)));
                latest = scans.save(s);
            }

            List<Finding> batch = new ArrayList<>();
            for (Template t : spec.pool()) {
                RawFinding raw = new RawFinding(t.scanner(), t.category(), t.rule(), t.title(), null, t.severity(),
                        t.file(), t.file() == null || t.pkg() != null ? null : 10 + random.nextInt(200), t.pkg(),
                        t.installed(), t.fixed(), t.url());
                // Ages spread across ~1.2x the SLA window: most on track, some at risk, a realistic share breached.
                int ageDays = 1 + random.nextInt((int) (tenant.slaDays(t.severity()) * 1.2));
                Instant first = now.minus(ageDays, ChronoUnit.DAYS).minus(random.nextInt(1000), ChronoUnit.MINUTES);
                Instant due = first.plus(Duration.ofDays(tenant.slaDays(t.severity())));
                boolean resolved = random.nextInt(100) < 28;
                Instant resolvedAt = resolved
                        ? first.plus(Duration.ofHours(12 + random.nextInt(Math.max(1, (int) Duration.between(first, now).toHours() - 12))))
                        : null;
                Finding f = new Finding(tenant.getId(), c.getId(), Fingerprints.of(c.getId(), raw), t.scanner(), t.rule(),
                        t.severity(), first, due);
                f.describe(t.category(), t.title(), description(t), t.file(), raw.line(), t.pkg(), t.installed(),
                        t.fixed(), t.url());
                f.seedTimeline(first, resolved ? resolvedAt : latest.getFinishedAt(), due, resolvedAt);
                f.setLastScanId(latest.getId());
                Double epss = KNOWN_EXPLOITED.get(t.rule());
                f.applyIntel(epss != null, epss != null ? epss : (t.rule().startsWith("CVE-") ? 0.002 + random.nextDouble() * 0.05 : null));
                if (!resolved) {
                    shapeWorkflow(tenant, f);
                }
                batch.add(f);
            }
            findings.saveAll(batch);
        }
        event(tenant, "ciso@sfera.demo", "SYSTEM_CREATED", "SYSTEM", name, now.minus(110, ChronoUnit.DAYS));
    }

    /** Gives open demo findings a realistic remediation state: owners, workflow, exceptions. */
    private void shapeWorkflow(Tenant tenant, Finding f) {
        List<AppUser> crew = people.getOrDefault(tenant.getId(), List.of());
        int roll = random.nextInt(100);
        if (!crew.isEmpty() && roll < 65) {
            f.setAssigneeId(crew.get(random.nextInt(crew.size())).getId());
        }
        Workflow[] flow = Workflow.values();
        f.setWorkflow(flow[random.nextInt(flow.length)]);
        if (roll >= 92 && f.getSeverity() != com.sferasecurity.platform.domain.Types.Severity.CRITICAL) {
            f.acceptRisk("Compensating control: WAF rule blocks the vulnerable endpoint; fix planned with the next major upgrade.",
                    Instant.now().plus(30 + random.nextInt(60), ChronoUnit.DAYS), "ciso@sfera.demo");
        } else if (roll >= 88 && f.getCategory() == Category.SAST) {
            f.markFalsePositive("Input is validated by an allow-list upstream; not exploitable.", "ciso@sfera.demo");
        }
    }

    private void event(Tenant t, String actor, String action, String type, String details, Instant at) {
        AuditEvent e = new AuditEvent(t.getId(), actor, action, type, null, details);
        e.backdate(at);
        audit.save(e);
    }

    private static String description(Template t) {
        return switch (t.category()) {
            case SCA -> t.pkg() + " " + t.installed() + " is affected by " + t.rule() + ". Upgrade to "
                    + (t.fixed() == null ? "a patched release" : t.fixed()) + ".";
            case CONTAINER -> "Container hardening issue detected in the image or Dockerfile: " + t.title() + ".";
            case IAC -> "Infrastructure configuration weakness: " + t.title() + ".";
            case SAST -> "Static analysis found a code pattern that is exploitable: " + t.title()
                    + ". Validate input and use safe APIs.";
            case SECRET -> "A credential was committed to source control. Rotate it and load it from a secrets manager.";
        };
    }

    private static Template sca(ScannerType s, String cve, String title, Severity sev, String file, String pkg,
                                String installed, String fixed) {
        return new Template(s, Category.SCA, cve, title, sev, file, pkg, installed, fixed,
                "https://nvd.nist.gov/vuln/detail/" + cve);
    }

    private static Template code(ScannerType s, Category cat, String rule, String title, Severity sev, String file) {
        return new Template(s, cat, rule, title, sev, file, null, null, null, null);
    }

    private static final List<Template> JAVA = List.of(
            sca(ScannerType.TRIVY, "CVE-2021-44228", "Log4Shell: remote code execution in log4j-core", Severity.CRITICAL, "pom.xml", "org.apache.logging.log4j:log4j-core", "2.14.1", "2.17.1"),
            sca(ScannerType.TRIVY, "CVE-2022-22965", "Spring4Shell: RCE via data binding", Severity.CRITICAL, "pom.xml", "org.springframework:spring-beans", "5.3.17", "5.3.18"),
            sca(ScannerType.GRYPE, "CVE-2022-42003", "Deep wrapper array nesting DoS in jackson-databind", Severity.HIGH, "pom.xml", "com.fasterxml.jackson.core:jackson-databind", "2.13.3", "2.13.4.2"),
            sca(ScannerType.TRIVY, "CVE-2023-20863", "Spring Expression DoS", Severity.MEDIUM, "pom.xml", "org.springframework:spring-expression", "5.3.26", "5.3.27"),
            sca(ScannerType.GRYPE, "CVE-2022-1471", "SnakeYAML constructor deserialization RCE", Severity.HIGH, "pom.xml", "org.yaml:snakeyaml", "1.30", "2.0"),
            code(ScannerType.SEMGREP, Category.SAST, "java.lang.security.audit.sqli.jdbc-sqli", "JDBC SQL injection", Severity.CRITICAL, "src/main/java/org/owasp/webgoat/lessons/sqlinjection/SqlInjectionLesson5a.java"),
            code(ScannerType.SEMGREP, Category.SAST, "java.lang.security.audit.crypto.weak-hash", "Weak hash algorithm (MD5)", Severity.MEDIUM, "src/main/java/org/owasp/webgoat/lessons/cryptography/HashingAssignment.java"),
            code(ScannerType.SEMGREP, Category.SAST, "java.lang.security.audit.xxe.documentbuilderfactory-disallow-doctype-decl-missing", "XML external entity (XXE)", Severity.HIGH, "src/main/java/org/owasp/webgoat/lessons/xxe/CommentsCache.java"),
            code(ScannerType.TRIVY, Category.CONTAINER, "AVD-DS-0002", "Image runs as root user", Severity.HIGH, "Dockerfile"),
            code(ScannerType.TRIVY, Category.CONTAINER, "AVD-DS-0001", "Base image uses ':latest' tag", Severity.MEDIUM, "Dockerfile"),
            new Template(ScannerType.TRIVY, Category.CONTAINER, "CVE-2023-4911", "Looney Tunables: glibc ld.so privilege escalation", Severity.HIGH, "image:eclipse-temurin:17-jre", "libc6", "2.35-0ubuntu3.1", "2.35-0ubuntu3.4", "https://nvd.nist.gov/vuln/detail/CVE-2023-4911"),
            code(ScannerType.GITLEAKS, Category.SECRET, "aws-access-token", "Hardcoded secret: AWS access key", Severity.CRITICAL, "src/main/resources/application-dev.properties"),
            code(ScannerType.TRUFFLEHOG, Category.SECRET, "trufflehog-jdbc", "Possible secret: JDBC", Severity.HIGH, "docker-compose.yml"));

    private static final List<Template> NODE = List.of(
            sca(ScannerType.TRIVY, "CVE-2021-23337", "Command injection in lodash template", Severity.HIGH, "package-lock.json", "lodash", "4.17.20", "4.17.21"),
            sca(ScannerType.GRYPE, "CVE-2022-24999", "Prototype pollution in qs", Severity.HIGH, "package-lock.json", "qs", "6.7.0", "6.7.3"),
            sca(ScannerType.TRIVY, "CVE-2022-23540", "jsonwebtoken insecure default algorithm", Severity.MEDIUM, "package-lock.json", "jsonwebtoken", "8.5.1", "9.0.0"),
            sca(ScannerType.GRYPE, "CVE-2024-29041", "Express open redirect", Severity.MEDIUM, "package-lock.json", "express", "4.18.2", "4.19.2"),
            sca(ScannerType.TRIVY, "CVE-2023-26136", "tough-cookie prototype pollution", Severity.MEDIUM, "package-lock.json", "tough-cookie", "2.5.0", "4.1.3"),
            sca(ScannerType.TRIVY, "CVE-2022-25883", "ReDoS in semver", Severity.LOW, "package-lock.json", "semver", "5.7.1", "5.7.2"),
            code(ScannerType.SEMGREP, Category.SAST, "javascript.sequelize.security.audit.sequelize-injection-express", "Sequelize SQL injection", Severity.CRITICAL, "routes/search.ts"),
            code(ScannerType.SEMGREP, Category.SAST, "javascript.express.security.audit.xss.direct-response-write", "Reflected XSS via direct response write", Severity.HIGH, "routes/trackOrder.ts"),
            code(ScannerType.SEMGREP, Category.SAST, "javascript.lang.security.audit.code-string-concat", "eval() with user input", Severity.HIGH, "routes/b2bOrder.ts"),
            code(ScannerType.SEMGREP, Category.SAST, "javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret", "Hardcoded JWT secret", Severity.HIGH, "lib/insecurity.ts"),
            code(ScannerType.TRIVY, Category.CONTAINER, "AVD-DS-0026", "No HEALTHCHECK defined", Severity.LOW, "Dockerfile"),
            code(ScannerType.GITLEAKS, Category.SECRET, "private-key", "Hardcoded secret: RSA private key", Severity.CRITICAL, "lib/insecurity.ts"),
            new Template(ScannerType.GRYPE, Category.CONTAINER, "CVE-2023-5363", "OpenSSL incorrect cipher key/IV length processing", Severity.HIGH, "image:node:18-alpine", "libcrypto3", "3.1.2-r0", "3.1.4-r0", "https://nvd.nist.gov/vuln/detail/CVE-2023-5363"));

    private static final List<Template> PYTHON = List.of(
            sca(ScannerType.TRIVY, "CVE-2023-30861", "Flask session cookie disclosure", Severity.HIGH, "requirements.txt", "flask", "2.2.2", "2.2.5"),
            sca(ScannerType.GRYPE, "CVE-2023-32681", "Requests leaks Proxy-Authorization header", Severity.MEDIUM, "requirements.txt", "requests", "2.28.1", "2.31.0"),
            sca(ScannerType.TRIVY, "CVE-2020-14343", "PyYAML arbitrary code execution", Severity.CRITICAL, "requirements.txt", "pyyaml", "5.3.1", "5.4"),
            sca(ScannerType.TRIVY, "CVE-2023-25577", "Werkzeug multipart DoS", Severity.HIGH, "requirements.txt", "werkzeug", "2.2.2", "2.2.3"),
            code(ScannerType.SEMGREP, Category.SAST, "python.flask.security.injection.tainted-sql-string", "Tainted SQL string in Flask route", Severity.CRITICAL, "app/app.py"),
            code(ScannerType.SEMGREP, Category.SAST, "python.lang.security.deserialization.pickle.avoid-pickle", "Unsafe pickle deserialization", Severity.HIGH, "app/app.py"),
            code(ScannerType.SEMGREP, Category.SAST, "python.flask.security.audit.debug-enabled", "Flask debug mode enabled", Severity.MEDIUM, "app/app.py"),
            code(ScannerType.GITLEAKS, Category.SECRET, "generic-api-key", "Hardcoded secret: Generic API key", Severity.MEDIUM, "app/config.py"),
            code(ScannerType.TRIVY, Category.IAC, "AVD-KSV-0017", "Kubernetes container runs privileged", Severity.HIGH, "deploy/k8s/deployment.yaml"));

    private static final List<Template> GO = List.of(
            sca(ScannerType.TRIVY, "CVE-2023-39325", "HTTP/2 rapid reset DoS in golang.org/x/net", Severity.HIGH, "go.mod", "golang.org/x/net", "0.10.0", "0.17.0"),
            sca(ScannerType.GRYPE, "CVE-2022-41723", "HPACK decoder DoS", Severity.HIGH, "go.mod", "golang.org/x/net", "0.4.0", "0.7.0"),
            sca(ScannerType.TRIVY, "CVE-2023-45288", "HTTP/2 CONTINUATION flood", Severity.MEDIUM, "go.mod", "golang.org/x/net", "0.17.0", "0.23.0"),
            code(ScannerType.SEMGREP, Category.SAST, "go.lang.security.audit.database.string-formatted-query", "String-formatted SQL query", Severity.CRITICAL, "internal/sqli/sqli.go"),
            code(ScannerType.SEMGREP, Category.SAST, "go.lang.security.audit.dangerous-exec-command", "Command injection via exec.Command", Severity.HIGH, "internal/cmdi/cmdi.go"),
            code(ScannerType.SEMGREP, Category.SAST, "go.lang.security.audit.crypto.use_of_weak_crypto", "Use of weak cryptographic primitive", Severity.MEDIUM, "internal/crypto/hash.go"),
            code(ScannerType.TRIVY, Category.IAC, "AVD-AWS-0086", "S3 bucket does not block public ACLs", Severity.HIGH, "infra/terraform/s3.tf"),
            code(ScannerType.TRUFFLEHOG, Category.SECRET, "trufflehog-github", "Verified live secret: GitHub", Severity.CRITICAL, "scripts/release.sh"));

    private static final List<Template> SQL = List.of(
            code(ScannerType.SEMGREP, Category.SAST, "sfera.sql.grant-all-to-public", "GRANT ALL ... TO PUBLIC on ledger schema", Severity.CRITICAL, "migrations/V3__grants.sql"),
            code(ScannerType.SEMGREP, Category.SAST, "sfera.sql.password-in-ddl", "Database role created with plaintext password", Severity.HIGH, "migrations/V1__roles.sql"),
            code(ScannerType.SEMGREP, Category.SAST, "sfera.sql.superuser-role", "Application role has SUPERUSER", Severity.HIGH, "migrations/V1__roles.sql"),
            code(ScannerType.SEMGREP, Category.SAST, "sfera.sql.row-level-security-disabled", "Row level security disabled on accounts table", Severity.HIGH, "migrations/V7__accounts.sql"),
            code(ScannerType.SEMGREP, Category.SAST, "sfera.data.ssl-disabled-connection", "Database connection with sslmode=disable", Severity.MEDIUM, "flyway.conf"),
            code(ScannerType.GITLEAKS, Category.SECRET, "generic-api-key", "Hardcoded secret: replication password", Severity.MEDIUM, "scripts/replica-setup.sql"));

    private static final List<Template> DATA = List.of(
            code(ScannerType.SEMGREP, Category.SAST, "sfera.data.credentials-in-connection-string", "Warehouse credentials in connection string", Severity.HIGH, "dags/load_transactions.py"),
            code(ScannerType.SEMGREP, Category.SAST, "sfera.python.sql-string-format", "SQL built with f-string in ETL task", Severity.HIGH, "dags/fraud_features.py"),
            code(ScannerType.SEMGREP, Category.SAST, "sfera.data.dbt-hardcoded-password", "dbt profile contains a literal password", Severity.HIGH, "profiles.yml"),
            code(ScannerType.SEMGREP, Category.SAST, "sfera.data.ssl-disabled-connection", "Snowflake/Postgres connection without TLS", Severity.MEDIUM, "dags/common/db.py"),
            sca(ScannerType.TRIVY, "CVE-2023-25692", "Apache Airflow Google provider command injection", Severity.HIGH, "requirements.txt", "apache-airflow-providers-google", "8.10.0", "8.11.0"),
            sca(ScannerType.GRYPE, "CVE-2023-47248", "PyArrow arbitrary code execution via IPC", Severity.CRITICAL, "requirements.txt", "pyarrow", "13.0.0", "14.0.1"),
            sca(ScannerType.TRIVY, "CVE-2024-28219", "Pillow buffer overflow", Severity.MEDIUM, "requirements.txt", "pillow", "10.1.0", "10.3.0"),
            code(ScannerType.TRUFFLEHOG, Category.SECRET, "trufflehog-snowflake", "Possible secret: Snowflake", Severity.HIGH, "dags/.env.example"),
            code(ScannerType.TRIVY, Category.IAC, "AVD-AWS-0132", "S3 data lake bucket without encryption", Severity.HIGH, "infra/datalake.tf"));
}
