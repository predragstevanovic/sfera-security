# Sfera Security — System Design

> **Status (December 2026): the backend is retired.** The Java API on Oracle Cloud and the Supabase database are shut down.
> https://sfera-security.vercel.app now runs as a frontend-only interactive demo (see the README). This document describes the
> original full-stack design; its source code is in git history at commit `5002484`.
>
> Diagrams use Mermaid; GitHub renders them automatically.

---

## Contents

1. [What Sfera Security is](#1-what-sfera-security-is)
2. [Architecture at a glance](#2-architecture-at-a-glance)
3. [Deployment topology](#3-deployment-topology)
4. [Domain model](#4-domain-model)
5. [Multi-tenant isolation and security](#5-multi-tenant-isolation-and-security)
6. [Scanning: from link to findings](#6-scanning-from-link-to-findings)
7. [Free scanners](#7-free-scanners)
8. [Deduplication and finding lifecycle](#8-deduplication-and-finding-lifecycle)
9. [SLA policy](#9-sla-policy)
10. [Risk-based prioritization and threat intelligence](#10-risk-based-prioritization-and-threat-intelligence)
11. [Remediation features](#11-remediation-features)
12. [Notifications (webhooks)](#12-notifications-webhooks)
13. [Background jobs](#13-background-jobs)
14. [Reporting: dashboard, PDF, CSV, audit](#14-reporting-dashboard-pdf-csv-audit)
15. [Frontend console](#15-frontend-console)
16. [REST API](#16-rest-api)
17. [Database](#17-database)
18. [Configuration and operations](#18-configuration-and-operations)
19. [Testing](#19-testing)
20. [Limitations and roadmap](#20-limitations-and-roadmap)

---

## 1. What Sfera Security is

Sfera Security is a **multi-tenant ASPM** (Application Security Posture Management) and **vulnerability remediation tracking** platform.

An organization (tenant) registers its **systems** (products) and their **components**: application repositories, SQL/DDL databases and data-engineering pipelines. When a GitHub link is added or a folder/`.zip` is uploaded, Sfera automatically runs five free scanners and then:

- normalizes the results into a single finding model,
- deduplicates them across scans,
- gives every finding an SLA deadline and a priority based on real risk,
- drives the whole remediation workflow (owner, workflow state, exceptions, campaigns),
- shows everything on a dashboard and exports it as PDF/CSV.

**Core idea:** out of thousands of findings, a team needs to know *what to fix first*. On live data, only **6 of 3,034** open findings are **P1**, e.g. Log4Shell (CISA KEV, EPSS 0.99999).

---

## 2. Architecture at a glance

```mermaid
flowchart LR
    U["👤 User<br/>(browser)"] -->|HTTPS| V["React console<br/>Vercel CDN"]
    V -->|"REST + JWT<br/>HTTPS"| C["Caddy 2<br/>TLS · HSTS"]
    subgraph OCI["☁️ Oracle Cloud VM · ARM64 · Docker"]
        C --> API["Spring Boot 4 API<br/>+ scan worker"]
        API --> SC["Scanners (CLI)<br/>Trivy · Grype · Semgrep<br/>Gitleaks · TruffleHog"]
        API --> FS[("/data<br/>uploads + vuln DB cache")]
        API --> TMP[("/tmp/scans<br/>work dir, always deleted")]
    end
    API -->|"JDBC + TLS<br/>session pooler :5432"| DB[("Supabase<br/>PostgreSQL")]
    API -->|git clone --depth 1| GH["GitHub / GitLab /<br/>Bitbucket (public repo)"]
    API -->|feeds| TI["CISA KEV<br/>FIRST EPSS"]
    API -->|"POST, HMAC-signed"| WH["Slack / Teams /<br/>SIEM webhook"]
```

| Layer | Technology | Runs on |
| :--- | :--- | :--- |
| Console | React 19, TypeScript, Vite 7, Tailwind CSS 4, TanStack Query/Table, Recharts, Montserrat | Vercel (static SPA) |
| API + worker | Java 21, Spring Boot 4.0 (Web MVC, Data JPA, Security, OAuth2 Resource Server), Flyway, virtual threads | OCI VM, Docker container `sfera-api` |
| Reverse proxy | Caddy 2 (automatic Let's Encrypt certificate via sslip.io) | Same VM, shared with AetherGate |
| Database | PostgreSQL | Supabase (eu-central-1), via the session pooler |
| Scanners | Trivy, Grype, Semgrep OSS, Gitleaks, TruffleHog | Inside the same Docker image as the API |
| PDF | OpenHTMLToPDF (XHTML + CSS → PDF) | Inside the API |

**Why one process for API and worker?** On a single VM it is the simplest and cheapest option. Scans still run **asynchronously**: the API returns `202 Accepted` within milliseconds and the work runs on a virtual thread. A semaphore (`SCAN_MAX_CONCURRENT`) caps how many scans run at once.

---

## 3. Deployment topology

```mermaid
flowchart TB
    subgraph VM["OCI VM 138.2.169.195 · Ubuntu · aarch64 · 6 GB"]
        subgraph NET["Docker network deploy_default"]
            CADDY["caddy:2-alpine<br/>:80 / :443"]
            AG["aethergate-backend<br/>(separate project)"]
            SF["sfera-api<br/>mem limit 2.5 GB"]
        end
        VOL[("volume sfera_data<br/>/data")]
    end
    CADDY -->|"138-2-169-195.sslip.io"| AG
    CADDY -->|"sfera.138-2-169-195.sslip.io"| SF
    SF --- VOL
```

- **Shared VM.** Sfera runs next to the AetherGate API. It joins the existing Docker network `deploy_default`, and the existing Caddy gets one extra site block (`deploy/Caddyfile.sfera`). The change is applied with `caddy reload`, not a restart, so AetherGate never goes down.
- **Domain.** `sfera.138-2-169-195.sslip.io` is a "magic" DNS name that resolves to the VM's IP, so Caddy obtains the TLS certificate on its own.
- **Database.** The Supabase project was created through the Vercel integration. The VM has no IPv6, so it connects through the **session pooler** (`aws-0-eu-central-1.pooler.supabase.com:5432`, IPv4, `sslmode=require`).
- **Frontend.** Vercel project `sfera-security`, deployed with the CLI. `VITE_API_BASE_URL` lives in the project settings; `vercel.json` handles SPA routing and sets security headers.
- **Secrets.** Only in `~/sfera/deploy/.env` on the VM (chmod 600) and in Vercel project settings, never in git.

---

## 4. Domain model

```mermaid
erDiagram
    TENANT ||--o{ MEMBERSHIP : has
    APP_USER ||--o{ MEMBERSHIP : "member of"
    TENANT ||--o{ TEAM : has
    TENANT ||--o{ SYSTEM : has
    TEAM |o--o{ SYSTEM : owns
    SYSTEM ||--o{ COMPONENT : contains
    COMPONENT ||--o{ SCAN : "scanned by"
    COMPONENT ||--o{ FINDING : has
    TENANT ||--o{ CAMPAIGN : runs
    CAMPAIGN |o--o{ FINDING : groups
    APP_USER |o--o{ FINDING : "assigned to"
    FINDING ||--o{ FINDING_ACTIVITY : timeline
    TENANT ||--o{ WEBHOOK : configures
    TENANT ||--o{ AUDIT_EVENT : records
    APP_USER ||--o{ SAVED_VIEW : saves
    FINDING }o..o| THREAT_INTEL : "CVE → KEV/EPSS"
```

| Entity | Role | Key fields |
| :--- | :--- | :--- |
| **Tenant** | Organization; the isolation boundary | `slug`, SLA days per severity |
| **AppUser / Membership** | A user and their role in each organization | `role`: `ADMIN` / `ANALYST` / `VIEWER` |
| **System** | A product / application | `businessCriticality`, `owner`, `teamId` |
| **Component** | A repo or upload inside a system | `componentType` (`APPLICATION`, `DATABASE`, `DATA_PIPELINE`), `languageStack`, `detectedStack`, `sourceType` (`GITHUB`/`ARCHIVE`), `scanCadence` |
| **Scan** | One scanner run | `status` (`QUEUED`→`RUNNING`→`COMPLETED`/`FAILED`), new/still-open/resolved counts, per-scanner summary |
| **Finding** | A normalized, deduplicated finding | `fingerprint`, `scanner`, `category`, `severity`, `status`, `workflow`, `priority`, `kev`, `epss`, `dueDate`, `assigneeId`, `campaignId` … |
| **FindingActivity** | Comments and events on a finding | `kind`: `COMMENT` / `EVENT` |
| **Team, Campaign, SavedView, Webhook** | Remediation organization | see [§11](#11-remediation-features) |
| **ThreatIntel** | Global per-CVE cache (not tenant data) | `kev`, `kevAdded`, `epss`, `percentile` |
| **AuditEvent** | Who did what, and when | `action`, `actorEmail`, `details` |

---

## 5. Multi-tenant isolation and security

### Authentication

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Sfera API
    participant D as PostgreSQL
    B->>A: POST /api/auth/login {email, password}
    A->>D: user + memberships
    A->>A: BCrypt(11) check (always runs, even for unknown emails)
    A-->>B: JWT (HS256, 8h) + list of organizations
    Note over B: several organizations → picker screen
    B->>A: POST /api/auth/switch-tenant {tenantId}
    A->>D: is the user a member of that organization?
    A-->>B: new JWT with tid=tenantId, role=…
```

- **JWT claims:** `sub` (userId), `email`, `name`, **`tid` (tenant)**, **`role`**. They are signed by the server with `JWT_SECRET` (≥ 32 bytes).
- **The tenant always comes from the signed token**, never from a request body or header. Every repository exposes only `tenantId`-scoped finders (`findByIdAndTenantId` …), so the filter cannot be forgotten.
- A resource from another organization returns **404** (not 403), so its existence is not revealed.
- **Brute-force protection:** 8 failed logins per email within 10 minutes returns `429`.
- **Registration** creates a new organization, and the registering user becomes its `ADMIN`.

### Roles

| Action | VIEWER | ANALYST | ADMIN |
| :--- | :---: | :---: | :---: |
| Read dashboard, findings, reports | ✅ | ✅ | ✅ |
| Add components, scan, upload | ❌ | ✅ | ✅ |
| Owner / workflow / campaign / comment / false positive | ❌ | ✅ | ✅ |
| **Accept risk**, change SLA deadline | ❌ | ❌ | ✅ |
| Teams, webhooks, members, SLA policy | ❌ | ❌ | ✅ |
| Delete systems, components, the organization | ❌ | ❌ | ✅ |

### Threat mitigations

| Threat | Mitigation |
| :--- | :--- |
| SSRF via git clone | Only `https://github.com\|gitlab.com\|bitbucket.org/owner/repo`; `protocol.file.allow=never`, `core.symlinks=false`, `GIT_TERMINAL_PROMPT=0`, `--` before the URL |
| SSRF via webhooks | HTTPS only; the host is resolved and loopback, private, link-local (169.254.x), CGNAT, ULA and multicast addresses are rejected; checked on save and again on delivery (DNS rebinding); redirects disabled |
| Zip-slip / zip-bomb | The normalized path must stay inside the work dir; limits of 500 MB unpacked and 50,000 files |
| Command injection | Scanners run through a `ProcessBuilder` argument list, **no shell**, with a timeout |
| CSV formula injection | Cells starting with `= + - @` get a `'` prefix |
| XSS in PDFs | All text is escaped before it goes into the XHTML |
| Error leakage | RFC 9457 `ProblemDetail` without stack traces |
| Transport | HSTS and TLS on Caddy; Supabase `sslmode=require`; CORS allows only the Vercel domain |

---

## 6. Scanning: from link to findings

```mermaid
sequenceDiagram
    autonumber
    participant UI as Console
    participant API as ComponentController / ScanController
    participant S as ScanService
    participant W as Worker (virtual thread)
    participant T as Scanners
    participant R as RemediationService
    UI->>API: add component (GitHub link) or upload folder/.zip
    API->>S: trigger() after the transaction commits
    S-->>UI: 202 Accepted {scanId}
    S->>W: submit (semaphore: max N concurrent)
    W->>W: /tmp/scans/{tenant}/{scan}: git clone --depth 1 or unzip
    W->>W: stack detection (pom.xml, package.json, *.sql, dbt, Airflow…)
    loop for each of the 5 scanners
        W->>T: CLI → JSON report
        T-->>W: normalized RawFindings
    end
    W->>W: FindingReconciler: dedup + SLA deadline
    W->>W: finally: delete the work dir
    W->>R: afterScan()
    R->>R: KEV/EPSS enrichment → priorities → webhooks
    UI->>API: status polling (every 4 s while scanning)
```

**Code sources:**

| Source | How | Note |
| :--- | :--- | :--- |
| **GitHub link** | `POST /api/systems/{id}/components` → the scan starts automatically | Public repos only (a private repo returns a clear message) |
| **Folder upload** | The browser picks a folder (`webkitdirectory`) and sends the files with their relative paths; the server packs them into a zip | `node_modules/`, `.git/`, `target/`, `dist/`, `.venv/`… are skipped |
| **.zip upload** | `POST /api/components/{id}/upload` | up to 100 MB |
| **Manual re-scan** | `POST /api/components/{id}/scans` | `202` + `scanId`; a second scan of the same component while one is running → `409` |
| **Scheduled scan** | `scanCadence = DAILY / WEEKLY` | background job, see [§13](#13-background-jobs) |

If a scanner fails or isn't installed, the scan finishes with the others and the error goes into `errorMessage`. A scan is `FAILED` only if no scanner succeeded or cloning failed. A platform restart marks interrupted scans as `FAILED`, so they never spin forever.

---

## 7. Free scanners

All tools are open source, bundled into the same Docker image as Spring Boot, and work on both `amd64` and `arm64`.

| Check | Commercial equivalent | Sfera uses | `category` |
| :--- | :--- | :--- | :--- |
| **SCA:** CVEs in dependencies (Maven, npm, pip, Go) | Black Duck | **Trivy** `fs` + **Grype** `dir:` | `SCA` |
| **Container & base image** | Prisma Cloud / Twistlock | Trivy misconfig on Dockerfiles + `trivy image` on every `FROM` image (up to 3) | `CONTAINER` |
| **IaC:** Terraform, Kubernetes, Helm | Prisma Cloud | Trivy misconfig | `IAC` |
| **SAST** | Coverity / Sonar | **Semgrep OSS** `p/default` + **Sfera rules** | `SAST` |
| **Secrets** | GitHub Advanced Security | **Gitleaks** + **TruffleHog** (verified live secret → CRITICAL) | `SECRET` |

**Sfera SQL / data-engineering rules** (`backend/src/main/resources/semgrep/sfera-rules.yml`):

| Rule | What it catches | Severity |
| :--- | :--- | :--- |
| `sfera.sql.grant-all-to-public` | `GRANT ALL … TO PUBLIC` | CRITICAL |
| `sfera.sql.password-in-ddl` | `CREATE USER … PASSWORD '…'` in a migration | HIGH |
| `sfera.sql.superuser-role` | an application role with `SUPERUSER` | HIGH |
| `sfera.sql.row-level-security-disabled` | RLS disabled (cross-tenant data leak) | HIGH |
| `sfera.data.ssl-disabled-connection` | `sslmode=disable`, `useSSL=false` | MEDIUM |
| `sfera.data.credentials-in-connection-string` | `postgres://user:pass@…` in code/config | HIGH |
| `sfera.data.dbt-hardcoded-password` | a password in `profiles.yml` without `env_var()` | HIGH |
| `sfera.python.sql-string-format` | SQL built with f-strings/`%`/`+` in ETL code | HIGH |

**Deliberately left out:**
- SonarQube Community, because it needs its own server and database, and Semgrep covers SAST.
- OWASP Dependency-Check, because it is slow, needs a ~2 GB NVD database and an API key, and Trivy and Grype cover SCA.

---

## 8. Deduplication and finding lifecycle

**Fingerprint** (unique per component):

```
SHA256(component_id | scanner | rule_id_or_CVE | file_path | package_name)
```

The line number is deliberately not part of the fingerprint, because it moves with every commit.

```mermaid
stateDiagram-v2
    [*] --> OPEN: new fingerprint<br/>first_seen = now, due = now + SLA
    OPEN --> OPEN: seen again<br/>only last_seen changes
    OPEN --> RESOLVED: missing from a new scan<br/>(only if that scanner ran)
    OPEN --> ACCEPTED_RISK: admin accepts the risk<br/>(reason + expiry date)
    OPEN --> FALSE_POSITIVE: analyst/admin<br/>(reason)
    ACCEPTED_RISK --> OPEN: expired or revoked
    ACCEPTED_RISK --> RESOLVED: code was fixed
    FALSE_POSITIVE --> OPEN: revoked
    FALSE_POSITIVE --> FALSE_POSITIVE: seen again (stays suppressed)
    RESOLVED --> OPEN: regression<br/>new first_seen, new SLA, workflow = TRIAGE
```

Rules (`FindingReconciler`: pure logic without a database, covered by tests):

1. **An existing open finding** only moves `last_seen_at`; `first_seen_at` and `due_date` are **not** reset.
2. **A new finding** gets `first_seen_at = now` and a `due_date` from the tenant's SLA policy.
3. **An open finding missing** from a new scan becomes `RESOLVED`, but **only if its scanner ran successfully**. A Semgrep crash never closes Semgrep findings.
4. **A resolved finding that comes back** is a regression: it reopens with a fresh SLA clock.
5. Duplicates inside one report (same rule, same file) collapse into a single finding.

Real-world check: a second scan of the same repo produced **0 new, 3,006 still open, 0 resolved**.

---

## 9. SLA policy

| Severity | Default deadline from `first_seen_at` |
| :--- | :--- |
| CRITICAL | 30 days |
| HIGH | 60 days |
| MEDIUM | 90 days |
| LOW | 120 days |

- An admin changes the windows per organization (`PUT /api/tenant/sla`). A lower severity may not have a shorter window than a higher one. Changes apply to **new** findings, because the clock has already started for existing ones.
- **SLA status** of an open finding:
  - `BREACHED`: `now > due_date`
  - `AT_RISK`: due within ≤ 7 days
  - `ON_TRACK`: otherwise
- **Exceptions** (`ACCEPTED_RISK`, `FALSE_POSITIVE`) do not count against the SLA.
- **Changing a single finding's deadline:** admin only, with a mandatory reason, at most 2 years after first detection; recorded in the audit trail.
- **SLA compliance %** on the dashboard: findings resolved within SLA (last 90 days) / (resolved + currently breached).

---

## 10. Risk-based prioritization and threat intelligence

Severity alone doesn't say how urgent something is. Sfera computes a **risk score of 0–100** (`PriorityEngine`):

| Factor | Contribution |
| :--- | :--- |
| Severity | CRITICAL 55 · HIGH 38 · MEDIUM 20 · LOW 8 |
| **CISA KEV** (actively exploited) | +25 |
| **FIRST EPSS** (probability of exploitation within 30 days) | + EPSS × 20 |
| Business criticality of the system | CRITICAL +10 · HIGH +6 · MEDIUM +2 |
| Secret | verified live +15 · others +5 |
| SLA state | BREACHED +8 · AT_RISK +4 |

**Priority:** `P1 ≥ 75` · `P2 ≥ 55` · `P3 ≥ 30` · `P4` otherwise. This is why, for example, **a HIGH with KEV outranks an ordinary CRITICAL**.

**Threat intel** (`ThreatIntelService`):
- **KEV:** the full CISA catalog is downloaded and kept in memory for 12 h.
- **EPSS:** the FIRST API, queried in batches of 80 CVEs; results are cached per CVE in the `threat_intel` table for 24 h.
- Only findings whose `rule_id` looks like `CVE-YYYY-NNNN` are enriched.
- Runs after every scan and once a day. If a feed is unavailable, the platform keeps working with the last cache.

Priorities are recomputed after scans, after any change to a finding or to a system's criticality, and daily (because SLA state depends on time).

---

## 11. Remediation features

Every operation is tenant-isolated, role-checked and written to the audit trail.

| # | Feature | Operations | Description |
| :-: | :--- | :--- | :--- |
| R1 | **P1–P4 priority** | read, sort, filter | [§10](#10-risk-based-prioritization-and-threat-intelligence); the findings list is sorted by priority by default |
| R2 | **Threat intelligence** | automatic | CISA KEV 🔥 and EPSS on every CVE finding |
| R3 | **Assignment** | update, bulk | Owner (an organization member) and team; "My work" and "Unassigned" filters |
| R4 | **Workflow** | update, bulk | `TRIAGE → CONFIRMED → IN_PROGRESS → READY_FOR_RETEST`; a re-scan confirms the fix |
| R5 | **Risk acceptance** | create, revoke, bulk | Admin only, mandatory reason, expires within ≤ 365 days; reopens automatically |
| R6 | **False positive** | create, revoke, bulk | Mandatory reason; stays suppressed in all future scans |
| R7 | **SLA deadline change** | update | Admin only, reason, audited |
| R8 | **Comments & timeline** | create, read, delete | Every change is logged as an event; a comment can be deleted by its author or an admin |
| R9 | **Bulk actions** | up to 500 findings | assign, workflow, campaign, accept risk, false positive, reopen |
| R10 | **Campaigns** | CRUD | Goal, owner, target date, status; progress = (fixed + exceptions) / total; "Overdue" flag |
| R11 | **Teams** | CRUD | A team owns systems; shows workload and SLA breaches per team |
| R12 | **Saved views** | CRUD | Private filter combinations per user (max 50) |
| R13 | **Webhook notifications** | CRUD + test | [§12](#12-notifications-webhooks) |
| R14 | **Scheduled scans** | update | Per component: manual, daily, weekly |
| R15 | **CSV export** | read | Current filter, ≤ 50,000 rows, formula-injection safe |
| R16 | **Danger zone** | delete | An admin types the organization slug to delete it permanently; user accounts are kept |

### Example remediation flow

```mermaid
flowchart LR
    A["Scan finds<br/>CVE-2021-44228"] --> B["KEV + EPSS 0.99<br/>→ P1, 30-day deadline"]
    B --> C["Slack webhook:<br/>new critical finding"]
    C --> D["Analyst: owner = Luka,<br/>campaign 'Q1 clean-up',<br/>workflow CONFIRMED"]
    D --> E["Dev upgrades log4j to 2.17.1<br/>workflow READY_FOR_RETEST"]
    E --> F["Re-scan: finding is gone<br/>→ RESOLVED"]
    F --> G["Campaign progresses,<br/>MTTR and SLA % on the dashboard"]
```

---

## 12. Notifications (webhooks)

| Event | When it fires |
| :--- | :--- |
| `FINDING_CRITICAL` | A scan found new CRITICAL or KEV findings |
| `SLA_BREACHED` | A deadline passed (once per finding; batched per organization) |
| `RISK_ACCEPTED` | An admin accepted a risk |
| `SCAN_COMPLETED` / `SCAN_FAILED` | A scan finished |

**Payload:**

```json
{
  "text": "[Sfera · Acme Fintech] 2 new critical / actively exploited finding(s) in payments-api",
  "event": "FINDING_CRITICAL",
  "tenant": { "id": "…", "name": "Acme Fintech" },
  "occurredAt": "2026-11-28T16:49:32Z",
  "data": { "component": "payments-api", "findings": [ … ] }
}
```

- The `text` field makes the payload compatible with Slack/Teams incoming webhooks.
- The header `X-Sfera-Signature: sha256=<HMAC-SHA256(secret, body)>` lets the receiver verify the origin. `X-Sfera-Event` carries the event type.
- The signing secret (`whsec_…`) is shown **only once**, on creation.
- Delivery is asynchronous, with an 8 s timeout and no redirect following. The last status (`HTTP 200` / error) is visible in settings, and the **Test** button sends a sample event.

---

## 13. Background jobs

`@EnableScheduling` on `SferaApplication`. All jobs are idempotent (safe to re-run).

| Job | Interval | What it does |
| :--- | :--- | :--- |
| `expireRiskAcceptances` | 15 min | Expired `ACCEPTED_RISK` → `OPEN`, plus an event in the timeline |
| `notifySlaBreaches` | 30 min | Newly breached deadlines → `SLA_BREACHED` webhook, `breach_notified = true` |
| `runScheduledScans` | 10 min | `DAILY`/`WEEKLY` components whose last scan is old enough |
| `refreshIntelAndPriorities` | 1 min after start, then every 24 h | KEV/EPSS for every tenant + priority recompute |
| `recoverInterruptedScans` | on startup | `QUEUED`/`RUNNING` after a restart → `FAILED` |

---

## 14. Reporting: dashboard, PDF, CSV, audit

**Dashboard:**
- KPIs: open findings, SLA breached, SLA compliance %, MTTR.
- Focus strip: P1, KEV, "assigned to me", exceptions.
- Severity distribution and a 30-day trend (new / resolved / backlog).
- SLA donut, distribution by scanner and by category.
- Riskiest systems (risk score 0–100), recent scans and components that need attention.

**PDF (OpenHTMLToPDF):**
- Branded with the Sfera logo (embedded as a data URI).
- Available per **system** and per **scan**, with KPIs, SLA policy, components, open findings by priority (up to 250) and recent scans.

**CSV:** export of the current findings filter, including priority, KEV/EPSS, workflow and owner fields.

**Audit trail:** login, organization creation, systems and components, uploads, scans, SLA policy, members, teams, campaigns, webhooks, exceptions, deadline changes, bulk actions and exports.

---

## 15. Frontend console

| Page | What you do there |
| :--- | :--- |
| **Login** | Animated orbital emblem with the Sfera logo; sign in, new organization, organization picker, demo accounts |
| **Dashboard** | Posture overview; links straight into filtered findings |
| **Systems / System detail** | System CRUD (team, criticality); components; add via GitHub link, folder or `.zip`; manual scan; PDF |
| **Findings** | TanStack table with filters (priority, KEV, owner, severity, SLA, workflow, scanner, category, type, system, component, campaign, status), server-side sorting and pagination, a bulk bar, saved views and CSV export. Clicking a row opens the finding panel with every action and the timeline. |
| **Campaigns** | Campaign CRUD with progress rings |
| **Scans** | Scan history, live status, per-scanner results, PDF per scan |
| **Settings** | Organization, SLA policy, members and roles, teams, webhooks, audit trail, danger zone |

**Technical details:**
- Filters live in the URL, so a link can be shared and the browser's back button works.
- Pages are lazy-loaded.
- The light theme is the default (light-grey background, lime accent); a dark theme is optional.
- The font is Montserrat.
- Icons: SVG/PNG favicon, apple-touch icon and a PWA manifest.

---

## 16. REST API

All routes except `/api/auth/login`, `/api/auth/register`, `/api/auth/demo-accounts` and `/actuator/health` require `Authorization: Bearer <JWT>`.

| Area | Method and path | Role |
| :--- | :--- | :--- |
| Auth | `POST /api/auth/login` · `POST /api/auth/register` · `POST /api/auth/switch-tenant` · `GET /api/auth/me` | — |
| Systems | `GET/POST /api/systems` · `GET/PUT/DELETE /api/systems/{id}` | read / ANALYST / ADMIN to delete |
| Components | `GET /api/components` · `GET/POST /api/systems/{id}/components` · `PUT/DELETE /api/components/{id}` · `POST /api/components/{id}/upload` | ANALYST |
| Scans | `POST /api/components/{id}/scans` (**202**) · `GET /api/scans` · `GET /api/scans/{id}` | ANALYST |
| Findings | `GET /api/findings` · `GET /api/findings/{id}` · `GET /api/findings/export.csv` · `PATCH /api/findings/{id}` | read / ANALYST |
| Exceptions | `POST /api/findings/{id}/accept-risk` (ADMIN) · `POST …/false-positive` · `POST …/reopen` · `PUT …/due-date` (ADMIN) | |
| Timeline | `GET /api/findings/{id}/activity` · `POST …/comments` · `DELETE …/comments/{cid}` | |
| Bulk | `POST /api/findings/bulk` | ANALYST (ADMIN to accept risk) |
| Campaigns | `GET/POST /api/campaigns` · `GET/PUT/DELETE /api/campaigns/{id}` | ANALYST / ADMIN to delete |
| Teams | `GET/POST /api/teams` · `PUT/DELETE /api/teams/{id}` | ADMIN for changes |
| Views | `GET/POST /api/views` · `PUT/DELETE /api/views/{id}` | view owner |
| Webhooks | `GET/POST /api/webhooks` · `PUT/DELETE /api/webhooks/{id}` · `POST /api/webhooks/{id}/test` | ADMIN |
| Organization | `GET/PUT/DELETE /api/tenant` · `PUT /api/tenant/sla` · `GET/POST /api/tenant/members` · `PATCH/DELETE /api/tenant/members/{id}` · `GET /api/tenant/audit` | ADMIN for changes |
| Reports | `GET /api/reports/systems/{id}.pdf` · `GET /api/reports/scans/{id}.pdf` | read |
| Dashboard | `GET /api/dashboard` | read |

**Filters for `GET /api/findings`** (repeatable parameters are multi-select):
- `severity`, `sla`, `scanner`, `category`, `priority`, `workflow`, `componentType`, `componentId`
- `systemId`, `teamId`, `campaignId`, `scanId`
- `kev=true`
- `assignee=me|none|<userId>`
- `status=OPEN|EXCEPTIONS|RESOLVED|ALL`
- `q` (search)
- `sort=priority|severity|dueDate|…`, `dir`, `page`, `size`

Errors are returned as RFC 9457 `application/problem+json`.

---

## 17. Database

Migrations are managed by Flyway (`backend/src/main/resources/db/migration`); Hibernate only runs `validate`.

| Migration | Contents |
| :--- | :--- |
| `V1__init.sql` | tenants, app_users, memberships, systems, components, scans, findings, audit_events |
| `V2__remediation_workflow.sql` | teams, campaigns, finding_activity, saved_views, webhooks, threat_intel; new columns on findings (workflow, assignee, team, campaign, kev, epss, priority, exceptions, `breach_notified`), systems (`team_id`) and components (`scan_cadence`) |

**Key indexes:**
- `(tenant_id, status, severity)`, `(tenant_id, due_date)`, `(tenant_id, priority_score DESC)`
- `(component_id, fingerprint)` UNIQUE
- `assignee_id`, `campaign_id`

Every tenant table has a `tenant_id` with `ON DELETE CASCADE`, so deleting an organization removes all of its data.

---

## 18. Configuration and operations

**Backend (`deploy/.env` on the VM):**

| Variable | Example / meaning |
| :--- | :--- |
| `SUPABASE_DB_URL` | `jdbc:postgresql://aws-0-eu-central-1.pooler.supabase.com:5432/postgres?sslmode=require` |
| `SUPABASE_DB_USER` / `SUPABASE_DB_PASSWORD` | `postgres.<project-ref>` / secret |
| `JWT_SECRET` | ≥ 48 random bytes (`openssl rand -base64 48`) |
| `FRONTEND_ORIGINS` | `https://sfera-security.vercel.app` (CORS) |
| `SCAN_MAX_CONCURRENT`, `SCAN_TIMEOUT_MINUTES` | 1, 15 |
| `SFERA_SEED_DEMO` | `true` = demo organizations on an empty database (turn off in production) |

**Frontend:** `VITE_API_BASE_URL=https://sfera.138-2-169-195.sslip.io` (Vercel project env).

**Redeploy:**

```bash
# backend (from a local machine)
git archive --format=tar HEAD backend deploy | gzip | ssh ubuntu@138.2.169.195 \
  'rm -rf ~/sfera/backend && tar xzf - -C ~/sfera && cd ~/sfera/deploy \
   && docker build -t sfera-backend:latest ../backend && docker compose up -d --no-build'

# frontend
cd frontend && vercel deploy --prod
```

**Monitoring:**
- `/actuator/health` (liveness/readiness) is also used by the Docker HEALTHCHECK.
- Logs: `docker logs sfera-api`.
- Memory: the API idles at ~300 MB; the container limit is 2.5 GB because of the scanners.
- The first scan after a deploy takes longer (~5–9 min on 1 OCPU) because Trivy and Grype download their vulnerability databases into `/data/cache`.

---

## 19. Testing

```bash
cd backend && mvn test        # 23 tests
cd frontend && npm run build  # TypeScript check + production build
```

| Test | Covers |
| :--- | :--- |
| `FindingReconcilerTest` | New finding and SLA deadline, keeping `first_seen`/`due_date`, resolving only for scanners that ran, collapsing duplicates, regression, fingerprint stability, SLA status boundaries |
| `ScannerParsersTest` | Parsers for Trivy (vuln, misconfig, base image), Grype, Semgrep (Sfera severity), Gitleaks, TruffleHog (NDJSON); `FROM` parser; repo allow-list; zip-slip; stack detection |
| `RemediationRulesTest` | KEV HIGH > plain CRITICAL; criticality and breached SLA raise priority; false positives persist across scans; accepted risk resolves when the code is fixed; regression resets the workflow; webhook SSRF protection; CSV formula injection |

Beyond the unit tests, the following was verified locally and on the live environment:
- real scans of public vulnerable repos with all 5 tools (3,006 findings) and deduplication on re-scan (0 new);
- tenant isolation (`403` / `404`) and every CRUD operation with its role checks;
- a signed webhook delivery (`HTTP 200`) and PDF rendering.

---

## 20. Limitations and roadmap

| Topic | Status |
| :--- | :--- |
| **Private repositories** | Only public repos are cloned; use a folder upload for a private one. Plan: a read-only GitHub token per organization, encrypted in the database. |
| **EASM** (external attack surface) | Plan: an `EXTERNAL_ASSET` component type (domain/IP) scanned with `nuclei` / `subfinder` / `httpx`. |
| **Ticketing** | Plan: two-way sync with Jira / GitHub Issues. |
| **AI assistant** | Plan: finding explanations, fix suggestions and an executive summary via the Claude API. |
| **Scheduled reports** | Plan: a weekly PDF by email. |
| **Scaling** | Today: one process, a semaphore, the Supabase pooler. For more volume: a separate worker container, a job queue (e.g. Postgres `SKIP LOCKED`) and multiple instances. |
| **Secret history** | `--depth 1` only sees the latest commit; scanning the full history needs a full clone (slower). |
