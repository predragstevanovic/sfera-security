# Sfera Security

**Multi-tenant Application Security Posture Management (ASPM) and vulnerability remediation tracking.**

Organizations (tenants) register their **Systems** and the **Components** inside them (application repos, SQL/DDL databases, data-engineering pipelines). Linking a GitHub repository or uploading a folder / `.zip` starts a scan automatically with five free, open-source scanners. Findings are normalized into one model and deduplicated across scans. Each one gets an SLA deadline (Critical 30d · High 60d · Medium 90d · Low 120d), and you can export a branded PDF report in one click.

> 📐 Full architecture and feature documentation: **[SYSTEM_DESIGN.md](SYSTEM_DESIGN.md)**
>
> **Live console:** https://sfera-security.vercel.app · **API:** https://sfera.138-2-169-195.sslip.io ([health](https://sfera.138-2-169-195.sslip.io/actuator/health))

| Layer | Stack | Hosting |
| --- | --- | --- |
| Console | React 19, TypeScript, Vite 7, Tailwind CSS 4, TanStack Table/Query, Recharts | Vercel |
| API + scan worker | Java 21, Spring Boot 4.0 (Web MVC, Data JPA, Security, OAuth2 resource server), Flyway | Oracle Cloud (ARM VM, Docker, Caddy TLS) |
| Database | PostgreSQL | Supabase |
| Scanners | Trivy, Grype, Semgrep OSS (+ Sfera SQL/Data rules), Gitleaks, TruffleHog | bundled in the API image |

## Free scanner stack

| Check | Replaces | Sfera uses | Category |
| --- | --- | --- | --- |
| SCA (Maven, npm, pip, Go) | Black Duck | Trivy `fs` + Grype `dir:` | `SCA` |
| Container & base image | Prisma Cloud / Twistlock | Trivy misconfig on Dockerfiles + `trivy image` on every `FROM` image | `CONTAINER` |
| IaC | Prisma Cloud | Trivy misconfig (Terraform, K8s, Helm) | `IAC` |
| SAST | Coverity / Sonar | Semgrep OSS `p/default` + `sfera-rules.yml` (GRANT ALL TO PUBLIC, passwords in DDL, SUPERUSER, RLS disabled, `sslmode=disable`, credentials in connection strings / dbt profiles, SQL f-strings in ETL) | `SAST` |
| Secrets | GitHub Advanced Security | Gitleaks + TruffleHog (verified live secrets → CRITICAL) | `SECRET` |

## Core rules

- **Tenant isolation:** the tenant comes only from the signed JWT, and every query filters by `tenant_id`.
- **Fingerprint:** `SHA256(component_id | scanner | rule_or_cve | file_path | package)`.
- **Dedup:**
  - Seen again: only `last_seen_at` moves.
  - New: `first_seen_at = now`, and `due_date` comes from the tenant SLA.
  - Missing from a new scan: `RESOLVED`, but only if that scanner ran successfully.
  - Reappearing: reopened with a fresh SLA clock.
- **SLA status:** `BREACHED` (past due) · `AT_RISK` (≤ 7 days) · `ON_TRACK`.
- **Async scans:**
  - `POST /api/components/{id}/scans` returns `202 Accepted` + `scanId`.
  - Work happens in `/tmp/scans/{tenantId}/{scanId}`, which is always deleted in `finally`.
- **Source safety:**
  - Only public HTTPS repos on github.com / gitlab.com / bitbucket.org are cloned.
  - Zip-slip and zip-bomb protection.
  - Scanners run via `ProcessBuilder` (no shell) with timeouts.
- **Fix vulnerability** (`com.sferasecurity.platform.fix`):
  - `GET /api/findings/{id}/fix` returns a fix plan. Dependency findings (SCA with a fixed version) get an automatic patch: the version is rewritten in `pom.xml`, `package.json`, `requirements*.txt`, `go.mod` or `build.gradle` (lockfiles map to their manifest) and returned as a unified diff. Everything else (SAST, secrets, IaC, container, transitive deps) gets step-by-step guidance.
  - The GitHub token is used only by organizations administered by an email in `SFERA_FIX_TRUSTED_ADMINS` (fix PRs and scanning private github.com repos); everyone else, including the public demo orgs, stays public-only.
  - `POST /api/findings/{id}/fix` with `{"mode":"PULL_REQUEST"}` opens a GitHub PR (needs `SFERA_GITHUB_TOKEN`; directly when the token can push, otherwise in a fork on the token owner's account; transitive deps are pinned via npm overrides / Maven dependencyManagement), or `{"mode":"MANUAL"}` to fix it yourself. Both move the finding to *In progress* and log it to activity and audit. Only a re-scan resolves the finding.

## Run locally

```bash
# database
docker run -d --name sfera-pg -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=sfera -p 5432:5432 postgres:16-alpine

# API (JDK 21) — or build the full image with scanners: docker build -t sfera-backend backend
cd backend && mvn spring-boot:run     # http://localhost:8080, demo data seeded on first start

# console
cd frontend && cp .env.example .env.local && npm install && npm run dev   # http://localhost:5173
```

Demo accounts (password `SferaDemo!2026`):
- `ciso@sfera.demo`: admin in all three organizations
- `analyst@acme.demo`: analyst at Acme Fintech
- `viewer@helios.demo`: read-only at Helios Health

## Tests

```bash
cd backend && mvn test     # dedup + SLA rules, all five parsers, zip-slip, repo allow-list, stack detection
cd frontend && npm run build
```

## Deploy

- **API:** `deploy/docker-compose.yml` on the OCI VM (ARM64), next to the existing gateway.
  - It joins the existing Caddy network (`deploy_default`).
  - `deploy/Caddyfile.sfera` adds the HTTPS site, and `caddy reload` applies it without downtime.
  - Supabase is reached through the session pooler (`aws-0-eu-central-1.pooler.supabase.com:5432`, IPv4, TLS).
- **Console:** Vercel project `sfera-security`, deployed from `frontend/` with `vercel deploy --prod`. `VITE_API_BASE_URL` is stored in the project settings.
- **Secrets:** only in `deploy/.env` on the VM and in Vercel project settings, never in git.
