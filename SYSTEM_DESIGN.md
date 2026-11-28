# Sfera Security — System Design

> **Konzola:** https://sfera-security.vercel.app · **API:** https://sfera.138-2-169-195.sslip.io · **Health:** [`/actuator/health`](https://sfera.138-2-169-195.sslip.io/actuator/health)
>
> Dijagrami su u Mermaid formatu; GitHub ih crta automatski.

---

## Sadržaj

1. [Šta je Sfera Security](#1-šta-je-sfera-security)
2. [Arhitektura na jednoj slici](#2-arhitektura-na-jednoj-slici)
3. [Deployment topologija](#3-deployment-topologija)
4. [Domenski model](#4-domenski-model)
5. [Multi-tenant izolacija i bezbednost](#5-multi-tenant-izolacija-i-bezbednost)
6. [Skeniranje: od linka do nalaza](#6-skeniranje-od-linka-do-nalaza)
7. [Besplatni skeneri](#7-besplatni-skeneri)
8. [Deduplikacija i životni ciklus nalaza](#8-deduplikacija-i-životni-ciklus-nalaza)
9. [SLA politika](#9-sla-politika)
10. [Prioritizacija po riziku i threat intelligence](#10-prioritizacija-po-riziku-i-threat-intelligence)
11. [Remediation funkcionalnosti](#11-remediation-funkcionalnosti)
12. [Notifikacije (webhooks)](#12-notifikacije-webhooks)
13. [Pozadinski poslovi](#13-pozadinski-poslovi)
14. [Izveštaji: dashboard, PDF, CSV, audit](#14-izveštaji-dashboard-pdf-csv-audit)
15. [Frontend konzola](#15-frontend-konzola)
16. [REST API](#16-rest-api)
17. [Baza podataka](#17-baza-podataka)
18. [Konfiguracija i operacije](#18-konfiguracija-i-operacije)
19. [Testiranje](#19-testiranje)
20. [Ograničenja i roadmap](#20-ograničenja-i-roadmap)

---

## 1. Šta je Sfera Security

Sfera Security je **multi-tenant ASPM** (Application Security Posture Management) i **vulnerability remediation tracking** platforma.

Organizacija (tenant) registruje **sisteme** (proizvode) i njihove **komponente**: aplikativne repozitorijume, SQL/DDL baze i data-engineering pajplajne. Kada se doda GitHub link ili uploaduje folder/`.zip`, Sfera automatski pokreće pet besplatnih skenera, a rezultate:

- normalizuje u jedinstven model nalaza,
- deduplikuje kroz skenove,
- svakom nalazu dodeli SLA rok i prioritet po stvarnom riziku,
- vodi kroz ceo tok popravke (vlasnik, workflow, izuzeci, kampanje),
- prikazuje na dashboardu i izvozi kao PDF/CSV.

**Ključna ideja:** od hiljada nalaza tim treba da zna *šta prvo da popravi*. Na živim podacima, od 3034 otvorena nalaza samo **6 je P1**, npr. Log4Shell (CISA KEV, EPSS 0.99999).

---

## 2. Arhitektura na jednoj slici

```mermaid
flowchart LR
    U["👤 Korisnik<br/>(browser)"] -->|HTTPS| V["React konzola<br/>Vercel CDN"]
    V -->|"REST + JWT<br/>HTTPS"| C["Caddy 2<br/>TLS · HSTS"]
    subgraph OCI["☁️ Oracle Cloud VM · ARM64 · Docker"]
        C --> API["Spring Boot 4 API<br/>+ scan worker"]
        API --> SC["Skeneri (CLI)<br/>Trivy · Grype · Semgrep<br/>Gitleaks · TruffleHog"]
        API --> FS[("/data<br/>upload + vuln DB cache")]
        API --> TMP[("/tmp/scans<br/>radni folder, briše se")]
    end
    API -->|"JDBC + TLS<br/>session pooler :5432"| DB[("Supabase<br/>PostgreSQL")]
    API -->|git clone --depth 1| GH["GitHub / GitLab /<br/>Bitbucket (javni repo)"]
    API -->|feed| TI["CISA KEV<br/>FIRST EPSS"]
    API -->|"POST potpisan HMAC"| WH["Slack / Teams /<br/>SIEM webhook"]
```

| Sloj | Tehnologija | Gde radi |
| :--- | :--- | :--- |
| Konzola | React 19, TypeScript, Vite 7, Tailwind CSS 4, TanStack Query/Table, Recharts, Montserrat | Vercel (statički SPA) |
| API + worker | Java 21, Spring Boot 4.0 (Web MVC, Data JPA, Security, OAuth2 Resource Server), Flyway, virtuelni thread-ovi | OCI VM, Docker kontejner `sfera-api` |
| Reverse proxy | Caddy 2 (automatski Let's Encrypt sertifikat preko sslip.io) | Isti VM, deljen sa AetherGate |
| Baza | PostgreSQL | Supabase (eu-central-1), preko session pooler-a |
| Skeneri | Trivy, Grype, Semgrep OSS, Gitleaks, TruffleHog | U istom Docker image-u kao API |
| PDF | OpenHTMLToPDF (XHTML + CSS → PDF) | U API-ju |

**Zašto jedan proces za API i worker?** Na jednom VM-u to je najjednostavnije i najjeftinije. Skenovi se ipak izvršavaju **asinhrono**: API vraća `202 Accepted` za nekoliko milisekundi, a rad ide na virtuelnom thread-u. Broj istovremenih skenera ograničava semafor (`SCAN_MAX_CONCURRENT`).

---

## 3. Deployment topologija

```mermaid
flowchart TB
    subgraph VM["OCI VM 138.2.169.195 · Ubuntu · aarch64 · 6 GB"]
        subgraph NET["Docker mreža deploy_default"]
            CADDY["caddy:2-alpine<br/>:80 / :443"]
            AG["aethergate-backend<br/>(drugi projekat)"]
            SF["sfera-api<br/>mem limit 2.5 GB"]
        end
        VOL[("volume sfera_data<br/>/data")]
    end
    CADDY -->|"138-2-169-195.sslip.io"| AG
    CADDY -->|"sfera.138-2-169-195.sslip.io"| SF
    SF --- VOL
```

- **Deljen VM.** Sfera radi pored AetherGate API-ja. Pridružuje se postojećoj Docker mreži `deploy_default`, a postojeći Caddy dobija dodatni site blok (`deploy/Caddyfile.sfera`). Promena se primenjuje sa `caddy reload`, bez restarta, pa AetherGate ne pada.
- **Domen.** `sfera.138-2-169-195.sslip.io` je "magični" DNS koji se razrešava na IP VM-a, pa Caddy sam dobija TLS sertifikat.
- **Baza.** Supabase projekat je kreiran kroz Vercel integraciju. VM nema IPv6, pa se konekcija ostvaruje preko **session pooler-a** (`aws-0-eu-central-1.pooler.supabase.com:5432`, IPv4, `sslmode=require`).
- **Frontend.** Vercel projekat `sfera-security`, deploy preko CLI-ja. `VITE_API_BASE_URL` je u podešavanjima projekta, a `vercel.json` radi SPA routing i postavlja security header-e.
- **Tajne.** Samo u `~/sfera/deploy/.env` na VM-u (chmod 600) i u Vercel podešavanjima, nikad u git-u.

---

## 4. Domenski model

```mermaid
erDiagram
    TENANT ||--o{ MEMBERSHIP : ima
    APP_USER ||--o{ MEMBERSHIP : "član u"
    TENANT ||--o{ TEAM : ima
    TENANT ||--o{ SYSTEM : ima
    TEAM |o--o{ SYSTEM : "vlasnik"
    SYSTEM ||--o{ COMPONENT : sadrži
    COMPONENT ||--o{ SCAN : skenira
    COMPONENT ||--o{ FINDING : ima
    TENANT ||--o{ CAMPAIGN : vodi
    CAMPAIGN |o--o{ FINDING : grupiše
    APP_USER |o--o{ FINDING : "zadužen"
    FINDING ||--o{ FINDING_ACTIVITY : "timeline"
    TENANT ||--o{ WEBHOOK : konfiguriše
    TENANT ||--o{ AUDIT_EVENT : beleži
    APP_USER ||--o{ SAVED_VIEW : čuva
    FINDING }o..o| THREAT_INTEL : "CVE → KEV/EPSS"
```

| Entitet | Uloga | Važna polja |
| :--- | :--- | :--- |
| **Tenant** | Organizacija, granica izolacije | `slug`, SLA dani po severity-ju |
| **AppUser / Membership** | Korisnik i njegova uloga u svakoj organizaciji | `role`: `ADMIN` / `ANALYST` / `VIEWER` |
| **System** | Proizvod / aplikacija | `businessCriticality`, `owner`, `teamId` |
| **Component** | Repo ili upload unutar sistema | `componentType` (`APPLICATION`, `DATABASE`, `DATA_PIPELINE`), `languageStack`, `detectedStack`, `sourceType` (`GITHUB`/`ARCHIVE`), `scanCadence` |
| **Scan** | Jedno izvršavanje skenera | `status` (`QUEUED`→`RUNNING`→`COMPLETED`/`FAILED`), brojevi novih/otvorenih/rešenih, sažetak po skeneru |
| **Finding** | Normalizovan, deduplikovan nalaz | `fingerprint`, `scanner`, `category`, `severity`, `status`, `workflow`, `priority`, `kev`, `epss`, `dueDate`, `assigneeId`, `campaignId` … |
| **FindingActivity** | Komentari i događaji na nalazu | `kind`: `COMMENT` / `EVENT` |
| **Team, Campaign, SavedView, Webhook** | Remediation organizacija | videti [§11](#11-remediation-funkcionalnosti) |
| **ThreatIntel** | Globalni keš po CVE-u (nije tenant podatak) | `kev`, `kevAdded`, `epss`, `percentile` |
| **AuditEvent** | Ko je šta uradio i kada | `action`, `actorEmail`, `details` |

---

## 5. Multi-tenant izolacija i bezbednost

### Autentikacija

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Sfera API
    participant D as PostgreSQL
    B->>A: POST /api/auth/login {email, password}
    A->>D: user + memberships
    A->>A: BCrypt(11) provera (uvek se izvršava, i za nepostojeći email)
    A-->>B: JWT (HS256, 8h) + lista organizacija
    Note over B: više organizacija → ekran za izbor
    B->>A: POST /api/auth/switch-tenant {tenantId}
    A->>D: da li je član te organizacije?
    A-->>B: novi JWT sa tid=tenantId, role=…
```

- **JWT claim-ovi:** `sub` (userId), `email`, `name`, **`tid` (tenant)**, **`role`**. Potpisuje ih server tajnom `JWT_SECRET` (≥ 32 bajta).
- **Tenant uvek dolazi iz potpisanog tokena**, nikad iz tela zahteva ili header-a. Svaki repozitorijum ima samo metode sa `tenantId` (`findByIdAndTenantId` …), pa je nemoguće "zaboraviti" filter.
- Resurs iz tuđe organizacije vraća **404** (ne 403), da se ne otkrije njegovo postojanje.
- **Brute-force zaštita:** 8 neuspelih prijava po email-u u 10 minuta daje `429`.
- **Registracija** kreira novu organizaciju, a registrovani korisnik postaje njen `ADMIN`.

### Uloge

| Akcija | VIEWER | ANALYST | ADMIN |
| :--- | :---: | :---: | :---: |
| Čitanje dashboarda, nalaza, izveštaja | ✅ | ✅ | ✅ |
| Dodavanje komponenti, skeniranje, upload | ❌ | ✅ | ✅ |
| Owner / workflow / kampanja / komentar / false positive | ❌ | ✅ | ✅ |
| **Prihvatanje rizika**, promena SLA roka | ❌ | ❌ | ✅ |
| Timovi, webhooks, članovi, SLA politika | ❌ | ❌ | ✅ |
| Brisanje sistema, komponenti, organizacije | ❌ | ❌ | ✅ |

### Odbrana od napada

| Pretnja | Zaštita |
| :--- | :--- |
| SSRF preko git clone | Samo `https://github.com\|gitlab.com\|bitbucket.org/owner/repo`; `protocol.file.allow=never`, `core.symlinks=false`, `GIT_TERMINAL_PROMPT=0`, `--` pre URL-a |
| SSRF preko webhook-a | Samo HTTPS; DNS se razrešava i odbijaju se loopback, privatni, link-local (169.254.x), CGNAT, ULA i multicast; provera i pri čuvanju i pri slanju (DNS rebinding); redirect-i isključeni |
| Zip-slip / zip-bomb | Normalizacija putanje mora ostati u radnom folderu; limit 500 MB raspakovano i 50 000 fajlova |
| Command injection | Skeneri se pokreću preko `ProcessBuilder` liste argumenata, **bez shell-a**, sa timeout-om |
| CSV formula injection | Ćelije koje počinju sa `= + - @` dobijaju prefiks `'` |
| XSS u PDF-u | Sav tekst se escape-uje pre ubacivanja u XHTML |
| Curenje grešaka | RFC 9457 `ProblemDetail` bez stack trace-a |
| Transport | HSTS, TLS na Caddy-ju; Supabase `sslmode=require`; CORS dozvoljava samo Vercel domen |

---

## 6. Skeniranje: od linka do nalaza

```mermaid
sequenceDiagram
    autonumber
    participant UI as Konzola
    participant API as ComponentController / ScanController
    participant S as ScanService
    participant W as Worker (virtuelni thread)
    participant T as Skeneri
    participant R as RemediationService
    UI->>API: dodaj komponentu (GitHub link) ili upload foldera/.zip
    API->>S: trigger() posle commit-a transakcije
    S-->>UI: 202 Accepted {scanId}
    S->>W: submit (semafor: max N istovremeno)
    W->>W: /tmp/scans/{tenant}/{scan}: git clone --depth 1 ili raspakivanje
    W->>W: detekcija stack-a (pom.xml, package.json, *.sql, dbt, Airflow…)
    loop za svaki od 5 skenera
        W->>T: CLI → JSON izveštaj
        T-->>W: normalizovani RawFinding-i
    end
    W->>W: FindingReconciler: dedup + SLA rok
    W->>W: finally: brisanje radnog foldera
    W->>R: afterScan()
    R->>R: KEV/EPSS obogaćivanje → prioriteti → webhook-ovi
    UI->>API: polling statusa (4 s dok skenira)
```

**Izvori koda:**

| Izvor | Kako | Napomena |
| :--- | :--- | :--- |
| **GitHub link** | `POST /api/systems/{id}/components` → scan kreće automatski | Samo javni repo (privatan vraća jasnu poruku) |
| **Upload foldera** | Browser bira folder (`webkitdirectory`), šalje fajlove + relativne putanje; server ih pakuje u zip | `node_modules/`, `.git/`, `target/`, `dist/`, `.venv/`… se preskaču |
| **Upload .zip** | `POST /api/components/{id}/upload` | do 100 MB |
| **Ručni re-scan** | `POST /api/components/{id}/scans` | `202` + `scanId`; drugi scan iste komponente dok prvi traje → `409` |
| **Zakazani scan** | `scanCadence = DAILY / WEEKLY` | pozadinski posao, videti [§13](#13-pozadinski-poslovi) |

Ako neki skener padne ili nije instaliran, scan se završava sa ostalima, a greška ide u `errorMessage`. Scan je `FAILED` samo ako nijedan skener nije uspeo ili kloniranje nije uspelo. Restart platforme prekinute skenove označava kao `FAILED`, da ne vise zauvek.

---

## 7. Besplatni skeneri

Svi alati su open-source, ugrađeni u isti Docker image kao Spring Boot i rade za `amd64` i `arm64`.

| Tip provere | Komercijalni ekvivalent | Sfera koristi | `category` |
| :--- | :--- | :--- | :--- |
| **SCA:** CVE u zavisnostima (Maven, npm, pip, Go) | Black Duck | **Trivy** `fs` + **Grype** `dir:` | `SCA` |
| **Container & base image** | Prisma Cloud / Twistlock | Trivy misconfig na Dockerfile-u + `trivy image` na svakom `FROM` image-u (do 3) | `CONTAINER` |
| **IaC:** Terraform, Kubernetes, Helm | Prisma Cloud | Trivy misconfig | `IAC` |
| **SAST** | Coverity / Sonar | **Semgrep OSS** `p/default` + **Sfera pravila** | `SAST` |
| **Tajne** | GitHub Advanced Security | **Gitleaks** + **TruffleHog** (verifikovana živa tajna → CRITICAL) | `SECRET` |

**Sfera SQL / Data Engineering pravila** (`backend/src/main/resources/semgrep/sfera-rules.yml`):

| Pravilo | Šta hvata | Severity |
| :--- | :--- | :--- |
| `sfera.sql.grant-all-to-public` | `GRANT ALL … TO PUBLIC` | CRITICAL |
| `sfera.sql.password-in-ddl` | `CREATE USER … PASSWORD '…'` u migraciji | HIGH |
| `sfera.sql.superuser-role` | aplikativna rola sa `SUPERUSER` | HIGH |
| `sfera.sql.row-level-security-disabled` | isključen RLS (curenje između tenanata) | HIGH |
| `sfera.data.ssl-disabled-connection` | `sslmode=disable`, `useSSL=false` | MEDIUM |
| `sfera.data.credentials-in-connection-string` | `postgres://user:pass@…` u kodu/konfiguraciji | HIGH |
| `sfera.data.dbt-hardcoded-password` | lozinka u `profiles.yml` bez `env_var()` | HIGH |
| `sfera.python.sql-string-format` | SQL preko f-string/`%`/`+` u ETL kodu | HIGH |

**Svesno izostavljeno:**
- SonarQube Community, jer traži poseban server i bazu, a Semgrep pokriva SAST.
- OWASP Dependency-Check, jer je spor, troši ~2 GB NVD baze i traži API ključ, a Trivy i Grype pokrivaju SCA.

---

## 8. Deduplikacija i životni ciklus nalaza

**Fingerprint** (jedinstven po komponenti):

```
SHA256(component_id | scanner | rule_id_ili_CVE | file_path | package_name)
```

Linija koda namerno nije u fingerprint-u, jer se pomera sa svakim commit-om.

```mermaid
stateDiagram-v2
    [*] --> OPEN: nov fingerprint<br/>first_seen = now, due = now + SLA
    OPEN --> OPEN: viđen ponovo<br/>samo last_seen se menja
    OPEN --> RESOLVED: nema ga u novom skenu<br/>(samo ako je taj skener radio)
    OPEN --> ACCEPTED_RISK: admin prihvata rizik<br/>(razlog + datum isteka)
    OPEN --> FALSE_POSITIVE: analyst/admin<br/>(razlog)
    ACCEPTED_RISK --> OPEN: istekao rok ili opozvano
    ACCEPTED_RISK --> RESOLVED: kod je popravljen
    FALSE_POSITIVE --> OPEN: opozvano
    FALSE_POSITIVE --> FALSE_POSITIVE: viđen ponovo (ostaje potisnut)
    RESOLVED --> OPEN: regresija<br/>novi first_seen, novi SLA, workflow = TRIAGE
```

Pravila (`FindingReconciler`, čista logika bez baze, pokrivena testovima):

1. **Postojeći otvoren nalaz** se pomera samo u `last_seen_at`; `first_seen_at` i `due_date` se **ne** resetuju.
2. **Nov nalaz** dobija `first_seen_at = now` i `due_date` iz SLA politike tenanta.
3. **Otvoren nalaz koji nedostaje** u novom skenu prelazi u `RESOLVED`, ali **samo ako je njegov skener uspešno radio**. Pad Semgrep-a ne zatvara Semgrep nalaze.
4. **Rešen nalaz koji se vrati** je regresija: ponovo se otvara sa novim SLA satom.
5. Duplikati unutar istog izveštaja (isto pravilo, isti fajl) spajaju se u jedan nalaz.

Real-life provera: drugi scan istog repoa dao je **0 novih, 3006 i dalje otvorenih, 0 rešenih**.

---

## 9. SLA politika

| Severity | Podrazumevani rok od `first_seen_at` |
| :--- | :--- |
| CRITICAL | 30 dana |
| HIGH | 60 dana |
| MEDIUM | 90 dana |
| LOW | 120 dana |

- Admin menja rokove po organizaciji (`PUT /api/tenant/sla`). Niži severity ne sme imati kraći rok od višeg. Promena važi za **nove** nalaze, jer je postojećima sat već krenuo.
- **SLA status** otvorenog nalaza:
  - `BREACHED`: `now > due_date`
  - `AT_RISK`: rok ističe za ≤ 7 dana
  - `ON_TRACK`: inače
- **Izuzeci** (`ACCEPTED_RISK`, `FALSE_POSITIVE`) ne broje se u SLA.
- **Promena roka** pojedinačnog nalaza: samo admin, uz obavezan razlog, najviše 2 godine od otkrivanja; upisuje se u audit.
- **SLA compliance %** na dashboardu: nalazi rešeni u roku (90 dana) / (rešeni + trenutno probijeni).

---

## 10. Prioritizacija po riziku i threat intelligence

Severity sam po sebi ne govori koliko je nešto hitno. Sfera računa **risk score 0–100** (`PriorityEngine`):

| Faktor | Doprinos |
| :--- | :--- |
| Severity | CRITICAL 55 · HIGH 38 · MEDIUM 20 · LOW 8 |
| **CISA KEV** (aktivno se eksploatiše) | +25 |
| **FIRST EPSS** (verovatnoća eksploatacije u 30 dana) | + EPSS × 20 |
| Poslovna kritičnost sistema | CRITICAL +10 · HIGH +6 · MEDIUM +2 |
| Tajna | verifikovana živa +15 · ostale +5 |
| SLA stanje | BREACHED +8 · AT_RISK +4 |

**Prioritet:** `P1 ≥ 75` · `P2 ≥ 55` · `P3 ≥ 30` · `P4` inače. Zbog toga, na primer, **HIGH sa KEV-om pobeđuje običan CRITICAL**.

**Threat intel** (`ThreatIntelService`):
- **KEV:** ceo CISA katalog se preuzima i drži u memoriji 12 h.
- **EPSS:** FIRST API, u grupama od 80 CVE-ova; rezultat se kešira po CVE-u u tabeli `threat_intel` 24 h.
- Obogaćuju se samo nalazi čiji je `rule_id` oblika `CVE-YYYY-NNNN`.
- Pokreće se posle svakog skena i jednom dnevno. Ako feed nije dostupan, platforma radi dalje sa poslednjim kešom.

Prioritet se ponovo računa posle skena, posle svake promene nalaza ili kritičnosti sistema, i dnevno (jer SLA stanje zavisi od vremena).

---

## 11. Remediation funkcionalnosti

Sve operacije su tenant-izolovane, proveravaju ulogu i upisuju se u audit trail.

| # | Funkcionalnost | Operacije | Opis |
| :-: | :--- | :--- | :--- |
| R1 | **Prioritet P1–P4** | čitanje, sortiranje, filter | [§10](#10-prioritizacija-po-riziku-i-threat-intelligence); lista nalaza je podrazumevano sortirana po prioritetu |
| R2 | **Threat intelligence** | automatski | CISA KEV 🔥 i EPSS na svakom CVE nalazu |
| R3 | **Dodela** | update, bulk | Vlasnik (član organizacije) i tim; filteri "My work" i "Unassigned" |
| R4 | **Workflow** | update, bulk | `TRIAGE → CONFIRMED → IN_PROGRESS → READY_FOR_RETEST`; re-scan potvrđuje popravku |
| R5 | **Prihvatanje rizika** | create, revoke, bulk | Samo admin, obavezan razlog, ističe za ≤ 365 dana; automatski se ponovo otvara |
| R6 | **False positive** | create, revoke, bulk | Obavezan razlog; ostaje potisnut u svim budućim skenovima |
| R7 | **Promena SLA roka** | update | Samo admin, razlog, audit |
| R8 | **Komentari i timeline** | create, read, delete | Svaka promena je događaj; komentar briše autor ili admin |
| R9 | **Bulk akcije** | do 500 nalaza | assign, workflow, kampanja, prihvatanje rizika, false positive, reopen |
| R10 | **Kampanje** | CRUD | Cilj, vlasnik, ciljni datum, status; napredak = (rešeni + izuzeci) / ukupno; oznaka "Overdue" |
| R11 | **Timovi** | CRUD | Tim je vlasnik sistema; prikazuju se opterećenje i probijeni SLA po timu |
| R12 | **Sačuvani pogledi** | CRUD | Privatne kombinacije filtera po korisniku (max 50) |
| R13 | **Webhook notifikacije** | CRUD + test | [§12](#12-notifikacije-webhooks) |
| R14 | **Zakazani skenovi** | update | Po komponenti: ručno, dnevno, nedeljno |
| R15 | **CSV izvoz** | čitanje | Trenutni filter, ≤ 50 000 redova, zaštita od formula injection-a |
| R16 | **Danger zone** | delete | Admin kuca slug organizacije da je trajno obriše; korisnički nalozi ostaju |

### Primer toka popravke

```mermaid
flowchart LR
    A["Scan nalazi<br/>CVE-2021-44228"] --> B["KEV + EPSS 0.99<br/>→ P1, rok 30 dana"]
    B --> C["Webhook u Slack:<br/>nov kritičan nalaz"]
    C --> D["Analitičar: owner = Luka,<br/>kampanja 'Q1 clean-up',<br/>workflow CONFIRMED"]
    D --> E["Dev podiže log4j na 2.17.1<br/>workflow READY_FOR_RETEST"]
    E --> F["Re-scan: nalaza više nema<br/>→ RESOLVED"]
    F --> G["Kampanja napreduje,<br/>MTTR i SLA % na dashboardu"]
```

---

## 12. Notifikacije (webhooks)

| Događaj | Kada se šalje |
| :--- | :--- |
| `FINDING_CRITICAL` | Scan je pronašao nove CRITICAL ili KEV nalaze |
| `SLA_BREACHED` | Rok je prošao (jednom po nalazu; zbirno po organizaciji) |
| `RISK_ACCEPTED` | Admin je prihvatio rizik |
| `SCAN_COMPLETED` / `SCAN_FAILED` | Kraj skena |

**Format:**

```json
{
  "text": "[Sfera · Acme Fintech] 2 new critical / actively exploited finding(s) in payments-api",
  "event": "FINDING_CRITICAL",
  "tenant": { "id": "…", "name": "Acme Fintech" },
  "occurredAt": "2026-11-28T16:49:32Z",
  "data": { "component": "payments-api", "findings": [ … ] }
}
```

- Polje `text` čini payload kompatibilnim sa Slack/Teams incoming webhook-om.
- Header `X-Sfera-Signature: sha256=<HMAC-SHA256(secret, body)>` omogućava primaocu da proveri izvor. Header `X-Sfera-Event` nosi tip događaja.
- Signing secret (`whsec_…`) se prikazuje **samo jednom**, pri kreiranju.
- Slanje je asinhrono, sa timeout-om od 8 s, i bez praćenja redirect-a. Poslednji status (`HTTP 200` / greška) vidi se u podešavanjima. Dugme **Test** šalje probni događaj.

---

## 13. Pozadinski poslovi

`@EnableScheduling` u `SferaApplication`. Svi poslovi su idempotentni (bezbedno ih je ponoviti).

| Posao | Interval | Šta radi |
| :--- | :--- | :--- |
| `expireRiskAcceptances` | 15 min | `ACCEPTED_RISK` sa isteklim rokom → `OPEN` + događaj u timeline-u |
| `notifySlaBreaches` | 30 min | Novi probijeni rokovi → `SLA_BREACHED` webhook, `breach_notified = true` |
| `runScheduledScans` | 10 min | Komponente sa `DAILY`/`WEEKLY` čiji je poslednji scan dovoljno star |
| `refreshIntelAndPriorities` | 1 min posle starta, zatim 24 h | KEV/EPSS za sve tenante + ponovni izračun prioriteta |
| `recoverInterruptedScans` | pri startu | `QUEUED`/`RUNNING` posle restarta → `FAILED` |

---

## 14. Izveštaji: dashboard, PDF, CSV, audit

**Dashboard:**
- KPI: otvoreni nalazi, SLA probijeni, SLA compliance %, MTTR.
- Traka fokusa: P1, KEV, "dodeljeno meni", izuzeci.
- Raspodela po severity-ju i trend za 30 dana (novi / rešeni / backlog).
- SLA donut, raspodela po skeneru i po kategoriji.
- Najrizičniji sistemi (risk score 0–100), poslednji skenovi i komponente kojima treba pažnja.

**PDF (OpenHTMLToPDF):**
- Brendiran logom Sfera (ugrađen kao data URI).
- Postoji izveštaj po **sistemu** i po **skenu**, sa KPI-jevima, SLA politikom, komponentama, otvorenim nalazima po prioritetu (do 250) i poslednjim skenovima.

**CSV:** izvoz trenutnog filtera nalaza, sa svim poljima prioriteta, KEV/EPSS, workflow-a i vlasnika.

**Audit trail:** login, kreiranje organizacije, sistemi i komponente, upload, skenovi, SLA politika, članovi, timovi, kampanje, webhook-ovi, izuzeci, promene roka, bulk akcije i izvozi.

---

## 15. Frontend konzola

| Stranica | Šta se radi |
| :--- | :--- |
| **Login** | Animirani orbitalni amblem sa logom Sfera; prijava, nova organizacija, izbor organizacije, demo nalozi |
| **Dashboard** | Pregled stanja, linkovi direktno u filtrirane nalaze |
| **Systems / System detail** | CRUD sistema (tim, kritičnost); komponente; dodavanje preko GitHub linka, foldera ili `.zip`; ručni scan; PDF |
| **Findings** | TanStack tabela sa filterima (prioritet, KEV, vlasnik, severity, SLA, workflow, skener, kategorija, tip, sistem, komponenta, kampanja, status), sortiranjem, paginacijom na serveru, bulk trakom, sačuvanim pogledima i CSV izvozom. Klik otvara panel nalaza sa svim akcijama i timeline-om. |
| **Campaigns** | CRUD kampanja sa prstenom napretka |
| **Scans** | Istorija skenova, status uživo, rezultat po skeneru, PDF po skenu |
| **Settings** | Organizacija, SLA politika, članovi i uloge, timovi, webhook-ovi, audit trail, danger zone |

**Tehnički detalji:**
- Filteri su u URL-u, pa se link može podeliti i radi "nazad" u browseru.
- Stranice se učitavaju lenjo (lazy loading).
- Svetla tema je podrazumevana (svetlo siva pozadina, lime akcenat), a tamna je opciona.
- Font je Montserrat.
- Ikonice: favicon SVG/PNG, apple-touch ikona i PWA manifest.

---

## 16. REST API

Sve rute osim `/api/auth/login`, `/api/auth/register`, `/api/auth/demo-accounts` i `/actuator/health` traže `Authorization: Bearer <JWT>`.

| Oblast | Metoda i putanja | Uloga |
| :--- | :--- | :--- |
| Auth | `POST /api/auth/login` · `POST /api/auth/register` · `POST /api/auth/switch-tenant` · `GET /api/auth/me` | — |
| Sistemi | `GET/POST /api/systems` · `GET/PUT/DELETE /api/systems/{id}` | čitanje / ANALYST / ADMIN za brisanje |
| Komponente | `GET /api/components` · `GET/POST /api/systems/{id}/components` · `PUT/DELETE /api/components/{id}` · `POST /api/components/{id}/upload` | ANALYST |
| Skenovi | `POST /api/components/{id}/scans` (**202**) · `GET /api/scans` · `GET /api/scans/{id}` | ANALYST |
| Nalazi | `GET /api/findings` · `GET /api/findings/{id}` · `GET /api/findings/export.csv` · `PATCH /api/findings/{id}` | čitanje / ANALYST |
| Izuzeci | `POST /api/findings/{id}/accept-risk` (ADMIN) · `POST …/false-positive` · `POST …/reopen` · `PUT …/due-date` (ADMIN) | |
| Timeline | `GET /api/findings/{id}/activity` · `POST …/comments` · `DELETE …/comments/{cid}` | |
| Bulk | `POST /api/findings/bulk` | ANALYST (ADMIN za prihvatanje rizika) |
| Kampanje | `GET/POST /api/campaigns` · `GET/PUT/DELETE /api/campaigns/{id}` | ANALYST / ADMIN za brisanje |
| Timovi | `GET/POST /api/teams` · `PUT/DELETE /api/teams/{id}` | ADMIN za izmene |
| Pogledi | `GET/POST /api/views` · `PUT/DELETE /api/views/{id}` | vlasnik pogleda |
| Webhooks | `GET/POST /api/webhooks` · `PUT/DELETE /api/webhooks/{id}` · `POST /api/webhooks/{id}/test` | ADMIN |
| Organizacija | `GET/PUT/DELETE /api/tenant` · `PUT /api/tenant/sla` · `GET/POST /api/tenant/members` · `PATCH/DELETE /api/tenant/members/{id}` · `GET /api/tenant/audit` | ADMIN za izmene |
| Izveštaji | `GET /api/reports/systems/{id}.pdf` · `GET /api/reports/scans/{id}.pdf` | čitanje |
| Dashboard | `GET /api/dashboard` | čitanje |

**Filteri za `GET /api/findings`** (ponovljivi parametri su višestruki izbor):
- `severity`, `sla`, `scanner`, `category`, `priority`, `workflow`, `componentType`, `componentId`
- `systemId`, `teamId`, `campaignId`, `scanId`
- `kev=true`
- `assignee=me|none|<userId>`
- `status=OPEN|EXCEPTIONS|RESOLVED|ALL`
- `q` (pretraga)
- `sort=priority|severity|dueDate|…`, `dir`, `page`, `size`

Greške se vraćaju kao RFC 9457 `application/problem+json`.

---

## 17. Baza podataka

Migracije su u Flyway-u (`backend/src/main/resources/db/migration`), a Hibernate radi samo `validate`.

| Migracija | Sadržaj |
| :--- | :--- |
| `V1__init.sql` | tenants, app_users, memberships, systems, components, scans, findings, audit_events |
| `V2__remediation_workflow.sql` | teams, campaigns, finding_activity, saved_views, webhooks, threat_intel; nove kolone na findings (workflow, assignee, team, campaign, kev, epss, priority, izuzeci, `breach_notified`), systems (`team_id`) i components (`scan_cadence`) |

**Važni indeksi:**
- `(tenant_id, status, severity)`, `(tenant_id, due_date)`, `(tenant_id, priority_score DESC)`
- `(component_id, fingerprint)` UNIQUE
- `assignee_id`, `campaign_id`

Sve tenant tabele imaju `tenant_id` sa `ON DELETE CASCADE`, pa brisanje organizacije čisti sve njene podatke.

---

## 18. Konfiguracija i operacije

**Backend (`deploy/.env` na VM-u):**

| Promenljiva | Primer / značenje |
| :--- | :--- |
| `SUPABASE_DB_URL` | `jdbc:postgresql://aws-0-eu-central-1.pooler.supabase.com:5432/postgres?sslmode=require` |
| `SUPABASE_DB_USER` / `SUPABASE_DB_PASSWORD` | `postgres.<project-ref>` / tajna |
| `JWT_SECRET` | ≥ 48 nasumičnih bajtova (`openssl rand -base64 48`) |
| `FRONTEND_ORIGINS` | `https://sfera-security.vercel.app` (CORS) |
| `SCAN_MAX_CONCURRENT`, `SCAN_TIMEOUT_MINUTES` | 1, 15 |
| `SFERA_SEED_DEMO` | `true` = demo organizacije na praznoj bazi (isključiti za produkciju) |

**Frontend:** `VITE_API_BASE_URL=https://sfera.138-2-169-195.sslip.io` (Vercel project env).

**Redeploy:**

```bash
# backend (sa lokalne mašine)
git archive --format=tar HEAD backend deploy | gzip | ssh ubuntu@138.2.169.195 \
  'rm -rf ~/sfera/backend && tar xzf - -C ~/sfera && cd ~/sfera/deploy \
   && docker build -t sfera-backend:latest ../backend && docker compose up -d --no-build'

# frontend
cd frontend && vercel deploy --prod
```

**Nadzor:**
- `/actuator/health` (liveness/readiness) koristi i Docker HEALTHCHECK.
- Logovi: `docker logs sfera-api`.
- Memorija: API ~300 MB u mirovanju, limit kontejnera 2.5 GB zbog skenera.
- Prvi scan posle deploy-a traje duže (~5–9 min na 1 OCPU), jer Trivy i Grype preuzimaju bazu ranjivosti u `/data/cache`.

---

## 19. Testiranje

```bash
cd backend && mvn test      # 23 testa
cd frontend && npm run build  # TypeScript provera + produkcijski build
```

| Test | Pokriva |
| :--- | :--- |
| `FindingReconcilerTest` | Nov nalaz i SLA rok, čuvanje `first_seen`/`due_date`, rešavanje samo za skenere koji su radili, spajanje duplikata, regresija, stabilnost fingerprint-a, granice SLA statusa |
| `ScannerParsersTest` | Parseri za Trivy (vuln, misconfig, base image), Grype, Semgrep (Sfera severity), Gitleaks, TruffleHog (NDJSON); `FROM` parser; allow-list repoa; zip-slip; detekcija stack-a |
| `RemediationRulesTest` | KEV HIGH > običan CRITICAL; kritičnost i probijen SLA podižu prioritet; false positive opstaje kroz skenove; prihvaćen rizik se rešava kad se kod popravi; regresija resetuje workflow; SSRF zaštita webhook-a; CSV formula injection |

Pored jediničnih testova, na živom okruženju i lokalno provereno je:
- pravi scan javnih ranjivih repoa sa svih 5 alata (3006 nalaza) i deduplikacija na re-scan-u (0 novih);
- izolacija tenanata (`403` / `404`) i sve CRUD operacije sa ulogama;
- potpisana webhook isporuka (`HTTP 200`) i PDF render.

---

## 20. Ograničenja i roadmap

| Tema | Stanje |
| :--- | :--- |
| **Privatni repozitorijumi** | Klonira se samo javni repo; za privatni koristiti upload foldera. Plan: read-only GitHub token po organizaciji, šifrovan u bazi. |
| **EASM** (eksterna površina napada) | Plan: tip komponente `EXTERNAL_ASSET` (domen/IP) sa `nuclei` / `subfinder` / `httpx`. |
| **Ticketing** | Plan: dvosmerna sinhronizacija sa Jira / GitHub Issues. |
| **AI asistent** | Plan: objašnjenje nalaza, predlog popravke i izvršni rezime preko Claude API-ja. |
| **Zakazani izveštaji** | Plan: nedeljni PDF na email. |
| **Skaliranje** | Danas: jedan proces, semafor, Supabase pooler. Za veći obim: worker u posebnom kontejneru, red poslova (npr. Postgres `SKIP LOCKED`) i više instanci. |
| **Git istorija tajni** | `--depth 1` vidi samo poslednji commit; za skeniranje cele istorije potreban je pun clone (sporiji). |
