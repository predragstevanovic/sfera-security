# Sfera Security

**Multi-tenant Application Security Posture Management (ASPM) and vulnerability remediation tracking: interactive demo.**

> **Live demo:** https://sfera-security.vercel.app
>
> This is a frontend-only demo. There is no server and no database: an in-browser demo backend (`frontend/src/lib/demo`) answers every API call with the same routes, rules and response shapes as the original Spring Boot API, and keeps its data in the browser's `localStorage`. Nothing you enter leaves your browser. **Reset demo data** (bottom of the sidebar) restores the seeded state.
>
> The original backend (Java 21 / Spring Boot on Oracle Cloud, PostgreSQL on Supabase, five real scanners) is retired. Its source is in git history at commit `5002484`, and [SYSTEM_DESIGN.md](SYSTEM_DESIGN.md) describes that architecture.

## Demo accounts

Password for all: `SferaDemo!2026`

- `ciso@sfera.demo`: admin in all three organizations (Acme Fintech, Nordwind Logistics, Helios Health)
- `analyst@acme.demo`: analyst at Acme Fintech
- `viewer@helios.demo`: read-only at Helios Health

You can also create a new organization from the sign-in page; it starts empty.

## What works in the demo

Everything in the console, simulated in the browser:

- **Dashboard:** open findings by severity and priority, SLA status, MTTR, SLA compliance, 30-day trend, riskiest systems and components, recent scans.
- **Systems and components:** create, edit and delete; link a GitHub/GitLab/Bitbucket repository or "upload" a folder or `.zip` (only file names are read).
- **Scans:** adding or re-scanning a component runs a simulated scan (queued, running, then completed after a few seconds). Findings are deduplicated: a finding seen again only moves `last_seen_at`, and a finding whose fix was started (or that is *Ready for retest*) is resolved by the next scan.
- **Findings:** risk-based P1–P4 priority (severity × CISA KEV × EPSS × business criticality × SLA), every filter, sorting, saved views, bulk actions, assignment, workflow, campaigns, comments and timeline, risk acceptance with expiry, false positives, deadline changes, CSV export.
- **Fix vulnerability:** automatic manifest patches (unified diff) for dependency upgrades in `pom.xml`, `package.json`, `requirements.txt` and `go.mod`, and guided steps for everything else. Opening a pull request is simulated.
- **Reports:** per-system and per-scan reports open as a printable page; use **Save as PDF**.
- **Settings:** organization profile, SLA policy, members and roles (invites get a temporary password you can sign in with), teams, webhooks (deliveries are simulated), audit log, organization deletion.
- **Roles:** admins, analysts and viewers get the same permissions as in the real API.

## Stack

React 19, TypeScript, Vite 7, Tailwind CSS 4, TanStack Table/Query, Recharts. Hosted on Vercel.

## Run locally

```bash
cd frontend && npm install && npm run dev   # http://localhost:5173
```

## Build and deploy

```bash
cd frontend && npm run build                # type-check + production build
vercel deploy --prod                        # from frontend/, Vercel project sfera-security
```
