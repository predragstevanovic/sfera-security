// Demo data store: lives in localStorage, seeded on first use with three organizations.
import type { Category, ComponentType, Criticality, LanguageStack, Role, SourceType, Workflow } from '../types'
import type { Activity, AuditEvent, Campaign, Component, Db, Finding, Scan, System, Tenant, User } from './model'
import { DATA, DETECTED, GO, JAVA, KNOWN_EXPLOITED, NODE, PYTHON, SQL, describe, type Template } from './templates'

export const DEMO_PASSWORD = 'SferaDemo!2026'
const KEY = 'sfera.demo.db'
const VERSION = 1
const DAY = 86_400_000
const HOUR = 3_600_000
const MIN = 60_000

export const uid = () =>
  typeof crypto !== 'undefined' && 'randomUUID' in crypto
    ? crypto.randomUUID()
    : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
        const r = (Math.random() * 16) | 0
        return (c === 'x' ? r : (r & 0x3) | 0x8).toString(16)
      })

/** Deterministic PRNG so every fresh demo looks the same. */
export function rng(seed: number) {
  let a = seed >>> 0
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
  return { next, int: (n: number) => Math.floor(next() * n) }
}

export const iso = (ms: number) => new Date(ms).toISOString()

export function slaDays(t: Tenant, sev: Finding['severity']) {
  return sev === 'CRITICAL' ? t.sla.criticalDays : sev === 'HIGH' ? t.sla.highDays : sev === 'MEDIUM' ? t.sla.mediumDays : t.sla.lowDays
}

let cache: Db | null = null

export function db(): Db {
  if (cache) return cache
  try {
    const raw = localStorage.getItem(KEY)
    if (raw) {
      const parsed = JSON.parse(raw) as Db
      if (parsed.version === VERSION) return (cache = parsed)
    }
  } catch {
    /* corrupt store: reseed */
  }
  cache = seed()
  save()
  return cache
}

export function save() {
  if (!cache) return
  try {
    localStorage.setItem(KEY, JSON.stringify(cache))
  } catch {
    /* quota exceeded: keep working in memory */
  }
}

export function resetDemo() {
  localStorage.removeItem(KEY)
  cache = null
}

export function newFinding(tenantId: string, componentId: string, t: Template, first: number, due: number, line: number | null, scanId: string | null): Finding {
  const epss = KNOWN_EXPLOITED[t.rule]
  return {
    id: uid(), tenantId, componentId, scanner: t.scanner, category: t.category, ruleId: t.rule, title: t.title,
    description: describe(t), severity: t.severity, filePath: t.file, lineNumber: line, packageName: t.pkg,
    installedVersion: t.installed, fixedVersion: t.fixed, referenceUrl: t.url, status: 'OPEN',
    firstSeenAt: iso(first), lastSeenAt: iso(first), dueDate: iso(due), resolvedAt: null,
    kev: epss !== undefined, epss: epss ?? (t.rule.startsWith('CVE-') ? Math.round((0.002 + Math.random() * 0.05) * 10000) / 10000 : null),
    workflow: 'TRIAGE', assigneeId: null, teamId: null, campaignId: null, statusReason: null,
    exceptionExpiresAt: null, exceptionApprovedBy: null, dueDateReason: null, lastScanId: scanId, fixStarted: false,
  }
}

interface Spec { name: string; type: ComponentType; stack: LanguageStack; source: SourceType; repo: string | null; pool: Template[] }

function seed(): Db {
  const r = rng(20261128)
  const now = Date.now()
  const d: Db = {
    version: VERSION, seededAt: iso(now), users: [], tenants: [], memberships: [], teams: [], systems: [], components: [],
    scans: [], findings: [], activity: [], campaigns: [], views: [], webhooks: [], audit: [],
  }
  const user = (email: string, fullName: string): User => {
    const u = { id: uid(), email, fullName, password: DEMO_PASSWORD, lastLoginAt: null }
    d.users.push(u)
    return u
  }
  const tenant = (name: string, slug: string, industry: string): Tenant => {
    const t = { id: uid(), name, slug, industry, createdAt: iso(now - 120 * DAY), sla: { criticalDays: 30, highDays: 60, mediumDays: 90, lowDays: 120 } }
    d.tenants.push(t)
    return t
  }
  const member = (u: User, t: Tenant, role: Role) =>
    d.memberships.push({ id: uid(), userId: u.id, tenantId: t.id, role, createdAt: iso(now - 118 * DAY) })
  const event = (t: Tenant, action: string, type: string, details: string, at: number) =>
    d.audit.push({ id: uid(), tenantId: t.id, actorEmail: 'ciso@sfera.demo', action, targetType: type, targetId: null, details, createdAt: iso(at) } satisfies AuditEvent)

  const ciso = user('ciso@sfera.demo', 'Mila Petrović')
  const analyst = user('analyst@acme.demo', 'Luka Jovanović')
  const viewer = user('viewer@helios.demo', 'Ana Kovač')
  const acme = tenant('Acme Fintech', 'acme-fintech', 'Financial services')
  const nordwind = tenant('Nordwind Logistics', 'nordwind-logistics', 'Logistics')
  const helios = tenant('Helios Health', 'helios-health', 'Healthcare')
  helios.sla = { criticalDays: 15, highDays: 45, mediumDays: 90, lowDays: 120 }
  member(ciso, acme, 'ADMIN'); member(ciso, nordwind, 'ADMIN'); member(ciso, helios, 'ADMIN')
  member(analyst, acme, 'ANALYST'); member(viewer, helios, 'VIEWER')
  const devops = user('devops@acme.demo', 'Stefan Ilić')
  member(devops, acme, 'ANALYST')
  const people: Record<string, User[]> = { [acme.id]: [ciso, analyst, devops], [nordwind.id]: [ciso], [helios.id]: [ciso, viewer] }

  const shapeWorkflow = (t: Tenant, f: Finding) => {
    const crew = people[t.id] ?? []
    const roll = r.int(100)
    if (crew.length && roll < 65) f.assigneeId = crew[r.int(crew.length)].id
    const flow: Workflow[] = ['TRIAGE', 'CONFIRMED', 'IN_PROGRESS', 'READY_FOR_RETEST']
    f.workflow = flow[r.int(flow.length)]
    if (roll >= 92 && f.severity !== 'CRITICAL') {
      f.status = 'ACCEPTED_RISK'
      f.statusReason = 'Compensating control: WAF rule blocks the vulnerable endpoint; fix planned with the next major upgrade.'
      f.exceptionExpiresAt = iso(now + (30 + r.int(60)) * DAY)
      f.exceptionApprovedBy = 'ciso@sfera.demo'
    } else if (roll >= 88 && f.category === 'SAST') {
      f.status = 'FALSE_POSITIVE'
      f.statusReason = 'Input is validated by an allow-list upstream; not exploitable.'
      f.exceptionApprovedBy = 'ciso@sfera.demo'
    }
  }

  const seedSystem = (t: Tenant, name: string, description: string, owner: string, crit: Criticality, specs: Spec[]) => {
    let team = d.teams.find((x) => x.tenantId === t.id && x.name === owner)
    if (!team) {
      team = { id: uid(), tenantId: t.id, name: owner, description: `Owns ${name}`, createdAt: iso(now - 115 * DAY) }
      d.teams.push(team)
    }
    const system: System = { id: uid(), tenantId: t.id, name, description, owner, businessCriticality: crit, teamId: team.id, createdAt: iso(now - 110 * DAY) }
    d.systems.push(system)
    for (const spec of specs) {
      const c: Component = {
        id: uid(), tenantId: t.id, systemId: system.id, name: spec.name, componentType: spec.type, languageStack: spec.stack,
        detectedStack: spec.stack === 'JAVA_MAVEN' ? 'Docker, Java/Maven, Node.js' : DETECTED[spec.stack], sourceType: spec.source,
        repositoryUrl: spec.repo, branch: null, archiveName: spec.source === 'ARCHIVE' ? `${spec.name}-src/ (seeded)` : null,
        createdAt: iso(now - 105 * DAY), lastScanAt: iso(now - (r.int(20) + 1) * HOUR), scanCadence: 'WEEKLY',
      }
      d.components.push(c)
      let latest: Scan | null = null
      for (let i = 2; i >= 0; i--) {
        const queued = now - (i * 14 + 1) * DAY - r.int(600) * MIN
        const s: Scan = {
          id: uid(), tenantId: t.id, componentId: c.id, status: 'COMPLETED', triggeredBy: i === 0 ? 'ciso@sfera.demo' : 'scheduler',
          queuedAt: iso(queued), startedAt: iso(queued), finishedAt: iso(queued + (40 + r.int(200)) * 1000),
          newFindings: 4 + r.int(8), updatedFindings: 10 + r.int(20), resolvedFindings: r.int(6),
          scannerSummary: `TRIVY:${3 + r.int(9)} · GRYPE:${2 + r.int(9)} · SEMGREP:${1 + r.int(7)} · GITLEAKS:${r.int(3)} · TRUFFLEHOG:${r.int(2)}`,
          errorMessage: null,
        }
        d.scans.push(s)
        latest = s
      }
      for (const tpl of spec.pool) {
        const sla = slaDays(t, tpl.severity)
        const age = 1 + r.int(Math.floor(sla * 1.2))
        const first = now - age * DAY - r.int(1000) * MIN
        const line = tpl.file === null || tpl.pkg !== null ? null : 10 + r.int(200)
        const f = newFinding(t.id, c.id, tpl, first, first + sla * DAY, line, latest!.id)
        if (!KNOWN_EXPLOITED[tpl.rule] && tpl.rule.startsWith('CVE-')) f.epss = Math.round((0.002 + r.next() * 0.05) * 10000) / 10000
        const resolved = r.int(100) < 28
        if (resolved) {
          const hours = Math.max(1, Math.floor((now - first) / HOUR) - 12)
          const at = first + (12 + r.int(hours)) * HOUR
          f.status = 'RESOLVED'
          f.resolvedAt = iso(at)
          f.lastSeenAt = iso(at)
        } else {
          f.lastSeenAt = latest!.finishedAt!
          shapeWorkflow(t, f)
        }
        d.findings.push(f)
      }
    }
    event(t, 'SYSTEM_CREATED', 'SYSTEM', name, now - 110 * DAY)
  }

  const gh = (spec: Omit<Spec, 'source'>): Spec => ({ ...spec, source: 'GITHUB' })
  const arc = (name: string, type: ComponentType, stack: LanguageStack, pool: Template[]): Spec => ({ name, type, stack, source: 'ARCHIVE', repo: null, pool })

  seedSystem(acme, 'Payments Platform', 'Card acquiring, checkout and settlement services.', 'Payments squad', 'CRITICAL', [
    gh({ name: 'payments-api', type: 'APPLICATION', stack: 'JAVA_MAVEN', repo: 'https://github.com/WebGoat/WebGoat', pool: JAVA }),
    gh({ name: 'web-checkout', type: 'APPLICATION', stack: 'NODE_NPM', repo: 'https://github.com/juice-shop/juice-shop', pool: NODE }),
    arc('ledger-db', 'DATABASE', 'SQL_DDL', SQL),
  ])
  seedSystem(acme, 'Risk Data Platform', 'Fraud scoring pipelines and the analytics warehouse.', 'Data engineering', 'HIGH', [
    gh({ name: 'fraud-etl', type: 'DATA_PIPELINE', stack: 'DATA_ENGINEERING', repo: 'https://github.com/we45/Vulnerable-Flask-App', pool: DATA }),
  ])
  seedSystem(nordwind, 'Fleet Tracking', 'Real-time telematics ingestion and route planning.', 'Platform team', 'HIGH', [
    gh({ name: 'telemetry-gateway', type: 'APPLICATION', stack: 'GO', repo: 'https://github.com/Contrast-Security-OSS/go-test-bench', pool: GO }),
    gh({ name: 'route-planner', type: 'APPLICATION', stack: 'PYTHON_PIP', repo: 'https://github.com/we45/Vulnerable-Flask-App', pool: PYTHON }),
  ])
  seedSystem(nordwind, 'Customer Portal', 'Shipment tracking portal for B2B customers.', 'Web team', 'MEDIUM', [
    gh({ name: 'portal-frontend', type: 'APPLICATION', stack: 'NODE_NPM', repo: 'https://github.com/OWASP/NodeGoat', pool: NODE }),
  ])
  seedSystem(helios, 'Patient Portal', 'Appointments, records and messaging for patients.', 'Digital health', 'CRITICAL', [
    gh({ name: 'portal-web', type: 'APPLICATION', stack: 'NODE_NPM', repo: 'https://github.com/OWASP/NodeGoat', pool: NODE }),
    arc('records-db', 'DATABASE', 'SQL_DDL', SQL),
    arc('claims-warehouse', 'DATA_PIPELINE', 'DATA_ENGINEERING', DATA),
  ])

  for (const t of [acme, nordwind, helios]) {
    event(t, 'TENANT_CREATED', 'TENANT', t.name, now - 120 * DAY)
    event(t, 'LOGIN', 'USER', 'Signed in', now - 2 * HOUR)
  }
  event(helios, 'SLA_POLICY_UPDATED', 'TENANT', 'CRITICAL 15d · HIGH 45d · MEDIUM 90d · LOW 120d', now - 100 * DAY)

  const campaign = (t: Tenant, name: string, description: string, owner: string, inDays: number): Campaign => {
    const c: Campaign = { id: uid(), tenantId: t.id, name, description, owner, targetDate: iso(now + inDays * DAY), status: 'ACTIVE', createdAt: iso(now - 20 * DAY) }
    d.campaigns.push(c)
    return c
  }
  const log4j = campaign(acme, 'Q1 critical dependency clean-up', 'Upgrade every library with a known-exploited (CISA KEV) CVE across payments.', 'Payments squad', 21)
  const secrets = campaign(acme, 'Rotate leaked credentials', 'Revoke and rotate every secret found by Gitleaks / TruffleHog, then purge git history.', 'Platform security', 7)
  const hipaa = campaign(helios, 'HIPAA audit readiness', 'Close all HIGH+ findings on patient-data systems before the external audit.', 'Digital health', 45)
  const sec = (c: Category | null) => c === 'SECRET'
  for (const f of d.findings) {
    if (f.status === 'RESOLVED') continue
    if (f.tenantId === acme.id) {
      if (f.kev || (f.category === 'SCA' && f.severity === 'CRITICAL')) f.campaignId = log4j.id
      else if (sec(f.category)) f.campaignId = secrets.id
    } else if (f.tenantId === helios.id && (f.severity === 'CRITICAL' || f.severity === 'HIGH')) {
      f.campaignId = hipaa.id
    }
  }
  for (const f of d.findings) {
    if (f.tenantId === acme.id && f.ruleId === 'CVE-2021-44228') {
      const a = (email: string, body: string, ago: number): Activity =>
        ({ id: uid(), tenantId: acme.id, findingId: f.id, authorEmail: email, kind: 'COMMENT', body, createdAt: iso(now - ago) })
      d.activity.push(a('analyst@acme.demo', 'Confirmed: log4j-core 2.14.1 is on the runtime classpath of payments-api. Upgrading to 2.17.1 in PR #482.', 3 * DAY))
      d.activity.push(a('ciso@sfera.demo', 'This is on the CISA KEV list. Treat as P1, ship the fix this sprint.', 2 * DAY))
    }
  }
  return d
}
