// In-browser stand-in for the Sfera API: same routes, rules and response shapes, backed by localStorage.
import { ApiError } from '../errors'
import type {
  ActivityView, AuditView, CampaignView, ComponentView, Dashboard, FindingView, FixPlan, FixResponse, MemberView, Page,
  Priority, Role, SavedViewDto, ScanView, Session, Severity, SeverityCounts, SlaStatus, SystemView, TeamView, TenantSummary,
  TenantView, WebhookEvent, WebhookView, Workflow,
} from '../types'
import { DEMO_PASSWORD, db, iso, newFinding, save, slaDays, uid } from './db'
import type { Component, Db, Finding, Membership, Scan, System, Tenant, User } from './model'
import { buildFixPlan } from './fix'
import { poolFor, DETECTED } from './templates'
import { scanReport, systemReport } from './report'

const DAY = 86_400_000
const AT_RISK = 7 * DAY
const SEV_RANK: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

// ── errors & guards ──────────────────────────────────────────────────────────
const fail = (status: number, message: string): never => { throw new ApiError(status, message) }
const notFound = (what: string) => fail(404, `${what} not found`)

interface Ctx { d: Db; user: User; tenant: Tenant; role: Role; now: number }

function requireWrite(c: Ctx) { if (c.role === 'VIEWER') fail(403, 'Your role is read-only') }
function requireAdmin(c: Ctx) { if (c.role !== 'ADMIN') fail(403, 'Only organization admins can do this') }

// ── session tokens ──────────────────────────────────────────────────────────
const tokenOf = (userId: string, tenantId: string) => `demo.${userId}.${tenantId}`
function parseToken(token: string | null): { userId: string; tenantId: string } | null {
  if (!token?.startsWith('demo.')) return null
  const [, userId, tenantId] = token.split('.')
  return userId && tenantId ? { userId, tenantId } : null
}

function session(d: Db, user: User, active: Membership): Session {
  const summary = (m: Membership): TenantSummary => {
    const t = d.tenants.find((x) => x.id === m.tenantId)!
    return { id: t.id, name: t.name, slug: t.slug, industry: t.industry, role: m.role }
  }
  const all = d.memberships.filter((m) => m.userId === user.id && d.tenants.some((t) => t.id === m.tenantId))
  return {
    token: tokenOf(user.id, active.tenantId),
    expiresAt: iso(Date.now() + 8 * 3_600_000),
    user: { id: user.id, email: user.email, fullName: user.fullName },
    activeTenant: summary(active),
    tenants: all.map(summary),
  }
}

function audit(c: Ctx, action: string, targetType: string | null, targetId: string | null, details: string | null) {
  c.d.audit.push({ id: uid(), tenantId: c.tenant.id, actorEmail: c.user.email, action, targetType, targetId, details, createdAt: iso(Date.now()) })
}
function event(c: Ctx, findingId: string, body: string) {
  c.d.activity.push({ id: uid(), tenantId: c.tenant.id, findingId, authorEmail: c.user.email, kind: 'EVENT', body, createdAt: iso(Date.now()) })
}

// ── derived values ──────────────────────────────────────────────────────────
function slaOf(f: Finding, now: number): SlaStatus {
  if (f.status !== 'OPEN') return 'NONE'
  const due = Date.parse(f.dueDate)
  return due < now ? 'BREACHED' : due - now <= AT_RISK ? 'AT_RISK' : 'ON_TRACK'
}

function counts(fs: Finding[]): SeverityCounts {
  const c = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const f of fs) c[f.severity.toLowerCase() as keyof SeverityCounts]++
  return c
}

function riskScore(c: SeverityCounts, breached: number) {
  const raw = c.critical * 10 + c.high * 5 + c.medium * 2 + c.low * 0.5 + breached * 6
  return Math.round(100 * (1 - Math.exp(-raw / 120)))
}

interface Snap {
  systems: Map<string, System>; components: Map<string, Component>
  teams: Map<string, string>; campaigns: Map<string, string>; people: Map<string, string>
}
function snapshot(c: Ctx): Snap {
  const t = c.tenant.id
  return {
    systems: new Map(c.d.systems.filter((s) => s.tenantId === t).map((s) => [s.id, s])),
    components: new Map(c.d.components.filter((x) => x.tenantId === t).map((x) => [x.id, x])),
    teams: new Map(c.d.teams.filter((x) => x.tenantId === t).map((x) => [x.id, x.name])),
    campaigns: new Map(c.d.campaigns.filter((x) => x.tenantId === t).map((x) => [x.id, x.name])),
    people: new Map(c.d.memberships.filter((m) => m.tenantId === t).map((m) => [m.userId, c.d.users.find((u) => u.id === m.userId)?.fullName ?? '—'])),
  }
}
const systemOf = (snap: Snap, componentId: string) => {
  const comp = snap.components.get(componentId)
  return comp ? snap.systems.get(comp.systemId) : undefined
}

/** Risk-based priority: severity × exploitation (KEV, EPSS) × business criticality × secrets × SLA pressure. */
function priority(f: Finding, sys: System | undefined, now: number): { score: number; priority: Priority } {
  let s = { CRITICAL: 55, HIGH: 38, MEDIUM: 20, LOW: 8 }[f.severity]
  if (f.kev) s += 25
  if (f.epss !== null) s += Math.min(1, Math.max(0, f.epss)) * 20
  if (sys) s += { CRITICAL: 10, HIGH: 6, MEDIUM: 2, LOW: 0 }[sys.businessCriticality]
  if (f.category === 'SECRET') s += f.title.startsWith('Verified live secret') ? 15 : 5
  const sla = slaOf(f, now)
  if (sla === 'BREACHED') s += 8
  else if (sla === 'AT_RISK') s += 4
  const score = Math.round(Math.min(100, s))
  return { score, priority: score >= 75 ? 'P1' : score >= 55 ? 'P2' : score >= 30 ? 'P3' : 'P4' }
}

function findingView(f: Finding, snap: Snap, now: number): FindingView {
  const comp = snap.components.get(f.componentId)
  const sys = systemOf(snap, f.componentId)
  const teamId = f.teamId ?? sys?.teamId ?? null
  const p = priority(f, sys, now)
  return {
    id: f.id, componentId: f.componentId, componentName: comp?.name ?? '-', systemId: sys?.id ?? null, systemName: sys?.name ?? '-',
    scanner: f.scanner, category: f.category, ruleId: f.ruleId, title: f.title, description: f.description, severity: f.severity,
    filePath: f.filePath, lineNumber: f.lineNumber, packageName: f.packageName, installedVersion: f.installedVersion,
    fixedVersion: f.fixedVersion, referenceUrl: f.referenceUrl, status: f.status, firstSeenAt: f.firstSeenAt,
    lastSeenAt: f.lastSeenAt, dueDate: f.dueDate, resolvedAt: f.resolvedAt, slaStatus: slaOf(f, now),
    daysRemaining: f.status === 'OPEN' ? Math.floor((Date.parse(f.dueDate) - now) / DAY) : null,
    priority: p.priority, priorityScore: p.score, kev: f.kev, epss: f.epss, workflow: f.workflow,
    assigneeId: f.assigneeId, assigneeName: f.assigneeId ? snap.people.get(f.assigneeId) ?? null : null,
    teamId: teamId && snap.teams.has(teamId) ? teamId : null, teamName: teamId ? snap.teams.get(teamId) ?? null : null,
    campaignId: f.campaignId, campaignName: f.campaignId ? snap.campaigns.get(f.campaignId) ?? null : null,
    statusReason: f.statusReason, exceptionExpiresAt: f.exceptionExpiresAt, exceptionApprovedBy: f.exceptionApprovedBy,
    dueDateReason: f.dueDateReason,
  }
}

function scanView(s: Scan, snap: Snap): ScanView {
  const comp = snap.components.get(s.componentId)
  const sys = systemOf(snap, s.componentId)
  return {
    id: s.id, componentId: s.componentId, componentName: comp?.name ?? '—', systemId: sys?.id ?? null, systemName: sys?.name ?? '—',
    status: s.status, triggeredBy: s.triggeredBy, queuedAt: s.queuedAt, startedAt: s.startedAt, finishedAt: s.finishedAt,
    durationSeconds: s.startedAt && s.finishedAt ? Math.round((Date.parse(s.finishedAt) - Date.parse(s.startedAt)) / 1000) : null,
    newFindings: s.newFindings, updatedFindings: s.updatedFindings, resolvedFindings: s.resolvedFindings,
    scannerSummary: s.scannerSummary, errorMessage: s.errorMessage,
  }
}

const tenantFindings = (c: Ctx) => c.d.findings.filter((f) => f.tenantId === c.tenant.id)
const openFindings = (c: Ctx) => tenantFindings(c).filter((f) => f.status === 'OPEN')
const tenantScans = (c: Ctx) => c.d.scans.filter((s) => s.tenantId === c.tenant.id).sort((a, b) => b.queuedAt.localeCompare(a.queuedAt))

function systemView(c: Ctx, s: System): SystemView {
  const compIds = new Set(c.d.components.filter((x) => x.systemId === s.id).map((x) => x.id))
  const open = openFindings(c).filter((f) => compIds.has(f.componentId))
  const sc = counts(open)
  const breached = open.filter((f) => slaOf(f, c.now) === 'BREACHED').length
  return {
    id: s.id, name: s.name, description: s.description, owner: s.owner, businessCriticality: s.businessCriticality,
    teamId: s.teamId, createdAt: s.createdAt, componentCount: compIds.size, openFindings: sc, breached, riskScore: riskScore(sc, breached),
  }
}

function componentView(c: Ctx, comp: Component): ComponentView {
  const last = tenantScans(c).find((s) => s.componentId === comp.id)
  return {
    id: comp.id, systemId: comp.systemId, systemName: c.d.systems.find((s) => s.id === comp.systemId)?.name ?? '—', name: comp.name,
    componentType: comp.componentType, languageStack: comp.languageStack, detectedStack: comp.detectedStack,
    sourceType: comp.sourceType, repositoryUrl: comp.repositoryUrl, branch: comp.branch, archiveName: comp.archiveName,
    createdAt: comp.createdAt, lastScanAt: comp.lastScanAt, openFindings: counts(openFindings(c).filter((f) => f.componentId === comp.id)),
    lastScanStatus: last?.status ?? null, scanCadence: comp.scanCadence,
  }
}

function campaignView(c: Ctx, id: string): CampaignView {
  const camp = c.d.campaigns.find((x) => x.id === id)!
  const fs = tenantFindings(c).filter((f) => f.campaignId === id)
  const open = fs.filter((f) => f.status === 'OPEN')
  const done = fs.filter((f) => f.status === 'RESOLVED').length
  const exceptions = fs.length - done - open.length
  return {
    id: camp.id, name: camp.name, description: camp.description, owner: camp.owner, targetDate: camp.targetDate, status: camp.status,
    createdAt: camp.createdAt, total: fs.length, done, open: open.length, exceptions,
    progressPct: fs.length ? Math.round((100 * (done + exceptions)) / fs.length) : 0,
    overdue: camp.status === 'ACTIVE' && !!camp.targetDate && Date.parse(camp.targetDate) < c.now && open.length > 0,
    openBySeverity: counts(open),
  }
}

function teamViews(c: Ctx): TeamView[] {
  const snap = snapshot(c)
  const open = openFindings(c)
  return c.d.teams.filter((t) => t.tenantId === c.tenant.id).sort((a, b) => a.name.localeCompare(b.name)).map((t) => {
    const mine = open.filter((f) => (f.teamId ?? systemOf(snap, f.componentId)?.teamId) === t.id)
    return {
      id: t.id, name: t.name, description: t.description, createdAt: t.createdAt,
      systems: [...snap.systems.values()].filter((s) => s.teamId === t.id).length,
      openFindings: mine.length, breached: mine.filter((f) => Date.parse(f.dueDate) < c.now).length,
    }
  })
}

function memberView(d: Db, m: Membership): MemberView {
  const u = d.users.find((x) => x.id === m.userId)!
  return { membershipId: m.id, userId: u.id, email: u.email, fullName: u.fullName, role: m.role, joinedAt: m.createdAt, lastLoginAt: u.lastLoginAt }
}

function tenantView(t: Tenant): TenantView {
  return { id: t.id, name: t.name, slug: t.slug, industry: t.industry, createdAt: t.createdAt, sla: { ...t.sla } }
}

const webhookView = (w: Db['webhooks'][number], secret: string | null = null): WebhookView =>
  ({ id: w.id, name: w.name, url: w.url, events: [...w.events], enabled: w.enabled, createdAt: w.createdAt, lastStatus: w.lastStatus, lastDeliveryAt: w.lastDeliveryAt, secret })

// ── background work: scans progress, exceptions expire ─────────────────────
function notify(d: Db, tenantId: string, ev: WebhookEvent) {
  for (const w of d.webhooks) {
    if (w.tenantId === tenantId && w.enabled && w.events.includes(ev)) {
      w.lastStatus = '200 (demo: simulated delivery)'
      w.lastDeliveryAt = iso(Date.now())
    }
  }
}

function completeScan(d: Db, s: Scan, now: number) {
  const comp = d.components.find((x) => x.id === s.componentId)
  const tenant = d.tenants.find((t) => t.id === s.tenantId)
  if (!comp || !tenant) { s.status = 'FAILED'; s.finishedAt = iso(now); s.errorMessage = 'Component was deleted'; return }
  const key = (f: { componentId: string; ruleId: string; filePath: string | null; packageName: string | null }) =>
    `${f.componentId}|${f.ruleId}|${f.filePath ?? ''}|${f.packageName ?? ''}`
  const existing = new Map(d.findings.filter((f) => f.componentId === comp.id).map((f) => [key(f), f]))
  let created = 0, updated = 0, resolved = 0
  const perScanner: Record<string, number> = { TRIVY: 0, GRYPE: 0, SEMGREP: 0, GITLEAKS: 0, TRUFFLEHOG: 0 }
  const seenKeys = new Set<string>()
  for (const t of poolFor(comp.languageStack)) {
    const k = key({ componentId: comp.id, ruleId: t.rule, filePath: t.file, packageName: t.pkg })
    if (seenKeys.has(k)) continue
    seenKeys.add(k)
    const f = existing.get(k)
    if (!f) {
      const nf = newFinding(tenant.id, comp.id, t, now, now + slaDays(tenant, t.severity) * DAY, t.file && !t.pkg ? 10 + Math.floor(Math.random() * 200) : null, s.id)
      d.findings.push(nf)
      created++
      perScanner[t.scanner]++
      continue
    }
    if (f.status === 'OPEN' && (f.fixStarted || f.workflow === 'READY_FOR_RETEST')) {
      // The fix was applied: the scanner no longer detects it.
      f.status = 'RESOLVED'; f.resolvedAt = iso(now); f.lastScanId = s.id
      d.activity.push({ id: uid(), tenantId: tenant.id, findingId: f.id, authorEmail: 'scanner', kind: 'EVENT', body: 'Not detected by the latest scan: resolved', createdAt: iso(now) })
      resolved++
      continue
    }
    if (f.status !== 'RESOLVED') {
      f.lastSeenAt = iso(now); f.lastScanId = s.id
      updated++
      perScanner[t.scanner]++
    }
  }
  s.status = 'COMPLETED'
  s.finishedAt = iso(now)
  s.newFindings = created; s.updatedFindings = updated; s.resolvedFindings = resolved
  s.scannerSummary = Object.entries(perScanner).map(([k, v]) => `${k}:${v}`).join(' · ')
  comp.lastScanAt = iso(now)
  comp.detectedStack = comp.detectedStack ?? DETECTED[comp.languageStack]
  notify(d, tenant.id, 'SCAN_COMPLETED')
  if (created && poolFor(comp.languageStack).some((t) => t.severity === 'CRITICAL')) notify(d, tenant.id, 'FINDING_CRITICAL')
}

function tick(d: Db) {
  const now = Date.now()
  let changed = false
  for (const s of d.scans) {
    if (s.status === 'QUEUED' && now - Date.parse(s.queuedAt) > 1500) {
      s.status = 'RUNNING'; s.startedAt = iso(now); changed = true
    }
    if (s.status === 'RUNNING' && s.startedAt && now - Date.parse(s.startedAt) > 7000) {
      completeScan(d, s, now); changed = true
    }
  }
  for (const f of d.findings) {
    if (f.status === 'ACCEPTED_RISK' && f.exceptionExpiresAt && Date.parse(f.exceptionExpiresAt) < now) {
      f.status = 'OPEN'; f.workflow = 'TRIAGE'; f.statusReason = 'Risk acceptance expired'
      f.exceptionExpiresAt = null; f.exceptionApprovedBy = null
      changed = true
    }
  }
  if (changed) save()
}

function triggerScan(c: Ctx, componentId: string): Scan {
  const comp = c.d.components.find((x) => x.id === componentId && x.tenantId === c.tenant.id) ?? notFound('Component')
  const busy = c.d.scans.some((s) => s.componentId === comp.id && (s.status === 'QUEUED' || s.status === 'RUNNING'))
  if (busy) fail(409, 'A scan of this component is already running')
  const s: Scan = {
    id: uid(), tenantId: c.tenant.id, componentId: comp.id, status: 'QUEUED', triggeredBy: c.user.email, queuedAt: iso(Date.now()),
    startedAt: null, finishedAt: null, newFindings: 0, updatedFindings: 0, resolvedFindings: 0, scannerSummary: null, errorMessage: null,
  }
  c.d.scans.push(s)
  return s
}

// ── findings: filtering ────────────────────────────────────────────────────
function filterFindings(c: Ctx, q: URLSearchParams): Finding[] {
  const snap = snapshot(c)
  const now = c.now
  const many = (k: string) => q.getAll(k).flatMap((v) => v.split(',')).filter(Boolean)
  const status = (q.get('status') || 'OPEN').toUpperCase()
  const sev = many('severity'), scanner = many('scanner'), cat = many('category'), prio = many('priority'), wf = many('workflow')
  const sla = many('sla'), compIds = many('componentId'), types = many('componentType')
  const systemId = q.get('systemId'), teamId = q.get('teamId'), campaignId = q.get('campaignId'), scanId = q.get('scanId')
  const assignee = q.get('assignee'), kev = q.get('kev') === 'true', text = q.get('q')?.trim().toLowerCase()
  const scoped = compIds.length || systemId || types.length || teamId
    ? new Set([...snap.components.values()].filter((comp) =>
        (!compIds.length || compIds.includes(comp.id)) && (!systemId || comp.systemId === systemId) &&
        (!types.length || types.includes(comp.componentType)) && (!teamId || snap.systems.get(comp.systemId)?.teamId === teamId)).map((x) => x.id))
    : null
  return tenantFindings(c).filter((f) => {
    if (status === 'EXCEPTIONS') { if (f.status !== 'ACCEPTED_RISK' && f.status !== 'FALSE_POSITIVE') return false }
    else if (status !== 'ALL' && f.status !== status) return false
    if (sev.length && !sev.includes(f.severity)) return false
    if (scanner.length && !scanner.includes(f.scanner)) return false
    if (cat.length && !(f.category && cat.includes(f.category))) return false
    if (prio.length && !prio.includes(priority(f, systemOf(snap, f.componentId), now).priority)) return false
    if (wf.length && !wf.includes(f.workflow)) return false
    if (kev && !f.kev) return false
    if (campaignId && f.campaignId !== campaignId) return false
    if (assignee) {
      if (assignee === 'none') { if (f.assigneeId) return false }
      else if (f.assigneeId !== (assignee === 'me' ? c.user.id : assignee)) return false
    }
    if (scoped && !scoped.has(f.componentId)) return false
    if (scanId && f.lastScanId !== scanId) return false
    if (sla.length) {
      if (f.status !== 'OPEN') return false
      const s = slaOf(f, now)
      if (!sla.includes(s)) return false
    }
    if (text && ![f.title, f.ruleId, f.packageName ?? '', f.filePath ?? ''].some((v) => v.toLowerCase().includes(text))) return false
    return true
  })
}

function sortFindings(c: Ctx, list: Finding[], sort: string, dir: string): Finding[] {
  const snap = snapshot(c)
  const sign = dir === 'asc' ? 1 : -1
  const val = (f: Finding): number | string => {
    switch (sort) {
      case 'severity': return 3 - SEV_RANK[f.severity]
      case 'dueDate': return f.dueDate
      case 'firstSeenAt': return f.firstSeenAt
      case 'lastSeenAt': return f.lastSeenAt
      case 'title': return f.title.toLowerCase()
      case 'scanner': return f.scanner
      default: return priority(f, systemOf(snap, f.componentId), c.now).score
    }
  }
  return [...list].sort((a, b) => {
    const va = val(a), vb = val(b)
    if (va !== vb) return (va < vb ? -1 : 1) * sign
    return a.dueDate.localeCompare(b.dueDate) || a.id.localeCompare(b.id)
  })
}

function csvCell(v: string | null | undefined) {
  if (v == null) return ''
  let s = v.replace(/[\r\n]/g, ' ')
  if (s && '=+-@\t'.includes(s[0])) s = `'${s}`
  return `"${s.replace(/"/g, '""')}"`
}

// ── findings: workflow ─────────────────────────────────────────────────────
function loadFinding(c: Ctx, id: string) {
  return c.d.findings.find((f) => f.id === id && f.tenantId === c.tenant.id) ?? notFound('Finding')
}

function applyUpdate(c: Ctx, f: Finding, assigneeId?: string | null, teamId?: string | null, workflow?: Workflow | null, campaignId?: string | null) {
  const changes: string[] = []
  if (assigneeId != null) {
    const target = assigneeId || null
    if (target && !c.d.memberships.some((m) => m.userId === target && m.tenantId === c.tenant.id)) fail(400, 'Assignee is not a member of this organization')
    f.assigneeId = target
    changes.push(target ? `assigned to ${c.d.users.find((u) => u.id === target)!.fullName}` : 'unassigned')
  }
  if (teamId != null) {
    const target = teamId || null
    const team = target ? c.d.teams.find((t) => t.id === target && t.tenantId === c.tenant.id) ?? fail(400, 'Unknown team') : null
    f.teamId = target
    changes.push(team ? `team set to ${team.name}` : 'team cleared')
  }
  if (workflow && workflow !== f.workflow) {
    if (f.status !== 'OPEN') fail(400, 'Workflow applies to open findings only')
    changes.push(`workflow ${f.workflow} → ${workflow}`)
    f.workflow = workflow
  }
  if (campaignId != null) {
    const target = campaignId || null
    const camp = target ? c.d.campaigns.find((x) => x.id === target && x.tenantId === c.tenant.id) ?? fail(400, 'Unknown campaign') : null
    f.campaignId = target
    changes.push(camp ? `added to campaign ${camp.name}` : 'removed from campaign')
  }
  if (changes.length) {
    const text = changes.join(', ')
    event(c, f.id, text.charAt(0).toUpperCase() + text.slice(1))
  }
}

function acceptRisk(c: Ctx, f: Finding, reason?: string, expiresOn?: string) {
  if (!reason?.trim() || !expiresOn) fail(400, 'A justification and an expiry date are required')
  if (f.status === 'RESOLVED') fail(400, 'Finding is already resolved')
  const exp = Date.parse(`${expiresOn}T23:59:00Z`)
  if (!(exp > c.now) || exp > c.now + 366 * DAY) fail(400, 'Expiry must be within the next 365 days')
  f.status = 'ACCEPTED_RISK'; f.statusReason = reason!.trim(); f.exceptionExpiresAt = iso(exp); f.exceptionApprovedBy = c.user.email
  event(c, f.id, `Risk accepted until ${expiresOn}: ${reason!.trim()}`)
  audit(c, 'RISK_ACCEPTED', 'FINDING', f.id, `${f.ruleId} until ${expiresOn} · ${reason!.trim()}`)
  notify(c.d, c.tenant.id, 'RISK_ACCEPTED')
}

function falsePositive(c: Ctx, f: Finding, reason?: string) {
  if (!reason?.trim()) fail(400, 'Explain why this is a false positive')
  if (f.status === 'RESOLVED') fail(400, 'Finding is already resolved')
  f.status = 'FALSE_POSITIVE'; f.statusReason = reason!.trim(); f.exceptionApprovedBy = c.user.email; f.exceptionExpiresAt = null
  event(c, f.id, `Marked as false positive: ${reason!.trim()}`)
  audit(c, 'FALSE_POSITIVE', 'FINDING', f.id, `${f.ruleId} · ${reason!.trim()}`)
}

function reinstate(c: Ctx, f: Finding, reason: string) {
  if (f.status !== 'ACCEPTED_RISK' && f.status !== 'FALSE_POSITIVE') fail(400, 'Only exceptions can be reopened')
  f.status = 'OPEN'; f.workflow = 'TRIAGE'; f.statusReason = reason; f.exceptionExpiresAt = null; f.exceptionApprovedBy = null
  event(c, f.id, `Exception revoked, finding reopened: ${reason}`)
  audit(c, 'EXCEPTION_REVOKED', 'FINDING', f.id, `${f.ruleId} · ${reason}`)
}

// ── dashboard ──────────────────────────────────────────────────────────────
function dashboard(c: Ctx): Dashboard {
  const now = c.now
  const snap = snapshot(c)
  const all = tenantFindings(c)
  const open = all.filter((f) => f.status === 'OPEN')
  const sla = { BREACHED: 0, AT_RISK: 0, ON_TRACK: 0 }
  open.forEach((f) => { const s = slaOf(f, now); if (s !== 'NONE') sla[s]++ })
  const byScanner = { TRIVY: 0, GRYPE: 0, SEMGREP: 0, GITLEAKS: 0, TRUFFLEHOG: 0 }
  open.forEach((f) => byScanner[f.scanner]++)
  const byCategory = { SCA: 0, CONTAINER: 0, IAC: 0, SAST: 0, SECRET: 0 }
  open.forEach((f) => { if (f.category) byCategory[f.category]++ })
  const resolved90 = all.filter((f) => f.status === 'RESOLVED' && f.resolvedAt && Date.parse(f.resolvedAt) > now - 90 * DAY)
  const resolved30 = resolved90.filter((f) => Date.parse(f.resolvedAt!) > now - 30 * DAY).length
  const mttr = resolved90.length
    ? Math.round((resolved90.reduce((a, f) => a + Math.floor((Date.parse(f.resolvedAt!) - Date.parse(f.firstSeenAt)) / 3_600_000) / 24, 0) / resolved90.length) * 10) / 10
    : null
  const inSla = resolved90.filter((f) => Date.parse(f.resolvedAt!) <= Date.parse(f.dueDate)).length
  const denom = resolved90.length + sla.BREACHED
  const compliance = denom === 0 ? 100 : Math.round((1000 * inSla) / denom) / 10
  const byComp = new Map<string, Finding[]>()
  open.forEach((f) => byComp.set(f.componentId, [...(byComp.get(f.componentId) ?? []), f]))
  const weight = (x: SeverityCounts) => x.critical * 10 + x.high * 5 + x.medium * 2 + x.low
  const breached = (fs: Finding[]) => fs.filter((f) => slaOf(f, now) === 'BREACHED').length
  const topComponents = [...byComp.entries()].map(([id, fs]) => ({
    componentId: id, componentName: snap.components.get(id)?.name ?? '—', systemName: systemOf(snap, id)?.name ?? '—',
    open: counts(fs), breached: breached(fs),
  })).sort((a, b) => weight(b.open) + b.breached * 6 - (weight(a.open) + a.breached * 6)).slice(0, 6)
  const systemRisk = [...snap.systems.values()].map((s) => {
    const fs = open.filter((f) => snap.components.get(f.componentId)?.systemId === s.id)
    const sc = counts(fs), b = breached(fs)
    return { systemId: s.id, name: s.name, riskScore: riskScore(sc, b), open: sc, breached: b }
  }).sort((a, b) => b.riskScore - a.riskScore)
  const byPriority = { P1: 0, P2: 0, P3: 0, P4: 0 }
  open.forEach((f) => byPriority[priority(f, systemOf(snap, f.componentId), now).priority]++)

  // Daily opened / resolved for 30 days, and the open backlog at each day's end (walked back from today).
  const day = (ms: number) => new Date(ms).toISOString().slice(0, 10)
  const today = new Date(day(now) + 'T00:00:00Z').getTime()
  const start = today - 29 * DAY
  const opened = new Map<string, number>(), closed = new Map<string, number>()
  for (const f of all) {
    if (Date.parse(f.firstSeenAt) >= start) opened.set(day(Date.parse(f.firstSeenAt)), (opened.get(day(Date.parse(f.firstSeenAt))) ?? 0) + 1)
    if (f.resolvedAt && Date.parse(f.resolvedAt) >= start) closed.set(day(Date.parse(f.resolvedAt)), (closed.get(day(Date.parse(f.resolvedAt))) ?? 0) + 1)
  }
  const backlog = new Map<string, number>()
  let current = open.length
  for (let t = today; t >= start; t -= DAY) {
    const k = day(t)
    backlog.set(k, current)
    current = current - (opened.get(k) ?? 0) + (closed.get(k) ?? 0)
  }
  const trend = []
  for (let t = start; t <= today; t += DAY) {
    const k = day(t)
    trend.push({ date: k, opened: opened.get(k) ?? 0, resolved: closed.get(k) ?? 0, open: Math.max(0, backlog.get(k) ?? 0) })
  }
  return {
    open: counts(open), byPriority, kevOpen: open.filter((f) => f.kev).length,
    acceptedRisk: all.filter((f) => f.status === 'ACCEPTED_RISK').length, falsePositives: all.filter((f) => f.status === 'FALSE_POSITIVE').length,
    assignedToMe: open.filter((f) => f.assigneeId === c.user.id).length, unassigned: open.filter((f) => !f.assigneeId).length,
    sla, byScanner, byCategory, resolvedLast30Days: resolved30, mttrDays: mttr, slaCompliancePct: compliance,
    systems: snap.systems.size, components: snap.components.size, trend, topComponents, systemRisk,
    recentScans: tenantScans(c).slice(0, 6).map((s) => scanView(s, snap)),
  }
}

// ── misc helpers ───────────────────────────────────────────────────────────
function slugify(d: Db, name: string) {
  let base = name.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '') || 'org'
  base = base.slice(0, 60)
  let slug = base, i = 2
  while (d.tenants.some((t) => t.slug === slug)) slug = `${base}-${i++}`
  return slug
}

const ALLOWED_REPO = /^https:\/\/(github\.com|gitlab\.com|bitbucket\.org)\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(\.git)?\/?$/
const SKIPPED = ['node_modules/', '.git/', 'target/', 'build/', 'dist/', '.venv/', 'venv/', '__pycache__/', '.idea/', '.gradle/']

function validateWebhookUrl(url: string) {
  let u: URL
  try { u = new URL(url.trim()) } catch { return fail(400, 'Enter a valid URL') }
  if (u.protocol !== 'https:') fail(400, 'Webhook URL must use HTTPS')
  if (/^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|\[::1\])/.test(u.hostname)) fail(400, 'Private and local addresses are not allowed')
}

function tempPassword() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
  let s = 'Sf-'
  for (let i = 0; i < 14; i++) s += alphabet[Math.floor(Math.random() * alphabet.length)]
  return s
}

/** Removes a tenant and everything it owns. */
function purgeTenant(d: Db, id: string) {
  const own = <T extends { tenantId: string }>(xs: T[]) => xs.filter((x) => x.tenantId !== id)
  d.tenants = d.tenants.filter((t) => t.id !== id)
  d.memberships = own(d.memberships); d.teams = own(d.teams); d.systems = own(d.systems); d.components = own(d.components)
  d.scans = own(d.scans); d.findings = own(d.findings); d.activity = own(d.activity); d.campaigns = own(d.campaigns)
  d.views = own(d.views); d.webhooks = own(d.webhooks); d.audit = own(d.audit)
}

// ── router ─────────────────────────────────────────────────────────────────
export type DemoResult = { kind: 'json'; body: unknown } | { kind: 'file'; name: string; type: string; content: string; open?: boolean }

type Body = Record<string, unknown> & { [k: string]: any } // eslint-disable-line @typescript-eslint/no-explicit-any

export function handle(method: string, rawPath: string, body: unknown, token: string | null): DemoResult {
  const d = db()
  tick(d)
  const url = new URL(rawPath, 'http://demo')
  const path = url.pathname.replace(/\/$/, '')
  const q = url.searchParams
  const b = (body ?? {}) as Body
  const json = (x: unknown): DemoResult => ({ kind: 'json', body: x })
  const done = (x: unknown = undefined): DemoResult => { save(); return json(x) }

  // ── public auth routes ──
  if (method === 'GET' && path === '/api/auth/demo-accounts') {
    return json([
      { email: 'ciso@sfera.demo', password: DEMO_PASSWORD, description: 'Admin in all three organizations' },
      { email: 'analyst@acme.demo', password: DEMO_PASSWORD, description: 'Analyst at Acme Fintech' },
      { email: 'viewer@helios.demo', password: DEMO_PASSWORD, description: 'Read-only at Helios Health' },
    ])
  }
  if (method === 'POST' && path === '/api/auth/login') {
    const email = String(b.email ?? '').trim().toLowerCase()
    const user = d.users.find((u) => u.email === email)
    if (!user || user.password !== b.password) fail(401, 'Invalid email or password')
    const all = d.memberships.filter((m) => m.userId === user!.id && d.tenants.some((t) => t.id === m.tenantId))
    if (!all.length) fail(403, 'Your account is not a member of any organization')
    const active = all.find((m) => m.tenantId === b.tenantId) ?? all[0]
    user!.lastLoginAt = iso(Date.now())
    d.audit.push({ id: uid(), tenantId: active.tenantId, actorEmail: user!.email, action: 'LOGIN', targetType: 'USER', targetId: user!.id, details: 'Signed in', createdAt: iso(Date.now()) })
    return done(session(d, user!, active))
  }
  if (method === 'POST' && path === '/api/auth/register') {
    const email = String(b.email ?? '').trim().toLowerCase()
    const fullName = String(b.fullName ?? '').trim(), org = String(b.organization ?? '').trim(), password = String(b.password ?? '')
    if (!fullName || !org || !/^\S+@\S+\.\S+$/.test(email)) fail(400, 'Fill in your name, a valid email and the organization')
    if (password.length < 10) fail(400, 'Password must be at least 10 characters')
    if (d.users.some((u) => u.email === email)) fail(409, 'An account with this email already exists')
    const now = iso(Date.now())
    const t: Tenant = { id: uid(), name: org, slug: slugify(d, org), industry: (b.industry as string) || null, createdAt: now, sla: { criticalDays: 30, highDays: 60, mediumDays: 90, lowDays: 120 } }
    const u: User = { id: uid(), email, fullName, password, lastLoginAt: now }
    const m: Membership = { id: uid(), userId: u.id, tenantId: t.id, role: 'ADMIN', createdAt: now }
    d.tenants.push(t); d.users.push(u); d.memberships.push(m)
    d.audit.push({ id: uid(), tenantId: t.id, actorEmail: email, action: 'TENANT_CREATED', targetType: 'TENANT', targetId: t.id, details: t.name, createdAt: now })
    return done(session(d, u, m))
  }

  // ── authenticated ──
  const tok = parseToken(token)
  const user = tok && d.users.find((u) => u.id === tok.userId)
  if (!tok || !user) return fail(401, 'Sign in again')

  if (method === 'POST' && path === '/api/auth/switch-tenant') {
    const m = d.memberships.find((x) => x.userId === user.id && x.tenantId === b.tenantId) ?? fail(403, 'Not a member of that organization')
    return json(session(d, user, m))
  }

  const membership = d.memberships.find((m) => m.userId === user.id && m.tenantId === tok.tenantId)
  const tenant = d.tenants.find((t) => t.id === tok.tenantId)
  if (!membership || !tenant) return fail(401, 'Your access to this organization has ended')
  const c: Ctx = { d, user, tenant, role: membership.role, now: Date.now() }
  const T = tenant.id
  const m = (re: RegExp) => re.exec(path)
  let p: RegExpExecArray | null

  // dashboard
  if (method === 'GET' && path === '/api/dashboard') return json(dashboard(c))

  // systems
  if (path === '/api/systems') {
    if (method === 'GET') return json(d.systems.filter((s) => s.tenantId === T).sort((a, b) => a.name.localeCompare(b.name)).map((s) => systemView(c, s)))
    if (method === 'POST') {
      requireWrite(c)
      if (!String(b.name ?? '').trim()) fail(400, 'Name is required')
      if (b.teamId && !d.teams.some((t) => t.id === b.teamId && t.tenantId === T)) fail(400, 'Unknown team')
      const s: System = { id: uid(), tenantId: T, name: String(b.name).trim(), description: b.description || null, owner: b.owner || null, businessCriticality: b.businessCriticality ?? 'MEDIUM', teamId: b.teamId || null, createdAt: iso(Date.now()) }
      d.systems.push(s)
      audit(c, 'SYSTEM_CREATED', 'SYSTEM', s.id, s.name)
      return done(systemView(c, s))
    }
  }
  if ((p = m(/^\/api\/systems\/([^/]+)$/))) {
    const s = d.systems.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('System')
    if (method === 'GET') return json(systemView(c, s))
    if (method === 'PUT') {
      requireWrite(c)
      if (!String(b.name ?? '').trim()) fail(400, 'Name is required')
      if (b.teamId && !d.teams.some((t) => t.id === b.teamId && t.tenantId === T)) fail(400, 'Unknown team')
      Object.assign(s, { name: String(b.name).trim(), description: b.description || null, owner: b.owner || null, businessCriticality: b.businessCriticality, teamId: b.teamId || null })
      audit(c, 'SYSTEM_UPDATED', 'SYSTEM', s.id, s.name)
      return done(systemView(c, s))
    }
    if (method === 'DELETE') {
      requireAdmin(c)
      const comps = new Set(d.components.filter((x) => x.systemId === s.id).map((x) => x.id))
      d.systems = d.systems.filter((x) => x.id !== s.id)
      d.components = d.components.filter((x) => !comps.has(x.id))
      d.scans = d.scans.filter((x) => !comps.has(x.componentId))
      const gone = new Set(d.findings.filter((f) => comps.has(f.componentId)).map((f) => f.id))
      d.findings = d.findings.filter((f) => !gone.has(f.id))
      d.activity = d.activity.filter((a) => !gone.has(a.findingId))
      audit(c, 'SYSTEM_DELETED', 'SYSTEM', s.id, s.name)
      return done()
    }
  }

  // components
  if (method === 'GET' && path === '/api/components') return json(d.components.filter((x) => x.tenantId === T).sort((a, b) => a.name.localeCompare(b.name)).map((x) => componentView(c, x)))
  if ((p = m(/^\/api\/systems\/([^/]+)\/components$/))) {
    const s = d.systems.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('System')
    if (method === 'GET') return json(d.components.filter((x) => x.systemId === s.id).sort((a, b) => a.name.localeCompare(b.name)).map((x) => componentView(c, x)))
    if (method === 'POST') {
      requireWrite(c)
      if (!String(b.name ?? '').trim()) fail(400, 'Give the component a name')
      let repo: string | null = null
      if (b.sourceType === 'GITHUB') {
        repo = String(b.repositoryUrl ?? '').trim()
        if (!ALLOWED_REPO.test(repo)) fail(400, 'Use a public HTTPS repository URL, e.g. https://github.com/owner/repo')
      }
      const comp: Component = {
        id: uid(), tenantId: T, systemId: s.id, name: String(b.name).trim(), componentType: b.componentType, languageStack: b.languageStack,
        detectedStack: null, sourceType: b.sourceType, repositoryUrl: repo, branch: b.branch?.trim() || null, archiveName: null,
        createdAt: iso(Date.now()), lastScanAt: null, scanCadence: b.scanCadence ?? 'NONE',
      }
      d.components.push(comp)
      audit(c, 'COMPONENT_CREATED', 'COMPONENT', comp.id, comp.name + (repo ? ` · ${repo}` : ''))
      if (comp.sourceType === 'GITHUB') {
        const scan = triggerScan(c, comp.id)
        audit(c, 'SCAN_TRIGGERED', 'SCAN', scan.id, `Automatic scan of ${comp.name}`)
      }
      return done(componentView(c, comp))
    }
  }
  if ((p = m(/^\/api\/components\/([^/]+)\/upload$/)) && method === 'POST') {
    requireWrite(c)
    const comp = d.components.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('Component')
    if (comp.sourceType !== 'ARCHIVE') fail(400, 'Component is linked to a repository')
    const form = body as FormData
    const zip = form.get('file') as File | null
    let label: string
    if (zip) {
      if (!zip.name.toLowerCase().endsWith('.zip')) fail(400, 'Only .zip archives are supported')
      label = zip.name
    } else {
      const paths = form.getAll('paths').map(String)
      const kept = paths.map((x) => x.replace(/\\/g, '/').replace(/^\/+/, ''))
        .filter((x) => x && !x.includes('..') && !SKIPPED.some((dir) => `/${x.toLowerCase()}`.includes(`/${dir}`)))
      if (!paths.length) fail(400, 'Choose a .zip archive or a folder to upload')
      if (!kept.length) fail(400, 'The folder contained no scannable files')
      label = `${kept[0].includes('/') ? kept[0].split('/')[0] : 'upload'}/ (${kept.length} files)`
    }
    comp.archiveName = label
    audit(c, 'SOURCE_UPLOADED', 'COMPONENT', comp.id, label)
    const scan = triggerScan(c, comp.id)
    audit(c, 'SCAN_TRIGGERED', 'SCAN', scan.id, `Automatic scan after upload of ${label}`)
    return done(componentView(c, comp))
  }
  if ((p = m(/^\/api\/components\/([^/]+)\/scans$/)) && method === 'POST') {
    requireWrite(c)
    const scan = triggerScan(c, p[1])
    audit(c, 'SCAN_TRIGGERED', 'SCAN', scan.id, 'Manual scan')
    return done({ scanId: scan.id, status: scan.status })
  }
  if ((p = m(/^\/api\/components\/([^/]+)$/))) {
    const comp = d.components.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('Component')
    if (method === 'DELETE') {
      requireAdmin(c)
      const gone = new Set(d.findings.filter((f) => f.componentId === comp.id).map((f) => f.id))
      d.components = d.components.filter((x) => x.id !== comp.id)
      d.scans = d.scans.filter((x) => x.componentId !== comp.id)
      d.findings = d.findings.filter((f) => !gone.has(f.id))
      d.activity = d.activity.filter((a) => !gone.has(a.findingId))
      audit(c, 'COMPONENT_DELETED', 'COMPONENT', comp.id, comp.name)
      return done()
    }
    if (method === 'PUT') {
      requireWrite(c)
      if (b.sourceType !== comp.sourceType) fail(400, 'Source type cannot be changed')
      Object.assign(comp, { name: String(b.name).trim(), componentType: b.componentType, languageStack: b.languageStack, branch: b.branch?.trim() || null, scanCadence: b.scanCadence ?? comp.scanCadence })
      audit(c, 'COMPONENT_UPDATED', 'COMPONENT', comp.id, comp.name)
      return done(componentView(c, comp))
    }
  }

  // scans
  if (method === 'GET' && path === '/api/scans') {
    const snap = snapshot(c)
    const limit = Math.min(Math.max(Number(q.get('limit') ?? 50), 1), 200)
    const compId = q.get('componentId')
    return json(tenantScans(c).filter((s) => !compId || s.componentId === compId).slice(0, limit).map((s) => scanView(s, snap)))
  }
  if ((p = m(/^\/api\/scans\/([^/]+)$/)) && method === 'GET') {
    const s = d.scans.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('Scan')
    return json(scanView(s, snapshot(c)))
  }

  // reports (printable HTML in place of the server-rendered PDF)
  if ((p = m(/^\/api\/reports\/systems\/([^/.]+)\.pdf$/)) && method === 'GET') {
    const s = d.systems.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('System')
    const snap = snapshot(c)
    const comps = d.components.filter((x) => x.systemId === s.id)
    const fs = tenantFindings(c).filter((f) => comps.some((x) => x.id === f.componentId)).map((f) => findingView(f, snap, c.now))
    audit(c, 'REPORT_EXPORTED', 'SYSTEM', s.id, s.name)
    save()
    return { kind: 'file', name: `sfera-${s.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.html`, type: 'text/html', open: true, content: systemReport(tenant, systemView(c, s), comps.map((x) => componentView(c, x)), fs) }
  }
  if ((p = m(/^\/api\/reports\/scans\/([^/.]+)\.pdf$/)) && method === 'GET') {
    const s = d.scans.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('Scan')
    const snap = snapshot(c)
    const fs = tenantFindings(c).filter((f) => f.lastScanId === s.id).map((f) => findingView(f, snap, c.now))
    return { kind: 'file', name: 'sfera-scan.html', type: 'text/html', open: true, content: scanReport(tenant, scanView(s, snap), fs) }
  }

  // findings
  if (method === 'GET' && path === '/api/findings') {
    const snap = snapshot(c)
    const size = Math.min(Math.max(Number(q.get('size') ?? 25), 1), 200)
    const page = Math.max(Number(q.get('page') ?? 0), 0)
    const list = sortFindings(c, filterFindings(c, q), q.get('sort') ?? 'priority', q.get('dir') ?? 'desc')
    return json({ items: list.slice(page * size, page * size + size).map((f) => findingView(f, snap, c.now)), total: list.length, page, size } satisfies Page<FindingView>)
  }
  if (method === 'GET' && path === '/api/findings/export.csv') {
    const snap = snapshot(c)
    const rows = sortFindings(c, filterFindings(c, q), q.get('sort') ?? 'priority', q.get('dir') ?? 'desc').map((f) => findingView(f, snap, c.now))
    let csv = 'priority,score,severity,kev,epss,status,workflow,sla,due_date,title,rule,package,installed,fixed_in,file,line,component,system,scanner,category,assignee,team,campaign,first_seen,last_seen\n'
    for (const v of rows) {
      csv += [v.priority, v.priorityScore, v.severity, v.kev, v.epss?.toFixed(4) ?? '', v.status, v.workflow, v.slaStatus, v.dueDate,
        csvCell(v.title), csvCell(v.ruleId), csvCell(v.packageName), csvCell(v.installedVersion), csvCell(v.fixedVersion), csvCell(v.filePath),
        v.lineNumber ?? '', csvCell(v.componentName), csvCell(v.systemName), v.scanner, v.category ?? '', csvCell(v.assigneeName),
        csvCell(v.teamName), csvCell(v.campaignName), v.firstSeenAt, v.lastSeenAt].join(',') + '\n'
    }
    audit(c, 'FINDINGS_EXPORTED', 'FINDING', null, `${rows.length} rows as CSV`)
    save()
    return { kind: 'file', name: `sfera-findings-${new Date().toISOString().slice(0, 10)}.csv`, type: 'text/csv;charset=utf-8', content: '﻿' + csv }
  }
  if (method === 'POST' && path === '/api/findings/bulk') {
    requireWrite(c)
    if (b.action === 'ACCEPT_RISK') requireAdmin(c)
    const ids: string[] = b.ids ?? []
    if (!ids.length) fail(400, 'Select at least one finding')
    let updated = 0, skipped = 0
    for (const id of ids) {
      const f = d.findings.find((x) => x.id === id && x.tenantId === T)
      if (!f) { skipped++; continue }
      try {
        switch (b.action) {
          case 'ASSIGN': applyUpdate(c, f, b.assigneeId ?? ''); break
          case 'WORKFLOW': applyUpdate(c, f, null, null, b.workflow); break
          case 'CAMPAIGN': applyUpdate(c, f, null, null, null, b.campaignId ?? ''); break
          case 'ACCEPT_RISK': acceptRisk(c, f, b.reason, b.expiresOn); break
          case 'FALSE_POSITIVE': falsePositive(c, f, b.reason); break
          case 'REOPEN': reinstate(c, f, b.reason ?? 'Reopened in bulk'); break
        }
        updated++
      } catch (e) {
        if (e instanceof ApiError && e.status === 400) skipped++
        else throw e
      }
    }
    audit(c, `FINDINGS_BULK_${b.action}`, 'FINDING', null, `${updated} updated, ${skipped} skipped`)
    return done({ updated, skipped })
  }
  if ((p = m(/^\/api\/findings\/([^/]+)\/fix$/))) {
    const f = loadFinding(c, p[1])
    const comp = d.components.find((x) => x.id === f.componentId)!
    const plan: FixPlan = buildFixPlan(f, comp)
    if (method === 'GET') return json(plan)
    if (method === 'POST') {
      requireWrite(c)
      if (f.status !== 'OPEN') fail(400, 'Only open findings can be fixed')
      const mode = b.mode === 'PULL_REQUEST' ? 'PULL_REQUEST' : 'MANUAL'
      if (mode === 'PULL_REQUEST' && !plan.pullRequestAvailable) fail(400, plan.pullRequestHint ?? 'A pull request is not available for this finding')
      const branch = mode === 'PULL_REQUEST' ? `sfera/fix-${(f.packageName ?? f.ruleId).replace(/[^A-Za-z0-9.-]+/g, '-').toLowerCase()}` : null
      f.workflow = 'IN_PROGRESS'
      f.fixStarted = true
      if (!f.assigneeId) f.assigneeId = user.id
      event(c, f.id, mode === 'PULL_REQUEST' ? `Fix pull request simulated on branch ${branch} (demo)` : 'Fix started manually')
      audit(c, mode === 'PULL_REQUEST' ? 'FIX_PR_OPENED' : 'FIX_STARTED', 'FINDING', f.id, `${f.ruleId}${branch ? ` · ${branch}` : ''}`)
      save()
      return json({ result: { mode, pullRequestUrl: null, branch }, finding: findingView(f, snapshot(c), c.now) } satisfies FixResponse)
    }
  }
  if ((p = m(/^\/api\/findings\/([^/]+)\/activity$/)) && method === 'GET') {
    loadFinding(c, p[1])
    return json(d.activity.filter((a) => a.findingId === p![1]).sort((a, b) => a.createdAt.localeCompare(b.createdAt))
      .map((a): ActivityView => ({ id: a.id, authorEmail: a.authorEmail, kind: a.kind, body: a.body, createdAt: a.createdAt })))
  }
  if ((p = m(/^\/api\/findings\/([^/]+)\/comments$/)) && method === 'POST') {
    requireWrite(c)
    loadFinding(c, p[1])
    const text = String(b.body ?? '').trim()
    if (!text) fail(400, 'Write a comment first')
    const a = { id: uid(), tenantId: T, findingId: p[1], authorEmail: user.email, kind: 'COMMENT' as const, body: text, createdAt: iso(Date.now()) }
    d.activity.push(a)
    return done({ id: a.id, authorEmail: a.authorEmail, kind: a.kind, body: a.body, createdAt: a.createdAt })
  }
  if ((p = m(/^\/api\/findings\/([^/]+)\/comments\/([^/]+)$/)) && method === 'DELETE') {
    const a = d.activity.find((x) => x.id === p![2] && x.findingId === p![1] && x.tenantId === T && x.kind === 'COMMENT') ?? notFound('Comment')
    if (a.authorEmail?.toLowerCase() !== user.email) requireAdmin(c)
    d.activity = d.activity.filter((x) => x.id !== a.id)
    return done()
  }
  if ((p = m(/^\/api\/findings\/([^/]+)\/(accept-risk|false-positive|reopen|due-date)$/))) {
    const f = loadFinding(c, p[1])
    const action = p[2]
    if (action === 'accept-risk' && method === 'POST') { requireAdmin(c); acceptRisk(c, f, b.reason, b.expiresOn) }
    else if (action === 'false-positive' && method === 'POST') { requireWrite(c); falsePositive(c, f, b.reason) }
    else if (action === 'reopen' && method === 'POST') { requireWrite(c); if (!b.reason?.trim()) fail(400, 'Give a reason'); reinstate(c, f, b.reason.trim()) }
    else if (action === 'due-date' && method === 'PUT') {
      requireAdmin(c)
      if (f.status !== 'OPEN') fail(400, 'Only open findings have an SLA deadline')
      if (!b.dueOn || !b.reason?.trim()) fail(400, 'A new date and a reason are required')
      const due = Date.parse(`${b.dueOn}T23:59:00Z`)
      if (!(due > c.now) || due > Date.parse(f.firstSeenAt) + 730 * DAY) fail(400, 'Pick a future date within 2 years of first detection')
      const from = f.dueDate.slice(0, 10)
      f.dueDate = iso(due); f.dueDateReason = b.reason.trim()
      event(c, f.id, `SLA deadline changed ${from} → ${b.dueOn}: ${b.reason.trim()}`)
      audit(c, 'SLA_DEADLINE_CHANGED', 'FINDING', f.id, `${f.ruleId} → ${b.dueOn} · ${b.reason.trim()}`)
    } else return fail(405, 'Method not allowed')
    return done(findingView(f, snapshot(c), c.now))
  }
  if ((p = m(/^\/api\/findings\/([^/]+)$/))) {
    const f = loadFinding(c, p[1])
    if (method === 'GET') return json(findingView(f, snapshot(c), c.now))
    if (method === 'PATCH') {
      requireWrite(c)
      applyUpdate(c, f, b.assigneeId, b.teamId, b.workflow, b.campaignId)
      return done(findingView(f, snapshot(c), c.now))
    }
  }

  // campaigns
  if (path === '/api/campaigns') {
    if (method === 'GET') return json(d.campaigns.filter((x) => x.tenantId === T).sort((a, b) => b.createdAt.localeCompare(a.createdAt)).map((x) => campaignView(c, x.id)))
    if (method === 'POST') {
      requireWrite(c)
      if (!String(b.name ?? '').trim()) fail(400, 'Name is required')
      const camp = { id: uid(), tenantId: T, name: String(b.name).trim(), description: b.description || null, owner: b.owner || null, targetDate: b.targetDate ? iso(Date.parse(`${b.targetDate}T23:59:00Z`)) : null, status: 'ACTIVE' as const, createdAt: iso(Date.now()) }
      d.campaigns.push(camp)
      audit(c, 'CAMPAIGN_CREATED', 'CAMPAIGN', camp.id, camp.name)
      return done(campaignView(c, camp.id))
    }
  }
  if ((p = m(/^\/api\/campaigns\/([^/]+)$/))) {
    const camp = d.campaigns.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('Campaign')
    if (method === 'GET') return json(campaignView(c, camp.id))
    if (method === 'PUT') {
      requireWrite(c)
      Object.assign(camp, { name: String(b.name ?? camp.name).trim(), description: b.description || null, owner: b.owner || null, targetDate: b.targetDate ? iso(Date.parse(`${b.targetDate}T23:59:00Z`)) : null, status: b.status ?? camp.status })
      audit(c, 'CAMPAIGN_UPDATED', 'CAMPAIGN', camp.id, `${camp.name} · ${camp.status}`)
      return done(campaignView(c, camp.id))
    }
    if (method === 'DELETE') {
      requireAdmin(c)
      d.findings.forEach((f) => { if (f.campaignId === camp.id) f.campaignId = null })
      d.campaigns = d.campaigns.filter((x) => x.id !== camp.id)
      audit(c, 'CAMPAIGN_DELETED', 'CAMPAIGN', camp.id, camp.name)
      return done()
    }
  }

  // teams
  if (path === '/api/teams') {
    if (method === 'GET') return json(teamViews(c))
    if (method === 'POST') {
      requireAdmin(c)
      const name = String(b.name ?? '').trim()
      if (!name) fail(400, 'Name is required')
      if (d.teams.some((t) => t.tenantId === T && t.name.toLowerCase() === name.toLowerCase())) fail(409, 'A team with this name already exists')
      const t = { id: uid(), tenantId: T, name, description: b.description || null, createdAt: iso(Date.now()) }
      d.teams.push(t)
      audit(c, 'TEAM_CREATED', 'TEAM', t.id, t.name)
      return done(teamViews(c).find((x) => x.id === t.id))
    }
  }
  if ((p = m(/^\/api\/teams\/([^/]+)$/))) {
    requireAdmin(c)
    const t = d.teams.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('Team')
    if (method === 'PUT') {
      const name = String(b.name ?? '').trim()
      if (!name) fail(400, 'Name is required')
      if (t.name.toLowerCase() !== name.toLowerCase() && d.teams.some((x) => x.tenantId === T && x.name.toLowerCase() === name.toLowerCase())) fail(409, 'A team with this name already exists')
      t.name = name; t.description = b.description || null
      audit(c, 'TEAM_UPDATED', 'TEAM', t.id, t.name)
      return done(teamViews(c).find((x) => x.id === t.id))
    }
    if (method === 'DELETE') {
      d.teams = d.teams.filter((x) => x.id !== t.id)
      d.systems.forEach((s) => { if (s.teamId === t.id) s.teamId = null })
      d.findings.forEach((f) => { if (f.teamId === t.id) f.teamId = null })
      audit(c, 'TEAM_DELETED', 'TEAM', t.id, t.name)
      return done()
    }
  }

  // saved views
  if (path === '/api/views') {
    const mine = d.views.filter((v) => v.tenantId === T && v.userId === user.id)
    if (method === 'GET') return json(mine.sort((a, b) => a.name.localeCompare(b.name)).map(({ id, name, query, createdAt }): SavedViewDto => ({ id, name, query, createdAt })))
    if (method === 'POST') {
      if (mine.length >= 50) fail(400, 'Limit of 50 saved views reached')
      const name = String(b.name ?? '').trim()
      if (!name) fail(400, 'Name the view')
      const query = String(b.query ?? '').replace(/^\?/, '').split('&').filter((x) => x && !x.startsWith('page=')).join('&')
      const v = { id: uid(), tenantId: T, userId: user.id, name, query, createdAt: iso(Date.now()) }
      d.views.push(v)
      return done({ id: v.id, name, query, createdAt: v.createdAt })
    }
  }
  if ((p = m(/^\/api\/views\/([^/]+)$/)) && method === 'DELETE') {
    d.views.find((v) => v.id === p![1] && v.tenantId === T && v.userId === user.id) ?? notFound('View')
    d.views = d.views.filter((v) => v.id !== p![1])
    return done()
  }

  // webhooks
  if (path === '/api/webhooks') {
    requireAdmin(c)
    if (method === 'GET') return json(d.webhooks.filter((w) => w.tenantId === T).sort((a, b) => a.name.localeCompare(b.name)).map((w) => webhookView(w)))
    if (method === 'POST') {
      if (!String(b.name ?? '').trim() || !Array.isArray(b.events) || !b.events.length) fail(400, 'Name, URL and at least one event are required')
      validateWebhookUrl(String(b.url ?? ''))
      const bytes = new Uint8Array(24)
      crypto.getRandomValues(bytes)
      const secret = 'whsec_' + [...bytes].map((x) => x.toString(16).padStart(2, '0')).join('')
      const w = { id: uid(), tenantId: T, name: String(b.name).trim(), url: String(b.url).trim(), events: b.events as WebhookEvent[], enabled: true, createdAt: iso(Date.now()), lastStatus: null, lastDeliveryAt: null }
      d.webhooks.push(w)
      audit(c, 'WEBHOOK_CREATED', 'WEBHOOK', w.id, `${w.name} · ${w.url}`)
      return done(webhookView(w, secret))
    }
  }
  if ((p = m(/^\/api\/webhooks\/([^/]+)(\/test)?$/))) {
    requireAdmin(c)
    const w = d.webhooks.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('Webhook')
    if (p[2] && method === 'POST') {
      w.lastStatus = '200 (demo: simulated delivery)'
      w.lastDeliveryAt = iso(Date.now())
      return done({ status: w.lastStatus })
    }
    if (method === 'PUT') {
      if (!Array.isArray(b.events) || !b.events.length) fail(400, 'Pick at least one event')
      validateWebhookUrl(String(b.url ?? ''))
      Object.assign(w, { name: String(b.name).trim(), url: String(b.url).trim(), events: b.events, enabled: b.enabled ?? true })
      audit(c, 'WEBHOOK_UPDATED', 'WEBHOOK', w.id, w.name)
      return done(webhookView(w))
    }
    if (method === 'DELETE') {
      d.webhooks = d.webhooks.filter((x) => x.id !== w.id)
      audit(c, 'WEBHOOK_DELETED', 'WEBHOOK', w.id, w.name)
      return done()
    }
  }

  // tenant
  if (path === '/api/tenant') {
    if (method === 'GET') return json(tenantView(tenant))
    if (method === 'PUT') {
      requireAdmin(c)
      if (!String(b.name ?? '').trim()) fail(400, 'Name is required')
      tenant.name = String(b.name).trim(); tenant.industry = b.industry || null
      audit(c, 'TENANT_UPDATED', 'TENANT', T, tenant.name)
      return done(tenantView(tenant))
    }
    if (method === 'DELETE') {
      requireAdmin(c)
      if (String(b.confirmSlug ?? '').trim() !== tenant.slug) fail(400, 'Type the organization slug to confirm')
      purgeTenant(d, T)
      return done()
    }
  }
  if (method === 'PUT' && path === '/api/tenant/sla') {
    requireAdmin(c)
    const s = { criticalDays: Number(b.criticalDays), highDays: Number(b.highDays), mediumDays: Number(b.mediumDays), lowDays: Number(b.lowDays) }
    if (Object.values(s).some((v) => !Number.isInteger(v) || v < 1 || v > 730)) fail(400, 'SLA windows must be between 1 and 365 days')
    if (!(s.criticalDays <= s.highDays && s.highDays <= s.mediumDays && s.mediumDays <= s.lowDays)) fail(400, 'SLA windows must not get shorter for lower severities')
    tenant.sla = s
    audit(c, 'SLA_POLICY_UPDATED', 'TENANT', T, `CRITICAL ${s.criticalDays}d · HIGH ${s.highDays}d · MEDIUM ${s.mediumDays}d · LOW ${s.lowDays}d`)
    return done(tenantView(tenant))
  }
  if (path === '/api/tenant/members') {
    if (method === 'GET') return json(d.memberships.filter((x) => x.tenantId === T).sort((a, b) => a.createdAt.localeCompare(b.createdAt)).map((x) => memberView(d, x)))
    if (method === 'POST') {
      requireAdmin(c)
      const email = String(b.email ?? '').trim().toLowerCase()
      if (!/^\S+@\S+\.\S+$/.test(email) || !String(b.fullName ?? '').trim()) fail(400, 'Enter a name and a valid email')
      let target = d.users.find((u) => u.email === email)
      let temp: string | null = null
      if (!target) {
        temp = tempPassword()
        target = { id: uid(), email, fullName: String(b.fullName).trim(), password: temp, lastLoginAt: null }
        d.users.push(target)
      } else if (d.memberships.some((x) => x.userId === target!.id && x.tenantId === T)) fail(409, 'User is already a member')
      const mem: Membership = { id: uid(), userId: target.id, tenantId: T, role: b.role ?? 'VIEWER', createdAt: iso(Date.now()) }
      d.memberships.push(mem)
      audit(c, 'MEMBER_ADDED', 'USER', target.id, `${email} as ${mem.role}`)
      return done({ member: memberView(d, mem), temporaryPassword: temp })
    }
  }
  if ((p = m(/^\/api\/tenant\/members\/([^/]+)$/))) {
    requireAdmin(c)
    const mem = d.memberships.find((x) => x.id === p![1] && x.tenantId === T) ?? notFound('Member')
    const u = d.users.find((x) => x.id === mem.userId)!
    if (method === 'PATCH') {
      if (mem.userId === user.id && b.role !== 'ADMIN') fail(400, 'You cannot demote yourself')
      mem.role = b.role
      audit(c, 'MEMBER_ROLE_CHANGED', 'USER', u.id, `${u.email} → ${b.role}`)
      return done(memberView(d, mem))
    }
    if (method === 'DELETE') {
      if (mem.userId === user.id) fail(400, 'You cannot remove yourself')
      d.memberships = d.memberships.filter((x) => x.id !== mem.id)
      audit(c, 'MEMBER_REMOVED', 'USER', u.id, u.email)
      return done()
    }
  }
  if (method === 'GET' && path === '/api/tenant/audit') {
    const limit = Math.min(Math.max(Number(q.get('limit') ?? 100), 1), 500)
    return json(d.audit.filter((e) => e.tenantId === T).sort((a, b) => b.createdAt.localeCompare(a.createdAt)).slice(0, limit)
      .map(({ id, actorEmail, action, targetType, targetId, details, createdAt }): AuditView => ({ id, actorEmail, action, targetType, targetId, details, createdAt })))
  }

  return fail(404, `No demo handler for ${method} ${path}`)
}
