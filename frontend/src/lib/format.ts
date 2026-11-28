import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'
import type { Category, ComponentType, FindingStatus, LanguageStack, Priority, Scanner, Severity, SlaStatus, WebhookEvent, Workflow } from './types'

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs))

const dateFmt = new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: 'short', year: 'numeric' })
const dateTimeFmt = new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' })

export const fmtDate = (iso: string | null | undefined) => (iso ? dateFmt.format(new Date(iso)) : '—')
export const fmtDateTime = (iso: string | null | undefined) => (iso ? dateTimeFmt.format(new Date(iso)) : '—')

export function timeAgo(iso: string | null | undefined): string {
  if (!iso) return 'never'
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000)
  if (s < 60) return 'just now'
  const m = Math.round(s / 60)
  if (m < 60) return `${m}m ago`
  const h = Math.round(m / 60)
  if (h < 24) return `${h}h ago`
  const d = Math.round(h / 24)
  return d < 45 ? `${d}d ago` : fmtDate(iso)
}

export const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
export const SLA_STATUSES: Exclude<SlaStatus, 'NONE'>[] = ['BREACHED', 'AT_RISK', 'ON_TRACK']
export const SCANNERS: Scanner[] = ['TRIVY', 'GRYPE', 'SEMGREP', 'GITLEAKS', 'TRUFFLEHOG']
export const CATEGORIES: Category[] = ['SCA', 'CONTAINER', 'IAC', 'SAST', 'SECRET']
export const COMPONENT_TYPES: ComponentType[] = ['APPLICATION', 'DATABASE', 'DATA_PIPELINE']

export const severityColor: Record<Severity, string> = {
  CRITICAL: 'var(--color-sev-critical)',
  HIGH: 'var(--color-sev-high)',
  MEDIUM: 'var(--color-sev-medium)',
  LOW: 'var(--color-sev-low)',
}

export const scannerLabel: Record<Scanner, string> = {
  TRIVY: 'Trivy', GRYPE: 'Grype', SEMGREP: 'Semgrep', GITLEAKS: 'Gitleaks', TRUFFLEHOG: 'TruffleHog',
}

export const categoryLabel: Record<Category, string> = {
  SCA: 'Dependencies (SCA)', CONTAINER: 'Container & image', IAC: 'Infrastructure as code', SAST: 'Source code (SAST)', SECRET: 'Secrets',
}

export const componentTypeLabel: Record<ComponentType, string> = {
  APPLICATION: 'Application', DATABASE: 'Database', DATA_PIPELINE: 'Data pipeline',
}

export const stackLabel: Record<LanguageStack, string> = {
  JAVA_MAVEN: 'Java · Maven', NODE_NPM: 'Node.js · npm', PYTHON_PIP: 'Python · pip', GO: 'Go',
  DOCKER_ONLY: 'Docker only', SQL_DDL: 'SQL / DDL', DATA_ENGINEERING: 'Data engineering', POLYGLOT: 'Polyglot',
}

export const slaLabel: Record<SlaStatus, string> = {
  BREACHED: 'Breached', AT_RISK: 'At risk', ON_TRACK: 'On track', NONE: 'Resolved',
}

export const total = (c: { critical: number; high: number; medium: number; low: number }) =>
  c.critical + c.high + c.medium + c.low

export const PRIORITIES: Priority[] = ['P1', 'P2', 'P3', 'P4']
export const WORKFLOWS: Workflow[] = ['TRIAGE', 'CONFIRMED', 'IN_PROGRESS', 'READY_FOR_RETEST']
export const workflowLabel: Record<Workflow, string> = {
  TRIAGE: 'Triage', CONFIRMED: 'Confirmed', IN_PROGRESS: 'In progress', READY_FOR_RETEST: 'Ready for retest',
}
export const statusLabel: Record<FindingStatus, string> = {
  OPEN: 'Open', RESOLVED: 'Resolved', ACCEPTED_RISK: 'Risk accepted', FALSE_POSITIVE: 'False positive',
}
export const priorityStyle: Record<Priority, string> = {
  P1: 'bg-rose-600 text-white', P2: 'bg-orange-500 text-white', P3: 'bg-amber-400 text-[#2a2000]', P4: 'bg-slate-300 text-slate-700',
}
export const WEBHOOK_EVENTS: { key: WebhookEvent; label: string }[] = [
  { key: 'FINDING_CRITICAL', label: 'New critical / actively exploited finding' },
  { key: 'SLA_BREACHED', label: 'SLA deadline breached' },
  { key: 'RISK_ACCEPTED', label: 'Risk accepted' },
  { key: 'SCAN_FAILED', label: 'Scan failed' },
  { key: 'SCAN_COMPLETED', label: 'Scan completed' },
]
