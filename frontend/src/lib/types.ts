export type Role = 'ADMIN' | 'ANALYST' | 'VIEWER'
export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type SlaStatus = 'BREACHED' | 'AT_RISK' | 'ON_TRACK' | 'NONE'
export type Scanner = 'TRIVY' | 'GRYPE' | 'SEMGREP' | 'GITLEAKS' | 'TRUFFLEHOG'
export type Category = 'SCA' | 'CONTAINER' | 'IAC' | 'SAST' | 'SECRET'
export type ComponentType = 'APPLICATION' | 'DATABASE' | 'DATA_PIPELINE'
export type LanguageStack =
  | 'JAVA_MAVEN' | 'NODE_NPM' | 'PYTHON_PIP' | 'GO' | 'DOCKER_ONLY' | 'SQL_DDL' | 'DATA_ENGINEERING' | 'POLYGLOT'
export type SourceType = 'GITHUB' | 'ARCHIVE'
export type ScanStatus = 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED'
export type Criticality = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type FindingStatus = 'OPEN' | 'RESOLVED' | 'ACCEPTED_RISK' | 'FALSE_POSITIVE'
export type Workflow = 'TRIAGE' | 'CONFIRMED' | 'IN_PROGRESS' | 'READY_FOR_RETEST'
export type Priority = 'P1' | 'P2' | 'P3' | 'P4'
export type ScanCadence = 'NONE' | 'DAILY' | 'WEEKLY'
export type WebhookEvent = 'FINDING_CRITICAL' | 'SLA_BREACHED' | 'SCAN_COMPLETED' | 'SCAN_FAILED' | 'RISK_ACCEPTED'

export interface TenantSummary { id: string; name: string; slug: string; industry: string | null; role: Role }
export interface UserView { id: string; email: string; fullName: string }
export interface Session {
  token: string
  expiresAt: string
  user: UserView
  activeTenant: TenantSummary
  tenants: TenantSummary[]
}

export interface SeverityCounts { critical: number; high: number; medium: number; low: number }

export interface SystemView {
  id: string; name: string; description: string | null; owner: string | null
  businessCriticality: Criticality; teamId: string | null; createdAt: string; componentCount: number
  openFindings: SeverityCounts; breached: number; riskScore: number
}

export interface ComponentView {
  id: string; systemId: string; systemName: string; name: string
  componentType: ComponentType; languageStack: LanguageStack; detectedStack: string | null
  sourceType: SourceType; repositoryUrl: string | null; branch: string | null; archiveName: string | null
  createdAt: string; lastScanAt: string | null; openFindings: SeverityCounts; lastScanStatus: ScanStatus | null
  scanCadence: ScanCadence
}

export interface ScanView {
  id: string; componentId: string; componentName: string; systemId: string | null; systemName: string
  status: ScanStatus; triggeredBy: string | null; queuedAt: string; startedAt: string | null
  finishedAt: string | null; durationSeconds: number | null; newFindings: number; updatedFindings: number
  resolvedFindings: number; scannerSummary: string | null; errorMessage: string | null
}

export interface FindingView {
  id: string; componentId: string; componentName: string; systemId: string | null; systemName: string
  scanner: Scanner; category: Category | null; ruleId: string; title: string; description: string | null
  severity: Severity; filePath: string | null; lineNumber: number | null; packageName: string | null
  installedVersion: string | null; fixedVersion: string | null; referenceUrl: string | null
  status: FindingStatus; firstSeenAt: string; lastSeenAt: string; dueDate: string
  resolvedAt: string | null; slaStatus: SlaStatus; daysRemaining: number | null
  priority: Priority; priorityScore: number; kev: boolean; epss: number | null; workflow: Workflow
  assigneeId: string | null; assigneeName: string | null; teamId: string | null; teamName: string | null
  campaignId: string | null; campaignName: string | null; statusReason: string | null
  exceptionExpiresAt: string | null; exceptionApprovedBy: string | null; dueDateReason: string | null
}

export interface Page<T> { items: T[]; total: number; page: number; size: number }

export interface Dashboard {
  open: SeverityCounts
  byPriority: Record<Priority, number>
  kevOpen: number
  acceptedRisk: number
  falsePositives: number
  assignedToMe: number
  unassigned: number
  sla: Record<'BREACHED' | 'AT_RISK' | 'ON_TRACK', number>
  byScanner: Record<Scanner, number>
  byCategory: Record<Category, number>
  resolvedLast30Days: number
  mttrDays: number | null
  slaCompliancePct: number
  systems: number
  components: number
  trend: { date: string; opened: number; resolved: number; open: number }[]
  topComponents: { componentId: string; componentName: string; systemName: string; open: SeverityCounts; breached: number }[]
  systemRisk: { systemId: string; name: string; riskScore: number; open: SeverityCounts; breached: number }[]
  recentScans: ScanView[]
}

export interface SlaPolicy { criticalDays: number; highDays: number; mediumDays: number; lowDays: number }
export interface TenantView { id: string; name: string; slug: string; industry: string | null; createdAt: string; sla: SlaPolicy }
export interface MemberView {
  membershipId: string; userId: string; email: string; fullName: string; role: Role
  joinedAt: string; lastLoginAt: string | null
}
export interface AuditView {
  id: string; actorEmail: string | null; action: string; targetType: string | null
  targetId: string | null; details: string | null; createdAt: string
}
export interface DemoAccount { email: string; password: string; description: string }

export interface TeamView { id: string; name: string; description: string | null; createdAt: string; systems: number; openFindings: number; breached: number }
export interface CampaignView {
  id: string; name: string; description: string | null; owner: string | null; targetDate: string | null
  status: 'ACTIVE' | 'COMPLETED'; createdAt: string; total: number; done: number; open: number; exceptions: number
  progressPct: number; overdue: boolean; openBySeverity: SeverityCounts
}
export interface SavedViewDto { id: string; name: string; query: string; createdAt: string }
export interface WebhookView {
  id: string; name: string; url: string; events: WebhookEvent[]; enabled: boolean; createdAt: string
  lastStatus: string | null; lastDeliveryAt: string | null; secret: string | null
}
export interface ActivityView { id: string; authorEmail: string | null; kind: 'COMMENT' | 'EVENT'; body: string; createdAt: string }

export type FixStrategy = 'DEPENDENCY_UPGRADE' | 'BASE_IMAGE_UPGRADE' | 'CODE_CHANGE' | 'SECRET_ROTATION' | 'CONFIG_CHANGE'

/** GET /api/findings/{id}/fix: an automatic patch (dependency bump) or step-by-step guidance. */
export interface FixPlan {
  findingId: string
  strategy: FixStrategy
  automated: boolean
  summary: string
  steps: string[]
  filePath: string | null
  fromVersion: string | null
  toVersion: string | null
  patch: string | null
  pullRequestAvailable: boolean
  pullRequestHint: string | null
}

export interface FixResponse {
  result: { mode: 'PULL_REQUEST' | 'MANUAL'; pullRequestUrl: string | null; branch: string | null }
  finding: FindingView
}
