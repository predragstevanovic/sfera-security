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
  businessCriticality: Criticality; createdAt: string; componentCount: number
  openFindings: SeverityCounts; breached: number; riskScore: number
}

export interface ComponentView {
  id: string; systemId: string; systemName: string; name: string
  componentType: ComponentType; languageStack: LanguageStack; detectedStack: string | null
  sourceType: SourceType; repositoryUrl: string | null; branch: string | null; archiveName: string | null
  createdAt: string; lastScanAt: string | null; openFindings: SeverityCounts; lastScanStatus: ScanStatus | null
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
  status: 'OPEN' | 'RESOLVED'; firstSeenAt: string; lastSeenAt: string; dueDate: string
  resolvedAt: string | null; slaStatus: SlaStatus; daysRemaining: number | null
}

export interface Page<T> { items: T[]; total: number; page: number; size: number }

export interface Dashboard {
  open: SeverityCounts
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
