// Stored shapes of the in-browser demo backend. Views (FindingView, SystemView, …) are derived from these.
import type {
  Category, ComponentType, Criticality, FindingStatus, LanguageStack, Role, ScanCadence, ScanStatus, Scanner,
  Severity, SourceType, WebhookEvent, Workflow,
} from '../types'

export interface User { id: string; email: string; fullName: string; password: string; lastLoginAt: string | null }
export interface Tenant {
  id: string; name: string; slug: string; industry: string | null; createdAt: string
  sla: { criticalDays: number; highDays: number; mediumDays: number; lowDays: number }
}
export interface Membership { id: string; userId: string; tenantId: string; role: Role; createdAt: string }
export interface Team { id: string; tenantId: string; name: string; description: string | null; createdAt: string }
export interface System {
  id: string; tenantId: string; name: string; description: string | null; owner: string | null
  businessCriticality: Criticality; teamId: string | null; createdAt: string
}
export interface Component {
  id: string; tenantId: string; systemId: string; name: string; componentType: ComponentType
  languageStack: LanguageStack; detectedStack: string | null; sourceType: SourceType; repositoryUrl: string | null
  branch: string | null; archiveName: string | null; createdAt: string; lastScanAt: string | null; scanCadence: ScanCadence
}
export interface Scan {
  id: string; tenantId: string; componentId: string; status: ScanStatus; triggeredBy: string | null
  queuedAt: string; startedAt: string | null; finishedAt: string | null; newFindings: number
  updatedFindings: number; resolvedFindings: number; scannerSummary: string | null; errorMessage: string | null
}
export interface Finding {
  id: string; tenantId: string; componentId: string; scanner: Scanner; category: Category | null; ruleId: string
  title: string; description: string | null; severity: Severity; filePath: string | null; lineNumber: number | null
  packageName: string | null; installedVersion: string | null; fixedVersion: string | null; referenceUrl: string | null
  status: FindingStatus; firstSeenAt: string; lastSeenAt: string; dueDate: string; resolvedAt: string | null
  kev: boolean; epss: number | null; workflow: Workflow; assigneeId: string | null; teamId: string | null
  campaignId: string | null; statusReason: string | null; exceptionExpiresAt: string | null
  exceptionApprovedBy: string | null; dueDateReason: string | null; lastScanId: string | null; fixStarted: boolean
}
export interface Activity { id: string; tenantId: string; findingId: string; authorEmail: string | null; kind: 'COMMENT' | 'EVENT'; body: string; createdAt: string }
export interface Campaign {
  id: string; tenantId: string; name: string; description: string | null; owner: string | null
  targetDate: string | null; status: 'ACTIVE' | 'COMPLETED'; createdAt: string
}
export interface SavedView { id: string; tenantId: string; userId: string; name: string; query: string; createdAt: string }
export interface Webhook {
  id: string; tenantId: string; name: string; url: string; events: WebhookEvent[]; enabled: boolean
  createdAt: string; lastStatus: string | null; lastDeliveryAt: string | null
}
export interface AuditEvent {
  id: string; tenantId: string; actorEmail: string | null; action: string; targetType: string | null
  targetId: string | null; details: string | null; createdAt: string
}

export interface Db {
  version: number
  seededAt: string
  users: User[]
  tenants: Tenant[]
  memberships: Membership[]
  teams: Team[]
  systems: System[]
  components: Component[]
  scans: Scan[]
  findings: Finding[]
  activity: Activity[]
  campaigns: Campaign[]
  views: SavedView[]
  webhooks: Webhook[]
  audit: AuditEvent[]
}
