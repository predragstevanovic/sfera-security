package com.sferasecurity.platform.domain;

import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.Priority;
import com.sferasecurity.platform.domain.Types.Workflow;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.Severity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "findings")
public class Finding {

    @Id
    private UUID id;
    private UUID tenantId;
    private UUID componentId;
    private String fingerprint;
    @Enumerated(EnumType.STRING)
    private ScannerType scanner;
    @Enumerated(EnumType.STRING)
    private Category category;
    private String ruleId;
    private String title;
    @Column(columnDefinition = "text")
    private String description;
    @Enumerated(EnumType.STRING)
    private Severity severity;
    /** 0 = CRITICAL … 3 = LOW, so ordering by severity is by impact, not alphabet. */
    private int severityRank;
    private String filePath;
    private Integer lineNumber;
    private String packageName;
    private String installedVersion;
    private String fixedVersion;
    private String referenceUrl;
    @Enumerated(EnumType.STRING)
    private FindingStatus status;
    private Instant firstSeenAt;
    private Instant lastSeenAt;
    private Instant dueDate;
    private Instant resolvedAt;
    private UUID lastScanId;
    @Enumerated(EnumType.STRING)
    private Workflow workflow = Workflow.TRIAGE;
    private UUID assigneeId;
    private UUID teamId;
    private UUID campaignId;
    private boolean kev;
    private Double epss;
    private int priorityScore;
    @Enumerated(EnumType.STRING)
    private Priority priority = Priority.P4;
    private String statusReason;
    private Instant exceptionExpiresAt;
    private String exceptionApprovedBy;
    private String dueDateReason;
    private boolean breachNotified;

    protected Finding() {
    }

    public Finding(UUID tenantId, UUID componentId, String fingerprint, ScannerType scanner, String ruleId,
                   Severity severity, Instant now, Instant dueDate) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.componentId = componentId;
        this.fingerprint = fingerprint;
        this.scanner = scanner;
        this.ruleId = ruleId;
        this.severity = severity;
        this.severityRank = severity.ordinal();
        this.status = FindingStatus.OPEN;
        this.firstSeenAt = now;
        this.lastSeenAt = now;
        this.dueDate = dueDate;
    }

    /** Seen again in a later scan: only last_seen moves; first_seen and due_date are preserved. */
    public void seenAgain(Instant now, UUID scanId) {
        this.lastSeenAt = now;
        this.lastScanId = scanId;
    }

    /** Was open, absent from the latest scan of its scanner. */
    public void resolve(Instant now) {
        this.status = FindingStatus.RESOLVED;
        this.resolvedAt = now;
    }

    /** A resolved finding re-appeared: it is a regression and starts a fresh SLA clock. */
    public void reopen(Instant now, Instant newDueDate, UUID scanId) {
        this.status = FindingStatus.OPEN;
        this.resolvedAt = null;
        this.workflow = Workflow.TRIAGE;
        this.statusReason = null;
        this.exceptionExpiresAt = null;
        this.exceptionApprovedBy = null;
        this.breachNotified = false;
        this.firstSeenAt = now;
        this.lastSeenAt = now;
        this.dueDate = newDueDate;
        this.lastScanId = scanId;
    }

    public void describe(Category category, String title, String description, String filePath, Integer lineNumber, String packageName,
                         String installedVersion, String fixedVersion, String referenceUrl) {
        this.category = category;
        this.title = cut(title, 500);
        this.description = description;
        this.filePath = cut(filePath, 1000);
        this.lineNumber = lineNumber;
        this.packageName = cut(packageName, 255);
        this.installedVersion = cut(installedVersion, 120);
        this.fixedVersion = cut(fixedVersion, 255);
        this.referenceUrl = cut(referenceUrl, 1000);
    }

    /** Used only by the demo seeder to build a realistic history. */
    public void seedTimeline(Instant firstSeen, Instant lastSeen, Instant due, Instant resolvedAt) {
        this.firstSeenAt = firstSeen;
        this.lastSeenAt = lastSeen;
        this.dueDate = due;
        if (resolvedAt != null) {
            this.status = FindingStatus.RESOLVED;
            this.resolvedAt = resolvedAt;
        }
    }

    private static String cut(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }

    /** Risk exception approved by an admin; pauses the SLA until it expires. */
    public void acceptRisk(String reason, Instant expiresAt, String approver) {
        this.status = FindingStatus.ACCEPTED_RISK;
        this.statusReason = reason;
        this.exceptionExpiresAt = expiresAt;
        this.exceptionApprovedBy = approver;
    }

    /** Suppressed as a false positive; the fingerprint keeps it suppressed in future scans. */
    public void markFalsePositive(String reason, String by) {
        this.status = FindingStatus.FALSE_POSITIVE;
        this.statusReason = reason;
        this.exceptionApprovedBy = by;
        this.exceptionExpiresAt = null;
    }

    /** Back to OPEN from an exception (manual, or when a risk acceptance expires). */
    public void reinstate(String reason) {
        this.status = FindingStatus.OPEN;
        this.workflow = Workflow.TRIAGE;
        this.statusReason = reason;
        this.exceptionExpiresAt = null;
        this.exceptionApprovedBy = null;
    }

    public void extendDueDate(Instant newDue, String reason) {
        this.dueDate = newDue;
        this.dueDateReason = reason;
        this.breachNotified = false;
    }

    public void applyIntel(boolean kev, Double epss) {
        this.kev = kev;
        this.epss = epss;
    }

    public void setPriority(int score, Priority priority) {
        this.priorityScore = score;
        this.priority = priority;
    }

    public void setLastScanId(UUID lastScanId) { this.lastScanId = lastScanId; }
    public Workflow getWorkflow() { return workflow; }
    public void setWorkflow(Workflow workflow) { this.workflow = workflow; }
    public UUID getAssigneeId() { return assigneeId; }
    public void setAssigneeId(UUID assigneeId) { this.assigneeId = assigneeId; }
    public UUID getTeamId() { return teamId; }
    public void setTeamId(UUID teamId) { this.teamId = teamId; }
    public UUID getCampaignId() { return campaignId; }
    public void setCampaignId(UUID campaignId) { this.campaignId = campaignId; }
    public boolean isKev() { return kev; }
    public Double getEpss() { return epss; }
    public int getPriorityScore() { return priorityScore; }
    public Priority getPriority() { return priority; }
    public String getStatusReason() { return statusReason; }
    public Instant getExceptionExpiresAt() { return exceptionExpiresAt; }
    public String getExceptionApprovedBy() { return exceptionApprovedBy; }
    public String getDueDateReason() { return dueDateReason; }
    public boolean isBreachNotified() { return breachNotified; }
    public void setBreachNotified(boolean breachNotified) { this.breachNotified = breachNotified; }
    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public UUID getComponentId() { return componentId; }
    public String getFingerprint() { return fingerprint; }
    public ScannerType getScanner() { return scanner; }
    public Category getCategory() { return category; }
    public String getRuleId() { return ruleId; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) {
        this.severity = severity;
        this.severityRank = severity.ordinal();
    }
    public String getFilePath() { return filePath; }
    public Integer getLineNumber() { return lineNumber; }
    public String getPackageName() { return packageName; }
    public String getInstalledVersion() { return installedVersion; }
    public String getFixedVersion() { return fixedVersion; }
    public String getReferenceUrl() { return referenceUrl; }
    public FindingStatus getStatus() { return status; }
    public Instant getFirstSeenAt() { return firstSeenAt; }
    public Instant getLastSeenAt() { return lastSeenAt; }
    public Instant getDueDate() { return dueDate; }
    public Instant getResolvedAt() { return resolvedAt; }
    public UUID getLastScanId() { return lastScanId; }
}
