package com.sferasecurity.platform.domain;

import com.sferasecurity.platform.domain.Types.Category;
import com.sferasecurity.platform.domain.Types.FindingStatus;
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

    public void setLastScanId(UUID lastScanId) { this.lastScanId = lastScanId; }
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
