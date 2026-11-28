package com.sferasecurity.platform.domain;

import com.sferasecurity.platform.domain.Types.ScanStatus;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "scans")
public class Scan {

    @Id
    private UUID id;
    private UUID tenantId;
    private UUID componentId;
    @Enumerated(EnumType.STRING)
    private ScanStatus status;
    private String triggeredBy;
    private Instant queuedAt;
    private Instant startedAt;
    private Instant finishedAt;
    private int newFindings;
    private int updatedFindings;
    private int resolvedFindings;
    private String scannerSummary;
    private String errorMessage;

    protected Scan() {
    }

    public Scan(UUID tenantId, UUID componentId, String triggeredBy) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.componentId = componentId;
        this.triggeredBy = triggeredBy;
        this.status = ScanStatus.QUEUED;
        this.queuedAt = Instant.now();
    }

    public void start() {
        this.status = ScanStatus.RUNNING;
        this.startedAt = Instant.now();
    }

    public void complete(int created, int updated, int resolved, String summary, String warnings) {
        this.status = ScanStatus.COMPLETED;
        this.finishedAt = Instant.now();
        this.newFindings = created;
        this.updatedFindings = updated;
        this.resolvedFindings = resolved;
        this.scannerSummary = truncate(summary, 500);
        this.errorMessage = truncate(warnings, 2000);
    }

    public void fail(String error) {
        this.status = ScanStatus.FAILED;
        this.finishedAt = Instant.now();
        this.errorMessage = truncate(error, 2000);
    }

    /** Back-dates a seeded historical scan. */
    public void backdate(Instant queued, Instant finished) {
        this.queuedAt = queued;
        this.startedAt = queued.plusSeconds(3);
        this.finishedAt = finished;
    }

    private static String truncate(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public UUID getComponentId() { return componentId; }
    public ScanStatus getStatus() { return status; }
    public String getTriggeredBy() { return triggeredBy; }
    public Instant getQueuedAt() { return queuedAt; }
    public Instant getStartedAt() { return startedAt; }
    public Instant getFinishedAt() { return finishedAt; }
    public int getNewFindings() { return newFindings; }
    public int getUpdatedFindings() { return updatedFindings; }
    public int getResolvedFindings() { return resolvedFindings; }
    public String getScannerSummary() { return scannerSummary; }
    public String getErrorMessage() { return errorMessage; }
}
