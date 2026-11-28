package com.sferasecurity.platform.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "audit_events")
public class AuditEvent {

    @Id
    private UUID id;
    private UUID tenantId;
    private String actorEmail;
    private String action;
    private String targetType;
    private UUID targetId;
    private String details;
    private Instant createdAt;

    protected AuditEvent() {
    }

    public AuditEvent(UUID tenantId, String actorEmail, String action, String targetType, UUID targetId,
                      String details) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.actorEmail = actorEmail;
        this.action = action;
        this.targetType = targetType;
        this.targetId = targetId;
        this.details = details == null || details.length() <= 1000 ? details : details.substring(0, 1000);
        this.createdAt = Instant.now();
    }

    public void backdate(Instant at) {
        this.createdAt = at;
    }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public String getActorEmail() { return actorEmail; }
    public String getAction() { return action; }
    public String getTargetType() { return targetType; }
    public UUID getTargetId() { return targetId; }
    public String getDetails() { return details; }
    public Instant getCreatedAt() { return createdAt; }
}
