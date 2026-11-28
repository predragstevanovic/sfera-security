package com.sferasecurity.platform.domain;

import com.sferasecurity.platform.domain.Types.CampaignStatus;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** A remediation campaign: a named batch of findings with an owner and a target date. */
@Entity
@Table(name = "campaigns")
public class Campaign {
    @Id
    private UUID id;
    private UUID tenantId;
    private String name;
    private String description;
    private String owner;
    private Instant targetDate;
    @Enumerated(EnumType.STRING)
    private CampaignStatus status;
    private Instant createdAt;

    protected Campaign() {
    }

    public Campaign(UUID tenantId, String name, String description, String owner, Instant targetDate) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.createdAt = Instant.now();
        update(name, description, owner, targetDate, CampaignStatus.ACTIVE);
    }

    public void update(String name, String description, String owner, Instant targetDate, CampaignStatus status) {
        this.name = name;
        this.description = description;
        this.owner = owner;
        this.targetDate = targetDate;
        this.status = status == null ? CampaignStatus.ACTIVE : status;
    }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public String getOwner() { return owner; }
    public Instant getTargetDate() { return targetDate; }
    public CampaignStatus getStatus() { return status; }
    public Instant getCreatedAt() { return createdAt; }
}
