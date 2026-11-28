package com.sferasecurity.platform.domain;

import com.sferasecurity.platform.domain.Types.Criticality;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** A logical application/product of a tenant. Named to avoid clashing with java.lang.System. */
@Entity
@Table(name = "systems")
public class SecuritySystem {

    @Id
    private UUID id;
    private UUID tenantId;
    private String name;
    private String description;
    private String owner;
    @Enumerated(EnumType.STRING)
    private Criticality businessCriticality;
    private Instant createdAt;
    private UUID teamId;

    protected SecuritySystem() {
    }

    public SecuritySystem(UUID tenantId, String name, String description, String owner, Criticality criticality) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.name = name;
        this.description = description;
        this.owner = owner;
        this.businessCriticality = criticality;
        this.createdAt = Instant.now();
    }

    public void update(String name, String description, String owner, Criticality criticality) {
        this.name = name;
        this.description = description;
        this.owner = owner;
        this.businessCriticality = criticality;
    }

    public UUID getTeamId() { return teamId; }
    public void setTeamId(UUID teamId) { this.teamId = teamId; }
    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public String getOwner() { return owner; }
    public Criticality getBusinessCriticality() { return businessCriticality; }
    public Instant getCreatedAt() { return createdAt; }
}
