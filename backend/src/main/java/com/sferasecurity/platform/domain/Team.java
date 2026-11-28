package com.sferasecurity.platform.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** A group of people that owns systems and remediates findings (e.g. "Payments squad"). */
@Entity
@Table(name = "teams")
public class Team {
    @Id
    private UUID id;
    private UUID tenantId;
    private String name;
    private String description;
    private Instant createdAt;

    protected Team() {
    }

    public Team(UUID tenantId, String name, String description) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.name = name;
        this.description = description;
        this.createdAt = Instant.now();
    }

    public void update(String name, String description) {
        this.name = name;
        this.description = description;
    }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public Instant getCreatedAt() { return createdAt; }
}
