package com.sferasecurity.platform.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** A named findings filter of one user (the query string of the findings page). */
@Entity
@Table(name = "saved_views")
public class SavedView {
    @Id
    private UUID id;
    private UUID tenantId;
    private UUID userId;
    private String name;
    private String query;
    private Instant createdAt;

    protected SavedView() {
    }

    public SavedView(UUID tenantId, UUID userId, String name, String query) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.userId = userId;
        this.name = name;
        this.query = query;
        this.createdAt = Instant.now();
    }

    public void update(String name, String query) {
        this.name = name;
        this.query = query;
    }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public UUID getUserId() { return userId; }
    public String getName() { return name; }
    public String getQuery() { return query; }
    public Instant getCreatedAt() { return createdAt; }
}
