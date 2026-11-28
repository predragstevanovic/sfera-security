package com.sferasecurity.platform.domain;

import com.sferasecurity.platform.domain.Types.ActivityKind;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

/** Timeline entry of a finding: a human comment or a system/workflow event. */
@Entity
@Table(name = "finding_activity")
public class FindingActivity {
    @Id
    private UUID id;
    private UUID tenantId;
    private UUID findingId;
    private String authorEmail;
    @Enumerated(EnumType.STRING)
    private ActivityKind kind;
    @Column(columnDefinition = "text")
    private String body;
    private Instant createdAt;

    protected FindingActivity() {
    }

    public FindingActivity(UUID tenantId, UUID findingId, String authorEmail, ActivityKind kind, String body) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.findingId = findingId;
        this.authorEmail = authorEmail;
        this.kind = kind;
        this.body = body;
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public UUID getFindingId() { return findingId; }
    public String getAuthorEmail() { return authorEmail; }
    public ActivityKind getKind() { return kind; }
    public String getBody() { return body; }
    public Instant getCreatedAt() { return createdAt; }
}
