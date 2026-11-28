package com.sferasecurity.platform.domain;

import com.sferasecurity.platform.domain.Types.ComponentType;
import com.sferasecurity.platform.domain.Types.LanguageStack;
import com.sferasecurity.platform.domain.Types.ScanCadence;
import com.sferasecurity.platform.domain.Types.SourceType;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "components")
public class Component {

    @Id
    private UUID id;
    private UUID tenantId;
    private UUID systemId;
    private String name;
    @Enumerated(EnumType.STRING)
    private ComponentType componentType;
    @Enumerated(EnumType.STRING)
    private LanguageStack languageStack;
    private String detectedStack;
    @Enumerated(EnumType.STRING)
    private SourceType sourceType;
    private String repositoryUrl;
    private String branch;
    private String archiveName;
    private Instant createdAt;
    private Instant lastScanAt;
    @Enumerated(EnumType.STRING)
    private ScanCadence scanCadence = ScanCadence.NONE;

    protected Component() {
    }

    public Component(UUID tenantId, UUID systemId, String name, ComponentType type, LanguageStack stack, SourceType sourceType,
                     String repositoryUrl, String branch) {
        this.id = UUID.randomUUID();
        this.tenantId = tenantId;
        this.systemId = systemId;
        this.name = name;
        this.componentType = type;
        this.languageStack = stack;
        this.sourceType = sourceType;
        this.repositoryUrl = repositoryUrl;
        this.branch = branch;
        this.createdAt = Instant.now();
    }

    public ScanCadence getScanCadence() { return scanCadence; }
    public void setScanCadence(ScanCadence scanCadence) { this.scanCadence = scanCadence == null ? ScanCadence.NONE : scanCadence; }
    public UUID getId() { return id; }
    public UUID getTenantId() { return tenantId; }
    public UUID getSystemId() { return systemId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public ComponentType getComponentType() { return componentType; }
    public void setComponentType(ComponentType componentType) { this.componentType = componentType; }
    public String getDetectedStack() { return detectedStack; }
    public void setDetectedStack(String detectedStack) { this.detectedStack = detectedStack; }
    public LanguageStack getLanguageStack() { return languageStack; }
    public void setLanguageStack(LanguageStack languageStack) { this.languageStack = languageStack; }
    public SourceType getSourceType() { return sourceType; }
    public String getRepositoryUrl() { return repositoryUrl; }
    public void setRepositoryUrl(String repositoryUrl) { this.repositoryUrl = repositoryUrl; }
    public String getBranch() { return branch; }
    public void setBranch(String branch) { this.branch = branch; }
    public String getArchiveName() { return archiveName; }
    public void setArchiveName(String archiveName) { this.archiveName = archiveName; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastScanAt() { return lastScanAt; }
    public void setLastScanAt(Instant lastScanAt) { this.lastScanAt = lastScanAt; }
}
