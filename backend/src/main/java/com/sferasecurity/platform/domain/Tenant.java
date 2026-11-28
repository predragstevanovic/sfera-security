package com.sferasecurity.platform.domain;

import com.sferasecurity.platform.domain.Types.Severity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "tenants")
public class Tenant {

    @Id
    private UUID id;
    private String name;
    private String slug;
    private String industry;
    @Column(name = "sla_critical_days")
    private int slaCriticalDays = 30;
    @Column(name = "sla_high_days")
    private int slaHighDays = 60;
    @Column(name = "sla_medium_days")
    private int slaMediumDays = 90;
    @Column(name = "sla_low_days")
    private int slaLowDays = 120;
    private Instant createdAt;

    protected Tenant() {
    }

    public Tenant(String name, String slug, String industry) {
        this.id = UUID.randomUUID();
        this.name = name;
        this.slug = slug;
        this.industry = industry;
        this.createdAt = Instant.now();
    }

    /** SLA remediation window in days for the given severity, from this tenant's policy. */
    public int slaDays(Severity severity) {
        return switch (severity) {
            case CRITICAL -> slaCriticalDays;
            case HIGH -> slaHighDays;
            case MEDIUM -> slaMediumDays;
            case LOW -> slaLowDays;
        };
    }

    public void updateSla(int critical, int high, int medium, int low) {
        this.slaCriticalDays = critical;
        this.slaHighDays = high;
        this.slaMediumDays = medium;
        this.slaLowDays = low;
    }

    public UUID getId() { return id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getSlug() { return slug; }
    public String getIndustry() { return industry; }
    public void setIndustry(String industry) { this.industry = industry; }
    public int getSlaCriticalDays() { return slaCriticalDays; }
    public int getSlaHighDays() { return slaHighDays; }
    public int getSlaMediumDays() { return slaMediumDays; }
    public int getSlaLowDays() { return slaLowDays; }
    public Instant getCreatedAt() { return createdAt; }
}
