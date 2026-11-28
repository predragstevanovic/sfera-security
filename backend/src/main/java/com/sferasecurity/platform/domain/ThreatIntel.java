package com.sferasecurity.platform.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/** Cached public threat intelligence for one CVE: CISA KEV membership and FIRST EPSS score. */
@Entity
@Table(name = "threat_intel")
public class ThreatIntel {
    @Id
    private String cve;
    private boolean kev;
    private String kevAdded;
    private Double epss;
    private Double percentile;
    private Instant updatedAt;

    protected ThreatIntel() {
    }

    public ThreatIntel(String cve) {
        this.cve = cve;
        this.updatedAt = Instant.now();
    }

    public void update(boolean kev, String kevAdded, Double epss, Double percentile) {
        this.kev = kev;
        this.kevAdded = kevAdded;
        if (epss != null) {
            this.epss = epss;
            this.percentile = percentile;
        }
        this.updatedAt = Instant.now();
    }

    public String getCve() { return cve; }
    public boolean isKev() { return kev; }
    public String getKevAdded() { return kevAdded; }
    public Double getEpss() { return epss; }
    public Double getPercentile() { return percentile; }
    public Instant getUpdatedAt() { return updatedAt; }
}
