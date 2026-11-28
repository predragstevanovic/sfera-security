package com.sferasecurity.platform.remediation;

import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Types.ScanCadence;
import com.sferasecurity.platform.domain.Types.ScanStatus;
import com.sferasecurity.platform.domain.Types.WebhookEvent;
import com.sferasecurity.platform.repo.ComponentRepository;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.ScanRepository;
import com.sferasecurity.platform.scan.ScanService;
import java.time.Duration;
import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;

import org.springframework.transaction.support.TransactionTemplate;

/** Background jobs of the remediation lifecycle. All are idempotent and safe to re-run. */
@org.springframework.stereotype.Component
public class RemediationJobs {

    private static final Logger log = LoggerFactory.getLogger(RemediationJobs.class);

    private final FindingRepository findings;
    private final ComponentRepository components;
    private final ScanRepository scans;
    private final ScanService scanService;
    private final RemediationService remediation;
    private final ThreatIntelService intel;
    private final NotificationService notifications;
    private final TransactionTemplate tx;

    public RemediationJobs(FindingRepository findings, ComponentRepository components, ScanRepository scans,
                           ScanService scanService, RemediationService remediation, ThreatIntelService intel,
                           NotificationService notifications, TransactionTemplate tx) {
        this.findings = findings;
        this.components = components;
        this.scans = scans;
        this.scanService = scanService;
        this.remediation = remediation;
        this.intel = intel;
        this.notifications = notifications;
        this.tx = tx;
    }

    /** Risk acceptances are temporary: once expired, the finding is OPEN again and the SLA counts. */
    @Scheduled(initialDelay = 60_000, fixedDelay = 15 * 60_000)
    public void expireRiskAcceptances() {
        tx.executeWithoutResult(s -> {
            List<Finding> expired = findings.findExpiredExceptions(Instant.now());
            for (Finding f : expired) {
                f.reinstate("Risk acceptance expired");
                remediation.event(f.getTenantId(), f.getId(), "system", "Risk acceptance expired, finding reopened");
            }
            findings.saveAll(expired);
            if (!expired.isEmpty()) {
                log.info("Reopened {} findings with expired risk acceptance", expired.size());
            }
        });
    }

    /** Notifies each tenant once per finding when its SLA deadline passes. */
    @Scheduled(initialDelay = 90_000, fixedDelay = 30 * 60_000)
    public void notifySlaBreaches() {
        Map<UUID, List<Finding>> byTenant = tx.execute(s -> {
            List<Finding> breached = findings.findNewlyBreached(Instant.now());
            breached.forEach(f -> f.setBreachNotified(true));
            findings.saveAll(breached);
            return breached.stream().collect(Collectors.groupingBy(Finding::getTenantId));
        });
        byTenant.forEach((tenant, list) -> notifications.publish(tenant, WebhookEvent.SLA_BREACHED,
                list.size() + " finding(s) passed their SLA remediation deadline",
                Map.of("count", list.size(), "findings", list.stream().limit(50).map(f -> Map.of(
                        "id", f.getId().toString(), "title", String.valueOf(f.getTitle()),
                        "severity", f.getSeverity().name(), "dueDate", f.getDueDate().toString())).toList())));
    }

    /** Scheduled scans: DAILY / WEEKLY components are re-scanned when their last scan is old enough. */
    @Scheduled(initialDelay = 120_000, fixedDelay = 10 * 60_000)
    public void runScheduledScans() {
        Instant now = Instant.now();
        for (Component c : components.findByScanCadenceNot(ScanCadence.NONE)) {
            Duration every = c.getScanCadence() == ScanCadence.DAILY ? Duration.ofDays(1) : Duration.ofDays(7);
            boolean due = c.getLastScanAt() == null || c.getLastScanAt().plus(every).isBefore(now);
            boolean busy = scans.existsByComponentIdAndStatusIn(c.getId(), EnumSet.of(ScanStatus.QUEUED, ScanStatus.RUNNING));
            boolean hasSource = c.getRepositoryUrl() != null || c.getArchiveName() != null;
            if (due && !busy && hasSource) {
                try {
                    scanService.trigger(c.getTenantId(), c.getId(), "scheduler");
                } catch (RuntimeException e) {
                    log.warn("Scheduled scan of {} not started: {}", c.getName(), e.getMessage());
                }
            }
        }
    }

    /** Daily: refresh KEV/EPSS intel and priorities for every tenant (SLA state changes with time). */
    @Scheduled(initialDelay = 60_000, fixedDelay = 24 * 60 * 60_000)
    public void refreshIntelAndPriorities() {
        for (UUID tenant : findings.findTenantIds()) {
            try {
                intel.enrichTenant(tenant);
                remediation.recomputePriorities(tenant);
            } catch (RuntimeException e) {
                log.warn("Intel refresh for tenant {} failed: {}", tenant, e.getMessage());
            }
        }
    }
}
