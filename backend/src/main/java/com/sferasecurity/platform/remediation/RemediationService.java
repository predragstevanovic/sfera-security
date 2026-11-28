package com.sferasecurity.platform.remediation;

import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.FindingActivity;
import com.sferasecurity.platform.domain.Scan;
import com.sferasecurity.platform.domain.SecuritySystem;
import com.sferasecurity.platform.domain.Types.ActivityKind;
import com.sferasecurity.platform.domain.Types.Criticality;
import com.sferasecurity.platform.domain.Types.FindingStatus;
import com.sferasecurity.platform.domain.Types.Severity;
import com.sferasecurity.platform.domain.Types.WebhookEvent;
import com.sferasecurity.platform.repo.ActivityRepository;
import com.sferasecurity.platform.repo.ComponentRepository;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.SystemRepository;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/** Shared remediation logic: priority scoring, activity timeline and post-scan processing. */
@Service
public class RemediationService {

    private static final Logger log = LoggerFactory.getLogger(RemediationService.class);

    private final FindingRepository findings;
    private final ComponentRepository components;
    private final SystemRepository systems;
    private final ActivityRepository activity;
    private final ThreatIntelService intel;
    private final NotificationService notifications;
    private final TransactionTemplate tx;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();

    public RemediationService(FindingRepository findings, ComponentRepository components, SystemRepository systems,
                              ActivityRepository activity, ThreatIntelService intel,
                              NotificationService notifications, TransactionTemplate tx) {
        this.findings = findings;
        this.components = components;
        this.systems = systems;
        this.activity = activity;
        this.intel = intel;
        this.notifications = notifications;
        this.tx = tx;
    }

    public void event(UUID tenantId, UUID findingId, String actor, String text) {
        activity.save(new FindingActivity(tenantId, findingId, actor, ActivityKind.EVENT, text));
    }

    /** Recomputes the risk-based priority of every finding of the tenant. */
    public void recomputePriorities(UUID tenantId) {
        tx.executeWithoutResult(s -> {
            Map<UUID, Criticality> bySystem = systems.findByTenantIdOrderByName(tenantId).stream()
                    .collect(Collectors.toMap(SecuritySystem::getId, SecuritySystem::getBusinessCriticality));
            Map<UUID, Component> comps = components.findByTenantIdOrderByName(tenantId).stream()
                    .collect(Collectors.toMap(Component::getId, Function.identity()));
            Instant now = Instant.now();
            List<Finding> all = findings.findByTenantId(tenantId);
            for (Finding f : all) {
                Component c = comps.get(f.getComponentId());
                PriorityEngine.Result r = PriorityEngine.score(f, c == null ? null : bySystem.get(c.getSystemId()), now);
                f.setPriority(r.score(), r.priority());
            }
            findings.saveAll(all);
        });
    }

    public void recomputeOne(Finding f) {
        Criticality crit = components.findById(f.getComponentId())
                .flatMap(c -> systems.findById(c.getSystemId())).map(SecuritySystem::getBusinessCriticality).orElse(null);
        PriorityEngine.Result r = PriorityEngine.score(f, crit, Instant.now());
        f.setPriority(r.score(), r.priority());
    }

    /** Runs after every scan, off the scan thread: intel enrichment, priorities, notifications. */
    public void afterScan(Scan scan, String componentName) {
        executor.submit(() -> {
            try {
                UUID tenant = scan.getTenantId();
                intel.enrichTenant(tenant);
                recomputePriorities(tenant);
                if (scan.getStatus() == com.sferasecurity.platform.domain.Types.ScanStatus.FAILED) {
                    notifications.publish(tenant, WebhookEvent.SCAN_FAILED, "Scan of " + componentName + " failed",
                            Map.of("scanId", scan.getId().toString(), "component", componentName,
                                    "error", String.valueOf(scan.getErrorMessage())));
                    return;
                }
                notifications.publish(tenant, WebhookEvent.SCAN_COMPLETED,
                        "Scan of " + componentName + " finished: " + scan.getNewFindings() + " new, "
                                + scan.getResolvedFindings() + " resolved",
                        Map.of("scanId", scan.getId().toString(), "component", componentName,
                                "newFindings", scan.getNewFindings(), "resolvedFindings", scan.getResolvedFindings()));
                List<Finding> urgent = findings.findByTenantIdAndLastScanId(tenant, scan.getId()).stream()
                        .filter(f -> f.getStatus() == FindingStatus.OPEN)
                        .filter(f -> f.getSeverity() == Severity.CRITICAL || f.isKev())
                        .filter(f -> !f.getFirstSeenAt().isBefore(scan.getStartedAt() == null ? scan.getQueuedAt() : scan.getStartedAt()))
                        .toList();
                if (!urgent.isEmpty()) {
                    notifications.publish(tenant, WebhookEvent.FINDING_CRITICAL,
                            urgent.size() + " new critical / actively exploited finding(s) in " + componentName,
                            Map.of("component", componentName, "findings", urgent.stream().limit(25).map(f -> Map.of(
                                    "id", f.getId().toString(), "title", String.valueOf(f.getTitle()),
                                    "rule", f.getRuleId(), "severity", f.getSeverity().name(), "kev", f.isKev(),
                                    "priority", f.getPriority().name())).toList()));
                }
            } catch (Exception e) {
                log.warn("Post-scan processing failed: {}", e.getMessage());
            }
        });
    }
}
