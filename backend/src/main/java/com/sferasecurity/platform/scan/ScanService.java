package com.sferasecurity.platform.scan;

import com.sferasecurity.platform.config.SferaProperties;
import com.sferasecurity.platform.domain.Component;
import com.sferasecurity.platform.domain.Finding;
import com.sferasecurity.platform.domain.Scan;
import com.sferasecurity.platform.domain.Tenant;
import com.sferasecurity.platform.domain.Types.ScanStatus;
import com.sferasecurity.platform.domain.Types.ScannerType;
import com.sferasecurity.platform.domain.Types.SourceType;
import com.sferasecurity.platform.repo.ComponentRepository;
import com.sferasecurity.platform.repo.FindingRepository;
import com.sferasecurity.platform.repo.ScanRepository;
import com.sferasecurity.platform.repo.TenantRepository;
import com.sferasecurity.platform.remediation.RemediationService;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.stream.Stream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Queues scans and executes them off the request thread. Each scan runs on a virtual thread,
 * while a semaphore caps how many heavy scanner processes run at the same time.
 */
@Service
public class ScanService {

    private static final Logger log = LoggerFactory.getLogger(ScanService.class);
    private static final Set<ScanStatus> ACTIVE = EnumSet.of(ScanStatus.QUEUED, ScanStatus.RUNNING);

    private final ScanRepository scans;
    private final ComponentRepository components;
    private final FindingRepository findings;
    private final TenantRepository tenants;
    private final TransactionTemplate tx;
    private final SferaProperties.Scans config;
    private final RemediationService remediation;
    private final com.sferasecurity.platform.fix.GitHubAccess github;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private final Semaphore slots;

    public ScanService(ScanRepository scans, ComponentRepository components, FindingRepository findings,
                       TenantRepository tenants, TransactionTemplate tx, SferaProperties props,
                       RemediationService remediation, com.sferasecurity.platform.fix.GitHubAccess github) {
        this.remediation = remediation;
        this.github = github;
        this.scans = scans;
        this.components = components;
        this.findings = findings;
        this.tenants = tenants;
        this.tx = tx;
        this.config = props.scans();
        this.slots = new Semaphore(Math.max(1, config.maxConcurrent()));
    }

    /** A restart kills in-flight scans; mark them failed so the UI never shows them spinning forever. */
    @EventListener(ApplicationReadyEvent.class)
    public void recoverInterruptedScans() {
        tx.executeWithoutResult(s -> scans.findByStatusIn(ACTIVE).forEach(scan -> {
            scan.fail("Interrupted by a platform restart. Trigger the scan again.");
            scans.save(scan);
        }));
    }

    public Scan trigger(UUID tenantId, UUID componentId, String triggeredBy) {
        Scan scan = tx.execute(s -> {
            Component c = components.findByIdAndTenantId(componentId, tenantId)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Component not found"));
            if (scans.existsByComponentIdAndStatusIn(c.getId(), ACTIVE)) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "A scan is already running for this component");
            }
            if (c.getSourceType() == SourceType.ARCHIVE && c.getArchiveName() == null) {
                throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_CONTENT, "Upload a source archive first");
            }
            return scans.save(new Scan(tenantId, c.getId(), triggeredBy));
        });
        Runnable start = () -> executor.submit(() -> execute(scan.getId()));
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            // Called inside a caller's transaction (e.g. auto-scan on create): start only after commit,
            // otherwise the worker could not see the new component/scan rows yet.
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    start.run();
                }
            });
        } else {
            start.run();
        }
        return scan;
    }

    public Path archivePath(UUID tenantId, UUID componentId) {
        return Path.of(config.uploadDir(), tenantId.toString(), componentId + ".zip");
    }

    void execute(UUID scanId) {
        try {
            slots.acquire();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }
        Scan scan = scans.findById(scanId).orElseThrow();
        Path workDir = Path.of(config.workDir(), scan.getTenantId().toString(), scan.getId().toString());
        try {
            tx.executeWithoutResult(s -> {
                scan.start();
                scans.save(scan);
            });
            Component component = components.findByIdAndTenantId(scan.getComponentId(), scan.getTenantId()).orElseThrow();
            Duration timeout = Duration.ofMinutes(config.timeoutMinutes());

            Files.createDirectories(workDir);
            Path source = workDir.resolve("src");
            if (component.getSourceType() == SourceType.GITHUB) {
                SourceFetcher.cloneRepo(component.getRepositoryUrl(), component.getBranch(), source, timeout,
                        github.cloneToken(scan.getTenantId()));
            } else {
                SourceFetcher.unzip(archivePath(scan.getTenantId(), component.getId()), source);
            }
            String detected = StackDetector.detect(source);

            List<RawFinding> raw = new ArrayList<>();
            Set<ScannerType> ran = EnumSet.noneOf(ScannerType.class);
            List<String> summary = new ArrayList<>();
            List<String> warnings = new ArrayList<>();
            for (ScannerType type : ScannerType.values()) {
                ScannerRunner.Outcome o = ScannerRunner.run(type, source, workDir, timeout);
                if (o.ran()) {
                    ran.add(type);
                    raw.addAll(o.findings());
                    summary.add(type.name() + ":" + o.findings().size());
                } else {
                    warnings.add(o.error());
                    summary.add(type.name() + ":skipped");
                }
            }
            if (ran.isEmpty()) {
                throw new IOException("No scanner could run. " + String.join("; ", warnings));
            }
            tx.executeWithoutResult(s -> {
                Tenant tenant = tenants.findById(scan.getTenantId()).orElseThrow();
                List<Finding> existing = findings.findByComponentId(component.getId());
                Instant now = Instant.now();
                FindingReconciler.Result r = FindingReconciler.reconcile(tenant, component.getId(), scan.getId(),
                        raw, existing, ran, now);
                findings.saveAll(r.toSave());
                component.setLastScanAt(now);
                component.setDetectedStack(detected);
                components.save(component);
                scan.complete(r.created(), r.updated(), r.resolved(), String.join(" · ", summary),
                        warnings.isEmpty() ? null : String.join("; ", warnings));
                scans.save(scan);
            });
            log.info("Scan {} completed ({}): {}", scan.getId(), detected, summary);
            remediation.afterScan(scan, component.getName());
        } catch (Exception e) {
            log.warn("Scan {} failed: {}", scanId, e.getMessage());
            tx.executeWithoutResult(s -> {
                Scan fresh = scans.findById(scanId).orElseThrow();
                fresh.fail(e.getMessage());
                scans.save(fresh);
            });
            scans.findById(scanId).ifPresent(failed -> remediation.afterScan(failed,
                    components.findById(failed.getComponentId()).map(Component::getName).orElse("component")));
        } finally {
            deleteQuietly(workDir);
            slots.release();
        }
    }

    private static void deleteQuietly(Path dir) {
        if (!Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    p.toFile().setWritable(true);
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // best effort cleanup
                }
            });
        } catch (IOException e) {
            log.warn("Could not clean scan directory {}", dir);
        }
    }

    @PreDestroy
    void shutdown() {
        executor.shutdownNow();
    }
}
