package com.sferasecurity.platform.api;

import com.sferasecurity.platform.api.Dtos.ScanView;
import com.sferasecurity.platform.domain.Scan;
import com.sferasecurity.platform.repo.ScanRepository;
import com.sferasecurity.platform.scan.ScanService;
import com.sferasecurity.platform.security.CurrentUser;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class ScanController {

    private final ScanService scanService;
    private final ScanRepository scans;
    private final Catalog catalog;
    private final AuditService audit;

    public ScanController(ScanService scanService, ScanRepository scans, Catalog catalog, AuditService audit) {
        this.scanService = scanService;
        this.scans = scans;
        this.catalog = catalog;
        this.audit = audit;
    }

    /** Queues a scan and returns immediately: 202 Accepted with the scanId to poll. */
    @PostMapping("/components/{componentId}/scans")
    public ResponseEntity<Map<String, Object>> trigger(@PathVariable UUID componentId) {
        CurrentUser user = CurrentUser.get();
        user.requireWrite();
        Scan scan = scanService.trigger(user.tenantId(), componentId, user.email());
        audit.record(user, "SCAN_TRIGGERED", "SCAN", scan.getId(), "Manual scan");
        return ResponseEntity.accepted()
                .location(URI.create("/api/scans/" + scan.getId()))
                .body(Map.of("scanId", scan.getId(), "status", scan.getStatus()));
    }

    @GetMapping("/scans")
    @Transactional(readOnly = true)
    public List<ScanView> list(@RequestParam(required = false) UUID componentId,
                               @RequestParam(defaultValue = "50") int limit) {
        UUID tenant = CurrentUser.get().tenantId();
        PageRequest page = PageRequest.of(0, Math.min(Math.max(limit, 1), 200));
        List<Scan> list = componentId == null
                ? scans.findByTenantIdOrderByQueuedAtDesc(tenant, page)
                : scans.findByTenantIdAndComponentIdOrderByQueuedAtDesc(tenant, componentId, page);
        Catalog.Snapshot snap = catalog.load(tenant);
        return list.stream()
                .map(s -> ScanView.of(s, snap.components().get(s.getComponentId()), snap.systemOf(s.getComponentId())))
                .toList();
    }

    @GetMapping("/scans/{id}")
    @Transactional(readOnly = true)
    public ScanView get(@PathVariable UUID id) {
        UUID tenant = CurrentUser.get().tenantId();
        Scan s = scans.findByIdAndTenantId(id, tenant)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Scan not found"));
        Catalog.Snapshot snap = catalog.load(tenant);
        return ScanView.of(s, snap.components().get(s.getComponentId()), snap.systemOf(s.getComponentId()));
    }
}
